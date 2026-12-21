//! The testbed over HTTP/3 (QUIC, ALPN `h3`) on a UDP port, with the same routes as [`crate::start`]. Nothing else
//! listens on that port, so a client that can only speak TCP gets nothing. The certificate is self-signed for
//! `127.0.0.1`, so a client that checks certificates refuses it.

use std::sync::{Arc, Mutex};

use bytes::{Buf, Bytes};
use h3::server::RequestResolver;

use crate::{Rq, State, Testbed, route};

/// The most request body the server reads, so a test cannot fill memory by accident.
const MAX_BODY: usize = 1 << 20;

/// Start the HTTP/3 testbed on a free loopback UDP port. `Testbed::addr` is the UDP address.
pub async fn start_h3() -> std::io::Result<Testbed> {
    let mut cfg = crate::extra::server_config(crate::extra::TlsKind::SelfSigned)?;
    cfg.alpn_protocols = vec![b"h3".to_vec()];
    let quic = quinn::crypto::rustls::QuicServerConfig::try_from(Arc::new(cfg))
        .map_err(|e| std::io::Error::other(e.to_string()))?;
    let server = quinn::ServerConfig::with_crypto(Arc::new(quic));
    let endpoint = quinn::Endpoint::server(server, "127.0.0.1:0".parse().map_err(std::io::Error::other)?)?;
    let addr = endpoint.local_addr()?;
    let hits: Arc<Mutex<Vec<String>>> = Arc::default();
    let log = hits.clone();
    let state = Arc::new(State::default());
    tokio::spawn(async move {
        while let Some(incoming) = endpoint.accept().await {
            let (log, st) = (log.clone(), state.clone());
            tokio::spawn(async move {
                let Ok(conn) = incoming.await else { return };
                let Ok(mut h3) = h3::server::Connection::new(h3_quinn::Connection::new(conn)).await else {
                    return;
                };
                while let Ok(Some(resolver)) = h3.accept().await {
                    let (log, st) = (log.clone(), st.clone());
                    tokio::spawn(async move {
                        let _ = answer(resolver, log, st).await;
                    });
                }
            });
        }
    });
    Ok(Testbed::from_parts(addr, hits))
}

async fn answer(
    resolver: RequestResolver<h3_quinn::Connection, Bytes>,
    log: Arc<Mutex<Vec<String>>>,
    st: Arc<State>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let (req, mut stream) = resolver.resolve_request().await?;
    let mut body = Vec::new();
    while let Some(mut chunk) = stream.recv_data().await? {
        let n = chunk.remaining();
        if body.len() + n > MAX_BODY {
            return Ok(());
        }
        body.extend_from_slice(&chunk.copy_to_bytes(n));
    }
    let method = req.method().as_str().to_string();
    let target = req
        .uri()
        .path_and_query()
        .map_or_else(|| "/".to_string(), |p| p.as_str().to_string());
    let headers: Vec<(String, String)> = req
        .headers()
        .iter()
        .map(|(k, v)| {
            (
                k.as_str().to_string(),
                String::from_utf8_lossy(v.as_bytes()).into_owned(),
            )
        })
        .collect();
    log.lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .push(format!("{method} {target}"));
    let text = String::from_utf8_lossy(&body).into_owned();
    let rq = Rq {
        method: &method,
        target: &target,
        headers: &headers,
        body: &text,
    };
    let r = route(&rq, &st, None);
    if !r.delay.is_zero() {
        tokio::time::sleep(r.delay).await;
    }
    let mut resp = http::Response::builder()
        .status(r.status)
        .header("content-type", r.ct);
    for line in &r.headers {
        if let Some((k, v)) = line.split_once(':') {
            resp = resp.header(k.trim().to_ascii_lowercase(), v.trim());
        }
    }
    stream.send_response(resp.body(())?).await?;
    stream.send_data(Bytes::from(r.body.into_bytes())).await?;
    stream.finish().await?;
    Ok(())
}
