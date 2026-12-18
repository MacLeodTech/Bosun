//! HTTP/3 (QUIC) for the raw engine, well-formed requests only.
//!
//! A request goes over UDP to the address the gate pinned, with ALPN `h3` and the same certificate checking, server
//! name and client-certificate rules as TLS over TCP. The `h3` crate writes the frames, so unlike HTTP/2 a malformed
//! request cannot be sent: what is written is what a client library would write, and a header it refuses (a name
//! with a space, say) is refused here with a message. 0-RTT is never used, because a replayed request is not a
//! risk a testing tool should take. There is no upstream proxy path: HTTP and SOCKS5 proxies do not carry UDP, so a
//! configured one makes the send fail instead of going around it.
//!
//! History shows an HTTP/3 message as HTTP/1.1 text with the version token `HTTP/3`, like HTTP/2.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;

use bosun_model::Scheme;
use bosun_proxy::budget::COPY_FACTOR;
use bytes::{Buf, Bytes};
use quinn::crypto::rustls::QuicClientConfig;

use crate::h2::{H2Request, pseudo, render_request_as, render_response_as};
use crate::{Engine, Exchange, SendError, SendOptions, TlsInfo, gate_path, tls};

/// The version token of an HTTP/3 message.
pub const VERSION: &str = "HTTP/3";

/// The most a response's header section may be, in bytes.
const MAX_FIELD_SECTION: u64 = 256 * 1024;

impl Engine {
    /// Send `raw` (an HTTP/1.1 request as written) to an `https` target over HTTP/3.
    ///
    /// The request is converted as for HTTP/2 (`Host` becomes `:authority`, hop-by-hop headers are dropped). The
    /// gate is asked for the path, and the connection goes to one of the addresses it pinned. Every address is
    /// also checked against our own listeners, so a request cannot be aimed back at Bosun.
    pub async fn send_h3(
        &self,
        target: &bosun_model::Target,
        raw: &[u8],
        opts: &SendOptions,
    ) -> Result<Exchange, SendError> {
        if target.scheme != Scheme::Https {
            return Err(SendError::BadRequest(
                "HTTP/3 needs https (QUIC always carries TLS)",
            ));
        }
        let req = H2Request::from_http1(raw, "https")
            .map_err(|_| SendError::BadRequest("the request cannot be converted to HTTP/3 as written"))?;
        let path = String::from_utf8_lossy(pseudo(&req.headers, ":path").unwrap_or(b"/")).into_owned();
        let method = String::from_utf8_lossy(pseudo(&req.headers, ":method").unwrap_or(b"GET")).into_owned();
        let authority =
            String::from_utf8_lossy(pseudo(&req.headers, ":authority").unwrap_or(b"")).into_owned();
        let checked = self.check(target, &gate_path(&path), opts).await?;
        if !self.connector.is_direct() {
            return Err(SendError::Connect(
                format!("{}:{}", checked.pinned.host, checked.pinned.port),
                "HTTP/3 uses UDP, which an upstream proxy does not carry".into(),
            ));
        }
        let http_req = build_request(&method, &authority, &path, &req)?;
        let rendered = render_request_as(&req.headers, &req.body, VERSION);

        // Connect: each pinned address in turn, the first that completes the handshake wins.
        let host = &checked.pinned.host;
        let sni = self.connector.sni_for(host);
        let name = tls::server_name(&sni).map_err(|e| SendError::Tls(host.clone(), e))?;
        let cfg = self.tls.quic(opts.verify_tls);
        let cfg = self.connector.client_certs().apply(host, cfg);
        let quic = QuicClientConfig::try_from(cfg)
            .map_err(|e| SendError::Tls(host.clone(), format!("QUIC cannot use this TLS setup: {e}")))?;
        let mut client = quinn::ClientConfig::new(Arc::new(quic));
        let mut transport = quinn::TransportConfig::default();
        transport.max_idle_timeout(quinn::IdleTimeout::try_from(opts.idle_timeout).ok());
        client.transport_config(Arc::new(transport));

        let t0 = Instant::now();
        let mut last = "no addresses".to_string();
        let mut connected: Option<(quinn::Endpoint, quinn::Connection, SocketAddr)> = None;
        for addr in &checked.pinned.addrs {
            if self.connector.is_self_target(&addr.ip().to_string(), addr.port()) {
                last = format!("{addr}: that is one of our own listeners");
                continue;
            }
            let bind: SocketAddr = if addr.is_ipv6() { "[::]:0" } else { "0.0.0.0:0" }
                .parse()
                .map_err(|_| SendError::Connect(addr.to_string(), "bad bind address".into()))?;
            let mut endpoint = match quinn::Endpoint::client(bind) {
                Ok(e) => e,
                Err(e) => {
                    last = format!("{addr}: {e}");
                    continue;
                }
            };
            endpoint.set_default_client_config(client.clone());
            let connecting = match endpoint.connect(*addr, name.to_str().as_ref()) {
                Ok(c) => c,
                Err(e) => {
                    last = format!("{addr}: {e}");
                    continue;
                }
            };
            match tokio::time::timeout(opts.connect_timeout, connecting).await {
                Ok(Ok(conn)) => {
                    connected = Some((endpoint, conn, *addr));
                    break;
                }
                Ok(Err(e)) => last = format!("{addr}: {e}"),
                Err(_) => last = format!("{addr}: timed out"),
            }
        }
        let Some((endpoint, conn, peer)) = connected else {
            let tls_failure = last.contains("certificate") || last.contains("TLS") || last.contains("crypto");
            return Err(if tls_failure {
                SendError::Tls(host.clone(), last)
            } else {
                SendError::Connect(format!("{}:{}", checked.pinned.host, checked.pinned.port), last)
            });
        };
        // The local address stays registered with the loop guard while this exchange lasts.
        let _reg = endpoint
            .local_addr()
            .ok()
            .map(|local| self.connector.register_udp(local, peer));

        let mut ex = Self::blank_exchange(&checked, target, rendered, peer);
        ex.timings.connect_ms = t0.elapsed().as_millis() as u64;
        ex.tls = Some(tls_info(&conn));

        let deadline = checked.started + opts.total_timeout;
        let result = tokio::time::timeout_at(
            deadline.into(),
            self.exchange_h3(&conn, http_req, &req.body, opts, &mut ex),
        )
        .await;
        match result {
            Ok(Ok(())) => {}
            Ok(Err(e)) => ex.error = Some(e),
            Err(_) => ex.error = Some("timed out".into()),
        }
        conn.close(0u32.into(), b"done");
        ex.timings.total_ms = checked.started.elapsed().as_millis() as u64;
        Ok(ex)
    }

    /// Write one request and read the response into `ex`. An `Err` is a message for `ex.error`; what was read
    /// before it stays in `ex`.
    async fn exchange_h3(
        &self,
        conn: &quinn::Connection,
        req: http::Request<()>,
        body: &[u8],
        opts: &SendOptions,
        ex: &mut Exchange,
    ) -> Result<(), String> {
        let (mut driver, mut send) = h3::client::builder()
            .max_field_section_size(MAX_FIELD_SECTION)
            .build::<_, _, Bytes>(h3_quinn::Connection::new(conn.clone()))
            .await
            .map_err(|e| format!("HTTP/3 setup failed: {e}"))?;
        let drive = tokio::spawn(async move {
            let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
        });
        let r = async {
            let written = Instant::now();
            let mut stream = send
                .send_request(req)
                .await
                .map_err(|e| format!("could not write the request: {e}"))?;
            if !body.is_empty() {
                stream
                    .send_data(Bytes::copy_from_slice(body))
                    .await
                    .map_err(|e| format!("could not write the request body: {e}"))?;
            }
            stream
                .finish()
                .await
                .map_err(|e| format!("could not finish the request: {e}"))?;
            let resp = stream
                .recv_response()
                .await
                .map_err(|e| format!("no response: {e}"))?;
            ex.timings.first_byte_ms = Some(written.elapsed().as_millis() as u64);
            let status = resp.status();
            ex.status = Some(status.as_u16());
            let headers: Vec<(Vec<u8>, Vec<u8>)> = resp
                .headers()
                .iter()
                .map(|(n, v)| (n.as_str().as_bytes().to_vec(), v.as_bytes().to_vec()))
                .collect();
            let mut res = self
                .budget()
                .reserve(64 * 1024)
                .ok_or_else(|| "the memory budget is spent".to_string())?;
            let mut body_in: Vec<u8> = Vec::new();
            let mut failure: Option<String> = None;
            loop {
                match stream.recv_data().await {
                    Ok(Some(mut chunk)) => {
                        let n = chunk.remaining();
                        if res.bytes() < (body_in.len() + n) * COPY_FACTOR
                            && !res.grow((64 * 1024).max(n) * COPY_FACTOR, self.budget())
                        {
                            ex.truncated = true;
                            failure = Some("the memory budget is spent".into());
                            break;
                        }
                        body_in.extend_from_slice(&chunk.copy_to_bytes(n));
                        if body_in.len() > opts.max_response {
                            body_in.truncate(opts.max_response);
                            ex.truncated = true;
                            break;
                        }
                    }
                    Ok(None) => break,
                    Err(e) => {
                        failure = Some(format!("read failed: {e}"));
                        break;
                    }
                }
            }
            ex.response = render_response_as(status.as_str().as_bytes(), &headers, &body_in, VERSION);
            failure.map_or(Ok(()), Err)
        }
        .await;
        drive.abort();
        r
    }
}

fn build_request(
    method: &str,
    authority: &str,
    path: &str,
    req: &H2Request,
) -> Result<http::Request<()>, SendError> {
    let bad = |_| {
        SendError::BadRequest(
            "HTTP/3 cannot send that request: a header, the method or the target is not valid",
        )
    };
    let mut b = http::Request::builder()
        .method(method)
        .uri(format!("https://{authority}{path}"));
    for (n, v) in req.headers.iter().filter(|(n, _)| !n.starts_with(b":")) {
        b = b.header(n.as_slice(), v.as_slice());
    }
    b.body(()).map_err(bad)
}

fn tls_info(conn: &quinn::Connection) -> TlsInfo {
    let hd = conn
        .handshake_data()
        .and_then(|d| d.downcast::<quinn::crypto::rustls::HandshakeData>().ok());
    let leaf_der = conn
        .peer_identity()
        .and_then(|i| {
            i.downcast::<Vec<rustls::pki_types::CertificateDer<'static>>>()
                .ok()
        })
        .and_then(|certs| certs.first().map(|c| c.as_ref().to_vec()));
    TlsInfo {
        version: "TLSv1_3".into(),
        cipher: "QUIC".into(),
        alpn: hd
            .and_then(|h| h.protocol.clone())
            .map(|p| String::from_utf8_lossy(&p).into_owned()),
        leaf_der,
    }
}
