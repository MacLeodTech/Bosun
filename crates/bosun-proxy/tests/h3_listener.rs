//! The UDP side of a listener (HTTP/3 clients, WP-74): a real QUIC client in front of a reverse or transparent
//! listener, a real upstream behind it.

#![allow(clippy::unwrap_used)] // test helpers outside #[test] fns

use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bosun_ca::CertificateAuthority;
use bosun_proxy::{Decision, InterceptSettings, ListenerSpec, Proxy, ProxyConfig, ReverseSpec};
use bosun_scope::{Gate, Scope, ScopeSpec};
use bosun_store::{FlowFilter, Project};
use bytes::{Buf, Bytes};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper::{Request, Response};
use hyper_util::rt::TokioIo;
use quinn::crypto::rustls::QuicClientConfig;
use tokio::net::TcpListener;

async fn echo(req: Request<Incoming>) -> Result<Response<Full<Bytes>>, Infallible> {
    let mut out = format!("{} {}\n", req.method(), req.uri());
    for (n, v) in req.headers() {
        out.push_str(&format!("{}: {}\n", n, v.to_str().unwrap_or("?")));
    }
    let body = req
        .into_body()
        .collect()
        .await
        .map(|b| b.to_bytes())
        .unwrap_or_default();
    out.push_str(&String::from_utf8_lossy(&body));
    Ok(Response::builder()
        .header("content-type", "text/plain")
        .header("x-upstream", "yes")
        .body(Full::new(Bytes::from(out)))
        .unwrap())
}

async fn upstream_http() -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (s, _) = l.accept().await.unwrap();
            tokio::spawn(async move {
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(s), service_fn(echo))
                    .await;
            });
        }
    });
    addr
}

struct Harness {
    proxy: Proxy,
    addr: SocketAddr,
    project: Arc<Project>,
    ca: Arc<CertificateAuthority>,
}

/// A proxy whose primary listener also takes HTTP/3. TCP and UDP share the port number; if another process holds
/// the UDP side, try again with a different one.
async fn start(mutate: impl Fn(&mut ProxyConfig)) -> Harness {
    for _ in 0..20 {
        let ca = Arc::new(CertificateAuthority::ephemeral().unwrap());
        let project = Arc::new(Project::open_in_memory().unwrap());
        let scope = Scope::compile(ScopeSpec {
            include: vec![bosun_scope::RuleSpec {
                host: "127.0.0.1".into(),
                ..Default::default()
            }],
            exclude: vec![],
        })
        .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        if std::net::UdpSocket::bind(addr).is_err() {
            continue;
        }
        let mut cfg = ProxyConfig {
            listen: addr,
            http3: true,
            ..ProxyConfig::default()
        };
        mutate(&mut cfg);
        let proxy = Proxy::new(
            cfg,
            ca.clone(),
            Gate::new(scope),
            project.clone(),
            bosun_proxy::EventBus::new(64),
        )
        .unwrap();
        let p = proxy.clone();
        tokio::spawn(async move { p.serve(listener, std::future::pending()).await });
        // `serve` binds the UDP side as it registers the listener.
        tokio::time::sleep(Duration::from_millis(100)).await;
        return Harness {
            proxy,
            addr,
            project,
            ca,
        };
    }
    panic!("no port free on both TCP and UDP");
}

fn reverse_to(up: SocketAddr) -> impl Fn(&mut ProxyConfig) {
    move |cfg| {
        cfg.reverse = Some(ReverseSpec {
            upstream: format!("http://127.0.0.1:{}", up.port()),
            rewrite_host: true,
        });
    }
}

/// One HTTP/3 request to `to`, with `sni` as the server name. `trust` is the CA the client believes.
async fn h3_send(
    to: SocketAddr,
    sni: &str,
    trust: Option<&CertificateAuthority>,
    method: &str,
    path: &str,
    body: &[u8],
) -> Result<(u16, http::HeaderMap, String), String> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut roots = rustls::RootCertStore::empty();
    if let Some(ca) = trust {
        roots
            .add(rustls::pki_types::CertificateDer::from(ca.cert_der().to_vec()))
            .unwrap();
    }
    let mut tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(
        QuicClientConfig::try_from(tls).unwrap(),
    )));
    let conn = tokio::time::timeout(Duration::from_secs(5), endpoint.connect(to, sni).unwrap())
        .await
        .map_err(|_| "handshake timed out".to_string())?
        .map_err(|e| e.to_string())?;
    let (mut driver, mut send) = h3::client::new(h3_quinn::Connection::new(conn.clone()))
        .await
        .map_err(|e| e.to_string())?;
    tokio::spawn(async move {
        let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
    });
    let req = http::Request::builder()
        .method(method)
        .uri(format!("https://{sni}{path}"))
        .header("content-length", body.len().to_string())
        .body(())
        .unwrap();
    let mut stream = send.send_request(req).await.map_err(|e| e.to_string())?;
    if !body.is_empty() {
        stream
            .send_data(Bytes::copy_from_slice(body))
            .await
            .map_err(|e| e.to_string())?;
    }
    stream.finish().await.map_err(|e| e.to_string())?;
    let resp = stream.recv_response().await.map_err(|e| e.to_string())?;
    let (status, headers) = (resp.status().as_u16(), resp.headers().clone());
    let mut out = Vec::new();
    while let Some(mut c) = stream.recv_data().await.map_err(|e| e.to_string())? {
        let n = c.remaining();
        out.extend_from_slice(&c.copy_to_bytes(n));
    }
    Ok((status, headers, String::from_utf8_lossy(&out).into_owned()))
}

#[tokio::test]
async fn an_http3_client_through_a_reverse_listener_is_recorded() {
    let up = upstream_http().await;
    let h = start(reverse_to(up)).await;
    let (status, headers, body) = h3_send(h.addr, "127.0.0.1", Some(&h.ca), "GET", "/x?a=1", b"")
        .await
        .unwrap();
    assert_eq!(status, 200, "{body}");
    assert_eq!(headers.get("x-upstream").unwrap(), "yes");
    assert!(body.starts_with("GET /x?a=1"), "{body}");
    h.proxy.flush();
    let flows = h.project.list_flows(&FlowFilter::default()).unwrap();
    assert_eq!(flows.len(), 1);
    let f = &flows[0];
    assert_eq!(
        (f.method.as_str(), f.path.as_str(), f.status),
        ("GET", "/x?a=1", Some(200))
    );
    let d = h.project.get_flow(f.id).unwrap().unwrap();
    let req = String::from_utf8_lossy(&d.request).into_owned();
    assert!(
        req.starts_with("GET /x?a=1 HTTP/3"),
        "History shows the version the client used: {req}"
    );
}

#[tokio::test]
async fn an_http3_post_body_reaches_the_upstream_intact() {
    let up = upstream_http().await;
    let h = start(reverse_to(up)).await;
    let (status, _, body) = h3_send(h.addr, "127.0.0.1", Some(&h.ca), "POST", "/p", b"over quic")
        .await
        .unwrap();
    assert_eq!(status, 200);
    assert!(body.ends_with("over quic"), "{body}");
    h.proxy.flush();
    let f = &h.project.list_flows(&FlowFilter::default()).unwrap()[0];
    let d = h.project.get_flow(f.id).unwrap().unwrap();
    assert!(String::from_utf8_lossy(&d.request).ends_with("over quic"));
}

#[tokio::test]
async fn an_http3_request_can_be_intercepted_and_edited() {
    let up = upstream_http().await;
    let h = start(reverse_to(up)).await;
    h.proxy.intercept().set(InterceptSettings {
        requests: true,
        responses: false,
        in_scope_only: false,
        timeout_secs: None,
    });
    let (addr, ca) = (h.addr, h.ca.clone());
    let req = tokio::spawn(async move {
        h3_send(addr, "127.0.0.1", Some(&ca), "GET", "/original", b"")
            .await
            .unwrap()
    });
    let item = loop {
        if let Some(s) = h.proxy.intercept().list().first() {
            break h.proxy.intercept().get(s.id).unwrap();
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    };
    let edited = String::from_utf8(item.raw.clone())
        .unwrap()
        .replace("/original", "/edited");
    assert!(h.proxy.intercept().resolve(
        item.summary.id,
        Decision::Forward {
            raw: Some(edited.into_bytes())
        }
    ));
    let (status, _, body) = req.await.unwrap();
    assert_eq!(status, 200);
    assert!(body.starts_with("GET /edited"), "{body}");
    h.proxy.flush();
    let f = &h.project.list_flows(&FlowFilter::default()).unwrap()[0];
    assert!(f.edited);
}

#[tokio::test]
async fn a_client_that_does_not_trust_the_ca_is_counted_and_gets_nothing() {
    let up = upstream_http().await;
    let h = start(reverse_to(up)).await;
    let r = h3_send(h.addr, "127.0.0.1", None, "GET", "/", b"").await;
    assert!(r.is_err(), "{r:?}");
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(
        h.proxy.stats().client_tls_failures >= 1
            || h.project.list_flows(&FlowFilter::default()).unwrap().is_empty()
    );
    assert!(h.project.list_flows(&FlowFilter::default()).unwrap().is_empty());
}

#[tokio::test]
async fn a_transparent_listener_takes_the_host_from_the_sni() {
    let h = start(|cfg| cfg.invisible = true).await;
    // The target is the SNI on port 443, which nothing answers here: the proxy says so, and the flow is recorded
    // under the name the client asked for.
    let (status, _, _) = h3_send(h.addr, "localhost", Some(&h.ca), "GET", "/sni", b"")
        .await
        .unwrap();
    assert_eq!(status, 502);
    h.proxy.flush();
    let f = &h.project.list_flows(&FlowFilter::default()).unwrap()[0];
    assert_eq!(
        (f.host.as_str(), f.port, f.path.as_str()),
        ("localhost", 443, "/sni")
    );
}

#[tokio::test]
async fn http3_needs_a_reverse_or_transparent_listener() {
    let spec = |reverse: Option<ReverseSpec>, invisible| ListenerSpec {
        addr: "127.0.0.1:0".parse().unwrap(),
        invisible,
        tls_passthrough: vec![],
        auth: None,
        allow_clients: vec![],
        max_connections: None,
        reverse,
        http3: true,
    };
    assert!(spec(None, false).validate().is_err());
    assert!(spec(None, true).validate().is_ok());
    let cfg = ProxyConfig {
        http3: true,
        ..ProxyConfig::default()
    };
    assert!(cfg.validate().is_err());
}

#[tokio::test]
async fn a_listener_added_live_serves_http3_and_stops_with_its_tcp_side() {
    let up = upstream_http().await;
    let h = start(|cfg| cfg.http3 = false).await;
    let info = h
        .proxy
        .add_listener(ListenerSpec {
            addr: "127.0.0.1:0".parse().unwrap(),
            invisible: false,
            tls_passthrough: vec![],
            auth: None,
            allow_clients: vec![],
            max_connections: None,
            reverse: Some(ReverseSpec {
                upstream: format!("http://127.0.0.1:{}", up.port()),
                rewrite_host: true,
            }),
            http3: true,
        })
        .await
        .unwrap();
    let (status, _, body) = h3_send(info.spec.addr, "127.0.0.1", Some(&h.ca), "GET", "/live", b"")
        .await
        .unwrap();
    assert_eq!(status, 200);
    assert!(body.starts_with("GET /live"));
    h.proxy.remove_listener(info.id).unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    let r = h3_send(info.spec.addr, "127.0.0.1", Some(&h.ca), "GET", "/gone", b"").await;
    assert!(r.is_err(), "the UDP side stops with the listener: {r:?}");
}

/// Open a bare QUIC connection (no HTTP/3 traffic) and keep it.
async fn hold(
    to: SocketAddr,
    ca: &CertificateAuthority,
) -> Result<(quinn::Endpoint, quinn::Connection), String> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(rustls::pki_types::CertificateDer::from(ca.cert_der().to_vec()))
        .unwrap();
    let mut tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(
        QuicClientConfig::try_from(tls).unwrap(),
    )));
    let conn = tokio::time::timeout(Duration::from_secs(5), endpoint.connect(to, "127.0.0.1").unwrap())
        .await
        .map_err(|_| "timed out".to_string())?
        .map_err(|e| e.to_string())?;
    Ok((endpoint, conn))
}

#[tokio::test]
async fn one_client_address_cannot_hold_more_than_its_share_of_connections() {
    let up = upstream_http().await;
    let h = start(reverse_to(up)).await;
    let mut held = Vec::new();
    for i in 0..32 {
        held.push(
            hold(h.addr, &h.ca)
                .await
                .unwrap_or_else(|e| panic!("connection {i}: {e}")),
        );
    }
    let extra = hold(h.addr, &h.ca).await;
    assert!(extra.is_err(), "the 33rd connection from one address is refused");
    // Others are unaffected once one is let go.
    drop(held.pop());
    tokio::time::sleep(Duration::from_millis(300)).await;
    let again = hold(h.addr, &h.ca).await;
    assert!(again.is_ok(), "{:?}", again.err());
}
