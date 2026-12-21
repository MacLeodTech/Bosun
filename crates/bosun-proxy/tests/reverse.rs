//! Reverse-proxy mode and the TLS key log, end to end: a real upstream, the proxy in front of it, real clients.

#![allow(clippy::unwrap_used)] // test helpers outside #[test] fns

use std::convert::Infallible;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bosun_ca::CertificateAuthority;
use bosun_proxy::{ListenerSpec, Proxy, ProxyConfig, ReverseSpec};
use bosun_scope::{Gate, RuleSpec as ScopeRule, Scope, ScopeSpec};
use bosun_store::{FlowFilter, Project};
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper::{Request, Response};
use hyper_util::rt::TokioIo;
use rustls::crypto::cipher::InboundOpaqueMessage;
use rustls::crypto::tls13::OkmBlock;
use rustls::{ContentType, ProtocolVersion};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// Echoes the method, target and request headers back as the body.
async fn echo(req: Request<Incoming>) -> Result<Response<Full<Bytes>>, Infallible> {
    let mut out = format!("{} {}\n", req.method(), req.uri());
    for (n, v) in req.headers() {
        out.push_str(&format!("{}: {}\n", n, v.to_str().unwrap_or("?")));
    }
    let _ = req.into_body().collect().await;
    Ok(Response::builder()
        .header("content-type", "text/plain")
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

async fn upstream_https() -> SocketAddr {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let cfg = rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.cert.der().clone()],
            rustls::pki_types::PrivateKeyDer::Pkcs8(cert.signing_key.serialize_der().into()),
        )
        .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(cfg));
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (s, _) = l.accept().await.unwrap();
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                if let Ok(tls) = acceptor.accept(s).await {
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(tls), service_fn(echo))
                        .await;
                }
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
    gate: Gate,
}

/// A proxy whose scope includes the literal address `127.0.0.1` (which the gate lets through to loopback).
async fn start(cfg: ProxyConfig, in_scope: bool) -> Harness {
    let ca = Arc::new(CertificateAuthority::ephemeral().unwrap());
    let project = Arc::new(Project::open_in_memory().unwrap());
    let scope = Scope::compile(ScopeSpec {
        include: if in_scope {
            vec![ScopeRule {
                host: "127.0.0.1".into(),
                ..Default::default()
            }]
        } else {
            vec![]
        },
        exclude: vec![],
    })
    .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let cfg = ProxyConfig { listen: addr, ..cfg };
    let gate = Gate::new(scope);
    let proxy = Proxy::new(
        cfg,
        ca.clone(),
        gate.clone(),
        project.clone(),
        bosun_proxy::EventBus::new(64),
    )
    .unwrap();
    let p = proxy.clone();
    tokio::spawn(async move { p.serve(listener, std::future::pending()).await });
    Harness {
        proxy,
        addr,
        project,
        ca,
        gate,
    }
}

fn reverse(upstream: String, rewrite_host: bool) -> Option<ReverseSpec> {
    Some(ReverseSpec {
        upstream,
        rewrite_host,
    })
}

fn plain_client() -> reqwest::Client {
    reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(10))
        .build()
        .unwrap()
}

#[tokio::test]
async fn reverse_mode_forwards_to_the_upstream_and_rewrites_host() {
    let up = upstream_http().await;
    let h = start(
        ProxyConfig {
            reverse: reverse(format!("http://{up}"), true),
            ..Default::default()
        },
        true,
    )
    .await;
    // A plain (non-proxy) client that believes it is talking to app.example.test.
    let r = plain_client()
        .get(format!("http://{}/page?a=1", h.addr))
        .header("host", "app.example.test")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    let body = r.text().await.unwrap().to_ascii_lowercase();
    assert!(body.starts_with("get /page?a=1"), "{body}");
    assert!(
        body.contains(&format!("host: {up}")),
        "Host is the upstream's: {body}"
    );
    assert!(
        !body.contains("app.example.test"),
        "the client's Host is gone: {body}"
    );

    h.proxy.flush();
    let flows = h.project.list_flows(&FlowFilter::default()).unwrap();
    assert_eq!(flows.len(), 1, "{flows:?}");
    assert_eq!(flows[0].host, "127.0.0.1");
    assert_eq!(flows[0].path, "/page?a=1");
    assert!(flows[0].in_scope);
}

#[tokio::test]
async fn reverse_mode_can_keep_the_clients_host() {
    let up = upstream_http().await;
    let h = start(
        ProxyConfig {
            reverse: reverse(format!("http://{up}"), false),
            ..Default::default()
        },
        true,
    )
    .await;
    let body = plain_client()
        .get(format!("http://{}/", h.addr))
        .header("host", "app.example.test")
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap()
        .to_ascii_lowercase();
    assert!(body.contains("host: app.example.test"), "{body}");
}

#[tokio::test]
async fn reverse_mode_ignores_an_absolute_target_in_the_request_line() {
    // A client cannot steer a reverse listener to another host by sending an absolute-form request.
    let up = upstream_http().await;
    let other = upstream_http().await;
    let h = start(
        ProxyConfig {
            reverse: reverse(format!("http://{up}"), true),
            ..Default::default()
        },
        true,
    )
    .await;
    let mut s = TcpStream::connect(h.addr).await.unwrap();
    s.write_all(
        format!("GET http://{other}/x HTTP/1.1\r\nHost: {other}\r\nConnection: close\r\n\r\n").as_bytes(),
    )
    .await
    .unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).await.unwrap();
    let out = out.to_ascii_lowercase();
    assert!(out.contains("200 ok"), "{out}");
    assert!(out.contains(&format!("host: {up}")), "{out}");
    assert!(!out.contains(&other.to_string()), "{out}");
}

#[tokio::test]
async fn reverse_mode_refuses_connect() {
    let up = upstream_http().await;
    let h = start(
        ProxyConfig {
            reverse: reverse(format!("http://{up}"), true),
            ..Default::default()
        },
        true,
    )
    .await;
    let mut s = TcpStream::connect(h.addr).await.unwrap();
    s.write_all(b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")
        .await
        .unwrap();
    let mut buf = [0u8; 64];
    let n = s.read(&mut buf).await.unwrap();
    assert!(String::from_utf8_lossy(&buf[..n]).contains("405"));
}

#[tokio::test]
async fn reverse_mode_goes_through_the_scope_gate() {
    let up = upstream_http().await;
    // The upstream is not in scope: the gate refuses and nothing is sent to it.
    let h = start(
        ProxyConfig {
            reverse: reverse(format!("http://{up}"), true),
            ..Default::default()
        },
        false,
    )
    .await;
    let r = plain_client()
        .get(format!("http://{}/secret", h.addr))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 403);
    let body = r.text().await.unwrap();
    assert!(body.contains("reverse proxy refused"), "{body}");
    h.proxy.flush();
    let flows = h.project.list_flows(&FlowFilter::default()).unwrap();
    assert_eq!(flows.len(), 1);
    assert!(
        flows[0].status.is_none(),
        "the refusal is recorded without a response"
    );
}

#[tokio::test]
async fn reverse_mode_respects_the_scope_stop() {
    let up = upstream_http().await;
    let h = start(
        ProxyConfig {
            reverse: reverse(format!("http://{up}"), true),
            ..Default::default()
        },
        true,
    )
    .await;
    let c = plain_client();
    assert_eq!(
        c.get(format!("http://{}/", h.addr))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    // The kill switch stops reverse traffic too.
    h.gate.set_stopped(true);
    let r = c.get(format!("http://{}/", h.addr)).send().await.unwrap();
    assert_eq!(r.status(), 403);
    h.gate.set_stopped(false);
    assert_eq!(
        c.get(format!("http://{}/", h.addr))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
}

#[tokio::test]
async fn a_reverse_listener_can_be_added_live_and_is_validated() {
    let up = upstream_http().await;
    let h = start(ProxyConfig::default(), true).await;
    let spec = |addr: &str, reverse| ListenerSpec {
        addr: addr.parse().unwrap(),
        invisible: false,
        tls_passthrough: vec![],
        auth: None,
        allow_clients: vec![],
        max_connections: None,
        reverse,
        http3: false,
    };
    for bad in [
        "ftp://x.example",
        "http://x.example/path",
        "http://u:p@x.example",
        "not a url",
        "http://x.example?q=1",
    ] {
        assert!(
            h.proxy
                .add_listener(spec("127.0.0.1:0", reverse(bad.into(), true)))
                .await
                .is_err(),
            "{bad}"
        );
    }
    let mut both = spec("127.0.0.1:0", reverse(format!("http://{up}"), true));
    both.invisible = true;
    assert!(h.proxy.add_listener(both).await.is_err());

    let info = h
        .proxy
        .add_listener(spec("127.0.0.1:0", reverse(format!("http://{up}"), true)))
        .await
        .unwrap();
    assert_eq!(
        info.spec.reverse.as_ref().unwrap().upstream,
        format!("http://{up}")
    );
    let body = plain_client()
        .get(format!("http://{}/live", info.spec.addr))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(body.starts_with("GET /live"), "{body}");
    // The first listener is still an ordinary forward proxy: a plain request to it is not forwarded.
    let r = plain_client()
        .get(format!("http://{}/live", h.addr))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 400);
}

// ---- TLS in a reverse listener, and the key log ----

type Capture = Arc<Mutex<Vec<u8>>>;

/// A TCP relay in front of `target` that keeps a copy of the bytes each way: (client to server, server to client).
async fn recording_relay(target: SocketAddr) -> (SocketAddr, Capture, Capture) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let up: Capture = Arc::default();
    let down: Capture = Arc::default();
    let (u2, d2) = (up.clone(), down.clone());
    tokio::spawn(async move {
        let (client, _) = l.accept().await.unwrap();
        let server = TcpStream::connect(target).await.unwrap();
        let (mut cr, mut cw) = client.into_split();
        let (mut sr, mut sw) = server.into_split();
        let a = tokio::spawn(async move {
            let mut buf = vec![0u8; 16384];
            while let Ok(n) = cr.read(&mut buf).await {
                if n == 0 {
                    break;
                }
                u2.lock().unwrap().extend_from_slice(&buf[..n]);
                if sw.write_all(&buf[..n]).await.is_err() {
                    break;
                }
            }
        });
        let b = tokio::spawn(async move {
            let mut buf = vec![0u8; 16384];
            while let Ok(n) = sr.read(&mut buf).await {
                if n == 0 {
                    break;
                }
                d2.lock().unwrap().extend_from_slice(&buf[..n]);
                if cw.write_all(&buf[..n]).await.is_err() {
                    break;
                }
            }
        });
        let _ = tokio::join!(a, b);
    });
    (addr, up, down)
}

/// A TLS 1.3 client (ChaCha20-Poly1305 only, so the test can build the AEAD key from the public API) that sends
/// one request through `via` and returns the response text.
async fn tls_get(via: SocketAddr, ca: &CertificateAuthority, name: &str, request: &str) -> String {
    let provider = Arc::new(rustls::crypto::CryptoProvider {
        cipher_suites: vec![rustls::crypto::ring::cipher_suite::TLS13_CHACHA20_POLY1305_SHA256],
        ..rustls::crypto::ring::default_provider()
    });
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(rustls::pki_types::CertificateDer::from(ca.cert_der().to_vec()))
        .unwrap();
    let mut cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let tcp = TcpStream::connect(via).await.unwrap();
    let mut tls = tokio_rustls::TlsConnector::from(Arc::new(cfg))
        .connect(
            rustls::pki_types::ServerName::try_from(name.to_string()).unwrap(),
            tcp,
        )
        .await
        .unwrap();
    tls.write_all(request.as_bytes()).await.unwrap();
    let mut out = Vec::new();
    // The server closes the connection after the response (Connection: close); a missing close_notify is fine.
    let _ = tokio::time::timeout(Duration::from_secs(10), tls.read_to_end(&mut out)).await;
    String::from_utf8_lossy(&out).into_owned()
}

/// Split a captured byte stream into TLS records: (content type, payload).
fn records(mut buf: &[u8]) -> Vec<(u8, Vec<u8>)> {
    let mut v = Vec::new();
    while buf.len() >= 5 {
        let len = usize::from(u16::from_be_bytes([buf[3], buf[4]]));
        if buf.len() < 5 + len {
            break;
        }
        v.push((buf[0], buf[5..5 + len].to_vec()));
        buf = &buf[5 + len..];
    }
    v
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

/// `HKDF-Expand-Label(secret, label, "", len)` with the suite's hash, then the AEAD key and IV from it.
fn traffic_keys(secret: &[u8]) -> (rustls::crypto::cipher::AeadKey, rustls::crypto::cipher::Iv) {
    let rustls::SupportedCipherSuite::Tls13(suite) =
        rustls::crypto::ring::cipher_suite::TLS13_CHACHA20_POLY1305_SHA256
    else {
        unreachable!()
    };
    let expander = suite.hkdf_provider.expander_for_okm(&OkmBlock::new(secret));
    let label = |name: &str, out: &mut [u8]| {
        let full = format!("tls13 {name}");
        let len = (out.len() as u16).to_be_bytes();
        expander
            .expand_slice(&[&len, &[full.len() as u8], full.as_bytes(), &[0]], out)
            .unwrap();
    };
    let mut key = [0u8; 32];
    let mut iv = [0u8; 12];
    label("key", &mut key);
    label("iv", &mut iv);
    (key.into(), iv.into())
}

/// Decrypt every encrypted record of one direction with the secrets from the key log (handshake records with
/// `handshake_secret`, application data with `app_secret`) and return the application plaintext.
fn decrypt_direction(stream: &[u8], handshake_secret: &[u8], app_secret: &[u8]) -> Vec<u8> {
    let rustls::SupportedCipherSuite::Tls13(suite) =
        rustls::crypto::ring::cipher_suite::TLS13_CHACHA20_POLY1305_SHA256
    else {
        unreachable!()
    };
    let (hk, hiv) = traffic_keys(handshake_secret);
    let (ak, aiv) = traffic_keys(app_secret);
    let mut hs = suite.aead_alg.decrypter(hk, hiv);
    let mut app = suite.aead_alg.decrypter(ak, aiv);
    let (mut hs_seq, mut app_seq) = (0u64, 0u64);
    let mut plain = Vec::new();
    for (typ, payload) in records(stream) {
        if typ != 0x17 {
            continue; // the plaintext hello, the compatibility change_cipher_spec
        }
        let mut copy = payload.clone();
        let m = InboundOpaqueMessage::new(ContentType::ApplicationData, ProtocolVersion::TLSv1_2, &mut copy);
        if hs.decrypt(m, hs_seq).is_ok() {
            hs_seq += 1;
            continue;
        }
        let mut copy = payload;
        let m = InboundOpaqueMessage::new(ContentType::ApplicationData, ProtocolVersion::TLSv1_2, &mut copy);
        if let Ok(p) = app.decrypt(m, app_seq) {
            if p.typ == ContentType::ApplicationData {
                plain.extend_from_slice(p.payload);
            }
            app_seq += 1;
        }
    }
    plain
}

fn secret_for(log: &str, label: &str, client_random: &[u8]) -> Vec<u8> {
    let want = client_random
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    log.lines()
        .filter_map(|l| {
            let mut p = l.split(' ');
            let (a, b, c) = (p.next()?, p.next()?, p.next()?);
            (a == label && b == want).then(|| unhex(c))
        })
        .next()
        .unwrap_or_else(|| panic!("no {label} for this session in the key log:\n{log}"))
}

#[tokio::test]
async fn key_log_decrypts_a_captured_session() {
    let up = upstream_https().await;
    let dir = tempfile::tempdir().unwrap();
    let keylog = dir.path().join("keys.log");
    let h = start(
        ProxyConfig {
            reverse: reverse(format!("https://{up}"), true),
            tls_key_log_file: Some(keylog.clone()),
            ..Default::default()
        },
        true,
    )
    .await;
    let (relay, up_cap, down_cap) = recording_relay(h.addr).await;
    let resp = tls_get(
        relay,
        &h.ca,
        "app.example.test",
        "GET /needle-path HTTP/1.1\r\nHost: app.example.test\r\nX-Marker: client-marker-7731\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(resp.starts_with("HTTP/1.1 200"), "{resp}");
    tokio::time::sleep(Duration::from_millis(200)).await; // the relay's last chunk

    let sent = up_cap.lock().unwrap().clone();
    let received = down_cap.lock().unwrap().clone();
    // What is on the wire is ciphertext only.
    assert!(!String::from_utf8_lossy(&sent).contains("needle-path"));
    assert!(!String::from_utf8_lossy(&received).contains("HTTP/1.1 200"));

    // The session's client_random sits in the ClientHello: record header 5, handshake header 4, version 2.
    assert_eq!(sent[0], 0x16);
    let client_random = &sent[11..43];

    let log = std::fs::read_to_string(&keylog).unwrap();
    let c_hs = secret_for(&log, "CLIENT_HANDSHAKE_TRAFFIC_SECRET", client_random);
    let c_app = secret_for(&log, "CLIENT_TRAFFIC_SECRET_0", client_random);
    let s_hs = secret_for(&log, "SERVER_HANDSHAKE_TRAFFIC_SECRET", client_random);
    let s_app = secret_for(&log, "SERVER_TRAFFIC_SECRET_0", client_random);

    let request = String::from_utf8(decrypt_direction(&sent, &c_hs, &c_app)).unwrap();
    assert!(request.starts_with("GET /needle-path HTTP/1.1"), "{request}");
    assert!(request.contains("client-marker-7731"));
    let response = String::from_utf8(decrypt_direction(&received, &s_hs, &s_app)).unwrap();
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    // The upstream saw the rewritten Host, and the echo came back through both TLS legs.
    assert!(
        response.to_ascii_lowercase().contains(&format!("host: {up}")),
        "{response}"
    );

    // The target-side leg (proxy to upstream) is logged too, under a different client_random.
    let randoms: std::collections::BTreeSet<&str> = log.lines().filter_map(|l| l.split(' ').nth(1)).collect();
    assert!(randoms.len() >= 2, "both TLS legs are logged: {log}");
    for line in log.lines() {
        let f: Vec<&str> = line.split(' ').collect();
        assert_eq!(f.len(), 3, "NSS key log format: {line}");
        assert_eq!(f[1].len(), 64, "client_random is 32 bytes of hex: {line}");
    }
}

#[tokio::test]
async fn key_log_is_off_by_default_and_wrong_secrets_do_not_decrypt() {
    let up = upstream_https().await;
    let dir = tempfile::tempdir().unwrap();
    let h = start(
        ProxyConfig {
            reverse: reverse(format!("https://{up}"), true),
            ..Default::default()
        },
        true,
    )
    .await;
    assert!(ProxyConfig::default().tls_key_log_file.is_none());
    let (relay, up_cap, _down) = recording_relay(h.addr).await;
    let resp = tls_get(
        relay,
        &h.ca,
        "app.example.test",
        "GET /x HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(resp.starts_with("HTTP/1.1 200"), "{resp}");
    assert_eq!(
        std::fs::read_dir(dir.path()).unwrap().count(),
        0,
        "no file appears"
    );
    // The decryption helper really depends on the secret: a made-up one yields nothing.
    let sent = up_cap.lock().unwrap().clone();
    assert!(decrypt_direction(&sent, &[7u8; 32], &[9u8; 32]).is_empty());
}

#[tokio::test]
async fn key_log_file_that_cannot_be_opened_stops_start_up() {
    let dir = tempfile::tempdir().unwrap();
    let ca = Arc::new(CertificateAuthority::ephemeral().unwrap());
    let project = Arc::new(Project::open_in_memory().unwrap());
    let cfg = ProxyConfig {
        tls_key_log_file: Some(Path::new(dir.path()).join("missing/keys.log")),
        ..Default::default()
    };
    let r = Proxy::new(
        cfg,
        ca,
        Gate::new(Scope::compile(ScopeSpec::default()).unwrap()),
        project,
        bosun_proxy::EventBus::new(8),
    );
    assert!(r.is_err());
}

#[tokio::test]
async fn the_tools_key_log_is_the_proxys_file_and_only_when_asked() {
    let dir = tempfile::tempdir().unwrap();
    let keylog = dir.path().join("keys.log");
    let start_with = |tools: bool, file: Option<std::path::PathBuf>| {
        Proxy::new(
            ProxyConfig {
                tls_key_log_file: file,
                tls_key_log_tools: tools,
                ..Default::default()
            },
            Arc::new(CertificateAuthority::ephemeral().unwrap()),
            Gate::new(Scope::compile(ScopeSpec::default()).unwrap()),
            Arc::new(Project::open_in_memory().unwrap()),
            bosun_proxy::EventBus::new(8),
        )
    };
    // The proxy's log alone does not cover the tools.
    assert!(
        start_with(false, Some(keylog.clone()))
            .unwrap()
            .tool_key_log()
            .is_none()
    );
    // Nor does the switch without a file: that is a start-up error.
    assert!(start_with(true, None).is_err());
    // Both together: the tools get a log that writes to the file.
    let p = start_with(true, Some(keylog.clone())).unwrap();
    p.tool_key_log()
        .unwrap()
        .log("CLIENT_TRAFFIC_SECRET_0", &[1; 32], &[2; 32]);
    let text = std::fs::read_to_string(&keylog).unwrap();
    assert!(text.starts_with("CLIENT_TRAFFIC_SECRET_0 0101"), "{text}");
}
