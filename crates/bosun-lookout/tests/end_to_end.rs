//! A real Lookout on loopback, driven the way a client and a target would drive it.
#![allow(clippy::unwrap_used)]

use std::net::SocketAddr;
use std::time::Duration;

use bosun_lookout::config::{ClientCfg, Config};
use bosun_lookout::dns::{TYPE_A, TYPE_TXT, build_query};
use bosun_lookout::token::{hash_key, new_client_key};
use bosun_lookout::{Lookout, start};
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};

const DOMAIN: &str = "oast.test";

struct Env {
    lookout: Lookout,
    alice: String,
    bob: String,
    api: String,
    http: reqwest::Client,
}

fn config(alice: &str, bob: &str) -> Config {
    let lo: SocketAddr = "127.0.0.1:0".parse().unwrap();
    let mut c = Config {
        domain: DOMAIN.into(),
        public_ipv4: Some("192.0.2.7".parse().unwrap()),
        dns_listen: Some(lo),
        http_listen: Some(lo),
        smtp_listen: Some(lo),
        api_listen: lo,
        clients: vec![
            ClientCfg {
                name: "alice".into(),
                key_sha256: hash_key(alice),
            },
            ClientCfg {
                name: "bob".into(),
                key_sha256: hash_key(bob),
            },
        ],
        ..Config::default()
    };
    c.limits.callback_burst = 1000;
    c
}

async fn env_with(tweak: impl FnOnce(&mut Config)) -> Env {
    let (alice, bob) = (new_client_key(), new_client_key());
    let mut cfg = config(&alice, &bob);
    tweak(&mut cfg);
    cfg.validate().unwrap();
    let lookout = start(&cfg).await.unwrap();
    let api = format!("http://{}", lookout.addrs.api.unwrap());
    Env {
        lookout,
        alice,
        bob,
        api,
        http: reqwest::Client::new(),
    }
}

impl Env {
    async fn register(&self, key: &str) -> Value {
        let r = self
            .http
            .post(format!("{}/v1/sessions", self.api))
            .bearer_auth(key)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 201);
        r.json().await.unwrap()
    }

    async fn poll(&self, key: &str, token: &str, after: u64) -> (u16, Value) {
        let r = self
            .http
            .get(format!(
                "{}/v1/sessions/{token}/interactions?after={after}",
                self.api
            ))
            .bearer_auth(key)
            .send()
            .await
            .unwrap();
        (r.status().as_u16(), r.json().await.unwrap_or(Value::Null))
    }

    /// An HTTP callback to the HTTP listener with the given Host header.
    async fn callback(&self, host: &str, path: &str, body: Vec<u8>) -> u16 {
        let addr = self.lookout.addrs.http.unwrap();
        self.http
            .post(format!("http://{addr}{path}"))
            .header("host", host)
            .header("x-probe", "1")
            .body(body)
            .send()
            .await
            .unwrap()
            .status()
            .as_u16()
    }
}

async fn dns_udp(addr: SocketAddr, name: &str, qtype: u16) -> Vec<u8> {
    let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    s.send_to(&build_query(0x1234, name, qtype), addr).await.unwrap();
    let mut buf = [0u8; 1500];
    let (n, _) = tokio::time::timeout(Duration::from_secs(5), s.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    buf[..n].to_vec()
}

async fn smtp_send(addr: SocketAddr, rcpt: &str, body: &str) -> String {
    let mut c = TcpStream::connect(addr).await.unwrap();
    let script = format!(
        "EHLO probe.example\r\nMAIL FROM:<sender@victim.example>\r\nRCPT TO:<{rcpt}>\r\nDATA\r\n{body}\r\n.\r\nQUIT\r\n"
    );
    c.write_all(script.as_bytes()).await.unwrap();
    let mut out = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), c.read_to_end(&mut out))
        .await
        .unwrap()
        .unwrap();
    String::from_utf8_lossy(&out).into_owned()
}

#[tokio::test]
async fn a_client_registers_triggers_dns_http_and_smtp_and_polls_them_back() {
    let e = env_with(|_| {}).await;
    let reg = e.register(&e.alice).await;
    let token = reg["token"].as_str().unwrap().to_string();
    assert_eq!(reg["host"], format!("{token}.{DOMAIN}"));
    assert_eq!(reg["domain"], DOMAIN);

    // DNS over UDP: the name resolves to the configured address, and the lookup is recorded.
    let reply = dns_udp(
        e.lookout.addrs.dns_udp.unwrap(),
        &format!("blind.{token}.{DOMAIN}"),
        TYPE_A,
    )
    .await;
    assert_eq!(&reply[reply.len() - 4..], &[192, 0, 2, 7]);
    let _ = dns_udp(
        e.lookout.addrs.dns_udp.unwrap(),
        &format!("{token}.{DOMAIN}"),
        TYPE_TXT,
    )
    .await;

    // DNS over TCP.
    let mut t = TcpStream::connect(e.lookout.addrs.dns_tcp.unwrap())
        .await
        .unwrap();
    let q = build_query(9, &format!("tcp.{token}.{DOMAIN}"), TYPE_A);
    t.write_all(&(q.len() as u16).to_be_bytes()).await.unwrap();
    t.write_all(&q).await.unwrap();
    let mut len = [0u8; 2];
    t.read_exact(&mut len).await.unwrap();
    let mut r = vec![0u8; usize::from(u16::from_be_bytes(len))];
    t.read_exact(&mut r).await.unwrap();
    assert_eq!(&r[0..2], &[0, 9]);

    // HTTP.
    assert_eq!(
        e.callback(
            &format!("{token}.{DOMAIN}:8080"),
            "/ssrf?a=b",
            b"payload".to_vec()
        )
        .await,
        200
    );

    // SMTP.
    let t = smtp_send(
        e.lookout.addrs.smtp.unwrap(),
        &format!("x@{token}.{DOMAIN}"),
        "Subject: xxe\r\n\r\nhi",
    )
    .await;
    assert!(t.contains("250 OK") && t.contains("221"), "{t}");

    let (status, p) = e.poll(&e.alice, &token, 0).await;
    assert_eq!(status, 200);
    let items = p["interactions"].as_array().unwrap();
    let kinds: Vec<_> = items.iter().map(|i| i["protocol"].as_str().unwrap()).collect();
    assert_eq!(kinds, ["dns", "dns", "dns", "http", "smtp"]);
    assert_eq!(items[0]["name"], format!("blind.{token}.{DOMAIN}"));
    assert_eq!(items[0]["qtype"], "A");
    assert_eq!(items[1]["qtype"], "TXT");
    assert_eq!(items[0]["remote"], "127.0.0.1");
    let http = &items[3];
    assert_eq!(http["method"], "POST");
    assert_eq!(http["target"], "/ssrf?a=b");
    assert_eq!(http["body"], "payload");
    assert_eq!(http["tls"], false);
    assert!(
        http["headers"]
            .as_array()
            .unwrap()
            .iter()
            .any(|h| h[0] == "x-probe" && h[1] == "1")
    );
    let mail = &items[4];
    assert_eq!(mail["mail_from"], "sender@victim.example");
    assert_eq!(mail["rcpt_to"][0], format!("x@{token}.{DOMAIN}"));
    assert!(mail["data"].as_str().unwrap().contains("Subject: xxe"));
    assert_eq!(p["dropped"], 0);

    // The cursor: only what is new comes back.
    let next = p["next"].as_u64().unwrap();
    assert_eq!(next, 5);
    let (_, p) = e.poll(&e.alice, &token, next).await;
    assert!(p["interactions"].as_array().unwrap().is_empty());
    e.callback(&format!("again.{token}.{DOMAIN}"), "/", vec![]).await;
    let (_, p) = e.poll(&e.alice, &token, next).await;
    assert_eq!(p["interactions"].as_array().unwrap().len(), 1);

    // Another client cannot see or delete the session; the owner can.
    assert_eq!(e.poll(&e.bob, &token, 0).await.0, 404);
    let del = |key: String| {
        let c = e.http.clone();
        let url = format!("{}/v1/sessions/{token}", e.api);
        async move {
            c.delete(url)
                .bearer_auth(key)
                .send()
                .await
                .unwrap()
                .status()
                .as_u16()
        }
    };
    assert_eq!(del(e.bob.clone()).await, 404);
    assert_eq!(del(e.alice.clone()).await, 204);
    assert_eq!(e.poll(&e.alice, &token, 0).await.0, 404);
    // After deletion the token records nothing any more.
    assert_eq!(e.callback(&format!("{token}.{DOMAIN}"), "/", vec![]).await, 404);
}

#[tokio::test]
async fn unrelated_traffic_is_not_recorded_and_the_zone_is_not_an_open_resolver() {
    let e = env_with(|_| {}).await;
    let token = e.register(&e.alice).await["token"].as_str().unwrap().to_string();
    // A guessed token, a name outside the zone, and the bare IP all record nothing.
    assert_eq!(
        e.callback(&format!("{}.{DOMAIN}", "a".repeat(24)), "/", vec![])
            .await,
        404
    );
    assert_eq!(e.callback("example.com", "/", vec![]).await, 404);
    assert_eq!(
        e.callback(&format!("{token}.{DOMAIN}.evil.com"), "/", vec![])
            .await,
        404
    );
    let r = dns_udp(e.lookout.addrs.dns_udp.unwrap(), "example.com", TYPE_A).await;
    assert_eq!(r[3] & 0x0F, 5, "REFUSED");
    let r = dns_udp(
        e.lookout.addrs.dns_udp.unwrap(),
        &format!("{token}.{DOMAIN}.evil.com"),
        TYPE_A,
    )
    .await;
    assert_eq!(r[3] & 0x0F, 5);
    let t = smtp_send(e.lookout.addrs.smtp.unwrap(), "a@example.com", "x").await;
    assert!(t.contains("550"), "{t}");
    assert!(
        e.poll(&e.alice, &token, 0).await.1["interactions"]
            .as_array()
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn the_api_needs_a_valid_key_and_locks_out_guessers() {
    let e = env_with(|c| {
        c.limits.auth_failure_burst = 3;
        c.limits.auth_failure_rate_per_sec = 0.01;
    })
    .await;
    let url = format!("{}/v1/sessions", e.api);
    let status = |key: Option<&str>| {
        let mut r = e.http.post(&url);
        if let Some(k) = key {
            r = r.bearer_auth(k);
        }
        async move { r.send().await.unwrap().status().as_u16() }
    };
    assert_eq!(status(None).await, 401);
    assert_eq!(status(Some("not-a-key")).await, 401);
    assert_eq!(
        status(Some(&hash_key(&e.alice))).await,
        401,
        "the hash is not the key"
    );
    // Three failures used the allowance: even the right key is refused from this address now.
    assert_eq!(status(Some(&e.alice)).await, 429);
    // The health check needs no key and is not affected.
    let h = e.http.get(format!("{}/healthz", e.api)).send().await.unwrap();
    assert_eq!(h.status(), 200);
}

#[tokio::test]
async fn limits_apply_to_callbacks_sessions_and_sizes() {
    let e = env_with(|c| {
        c.limits.callback_burst = 3;
        c.limits.callback_rate_per_sec = 0.01;
        c.limits.max_sessions_per_client = 2;
        c.limits.max_http_body_bytes = 10;
    })
    .await;
    let token = e.register(&e.alice).await["token"].as_str().unwrap().to_string();
    e.register(&e.alice).await;
    let r = e
        .http
        .post(format!("{}/v1/sessions", e.api))
        .bearer_auth(&e.alice)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 429, "third session for one client");
    e.register(&e.bob).await;

    let host = format!("{token}.{DOMAIN}");
    assert_eq!(e.callback(&host, "/", vec![b'x'; 5000]).await, 200);
    assert_eq!(e.callback(&host, "/", vec![]).await, 200);
    assert_eq!(e.callback(&host, "/", vec![]).await, 200);
    assert_eq!(e.callback(&host, "/", vec![]).await, 429, "per-source rate limit");
    let (_, p) = e.poll(&e.alice, &token, 0).await;
    let first = &p["interactions"][0];
    assert_eq!(first["body"].as_str().unwrap().len(), 10);
    assert_eq!(first["body_truncated"], true);
    assert_eq!(
        p["interactions"].as_array().unwrap().len(),
        3,
        "the limited one was not recorded"
    );
}

#[tokio::test]
async fn https_callbacks_are_recorded_too() {
    let dir = std::env::temp_dir().join(format!("lookout-tls-{}", bosun_lookout::token::new_token()));
    std::fs::create_dir_all(&dir).unwrap();
    let ck = rcgen::generate_simple_self_signed(vec![format!("*.{DOMAIN}")]).unwrap();
    let (cert, key) = (dir.join("cert.pem"), dir.join("key.pem"));
    std::fs::write(&cert, ck.cert.pem()).unwrap();
    std::fs::write(&key, ck.signing_key.serialize_pem()).unwrap();
    let (c2, k2) = (cert.clone(), key.clone());
    let e = env_with(move |c| {
        c.https_listen = Some("127.0.0.1:0".parse().unwrap());
        c.tls_cert = Some(c2);
        c.tls_key = Some(k2);
    })
    .await;
    let token = e.register(&e.alice).await["token"].as_str().unwrap().to_string();
    let addr = e.lookout.addrs.https.unwrap();
    let host = format!("{token}.{DOMAIN}");
    let client = reqwest::Client::builder()
        .add_root_certificate(reqwest::Certificate::from_pem(ck.cert.pem().as_bytes()).unwrap())
        .resolve(&host, addr)
        .build()
        .unwrap();
    let r = client
        .get(format!("https://{host}:{}/xxe.dtd", addr.port()))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    let (_, p) = e.poll(&e.alice, &token, 0).await;
    assert_eq!(p["interactions"][0]["protocol"], "http");
    assert_eq!(p["interactions"][0]["tls"], true);
    assert_eq!(p["interactions"][0]["target"], "/xxe.dtd");
    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn https_without_a_certificate_is_refused_at_start() {
    let (a, b) = (new_client_key(), new_client_key());
    let mut cfg = config(&a, &b);
    cfg.https_listen = Some("127.0.0.1:0".parse().unwrap());
    assert!(cfg.validate().is_err());
    cfg.tls_cert = Some("/nonexistent/cert.pem".into());
    cfg.tls_key = Some("/nonexistent/key.pem".into());
    assert!(start(&cfg).await.is_err());
}
