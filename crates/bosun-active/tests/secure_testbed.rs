#![allow(clippy::unwrap_used)]
//! The TLS and HTTP/2 testbed server: what later HTTP/2 checks are tried against.

use std::sync::Arc;

use bosun_http::h2::H2Request;
use bosun_http::{Engine, SendOptions};
use bosun_model::{Scheme, Target};
use bosun_proxy::budget::MemoryBudget;
use bosun_scope::{Gate, RuleSpec, Scope, ScopeSpec};

fn engine(port: u16) -> Engine {
    let scope = Scope::compile(ScopeSpec {
        include: vec![RuleSpec {
            scheme: None,
            host: "127.0.0.1".into(),
            port: Some(port),
            path: None,
            allow_private: true,
        }],
        exclude: vec![],
    })
    .unwrap();
    Engine::new(Gate::new(scope), MemoryBudget::new(64 << 20))
}

fn opts() -> SendOptions {
    SendOptions {
        verify_tls: false,
        ..SendOptions::default()
    }
}

#[tokio::test]
async fn it_answers_http2_requests_sent_together_and_http1_on_the_same_port() {
    let tb = bosun_testbed::start_secure().await.unwrap();
    let port = tb.addr.port();
    let e = engine(port);
    let t = Target::new(Scheme::Https, "127.0.0.1", port);
    let auth = format!("127.0.0.1:{port}");

    // Three requests in one go on one connection; the slow one (150 ms) does not hold up the others.
    let reqs = [
        H2Request::new("GET", "https", &auth, "/search?q=boat", &[]),
        H2Request::new(
            "POST",
            "https",
            &auth,
            "/redeem",
            &[("content-type", "text/plain")],
        ),
        H2Request::new("GET", "https", &auth, "/nothing-here", &[]),
    ];
    let mut reqs = reqs.to_vec();
    reqs[1].body = b"code=a".to_vec();
    let out = e.send_h2_batch(&t, &reqs, &opts()).await.unwrap();
    assert_eq!(
        out.iter().map(|x| x.status).collect::<Vec<_>>(),
        [Some(200), Some(200), Some(404)]
    );
    assert_eq!(out[0].tls.as_ref().unwrap().alpn.as_deref(), Some("h2"));
    assert!(String::from_utf8_lossy(&out[1].response).contains("voucher redeemed"));
    // The second use of the voucher, after the window, is refused.
    tokio::time::sleep(std::time::Duration::from_millis(250)).await;
    let again = e.send_h2_batch(&t, &reqs[1..2], &opts()).await.unwrap();
    assert_eq!(again[0].status, Some(409));

    // A client that does not ask for h2 gets HTTP/1.1 from the same port.
    let raw = format!("GET /search?q=boat HTTP/1.1\r\nHost: {auth}\r\nConnection: close\r\n\r\n");
    let ex = e.send(&t, raw.as_bytes(), &opts()).await.unwrap();
    assert_eq!(ex.status, Some(200));
    assert!(tb.hits().iter().any(|h| h == "GET /search?q=boat"));
}

#[tokio::test]
async fn the_race_check_sends_its_copies_in_one_http2_write_and_the_atomic_twin_is_quiet() {
    use bosun_active::{Control, Options, Strength, Target as Scan, scan};
    let tb = bosun_testbed::start_secure().await.unwrap();
    let base = format!("https://127.0.0.1:{}", tb.addr.port());
    let post = |p: &str| Scan {
        method: Some("POST".into()),
        url: format!("{base}{p}"),
        headers: vec![],
        body: Some("code=a1".into()),
        content_type: Some("application/x-www-form-urlencoded".into()),
        fields: Default::default(),
    };
    let opts = Options {
        checks: vec!["active-race-condition".into()],
        strength: Strength::Medium,
        verify_tls: false,
        ..Options::default()
    };
    let r = scan(
        &engine(tb.addr.port()),
        &opts,
        &[post("/redeem"), post("/redeem-safe")],
        Arc::new(()),
        &Control::new(),
    )
    .await
    .unwrap();
    assert_eq!(r.findings.len(), 1, "{:?}", r.findings);
    let f = &r.findings[0];
    assert!(f.url.ends_with("/redeem"), "{}", f.url);
    assert!(f.payload.contains("single HTTP/2 write"), "{}", f.payload);
    // 12 copies and the one after for /redeem; the atomic twin has one winner, so no request after the burst.
    assert_eq!(r.requests, 25);
}

async fn downgrade(
    mode: bosun_testbed::Downgrade,
    strength: bosun_active::Strength,
) -> Vec<bosun_active::Finding> {
    use bosun_active::{Control, Options, Target as Scan, scan};
    let tb = bosun_testbed::start_secure_with(mode).await.unwrap();
    let t = Scan {
        method: None,
        url: format!("https://127.0.0.1:{}/", tb.addr.port()),
        headers: vec![],
        body: None,
        content_type: None,
        fields: Default::default(),
    };
    let opts = Options {
        checks: vec!["active-request-smuggling".into()],
        strength,
        verify_tls: false,
        timeout_secs: 10,
        ..Options::default()
    };
    scan(
        &engine(tb.addr.port()),
        &opts,
        &[t],
        Arc::new(()),
        &Control::new(),
    )
    .await
    .unwrap()
    .findings
}

#[tokio::test]
async fn http2_downgrade_smuggling_is_found_by_timing_and_a_server_that_does_not_downgrade_is_quiet() {
    use bosun_active::Strength;
    use bosun_testbed::Downgrade;
    let f = downgrade(Downgrade::Te, Strength::Medium).await;
    assert_eq!(f.len(), 1, "{f:?}");
    assert!(f[0].detail.contains("H2.TE"), "{}", f[0].detail);
    assert_eq!(f[0].cwe, vec![444]);
    // H2.CL leaves the back end waiting for bytes, so it is tried at high strength only.
    assert!(downgrade(Downgrade::Cl, Strength::Medium).await.is_empty());
    let f = downgrade(Downgrade::Cl, Strength::High).await;
    assert_eq!(f.len(), 1, "{f:?}");
    assert!(f[0].detail.contains("H2.CL"), "{}", f[0].detail);
    assert!(downgrade(Downgrade::None, Strength::High).await.is_empty());
}
