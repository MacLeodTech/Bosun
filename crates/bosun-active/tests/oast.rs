#![allow(clippy::unwrap_used)]
//! WP-59: the blind SSRF is found through a real local Lookout, and the safe twin is not.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bosun_active::{Control, OastOptions, Options, SSRF_OAST, Strength, Target, scan};
use bosun_http::Engine;
use bosun_lookout::config::{ClientCfg, Config};
use bosun_lookout::token::{hash_key, new_client_key};
use bosun_oast::{Oast, OastConfig};
use bosun_proxy::budget::MemoryBudget;
use bosun_scope::{Gate, RuleSpec, Scope, ScopeSpec};

fn rule(port: u16) -> RuleSpec {
    RuleSpec {
        scheme: None,
        host: "127.0.0.1".into(),
        port: Some(port),
        path: None,
        allow_private: true,
    }
}

fn gate(ports: &[u16]) -> Gate {
    let scope = Scope::compile(ScopeSpec {
        include: ports.iter().map(|p| rule(*p)).collect(),
        exclude: vec![],
    })
    .unwrap();
    Gate::new(scope)
}

struct Env {
    lookout: bosun_lookout::Lookout,
    key: String,
}

async fn lookout() -> Env {
    let key = new_client_key();
    let lo: SocketAddr = "127.0.0.1:0".parse().unwrap();
    let mut cfg = Config {
        domain: "oast.test".into(),
        public_ipv4: Some("192.0.2.7".parse().unwrap()),
        dns_listen: None,
        smtp_listen: None,
        http_listen: Some(lo),
        api_listen: lo,
        clients: vec![ClientCfg {
            name: "scanner".into(),
            key_sha256: hash_key(&key),
        }],
        ..Config::default()
    };
    cfg.validate().unwrap();
    Env {
        lookout: bosun_lookout::start(&cfg).await.unwrap(),
        key,
    }
}

fn target(url: String) -> Target {
    Target {
        method: None,
        url,
        headers: vec![],
        body: None,
        content_type: None,
    }
}

/// Scan `paths` of a testbed whose `/fetch` goes to the Lookout; the findings as `(check, path, point)`.
async fn run(
    paths: &[&str],
    strength: Strength,
    wait: Duration,
) -> (Vec<(String, String, String)>, bosun_active::Report) {
    let env = lookout().await;
    let http = env.lookout.addrs.http.unwrap();
    let api = env.lookout.addrs.api.unwrap();
    let tb = bosun_testbed::start_with_fetch("127.0.0.1:0", None, Some(http))
        .await
        .unwrap();
    let gate = gate(&[tb.addr.port(), api.port()]);
    let client = Oast::connect(&gate, OastConfig::new(format!("http://{api}"), env.key.clone()))
        .await
        .unwrap();
    let engine = Engine::new(gate, MemoryBudget::new(64 << 20));
    let base = format!("http://127.0.0.1:{}", tb.addr.port());
    let targets: Vec<Target> = paths.iter().map(|p| target(format!("{base}{p}"))).collect();
    let opts = Options {
        checks: vec![SSRF_OAST.into()],
        strength,
        oast: Some(OastOptions {
            client: Arc::new(client),
            wait,
        }),
        ..Options::default()
    };
    let r = scan(&engine, &opts, &targets, Arc::new(()), &Control::new())
        .await
        .unwrap();
    let mut got: Vec<_> = r
        .findings
        .iter()
        .map(|f| {
            (
                f.check.clone(),
                f.url.strip_prefix(&base).unwrap().to_string(),
                f.point.clone(),
            )
        })
        .collect();
    got.sort();
    (got, r)
}

#[tokio::test]
async fn blind_ssrf_is_found_through_lookout_and_the_twin_is_quiet() {
    let (got, r) = run(
        &[
            "/fetch?url=http://example.com/",
            "/fetch-safe?url=http://example.com/",
        ],
        Strength::Low,
        Duration::from_secs(5),
    )
    .await;
    assert_eq!(
        got,
        vec![(
            SSRF_OAST.to_string(),
            "/fetch".to_string(),
            "query:url".to_string()
        )],
        "{:?}",
        r.findings
    );
    let f = &r.findings[0];
    assert_eq!(f.confidence, bosun_active::Confidence::Certain);
    assert!(f.payload.starts_with("http://bsn"), "{}", f.payload);
    assert_eq!(r.oast_error, None);
}

#[tokio::test]
async fn nothing_is_reported_when_nothing_calls_back() {
    // The testbed fetches nothing here: a wait of a second finds nothing and says nothing.
    let env = lookout().await;
    let api = env.lookout.addrs.api.unwrap();
    let tb = bosun_testbed::start("127.0.0.1:0", None).await.unwrap();
    let gate = gate(&[tb.addr.port(), api.port()]);
    let client = Oast::connect(&gate, OastConfig::new(format!("http://{api}"), env.key.clone()))
        .await
        .unwrap();
    let engine = Engine::new(gate, MemoryBudget::new(64 << 20));
    let opts = Options {
        checks: vec![SSRF_OAST.into()],
        oast: Some(OastOptions {
            client: Arc::new(client),
            wait: Duration::from_secs(1),
        }),
        ..Options::default()
    };
    let t = [target(format!(
        "http://127.0.0.1:{}/fetch?url=http://example.com/",
        tb.addr.port()
    ))];
    let r = scan(&engine, &opts, &t, Arc::new(()), &Control::new())
        .await
        .unwrap();
    assert!(r.findings.is_empty(), "{:?}", r.findings);
}

#[tokio::test]
async fn the_check_needs_an_oast_session() {
    let opts = Options {
        checks: vec![SSRF_OAST.into()],
        ..Options::default()
    };
    assert!(opts.validate().is_err());
    // And a default scan without a session does not run it.
    assert!(Options::default().validate().is_ok());
}

#[tokio::test]
async fn an_oast_server_outside_the_scope_is_refused() {
    let env = lookout().await;
    let api = env.lookout.addrs.api.unwrap();
    let e = Oast::connect(
        &gate(&[1]),
        OastConfig::new(format!("http://{api}"), env.key.clone()),
    )
    .await
    .unwrap_err();
    assert!(matches!(e, bosun_oast::OastError::Refused(_)), "{e}");
}
