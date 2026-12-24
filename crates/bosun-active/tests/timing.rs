#![allow(clippy::unwrap_used)]
//! The response-time hint: found where the time follows the input, quiet on noise, and never a finding.

use std::sync::Arc;

use bosun_active::{Confidence, Control, Options, Report, Severity, Strength, Target, scan};
use bosun_http::Engine;
use bosun_proxy::budget::MemoryBudget;
use bosun_scope::{Gate, RuleSpec, Scope, ScopeSpec};

async fn run(checks: &[&str], paths: &[&str]) -> Report {
    let tb = bosun_testbed::start("127.0.0.1:0", None).await.unwrap();
    let port = tb.addr.port();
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
    let engine = Engine::new(Gate::new(scope), MemoryBudget::new(64 << 20));
    let targets: Vec<Target> = paths
        .iter()
        .map(|p| Target {
            method: None,
            url: format!("http://127.0.0.1:{port}{p}"),
            headers: vec![],
            body: None,
            content_type: None,
            fields: Default::default(),
        })
        .collect();
    let opts = Options {
        checks: checks.iter().map(|c| (*c).to_string()).collect(),
        strength: Strength::Medium,
        concurrency: 1,
        ..Options::default()
    };
    scan(&engine, &opts, &targets, Arc::new(()), &Control::new())
        .await
        .unwrap()
}

fn hints(r: &Report) -> Vec<(String, String)> {
    r.findings
        .iter()
        .filter(|f| f.check == "active-timing-hint")
        .map(|f| (f.url.rsplit('/').next().unwrap().to_string(), f.point.clone()))
        .collect()
}

#[tokio::test]
async fn a_point_that_takes_longer_with_a_quote_is_hinted_and_noise_and_a_steady_page_are_not() {
    let r = run(&[], &["/quote-slow?id=1", "/jitter?id=1", "/safe?id=1"]).await;
    assert_eq!(
        hints(&r),
        vec![("quote-slow".to_string(), "query:id".to_string())],
        "{:#?}",
        r.findings
    );
}

#[tokio::test]
async fn a_hint_is_never_a_finding() {
    let r = run(&[], &["/quote-slow?id=1"]).await;
    let h: Vec<_> = r
        .findings
        .iter()
        .filter(|f| f.check == "active-timing-hint")
        .collect();
    assert!(!h.is_empty());
    for f in h {
        assert_eq!(f.severity, Severity::Info);
        assert_eq!(f.confidence, Confidence::Tentative);
        assert!(f.cwe.is_empty());
    }
    // And it did not change what the other checks said about the point.
    assert!(
        r.findings.iter().all(|f| f.check == "active-timing-hint"),
        "{:#?}",
        r.findings
    );
}

#[tokio::test]
async fn a_scan_that_names_other_checks_does_not_time_anything() {
    let r = run(&["active-sqli-error"], &["/quote-slow?id=1"]).await;
    assert!(hints(&r).is_empty());
}
