#![allow(clippy::unwrap_used)]
//! Active checks written in the YAML check language (WP-54): the `requests:` section runs against the testbed, only
//! on the target's own origin, only when asked for, and a request whose matchers do not hold finds nothing.

use std::sync::Arc;

use bosun_active::{CUSTOM_YAML, Control, Options, Report, Target, scan};
use bosun_http::Engine;
use bosun_proxy::budget::MemoryBudget;
use bosun_scope::{Gate, RuleSpec, Scope, ScopeSpec};

const CHECK: &str = r#"
version: 1
id: testbed-about
info:
  name: The about page lists the team
  severity: low
  description: A planted page.
  cwe: [200]
requests:
  - method: GET
    path: ["{{RootURL}}/about", "{{RootURL}}/nothing-here?x={{Port}}"]
    headers: { X-Probe: "bosun" }
    matchers:
      - { type: status, status: [200] }
      - { type: word, words: ["/about/team"] }
    matchers-condition: and
    extractors:
      - { type: regex, regex: ['href="([^"]+)"'], group: 1 }
"#;

fn engine(port: u16) -> Engine {
    let rule = RuleSpec {
        scheme: None,
        host: "127.0.0.1".into(),
        port: Some(port),
        path: None,
        allow_private: true,
    };
    let scope = Scope::compile(ScopeSpec {
        include: vec![rule],
        exclude: vec![],
    })
    .unwrap();
    Engine::new(Gate::new(scope), MemoryBudget::new(64 << 20))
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

fn options(yaml: &[&str], checks: &[&str]) -> Options {
    Options {
        checks: checks.iter().map(|c| (*c).to_string()).collect(),
        custom: yaml
            .iter()
            .map(|y| Arc::new(bosun_checks::lang::parse(y).unwrap()))
            .collect(),
        ..Options::default()
    }
}

async fn run(port: u16, opts: &Options, targets: &[Target]) -> Report {
    scan(&engine(port), opts, targets, Arc::new(()), &Control::new())
        .await
        .unwrap()
}

#[tokio::test]
async fn a_yaml_check_with_requests_runs_in_a_scan_and_reports_only_what_matched() {
    let tb = bosun_testbed::start("127.0.0.1:0", None).await.unwrap();
    let url = format!("http://127.0.0.1:{}/safe?id=1", tb.addr.port());
    let r = run(tb.addr.port(), &options(&[CHECK], &[CUSTOM_YAML]), &[target(url)]).await;
    assert_eq!(r.findings.len(), 1, "{:?}", r.findings);
    let f = &r.findings[0];
    assert_eq!(f.check, "custom-testbed-about");
    assert_eq!(f.point, "GET /about");
    assert_eq!(f.cwe, [200]);
    assert!(f.detail.contains("Extracted: "), "{}", f.detail);
    // Both requests went through the engine; the second one (a 404 page) did not match.
    let hits = tb.hits();
    assert!(hits.iter().any(|h| h == "GET /about"), "{hits:?}");
    assert!(
        hits.iter().any(|h| h.starts_with("GET /nothing-here?x=")),
        "{hits:?}"
    );
    assert_eq!(r.requests, 2);
}

#[tokio::test]
async fn yaml_checks_do_not_run_unless_named_and_need_something_to_run() {
    let tb = bosun_testbed::start("127.0.0.1:0", None).await.unwrap();
    let url = format!("http://127.0.0.1:{}/safe?id=1", tb.addr.port());
    // Supplied but not named: a default scan sends none of their requests.
    let r = run(tb.addr.port(), &options(&[CHECK], &[]), &[target(url.clone())]).await;
    assert!(r.findings.iter().all(|f| !f.check.starts_with("custom-")));
    assert!(!tb.hits().iter().any(|h| h == "GET /about"), "{:?}", tb.hits());
    // Named with nothing to run (a passive check does not count) is a refused option, not a silent no-op.
    let passive = "version: 1\nid: p\ninfo: {name: P, severity: info}\npassive:\n  matchers: [{type: word, words: [x]}]\n";
    let e = scan(
        &engine(tb.addr.port()),
        &options(&[passive], &[CUSTOM_YAML]),
        &[target(url)],
        Arc::new(()),
        &Control::new(),
    )
    .await;
    assert!(e.is_err());
}

#[tokio::test]
async fn a_yaml_check_cannot_reach_another_host_or_leave_the_scope() {
    let tb = bosun_testbed::start("127.0.0.1:0", None).await.unwrap();
    let outside = bosun_testbed::start("127.0.0.1:0", None).await.unwrap();
    // Text glued to the root URL is not a path: nothing is sent for it.
    let sneaky = format!(
        "version: 1\nid: sneaky\ninfo: {{name: S, severity: info}}\nrequests:\n  - path: ['{{{{RootURL}}}}@127.0.0.1:{p}/about', '{{{{RootURL}}}}.evil.test/']\n    matchers: [{{type: status, status: [200]}}]\n",
        p = outside.addr.port()
    );
    let opts = options(&[&sneaky], &[CUSTOM_YAML]);
    let url = format!("http://127.0.0.1:{}/safe", tb.addr.port());
    let r = run(tb.addr.port(), &opts, &[target(url)]).await;
    assert!(r.findings.is_empty(), "{:?}", r.findings);
    assert_eq!(r.requests, 0);
    assert!(outside.hits().is_empty() && tb.hits().is_empty());
    // A target outside the scope is refused by the gate before anything is sent, check or no check.
    let url = format!("http://127.0.0.1:{}/safe", outside.addr.port());
    let r = run(tb.addr.port(), &options(&[CHECK], &[CUSTOM_YAML]), &[target(url)]).await;
    assert!(outside.hits().is_empty(), "{:?}", outside.hits());
    assert!(r.findings.is_empty());
    assert_eq!(r.refused.len(), 1);
}
