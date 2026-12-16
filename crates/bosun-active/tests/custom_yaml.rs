#![allow(clippy::unwrap_used)]
//! Active checks written in the YAML check language (WP-54): the `requests:` section runs against the testbed, only
//! on the target's own origin, only when asked for, and a request whose matchers do not hold finds nothing.

use std::sync::Arc;

use bosun_active::{Control, Options, Report, Target, scan};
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
        fields: Default::default(),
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
    let r = run(
        tb.addr.port(),
        &options(&[CHECK], &["testbed-about"]),
        &[target(url)],
    )
    .await;
    assert_eq!(r.findings.len(), 1, "{:?}", r.findings);
    let f = &r.findings[0];
    assert_eq!(f.check, "testbed-about");
    assert_eq!(f.point, "yaml:testbed-about");
    assert_eq!(f.cwe, [200]);
    assert!(f.detail.contains("Extracted "), "{}", f.detail);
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
async fn yaml_checks_stay_quiet_when_other_checks_are_named_and_passive_ones_are_refused() {
    let tb = bosun_testbed::start("127.0.0.1:0", None).await.unwrap();
    let url = format!("http://127.0.0.1:{}/safe?id=1", tb.addr.port());
    // Supplied but other checks named: none of their requests is sent.
    let r = run(
        tb.addr.port(),
        &options(&[CHECK], &["active-sqli-error"]),
        &[target(url.clone())],
    )
    .await;
    assert!(r.findings.iter().all(|f| f.check != "testbed-about"));
    assert!(!tb.hits().iter().any(|h| h == "GET /about"), "{:?}", tb.hits());
    // Opt-in: with nothing named, the default checks run and the YAML ones do not.
    let r = run(tb.addr.port(), &options(&[CHECK], &[]), &[target(url.clone())]).await;
    assert!(r.findings.iter().all(|f| f.check != "testbed-about"));
    assert!(!tb.hits().iter().any(|h| h == "GET /about"), "{:?}", tb.hits());
    // Naming the group runs every enabled YAML check.
    let r = run(
        tb.addr.port(),
        &options(&[CHECK], &[bosun_active::CUSTOM_YAML]),
        &[target(url.clone())],
    )
    .await;
    assert!(
        r.findings.iter().any(|f| f.check == "testbed-about"),
        "{:?}",
        r.findings
    );
    // A passive check among the YAML checks is a refused option, not a silent no-op.
    let passive = "version: 1\nid: p\ninfo: {name: P, severity: info}\npassive:\n  matchers: [{type: word, words: [x]}]\n";
    let e = scan(
        &engine(tb.addr.port()),
        &options(&[passive], &[]),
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
    let opts = options(&[&sneaky], &["sneaky"]);
    let url = format!("http://127.0.0.1:{}/safe", tb.addr.port());
    let r = run(tb.addr.port(), &opts, &[target(url)]).await;
    assert!(r.findings.is_empty(), "{:?}", r.findings);
    assert_eq!(r.requests, 0);
    assert!(outside.hits().is_empty() && tb.hits().is_empty());
    // A target outside the scope is refused by the gate before anything is sent, check or no check.
    let url = format!("http://127.0.0.1:{}/safe", outside.addr.port());
    let r = run(
        tb.addr.port(),
        &options(&[CHECK], &["testbed-about"]),
        &[target(url)],
    )
    .await;
    assert!(outside.hits().is_empty(), "{:?}", outside.hits());
    assert!(r.findings.is_empty());
    assert!(!r.refused.is_empty());
}

const PER_POINT: &str = r#"
version: 1
id: reflects-marker
info: { name: A value is reflected unescaped, severity: low }
requests:
  - insertion-point: true
    payloads: ["zz<i>qq", "zz<b>qq"]
    matchers:
      - { type: word, words: ["zz<b>qq"] }
"#;

#[tokio::test]
async fn an_insertion_point_request_runs_once_per_point_and_finds_only_the_unescaped_one() {
    let tb = bosun_testbed::start("127.0.0.1:0", None).await.unwrap();
    let port = tb.addr.port();
    // `/search` reflects `q` as it is; `/greet` escapes `name`.
    let targets = [
        target(format!("http://127.0.0.1:{port}/search?q=a")),
        target(format!("http://127.0.0.1:{port}/greet?name=a")),
    ];
    let r = run(port, &options(&[PER_POINT], &["reflects-marker"]), &targets).await;
    assert_eq!(r.findings.len(), 1, "{:?}", r.findings);
    let f = &r.findings[0];
    assert_eq!(f.check, "reflects-marker");
    assert_eq!(f.point, "query:q");
    assert!(f.url.ends_with("/search"), "{}", f.url);
    // Opt-in like every YAML check: nothing named, nothing sent for it.
    let r = run(port, &options(&[PER_POINT], &[]), &targets).await;
    assert!(r.findings.iter().all(|f| f.check != "reflects-marker"));
}
