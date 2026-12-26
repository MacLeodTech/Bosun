#![allow(clippy::unwrap_used)]
//! WP-59: the blind SSRF is found through a real local Lookout, and the safe twin is not.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bosun_active::{
    CMDI_OAST, Control, DNS_REBINDING_OAST, JWT_JKU_OAST, OastOptions, Options, SQLI_OAST, SSRF_OAST,
    Strength, Target, XSS_BLIND, XXE_OAST, scan,
};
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
        smtp_listen: Some(lo),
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
        fields: Default::default(),
    }
}

/// Scan `paths` of a testbed whose `/fetch` goes to the Lookout; the findings as `(check, path, point)`.
async fn run(
    paths: &[&str],
    strength: Strength,
    wait: Duration,
) -> (Vec<(String, String, String)>, bosun_active::Report) {
    let targets: Vec<(String, Option<(String, String)>)> =
        paths.iter().map(|p| ((*p).to_string(), None)).collect();
    run_checks(&targets, &[SSRF_OAST], strength, wait).await
}

/// [`run`] for chosen checks and targets that may carry a body: `(path, Some((content type, body)))`.
async fn run_checks(
    paths: &[(String, Option<(String, String)>)],
    checks: &[&str],
    strength: Strength,
    wait: Duration,
) -> (Vec<(String, String, String)>, bosun_active::Report) {
    run_custom(paths, checks, strength, wait, Vec::new()).await
}

/// [`run_checks`] with YAML checks (WP-54) that the scan may run too.
async fn run_custom(
    paths: &[(String, Option<(String, String)>)],
    checks: &[&str],
    strength: Strength,
    wait: Duration,
    custom: Vec<Arc<bosun_checks::Compiled>>,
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
    let targets: Vec<Target> = paths
        .iter()
        .map(|(p, body)| {
            let mut t = target(format!("{base}{p}"));
            if p.starts_with("/api/jwt") {
                // A token the application will read the header of (its signature is not valid for anybody).
                t.headers.push((
                    "Authorization".into(),
                    format!("Bearer {}", bosun_testbed::RS256_TOKEN),
                ));
            }
            if let Some((ct, b)) = body {
                t.method = Some("POST".into());
                t.content_type = Some(ct.clone());
                t.body = Some(b.clone());
            }
            t
        })
        .collect();
    let opts = Options {
        checks: checks.iter().map(|c| (*c).into()).collect(),
        strength,
        // One at a time: the rebinding check measures a host once, for whichever page reaches it first, so with
        // several in flight the twin could take the measurement and the planted page would never be looked at.
        concurrency: 1,
        oast: Some(OastOptions {
            client: Arc::new(client),
            wait,
        }),
        custom,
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

fn get(p: &str) -> (String, Option<(String, String)>) {
    (p.to_string(), None)
}

fn post(p: &str, ct: &str, body: &str) -> (String, Option<(String, String)>) {
    (p.to_string(), Some((ct.to_string(), body.to_string())))
}

/// Findings for one check on a planted target and its twin: only the planted one may report.
async fn planted(
    check: &str,
    planted: (String, Option<(String, String)>),
    twin: (String, Option<(String, String)>),
) -> bosun_active::Report {
    let (got, r) = run_checks(
        &[planted.clone(), twin],
        &[check],
        Strength::Medium,
        Duration::from_secs(5),
    )
    .await;
    let path = planted.0.split('?').next().unwrap().to_string();
    assert!(!got.is_empty(), "{:?}", r.findings);
    assert!(
        got.iter().all(|(c, p, _)| c == check && *p == path),
        "only {path} may report: {got:?}"
    );
    assert_eq!(r.oast_error, None);
    r
}

#[tokio::test]
async fn blind_command_injection_is_found_and_the_twin_is_quiet() {
    let r = planted(
        CMDI_OAST,
        get("/blind-cmd?addr=127.0.0.1"),
        get("/blind-cmd-safe?addr=127.0.0.1"),
    )
    .await;
    assert_eq!(r.findings[0].confidence, bosun_active::Confidence::Certain);
    assert_eq!(r.findings[0].cwe, vec![78]);
}

#[tokio::test]
async fn blind_sql_injection_is_found_and_the_twin_is_quiet() {
    let r = planted(SQLI_OAST, get("/blind-sql?id=1"), get("/blind-sql-safe?id=1")).await;
    assert_eq!(r.findings[0].confidence, bosun_active::Confidence::Certain);
    assert_eq!(r.findings[0].cwe, vec![89]);
}

#[tokio::test]
async fn blind_xxe_is_found_and_the_twin_is_quiet() {
    let xml = "<order><item>boat</item></order>";
    let r = planted(
        XXE_OAST,
        post("/blind-xml", "application/xml", xml),
        post("/blind-xml-safe", "application/xml", xml),
    )
    .await;
    assert_eq!(r.findings[0].confidence, bosun_active::Confidence::Certain);
    assert_eq!(r.findings[0].cwe, vec![611]);
}

/// The wider blind XXE variants (WP-55), each against its own planted target and a safe twin.
#[tokio::test]
async fn wider_blind_xxe_variants_are_found_each_on_its_own_target_and_the_twins_are_quiet() {
    let xml = (
        "application/xml".to_string(),
        "<order><item>boat</item></order>".to_string(),
    );
    let json = ("application/json".to_string(), "{\"a\":1}".to_string());
    let targets: Vec<(String, Option<(String, String)>)> = vec![
        ("/blind-xml-xinclude".into(), Some(xml.clone())),
        ("/blind-xml-xinclude-safe".into(), Some(xml.clone())),
        ("/blind-xml-dtd".into(), Some(xml.clone())),
        ("/blind-xml-dtd-safe".into(), Some(xml)),
        ("/api/convert-blind".into(), Some(json.clone())),
        ("/api/convert-blind-safe".into(), Some(json)),
    ];
    let (got, r) = run_checks(&targets, &[XXE_OAST], Strength::Medium, Duration::from_secs(5)).await;
    let want: Vec<(String, String, String)> = [
        ("/api/convert-blind", "xxe:oast-content-type-switch"),
        ("/blind-xml-dtd", "xxe:oast-external-dtd"),
        ("/blind-xml-xinclude", "xxe:oast-xinclude"),
    ]
    .iter()
    .map(|(p, pt)| (XXE_OAST.to_string(), (*p).to_string(), (*pt).to_string()))
    .collect();
    assert_eq!(got, want, "{:?}", r.findings);
    assert!(r.findings.iter().all(|f| f.cwe == vec![611]));
}

#[tokio::test]
async fn low_strength_blind_xxe_sends_only_the_entity_form() {
    let xml = (
        "application/xml".to_string(),
        "<order><item>boat</item></order>".to_string(),
    );
    let targets = vec![
        ("/blind-xml-xinclude".to_string(), Some(xml.clone())),
        ("/blind-xml-dtd".to_string(), Some(xml)),
    ];
    let (got, _) = run_checks(&targets, &[XXE_OAST], Strength::Low, Duration::from_secs(1)).await;
    assert!(got.is_empty(), "{got:?}");
}

#[tokio::test]
async fn blind_xss_is_found_when_named_and_only_firm() {
    let form = "application/x-www-form-urlencoded";
    let r = planted(
        XSS_BLIND,
        post("/blind-note", form, "text=hi"),
        post("/blind-note-safe", form, "text=hi"),
    )
    .await;
    // A fetched script source proves that something rendered the markup, not that it ran.
    assert_eq!(r.findings[0].confidence, bosun_active::Confidence::Firm);
    assert_eq!(r.findings[0].cwe, vec![79]);
}

#[tokio::test]
async fn blind_xss_saves_data_so_it_is_off_unless_named() {
    assert!(bosun_active::is_destructive(XSS_BLIND));
    assert!(!bosun_active::is_destructive(CMDI_OAST));
}

#[tokio::test]
async fn every_out_of_band_check_needs_a_session() {
    for c in [
        SSRF_OAST,
        CMDI_OAST,
        SQLI_OAST,
        XXE_OAST,
        JWT_JKU_OAST,
        DNS_REBINDING_OAST,
        XSS_BLIND,
    ] {
        let opts = Options {
            checks: vec![c.into()],
            ..Options::default()
        };
        assert!(opts.validate().is_err(), "{c}");
    }
}

#[tokio::test]
async fn jwt_jku_header_is_fetched_by_the_planted_target_and_not_by_the_twin() {
    let r = planted(
        JWT_JKU_OAST,
        ("/api/jwt-jku".into(), None),
        ("/api/jwt-jku-safe".into(), None),
    )
    .await;
    assert_eq!(r.findings[0].confidence, bosun_active::Confidence::Certain);
    assert_eq!(r.findings[0].cwe, vec![918]);
}

#[tokio::test]
async fn a_server_that_answers_for_any_host_is_open_to_rebinding_and_the_host_checking_twin_is_quiet() {
    let r = planted(
        DNS_REBINDING_OAST,
        get("/internal/console"),
        get("/internal/console-safe"),
    )
    .await;
    assert_eq!(r.findings.len(), 1, "{:?}", r.findings);
    let f = &r.findings[0];
    // In-band evidence only: the same page under names the server cannot know. Never certain, never high.
    assert_eq!(f.confidence, bosun_active::Confidence::Firm);
    assert_eq!(f.severity, bosun_active::Severity::Low);
    assert_eq!(f.cwe, vec![346]);
    assert!(f.payload.starts_with("Host: bsn"), "{}", f.payload);
    // The port of the target stays on the Host, as a rebinding page's would.
    let port = f.url.rsplit_once(':').unwrap().1.split('/').next().unwrap();
    assert!(f.payload.ends_with(&format!(":{port}")), "{}", f.payload);
}

#[tokio::test]
async fn rebinding_is_not_reported_for_pages_too_short_to_compare_or_missing() {
    // `/about/team` is shorter than the 64 bytes needed to compare; `/nothing-here` is a 404.
    let (got, r) = run_checks(
        &[get("/about/team"), get("/nothing-here")],
        &[DNS_REBINDING_OAST],
        Strength::Medium,
        Duration::from_secs(2),
    )
    .await;
    assert!(got.is_empty(), "{:?}", r.findings);
}

#[test]
fn the_rebinding_check_is_an_out_of_band_check_and_not_destructive() {
    assert!(bosun_active::is_oast_check(DNS_REBINDING_OAST));
    assert!(!bosun_active::is_destructive(DNS_REBINDING_OAST));
}

fn yaml(text: &str) -> Arc<bosun_checks::Compiled> {
    Arc::new(bosun_checks::lang::parse(text).unwrap())
}

fn blind_check(id: &str, path: &str, protocol: &str) -> Arc<bosun_checks::Compiled> {
    yaml(&format!(
        "version: 1\nid: {id}\ninfo: {{name: Blind fetch, severity: high, confidence: certain, cwe: [918]}}\n\
         requests:\n  - method: GET\n    path: ['{{{{BaseURL}}}}{path}?url=http://{{{{interactsh-url}}}}/']\n    \
         matchers:\n      - {{type: word, part: interactsh_protocol, words: [{protocol}]}}\n"
    ))
}

#[tokio::test]
async fn a_yaml_check_with_an_interactsh_url_is_proven_by_the_testbed_callback_and_its_twin_is_quiet() {
    let custom = vec![
        blind_check("yaml-blind-fetch", "/fetch", "http"),
        blind_check("yaml-blind-fetch-safe", "/fetch-safe", "http"),
    ];
    let (got, r) = run_custom(
        &[("/".into(), None)],
        &[bosun_active::CUSTOM_YAML],
        Strength::Low,
        Duration::from_secs(5),
        custom,
    )
    .await;
    let yaml_found: Vec<_> = got.iter().filter(|g| g.0.starts_with("yaml-")).collect();
    assert_eq!(
        yaml_found,
        vec![&(
            "yaml-blind-fetch".to_string(),
            "/fetch".to_string(),
            "yaml:yaml-blind-fetch".to_string()
        )],
        "{:?}",
        r.findings
    );
    let f = r.findings.iter().find(|f| f.check == "yaml-blind-fetch").unwrap();
    assert_eq!(f.severity, bosun_active::Severity::High);
    assert_eq!(f.confidence, bosun_active::Confidence::Certain);
    assert!(
        f.payload.starts_with("GET /fetch?url=http") && f.payload.contains("bsn"),
        "{}",
        f.payload
    );
}

#[tokio::test]
async fn a_plain_yaml_check_runs_without_oast_and_one_that_needs_a_callback_does_not() {
    let plain = yaml(
        "version: 1\nid: yaml-about\ninfo: {name: About page, severity: info}\nrequests:\n  - path: ['{{BaseURL}}/about']\n    matchers: [{type: word, words: ['the crew'], part: body}, {type: status, status: [200]}]\n    matchers-condition: or\n",
    );
    let hooked = yaml(
        "version: 1\nid: yaml-hooked\ninfo: {name: Hooked, severity: info}\nrequests:\n  - path: ['{{BaseURL}}/about']\n    headers: {X-Probe: '{{interactsh-url}}'}\n    matchers: [{type: status, status: [200]}]\n",
    );
    let tb = bosun_testbed::start("127.0.0.1:0", None).await.unwrap();
    let engine = Engine::new(gate(&[tb.addr.port()]), MemoryBudget::new(64 << 20));
    let t = target(format!("http://127.0.0.1:{}/", tb.addr.port()));
    let opts = Options {
        custom: vec![plain, hooked],
        checks: vec![bosun_active::CUSTOM_YAML.into()],
        ..Options::default()
    };
    let r = scan(
        &engine,
        &opts,
        std::slice::from_ref(&t),
        Arc::new(()),
        &Control::new(),
    )
    .await
    .unwrap();
    let ids: Vec<&str> = r
        .findings
        .iter()
        .map(|f| f.check.as_str())
        .filter(|c| c.starts_with("yaml-"))
        .collect();
    assert_eq!(ids, vec!["yaml-about"], "{:?}", r.findings);
    // Naming the one that needs a callback, with no OAST session, is refused up front.
    let named = Options {
        checks: vec!["yaml-hooked".into()],
        ..opts
    };
    assert!(named.validate().is_err());
}

#[tokio::test]
async fn a_yaml_request_that_could_leave_the_origin_is_not_sent() {
    // `{{BaseURL}}` followed by a host-looking suffix would change the authority.
    let c = yaml(
        "version: 1\nid: yaml-escape\ninfo: {name: x, severity: low}\nrequests:\n  - path: ['{{BaseURL}}.evil.test/']\n    matchers: [{type: status, status: [200]}]\n",
    );
    let (got, r) = run_custom(
        &[("/".into(), None)],
        &["active-custom-yaml"],
        Strength::Low,
        Duration::from_secs(1),
        vec![c],
    )
    .await;
    assert!(got.iter().all(|g| g.0 != "yaml-escape"), "{got:?}");
    assert!(r.requests < 10);
}

/// A mail form that only ever answers "Sent": the extra recipient arriving at the callback server is the proof.
#[tokio::test]
async fn a_mail_header_injection_is_proven_by_the_message_arriving() {
    let env = lookout().await;
    let (api, smtp) = (env.lookout.addrs.api.unwrap(), env.lookout.addrs.smtp.unwrap());
    let tb = bosun_testbed::start_with_mail("127.0.0.1:0", smtp).await.unwrap();
    let gate = gate(&[tb.addr.port(), api.port()]);
    let client = Oast::connect(&gate, OastConfig::new(format!("http://{api}"), env.key.clone()))
        .await
        .unwrap();
    let engine = Engine::new(gate, MemoryBudget::new(64 << 20));
    let base = format!("http://127.0.0.1:{}", tb.addr.port());
    let targets: Vec<Target> = [
        "/mail-blind?email=a@shop.test",
        "/mail-blind-safe?email=a@shop.test",
    ]
    .iter()
    .map(|p| target(format!("{base}{p}")))
    .collect();
    let opts = Options {
        checks: vec!["active-mail-injection".into()],
        oast: Some(OastOptions {
            client: Arc::new(client),
            wait: Duration::from_secs(5),
        }),
        ..Options::default()
    };
    let r = scan(&engine, &opts, &targets, Arc::new(()), &Control::new())
        .await
        .unwrap();
    let got: Vec<(&str, &str, bosun_active::Confidence)> = r
        .findings
        .iter()
        .map(|f| (f.url.strip_prefix(&base).unwrap(), f.point.as_str(), f.confidence))
        .collect();
    assert_eq!(
        got,
        vec![("/mail-blind", "query:email", bosun_active::Confidence::Certain)]
    );
}
