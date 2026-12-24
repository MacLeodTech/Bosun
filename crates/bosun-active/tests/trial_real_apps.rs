#![allow(clippy::unwrap_used, clippy::print_stdout)]
//! WP-83 trial: the SQL injection fingerprint check against real applications (DVWA and OWASP Juice Shop), for false
//! positives and the extra requests it costs. Not part of `cargo test`: it needs the local containers of
//! `bench/compose.yaml` (profiles `dvwa` and `juice-shop`), a set-up DVWA at security level low and a signed-in cookie.
//!
//! ```text
//! BOSUN_TRIAL_DVWA_COOKIE='PHPSESSID=...; security=low' \
//!   cargo test -p bosun-active --test trial_real_apps -- --ignored --nocapture
//! ```
//!
//! Only `127.0.0.1` is in scope and only the two published ports are targeted. The scans use the fingerprint check's
//! own limits (proof only); nothing else about it is relaxed.

use std::sync::Arc;

use bosun_active::{Control, Options, Report, SQLI_FINGERPRINT, Strength, Target, scan};
use bosun_http::Engine;
use bosun_proxy::budget::MemoryBudget;
use bosun_scope::{Gate, RuleSpec, Scope, ScopeSpec};

const DVWA: u16 = 14280;
const JUICE: u16 = 13000;

fn engine() -> Engine {
    let rule = |port| RuleSpec {
        scheme: None,
        host: "127.0.0.1".into(),
        port: Some(port),
        path: None,
        allow_private: true,
    };
    let scope = Scope::compile(ScopeSpec {
        include: vec![rule(DVWA), rule(JUICE)],
        exclude: vec![],
    })
    .unwrap();
    Engine::new(Gate::new(scope), MemoryBudget::new(64 << 20))
}

fn target(method: Option<&str>, url: String, headers: Vec<(String, String)>, body: Option<&str>) -> Target {
    Target {
        method: method.map(Into::into),
        url,
        headers,
        body: body.map(Into::into),
        content_type: body.map(|_| "application/json".into()),
        fields: Default::default(),
    }
}

/// `(target, truly injectable)`: DVWA's `sqli`, `sqli_blind` and `brute` pages are SQL injectable at level low; Juice
/// Shop's product search and its login are. Everything else listed is not.
fn targets() -> Vec<(Target, bool)> {
    let cookie = std::env::var("BOSUN_TRIAL_DVWA_COOKIE").expect("BOSUN_TRIAL_DVWA_COOKIE");
    let d = |p: &str, vuln: bool| {
        (
            target(
                None,
                format!("http://127.0.0.1:{DVWA}{p}"),
                vec![("Cookie".into(), cookie.clone())],
                None,
            ),
            vuln,
        )
    };
    let j = |p: &str, vuln: bool| {
        (
            target(None, format!("http://127.0.0.1:{JUICE}{p}"), vec![], None),
            vuln,
        )
    };
    vec![
        d("/vulnerabilities/sqli/?id=1&Submit=Submit", true),
        d("/vulnerabilities/sqli_blind/?id=1&Submit=Submit", true),
        d(
            "/vulnerabilities/brute/?username=admin&password=x&Login=Login",
            true,
        ),
        d("/vulnerabilities/xss_r/?name=bosun", false),
        d("/vulnerabilities/fi/?page=include.php", false),
        d("/vulnerabilities/weak_id/", false),
        d("/vulnerabilities/javascript/", false),
        d("/instructions.php?doc=readme", false),
        j("/rest/products/search?q=apple", true),
        (
            target(
                Some("POST"),
                format!("http://127.0.0.1:{JUICE}/rest/user/login"),
                vec![],
                Some(r#"{"email":"a@b.c","password":"x"}"#),
            ),
            true,
        ),
        j("/api/Products/1", false),
        j("/api/Challenges/?name=Score%20Board", false),
        j("/rest/products/1/reviews", false),
        j("/rest/languages", false),
        j("/rest/admin/application-version", false),
        j("/rest/track-order/5267-f73dcd000abcc353", false),
        j("/", false),
    ]
}

struct Out {
    report: Report,
    hits: Vec<(String, bool)>,
}

async fn go(checks: Vec<String>, hints: Vec<(String, String)>, ts: &[(Target, bool)]) -> Out {
    let opts = Options {
        checks,
        strength: Strength::Medium,
        concurrency: 4,
        fingerprint_confirmed: vec![format!("127.0.0.1:{DVWA}"), format!("127.0.0.1:{JUICE}")],
        dbms_hints: hints,
        ..Options::default()
    };
    let only: Vec<Target> = ts.iter().map(|t| t.0.clone()).collect();
    let report = scan(&engine(), &opts, &only, Arc::new(()), &Control::new())
        .await
        .unwrap();
    let hits = report
        .findings
        .iter()
        .filter(|f| f.check == SQLI_FINGERPRINT)
        .map(|f| {
            let path = |u: &str| u.split('?').next().unwrap_or(u).to_string();
            let vuln = ts.iter().any(|(t, v)| *v && path(&t.url) == path(&f.url));
            println!(
                "  finding: {} [{}] {}",
                f.url,
                f.point,
                f.detail.chars().take(170).collect::<String>()
            );
            (f.url.clone(), vuln)
        })
        .collect();
    Out { report, hits }
}

#[tokio::test]
#[ignore = "needs the DVWA and Juice Shop containers; see the module docs"]
async fn the_fingerprint_check_against_dvwa_and_juice_shop() {
    let ts = targets();
    let fp = vec![SQLI_FINGERPRINT.to_string()];
    println!("-- default checks, no fingerprint");
    let base = go(vec![], vec![], &ts).await;
    println!("   requests {}", base.report.requests);
    println!("-- fingerprint only, no hint");
    let plain = go(fp.clone(), vec![], &ts).await;
    println!(
        "   requests {} findings {}",
        plain.report.requests,
        plain.hits.len()
    );
    // What WP-82 would say: DVWA answers with PHP (so MySQL); Juice Shop is Express (no hint).
    println!("-- fingerprint only, hint mysql for DVWA");
    let hinted = go(fp, vec![(format!("127.0.0.1:{DVWA}"), "mysql".into())], &ts).await;
    println!(
        "   requests {} findings {}",
        hinted.report.requests,
        hinted.hits.len()
    );
    println!(
        "false positives (no-vuln page reported): {}",
        plain.hits.iter().filter(|h| !h.1).count()
    );
}
