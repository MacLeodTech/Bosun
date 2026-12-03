#![allow(clippy::unwrap_used)]
//! WP-83: the SQL injection fingerprint. Proof only: it names the DBMS, its version, the current database and the
//! current user, and reads nothing else. Each technique against a planted testbed target per DBMS style, the safe
//! twins, the opt-in and per-target confirmation, and what the check sends.

use std::sync::Arc;

use bosun_active::{Control, Finding, Options, Report, SQLI_FINGERPRINT, ScanError, Strength, Target, scan};
use bosun_http::Engine;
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

fn get(url: String) -> Target {
    Target {
        method: None,
        url,
        headers: vec![],
        body: None,
        content_type: None,
    }
}

struct Run {
    report: Report,
    hits: Vec<String>,
}

async fn run(paths: &[&str], confirm: impl FnOnce(u16) -> Vec<String>) -> Result<Run, ScanError> {
    let tb = bosun_testbed::start("127.0.0.1:0", None).await.unwrap();
    let port = tb.addr.port();
    let opts = Options {
        checks: vec![SQLI_FINGERPRINT.into()],
        strength: Strength::Low,
        concurrency: 4,
        fingerprint_confirmed: confirm(port),
        ..Options::default()
    };
    let targets: Vec<_> = paths
        .iter()
        .map(|p| get(format!("http://127.0.0.1:{port}{p}")))
        .collect();
    let report = scan(&engine(port), &opts, &targets, Arc::new(()), &Control::new()).await?;
    Ok(Run {
        report,
        hits: tb.hits(),
    })
}

async fn confirmed(paths: &[&str]) -> Run {
    run(paths, |p| vec![format!("127.0.0.1:{p}")]).await.unwrap()
}

fn assert_values(f: &Finding, dbms: &str, version: &str, db: Option<&str>, user: Option<&str>) {
    assert!(f.detail.contains(dbms), "{}", f.detail);
    assert!(f.detail.contains(&format!("Version: {version}.")), "{}", f.detail);
    match db {
        Some(d) => assert!(
            f.detail.contains(&format!("Current database: {d}.")),
            "{}",
            f.detail
        ),
        None => assert!(!f.detail.contains("Current database"), "{}", f.detail),
    }
    match user {
        Some(u) => assert!(f.detail.contains(&format!("Current user: {u}.")), "{}", f.detail),
        None => assert!(!f.detail.contains("Current user"), "{}", f.detail),
    }
    assert_eq!(f.cwe, vec![89]);
    assert!(f.detail.contains("Exploitation stops here"));
}

fn by<'a>(r: &'a Run, p: &str) -> &'a Finding {
    r.report.findings.iter().find(|f| f.url.contains(p)).unwrap()
}

#[tokio::test]
async fn error_based_names_the_dbms_version_database_and_user() {
    let r = confirmed(&[
        "/sqli/error/mysql?id=1",
        "/sqli/error/pg?id=1",
        "/sqli/error/mssql?id=1",
    ])
    .await;
    assert_eq!(r.report.findings.len(), 3, "{:?}", r.report.findings);
    for f in &r.report.findings {
        assert!(f.detail.contains("error-based"));
        assert_eq!(f.point, "query:id");
    }
    assert_values(
        by(&r, "/sqli/error/mysql"),
        "MySQL",
        "8.0.36-0ubuntu0.22.04.1",
        Some("shopdb"),
        Some("app@localhost"),
    );
    assert_values(
        by(&r, "/sqli/error/pg"),
        "PostgreSQL",
        "PostgreSQL 15.4 on x86_64-pc-linux-gnu",
        Some("shopdb"),
        Some("app_rw"),
    );
    assert_values(
        by(&r, "/sqli/error/mssql"),
        "Microsoft SQL Server",
        "Microsoft SQL Server 2019 (RTM) - 15.0.2000.5",
        Some("ShopDB"),
        Some("shop_app"),
    );
}

#[tokio::test]
async fn boolean_blind_reads_the_same_three_values_one_character_at_a_time() {
    let r = confirmed(&[
        "/sqli/blind/mysql?id=1",
        "/sqli/blind/pg?id=1",
        "/sqli/blind/mssql?id=1",
        "/sqli/blind/sqlite?id=1",
        "/sqli/blind/oracle?id=1",
    ])
    .await;
    assert_eq!(r.report.findings.len(), 5, "{:?}", r.report.findings);
    assert_values(
        by(&r, "/mysql"),
        "MySQL",
        "8.0.36-0ubuntu0.22.04.1",
        Some("shopdb"),
        Some("app@localhost"),
    );
    // Versions are cut at 24 characters.
    assert_values(
        by(&r, "/pg"),
        "PostgreSQL",
        "PostgreSQL 15.4 on x86_6",
        Some("shopdb"),
        Some("app_rw"),
    );
    assert_values(
        by(&r, "/mssql"),
        "Microsoft SQL Server",
        "Microsoft SQL Server 201",
        Some("ShopDB"),
        Some("shop_app"),
    );
    assert_values(by(&r, "/sqlite"), "SQLite", "3.45.1", None, None);
    assert!(by(&r, "/sqlite").detail.contains("boolean-blind"));
    // Oracle has no version function: its one allowed read is the banner (a name and a user come from two functions).
    assert_values(
        by(&r, "/oracle"),
        "Oracle Database",
        "Oracle Database 19c Ente",
        Some("ORCLPDB1"),
        Some("SHOP_APP"),
    );
    // Bounded: a few hundred requests per target at most.
    assert!(r.report.requests < 5 * 700, "{}", r.report.requests);
}

#[tokio::test]
async fn time_based_names_the_dbms_and_nothing_else() {
    let r = confirmed(&["/sqli/time/mysql?id=1", "/sqli/time/pg?id=1"]).await;
    assert_eq!(r.report.findings.len(), 2, "{:?}", r.report.findings);
    for f in &r.report.findings {
        assert!(f.detail.contains("time-based"), "{}", f.detail);
        assert!(
            !f.detail.contains("Version:") && !f.detail.contains("Current"),
            "{}",
            f.detail
        );
    }
    assert!(by(&r, "/time/mysql").detail.contains("MySQL"));
    assert!(by(&r, "/time/pg").detail.contains("PostgreSQL"));
}

#[tokio::test]
async fn the_safe_twins_stay_quiet() {
    let r = confirmed(&[
        "/sqli/error/mysql-safe?id=1",
        "/sqli/error/pg-safe?id=1",
        "/sqli/error/mssql-safe?id=1",
        "/sqli/blind/mysql-safe?id=1",
        "/sqli/blind/pg-safe?id=1",
        "/sqli/blind/mssql-safe?id=1",
        "/sqli/blind/sqlite-safe?id=1",
        "/sqli/blind/oracle-safe?id=1",
        "/sqli/blind/mysql-waf-case-safe?id=1",
        "/sqli/blind/mysql-waf-space-safe?id=1",
        "/sqli/blind/mysql-waf-strip-safe?id=1",
        "/sqli/time/mysql-safe?id=1",
        "/sqli/time/pg-safe?id=1",
        "/safe?id=1",
    ])
    .await;
    assert!(r.report.findings.is_empty(), "{:?}", r.report.findings);
}

#[tokio::test]
async fn it_runs_only_when_named() {
    assert!(bosun_active::is_opt_in(SQLI_FINGERPRINT));
    assert!(bosun_active::is_intrusive(SQLI_FINGERPRINT));
    assert!(!bosun_active::is_destructive(SQLI_FINGERPRINT));
    let tb = bosun_testbed::start("127.0.0.1:0", None).await.unwrap();
    let port = tb.addr.port();
    // Not named (the default set): the check does not run, even with the target confirmed.
    let opts = Options {
        fingerprint_confirmed: vec![format!("127.0.0.1:{port}")],
        ..Options::default()
    };
    let t = get(format!("http://127.0.0.1:{port}/sqli/error/mysql?id=1"));
    let r = scan(&engine(port), &opts, &[t], Arc::new(()), &Control::new())
        .await
        .unwrap();
    assert!(r.findings.iter().all(|f| f.check != SQLI_FINGERPRINT));
    assert!(r.unconfirmed.is_empty());
}

#[tokio::test]
async fn an_unconfirmed_target_is_refused() {
    // Named with nothing confirmed, or nothing that is `host:port`: refused before any request.
    let e = run(&["/sqli/error/mysql?id=1"], |_| vec![]).await.err().unwrap();
    assert!(e.to_string().contains("confirmed"), "{e}");
    let e = run(&["/sqli/error/mysql?id=1"], |_| vec!["not a target".into()])
        .await
        .err()
        .unwrap();
    assert!(e.to_string().contains("confirmed"), "{e}");

    // Named, but the confirmation is for another target: nothing is sent to this one, and it is listed.
    let r = run(&["/sqli/error/mysql?id=1"], |p| {
        vec![format!("127.0.0.1:{}", p + 1)]
    })
    .await
    .unwrap();
    assert!(r.report.findings.is_empty());
    assert_eq!(r.report.requests, 0);
    assert_eq!(r.report.unconfirmed.len(), 1);
    assert!(r.hits.is_empty(), "{:?}", r.hits);
}

#[tokio::test]
async fn out_of_scope_targets_are_never_contacted() {
    let tb = bosun_testbed::start("127.0.0.1:0", None).await.unwrap();
    let other = bosun_testbed::start("127.0.0.1:0", None).await.unwrap();
    let (p, q) = (tb.addr.port(), other.addr.port());
    let opts = Options {
        checks: vec![SQLI_FINGERPRINT.into()],
        fingerprint_confirmed: vec![format!("127.0.0.1:{p}"), format!("127.0.0.1:{q}")],
        ..Options::default()
    };
    let t = get(format!("http://127.0.0.1:{q}/sqli/error/mysql?id=1"));
    let r = scan(&engine(p), &opts, &[t], Arc::new(()), &Control::new())
        .await
        .unwrap();
    assert!(r.findings.is_empty());
    assert_eq!(r.refused.len(), 1);
    assert!(other.hits().is_empty());
}

#[tokio::test]
async fn it_sends_nothing_beyond_the_fingerprint() {
    let r = confirmed(&[
        "/sqli/error/mysql?id=1",
        "/sqli/error/pg?id=1",
        "/sqli/error/mssql?id=1",
        "/sqli/blind/sqlite?id=1",
        "/sqli/time/pg?id=1",
    ])
    .await;
    assert!(!r.hits.is_empty());
    for h in &r.hits {
        let low = h.to_ascii_lowercase();
        for never in [
            "%3b",
            ";",
            "union",
            "information_schema",
            "--",
            "/*",
            "insert",
            "update",
            "delete",
            "drop",
            "waitfor",
            "load_file",
            "outfile",
            "password",
            "sqlite_master",
            "xp_",
        ] {
            assert!(!low.contains(never), "{never} in {h}");
        }
        assert!(low.starts_with("get /sqli/"), "{h}");
    }
}

#[tokio::test]
async fn a_filter_that_blocks_the_plain_probes_is_got_past_by_respelling_them() {
    let r = confirmed(&[
        "/sqli/blind/mysql-waf-case?id=1",
        "/sqli/blind/pg-waf-space?id=1",
        "/sqli/blind/mssql-waf-strip?id=1",
    ])
    .await;
    assert_eq!(r.report.findings.len(), 3, "{:?}", r.report.findings);
    for (path, how, dbms) in [
        ("/mysql-waf-case", "mixed-case keywords", "MySQL"),
        ("/pg-waf-space", "tabs for spaces", "PostgreSQL"),
        ("/mssql-waf-strip", "doubled AND", "Microsoft SQL Server"),
    ] {
        let f = by(&r, path);
        assert!(f.detail.contains(dbms), "{}", f.detail);
        assert!(f.detail.contains("boolean-blind"), "{}", f.detail);
        assert!(f.detail.contains(&format!("({how})")), "{}", f.detail);
        assert!(f.detail.contains("Version: "), "{}", f.detail);
        assert!(f.detail.contains("Exploitation stops here"), "{}", f.detail);
    }
    // The values read through a respelled probe are the real ones.
    assert!(
        by(&r, "/mysql-waf-case")
            .detail
            .contains("Version: 8.0.36-0ubuntu0.22.04.1.")
    );
}

#[tokio::test]
async fn the_plain_probes_are_tried_first_and_a_page_without_a_filter_is_never_respelled() {
    let r = confirmed(&[
        "/sqli/blind/mysql?id=1",
        "/sqli/blind/mysql-safe?id=1",
        "/safe?id=1",
    ])
    .await;
    assert_eq!(r.report.findings.len(), 1, "{:?}", r.report.findings);
    assert!(!r.report.findings[0].detail.contains("respelled"));
    // No tab, no doubled word and no mixed-case keyword was sent to anything.
    for h in &r.hits {
        assert!(
            !h.contains("%09") && !h.contains("ANANDD") && !h.contains("AnD"),
            "{h}"
        );
    }
}

/// One scan of `path` with the given DBMS hint (as the API derives it from the technology fingerprint).
async fn hinted(path: &str, hint: Option<&str>) -> (Vec<Finding>, u64) {
    let tb = bosun_testbed::start("127.0.0.1:0", None).await.unwrap();
    let port = tb.addr.port();
    let key = format!("127.0.0.1:{port}");
    let opts = Options {
        checks: vec![SQLI_FINGERPRINT.into()],
        strength: Strength::Low,
        concurrency: 1,
        fingerprint_confirmed: vec![key.clone()],
        dbms_hints: hint.map(|h| (key, h.to_string())).into_iter().collect(),
        ..Options::default()
    };
    let t = get(format!("http://127.0.0.1:{port}{path}"));
    let r = scan(&engine(port), &opts, &[t], Arc::new(()), &Control::new())
        .await
        .unwrap();
    (r.findings, r.requests)
}

#[tokio::test]
async fn a_dbms_hint_makes_the_check_cheaper_and_changes_no_result() {
    for (path, right) in [
        ("/sqli/error/mssql?id=1", "mssql"),
        ("/sqli/blind/oracle?id=1", "oracle"),
        ("/sqli/error/pg?id=1", "postgres"),
    ] {
        let (plain, n_plain) = hinted(path, None).await;
        let (good, n_good) = hinted(path, Some(right)).await;
        let (wrong, n_wrong) = hinted(path, Some("sqlite")).await;
        let (junk, n_junk) = hinted(path, Some("no-such-dbms")).await;
        assert_eq!(plain.len(), 1, "{path}");
        for f in [&good, &wrong, &junk] {
            assert_eq!(f.len(), 1, "{path}");
            assert_eq!(
                f[0].detail, plain[0].detail,
                "{path}: a hint must not change the finding"
            );
        }
        println!(
            "{path}: no hint {n_plain}, right hint {n_good}, wrong hint {n_wrong}, unknown hint {n_junk}"
        );
        assert!(
            n_good <= n_plain,
            "{path}: {n_good} with the right hint, {n_plain} without"
        );
        assert_eq!(n_junk, n_plain, "{path}: an unknown hint changes nothing");
        assert!(n_wrong >= 1, "{path} {n_wrong}");
    }
    // Where the right DBMS is last in the usual order, the hint saves requests.
    let (_, n_plain) = hinted("/sqli/blind/oracle?id=1", None).await;
    let (_, n_good) = hinted("/sqli/blind/oracle?id=1", Some("oracle")).await;
    assert!(n_good < n_plain, "{n_good} with the hint, {n_plain} without");
}

#[tokio::test]
async fn an_error_page_that_quotes_the_url_is_not_an_injection() {
    // Found in the trial against Juice Shop (WP-83): its "Unexpected path" error page repeats the percent-encoded
    // payload, which was read as a PostgreSQL version.
    let r = confirmed(&[
        "/sqli/echo/pg?id=1",
        "/sqli/echo/mssql?id=1",
        "/sqli/echo/mysql?id=1",
    ])
    .await;
    assert!(!r.hits.is_empty(), "the probes were sent");
    assert!(r.report.findings.is_empty(), "{:?}", r.report.findings);
}
