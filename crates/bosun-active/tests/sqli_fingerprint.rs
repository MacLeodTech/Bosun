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
        fields: Default::default(),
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
    let r = confirmed(&[
        "/sqli/time/mysql?id=1",
        "/sqli/time/pg?id=1",
        "/sqli/time/mssql?id=1",
    ])
    .await;
    assert_eq!(r.report.findings.len(), 3, "{:?}", r.report.findings);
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
    assert!(by(&r, "/time/mssql").detail.contains("Microsoft SQL Server"));
}

/// A request line as the target reads it: percent-decoded, lower case, tabs as spaces.
fn decoded(h: &str) -> String {
    let b = h.as_bytes();
    let (mut out, mut i) = (Vec::new(), 0);
    while i < b.len() {
        let hex = (b[i] == b'%' && i + 2 < b.len())
            .then(|| u8::from_str_radix(&h[i + 1..i + 3], 16).ok())
            .flatten();
        if let Some(v) = hex {
            out.push(v);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out)
        .to_ascii_lowercase()
        .replace('\t', " ")
}

/// The ids of the requests that carried a `WAITFOR`.
fn delays(r: &Run) -> Vec<String> {
    r.hits
        .iter()
        .map(|h| decoded(h))
        .filter(|h| h.contains("waitfor"))
        .map(|h| {
            h.split(" http/")
                .next()
                .unwrap()
                .split_once("id=")
                .unwrap()
                .1
                .to_string()
        })
        .collect()
}

#[tokio::test]
async fn the_sql_server_delay_is_sent_only_in_its_one_fixed_form() {
    let r = confirmed(&["/sqli/time/mssql?id=1", "/sqli/time/mssql-safe?id=1"]).await;
    assert_eq!(r.report.findings.len(), 1, "{:?}", r.report.findings);
    let ids = delays(&r);
    assert!(ids.len() >= 3, "{ids:?}");
    for id in &ids {
        let n = id
            .strip_prefix("1 waitfor delay '0:0:")
            .or_else(|| id.strip_prefix("1' waitfor delay '0:0:"))
            .unwrap_or_else(|| panic!("{id}"));
        assert!(matches!(n, "0" | "0'" | "2" | "2'"), "{id}");
    }
}

#[tokio::test]
async fn a_filter_is_got_past_for_the_sql_server_delay_too() {
    // Spaces refused: the plain delay is a 403, the tab-respelled one is answered, and the finding says so.
    let r = confirmed(&["/sqli/time/mssql-waf-space?id=1"]).await;
    assert_eq!(r.report.findings.len(), 1, "{:?}", r.report.findings);
    let f = &r.report.findings[0];
    assert!(
        f.detail.contains("time-based") && f.detail.contains("Microsoft SQL Server"),
        "{}",
        f.detail
    );
    assert!(f.detail.contains("(tabs for spaces)"), "{}", f.detail);
    assert!(!f.detail.contains("Version:"), "{}", f.detail);
    // Respelled or not, only the fixed delay form went out.
    let ids = delays(&r);
    assert!(!ids.is_empty());
    for id in ids {
        assert!(
            id.starts_with("1 waitfor delay '0:0:") || id.starts_with("1' waitfor delay '0:0:"),
            "{id}"
        );
    }
    // The safe twin behind the same filter stays quiet.
    let r = confirmed(&["/sqli/time/mssql-waf-space-safe?id=1"]).await;
    assert!(r.report.findings.is_empty(), "{:?}", r.report.findings);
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
        "/sqli/time/mssql-safe?id=1",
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
        "/sqli/time/mssql?id=1",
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

// ---- stage 0, hints and the request budget ----

async fn with_budget(paths: &[&str], budget: usize) -> Run {
    let tb = bosun_testbed::start("127.0.0.1:0", None).await.unwrap();
    let port = tb.addr.port();
    let opts = Options {
        checks: vec![SQLI_FINGERPRINT.into()],
        strength: Strength::Low,
        concurrency: 1,
        fingerprint_confirmed: vec![format!("127.0.0.1:{port}")],
        fingerprint_budget: budget,
        ..Options::default()
    };
    let targets: Vec<_> = paths
        .iter()
        .map(|p| get(format!("http://127.0.0.1:{port}{p}")))
        .collect();
    let report = scan(&engine(port), &opts, &targets, Arc::new(()), &Control::new())
        .await
        .unwrap();
    Run {
        report,
        hits: tb.hits(),
    }
}

const DBMS: [(&str, &str); 5] = [
    ("mysql", "MySQL"),
    ("pg", "PostgreSQL"),
    ("mssql", "Microsoft SQL Server"),
    ("sqlite", "SQLite"),
    ("oracle", "Oracle Database"),
];

#[tokio::test]
async fn stage_0_reads_pages_without_errors_or_waits_and_the_techniques_confirm() {
    // Every page carries a nonce, a timestamp and a token that change on each request, and errors are not needed.
    let paths: Vec<String> = DBMS
        .iter()
        .flat_map(|(n, _)| {
            [
                format!("/sqli/diff/{n}?id=1"),
                format!("/sqli/diffstr/{n}?id=alice"),
            ]
        })
        .collect();
    let refs: Vec<&str> = paths.iter().map(String::as_str).collect();
    let r = confirmed(&refs).await;
    assert_eq!(r.report.findings.len(), 10, "{:?}", r.report.findings);
    for f in &r.report.findings {
        // Found and read by the same technique as before: stage 0 reports nothing on its own.
        assert!(f.detail.contains("boolean-blind"), "{}", f.detail);
        assert!(f.detail.contains("Version: "), "{}", f.detail);
        assert!(f.detail.contains("stage 0 compared pages only"), "{}", f.detail);
        assert_eq!(f.severity, bosun_active::Severity::High);
    }
    for (n, name) in DBMS {
        let num = by(&r, &format!("/sqli/diff/{n}"));
        assert!(num.detail.contains(name), "{}", num.detail);
        assert!(num.detail.contains("evaluated as a number"), "{}", num.detail);
        // The syntax error of the lone quote names the DBMS (no database-specific read is needed to know it).
        assert!(
            num.detail.contains("the error text of the page named"),
            "{}",
            num.detail
        );
        let s = by(&r, &format!("/sqli/diffstr/{n}"));
        assert!(s.detail.contains(name), "{}", s.detail);
        assert!(s.detail.contains("the value sits in a string"), "{}", s.detail);
    }
    for (n, op) in [
        ("pg", "`||`"),
        ("sqlite", "`||`"),
        ("oracle", "`||`"),
        ("mssql", "`+`"),
        ("mysql", "an adjacent literal"),
    ] {
        let d = &by(&r, &format!("/sqli/diffstr/{n}")).detail;
        assert!(
            d.contains(&format!(
                "string concatenation with {op} returned the normal page"
            )),
            "{d}"
        );
    }
    // Only these endpoints were contacted.
    assert!(
        r.hits.iter().all(|h| h.starts_with("GET /sqli/diff")),
        "{:?}",
        r.hits
    );
}

#[tokio::test]
async fn the_stage_0_twins_stay_quiet() {
    let paths: Vec<String> = DBMS
        .iter()
        .flat_map(|(n, _)| {
            [
                format!("/sqli/diff/{n}-safe?id=1"),
                format!("/sqli/diffstr/{n}-safe?id=alice"),
            ]
        })
        .collect();
    let refs: Vec<&str> = paths.iter().map(String::as_str).collect();
    let r = confirmed(&refs).await;
    assert!(r.report.findings.is_empty(), "{:?}", r.report.findings);
}

#[tokio::test]
async fn stage_0_sends_nothing_the_promise_forbids() {
    let r = confirmed(&[
        "/sqli/diff/pg?id=1",
        "/sqli/diffstr/mysql?id=alice",
        "/sqli/diffstr/mssql?id=alice",
    ])
    .await;
    assert_eq!(r.report.findings.len(), 3);
    for h in &r.hits {
        let low = h.to_ascii_lowercase();
        for never in [
            "%3b",
            ";",
            "union",
            "--",
            "/*",
            "#",
            "information_schema",
            "insert",
            "drop",
            "waitfor",
            "into%20",
        ] {
            assert!(!low.contains(never), "{never} in {h}");
        }
    }
}

#[tokio::test]
async fn hints_put_the_likely_dbms_first_and_skip_the_sleeps_of_others() {
    // The same endpoint with and without the headers and cookie a stack on that DBMS sends.
    for (n, name) in [
        ("mssql", "Microsoft SQL Server"),
        ("oracle", "Oracle Database"),
        ("pg", "PostgreSQL"),
    ] {
        let plain = with_budget(&[&format!("/sqli/blind/{n}?id=1")], 40).await;
        let hdr = with_budget(&[&format!("/sqli/blind/{n}-hdr?id=1")], 40).await;
        assert_eq!(hdr.report.findings.len(), 1, "{n}: {:?}", hdr.report.findings);
        assert!(hdr.report.findings[0].detail.contains(name));
        // PostgreSQL is second in the fixed order, so a hint saves one probe; the others save two or more.
        let saved = if n == "pg" { 1 } else { 2 };
        assert!(
            hdr.report.requests + saved <= plain.report.requests,
            "{n}: {} with hints, {} without",
            hdr.report.requests,
            plain.report.requests
        );
    }
    // A time-based target whose stack says PostgreSQL: MySQL's SLEEP is never sent, the proof is PostgreSQL's.
    let hdr = with_budget(&["/sqli/time/pg-hdr?id=1"], 40).await;
    assert_eq!(hdr.report.findings.len(), 1, "{:?}", hdr.report.findings);
    assert!(hdr.report.findings[0].detail.contains("PostgreSQL"));
    assert!(
        hdr.hits
            .iter()
            .filter(|h| h.to_ascii_lowercase().contains("sleep"))
            .all(|h| h.to_ascii_lowercase().contains("pg_sleep")),
        "{:?}",
        hdr.hits
    );
    // Without the hint MySQL is tried first.
    let plain = with_budget(&["/sqli/time/pg?id=1"], 40).await;
    assert!(plain.hits.iter().any(|h| {
        let l = h.to_ascii_lowercase();
        l.contains("sleep") && !l.contains("pg_sleep")
    }));
    // A twin with the same headers is still quiet.
    let r = confirmed(&[
        "/sqli/blind/mssql-hdr-safe?id=1",
        "/sqli/blind/mysql-hdr-safe?id=1",
        "/sqli/time/pg-hdr-safe?id=1",
    ])
    .await;
    assert!(r.report.findings.is_empty(), "{:?}", r.report.findings);
}

#[tokio::test]
async fn every_dbms_is_proven_within_the_default_budget() {
    assert_eq!(Options::default().fingerprint_budget, 40);
    let mut paths: Vec<String> = vec![];
    for (n, _) in DBMS {
        paths.push(format!("/sqli/blind/{n}?id=1"));
        paths.push(format!("/sqli/diff/{n}?id=1"));
        paths.push(format!("/sqli/diffstr/{n}?id=alice"));
    }
    for n in ["mysql", "pg", "mssql"] {
        paths.push(format!("/sqli/error/{n}?id=1"));
    }
    for n in ["mysql", "pg"] {
        paths.push(format!("/sqli/time/{n}?id=1"));
    }
    paths.extend([
        "/sqli/blind/mysql-waf-case?id=1".into(),
        "/sqli/blind/pg-waf-space?id=1".into(),
        "/sqli/blind/mssql-waf-strip?id=1".into(),
    ]);
    let refs: Vec<&str> = paths.iter().map(String::as_str).collect();
    let r = with_budget(&refs, 40).await;
    assert_eq!(r.report.findings.len(), paths.len(), "{:?}", r.report.findings);
    for f in &r.report.findings {
        assert_eq!(
            f.severity,
            bosun_active::Severity::High,
            "inconclusive: {} {}",
            f.url,
            f.detail
        );
    }
}

#[tokio::test]
async fn the_budget_stops_a_target_that_answers_everything_alike() {
    // `/safe` returns the same page whatever is sent: nothing ever proves anything. A small budget ends the check
    // after exactly that many requests, with an inconclusive note and no claim.
    let r = with_budget(&["/safe?id=1"], 8).await;
    assert_eq!(r.report.requests, 8);
    assert_eq!(r.hits.len(), 8, "{:?}", r.hits);
    assert_eq!(r.report.findings.len(), 1, "{:?}", r.report.findings);
    let f = &r.report.findings[0];
    assert_eq!(f.severity, bosun_active::Severity::Info);
    assert_eq!(f.confidence, bosun_active::Confidence::Tentative);
    assert!(f.title.contains("inconclusive"), "{}", f.title);
    assert!(f.detail.contains("8 requests"), "{}", f.detail);
    assert!(f.payload.is_empty());
    // With the default budget the same target is simply quiet.
    let r = with_budget(&["/safe?id=1"], 40).await;
    assert!(r.report.findings.is_empty(), "{:?}", r.report.findings);
    assert!(r.report.requests < 40);
}

#[tokio::test]
async fn the_budget_covers_the_proof_and_not_the_reads_that_follow() {
    // About 20 requests prove the injection here; the character-by-character reads that follow send far more, and
    // are not cut off (they are bounded by the length limits).
    let r = with_budget(&["/sqli/blind/sqlite?id=1"], 25).await;
    assert_eq!(r.report.findings.len(), 1, "{:?}", r.report.findings);
    assert_values(&r.report.findings[0], "SQLite", "3.45.1", None, None);
    assert!(r.report.requests > 25, "{}", r.report.requests);
    // Too few for the proof is inconclusive, and it reads nothing.
    let r = with_budget(&["/sqli/blind/sqlite?id=1"], 10).await;
    assert_eq!(r.report.findings.len(), 1);
    assert_eq!(r.report.findings[0].severity, bosun_active::Severity::Info);
    assert_eq!(r.report.requests, 10);
    assert!(!r.report.findings[0].detail.contains("Version"));
}
