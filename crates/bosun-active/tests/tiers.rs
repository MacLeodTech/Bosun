#![allow(clippy::unwrap_used)]
//! A quiet point (its value never changes the page, does not come back and draws no error) is given a short set of
//! tests; what that set can find on such a point is still found.

use std::sync::Arc;

use bosun_active::{Control, Options, Report, Strength, Target, scan};
use bosun_http::Engine;
use bosun_proxy::budget::MemoryBudget;
use bosun_scope::{Gate, RuleSpec, Scope, ScopeSpec};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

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

fn decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            out.push(u8::from_str_radix(&s[i + 1..i + 3], 16).unwrap_or(b'?'));
            i += 3;
        } else if b[i] == b'+' {
            out.push(b' ');
            i += 1;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

const HELLO: &str = "hello, the same page every time";

/// What each path does with the request head and its decoded first parameter; anything else answers [`HELLO`].
async fn answer(path: &str, _head: &str, value: &str) -> String {
    match path {
        // An LDAP filter: an unbalanced bracket breaks it, a balanced one does not.
        "/dir" if value.contains(')') && !value.contains('*') => {
            "javax.naming.directory.InvalidSearchFilterException".into()
        }
        // A command run without its output shown.
        "/blind-cmd" if value.contains(";sleep 2") => slow().await,
        // The value put between double quotes in a shell command: only `$(…)` runs there.
        "/quoted-cmd" if value.contains("$(sleep 2)") => slow().await,
        // A cookie read by a parser that only takes the value encoded.
        "/cookie" if _head.contains("%3Bsleep%202") => slow().await,
        // A file that is opened and not shown: one that exists is answered unlike one that cannot.
        "/open" if value.ends_with("/dev/null") => "saved".into(),
        // Changes its page only for the first path traversal payload, which is sent part-way through the checks.
        "/later" if value.contains("etc/passwd") => "no such name".into(),
        // A blind SQL injection into PostgreSQL through a driver that runs one statement only.
        "/blind-sql" if value.contains("' AND 1=(SELECT 1 FROM PG_SLEEP(2))") => slow().await,
        // The value is run as Python and the result shown.
        "/eval" if value.contains("str(") => product(value).unwrap_or_else(|| HELLO.into()),
        _ => HELLO.into(),
    }
}

async fn slow() -> String {
    tokio::time::sleep(std::time::Duration::from_millis(2100)).await;
    HELLO.into()
}

/// What `str(a*b)` in `value` evaluates to.
fn product(value: &str) -> Option<String> {
    let (a, b) = value.split_once("str(")?.1.split_once(')')?.0.split_once('*')?;
    Some((a.parse::<u64>().ok()? * b.parse::<u64>().ok()?).to_string())
}

async fn server() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = l.accept().await else { return };
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let mut n = 0;
                while !buf[..n].windows(4).any(|w| w == b"\r\n\r\n") {
                    let Ok(k) = s.read(&mut buf[n..]).await else {
                        return;
                    };
                    if k == 0 {
                        return;
                    }
                    n += k;
                }
                let head = String::from_utf8_lossy(&buf[..n]).into_owned();
                let target = head.split(' ').nth(1).unwrap_or("").to_string();
                let (path, query) = target.split_once('?').unwrap_or((&target, ""));
                let value = decode(query.split_once('=').map_or("", |(_, v)| v));
                let body = format!("<html><body>{}</body></html>", answer(path, &head, &value).await);
                let reply = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(reply.as_bytes()).await;
            });
        }
    });
    port
}

async fn run_with(port: u16, path: &str, checks: &[&str], prune: bool, strength: Strength) -> Report {
    run_headers(port, path, vec![], checks, prune, strength).await
}

async fn run_headers(
    port: u16,
    path: &str,
    headers: Vec<(String, String)>,
    checks: &[&str],
    prune: bool,
    strength: Strength,
) -> Report {
    // The first checks, and the timing hint, whose unmodified requests are what a point is judged against.
    let mut all = vec!["active-sqli-error", "active-xss-reflected", "active-timing-hint"];
    all.extend_from_slice(checks);
    scan(
        &engine(port),
        &Options {
            checks: all.into_iter().map(String::from).collect(),
            concurrency: 1,
            strength,
            prune,
            ..Options::default()
        },
        &[Target {
            method: None,
            url: format!("http://127.0.0.1:{port}{path}"),
            headers,
            body: None,
            content_type: None,
            fields: Default::default(),
        }],
        Arc::new(()),
        &Control::new(),
    )
    .await
    .unwrap()
}

async fn run(port: u16, path: &str, checks: &[&str]) -> Report {
    run_with(port, path, checks, true, Strength::Medium).await
}

fn sent(r: &Report, check: &str) -> u64 {
    r.answers.by_check.get(check).copied().unwrap_or(0)
}

fn found(r: &Report, check: &str) -> bool {
    r.findings.iter().any(|f| f.check == check)
}

#[tokio::test]
async fn an_ldap_error_on_a_quiet_input_is_found() {
    let port = server().await;
    let r = run(port, "/dir?u=x", &["active-ldap-injection"]).await;
    assert!(found(&r, "active-ldap-injection"), "{:?}", r.answers.by_check);
}

#[tokio::test]
async fn a_quiet_input_gets_no_comparisons() {
    let port = server().await;
    let r = run(
        port,
        "/static?a=1",
        &["active-ldap-injection", "active-xpath-injection"],
    )
    .await;
    assert!(sent(&r, "active-ldap-injection") <= 2, "{:?}", r.answers.by_check);
    assert_eq!(sent(&r, "active-xpath-injection"), 0, "{:?}", r.answers.by_check);
}

const CMD: &str = "active-cmd-injection";
const PATH: &str = "active-path-traversal";
const CODE: &str = "active-code-injection";

#[tokio::test]
async fn a_quiet_input_gets_the_short_command_and_path_sets() {
    let port = server().await;
    let full = run_with(port, "/static?a=1", &[CMD, PATH], false, Strength::Medium).await;
    let short = run(port, "/static?a=1", &[CMD, PATH]).await;
    for check in [CMD, PATH] {
        assert!(
            sent(&short, check) < sent(&full, check),
            "{check}: {:?}",
            short.answers.by_check
        );
    }
    // The value and the name.
    assert_eq!(short.answers.quiet_points, 2);
    assert_eq!(full.answers.quiet_points, 0);
    assert!(short.findings.is_empty() && full.findings.is_empty());
}

#[tokio::test]
async fn a_blind_command_injection_on_a_quiet_input_is_found() {
    let port = server().await;
    let r = run(port, "/blind-cmd?a=1", &[CMD]).await;
    assert!(found(&r, CMD), "{:?}", r.answers.by_check);
}

#[tokio::test]
async fn a_blind_command_injection_inside_double_quotes_is_found_on_a_quiet_input() {
    let port = server().await;
    let r = run(port, "/quoted-cmd?a=1", &[CMD]).await;
    assert!(found(&r, CMD), "{:?}", r.answers.by_check);
}

#[tokio::test]
async fn a_quiet_cookie_keeps_the_encoded_semicolon() {
    let port = server().await;
    let cookie = vec![("Cookie".to_string(), "c=1".to_string())];
    let r = run_headers(port, "/cookie", cookie, &[CMD], true, Strength::Medium).await;
    assert!(found(&r, CMD), "{:?}", r.answers.by_check);
}

#[tokio::test]
async fn a_path_that_is_only_opened_is_found_on_a_quiet_input() {
    let port = server().await;
    let r = run(port, "/open?f=a", &[PATH]).await;
    assert!(found(&r, PATH), "{:?}", r.answers.by_check);
}

#[tokio::test]
async fn an_input_that_reacts_later_gets_the_full_lists() {
    let port = server().await;
    let quiet = run(port, "/static?a=1", &[CMD, PATH, CODE]).await;
    let later = run(port, "/later?a=1", &[CMD, PATH, CODE]).await;
    let full = run_with(port, "/later?a=1", &[CMD, PATH, CODE], false, Strength::Medium).await;
    // The command check runs before the page changes, the code check after.
    assert_eq!(
        sent(&later, CMD),
        sent(&quiet, CMD),
        "{:?}",
        later.answers.by_check
    );
    assert_eq!(
        sent(&later, CODE),
        sent(&full, CODE),
        "{:?}",
        later.answers.by_check
    );
}

const TIME: &str = "active-sqli-time";

#[tokio::test]
async fn a_quiet_input_gets_the_short_code_set() {
    let port = server().await;
    let full = run_with(port, "/static?a=1", &[CODE, TIME], false, Strength::Medium).await;
    let short = run(port, "/static?a=1", &[CODE, TIME]).await;
    assert!(
        sent(&short, CODE) < sent(&full, CODE),
        "{:?}",
        short.answers.by_check
    );
    // Each time-based form is a database or a context of its own, so a quiet input gets them all.
    assert_eq!(
        sent(&short, TIME),
        sent(&full, TIME),
        "{:?}",
        short.answers.by_check
    );
    // High strength asks for everything.
    let high = run_with(port, "/static?a=1", &[CODE, TIME], true, Strength::High).await;
    let high_full = run_with(port, "/static?a=1", &[CODE, TIME], false, Strength::High).await;
    for check in [CODE, TIME] {
        assert_eq!(sent(&high, check), sent(&high_full, check), "{check}");
    }
}

#[tokio::test]
async fn a_blind_sql_delay_on_a_quiet_input_is_found() {
    let port = server().await;
    let r = run(port, "/blind-sql?a=1", &[TIME]).await;
    assert!(found(&r, TIME), "{:?}", r.answers.by_check);
}

#[tokio::test]
async fn code_run_on_a_quiet_input_is_found() {
    let port = server().await;
    let r = run(port, "/eval?a=1", &[CODE]).await;
    assert!(found(&r, CODE), "{:?}", r.answers.by_check);
}
