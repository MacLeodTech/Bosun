#![allow(clippy::unwrap_used)]
//! What a scan reports: a finding is run again before it counts, a check cannot flood the report, and a threshold
//! leaves out what the checks are less sure of.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use bosun_active::{Confidence, Control, Options, Report, Strength, Target, scan};
use bosun_http::Engine;
use bosun_proxy::budget::MemoryBudget;
use bosun_scope::{Gate, RuleSpec, Scope, ScopeSpec};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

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

fn decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'%' if i + 2 < b.len() => {
                out.push(u8::from_str_radix(&s[i + 1..i + 3], 16).unwrap_or(b'?'));
                i += 3;
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Answers `500` with no text to a query value that holds an odd number of quotes (the first `fail_for` such
/// requests only, or all of them when `None`), and `200` to anything else. The page says nothing about SQL, so a
/// check can only call the flaw tentative.
async fn server(fail_for: Option<u64>) -> u16 {
    server_with(fail_for, false).await
}

/// [`server`]; with `junk` it also answers `500` to a value with `^~` in it, as a handler of every odd input does.
async fn server_with(fail_for: Option<u64>, junk: bool) -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let odd = Arc::new(AtomicU64::new(0));
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = l.accept().await else { return };
            let odd = odd.clone();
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
                let line = head.lines().next().unwrap_or("");
                let query = line
                    .split_whitespace()
                    .nth(1)
                    .and_then(|u| u.split_once('?'))
                    .map_or("", |(_, q)| q);
                let quotes = decode(query).matches('\'').count();
                let fail = (junk && decode(query).contains("^~"))
                    || quotes % 2 == 1 && {
                        let nth = odd.fetch_add(1, Ordering::SeqCst);
                        fail_for.is_none_or(|n| nth < n)
                    };
                let reply = if fail {
                    "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                } else {
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 11\r\nConnection: close\r\n\r\n<p>fine</p> "
                };
                let _ = s.write_all(reply.as_bytes()).await;
            });
        }
    });
    port
}

fn target(port: u16, params: usize) -> Target {
    let q: Vec<String> = (0..params).map(|i| format!("p{i}=boat")).collect();
    Target {
        method: None,
        url: format!("http://127.0.0.1:{port}/search?{}", q.join("&")),
        headers: vec![],
        body: None,
        content_type: None,
        fields: Default::default(),
    }
}

fn opts(f: impl FnOnce(&mut Options)) -> Options {
    let mut o = Options {
        checks: vec!["active-sqli-error".into()],
        concurrency: 1,
        strength: Strength::Low,
        ..Options::default()
    };
    f(&mut o);
    o
}

async fn run(port: u16, params: usize, o: &Options) -> Report {
    scan(
        &engine(port),
        o,
        &[target(port, params)],
        Arc::new(()),
        &Control::new(),
    )
    .await
    .unwrap()
}

#[tokio::test]
async fn a_steady_flaw_is_kept_after_the_second_run() {
    let port = server(None).await;
    let r = run(port, 1, &opts(|_| {})).await;
    assert!(!r.findings.is_empty(), "{r:?}");
    assert!(r.not_reproduced.is_empty(), "{:?}", r.not_reproduced);
}

#[tokio::test]
async fn a_finding_the_second_run_does_not_repeat_is_dropped_and_listed() {
    // Only the first odd-quote request fails: a flicker, not a flaw.
    let port = server(Some(1)).await;
    let r = run(port, 1, &opts(|_| {})).await;
    assert!(r.findings.is_empty(), "{:?}", r.findings);
    assert!(
        r.not_reproduced
            .iter()
            .any(|n| n.starts_with("active-sqli-error")),
        "{:?}",
        r.not_reproduced
    );
    // Without the second run the flicker is reported.
    let port = server(Some(1)).await;
    let r = run(port, 1, &opts(|o| o.reverify = false)).await;
    assert!(!r.findings.is_empty(), "{r:?}");
    assert!(r.not_reproduced.is_empty());
}

#[tokio::test]
async fn a_check_stops_reporting_at_its_cap_and_counts_what_it_left_out() {
    let port = server(None).await;
    let all = run(port, 6, &opts(|_| {})).await;
    let found = all
        .findings
        .iter()
        .filter(|f| f.check == "active-sqli-error")
        .count();
    assert!(found >= 4, "{all:?}");
    let port = server(None).await;
    let r = run(port, 6, &opts(|o| o.max_per_check = 2)).await;
    assert_eq!(
        r.findings
            .iter()
            .filter(|f| f.check == "active-sqli-error")
            .count(),
        2
    );
    assert_eq!(
        r.capped.get("active-sqli-error").copied(),
        Some((found - 2) as u64),
        "{:?}",
        r.capped
    );
}

#[tokio::test]
async fn findings_below_the_threshold_are_left_out_and_counted() {
    let port = server(None).await;
    let all = run(port, 1, &opts(|_| {})).await;
    assert!(!all.findings.is_empty());
    let port = server(None).await;
    let r = run(port, 1, &opts(|o| o.min_confidence = Some(Confidence::Firm))).await;
    assert!(r.findings.iter().all(|f| f.confidence >= Confidence::Firm));
    assert!(r.below_threshold > 0, "{r:?}");
    assert_eq!(
        r.findings.len() as u64 + r.below_threshold,
        all.findings.len() as u64,
        "{r:?}"
    );
}

#[tokio::test]
async fn a_failure_that_odd_characters_without_quotes_cause_too_is_not_sql_injection() {
    // The server fails on an odd number of quotes and on `^~`, which mean nothing to SQL: a handler of odd input.
    let port = server_with(None, true).await;
    let r = run(port, 1, &opts(|_| {})).await;
    assert!(r.findings.is_empty(), "{:?}", r.findings);
    // The same server without that handler is read as before.
    let port = server_with(None, false).await;
    let r = run(port, 1, &opts(|_| {})).await;
    assert!(!r.findings.is_empty(), "{r:?}");
}
