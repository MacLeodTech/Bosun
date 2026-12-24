#![allow(clippy::unwrap_used)]
//! A target that answers everything with "not found" is not tested point by point; a live one is.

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

/// `/gone` is `404` for any input; `/live` echoes its `a` parameter.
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
                let line = head.lines().next().unwrap_or("").to_string();
                let reply = if line.contains("/gone") {
                    "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string()
                } else {
                    let a = line
                        .split("a=")
                        .nth(1)
                        .and_then(|r| r.split(['&', ' ']).next())
                        .unwrap_or("")
                        .replace("%27", "'")
                        .replace("%22", "\"")
                        .replace("%3C", "<")
                        .replace("%3E", ">");
                    let body = format!("<html><body>{a}</body></html>");
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    )
                };
                let _ = s.write_all(reply.as_bytes()).await;
            });
        }
    });
    port
}

fn target(port: u16, path: &str) -> Target {
    Target {
        method: None,
        url: format!("http://127.0.0.1:{port}{path}?a=1&b=2&c=3&d=4&e=5&f=6&g=7&h=8&i=9&j=10"),
        headers: vec![],
        body: None,
        content_type: None,
        fields: Default::default(),
    }
}

async fn run(port: u16, path: &str, prune: bool) -> Report {
    scan(
        &engine(port),
        &Options {
            // One unit at a time: the judgment needs the first answers before the later units start.
            concurrency: 1,
            strength: Strength::Low,
            prune,
            ..Options::default()
        },
        &[target(port, path)],
        Arc::new(()),
        &Control::new(),
    )
    .await
    .unwrap()
}

#[tokio::test]
async fn a_target_that_is_not_there_costs_a_few_units_not_all_of_them() {
    let port = server().await;
    let off = run(port, "/gone", false).await;
    let on = run(port, "/gone", true).await;
    assert!(off.skipped.is_empty());
    assert_eq!(on.skipped.len(), 1, "{:?}", on.skipped);
    assert!(
        on.skipped[0].reason.contains("404") && on.skipped[0].units >= 5,
        "{:?}",
        on.skipped
    );
    assert!(
        on.requests * 2 < off.requests,
        "{} against {}",
        on.requests,
        off.requests
    );
    assert!(on.findings.is_empty() && off.findings.is_empty());
}

#[tokio::test]
async fn a_live_target_is_never_pruned_and_still_reports_what_it_has() {
    let port = server().await;
    let r = run(port, "/live", true).await;
    assert!(r.skipped.is_empty());
    assert!(
        r.findings.iter().any(|f| f.check == "active-xss-reflected"),
        "{:?}",
        r.findings
    );
}
