#![allow(clippy::unwrap_used)]
//! A point whose value never changes the page is not given the differential checks; one that does is.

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

/// `/static` shows one page whatever it is sent. `/item?id=` is a blind SQL injection: a quote breaks the query
/// (an empty page), and a false condition gives an empty page too.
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
                let path = line.split(' ').nth(1).unwrap_or("");
                let body = if path.starts_with("/item") {
                    let id = decode(path.split("id=").nth(1).unwrap_or(""));
                    let broken = id.contains('\'') || id.contains('"');
                    let falsy = id.contains("1=2") || id.contains("2=3");
                    if broken || falsy {
                        "<html><body>no such item</body></html>"
                    } else {
                        "<html><body>item: a rowing boat</body></html>"
                    }
                } else {
                    "<html><body>hello, the same page every time</body></html>"
                };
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

async fn run(port: u16, path: &str, prune: bool) -> Report {
    scan(
        &engine(port),
        &Options {
            checks: [
                "active-sqli-error",
                "active-xss-reflected",
                "active-sqli-boolean",
                "active-xpath-injection",
                "active-ldap-injection",
                "active-timing-hint",
            ]
            .map(String::from)
            .to_vec(),
            concurrency: 1,
            strength: Strength::Medium,
            prune,
            ..Options::default()
        },
        &[Target {
            method: None,
            url: format!("http://127.0.0.1:{port}{path}"),
            headers: vec![],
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

fn boolean_requests(r: &Report) -> u64 {
    [
        "active-sqli-boolean",
        "active-xpath-injection",
        "active-ldap-injection",
    ]
    .iter()
    .map(|c| r.answers.by_check.get(*c).copied().unwrap_or(0))
    .sum()
}

#[tokio::test]
async fn a_point_that_ignores_its_value_is_not_given_the_boolean_checks() {
    let port = server().await;
    let off = run(port, "/static?a=1&b=2", false).await;
    let on = run(port, "/static?a=1&b=2", true).await;
    assert!(boolean_requests(&off) > 20, "{:?}", off.answers.by_check);
    // Only the LDAP error probes go out, two on each value: no earlier check sends a bracket.
    assert_eq!(boolean_requests(&on), 4, "{:?}", on.answers.by_check);
    assert_eq!(on.answers.by_check.get("active-ldap-injection"), Some(&4));
    // Both values and both names.
    assert_eq!(on.answers.inert_points, 4);
    assert!(on.requests < off.requests);
    assert!(on.findings.is_empty() && off.findings.is_empty());
}

#[tokio::test]
async fn a_point_that_reacts_still_gets_them_and_the_injection_is_found() {
    let port = server().await;
    let on = run(port, "/item?id=1", true).await;
    // Only the name: `/item` answers the same without an `id`.
    assert_eq!(on.answers.inert_points, 1);
    assert!(boolean_requests(&on) > 0);
    assert!(
        on.findings.iter().any(|f| f.check == "active-sqli-boolean"),
        "{:?}",
        on.findings.iter().map(|f| &f.check).collect::<Vec<_>>()
    );
}
