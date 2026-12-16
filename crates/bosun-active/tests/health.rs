#![allow(clippy::unwrap_used)]
//! A host that throttles the scan: the throttled answers never reach a check, the request is sent again, and a
//! host that keeps refusing leaves its units reported as not verified instead of clean.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use bosun_active::{Control, Options, Target, scan};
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

/// A server that answers `429` (with `Retry-After: 0`) to the first `throttle` requests (all of them when
/// `u64::MAX`) and then echoes the `q` parameter into an HTML page.
async fn server(throttle: u64) -> (u16, Arc<AtomicU64>) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let hits = Arc::new(AtomicU64::new(0));
    let h = hits.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = l.accept().await else { return };
            let h = h.clone();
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
                let nth = h.fetch_add(1, Ordering::SeqCst);
                let reply = if nth < throttle {
                    "HTTP/1.1 429 Too Many Requests\r\nRetry-After: 0\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        .to_string()
                } else {
                    let line = head.lines().next().unwrap_or("");
                    let q = line
                        .split("q=")
                        .nth(1)
                        .and_then(|r| r.split(' ').next())
                        .unwrap_or("")
                        .replace("%27", "'")
                        .replace("%22", "\"")
                        .replace("%3C", "<")
                        .replace("%3E", ">");
                    let body = format!("<html><body>you said {q}</body></html>");
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    )
                };
                let _ = s.write_all(reply.as_bytes()).await;
            });
        }
    });
    (port, hits)
}

fn target(port: u16) -> Target {
    Target {
        method: None,
        url: format!("http://127.0.0.1:{port}/search?q=boat"),
        headers: vec![],
        body: None,
        content_type: None,
        fields: Default::default(),
    }
}

fn opts() -> Options {
    Options {
        checks: vec!["active-xss-reflected".into()],
        concurrency: 2,
        ..Options::default()
    }
}

#[tokio::test]
async fn throttled_answers_are_sent_again_and_never_judged() {
    let (port, _hits) = server(3).await;
    let r = scan(
        &engine(port),
        &opts(),
        &[target(port)],
        Arc::new(()),
        &Control::new(),
    )
    .await
    .unwrap();
    // The reflection is found although the first three answers were refusals.
    assert!(
        r.findings.iter().any(|f| f.check == "active-xss-reflected"),
        "{:?}",
        r.findings
    );
    assert!(r.answers.retries >= 3, "{:?}", r.answers);
    assert_eq!(r.answers.by_status.get(&429), Some(&3));
    assert_eq!(r.answers.gave_up, 0);
    assert!(r.answers.backoffs >= 1);
    assert_eq!((r.retried_units, r.unverified_units), (0, 0));
}

#[tokio::test]
async fn a_host_that_refuses_everything_leaves_its_units_unverified_not_clean() {
    let (port, _hits) = server(u64::MAX).await;
    let r = scan(
        &engine(port),
        &opts(),
        &[target(port)],
        Arc::new(()),
        &Control::new(),
    )
    .await
    .unwrap();
    assert!(r.findings.is_empty());
    assert!(r.answers.gave_up > 0, "{:?}", r.answers);
    assert!(r.retried_units > 0, "the units were run again");
    assert_eq!(
        r.unverified_units, r.retried_units,
        "and still could not be verified"
    );
    assert!(r.unverified[0].contains("/search"), "{:?}", r.unverified);
    assert_eq!(r.answers.by_status.keys().copied().collect::<Vec<_>>(), vec![429]);
}

#[tokio::test]
async fn a_unit_that_was_throttled_is_run_again_and_finds_what_it_would_have_found() {
    // Throttled for longer than one unit's tries (five requests), so the first run gives up; the second run does not.
    let (port, _hits) = server(5).await;
    let r = scan(
        &engine(port),
        &Options {
            concurrency: 1,
            // Low strength skips the cookie probe before the units, which would take the refusals.
            strength: bosun_active::Strength::Low,
            ..opts()
        },
        &[target(port)],
        Arc::new(()),
        &Control::new(),
    )
    .await
    .unwrap();
    assert!(r.retried_units > 0, "{r:?}");
    assert_eq!(r.unverified_units, 0);
    let n = r
        .findings
        .iter()
        .filter(|f| f.check == "active-xss-reflected")
        .count();
    assert!(n >= 1);
}
