#![allow(clippy::unwrap_used)]
//! The probes of a scan share connections; a request sent without the session does not.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use bosun_active::{Control, Options, Report, Target, scan};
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

#[derive(Default)]
struct Seen {
    connections: AtomicUsize,
    requests: AtomicUsize,
    /// For each `TRACE` request (sent without the session): how many requests its connection had carried before it.
    trace_after: Mutex<Vec<usize>>,
}

/// A server that keeps a connection open until it is asked to close it.
async fn server(seen: Arc<Seen>) -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = l.accept().await else { return };
            seen.connections.fetch_add(1, Ordering::SeqCst);
            let seen = seen.clone();
            tokio::spawn(async move {
                let mut buf: Vec<u8> = Vec::new();
                let mut served = 0;
                loop {
                    let end = loop {
                        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            break i + 4;
                        }
                        if s.read_buf(&mut buf).await.unwrap_or(0) == 0 {
                            return;
                        }
                    };
                    let head = String::from_utf8_lossy(&buf[..end]).to_ascii_lowercase();
                    let length: usize = head
                        .split("content-length:")
                        .nth(1)
                        .and_then(|v| v.lines().next()?.trim().parse().ok())
                        .unwrap_or(0);
                    while buf.len() < end + length {
                        if s.read_buf(&mut buf).await.unwrap_or(0) == 0 {
                            return;
                        }
                    }
                    buf.drain(..end + length);
                    seen.requests.fetch_add(1, Ordering::SeqCst);
                    if head.starts_with("trace ") {
                        seen.trace_after.lock().unwrap().push(served);
                    }
                    served += 1;
                    let body = "<html><body>hello</body></html>";
                    let reply = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\n\r\n{body}",
                        body.len()
                    );
                    if s.write_all(reply.as_bytes()).await.is_err() || head.contains("connection: close") {
                        return;
                    }
                }
            });
        }
    });
    port
}

#[tokio::test]
async fn probes_share_connections_and_requests_without_the_session_do_not() {
    let seen = Arc::new(Seen::default());
    let port = server(seen.clone()).await;
    let target = Target {
        method: None,
        url: format!("http://127.0.0.1:{port}/item?id=1&q=two"),
        headers: vec![],
        body: None,
        content_type: None,
        fields: Default::default(),
    };
    let report: Report = scan(
        &engine(port),
        &Options::default(),
        &[target],
        Arc::new(()),
        &Control::new(),
    )
    .await
    .unwrap();
    assert!(report.requests > 50, "{}", report.requests);
    let (c, r) = (
        seen.connections.load(Ordering::SeqCst),
        seen.requests.load(Ordering::SeqCst),
    );
    assert!(c * 4 < r, "{c} connections for {r} requests");
    let trace = seen.trace_after.lock().unwrap().clone();
    assert!(!trace.is_empty() && trace.iter().all(|n| *n == 0), "{trace:?}");
}

#[test]
fn a_scan_keeps_four_requests_in_flight_unless_told_otherwise() {
    assert_eq!(Options::default().concurrency, 4);
}
