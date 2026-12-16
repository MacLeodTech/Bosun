#![allow(clippy::unwrap_used)]

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bosun_http::{Engine, Pace, SendOptions};
use bosun_model::{Scheme, Target};
use bosun_proxy::budget::MemoryBudget;
use bosun_scope::{Gate, RuleSpec, Scope, ScopeSpec};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::mpsc;

/// A server that records what each connection sent (until it goes quiet) and answers with `reply`.
struct Server {
    addr: SocketAddr,
}

async fn server(reply: Vec<u8>) -> Server {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let (tx, _seen) = mpsc::unbounded_channel::<Vec<u8>>();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = l.accept().await else { return };
            let (tx, reply) = (tx.clone(), reply.clone());
            tokio::spawn(async move {
                let mut got = Vec::new();
                let mut buf = [0u8; 4096];
                while let Ok(Ok(n)) = tokio::time::timeout(Duration::from_millis(150), s.read(&mut buf)).await
                {
                    if n == 0 {
                        break;
                    }
                    got.extend_from_slice(&buf[..n]);
                }
                let _ = tx.send(got);
                let _ = s.write_all(&reply).await;
                let _ = s.shutdown().await;
            });
        }
    });
    Server { addr }
}

fn rule(host: &str, allow_private: bool) -> RuleSpec {
    RuleSpec {
        host: host.into(),
        allow_private,
        ..Default::default()
    }
}

fn engine_for(hosts: &[&str]) -> Engine {
    let scope = Scope::compile(ScopeSpec {
        include: hosts.iter().map(|h| rule(h, true)).collect(),
        exclude: vec![],
    })
    .unwrap();
    Engine::new(Gate::new(scope), MemoryBudget::new(64 << 20))
}

fn target(addr: SocketAddr) -> Target {
    Target::new(Scheme::Http, addr.ip().to_string(), addr.port())
}

const OK: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello";
const LIMITED: &[u8] =
    b"HTTP/1.1 429 Too Many Requests\r\nRetry-After: 1\r\nX-RateLimit-Limit: 60\r\nContent-Length: 0\r\n\r\n";

fn paced(p: &Pace) -> SendOptions {
    SendOptions {
        pace: Some(p.clone()),
        ..Default::default()
    }
}

#[tokio::test]
async fn sends_to_one_host_wait_for_their_slot_when_a_pace_is_set() {
    let srv = server(OK.to_vec()).await;
    let e = Arc::new(engine_for(&["127.0.0.1"]));
    let t = target(srv.addr);
    let p = Pace::new(10, Duration::from_secs(1));
    let started = Instant::now();
    let mut all = Vec::new();
    for _ in 0..5 {
        let (e, t, o) = (e.clone(), t.clone(), paced(&p));
        all.push(tokio::spawn(async move {
            e.send(&t, b"GET / HTTP/1.1\r\nHost: a\r\n\r\n", &o).await
        }));
    }
    for a in all {
        assert_eq!(a.await.unwrap().unwrap().status, Some(200));
    }
    // Five requests at ten a second start 400 ms apart from first to last, however fast the server is.
    assert!(
        started.elapsed() >= Duration::from_millis(400),
        "{:?}",
        started.elapsed()
    );
    assert_eq!(p.stats().requests, 5);
}

#[tokio::test]
async fn a_429_slows_the_pace_and_the_announced_limit_is_learned() {
    let srv = server(LIMITED.to_vec()).await;
    let e = engine_for(&["127.0.0.1"]);
    let p = Pace::new(10, Duration::from_secs(1));
    let ex = e
        .send(
            &target(srv.addr),
            b"GET / HTTP/1.1\r\nHost: a\r\n\r\n",
            &paced(&p),
        )
        .await
        .unwrap();
    assert_eq!(ex.status, Some(429));
    let s = p.stats();
    assert_eq!((s.limited, s.interval_ms, s.announced_limit), (1, 200, Some(60)));
    // The next send waits out the Retry-After.
    let t = Instant::now();
    let _ = e
        .send(
            &target(srv.addr),
            b"GET / HTTP/1.1\r\nHost: a\r\n\r\n",
            &paced(&p),
        )
        .await;
    assert!(t.elapsed() >= Duration::from_millis(900), "{:?}", t.elapsed());
}

#[tokio::test]
async fn without_a_pace_nothing_waits() {
    let srv = server(OK.to_vec()).await;
    let e = engine_for(&["127.0.0.1"]);
    let t = Instant::now();
    e.send(
        &target(srv.addr),
        b"GET / HTTP/1.1\r\nHost: a\r\n\r\n",
        &SendOptions::default(),
    )
    .await
    .unwrap();
    assert!(t.elapsed() < Duration::from_millis(900));
}
