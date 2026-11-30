#![allow(clippy::unwrap_used)]
//! Parameter batches and signed-in runs against the testbed.

use std::sync::Arc;

use bosun_auth::{Capture, Expiry, LoginMacro, Session};
use bosun_crawl::Stop;
use bosun_discover::{Mode, Options, discover, discover_with_session};
use bosun_http::Engine;
use bosun_model::{Scheme, Target};
use bosun_proxy::budget::MemoryBudget;
use bosun_scope::{Gate, RuleSpec, Scope, ScopeSpec};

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

#[tokio::test]
async fn parameter_batches_find_the_same_name_in_far_fewer_requests() {
    let tb = bosun_testbed::start("127.0.0.1:0", None).await.unwrap();
    let port = tb.addr.port();
    let e = engine(port);
    let words: Vec<String> = (0..60)
        .map(|i| {
            if i == 37 {
                "debug".to_string()
            } else {
                format!("field{i}")
            }
        })
        .collect();
    let run = |batch: u32| {
        let (e, words) = (e.clone(), words.clone());
        async move {
            let o = Options {
                base: format!("http://127.0.0.1:{port}/tool"),
                mode: Mode::Params,
                words,
                batch,
                ..Options::default()
            };
            discover(&e, &o, &(), &Stop::new()).await.unwrap()
        }
    };
    let single = run(1).await;
    let batched = run(20).await;
    for r in [&single, &batched] {
        let names: Vec<_> = r.hits.iter().map(|h| h.word.as_str()).collect();
        assert_eq!(names, ["debug"], "{:?}", r.hits);
        assert!(r.error.is_none());
    }
    assert!(
        batched.requests * 2 < single.requests,
        "{} batched against {} single",
        batched.requests,
        single.requests
    );
    // A batch of 0 or 101 is refused.
    for batch in [0, 101] {
        let o = Options {
            base: format!("http://127.0.0.1:{port}/tool"),
            mode: Mode::Params,
            batch,
            ..Options::default()
        };
        assert!(discover(&e, &o, &(), &Stop::new()).await.is_err());
    }
}

#[tokio::test]
async fn the_built_in_lists_are_big_and_still_find_the_planted_content() {
    assert!(bosun_discover::PATHS.len() >= 500 && bosun_discover::PARAMS.len() >= 300);
    let mut seen = std::collections::HashSet::new();
    assert!(
        bosun_discover::PATHS.iter().all(|w| seen.insert(*w)),
        "a path is listed twice"
    );
    let tb = bosun_testbed::start("127.0.0.1:0", None).await.unwrap();
    let port = tb.addr.port();
    let e = engine(port);
    let o = Options {
        base: format!("http://127.0.0.1:{port}/"),
        max_depth: 0,
        max_requests: 5000,
        ..Options::default()
    };
    let r = discover(&e, &o, &(), &Stop::new()).await.unwrap();
    let words: Vec<&str> = r.hits.iter().map(|h| h.word.as_str()).collect();
    for want in ["admin", "backup.zip", ".git/HEAD", "admin/config"] {
        assert!(words.contains(&want), "{want} missing from {words:?}");
    }
    let o = Options {
        base: format!("http://127.0.0.1:{port}/tool"),
        mode: Mode::Params,
        batch: 25,
        ..Options::default()
    };
    let r = discover(&e, &o, &(), &Stop::new()).await.unwrap();
    let names: Vec<&str> = r.hits.iter().map(|h| h.word.as_str()).collect();
    assert_eq!(names, ["debug"], "{:?}", r.hits);
}

#[tokio::test]
async fn a_signed_in_run_finds_what_only_a_session_can_see() {
    let tb = bosun_testbed::start("127.0.0.1:0", None).await.unwrap();
    let port = tb.addr.port();
    let e = engine(port);
    let o = Options {
        base: format!("http://127.0.0.1:{port}/app/"),
        words: ["ledger", "nothing-here"].map(String::from).to_vec(),
        max_depth: 0,
        ..Options::default()
    };
    let r = discover(&e, &o, &(), &Stop::new()).await.unwrap();
    assert!(r.hits.is_empty(), "{:?}", r.hits);

    let body = "user=alice&pass=alicepw";
    let request = format!(
        "POST /login HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let target = Target::new(Scheme::Http, "127.0.0.1", port);
    let session = Arc::new(Session::new(
        e.clone(),
        LoginMacro {
            target: target.clone(),
            request: request.clone().into_bytes(),
            capture: Capture::Cookies,
        },
        Expiry::default(),
    ));
    let r = discover_with_session(&e, &o, &(), &Stop::new(), Some(session.clone()))
        .await
        .unwrap();
    let found: Vec<&str> = r.hits.iter().map(|h| h.word.as_str()).collect();
    assert_eq!(found, ["ledger"], "{found:?} {:?}", r.error);
    assert!(r.hits[0].url.ends_with("/app/ledger"));
    assert_eq!(session.sign_ins(), 1);

    // A wrong password ends the run with the reason, instead of being tried word after word.
    let bad = request
        .replace("alicepw", "wrong")
        .replace("Content-Length: 23", "Content-Length: 21");
    let session = Arc::new(Session::new(
        e.clone(),
        LoginMacro {
            target,
            request: bad.into_bytes(),
            capture: Capture::Cookies,
        },
        Expiry::default(),
    ));
    let r = discover_with_session(&e, &o, &(), &Stop::new(), Some(session))
        .await
        .unwrap();
    assert!(r.hits.is_empty() && r.stopped, "{:?} {:?}", r.hits, r.error);
}
