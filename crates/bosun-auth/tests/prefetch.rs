#![allow(clippy::unwrap_used)]
//! A login that needs a one-time token from the login page (a CSRF token): the session reads the page first.

use bosun_auth::{Capture, Expiry, LoginMacro, Prefetch, Session};
use bosun_http::{Engine, SendOptions};
use bosun_model::{Scheme, Target};
use bosun_proxy::budget::MemoryBudget;
use bosun_scope::{Gate, RuleSpec, Scope, ScopeSpec};

fn engine() -> Engine {
    let scope = Scope::compile(ScopeSpec {
        include: vec![RuleSpec {
            host: "127.0.0.1".into(),
            allow_private: true,
            ..Default::default()
        }],
        exclude: vec![],
    })
    .unwrap();
    Engine::new(Gate::new(scope), MemoryBudget::new(64 << 20))
}

fn login(t: &Target) -> LoginMacro {
    let body = "token={{token|url}}&user=alice&pass=alicepw";
    LoginMacro {
        target: t.clone(),
        request: format!(
            "POST /csrf/login HTTP/1.1\r\nHost: x\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        )
        .into_bytes(),
        capture: Capture::Cookies,
    }
}

fn prefetch(t: &Target, pattern: &str) -> Prefetch {
    Prefetch {
        target: t.clone(),
        request: b"GET /csrf/login HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n".to_vec(),
        pattern: regex::Regex::new(pattern).unwrap(),
    }
}

#[tokio::test]
async fn a_login_that_needs_a_token_from_the_login_page_signs_in() {
    let tb = bosun_testbed::start("127.0.0.1:0", None).await.unwrap();
    let t = Target::new(Scheme::Http, "127.0.0.1", tb.addr.port());
    // Without the token read first, the testbed refuses the login.
    let plain = Session::new(engine(), login(&t), Expiry::default());
    assert!(plain.headers().await.is_err());

    let e = engine();
    let session = Session::new(e.clone(), login(&t), Expiry::default())
        .with_prefetch(prefetch(&t, r#"name="token" value="([^"]+)""#));
    let (headers, _) = session.headers().await.unwrap();
    let cookie = headers.iter().find(|(k, _)| k == "Cookie").unwrap().1.clone();
    assert!(cookie.contains("sid="), "{cookie}");
    let r = e
        .send(
            &t,
            format!("GET /app HTTP/1.1\r\nHost: x\r\nCookie: {cookie}\r\n\r\n").as_bytes(),
            &SendOptions::default(),
        )
        .await
        .unwrap();
    assert_eq!(r.status, Some(200));
    assert!(String::from_utf8_lossy(&r.response).contains("Welcome alice"));
}

#[tokio::test]
async fn a_login_page_without_the_token_is_an_error_and_is_not_retried() {
    let tb = bosun_testbed::start("127.0.0.1:0", None).await.unwrap();
    let t = Target::new(Scheme::Http, "127.0.0.1", tb.addr.port());
    let session = Session::new(engine(), login(&t), Expiry::default())
        .with_prefetch(prefetch(&t, r#"name="nope" value="([^"]+)""#));
    let err = session.headers().await.unwrap_err().to_string();
    assert!(err.contains("no token matching"), "{err}");
    assert!(session.headers().await.is_err());
    assert_eq!(session.sign_ins(), 1);
}
