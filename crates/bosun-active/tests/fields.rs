#![allow(clippy::unwrap_used)]
//! What a form says a field is decides what is sent to it: a button's label gets no injection check, and a field
//! that is one of a fixed set gets only the cheap ones.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use bosun_active::{Control, Options, Report, Strength, Target, scan};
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

/// Echoes `q`, `submit` and `color`, so every point changes the answer, and keeps each request line it was sent.
async fn server() -> (u16, Arc<Mutex<Vec<String>>>) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let seen: Arc<Mutex<Vec<String>>> = Arc::default();
    let log = seen.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = l.accept().await else { return };
            let log = log.clone();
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
                log.lock().unwrap().push(line.clone());
                let query = line
                    .split_whitespace()
                    .nth(1)
                    .and_then(|u| u.split_once('?'))
                    .map_or("", |(_, q)| q);
                let body = format!("<p>{query}</p>");
                let reply = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(reply.as_bytes()).await;
            });
        }
    });
    (port, seen)
}

async fn run(port: u16, fields: &[(&str, &str)], strength: Strength) -> Report {
    let t = Target {
        url: format!("http://127.0.0.1:{port}/f?q=boat&submit=Submit&color=red"),
        fields: fields
            .iter()
            .map(|(n, k)| ((*n).to_string(), (*k).to_string()))
            .collect::<BTreeMap<_, _>>(),
        ..Target::default()
    };
    let o = Options {
        checks: vec![
            "active-sqli-error".into(),
            "active-sqli-boolean".into(),
            "active-sqli-time".into(),
        ],
        concurrency: 1,
        strength,
        ..Options::default()
    };
    scan(&engine(port), &o, &[t], Arc::new(()), &Control::new())
        .await
        .unwrap()
}

/// How many requests changed `name`'s value from the form's.
fn changed(seen: &Mutex<Vec<String>>, name: &str, was: &str) -> usize {
    seen.lock()
        .unwrap()
        .iter()
        .filter(|l| {
            l.split_whitespace()
                .nth(1)
                .and_then(|u| u.split_once('?'))
                .is_some_and(|(_, q)| {
                    q.split('&')
                        .find_map(|p| p.strip_prefix(&format!("{name}=")))
                        .is_some_and(|v| v != was)
                })
        })
        .count()
}

#[tokio::test]
async fn a_buttons_label_gets_no_injection_check() {
    let (port, seen) = server().await;
    let r = run(
        port,
        &[("q", "text"), ("submit", "submit"), ("color", "text")],
        Strength::Medium,
    )
    .await;
    assert_eq!(
        changed(&seen, "submit", "Submit"),
        0,
        "{:?}",
        seen.lock().unwrap()
    );
    assert!(changed(&seen, "q", "boat") > 0);
    assert_eq!(r.answers.fixed_points, 1, "{:?}", r.answers);
    // Without what the form says, the button is tested like any value.
    let (port, seen) = server().await;
    let r = run(port, &[], Strength::Medium).await;
    assert!(changed(&seen, "submit", "Submit") > 0);
    assert_eq!(r.answers.fixed_points, 0);
}

/// How often `color` was changed by a scan with these checks, when the form says it is a `kind`.
async fn changes_of_color(kind: &str, checks: &[&str]) -> (usize, u64) {
    let (port, seen) = server().await;
    let t = Target {
        url: format!("http://127.0.0.1:{port}/f?color=red"),
        fields: [("color".to_string(), kind.to_string())].into_iter().collect(),
        ..Target::default()
    };
    let o = Options {
        checks: checks.iter().map(|c| (*c).to_string()).collect(),
        concurrency: 1,
        strength: Strength::Medium,
        ..Options::default()
    };
    let r = scan(&engine(port), &o, &[t], Arc::new(()), &Control::new())
        .await
        .unwrap();
    (changed(&seen, "color", "red"), r.answers.choice_points)
}

#[tokio::test]
async fn a_field_that_is_one_of_a_fixed_set_still_gets_sql_injection() {
    let checks = ["active-sqli-error", "active-sqli-boolean", "active-sqli-time"];
    let (select, left_out) = changes_of_color("select", &checks).await;
    let (text, _) = changes_of_color("text", &checks).await;
    assert_eq!(select, text);
    assert_eq!(left_out, 0);
}

#[tokio::test]
async fn a_fixed_set_field_is_still_left_out_of_xpath_and_ldap() {
    let checks = ["active-xpath-injection", "active-ldap-injection"];
    let (few, left_out) = changes_of_color("select", &checks).await;
    let (many, _) = changes_of_color("text", &checks).await;
    assert!(few > 0, "{few}");
    assert!(few * 3 < many, "{few} against {many}");
    assert_eq!(left_out, 1);
}

#[tokio::test]
async fn an_anti_forgery_token_in_a_hidden_field_is_left_alone_but_any_other_hidden_field_is_not() {
    let (port, seen) = server().await;
    let t = Target {
        url: format!("http://127.0.0.1:{port}/f?csrf_token=abcdef0123456789&item=7"),
        fields: [("csrf_token", "hidden"), ("item", "hidden")]
            .iter()
            .map(|(n, k)| ((*n).to_string(), (*k).to_string()))
            .collect(),
        ..Target::default()
    };
    let o = Options {
        checks: vec!["active-sqli-error".into()],
        concurrency: 1,
        strength: Strength::Medium,
        ..Options::default()
    };
    let r = scan(&engine(port), &o, &[t], Arc::new(()), &Control::new())
        .await
        .unwrap();
    assert_eq!(changed(&seen, "csrf_token", "abcdef0123456789"), 0);
    assert!(changed(&seen, "item", "7") > 0);
    assert_eq!(r.answers.fixed_points, 1);
}
