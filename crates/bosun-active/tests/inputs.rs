#![allow(clippy::unwrap_used)]
//! Inputs besides a parameter's value: its name, and the `Referer` a page decodes and prints.

use std::sync::Arc;

use bosun_active::{Control, Options, Report, Strength, Target, scan};
use bosun_http::Engine;
use bosun_proxy::budget::MemoryBudget;
use bosun_scope::{Gate, RuleSpec, Scope, ScopeSpec};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

fn decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        let hex = |x: u8| char::from(x).to_digit(16);
        match b[i] {
            b'%' if i + 2 < b.len() && hex(b[i + 1]).is_some() && hex(b[i + 2]).is_some() => {
                out.push((hex(b[i + 1]).unwrap() * 16 + hex(b[i + 2]).unwrap()) as u8);
                i += 2;
            }
            b'+' => out.push(b' '),
            c => out.push(c),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// A server whose HTML page holds whatever `page` makes of the request's head and body.
async fn server(page: fn(&str, &str) -> String) -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            tokio::spawn(async move {
                let mut buf = vec![0u8; 16384];
                let mut n = 0;
                let (head, body) = loop {
                    let k = s.read(&mut buf[n..]).await.unwrap_or(0);
                    n += k;
                    let text = String::from_utf8_lossy(&buf[..n]).into_owned();
                    if let Some((h, b)) = text.split_once("\r\n\r\n") {
                        let want = h
                            .lines()
                            .find_map(|l| {
                                l.to_ascii_lowercase()
                                    .strip_prefix("content-length: ")?
                                    .parse()
                                    .ok()
                            })
                            .unwrap_or(0);
                        if b.len() >= want {
                            break (h.to_string(), b.to_string());
                        }
                    }
                    if k == 0 {
                        return;
                    }
                };
                let out = format!("<html><body>{}</body></html>", page(&head, &body));
                let reply = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{out}",
                    out.len()
                );
                let _ = s.write_all(reply.as_bytes()).await;
            });
        }
    });
    port
}

async fn run(port: u16, strength: Strength, method: &str, path: &str, body: Option<&str>) -> Report {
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
    let engine = Engine::new(Gate::new(scope), MemoryBudget::new(64 << 20));
    let target = Target {
        method: Some(method.into()),
        url: format!("http://127.0.0.1:{port}{path}"),
        headers: vec![],
        body: body.map(str::to_string),
        content_type: body.map(|_| "application/x-www-form-urlencoded".into()),
        fields: Default::default(),
    };
    let opts = Options {
        checks: vec!["active-xss-reflected".into()],
        strength,
        concurrency: 2,
        ..Options::default()
    };
    scan(&engine, &opts, &[target], Arc::new(()), &Control::new())
        .await
        .unwrap()
}

fn points(r: &Report) -> Vec<&str> {
    r.findings.iter().map(|f| f.point.as_str()).collect()
}

/// The name of the field whose value is `pick`, printed as it is.
fn picked_name(head: &str, body: &str) -> String {
    let query = head
        .lines()
        .next()
        .and_then(|l| l.split(' ').nth(1))
        .and_then(|t| t.split_once('?'))
        .map_or("", |(_, q)| q);
    query
        .split('&')
        .chain(body.split('&'))
        .filter_map(|p| p.split_once('='))
        .find(|(_, v)| *v == "pick")
        .map_or_else(String::new, |(k, _)| decode(k))
}

#[tokio::test]
async fn a_form_fields_name_is_an_input() {
    let port = server(picked_name).await;
    let r = run(port, Strength::Medium, "POST", "/p", Some("q=1&bar=pick")).await;
    assert_eq!(points(&r), ["form-name:bar"]);
}

#[tokio::test]
async fn a_query_parameters_name_is_an_input_except_at_low_strength() {
    let port = server(picked_name).await;
    let r = run(port, Strength::Medium, "GET", "/p?bar=pick", None).await;
    assert_eq!(points(&r), ["query-name:bar"]);
    let r = run(port, Strength::Low, "GET", "/p?bar=pick", None).await;
    assert!(points(&r).is_empty(), "{:?}", r.findings);
}

fn referer(head: &str) -> &str {
    head.lines()
        .find_map(|l| l.strip_prefix("Referer: "))
        .unwrap_or("")
}

#[tokio::test]
async fn a_referer_a_page_decodes_and_prints_is_found_at_the_default_strength() {
    let port = server(|h, _| decode(referer(h))).await;
    let r = run(port, Strength::Medium, "GET", "/p", None).await;
    assert_eq!(points(&r), ["header:Referer"]);
}

/// A browser percent-encodes a Referer's quotes and angle brackets, so a page that prints it as received is not
/// something an attacker's link can use.
#[tokio::test]
async fn a_referer_printed_as_received_is_not_reported_at_the_default_strength() {
    let port = server(|h, _| referer(h).to_string()).await;
    let r = run(port, Strength::Medium, "GET", "/p", None).await;
    assert!(points(&r).is_empty(), "{:?}", r.findings);
}
