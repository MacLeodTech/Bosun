#![allow(clippy::unwrap_used)]
//! A form post that carries a single-use anti-CSRF token: without a fresh token every probe is refused and nothing
//! can be found; with one the scan reads the form page before each post and finds the flaw.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use bosun_active::{Control, Options, Strength, Target, scan};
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
    s.replace('+', " ")
        .replace("%27", "'")
        .replace("%22", "\"")
        .replace("%3C", "<")
        .replace("%3E", ">")
}

/// `GET /form` hands out a new token (the server keeps only the latest); `POST /post` takes it once, and echoes `q`.
/// With `stable` the token never changes.
async fn server(stable: bool) -> (u16, Arc<AtomicU64>) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let state: Arc<Mutex<(u64, Option<String>)>> = Arc::default();
    let reads = Arc::new(AtomicU64::new(0));
    let counted = reads.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = l.accept().await else { return };
            let state = state.clone();
            let reads = counted.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 16384];
                let mut n = 0;
                let (head_end, len) = loop {
                    let Ok(k) = s.read(&mut buf[n..]).await else {
                        return;
                    };
                    if k == 0 {
                        return;
                    }
                    n += k;
                    if let Some(i) = buf[..n].windows(4).position(|w| w == b"\r\n\r\n") {
                        let head = String::from_utf8_lossy(&buf[..i]).to_ascii_lowercase();
                        let len = head
                            .lines()
                            .find_map(|l| l.strip_prefix("content-length:"))
                            .and_then(|v| v.trim().parse::<usize>().ok())
                            .unwrap_or(0);
                        if n >= i + 4 + len {
                            break (i + 4, len);
                        }
                    }
                };
                let head = String::from_utf8_lossy(&buf[..head_end]).into_owned();
                let body = String::from_utf8_lossy(&buf[head_end..head_end + len]).into_owned();
                let hdr = |name: &str| {
                    head.lines().find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        k.eq_ignore_ascii_case(name).then(|| v.trim().to_string())
                    })
                };
                let reply = if head.starts_with("GET /dsub") {
                    // Double submit: the token is a cookie only, new on every read; the latest one is the good one.
                    let mut st = state.lock().unwrap();
                    st.0 += 1;
                    st.1 = Some(format!("ds{:010}", st.0));
                    let page = "<form method=post action=/dsub><input name=q></form>";
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nSet-Cookie: XSRF={}; Path=/\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{page}",
                        st.1.clone().unwrap(),
                        page.len()
                    )
                } else if head.starts_with("POST /dsub") {
                    let st = state.lock().unwrap();
                    let cookie = hdr("cookie").and_then(|c| {
                        c.split(';')
                            .find_map(|p| p.trim().strip_prefix("XSRF=").map(str::to_string))
                    });
                    if cookie.is_some() && cookie == hdr("x-xsrf-token") && cookie == st.1 {
                        ok(&format!(
                            "<p>you said {}</p>",
                            body.strip_prefix("q=").map(decode).unwrap_or_default()
                        ))
                    } else {
                        "HTTP/1.1 403 Forbidden\r\nContent-Length: 20\r\nConnection: close\r\n\r\nCSRF token incorrect"
                            .to_string()
                    }
                } else if head.starts_with("GET /form") {
                    reads.fetch_add(1, Ordering::SeqCst);
                    let mut st = state.lock().unwrap();
                    if !stable || st.1.is_none() {
                        st.0 += 1;
                        st.1 = Some(format!("tok{}", st.0));
                    }
                    let page = format!(
                        "<meta name=\"csrf-token\" content=\"{0}\"><form method=post action=/post><input type=hidden name=user_token value=\"{0}\"><input name=q></form>",
                        st.1.clone().unwrap()
                    );
                    ok(&page)
                } else if head.starts_with("POST /post")
                    || head.starts_with("POST /json")
                    || head.starts_with("POST /header")
                {
                    let field = |name: &str| {
                        if head.starts_with("POST /json") {
                            let key = if name == "user_token" { "csrfToken" } else { name };
                            serde_json::from_str::<serde_json::Value>(&body)
                                .ok()
                                .and_then(|v| v.get(key).and_then(|x| x.as_str().map(str::to_string)))
                        } else if name == "user_token" && head.starts_with("POST /header") {
                            head.lines().find_map(|l| {
                                let (k, v) = l.split_once(':')?;
                                k.eq_ignore_ascii_case("x-csrf-token")
                                    .then(|| v.trim().to_string())
                            })
                        } else {
                            body.split('&')
                                .find_map(|p| p.strip_prefix(&format!("{name}=")))
                                .map(decode)
                        }
                    };
                    let mut st = state.lock().unwrap();
                    if field("user_token").is_some() && field("user_token") == st.1 {
                        if !stable {
                            st.1 = None;
                        }
                        ok(&format!("<p>you said {}</p>", field("q").unwrap_or_default()))
                    } else {
                        "HTTP/1.1 403 Forbidden\r\nContent-Length: 20\r\nConnection: close\r\n\r\nCSRF token incorrect"
                            .to_string()
                    }
                } else {
                    "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string()
                };
                let _ = s.write_all(reply.as_bytes()).await;
            });
        }
    });
    (port, reads)
}

fn ok(body: &str) -> String {
    format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
}

fn target(port: u16) -> Target {
    Target {
        method: Some("POST".into()),
        url: format!("http://127.0.0.1:{port}/post"),
        headers: vec![("Referer".into(), format!("http://127.0.0.1:{port}/form"))],
        body: Some("q=boat&user_token=stale".into()),
        content_type: Some("application/x-www-form-urlencoded".into()),
        fields: Default::default(),
    }
}

fn opts(csrf: bool) -> Options {
    Options {
        checks: vec!["active-xss-reflected".into()],
        concurrency: 4,
        strength: Strength::Low,
        csrf,
        ..Options::default()
    }
}

#[tokio::test]
async fn a_single_use_token_is_refreshed_before_each_post() {
    let (port, reads) = server(false).await;
    let r = scan(
        &engine(port),
        &opts(true),
        &[target(port)],
        Arc::new(()),
        &Control::new(),
    )
    .await
    .unwrap();
    assert!(
        r.findings
            .iter()
            .any(|f| f.check == "active-xss-reflected" && f.point == "form:q"),
        "{r:?}"
    );
    assert!(r.answers.csrf_refreshes > 0, "{:?}", r.answers);
    assert!(reads.load(Ordering::SeqCst) >= r.answers.csrf_refreshes);
}

#[tokio::test]
async fn a_token_that_does_not_change_is_read_once() {
    let (port, reads) = server(true).await;
    let r = scan(
        &engine(port),
        &opts(true),
        &[target(port)],
        Arc::new(()),
        &Control::new(),
    )
    .await
    .unwrap();
    assert!(
        r.findings.iter().any(|f| f.check == "active-xss-reflected"),
        "{r:?}"
    );
    // Two reads to see that it is stable, then it is reused: far fewer page reads than posts.
    assert!(r.answers.csrf_refreshes >= 1, "{:?}", r.answers);
    assert_eq!(reads.load(Ordering::SeqCst), 2, "{r:?}");
}

#[tokio::test]
async fn without_a_fresh_token_every_probe_is_refused() {
    let (port, _) = server(false).await;
    let r = scan(
        &engine(port),
        &opts(false),
        &[target(port)],
        Arc::new(()),
        &Control::new(),
    )
    .await
    .unwrap();
    assert!(r.findings.is_empty(), "{:?}", r.findings);
    assert_eq!(r.answers.csrf_refreshes, 0);
}

/// A debug build reserves each `.await` site's full future size in the caller's stack frame, so a scan whose futures
/// nest (check, send, session, token fetch) once overflowed the 2 MB default. Run one on a stack well under that: the
/// boxing in `checks::step`, `checks::boxed` and `send_once` keeps it small, and a change that undoes it fails here.
#[test]
fn a_scan_fits_in_a_small_stack() {
    let t = std::thread::Builder::new()
        .stack_size(384 * 1024)
        .spawn(|| {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(async {
                let (port, _) = server(false).await;
                scan(
                    &engine(port),
                    &opts(true),
                    &[target(port)],
                    Arc::new(()),
                    &Control::new(),
                )
                .await
                .unwrap()
                .answers
                .csrf_refreshes
            })
        })
        .unwrap();
    assert!(t.join().unwrap() > 0);
}

async fn finds_xss(t: Target, port: u16) -> Vec<String> {
    let r = scan(&engine(port), &opts(true), &[t], Arc::new(()), &Control::new())
        .await
        .unwrap();
    assert!(r.answers.csrf_refreshes > 0, "{:?}", r.answers);
    r.findings
        .iter()
        .map(|f| format!("{} {}", f.check, f.point))
        .collect()
}

#[tokio::test]
async fn a_token_in_a_json_body_is_refreshed_too() {
    let (port, _) = server(false).await;
    let t = Target {
        method: Some("POST".into()),
        url: format!("http://127.0.0.1:{port}/json"),
        headers: vec![("Referer".into(), format!("http://127.0.0.1:{port}/form"))],
        body: Some(r#"{"q":"boat","csrfToken":"stale"}"#.into()),
        content_type: Some("application/json".into()),
        fields: Default::default(),
    };
    let found = finds_xss(t, port).await;
    assert!(
        found.iter().any(|f| f.starts_with("active-xss-reflected")),
        "{found:?}"
    );
}

#[tokio::test]
async fn a_token_in_a_header_is_refreshed_too() {
    let (port, _) = server(false).await;
    let mut t = target(port);
    t.url = format!("http://127.0.0.1:{port}/header");
    t.body = Some("q=boat".into());
    t.headers.push(("X-CSRF-Token".into(), "stale".into()));
    let found = finds_xss(t, port).await;
    assert!(
        found.iter().any(|f| f.starts_with("active-xss-reflected")),
        "{found:?}"
    );
}

#[tokio::test]
async fn a_token_that_is_also_a_cookie_is_refreshed_in_both_places() {
    let (port, _) = server(false).await;
    let t = Target {
        method: Some("POST".into()),
        url: format!("http://127.0.0.1:{port}/dsub"),
        headers: vec![
            ("Referer".into(), format!("http://127.0.0.1:{port}/dsub")),
            ("Cookie".into(), "XSRF=stale000000001".into()),
            ("X-XSRF-Token".into(), "stale000000001".into()),
        ],
        body: Some("q=boat".into()),
        content_type: Some("application/x-www-form-urlencoded".into()),
        fields: Default::default(),
    };
    let found = finds_xss(t, port).await;
    assert!(
        found.iter().any(|f| f.starts_with("active-xss-reflected")),
        "{found:?}"
    );
}
