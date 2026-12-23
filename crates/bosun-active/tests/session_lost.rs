#![allow(clippy::unwrap_used)]
//! A scan whose session ends: answers that say so (a redirect to the login page) never reach a check or the pruning,
//! their units run again, and a scan with no login to renew the session stops and says why.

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

/// A server that answers with a redirect to the login page for the requests numbered `from` up to (not including)
/// `to`, and otherwise echoes the `q` parameter into an HTML page.
async fn server(from: u64, to: u64) -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let hits = Arc::new(AtomicU64::new(0));
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = l.accept().await else { return };
            let h = hits.clone();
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
                let reply = if nth >= from && nth < to {
                    "HTTP/1.1 302 Found\r\nLocation: /login?next=/search\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        .to_string()
                } else {
                    let line = head.lines().next().unwrap_or("");
                    let q = line
                        .split("q=")
                        .nth(1)
                        .and_then(|r| r.split(['&', ' ']).next())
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
    port
}

fn target(port: u16, query: &str) -> Target {
    Target {
        method: None,
        url: format!("http://127.0.0.1:{port}/search?{query}"),
        headers: vec![],
        body: None,
        content_type: None,
        fields: Default::default(),
    }
}

fn opts(logged_out: bool) -> Options {
    Options {
        checks: vec!["active-xss-reflected".into()],
        concurrency: 2,
        strength: bosun_active::Strength::Low,
        logged_out: logged_out.then(|| bosun_auth::Expiry {
            statuses: vec![],
            redirect_contains: Some("login".into()),
            body_contains: None,
            logged_in_contains: None,
        }),
        ..Options::default()
    }
}

#[tokio::test]
async fn a_session_that_ends_for_a_while_is_judged_by_nobody_and_its_units_run_again() {
    let port = server(0, 1).await;
    let r = scan(
        &engine(port),
        &opts(true),
        &[target(port, "q=boat")],
        Arc::new(()),
        &Control::new(),
    )
    .await
    .unwrap();
    assert!(r.answers.session_lost > 0, "{r:?}");
    assert!(r.retried_units > 0, "{r:?}");
    // The reflection is found by the run after the outage, and nothing is left unverified.
    assert!(
        r.findings.iter().any(|f| f.check == "active-xss-reflected"),
        "{:?}",
        r.findings
    );
    assert_eq!(r.unverified_units, 0, "{:?}", r.unverified);
    assert!(r.skipped.is_empty(), "{:?}", r.skipped);
    assert!(r.session_error.is_none());
}

#[tokio::test]
async fn a_session_that_never_comes_back_stops_a_scan_that_cannot_renew_it() {
    let port = server(0, u64::MAX).await;
    let q = (0..30)
        .map(|i| format!("p{i}=v{i}"))
        .collect::<Vec<_>>()
        .join("&");
    let q = format!("q=a&{q}");
    let r = scan(
        &engine(port),
        &opts(true),
        &[target(port, &q)],
        Arc::new(()),
        &Control::new(),
    )
    .await
    .unwrap();
    assert!(r.answers.session_lost >= 25, "{:?}", r.answers);
    assert!(
        r.session_error
            .as_deref()
            .is_some_and(|e| e.contains("no login to renew")),
        "{:?}",
        r.session_error
    );
    assert!(r.findings.is_empty());
    // A wall of login pages is not "a target that rejects everything".
    assert!(r.skipped.is_empty(), "{:?}", r.skipped);
}

#[tokio::test]
async fn without_a_logged_out_rule_the_answers_are_taken_as_they_come() {
    let port = server(0, u64::MAX).await;
    let r = scan(
        &engine(port),
        &opts(false),
        &[target(port, "q=boat")],
        Arc::new(()),
        &Control::new(),
    )
    .await
    .unwrap();
    assert_eq!(r.answers.session_lost, 0);
    assert!(r.session_error.is_none());
}

/// `/me` says `please sign in` once `die_after` requests have been made; `/search` is slow and always answers.
async fn polled_server(die_after: u64) -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let hits = Arc::new(AtomicU64::new(0));
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = l.accept().await else { return };
            let h = hits.clone();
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
                let body = if head.starts_with("GET /me") {
                    if nth >= die_after {
                        "please sign in"
                    } else {
                        "hello alice"
                    }
                    .to_string()
                } else {
                    tokio::time::sleep(std::time::Duration::from_millis(60)).await;
                    "<html>some page</html>".to_string()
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

#[tokio::test]
async fn a_poll_page_finds_a_dead_session_that_the_probed_pages_do_not_show() {
    let port = polled_server(8).await;
    let q = (0..150)
        .map(|i| format!("p{i}=v{i}"))
        .collect::<Vec<_>>()
        .join("&");
    let mut o = opts(true);
    o.concurrency = 2;
    o.logged_out = Some(bosun_auth::Expiry {
        statuses: vec![],
        redirect_contains: None,
        body_contains: Some("please sign in".into()),
        logged_in_contains: None,
    });
    o.session_poll = Some(bosun_active::SessionPoll {
        url: format!("http://127.0.0.1:{port}/me"),
        every_secs: 1,
    });
    let r = scan(
        &engine(port),
        &o,
        &[target(port, &q)],
        Arc::new(()),
        &Control::new(),
    )
    .await
    .unwrap();
    assert!(r.answers.session_polls >= 2, "{:?}", r.answers);
    assert!(r.answers.session_lost > 0, "{:?}", r.answers);
    // The pages it probes never say so; only the poll does. What ran after that is not trusted.
    assert!(r.unverified_units > 0, "{r:?}");
    assert!(r.findings.is_empty());
}

#[tokio::test]
async fn a_poll_needs_something_to_judge_its_page_by() {
    let port = polled_server(u64::MAX).await;
    let mut o = opts(false);
    o.session_poll = Some(bosun_active::SessionPoll {
        url: format!("http://127.0.0.1:{port}/me"),
        every_secs: 5,
    });
    let e = scan(
        &engine(port),
        &o,
        &[target(port, "q=1")],
        Arc::new(()),
        &Control::new(),
    )
    .await
    .unwrap_err();
    assert!(e.to_string().contains("session poll"), "{e}");
}

/// A server with a login: `POST /login` issues cookie `sid=sN`; `/search?q=` answers a page that has `Sign out` in it
/// while the cookie is the latest one issued (or always, with `no_text` it never has the text). After `die_after`
/// searches the issued id is withdrawn, which ends the session.
async fn login_server(die_after: u64, no_text: bool) -> u16 {
    login_server_with(die_after, no_text, false).await
}

/// With `angle_drops_text`, an answer to input with a `<` in it lacks the logged-in text (the probe changed the page).
/// Visits of `/start`, the first page of the path the path test walks (no other test asks for it).
static START_VISITS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

async fn login_server_with(die_after: u64, no_text: bool, angle_drops_text: bool) -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let state = Arc::new(std::sync::Mutex::new((0u64, String::new(), 0u64)));
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = l.accept().await else { return };
            let st = state.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let mut n = 0;
                loop {
                    let Ok(k) = s.read(&mut buf[n..]).await else {
                        return;
                    };
                    if k == 0 {
                        return;
                    }
                    n += k;
                    if let Some(i) = buf[..n].windows(4).position(|w| w == b"\r\n\r\n") {
                        let len = String::from_utf8_lossy(&buf[..i])
                            .to_ascii_lowercase()
                            .lines()
                            .find_map(|l| {
                                l.strip_prefix("content-length:")
                                    .and_then(|v| v.trim().parse::<usize>().ok())
                            })
                            .unwrap_or(0);
                        if n >= i + 4 + len {
                            break;
                        }
                    }
                }
                let head = String::from_utf8_lossy(&buf[..n]).into_owned();
                if head.starts_with("GET /start") {
                    START_VISITS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                }
                let reply = if head.starts_with("POST /login") {
                    let mut g = st.lock().unwrap();
                    g.0 += 1;
                    g.1 = format!("s{}", g.0);
                    let body = "ok";
                    format!(
                        "HTTP/1.1 200 OK\r\nSet-Cookie: sid={}; Path=/\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        g.1,
                        body.len()
                    )
                } else {
                    let mut g = st.lock().unwrap();
                    g.2 += 1;
                    if g.2 > die_after && die_after > 0 && g.1 != "gone" && g.2 == die_after + 1 {
                        g.1 = "gone".into();
                    }
                    let cookie_ok = head.contains(&format!("sid={}", g.1));
                    let q = head
                        .lines()
                        .next()
                        .unwrap_or("")
                        .split("q=")
                        .nth(1)
                        .and_then(|r| r.split(['&', ' ']).next())
                        .unwrap_or("")
                        .replace("%27", "'")
                        .replace("%22", "\"")
                        .replace("%3C", "<")
                        .replace("%3E", ">");
                    let body = if no_text || cookie_ok {
                        format!(
                            "<html><body>you said {q}{}</body></html>",
                            if no_text || (angle_drops_text && q.contains('<')) {
                                ""
                            } else {
                                " <a>Sign out</a>"
                            }
                        )
                    } else {
                        "<html><body>Welcome, guest. Log in.</body></html>".to_string()
                    };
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

fn macro_login(port: u16) -> bosun_auth::LoginMacro {
    let body = "user=a&pass=b";
    bosun_auth::LoginMacro {
        target: bosun_model::Target::new(bosun_model::Scheme::Http, "127.0.0.1", port),
        request: format!(
            "POST /login HTTP/1.1\r\nHost: x\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        )
        .into_bytes(),
        capture: bosun_auth::Capture::Cookies,
    }
}

fn text_rule() -> bosun_auth::Expiry {
    bosun_auth::Expiry {
        statuses: vec![],
        redirect_contains: None,
        body_contains: None,
        logged_in_contains: Some("Sign out".into()),
    }
}

#[tokio::test]
async fn a_page_without_the_logged_in_text_signs_in_again_and_the_unit_goes_on() {
    let port = login_server(3, false).await;
    let e = engine(port);
    let session = Arc::new(bosun_auth::Session::new(
        e.clone(),
        macro_login(port),
        text_rule(),
    ));
    let r = bosun_active::scan_with_session(
        &e,
        &opts(false),
        &[target(
            port,
            &format!(
                "q=boat&{}",
                (0..12)
                    .map(|i| format!("p{i}=v{i}"))
                    .collect::<Vec<_>>()
                    .join("&")
            ),
        )],
        Arc::new(()),
        &Control::new(),
        Some(session),
    )
    .await
    .unwrap();
    assert_eq!(r.session_error, None);
    assert!(
        r.sign_ins >= 2,
        "signed in again after the session was withdrawn: {}",
        r.sign_ins
    );
    assert!(r.answers.session_lost > 0, "{:?}", r.answers);
    assert!(
        r.findings.iter().any(|f| f.check == "active-xss-reflected"),
        "{:?}",
        r.findings
    );
    assert_eq!(r.unverified_units, 0);
}

#[tokio::test]
async fn a_page_that_never_has_the_text_is_taken_as_it_is_after_one_fresh_sign_in() {
    let port = login_server(0, true).await;
    let e = engine(port);
    let session = Arc::new(bosun_auth::Session::new(
        e.clone(),
        macro_login(port),
        text_rule(),
    ));
    let q = (0..12)
        .map(|i| format!("p{i}=v{i}"))
        .collect::<Vec<_>>()
        .join("&");
    let r = bosun_active::scan_with_session(
        &e,
        &opts(false),
        &[target(port, &format!("q=boat&{q}"))],
        Arc::new(()),
        &Control::new(),
        Some(session),
    )
    .await
    .unwrap();
    assert_eq!(r.session_error, None);
    // Not one sign-in per answer: the page was shown to lack the text with a fresh session, and is judged by
    // definite signs only from then on.
    assert!(r.sign_ins <= 4, "{}", r.sign_ins);
    assert!(
        r.findings.iter().any(|f| f.check == "active-xss-reflected"),
        "{:?}",
        r.findings
    );
}

#[tokio::test]
async fn after_a_new_sign_in_the_page_a_post_came_from_is_visited_again() {
    let port = login_server(3, false).await;
    let e = engine(port);
    let session = Arc::new(bosun_auth::Session::new(
        e.clone(),
        macro_login(port),
        text_rule(),
    ));
    let params = (0..12)
        .map(|i| format!("p{i}=v{i}"))
        .collect::<Vec<_>>()
        .join("&");
    let mut t = target(port, &format!("q=boat&{params}"));
    t.method = Some("POST".into());
    t.headers = vec![("Referer".into(), format!("http://127.0.0.1:{port}/form"))];
    let r = bosun_active::scan_with_session(
        &e,
        &opts(false),
        &[t],
        Arc::new(()),
        &Control::new(),
        Some(session),
    )
    .await
    .unwrap();
    assert!(r.sign_ins >= 2 && r.answers.state_restores > 0, "{r:?}");
}

#[tokio::test]
async fn after_a_new_sign_in_the_whole_path_to_a_post_is_visited() {
    let port = login_server(3, false).await;
    let e = engine(port);
    let session = Arc::new(bosun_auth::Session::new(
        e.clone(),
        macro_login(port),
        text_rule(),
    ));
    let params = (0..12)
        .map(|i| format!("p{i}=v{i}"))
        .collect::<Vec<_>>()
        .join("&");
    let mut post = target(port, &format!("q=boat&{params}"));
    post.method = Some("POST".into());
    post.headers = vec![("Referer".into(), format!("http://127.0.0.1:{port}/form"))];
    // The form page is a target too, reached from a start page: the way to the post is start, form, post.
    let mut form = target(port, "");
    form.url = format!("http://127.0.0.1:{port}/form");
    form.headers = vec![("Referer".into(), format!("http://127.0.0.1:{port}/start"))];
    let r = bosun_active::scan_with_session(
        &e,
        &opts(false),
        &[form, post],
        Arc::new(()),
        &Control::new(),
        Some(session),
    )
    .await
    .unwrap();
    assert!(r.sign_ins >= 2, "{r:?}");
    assert!(
        r.answers.state_restores >= 2 && r.answers.state_restores % 2 == 0,
        "two pages a time: {r:?}"
    );
    // The first page of the path was visited, not only the page the post came from.
    assert!(
        START_VISITS.load(std::sync::atomic::Ordering::SeqCst) > 0,
        "{r:?}"
    );
}

#[tokio::test]
async fn a_probe_that_changes_the_page_is_not_a_lost_session() {
    // The session never ends. Input with a `<` gets a page without the logged-in text, but the unmodified request
    // still has it, so the answer is an ordinary one: no sign-in, nothing counted, and the checks see it.
    let port = login_server_with(0, false, true).await;
    let e = engine(port);
    let session = Arc::new(bosun_auth::Session::new(
        e.clone(),
        macro_login(port),
        text_rule(),
    ));
    let r = bosun_active::scan_with_session(
        &e,
        &opts(false),
        &[target(port, "q=boat")],
        Arc::new(()),
        &Control::new(),
        Some(session),
    )
    .await
    .unwrap();
    assert_eq!(r.answers.session_lost, 0, "{:?}", r.answers);
    assert_eq!(r.sign_ins, 1, "{}", r.sign_ins);
    assert_eq!(r.unverified_units, 0);
    assert!(
        r.findings.iter().any(|f| f.check == "active-xss-reflected"),
        "{:?}",
        r.findings
    );
}

/// Signed in by a cookie with no logged-out rule: `/search` needs the cookie for its first `life` signed-in requests,
/// after which the session is over. With `private` false the page needs no cookie at all.
async fn cookie_server(life: u64, private: bool) -> (u16, Arc<std::sync::Mutex<Vec<String>>>) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let hits = Arc::new(AtomicU64::new(0));
    let paths = Arc::new(std::sync::Mutex::new(Vec::new()));
    let seen = paths.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = l.accept().await else { return };
            let (h, seen) = (hits.clone(), seen.clone());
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
                let line = head.lines().next().unwrap_or("");
                seen.lock().unwrap().push(line.to_string());
                let signed = head.contains("sid=1") && h.fetch_add(1, Ordering::SeqCst) < life;
                let reply = if private && !signed {
                    "HTTP/1.1 302 Found\r\nLocation: /login\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                } else {
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
                };
                let _ = s.write_all(reply.as_bytes()).await;
            });
        }
    });
    (port, paths)
}

async fn signed_scan(life: u64, private: bool, cookie: bool) -> bosun_active::Report {
    let (port, _) = cookie_server(life, private).await;
    let mut o = opts(false);
    if cookie {
        o.headers = vec![("Cookie".into(), "sid=1".into())];
    }
    scan(
        &engine(port),
        &o,
        &[target(port, "q=boat")],
        Arc::new(()),
        &Control::new(),
    )
    .await
    .unwrap()
}

#[tokio::test]
async fn a_session_that_ends_during_the_scan_is_reported_without_a_logged_out_rule() {
    let r = signed_scan(2, true, true).await;
    let at = r.session_ended.as_deref().unwrap_or_default();
    assert!(at.contains("/search"), "{r:?}");
    assert!(r.session_error.is_none(), "the scan is not stopped: {r:?}");
}

#[tokio::test]
async fn a_session_that_lasts_or_was_never_needed_is_not_reported_as_ended() {
    assert_eq!(signed_scan(u64::MAX, true, true).await.session_ended, None);
    assert_eq!(signed_scan(2, false, true).await.session_ended, None);
    assert_eq!(signed_scan(2, true, false).await.session_ended, None);
}

#[tokio::test]
async fn a_logout_link_is_never_asked_for_to_check_the_session() {
    let (port, paths) = cookie_server(u64::MAX, true).await;
    let mut o = opts(false);
    o.headers = vec![("Cookie".into(), "sid=1".into())];
    o.checks = vec!["active-tls".into()];
    let t = Target {
        url: format!("http://127.0.0.1:{port}/account/logout"),
        ..target(port, "")
    };
    scan(&engine(port), &o, &[t], Arc::new(()), &Control::new())
        .await
        .unwrap();
    let asked = paths.lock().unwrap().clone();
    assert!(asked.iter().all(|l| !l.contains("logout")), "{asked:?}");
}
