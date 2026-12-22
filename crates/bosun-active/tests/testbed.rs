#![allow(clippy::unwrap_used)]
//! The active engine against the testbed: the planted issues are found and the safe twins stay quiet, the scan
//! pauses and resumes, honours the request cap and the stop switch, and never leaves the scope. The crawler runs
//! against the same testbed first (WP-52): it finds every linked page and does not leave the scope either.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use bosun_active::{Control, Options, Strength, Target, scan};
use bosun_http::Engine;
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

fn get(url: String) -> Target {
    Target {
        method: None,
        url,
        headers: vec![],
        body: None,
        content_type: None,
        fields: Default::default(),
    }
}

fn targets(base: &str) -> Vec<Target> {
    let mut t: Vec<Target> = [
        "/search?q=boat",
        "/item?id=1",
        "/greet?name=sam",
        "/safe?id=1",
        "/files/readme.txt",
    ]
    .iter()
    .map(|p| get(format!("{base}{p}")))
    .collect();
    t.push(Target {
        headers: vec![("Cookie".into(), "theme=dark; session=abc".into())],
        ..get(format!("{base}/prefs"))
    });
    t.push(Target {
        method: Some("POST".into()),
        body: Some("text=hi".into()),
        ..get(format!("{base}/comment"))
    });
    t.push(Target {
        method: Some("POST".into()),
        body: Some(r#"{"name":"sam","n":3}"#.into()),
        content_type: Some("application/json".into()),
        ..get(format!("{base}/api/echo"))
    });
    t
}

#[tokio::test]
async fn crawler_finds_every_linked_page_of_the_testbed_and_stays_in_scope() {
    let outside = bosun_testbed::start("127.0.0.1:0", None).await.unwrap();
    let tb = bosun_testbed::start(
        "127.0.0.1:0",
        Some(format!("http://127.0.0.1:{}", outside.addr.port())),
    )
    .await
    .unwrap();
    let opts = bosun_crawl::Options {
        start: vec![format!("http://127.0.0.1:{}/", tb.addr.port())],
        ..bosun_crawl::Options::default()
    };
    let r = bosun_crawl::crawl(&engine(tb.addr.port()), &opts, &(), &bosun_crawl::Stop::new())
        .await
        .unwrap();
    let paths: Vec<String> = r
        .pages
        .iter()
        .map(|p| {
            p.url
                .split_once(&tb.addr.port().to_string())
                .map_or(p.url.clone(), |x| x.1.to_string())
        })
        .collect();
    for want in [
        "/",
        "/search?q=boat",
        "/item?id=1",
        "/greet?name=sam",
        "/safe?id=1",
        "/prefs",
        "/files/readme.txt",
        "/about",
        "/about/team",
    ] {
        assert!(paths.iter().any(|p| p == want), "missing {want} in {paths:?}");
    }
    assert_eq!(r.forms.len(), 1);
    assert!(
        r.out_of_scope.iter().any(|u| u.ends_with("/outside")),
        "{:?}",
        r.out_of_scope
    );
    assert!(
        outside.hits().is_empty(),
        "the crawl left the scope: {:?}",
        outside.hits()
    );
}

#[tokio::test]
async fn finds_the_planted_issues_and_nothing_in_the_safe_twins() {
    let tb = bosun_testbed::start("127.0.0.1:0", None).await.unwrap();
    let base = format!("http://127.0.0.1:{}", tb.addr.port());
    let opts = Options {
        strength: Strength::Medium,
        ..Options::default()
    };
    let r = scan(
        &engine(tb.addr.port()),
        &opts,
        &targets(&base),
        Arc::new(()),
        &Control::new(),
    )
    .await
    .unwrap();
    let mut got: Vec<(String, String, String)> = r
        .findings
        .iter()
        .map(|f| {
            (
                f.check.clone(),
                f.url.strip_prefix(&base).unwrap().to_string(),
                f.point.clone(),
            )
        })
        .collect();
    got.sort();
    let want = [
        ("active-sqli-error", "/item", "query:id"),
        ("active-xss-reflected", "/api/echo", "json:/name"),
        ("active-xss-reflected", "/comment", "form:text"),
        ("active-xss-reflected", "/files/readme.txt", "path:last-segment"),
        ("active-xss-reflected", "/prefs", "cookie:theme"),
        ("active-xss-reflected", "/search", "query:q"),
    ];
    let want: Vec<(String, String, String)> = want
        .iter()
        .map(|(a, b, c)| (a.to_string(), b.to_string(), c.to_string()))
        .collect();
    assert_eq!(got, want);
    assert!(r.refused.is_empty() && !r.truncated && !r.stopped);
    assert_eq!(r.units_done, r.units_total);
    // Nothing was sent to the safe twins' points beyond probes, and every request is the scanner's.
    assert!(r.requests > 0 && tb.hits().len() as u64 == r.requests);
    // Every request that was answered is in the tally, by status.
    assert_eq!(r.answers.total() + r.answers.no_answer, r.requests);
    assert!(r.answers.by_status.values().all(|n| *n > 0));
}

#[tokio::test]
async fn a_target_outside_the_scope_is_refused_and_never_contacted() {
    let tb = bosun_testbed::start("127.0.0.1:0", None).await.unwrap();
    let outside = bosun_testbed::start("127.0.0.1:0", None).await.unwrap();
    let t = vec![
        get(format!("http://127.0.0.1:{}/search?q=a", outside.addr.port())),
        get(format!("http://127.0.0.1:{}/search?q=a", tb.addr.port())),
    ];
    let r = scan(
        &engine(tb.addr.port()),
        &Options::default(),
        &t,
        Arc::new(()),
        &Control::new(),
    )
    .await
    .unwrap();
    assert!(outside.hits().is_empty());
    assert_eq!(r.refused.len(), 1);
    assert_eq!(r.findings.len(), 1);
}

#[tokio::test]
async fn pause_holds_every_request_and_resume_finishes_the_scan() {
    let tb = bosun_testbed::start("127.0.0.1:0", None).await.unwrap();
    let base = format!("http://127.0.0.1:{}", tb.addr.port());
    let eng = engine(tb.addr.port());
    let ctl = Control::new();
    ctl.pause();
    let (c2, t) = (ctl.clone(), targets(&base));
    let job = tokio::spawn(async move {
        scan(&eng, &Options::default(), &t, Arc::new(()), &c2)
            .await
            .unwrap()
    });
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(tb.hits().is_empty(), "requests went out while paused");
    assert!(!job.is_finished());
    ctl.resume();
    let r = tokio::time::timeout(Duration::from_secs(30), job)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(r.units_done, r.units_total);
    assert_eq!(r.findings.len(), 6);
}

#[tokio::test]
async fn the_request_cap_and_the_stop_switch_end_a_scan() {
    let tb = bosun_testbed::start("127.0.0.1:0", None).await.unwrap();
    let base = format!("http://127.0.0.1:{}", tb.addr.port());
    let opts = Options {
        max_requests: 5,
        concurrency: 1,
        ..Options::default()
    };
    let r = scan(
        &engine(tb.addr.port()),
        &opts,
        &targets(&base),
        Arc::new(()),
        &Control::new(),
    )
    .await
    .unwrap();
    assert!(r.truncated && r.requests == 5 && tb.hits().len() == 5);

    struct Stopper(Control, AtomicU64);
    impl bosun_active::Sink for Stopper {
        fn progress(&self, done: usize, _t: usize, _r: u64) {
            self.1.store(done as u64, Ordering::SeqCst);
            self.0.stop();
        }
    }
    let ctl = Control::new();
    let sink = Arc::new(Stopper(ctl.clone(), AtomicU64::new(0)));
    let opts = Options {
        concurrency: 1,
        ..Options::default()
    };
    let r = scan(&engine(tb.addr.port()), &opts, &targets(&base), sink, &ctl)
        .await
        .unwrap();
    assert!(r.stopped && r.units_done < r.units_total);
}

#[test]
fn options_are_validated() {
    assert!(
        Options {
            concurrency: 0,
            ..Options::default()
        }
        .validate()
        .is_err()
    );
    assert!(
        Options {
            checks: vec!["nope".into()],
            ..Options::default()
        }
        .validate()
        .is_err()
    );
    assert!(
        Options {
            headers: vec![("A".into(), "b\r\nX: y".into())],
            ..Options::default()
        }
        .validate()
        .is_err()
    );
}

#[tokio::test]
async fn a_scan_has_no_request_limit_unless_the_caller_sets_one() {
    let tb = bosun_testbed::start("127.0.0.1:0", None).await.unwrap();
    let base = format!("http://127.0.0.1:{}", tb.addr.port());
    let opts = Options::default();
    assert_eq!(opts.max_requests, 0);
    let r = scan(
        &engine(tb.addr.port()),
        &opts,
        &targets(&base),
        Arc::new(()),
        &Control::new(),
    )
    .await
    .unwrap();
    assert!(
        !r.truncated && r.requests > 5,
        "{} requests, truncated {}",
        r.requests,
        r.truncated
    );
    assert_eq!(r.units_done, r.units_total);
}

/// A page that sets a cookie on a GET and prints it back unescaped on the POST that reads it, the way the OWASP
/// Benchmark's servlets do. The scan target is the POST, which carries no cookie of its own.
#[tokio::test]
async fn a_cookie_the_server_sets_is_tested_like_a_parameter() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = l.accept().await else { return };
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]).to_string();
                let body = if req.starts_with("GET") {
                    "<html>form</html>".to_string()
                } else {
                    let c = req
                        .lines()
                        .find_map(|l| l.strip_prefix("Cookie: "))
                        .and_then(|c| c.split("; ").find_map(|p| p.strip_prefix("note=")))
                        .unwrap_or("none")
                        .to_string();
                    format!("<html>{c}</html>")
                };
                let set = if req.starts_with("GET") {
                    "Set-Cookie: note=hello; Path=/\r\n"
                } else {
                    ""
                };
                let _ = s
                    .write_all(
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n{set}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        )
                        .as_bytes(),
                    )
                    .await;
            });
        }
    });
    let t = Target {
        method: Some("POST".into()),
        body: Some("x=1".into()),
        ..get(format!("http://127.0.0.1:{port}/form"))
    };
    let opts = Options {
        checks: vec!["active-xss-reflected".into()],
        ..Options::default()
    };
    let r = scan(
        &engine(port),
        &opts,
        std::slice::from_ref(&t),
        Arc::new(()),
        &Control::new(),
    )
    .await
    .unwrap();
    assert!(
        r.findings.iter().any(|f| f.point == "cookie:note"),
        "{:?}",
        r.findings.iter().map(|f| &f.point).collect::<Vec<_>>()
    );
    // At low strength no cookie is learned, so the cookie is not tested.
    let low = Options {
        strength: Strength::Low,
        ..opts
    };
    let r = scan(&engine(port), &low, &[t], Arc::new(()), &Control::new())
        .await
        .unwrap();
    assert!(r.findings.iter().all(|f| f.point != "cookie:note"));
}

/// A one-route server: `answer` gets the request target (path and query) and returns the HTML body.
async fn serve(answer: fn(&str) -> String) -> u16 {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = l.accept().await else { return };
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]).to_string();
                let target = req.split_whitespace().nth(1).unwrap_or("/");
                let target = target.replace('+', " ");
                let target = percent(&target);
                let body = answer(&target);
                let _ = s
                    .write_all(
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        )
                        .as_bytes(),
                    )
                    .await;
            });
        }
    });
    port
}

fn percent(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%'
            && i + 2 < b.len()
            && let Ok(v) = u8::from_str_radix(&s[i + 1..i + 3], 16)
        {
            out.push(v);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

async fn points_found(port: u16, path: &str, check: &str) -> Vec<String> {
    let opts = Options {
        checks: vec![check.into()],
        ..Options::default()
    };
    scan(
        &engine(port),
        &opts,
        &[get(format!("http://127.0.0.1:{port}{path}"))],
        Arc::new(()),
        &Control::new(),
    )
    .await
    .unwrap()
    .findings
    .into_iter()
    .map(|f| f.point)
    .collect()
}

fn q_of(t: &str) -> &str {
    t.split_once("q=").map_or("", |x| x.1)
}

#[tokio::test]
async fn xpath_injection_is_found_by_error_and_by_condition_and_not_on_echo_or_sql_pages() {
    // An XPath engine: the value sits in `[@id='...']`.
    fn xpath(t: &str) -> String {
        let q = q_of(t);
        if q.matches('\'').count() % 2 == 1 {
            return "Error parsing XPath input".into();
        }
        if q.contains("count(/*)>") && q.contains("or") && !q.contains("<") {
            "<p>Alice</p>".into()
        } else {
            "<p></p>".into()
        }
    }
    // Only conditions that make the filter true change the answer: no error text.
    fn xpath_quiet(t: &str) -> String {
        let q = q_of(t);
        if q.contains(" or count(/*)>") {
            "<p>Alice</p>".into()
        } else {
            "<p></p>".into()
        }
    }
    // A page that prints its input, and a SQL injection that answers on `or 1=1`-style conditions.
    fn echo(t: &str) -> String {
        format!("<p>{}</p>", q_of(t))
    }
    fn sql(t: &str) -> String {
        let q = q_of(t);
        if q.contains("count(") {
            "<p>syntax error</p>".into()
        } else if q.contains("or '1'='1") {
            "<p>all</p>".into()
        } else {
            "<p>none</p>".into()
        }
    }
    let c = "active-xpath-injection";
    let p = serve(xpath).await;
    assert_eq!(points_found(p, "/s?q=bob", c).await, ["query:q"]);
    let p = serve(xpath_quiet).await;
    assert_eq!(points_found(p, "/s?q=bob", c).await, ["query:q"]);
    let p = serve(echo).await;
    assert!(points_found(p, "/s?q=bob", c).await.is_empty());
    let p = serve(sql).await;
    assert!(points_found(p, "/s?q=bob", c).await.is_empty());
}

#[tokio::test]
async fn ldap_injection_is_found_by_error_and_by_wildcard_and_not_on_echo() {
    fn ldap(t: &str) -> String {
        let q = q_of(t);
        let opens = q.matches('(').count();
        let closes = q.matches(')').count();
        if opens != closes {
            return "javax.naming.directory.InvalidSearchFilterException".into();
        }
        "<p>ok</p>".into()
    }
    fn ldap_quiet(t: &str) -> String {
        let q = q_of(t);
        if q.starts_with('*') {
            "<p>everyone</p>".into()
        } else {
            "<p>nobody</p>".into()
        }
    }
    fn echo(t: &str) -> String {
        format!("<p>{}</p>", q_of(t))
    }
    let c = "active-ldap-injection";
    let p = serve(ldap).await;
    assert_eq!(points_found(p, "/s?q=bob", c).await, ["query:q"]);
    let p = serve(ldap_quiet).await;
    assert_eq!(points_found(p, "/s?q=bob", c).await, ["query:q"]);
    let p = serve(echo).await;
    assert!(points_found(p, "/s?q=bob", c).await.is_empty());
}

/// A checkbox or dropdown is one of a fixed set, so the true/false comparisons are not spent on it. The single
/// broken character that draws an error from the query engine is cheap and must still be sent.
#[tokio::test]
async fn a_choice_field_still_gets_the_error_based_xpath_and_ldap_probes_but_not_the_comparisons() {
    fn xpath(t: &str) -> String {
        if q_of(t).matches('\'').count() % 2 == 1 {
            return "Error parsing XPath input".into();
        }
        "<p></p>".into()
    }
    fn ldap(t: &str) -> String {
        let q = q_of(t);
        if q.matches('(').count() != q.matches(')').count() {
            return "javax.naming.directory.InvalidSearchFilterException".into();
        }
        "<p>ok</p>".into()
    }
    // Only the comparisons would find these.
    fn xpath_quiet(t: &str) -> String {
        if q_of(t).contains(" or count(/*)>") {
            "<p>Alice</p>".into()
        } else {
            "<p></p>".into()
        }
    }
    fn ldap_quiet(t: &str) -> String {
        if q_of(t).starts_with('*') {
            "<p>everyone</p>".into()
        } else {
            "<p>nobody</p>".into()
        }
    }
    async fn found(port: u16, check: &str, kind: &str) -> Vec<String> {
        let opts = Options {
            checks: vec![check.into()],
            ..Options::default()
        };
        let t = Target {
            fields: [("q".to_string(), kind.to_string())].into_iter().collect(),
            ..get(format!("http://127.0.0.1:{port}/s?q=bob"))
        };
        scan(&engine(port), &opts, &[t], Arc::new(()), &Control::new())
            .await
            .unwrap()
            .findings
            .into_iter()
            .map(|f| f.point)
            .collect()
    }
    for kind in ["checkbox", "radio", "select"] {
        let p = serve(xpath).await;
        assert_eq!(
            found(p, "active-xpath-injection", kind).await,
            ["query:q"],
            "{kind}"
        );
        let p = serve(ldap).await;
        assert_eq!(
            found(p, "active-ldap-injection", kind).await,
            ["query:q"],
            "{kind}"
        );
    }
    let p = serve(xpath_quiet).await;
    assert!(found(p, "active-xpath-injection", "select").await.is_empty());
    let p = serve(ldap_quiet).await;
    assert!(found(p, "active-ldap-injection", "select").await.is_empty());
}
