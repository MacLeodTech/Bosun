//! `bosun scan` the way a CI job runs it: against the testbed, with the exit code set by `--fail-on`.

#![allow(clippy::unwrap_used)]

use std::process::{Command, Output};

fn scan(url: &str, extra: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_bosun"))
        .args(["scan", url, "--allow-private", "--quiet"])
        .args(extra)
        .env("BOSUN_KEYCHAIN", "off")
        .env_remove("BOSUN_SERVER")
        .env_remove("BOSUN_TOKEN")
        .output()
        .unwrap()
}

fn run(url: String, extra: Vec<String>) -> Output {
    // The command blocks, so keep it off the runtime's thread.
    let extra: Vec<&str> = extra.iter().map(String::as_str).collect();
    scan(&url, &extra)
}

#[tokio::test(flavor = "multi_thread")]
async fn a_ci_scan_of_the_testbed_fails_on_its_high_severity_issue_and_passes_a_higher_threshold() {
    let tb = bosun_testbed::start("127.0.0.1:0", None).await.unwrap();
    let base = format!("http://127.0.0.1:{}", tb.addr.port());
    let dir = tempfile::tempdir().unwrap();
    let sarif = dir.path().join("out.sarif");

    // The whole site, crawled: the planted SQL injection is high severity.
    let (b, s) = (base.clone(), sarif.to_str().unwrap().to_string());
    let o = tokio::task::spawn_blocking(move || {
        run(b, vec!["--sarif".into(), s, "--fail-on".into(), "high".into()])
    })
    .await
    .unwrap();
    let out = String::from_utf8_lossy(&o.stdout).into_owned();
    assert_eq!(
        o.status.code(),
        Some(2),
        "{out}\n{}",
        String::from_utf8_lossy(&o.stderr)
    );
    assert!(out.contains("active-sqli-error"), "{out}");
    assert!(out.contains("active-xss-reflected"), "{out}");
    // SARIF holds the findings.
    let v: serde_json::Value = serde_json::from_slice(&std::fs::read(&sarif).unwrap()).unwrap();
    assert_eq!(v["version"], "2.1.0");
    assert!(v.to_string().contains("active-sqli-error"), "{v}");
    // ... and what the passive scanner saw on the scanned site.
    let results = v["runs"][0]["results"].as_array().unwrap();
    assert!(!results.is_empty());
    assert!(
        results
            .iter()
            .any(|r| !r["ruleId"].as_str().unwrap().starts_with("active-")),
        "{v}"
    );

    // Only the medium-severity reflected XSS: a high threshold passes, a medium one fails, `none` never fails.
    let xss = format!("{base}/search?q=boat");
    for (fail_on, code) in [("high", 0), ("medium", 2), ("none", 0)] {
        let (u, f) = (xss.clone(), fail_on.to_string());
        let o = tokio::task::spawn_blocking(move || run(u, vec!["--no-crawl".into(), "--fail-on".into(), f]))
            .await
            .unwrap();
        assert_eq!(
            o.status.code(),
            Some(code),
            "--fail-on {fail_on}: {}\n{}",
            String::from_utf8_lossy(&o.stdout),
            String::from_utf8_lossy(&o.stderr)
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_scan_stays_on_the_target_host_and_an_import_gives_its_requests() {
    let tb = bosun_testbed::start("127.0.0.1:0", None).await.unwrap();
    let base = format!("http://127.0.0.1:{}", tb.addr.port());
    let dir = tempfile::tempdir().unwrap();
    let urls = dir.path().join("urls.txt");
    // One URL on the target, one on a host that is not in the scope.
    std::fs::write(
        &urls,
        format!("{base}/item?id=1\nhttp://localhost:9/outside?q=1\n"),
    )
    .unwrap();
    let (b, f) = (base.clone(), urls.to_str().unwrap().to_string());
    let o = tokio::task::spawn_blocking(move || {
        run(
            b,
            vec![
                "--import".into(),
                f,
                "--import-format".into(),
                "urls".into(),
                "--fail-on".into(),
                "high".into(),
            ],
        )
    })
    .await
    .unwrap();
    let err = String::from_utf8_lossy(&o.stderr);
    assert_eq!(o.status.code(), Some(2), "{err}");
    assert!(String::from_utf8_lossy(&o.stdout).contains("active-sqli-error"));
    assert!(err.contains("outside the scope"), "{err}");
    assert!(
        tb.hits().iter().all(|h| !h.contains("outside")),
        "{:?}",
        tb.hits()
    );
}

fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        let hex = |x: u8| (x as char).to_digit(16);
        if b[i] == b'%' && i + 2 < b.len() && hex(b[i + 1]).is_some() && hex(b[i + 2]).is_some() {
            out.push((hex(b[i + 1]).unwrap() * 16 + hex(b[i + 2]).unwrap()) as u8);
            i += 3;
        } else {
            out.push(if b[i] == b'+' { b' ' } else { b[i] });
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// A site whose `robots.txt` disallows everything (DVWA ships one): the crawl honours it unless told not to.
fn serve_disallow_all() -> u16 {
    use std::io::{Read, Write};
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for mut s in l.incoming().flatten() {
            let mut buf = [0u8; 4096];
            let n = s.read(&mut buf).unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]).into_owned();
            let path = req.split_whitespace().nth(1).unwrap_or("/").to_string();
            let (ct, body) = if path.starts_with("/robots.txt") {
                ("text/plain", "User-agent: *\nDisallow: /\n".to_string())
            } else if path.starts_with("/s") {
                let q = path.split("q=").nth(1).unwrap_or("");
                let q = percent_decode(q);
                (
                    "text/html",
                    format!("<html><body>You searched for {q}</body></html>"),
                )
            } else {
                (
                    "text/html",
                    "<html><body><form action=\"/s\" method=\"get\"><input name=\"q\" value=\"x\"></form></body></html>"
                        .to_string(),
                )
            };
            let _ = write!(
                s,
                "HTTP/1.1 200 OK\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
        }
    });
    port
}

#[tokio::test(flavor = "multi_thread")]
async fn the_crawl_obeys_robots_txt_unless_ignore_robots_is_given() {
    let base = format!("http://127.0.0.1:{}", serve_disallow_all());
    for (extra, found) in [(vec![], false), (vec!["--ignore-robots".to_string()], true)] {
        let b = base.clone();
        let o = tokio::task::spawn_blocking(move || run(b, extra)).await.unwrap();
        let out = String::from_utf8_lossy(&o.stdout);
        assert_eq!(
            out.contains("active-xss-reflected"),
            found,
            "{out}\n{}",
            String::from_utf8_lossy(&o.stderr)
        );
    }
}

/// A form that posts to another host is never contacted, and the JSON report still names it.
#[tokio::test(flavor = "multi_thread")]
async fn out_of_scope_crawl_targets_are_listed_in_the_json_report() {
    use std::io::{Read, Write};
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let base = format!("http://127.0.0.1:{}", l.local_addr().unwrap().port());
    std::thread::spawn(move || {
        for mut s in l.incoming().flatten() {
            let mut buf = [0u8; 4096];
            let _ = s.read(&mut buf);
            let body = "<form action=\"http://other.invalid/search\" method=\"get\"><input name=\"q\" value=\"x\"></form>";
            let _ = write!(
                s,
                "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
        }
    });
    let dir = tempfile::tempdir().unwrap();
    let json = dir.path().join("out.json");
    let j = json.to_str().unwrap().to_string();
    let o = tokio::task::spawn_blocking(move || {
        run(base, vec!["--json".into(), j, "--fail-on".into(), "none".into()])
    })
    .await
    .unwrap();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let v: serde_json::Value = serde_json::from_slice(&std::fs::read(&json).unwrap()).unwrap();
    assert!(
        v["refused"].to_string().contains("other.invalid"),
        "{}",
        v["refused"]
    );
}

/// A private key in a page is only seen by the passive scanner: it is printed, reported and counted for
/// `--fail-on` unless `--no-passive` is given.
#[tokio::test(flavor = "multi_thread")]
async fn passive_findings_are_part_of_the_scan_unless_no_passive_is_given() {
    use std::io::{Read, Write};
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let base = format!("http://127.0.0.1:{}", l.local_addr().unwrap().port());
    std::thread::spawn(move || {
        for mut s in l.incoming().flatten() {
            let mut buf = [0u8; 4096];
            let _ = s.read(&mut buf);
            let body = "-----BEGIN RSA PRIVATE KEY-----\nMIIBOgIBAAJBAK\n-----END RSA PRIVATE KEY-----\n";
            let _ = write!(
                s,
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
        }
    });
    let dir = tempfile::tempdir().unwrap();
    for (extra, code, seen) in [(None, 2, true), (Some("--no-passive"), 0, false)] {
        let (json, sarif) = (dir.path().join("o.json"), dir.path().join("o.sarif"));
        let mut args: Vec<String> = [
            "--fail-on",
            "high",
            "--json",
            json.to_str().unwrap(),
            "--sarif",
            sarif.to_str().unwrap(),
        ]
        .map(String::from)
        .to_vec();
        args.extend(extra.map(String::from));
        let b = base.clone();
        let o = tokio::task::spawn_blocking(move || run(b, args)).await.unwrap();
        let out = String::from_utf8_lossy(&o.stdout);
        let err = String::from_utf8_lossy(&o.stderr);
        assert_eq!(o.status.code(), Some(code), "{out}\n{err}");
        assert_eq!(out.contains("private-key"), seen, "{out}");
        let v: serde_json::Value = serde_json::from_slice(&std::fs::read(&json).unwrap()).unwrap();
        assert_eq!(v["passive"].to_string().contains("private-key"), seen, "{v}");
        let text = std::fs::read_to_string(&sarif).unwrap();
        assert_eq!(text.contains("private-key"), seen, "{text}");
    }
}

/// A guest book behind a POST form that prints what it was sent: stored XSS is only tried with `--test-system`,
/// which also sends the form.
#[tokio::test(flavor = "multi_thread")]
async fn test_system_sends_post_forms_and_runs_the_checks_that_save_data() {
    use std::io::{Read, Write};
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let base = format!("http://127.0.0.1:{}/", l.local_addr().unwrap().port());
    let posts = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let kept = posts.clone();
    std::thread::spawn(move || {
        for mut s in l.incoming().flatten() {
            let kept = kept.clone();
            std::thread::spawn(move || {
                let mut buf = [0u8; 8192];
                let n = s.read(&mut buf).unwrap_or(0);
                let head = String::from_utf8_lossy(&buf[..n]).into_owned();
                if let Some(m) = head
                    .starts_with("POST")
                    .then(|| head.split_once("msg="))
                    .flatten()
                {
                    let m = m.1.split('&').next().unwrap_or("");
                    let m = m.replace('+', " ").replace("%27", "'").replace("%22", "\"");
                    kept.lock()
                        .unwrap()
                        .push(m.replace("%3C", "<").replace("%3E", ">"));
                }
                let body = format!(
                    "<html><body><form method=post action=/><input name=msg value=hi></form>{}</body></html>",
                    kept.lock().unwrap().join("<br>")
                );
                let _ = write!(
                    s,
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
            });
        }
    });
    // Without the switch nothing is sent to the form.
    let b = base.clone();
    let o = tokio::task::spawn_blocking(move || run(b, vec!["--fail-on".into(), "none".into()]))
        .await
        .unwrap();
    assert!(!String::from_utf8_lossy(&o.stdout).contains("active-xss-stored"));
    assert!(posts.lock().unwrap().is_empty());
    let b = base.clone();
    let o = tokio::task::spawn_blocking(move || {
        run(b, vec!["--test-system".into(), "--fail-on".into(), "none".into()])
    })
    .await
    .unwrap();
    let out = String::from_utf8_lossy(&o.stdout);
    assert!(
        out.contains("active-xss-stored"),
        "{out}\n{}",
        String::from_utf8_lossy(&o.stderr)
    );
}

/// A `Cookie:` header for one of the testbed's accounts.
async fn sign_in(base: &str, user: &str) -> String {
    let http = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let r = http
        .post(format!("{base}/login"))
        .header("content-type", "application/x-www-form-urlencoded")
        .body(format!("user={user}&pass={user}pw"))
        .send()
        .await
        .unwrap();
    let cookie = r.headers()["set-cookie"].to_str().unwrap();
    format!("Cookie: {}", cookie.split(';').next().unwrap())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_signed_in_scan_tests_access_as_a_visitor_and_as_a_second_account() {
    let tb = bosun_testbed::start("127.0.0.1:0", None).await.unwrap();
    let base = format!("http://127.0.0.1:{}", tb.addr.port());
    let (a, b) = (sign_in(&base, "alice").await, sign_in(&base, "bob").await);
    let checks = [
        "--check",
        "active-missing-auth",
        "--check",
        "active-broken-access",
    ];
    let scan_with = |extra: Vec<String>| {
        let url = format!("{base}/app");
        let mut args: Vec<String> = ["--fail-on", "none"]
            .into_iter()
            .chain(checks)
            .map(String::from)
            .collect();
        args.extend(extra);
        tokio::task::spawn_blocking(move || {
            let o = run(url, args);
            (
                String::from_utf8_lossy(&o.stdout).into_owned(),
                String::from_utf8_lossy(&o.stderr).into_owned(),
            )
        })
    };
    let s = String::from;

    let (out, err) = scan_with(vec![s("-H"), a.clone()]).await.unwrap();
    assert!(
        out.contains("active-missing-auth") && out.contains("/app/report "),
        "{out}\n{err}"
    );
    assert!(
        !out.contains("active-broken-access") && !out.contains("report-safe"),
        "{out}"
    );
    assert!(
        err.contains("access checks:") && err.contains("0 as a second account"),
        "{err}"
    );

    let (out, err) = scan_with(vec![
        s("-H"),
        a.clone(),
        s("--other-header"),
        b.clone(),
        s("--owner-marker"),
        s("alice"),
    ])
    .await
    .unwrap();
    assert!(out.contains("active-missing-auth"), "{out}\n{err}");
    assert!(
        out.contains("active-broken-access") && out.contains("/app/orders/1 "),
        "{out}\n{err}"
    );

    for extra in [vec![], vec![s("-H"), a.clone(), s("--no-access-checks")]] {
        let (out, err) = scan_with(extra).await.unwrap();
        assert!(
            !out.contains("active-missing-auth") && !err.contains("access checks:"),
            "{out}\n{err}"
        );
    }

    let (_, err) = scan_with(vec![s("--other-header"), b]).await.unwrap();
    assert!(err.contains("--other-header needs"), "{err}");
}

/// Discovery runs when asked, or on a test system unless switched off; the summary says what it did.
#[tokio::test(flavor = "multi_thread")]
async fn discovery_is_asked_for_or_comes_with_a_test_system() {
    let tb = bosun_testbed::start("127.0.0.1:0", None).await.unwrap();
    let url = format!("http://127.0.0.1:{}/shared-docs/index", tb.addr.port());
    for (extra, looked) in [
        (vec![], false),
        (vec!["--discover"], true),
        (vec!["--test-system"], true),
        (vec!["--test-system", "--no-discover"], false),
    ] {
        let mut args: Vec<String> = [
            "--no-crawl",
            "--check",
            "active-exposed-file",
            "--fail-on",
            "none",
        ]
        .map(String::from)
        .to_vec();
        args.extend(extra.iter().map(|s| (*s).to_string()));
        let u = url.clone();
        let o = tokio::task::spawn_blocking(move || run(u, args)).await.unwrap();
        let (out, err) = (
            String::from_utf8_lossy(&o.stdout).into_owned(),
            String::from_utf8_lossy(&o.stderr).into_owned(),
        );
        assert_eq!(
            out.contains("/shared-docs/.env"),
            looked,
            "{extra:?}: {out}\n{err}"
        );
        assert_eq!(err.contains("discovery:"), looked, "{extra:?}: {err}");
    }
}

/// A scan with no OAST server says which checks it could not run.
#[tokio::test(flavor = "multi_thread")]
async fn a_scan_without_an_oast_server_says_which_checks_did_not_run() {
    let tb = bosun_testbed::start("127.0.0.1:0", None).await.unwrap();
    let url = format!("http://127.0.0.1:{}/search?q=boat", tb.addr.port());
    let scan_with = |checks: &[&str]| {
        let mut args: Vec<String> = ["--no-crawl", "--fail-on", "none"].map(String::from).to_vec();
        for c in checks {
            args.extend(["--check".to_string(), (*c).to_string()]);
        }
        let u = url.clone();
        tokio::task::spawn_blocking(move || String::from_utf8_lossy(&run(u, args).stderr).into_owned())
    };
    let err = scan_with(&[]).await.unwrap();
    assert!(
        err.contains("not run without --oast-url") && err.contains("active-ssrf-oast"),
        "{err}"
    );
    // Nothing to say when none was asked for.
    let err = scan_with(&["active-xss-reflected"]).await.unwrap();
    assert!(!err.contains("--oast-url"), "{err}");
}
