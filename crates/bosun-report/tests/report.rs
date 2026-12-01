//! Golden-file tests for each format (`BLESS=1 cargo test -p bosun-report` rewrites them), SARIF schema validation,
//! redaction and escaping.

#![allow(clippy::unwrap_used)]
use bosun_report::{
    Confidence, Dest, Evidence, Format, Issue, Options, Severity, Status, Tracker, html_csp, parse_created,
    push_plan, redact, render, tracker_export,
};

#[test]
fn push_plans_carry_the_destination_and_reject_bad_ones() {
    let issue = &fixture()[0];
    let x = |t| tracker_export(issue, t, Options { redact: true });
    let gh = push_plan(&x(Tracker::Github), &Dest::Github { repo: "acme/web" }).unwrap();
    assert_eq!(gh.path, "/repos/acme/web/issues");
    assert!(gh.body["title"].as_str().unwrap().contains("Session cookie"));
    let jira = push_plan(
        &x(Tracker::Jira),
        &Dest::Jira {
            project_key: "SEC",
            issue_type: "Bug",
        },
    )
    .unwrap();
    assert_eq!(jira.body["fields"]["project"]["key"], "SEC");
    assert_eq!(jira.body["fields"]["issuetype"]["name"], "Bug");
    let lin = push_plan(&x(Tracker::Linear), &Dest::Linear { team_id: "ab-12" }).unwrap();
    assert_eq!(lin.body["variables"]["input"]["teamId"], "ab-12");
    assert!(lin.path.is_empty());
    for repo in ["acme", "acme/web/x", "../x", "a/..", "a b/c", "a/b?x=1", ""] {
        assert!(Dest::Github { repo }.validate().is_err(), "{repo}");
    }
    assert!(
        Dest::Jira {
            project_key: "S EC",
            issue_type: "Bug"
        }
        .validate()
        .is_err()
    );
    assert!(Dest::Linear { team_id: "a\"b" }.validate().is_err());
}

#[test]
fn tracker_answers_are_read_defensively() {
    let ok = |t, base: &str, s, b: &str| parse_created(t, base, s, b.as_bytes());
    let c = ok(
        Tracker::Github,
        "",
        201,
        r#"{"number":12,"html_url":"https://example.test/acme/web/issues/12"}"#,
    )
    .unwrap();
    assert_eq!(
        (c.key.as_str(), c.url.as_str()),
        ("#12", "https://example.test/acme/web/issues/12")
    );
    let c = ok(
        Tracker::Jira,
        "https://x.example/",
        201,
        r#"{"key":"SEC-7","self":"x"}"#,
    )
    .unwrap();
    assert_eq!(c.url, "https://x.example/browse/SEC-7");
    let c = ok(
        Tracker::Linear,
        "",
        200,
        r#"{"data":{"issueCreate":{"success":true,"issue":{"identifier":"ENG-3","url":"https://linear.app/a/issue/ENG-3"}}}}"#,
    )
    .unwrap();
    assert_eq!(c.key, "ENG-3");
    // Wrong status, junk, a link that is not http(s), a key that would break out of a URL, a Linear error.
    assert!(
        ok(Tracker::Github, "", 403, r#"{"message":"Bad credentials"}"#)
            .unwrap_err()
            .contains("Bad credentials")
    );
    assert!(ok(Tracker::Github, "", 201, "not json").is_err());
    assert!(
        ok(
            Tracker::Github,
            "",
            201,
            r#"{"number":1,"html_url":"javascript:alert(1)"}"#
        )
        .is_err()
    );
    assert!(ok(Tracker::Jira, "https://x.example", 201, r#"{"key":"A/../B"}"#).is_err());
    assert!(
        ok(
            Tracker::Linear,
            "",
            200,
            r#"{"errors":[{"message":"nope\u0007"}]}"#
        )
        .unwrap_err()
        .ends_with("nope")
    );
    assert!(
        ok(
            Tracker::Linear,
            "",
            200,
            r#"{"data":{"issueCreate":{"success":false}}}"#
        )
        .is_err()
    );
    let long = format!(r#"{{"message":"{}"}}"#, "x".repeat(5000));
    assert!(ok(Tracker::Github, "", 422, &long).unwrap_err().len() < 300);
}

fn fixture() -> Vec<Issue> {
    vec![
        Issue {
            id: 2,
            issue_type: "cookie-no-httponly".into(),
            title: "Session cookie without HttpOnly".into(),
            severity: Severity::Low,
            confidence: Confidence::Certain,
            status: Status::Confirmed,
            method: "GET".into(),
            url: "https://app.example/login?next=/home&token=abc123secret".into(),
            description: "The session cookie can be read by script.".into(),
            remediation: "Set the HttpOnly attribute.".into(),
            cwe: vec![1004],
            owasp: vec!["A05:2021".into()],
            evidence: vec![Evidence {
                part: "response".into(),
                excerpt: "HTTP/1.1 200 OK\nSet-Cookie: sid=deadbeefcafe; Path=/\nContent-Type: text/html"
                    .into(),
            }],
        },
        Issue {
            id: 1,
            issue_type: "missing-csp".into(),
            title: "No Content-Security-Policy".into(),
            severity: Severity::Medium,
            confidence: Confidence::Firm,
            status: Status::New,
            method: "GET".into(),
            url: "https://app.example/".into(),
            description: String::new(),
            remediation: "Send a Content-Security-Policy header.".into(),
            cwe: vec![693],
            owasp: vec![],
            evidence: vec![],
        },
        Issue {
            id: 3,
            issue_type: "server-banner".into(),
            title: "Server version disclosed".into(),
            severity: Severity::Info,
            confidence: Confidence::Tentative,
            status: Status::FalsePositive,
            method: "GET".into(),
            url: "https://app.example/status".into(),
            description: String::new(),
            remediation: String::new(),
            cwe: vec![200],
            owasp: vec![],
            evidence: vec![],
        },
    ]
}

fn hostile() -> Vec<Issue> {
    vec![Issue {
        id: 9,
        issue_type: "reflected".into(),
        title: "<script>alert(1)</script> \"quoted\" & `tick` [x](javascript:alert(1))".into(),
        severity: Severity::High,
        confidence: Confidence::Firm,
        status: Status::New,
        method: "GET".into(),
        url: "https://t.example/?q=<img src=x onerror=alert(1)>".into(),
        description: "<svg onload=alert(1)> **bold**".into(),
        remediation: "</style><script>alert(2)</script>".into(),
        cwe: vec![79],
        owasp: vec![],
        evidence: vec![Evidence {
            part: "response".into(),
            excerpt: "</pre><script>alert(3)</script>\n```\n# heading\u{1}\u{FFFF}".into(),
        }],
    }]
}

fn golden(name: &str, got: &str) {
    let path = format!("{}/tests/golden/{name}", env!("CARGO_MANIFEST_DIR"));
    if std::env::var_os("BLESS").is_some() {
        std::fs::write(&path, got).unwrap();
        return;
    }
    let want =
        std::fs::read_to_string(&path).unwrap_or_else(|_| panic!("missing golden {path}; run with BLESS=1"));
    assert_eq!(
        got, want,
        "golden {name} differs; run with BLESS=1 if the change is intended"
    );
}

#[test]
fn golden_files() {
    for f in [
        Format::Html,
        Format::Json,
        Format::Sarif,
        Format::Junit,
        Format::Markdown,
    ] {
        golden(
            &format!("report.{}", f.extension()),
            &render(&fixture(), f, Options::default()),
        );
    }
}

#[test]
fn sarif_validates_against_the_schema() {
    let schema: serde_json::Value = serde_json::from_str(include_str!("sarif-schema-2.1.0.json")).unwrap();
    let validator = jsonschema::validator_for(&schema).unwrap();
    for issues in [fixture(), hostile(), vec![]] {
        let doc: serde_json::Value =
            serde_json::from_str(&render(&issues, Format::Sarif, Options::default())).unwrap();
        let errors: Vec<String> = validator.iter_errors(&doc).map(|e| e.to_string()).collect();
        assert!(errors.is_empty(), "{errors:?}");
    }
}

#[test]
fn secrets_are_redacted_by_default_and_kept_when_asked() {
    let issues = fixture();
    for f in [
        Format::Html,
        Format::Json,
        Format::Sarif,
        Format::Junit,
        Format::Markdown,
    ] {
        let out = render(&issues, f, Options::default());
        assert!(!out.contains("abc123secret"), "{f:?} leaks the URL token");
        assert!(!out.contains("deadbeefcafe"), "{f:?} leaks the cookie");
        assert!(
            out.contains("[redacted]")
                || out.contains("&#91;redacted&#93;")
                || out.contains("\\[redacted\\]")
        );
    }
    let raw = render(&issues, Format::Json, Options { redact: false });
    assert!(raw.contains("abc123secret") && raw.contains("deadbeefcafe"));
}

#[test]
fn redact_patterns() {
    assert!(!redact("Authorization: Bearer abcdefghijkl").contains("abcdefghijkl"));
    assert!(!redact("Cookie: a=b; c=d").contains("c=d"));
    assert!(!redact("curl https://user:hunter2@host/").contains("hunter2"));
    assert!(!redact("{\"password\": \"hunter2\"}").contains("hunter2"));
    assert!(!redact("id=eyJhbGciOi.eyJzdWIiOiIx.SflKxwRJSM").contains("SflKxwRJSM"));
    assert_eq!(redact("name=alice&page=2"), "name=alice&page=2");
    assert_eq!(redact(&redact("password=x")), redact("password=x"));
}

#[test]
fn html_report_carries_no_markup_from_the_target() {
    let out = render(&hostile(), Format::Html, Options::default());
    // The only script-like and tag-like text is escaped; the document has no script element, handler or link.
    for bad in [
        "<script", "<img", "<svg", "</pre><", "<a ", "<iframe", "<link", "<style><",
    ] {
        assert!(!out.contains(bad), "html contains {bad:?}");
    }
    assert!(out.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
    let csp = html_csp();
    assert!(out.contains("http-equiv=\"Content-Security-Policy\""));
    assert!(
        csp.contains("default-src 'none'") && !csp.contains("script-src") && !csp.contains("unsafe-inline")
    );
    assert!(csp.contains("style-src 'sha256-"));
}

#[test]
fn markdown_and_junit_neutralise_hostile_text() {
    let mut no_evidence = hostile();
    no_evidence[0].evidence.clear();
    // Outside a code fence no raw tag survives (inside one, Markdown renderers show text as it is).
    assert!(!render(&no_evidence, Format::Markdown, Options::default()).contains("<script"));
    let md = render(&hostile(), Format::Markdown, Options::default());
    assert!(!md.contains("[x](javascript"), "link syntax survives");
    // The evidence fence is longer than the backtick run inside it.
    assert!(md.contains("````\n</pre>"));
    let xml = render(&hostile(), Format::Junit, Options::default());
    assert!(!xml.contains("<script") && !xml.contains('\u{1}') && !xml.contains('\u{FFFF}'));
}

#[test]
fn format_names() {
    assert_eq!(Format::parse("MD").unwrap(), Format::Markdown);
    assert_eq!(Format::parse("junit").unwrap(), Format::Junit);
    assert!(Format::parse("pdf").is_err());
}
