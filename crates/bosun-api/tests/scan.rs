#![allow(clippy::unwrap_used)]
mod common;

use std::time::Duration;

use common::{Stack, client, stack};
use reqwest::StatusCode;
use serde_json::{Value, json};

async fn in_scope(s: &Stack, c: &reqwest::Client, csrf: &str) {
    let r = c
        .put(s.url("/scope"))
        .header("x-csrf-token", csrf)
        .json(&json!({ "include": [{ "host": "127.0.0.1", "allow_private": true }] }))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
}

async fn post(s: &Stack, c: &reqwest::Client, csrf: &str, path: &str, body: Value) -> (StatusCode, Value) {
    let r = c
        .post(s.url(path))
        .header("x-csrf-token", csrf)
        .json(&body)
        .send()
        .await
        .unwrap();
    (r.status(), r.json().await.unwrap_or_default())
}

async fn get(s: &Stack, c: &reqwest::Client, path: &str) -> Value {
    c.get(s.url(path)).send().await.unwrap().json().await.unwrap()
}

#[tokio::test]
async fn a_scan_of_the_testbed_pauses_resumes_finds_issues_and_is_audited() {
    let s = stack(true).await;
    let (c, csrf) = s.admin().await;
    in_scope(&s, &c, &csrf).await;
    let tb = bosun_testbed::start("127.0.0.1:0", None).await.unwrap();
    let base = format!("http://127.0.0.1:{}", tb.addr.port());
    let body = json!({
        "targets": [
            { "url": format!("{base}/search?q=boat") },
            { "url": format!("{base}/item?id=1") },
            { "url": format!("{base}/safe?id=1") },
            { "url": "http://localhost:9/outside?q=1" },
        ],
        "concurrency": 1,
    });
    let (st, v) = post(&s, &c, &csrf, "/scan/scans", body).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    let id = v["id"].as_u64().unwrap();
    // Paused right after the start: a request already out may finish, but then the scan must hold.
    let (_, p) = post(&s, &c, &csrf, &format!("/scan/scans/{id}/pause"), json!({})).await;
    assert_eq!(p["changed"], true);
    assert_eq!(get(&s, &c, &format!("/scan/scans/{id}")).await["state"], "paused");
    tokio::time::sleep(Duration::from_millis(300)).await;
    let held = tb.hits().len();
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(tb.hits().len(), held, "requests went out while paused");
    let (_, r) = post(&s, &c, &csrf, &format!("/scan/scans/{id}/resume"), json!({})).await;
    assert_eq!(r["changed"], true);
    let mut d = Value::Null;
    for _ in 0..300 {
        d = get(&s, &c, &format!("/scan/scans/{id}")).await;
        if d["state"] == "done" {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(d["state"], "done", "{d}");
    let found: Vec<String> = d["results"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| {
            format!(
                "{} {}",
                f["check"].as_str().unwrap(),
                f["point"].as_str().unwrap()
            )
        })
        .collect();
    assert_eq!(found.len(), 2, "{found:?}");
    assert!(found.contains(&"active-sqli-error query:id".to_string()));
    assert!(found.contains(&"active-xss-reflected query:q".to_string()));
    assert_eq!(d["refused"].as_array().unwrap().len(), 1);
    // The findings are issues, the probes are scanner flows, and the lifecycle is audited.
    let issues = get(&s, &c, "/issues").await.to_string();
    assert!(issues.contains("active-sqli-error"), "{issues}");
    assert!(
        get(&s, &c, "/flows?limit=200")
            .await
            .to_string()
            .contains("scanner")
    );
    let audit = get(&s, &c, "/audit").await.to_string();
    for a in ["scan.start", "scan.pause", "scan.resume"] {
        assert!(audit.contains(a), "{a} missing");
    }
    // A finished scan cannot be stopped, and an unknown one is not found.
    let (_, st) = post(&s, &c, &csrf, &format!("/scan/scans/{id}/stop"), json!({})).await;
    assert_eq!(st["changed"], false);
    let (code, _) = post(&s, &c, &csrf, "/scan/scans/999/stop", json!({})).await;
    assert_eq!(code, StatusCode::NOT_FOUND);
    let checks = get(&s, &c, "/scan/checks").await;
    let checks = checks["checks"].as_array().unwrap();
    assert!(checks.len() >= 12);
    let destructive: Vec<&str> = checks
        .iter()
        .filter(|c| c["destructive"] == true)
        .map(|c| c["id"].as_str().unwrap())
        .collect();
    assert_eq!(
        destructive,
        [
            "active-mass-assignment",
            "active-xss-stored",
            "active-default-credentials",
            "active-user-enumeration",
            "active-no-lockout",
            "active-file-upload",
            "active-xss-blind",
            "active-race-condition"
        ]
    );
    // The DNS rebinding probe is listed, needs an OAST session and only reads pages, so it is not destructive.
    assert!(
        checks
            .iter()
            .any(|c| c["id"] == "active-dns-rebinding-oast" && c["destructive"] == false),
        "{checks:?}"
    );
}

#[tokio::test]
async fn the_scan_routes_need_a_session_and_the_tester_role() {
    let s = stack(true).await;
    let (c, csrf) = s.admin().await;
    let anon = client();
    assert_eq!(
        anon.get(s.url("/scan/scans")).send().await.unwrap().status(),
        StatusCode::UNAUTHORIZED
    );
    let r = c
        .post(s.url("/users"))
        .header("x-csrf-token", &csrf)
        .json(&json!({ "username": "view", "password": "a long enough password", "role": "viewer" }))
        .send()
        .await
        .unwrap();
    assert!(r.status().is_success());
    let v = client();
    let me: Value = v
        .post(s.url("/auth/login"))
        .json(&json!({ "username": "view", "password": "a long enough password" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let vcsrf = me["csrf"].as_str().unwrap().to_string();
    assert_eq!(
        v.get(s.url("/scan/scans")).send().await.unwrap().status(),
        StatusCode::OK
    );
    for (path, body) in [
        (
            "/scan/scans",
            json!({ "targets": [{ "url": "http://127.0.0.1:9/?a=1" }] }),
        ),
        ("/scan/scans/1/stop", json!({})),
        ("/scan/scans/1/pause", json!({})),
        ("/scan/scans/1/resume", json!({})),
    ] {
        let (code, _) = post(&s, &v, &vcsrf, path, body).await;
        assert_eq!(code, StatusCode::FORBIDDEN, "{path}");
    }
    // Bad input is a 400 for a tester.
    for body in [
        json!({ "targets": [] }),
        json!({ "targets": [{ "url": "not a url" }] }),
        json!({ "targets": [{ "url": "http://127.0.0.1:9/?a=1" }], "strength": "extreme" }),
        json!({ "targets": [{ "url": "http://127.0.0.1:9/?a=1" }], "checks": ["nope"] }),
        json!({ "targets": [{ "url": "http://127.0.0.1:9/?a=1" }], "min_confidence": "sure" }),
    ] {
        let (code, _) = post(&s, &c, &csrf, "/scan/scans", body).await;
        assert_eq!(code, StatusCode::BAD_REQUEST);
    }
}

#[tokio::test]
async fn a_report_of_one_scan_holds_only_that_scans_issues() {
    let s = stack(true).await;
    let (c, csrf) = s.admin().await;
    in_scope(&s, &c, &csrf).await;
    let tb = bosun_testbed::start("127.0.0.1:0", None).await.unwrap();
    let base = format!("http://127.0.0.1:{}", tb.addr.port());
    let run = |target: String| {
        let (s, c, csrf) = (&s, &c, &csrf);
        async move {
            let (st, v) = post(
                s,
                c,
                csrf,
                "/scan/scans",
                json!({ "targets": [{ "url": target }] }),
            )
            .await;
            assert_eq!(st, StatusCode::OK, "{v}");
            let id = v["id"].as_u64().unwrap();
            for _ in 0..300 {
                if get(s, c, &format!("/scan/scans/{id}")).await["state"] == "done" {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            id
        }
    };
    let sqli = run(format!("{base}/item?id=1")).await;
    let xss = run(format!("{base}/search?q=boat")).await;
    let report = |id: u64| {
        let (s, c) = (&s, &c);
        async move {
            let r = c
                .get(s.url(&format!("/issues/report?format=json&scan={id}")))
                .send()
                .await
                .unwrap();
            assert_eq!(r.status(), StatusCode::OK);
            r.text().await.unwrap()
        }
    };
    let a = report(sqli).await;
    assert!(a.contains("active-sqli-error"), "{a}");
    assert!(!a.contains("active-xss-reflected"), "{a}");
    let b = report(xss).await;
    assert!(b.contains("active-xss-reflected"), "{b}");
    assert!(!b.contains("active-sqli-error"), "{b}");
    // The project holds both, and an unknown scan is not found (not "everything").
    let all = get(&s, &c, "/issues").await.to_string();
    assert!(all.contains("active-sqli-error") && all.contains("active-xss-reflected"));
    let r = c.get(s.url("/issues/report?scan=999")).send().await.unwrap();
    assert_eq!(r.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn an_engine_without_the_web_ui_still_serves_the_api() {
    let s = common::stack_with(true, |cfg| cfg.no_web_ui = true).await;
    let anon = client();
    for path in ["/", "/index.html", "/assets/app.js"] {
        let r = anon
            .get(format!("http://127.0.0.1:{}{path}", s.api.port()))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::NOT_FOUND, "{path}");
    }
    assert_eq!(
        anon.get(format!("http://127.0.0.1:{}/healthz", s.api.port()))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
}

#[tokio::test]
async fn dom_xss_is_an_opt_in_check_that_needs_a_browser() {
    let s = stack(true).await;
    let (c, csrf) = s.admin().await;
    in_scope(&s, &c, &csrf).await;
    let listed = get(&s, &c, "/scan/checks").await;
    let dom = listed["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|k| k["id"] == "active-dom-xss")
        .expect("listed");
    assert_eq!(dom["destructive"], false);
    // This stack has no browser: naming the check is refused up front, not after waiting in the queue.
    let (st, body) = post(
        &s,
        &c,
        &csrf,
        "/scan/scans",
        json!({ "targets": [{ "url": s.url("/") }], "checks": ["active-dom-xss"] }),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT, "{body}");
    assert!(body.to_string().contains("browser"), "{body}");
}

#[tokio::test]
async fn client_side_desync_is_an_opt_in_check_that_needs_a_browser() {
    let s = stack(true).await;
    let (c, csrf) = s.admin().await;
    in_scope(&s, &c, &csrf).await;
    let listed = get(&s, &c, "/scan/checks").await;
    let csd = listed["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|k| k["id"] == "active-client-side-desync")
        .expect("listed");
    assert_eq!(csd["destructive"], false);
    let (st, body) = post(
        &s,
        &c,
        &csrf,
        "/scan/scans",
        json!({ "targets": [{ "url": s.url("/") }], "checks": ["active-client-side-desync"] }),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT, "{body}");
    assert!(body.to_string().contains("browser"), "{body}");
}

#[tokio::test]
async fn the_sql_injection_fingerprint_is_intrusive_confirmed_per_target_and_audited() {
    let s = stack(true).await;
    let (c, csrf) = s.admin().await;
    in_scope(&s, &c, &csrf).await;
    let tb = bosun_testbed::start("127.0.0.1:0", None).await.unwrap();
    let port = tb.addr.port();
    let url = format!("http://127.0.0.1:{port}/sqli/error/pg?id=1");
    // Listed as intrusive and opt-in, not destructive.
    let checks = get(&s, &c, "/scan/checks").await;
    let f = checks["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == "active-sqli-fingerprint")
        .unwrap();
    assert_eq!(
        (&f["intrusive"], &f["opt_in"], &f["destructive"]),
        (&json!(true), &json!(true), &json!(false))
    );
    // Named without a confirmed target: refused, and nothing is sent.
    let named = json!({ "targets": [{ "url": url }], "checks": ["active-sqli-fingerprint"] });
    let (st, v) = post(&s, &c, &csrf, "/scan/scans", named).await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{v}");
    assert!(v.to_string().contains("confirmed"), "{v}");
    // It cannot be scheduled.
    let sched = json!({
        "name": "nightly", "every_secs": 3600,
        "scan": {
            "targets": [{ "url": url }],
            "checks": ["active-sqli-fingerprint"],
            "confirm_fingerprint": [format!("127.0.0.1:{port}")],
        },
    });
    let (st, v) = post(&s, &c, &csrf, "/scan/schedules", sched).await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{v}");
    assert!(tb.hits().is_empty());
    // Confirmed: the DBMS is named, and the confirmation is in the audit entry.
    let body = json!({
        "targets": [{ "url": url }],
        "checks": ["active-sqli-fingerprint"],
        "strength": "low",
        "confirm_fingerprint": [format!("127.0.0.1:{port}")],
    });
    let (st, v) = post(&s, &c, &csrf, "/scan/scans", body).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    let id = v["id"].as_u64().unwrap();
    let mut d = Value::Null;
    for _ in 0..300 {
        d = get(&s, &c, &format!("/scan/scans/{id}")).await;
        if d["state"] == "done" {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(d["state"], "done", "{d}");
    let detail = d["results"][0]["detail"].as_str().unwrap();
    assert!(
        detail.contains("PostgreSQL") && detail.contains("Current user: app_rw"),
        "{detail}"
    );
    let audit = get(&s, &c, "/audit").await.to_string();
    assert!(
        audit.contains("intrusive SQL injection fingerprint") && audit.contains(&format!("127.0.0.1:{port}")),
        "{audit}"
    );
}

async fn fingerprint_scan(s: &Stack, c: &reqwest::Client, csrf: &str, port: u16, path: &str) -> Value {
    let body = json!({
        "targets": [{ "url": format!("http://127.0.0.1:{port}{path}") }],
        "checks": ["active-sqli-fingerprint"],
        "strength": "low",
        "concurrency": 1,
        "confirm_fingerprint": [format!("127.0.0.1:{port}")],
    });
    let (st, v) = post(s, c, csrf, "/scan/scans", body).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    let id = v["id"].as_u64().unwrap();
    let mut d = Value::Null;
    for _ in 0..300 {
        d = get(s, c, &format!("/scan/scans/{id}")).await;
        if d["state"] == "done" {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(d["state"], "done", "{d}");
    d
}

#[tokio::test]
async fn a_recorded_technology_makes_the_fingerprint_check_try_its_usual_dbms_first() {
    use bosun_model::{FlowSource, Scheme};
    let s = stack(true).await;
    let (c, csrf) = s.admin().await;
    in_scope(&s, &c, &csrf).await;
    let tb = bosun_testbed::start("127.0.0.1:0", None).await.unwrap();
    let port = tb.addr.port();
    let path = "/sqli/blind/mssql?id=1"; // errors are hidden, so only the hint orders the probes
    let before = fingerprint_scan(&s, &c, &csrf, port, path).await;
    // The history now holds a response from that host that names ASP.NET (WP-82's technology fingerprint).
    let project = s.state.project();
    let id = project.next_flow_id();
    let resp = b"HTTP/1.1 200 OK\r\nX-AspNet-Version: 4.0.30319\r\nContent-Length: 0\r\n\r\n".to_vec();
    project
        .write_batch(
            &[bosun_store::NewFlow {
                id,
                source: FlowSource::Proxy,
                started_ms: 1,
                duration_ms: Some(1),
                ttfb_ms: None,
                scheme: Scheme::Http,
                host: "127.0.0.1".into(),
                port,
                method: "GET".into(),
                path: "/".into(),
                http_version: "HTTP/1.1".into(),
                status: Some(200),
                in_scope: true,
                edited: false,
                error: None,
                request: b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n".to_vec(),
                original_request: None,
                response: Some(resp),
                original_response: None,
                response_truncated: false,
            }],
            &[],
        )
        .unwrap();
    let after = fingerprint_scan(&s, &c, &csrf, port, path).await;
    assert_eq!(before["results"][0]["detail"], after["results"][0]["detail"]);
    let (b, a) = (
        before["requests"].as_u64().unwrap(),
        after["requests"].as_u64().unwrap(),
    );
    assert!(a < b, "{a} requests with the hint, {b} without");
}

#[tokio::test]
async fn a_stored_yaml_check_with_requests_runs_in_a_scan() {
    let s = stack(true).await;
    let (c, csrf) = s.admin().await;
    in_scope(&s, &c, &csrf).await;
    let tb = bosun_testbed::start("127.0.0.1:0", None).await.unwrap();
    let yaml = "version: 1\nid: about-team\ninfo: {name: The about page lists the team, severity: low}\nrequests:\n  - path: ['{{RootURL}}/about']\n    matchers: [{type: word, words: ['/about/team']}]\n";
    let (st, v) = post(&s, &c, &csrf, "/checks", json!({ "yaml": yaml })).await;
    assert_eq!(st, StatusCode::CREATED, "{v}");
    // A check that needs a callback is stored too; it runs only when the scan has an OAST server.
    let oast = yaml
        .replace("/about']", "/about?u={{interactsh-url}}']")
        .replace("about-team", "about-oast");
    let (st, v) = post(&s, &c, &csrf, "/checks", json!({ "yaml": oast })).await;
    assert_eq!(st, StatusCode::CREATED, "{v}");
    let target = json!([{ "url": format!("http://127.0.0.1:{}/safe?id=1", tb.addr.port()) }]);
    // Other checks named: the stored check sends nothing.
    let body = json!({ "targets": target, "checks": ["active-sqli-error"] });
    let (st, v) = post(&s, &c, &csrf, "/scan/scans", body).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    // The group named (opt-in): it runs (the one needing a callback is skipped) and its finding is an issue.
    let body = json!({ "targets": target, "checks": ["active-custom-yaml"] });
    let (st, v) = post(&s, &c, &csrf, "/scan/scans", body).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    let id = v["id"].as_u64().unwrap();
    let mut d = Value::Null;
    for _ in 0..300 {
        d = get(&s, &c, &format!("/scan/scans/{id}")).await;
        if d["state"] == "done" {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(d["state"], "done", "{d}");
    let found: Vec<&str> = d["results"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["check"].as_str().unwrap())
        .collect();
    assert_eq!(found, ["about-team"], "{d}");
    assert!(tb.hits().iter().any(|h| h == "GET /about"), "{:?}", tb.hits());
    assert!(get(&s, &c, "/issues").await.to_string().contains("about-team"));
}

/// Regression: the API built each target without the `fields` the request carried, so the field kinds a crawl found
/// (WP-101) never reached the scanner and a button's label was tested like any value.
#[tokio::test]
async fn the_field_kinds_a_target_carries_reach_the_scanner() {
    let s = stack(true).await;
    let (c, csrf) = s.admin().await;
    in_scope(&s, &c, &csrf).await;
    let tb = bosun_testbed::start("127.0.0.1:0", None).await.unwrap();
    let base = format!("http://127.0.0.1:{}", tb.addr.port());
    let body = json!({
        "targets": [{ "url": format!("{base}/search?q=boat&go=Go"), "fields": { "q": "text", "go": "submit" } }],
        "concurrency": 1,
    });
    let (st, v) = post(&s, &c, &csrf, "/scan/scans", body).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    let id = v["id"].as_u64().unwrap();
    let mut d = Value::Null;
    for _ in 0..400 {
        d = get(&s, &c, &format!("/scan/scans/{id}")).await;
        if d["state"] == "done" {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(d["state"], "done", "{d}");
    assert_eq!(d["fixed_points"], 1, "{d}");
}

/// Records a request in the history as the proxy would have.
fn record(s: &Stack, host: &str, port: u16, request: &[u8]) -> i64 {
    record_with(s, host, port, request, None)
}

fn record_response(s: &Stack, host: &str, port: u16, response: &[u8]) {
    use bosun_model::{FlowSource, Scheme};
    let project = s.state.project();
    let flow = bosun_store::NewFlow {
        id: project.next_flow_id(),
        source: FlowSource::Proxy,
        started_ms: 1,
        duration_ms: Some(1),
        ttfb_ms: None,
        scheme: Scheme::Http,
        host: host.into(),
        port,
        method: "GET".into(),
        path: "/".into(),
        http_version: "HTTP/1.1".into(),
        status: Some(200),
        in_scope: true,
        edited: false,
        error: None,
        request: b"GET / HTTP/1.1\r\n\r\n".to_vec(),
        original_request: None,
        response: Some(response.to_vec()),
        original_response: None,
        response_truncated: false,
    };
    project.write_batch(&[flow], &[]).unwrap();
}

fn record_with(s: &Stack, host: &str, port: u16, request: &[u8], error: Option<&str>) -> i64 {
    use bosun_model::{FlowSource, Scheme};
    let project = s.state.project();
    let id = project.next_flow_id();
    project
        .write_batch(
            &[bosun_store::NewFlow {
                id,
                source: FlowSource::Proxy,
                started_ms: 1,
                duration_ms: Some(1),
                ttfb_ms: None,
                scheme: Scheme::Http,
                host: host.into(),
                port,
                method: String::from_utf8_lossy(request.split(|b| *b == b' ').next().unwrap_or_default())
                    .into_owned(),
                path: "/".into(),
                http_version: "HTTP/1.1".into(),
                status: Some(200),
                in_scope: true,
                edited: false,
                error: error.map(str::to_string),
                request: request.to_vec(),
                original_request: None,
                response: None,
                original_response: None,
                response_truncated: false,
            }],
            &[],
        )
        .unwrap();
    id
}

async fn finished(s: &Stack, c: &reqwest::Client, path: &str) -> Value {
    for _ in 0..600 {
        let d = get(s, c, path).await;
        if !matches!(d["state"].as_str(), Some("running" | "queued")) {
            return d;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("{path} never finished");
}

#[tokio::test]
async fn a_finished_crawl_can_be_scanned() {
    let s = stack(true).await;
    let (c, csrf) = s.admin().await;
    in_scope(&s, &c, &csrf).await;
    let tb = bosun_testbed::start("127.0.0.1:0", None).await.unwrap();
    let start = format!("http://127.0.0.1:{}/", tb.addr.port());
    let (st, v) = post(
        &s,
        &c,
        &csrf,
        "/crawl/crawls",
        json!({ "start": [start], "delay_ms": 0 }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{v}");
    let crawl = v["id"].as_u64().unwrap();
    finished(&s, &c, &format!("/crawl/crawls/{crawl}")).await;
    let (st, v) = post(&s, &c, &csrf, "/scan/scans", json!({ "from_crawl": crawl })).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    let targets = v["source"]["targets"].as_array().unwrap();
    assert!(!targets.is_empty(), "{v}");
    assert_eq!(v["targets"].as_u64().unwrap() as usize, targets.len());
    let d = finished(&s, &c, &format!("/scan/scans/{}", v["id"])).await;
    assert_eq!(d["state"], "done", "{d}");
    assert!(!d["results"].as_array().unwrap().is_empty(), "{d}");
    assert!(d.get("source").is_none(), "only the start reply names the source");
    assert!(get(&s, &c, "/audit").await.to_string().contains("from crawl"));
}

#[tokio::test]
async fn a_crawl_source_is_refused_when_unknown_or_unfinished() {
    let s = stack(true).await;
    let (c, csrf) = s.admin().await;
    in_scope(&s, &c, &csrf).await;
    let (st, _) = post(&s, &c, &csrf, "/scan/scans", json!({ "from_crawl": 999 })).await;
    assert_eq!(st, StatusCode::NOT_FOUND);
    let tb = bosun_testbed::start("127.0.0.1:0", None).await.unwrap();
    let start = format!("http://127.0.0.1:{}/", tb.addr.port());
    // Slow enough to still be running when the scan asks for it.
    let (_, v) = post(
        &s,
        &c,
        &csrf,
        "/crawl/crawls",
        json!({ "start": [start], "delay_ms": 2000 }),
    )
    .await;
    let crawl = v["id"].as_u64().unwrap();
    let (st, v) = post(&s, &c, &csrf, "/scan/scans", json!({ "from_crawl": crawl })).await;
    assert_eq!(st, StatusCode::CONFLICT, "{v}");
    post(&s, &c, &csrf, &format!("/crawl/crawls/{crawl}/stop"), json!({})).await;
    // A crawl that could load nothing has nothing to scan, and says why.
    let (_, v) = post(
        &s,
        &c,
        &csrf,
        "/crawl/crawls",
        json!({ "start": ["http://127.0.0.1:1/"] }),
    )
    .await;
    let dead = v["id"].as_u64().unwrap();
    finished(&s, &c, &format!("/crawl/crawls/{dead}")).await;
    let (st, v) = post(&s, &c, &csrf, "/scan/scans", json!({ "from_crawl": dead })).await;
    assert_eq!(st, StatusCode::CONFLICT, "{v}");
}

#[tokio::test]
async fn history_requests_can_be_scanned_and_outside_ones_are_counted() {
    let s = stack(true).await;
    let (c, csrf) = s.admin().await;
    in_scope(&s, &c, &csrf).await;
    let inside = record(
        &s,
        "127.0.0.1",
        9,
        b"POST /a HTTP/1.1\r\nHost: x\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\nq=1",
    );
    let again = record(
        &s,
        "127.0.0.1",
        9,
        b"POST /a HTTP/1.1\r\nHost: x\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\nq=1",
    );
    let outside = record(&s, "other.test", 80, b"GET /b?q=1 HTTP/1.1\r\n\r\n");
    let junk = record(&s, "127.0.0.1", 9, b"nonsense");
    let (st, v) = post(
        &s,
        &c,
        &csrf,
        "/scan/scans",
        json!({ "from_flows": [inside, again, outside, junk] }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert_eq!(v["source"]["targets"].as_array().unwrap().len(), 1, "{v}");
    assert_eq!(v["source"]["out_of_scope"], 1);
    assert_eq!(v["source"]["unusable"], 1);
    assert_eq!(v["source"]["can_change_data"], 1);
    let (st, v) = post(&s, &c, &csrf, "/scan/scans", json!({ "from_flows": [outside] })).await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert!(v.to_string().contains("outside the scope"), "{v}");
    let (st, v) = post(&s, &c, &csrf, "/scan/scans", json!({ "from_flows": [junk] })).await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert!(v.to_string().contains("no request can be scanned"), "{v}");
}

#[tokio::test]
async fn exactly_one_source_is_required_and_typed_targets_keep_their_limit() {
    let s = stack(true).await;
    let (c, csrf) = s.admin().await;
    in_scope(&s, &c, &csrf).await;
    for body in [
        json!({}),
        json!({ "targets": [{ "url": "http://127.0.0.1:9/" }], "from_crawl": 1 }),
        json!({ "targets": [{ "url": "http://127.0.0.1:9/" }], "from_flows": [1] }),
        json!({ "targets": vec![json!({ "url": "http://127.0.0.1:9/" }); 2001] }),
    ] {
        let (st, _) = post(&s, &c, &csrf, "/scan/scans", body).await;
        assert_eq!(st, StatusCode::BAD_REQUEST);
    }
}

/// "Add host to scope" leaves `allow_private` off, so a name for this machine is in scope and still refused by the
/// gate: the start must say so rather than run a scan that sends nothing.
#[tokio::test]
async fn targets_the_gate_refuses_as_private_are_counted_and_not_started() {
    let s = stack(true).await;
    let (c, csrf) = s.admin().await;
    let r = c
        .put(s.url("/scope"))
        .header("x-csrf-token", &csrf)
        .json(
            &json!({ "include": [{ "host": "127.0.0.1", "allow_private": true }, { "host": "localhost" }] }),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let inside = record(&s, "127.0.0.1", 9, b"GET /a?q=1 HTTP/1.1\r\n\r\n");
    let private = record(&s, "localhost", 9, b"GET /b?q=1 HTTP/1.1\r\n\r\n");
    let (st, v) = post(&s, &c, &csrf, "/scan/scans", json!({ "from_flows": [private] })).await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{v}");
    assert!(v.to_string().contains("allow_private"), "{v}");
    let (st, v) = post(
        &s,
        &c,
        &csrf,
        "/scan/scans",
        json!({ "from_flows": [inside, private] }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert_eq!(v["source"]["private_address"], 1, "{v}");
    assert_eq!(v["source"]["targets"].as_array().unwrap().len(), 1, "{v}");
}

#[tokio::test]
async fn history_requests_too_big_to_queue_together_are_refused() {
    let s = stack(true).await;
    let (c, csrf) = s.admin().await;
    in_scope(&s, &c, &csrf).await;
    let ids: Vec<i64> = (0..3)
        .map(|n| {
            let body = format!("a={n}{}", "x".repeat(23 << 20));
            let raw = format!(
                "POST /up HTTP/1.1\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
            record(&s, "127.0.0.1", 9, raw.as_bytes())
        })
        .collect();
    let (st, v) = post(&s, &c, &csrf, "/scan/scans", json!({ "from_flows": ids })).await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{v}");
    assert!(v.to_string().contains("too large"), "{v}");
}

#[tokio::test]
async fn a_crawl_stopped_by_robots_says_so() {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = l.accept().await {
            tokio::spawn(async move {
                use tokio::io::{AsyncReadExt, AsyncWriteExt};
                let mut buf = [0u8; 4096];
                let _ = sock.read(&mut buf).await;
                let body = "User-agent: *\nDisallow: /\n";
                let reply = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(reply.as_bytes()).await;
            });
        }
    });
    let s = stack(true).await;
    let (c, csrf) = s.admin().await;
    in_scope(&s, &c, &csrf).await;
    let (_, v) = post(
        &s,
        &c,
        &csrf,
        "/crawl/crawls",
        json!({ "start": [format!("http://127.0.0.1:{port}/")] }),
    )
    .await;
    let crawl = v["id"].as_u64().unwrap();
    finished(&s, &c, &format!("/crawl/crawls/{crawl}")).await;
    let (st, v) = post(&s, &c, &csrf, "/scan/scans", json!({ "from_crawl": crawl })).await;
    assert_eq!(st, StatusCode::CONFLICT, "{v}");
    assert!(v.to_string().contains("robots.txt"), "{v}");
}

/// The proxy records a chunked request's body already decoded, under the header the client sent. That is a whole
/// request; one it could not record whole says so and is left out.
#[tokio::test]
async fn proxied_chunked_requests_are_usable_and_cut_off_ones_are_not() {
    let s = stack(true).await;
    let (c, csrf) = s.admin().await;
    in_scope(&s, &c, &csrf).await;
    let chunked = record(
        &s,
        "127.0.0.1",
        9,
        b"POST /c HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\na=1",
    );
    let cut = record_with(
        &s,
        "127.0.0.1",
        9,
        b"POST /cut HTTP/2\r\n\r\nabc",
        Some(bosun_model::REQUEST_CUT),
    );
    let stripped = record_with(
        &s,
        "127.0.0.1",
        9,
        b"PUT /stripped HTTP/2\r\n\r\n",
        Some(bosun_model::BODIES_NOT_RECORDED),
    );
    let page = record_with(
        &s,
        "127.0.0.1",
        9,
        b"GET /page HTTP/2\r\n\r\n",
        Some(bosun_model::BODIES_NOT_RECORDED),
    );
    let (st, v) = post(
        &s,
        &c,
        &csrf,
        "/scan/scans",
        json!({ "from_flows": [chunked, cut, stripped, page] }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert_eq!(v["source"]["unusable"], 2, "{v}");
    let urls: Vec<&str> = v["source"]["targets"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["url"].as_str().unwrap())
        .collect();
    assert_eq!(urls, ["http://127.0.0.1:9/c", "http://127.0.0.1:9/page"], "{v}");
}

#[tokio::test]
async fn a_crawl_with_more_than_2000_targets_is_one_scan_and_post_forms_are_audited() {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let page: String = (0..2100)
        .map(|n| format!("<form method=\"post\" action=\"/f{n}\"><input name=\"q\" value=\"1\"></form>"))
        .collect();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = l.accept().await {
            let page = page.clone();
            tokio::spawn(async move {
                use tokio::io::{AsyncReadExt, AsyncWriteExt};
                let mut buf = [0u8; 4096];
                let _ = sock.read(&mut buf).await;
                let reply = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{page}",
                    page.len()
                );
                let _ = sock.write_all(reply.as_bytes()).await;
            });
        }
    });
    let s = stack(true).await;
    let (c, csrf) = s.admin().await;
    in_scope(&s, &c, &csrf).await;
    let (_, v) = post(
        &s,
        &c,
        &csrf,
        "/crawl/crawls",
        json!({ "start": [format!("http://127.0.0.1:{port}/")], "sitemap": false }),
    )
    .await;
    let crawl = v["id"].as_u64().unwrap();
    finished(&s, &c, &format!("/crawl/crawls/{crawl}")).await;
    let (st, v) = post(
        &s,
        &c,
        &csrf,
        "/scan/scans",
        json!({ "from_crawl": crawl, "post_forms": true, "group": false }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert_eq!(v["targets"], 2101, "{}", v["targets"]);
    let id = v["id"].as_u64().unwrap();
    post(&s, &c, &csrf, &format!("/scan/scans/{id}/stop"), json!({})).await;
    let log = get(&s, &c, "/audit?limit=50").await.to_string();
    assert!(
        log.contains(&format!("from crawl {crawl} with POST forms")),
        "{log}"
    );
}

/// What the passive scanner saw on the sites a scan tested belongs to that scan; what it saw elsewhere does not.
#[tokio::test]
async fn a_scan_has_the_passive_findings_of_its_own_sites() {
    let s = stack(true).await;
    let (c, csrf) = s.admin().await;
    in_scope(&s, &c, &csrf).await;
    // A recorded page of some other site, with a header the passive scanner reports.
    record_response(
        &s,
        "other.test",
        80,
        b"HTTP/1.1 200 OK\r\nServer: nginx/1.18.0\r\nContent-Length: 0\r\n\r\n",
    );
    let port = serve_cookie_page().await;
    let (st, v) = post(
        &s,
        &c,
        &csrf,
        "/scan/scans",
        json!({ "targets": [{ "url": format!("http://127.0.0.1:{port}/?q=1") }], "checks": ["active-xss-reflected"] }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{v}");
    let id = v["id"].as_u64().unwrap();
    finished(&s, &c, &format!("/scan/scans/{id}")).await;
    let mut passive = Value::Null;
    for _ in 0..600 {
        passive = get(&s, &c, &format!("/scan/scans/{id}/passive")).await;
        if passive["pending"] == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let issues = passive["issues"].as_array().unwrap();
    assert!(
        issues.iter().any(|i| i["rule"] == "cookie-no-httponly"),
        "{passive}"
    );
    for i in issues {
        assert_eq!(i["host"], "127.0.0.1", "{i}");
        assert!(!i["rule"].as_str().unwrap().starts_with("active-"), "{i}");
    }
    let report = |extra: &str| {
        let url = s.url(&format!("/issues/report?format=sarif&scan={id}{extra}"));
        let c = c.clone();
        async move { c.get(url).send().await.unwrap().text().await.unwrap() }
    };
    assert!(report("&passive=1").await.contains("cookie-no-httponly"));
    assert!(!report("").await.contains("cookie-no-httponly"));
}

async fn serve_cookie_page() -> u16 {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = l.accept().await {
            tokio::spawn(async move {
                use tokio::io::{AsyncReadExt, AsyncWriteExt};
                let mut buf = [0u8; 4096];
                let _ = sock.read(&mut buf).await;
                let _ = sock
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nSet-Cookie: sid=1\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                    .await;
            });
        }
    });
    port
}

#[tokio::test]
async fn a_scan_of_a_test_system_saves_data_and_says_so_in_the_audit_log() {
    let s = stack(true).await;
    let (c, csrf) = s.admin().await;
    in_scope(&s, &c, &csrf).await;
    let tb = bosun_testbed::start("127.0.0.1:0", None).await.unwrap();
    let (st, v) = post(
        &s,
        &c,
        &csrf,
        "/scan/scans",
        json!({
            "targets": [{ "url": format!("http://127.0.0.1:{}/guestbook", tb.addr.port()), "method": "POST", "body": "msg=hi" }],
            "test_system": true,
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{v}");
    let done = finished(&s, &c, &format!("/scan/scans/{}", v["id"].as_u64().unwrap())).await;
    assert!(
        done["results"].to_string().contains("active-xss-stored"),
        "{done}"
    );
    let audit = get(&s, &c, "/audit").await.to_string();
    assert!(audit.contains("test system: checks that change data"), "{audit}");
}
