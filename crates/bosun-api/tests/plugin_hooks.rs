//! Plugin hooks in the running engine (WP-62): an approved plugin's `passive_check` runs on recorded flows and its
//! findings become issues attributed to the plugin; a plugin that is not loaded contributes nothing.
//!
//! Needs the `wasm32-unknown-unknown` target to build the example plugin: skipped locally without it, a failure in
//! CI (where `CI` is set).

#![allow(clippy::unwrap_used)]
mod common;

use std::path::PathBuf;
use std::process::Command;
use std::time::{Duration, Instant};

use bosun_model::{FlowSource, Scheme};
use bosun_store::{IssueFilter, NewFlow};
use common::stack_with;
use serde_json::json;

/// Build the example plugins; the path of `module`, or `None` when this machine cannot.
fn example_wasm(module: &str) -> Option<PathBuf> {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../sdk/examples");
    let out = Command::new(env!("CARGO"))
        .args([
            "build",
            "--release",
            "--target",
            "wasm32-unknown-unknown",
            "--quiet",
        ])
        .current_dir(&dir)
        // cargo-llvm-cov instruments its own build through the environment; the wasm build has no profiler runtime.
        .env_clear()
        .envs(std::env::vars().filter(|(k, _)| !coverage_env(k)))
        .output()
        .unwrap();
    if out.status.success() {
        return Some(dir.join(format!("target/wasm32-unknown-unknown/release/{module}.wasm")));
    }
    let why = String::from_utf8_lossy(&out.stderr);
    assert!(
        std::env::var_os("CI").is_none(),
        "the example plugins do not build: {why}"
    );
    eprintln!("skipping: the example plugins do not build here: {why}");
    None
}

fn flow(id: i64, response: &str) -> NewFlow {
    NewFlow {
        id,
        source: FlowSource::Proxy,
        started_ms: 1,
        duration_ms: Some(1),
        ttfb_ms: None,
        scheme: Scheme::Https,
        host: "plugin.test".into(),
        port: 443,
        method: "GET".into(),
        path: "/".into(),
        http_version: "HTTP/1.1".into(),
        status: Some(200),
        in_scope: true,
        edited: false,
        error: None,
        request: b"GET / HTTP/1.1\r\nHost: plugin.test\r\n\r\n".to_vec(),
        original_request: None,
        response: Some(response.as_bytes().to_vec()),
        original_response: None,
        response_truncated: false,
    }
}

async fn plugin_issues(s: &common::Stack) -> Vec<String> {
    let p = s.state.inner.proxy.project();
    let t = Instant::now();
    while p.scan_backlog().unwrap() > 0 {
        assert!(
            t.elapsed() < Duration::from_secs(30),
            "the scanner did not catch up"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    p.issues(&IssueFilter::default())
        .unwrap()
        .into_iter()
        .filter(|i| i.rule.starts_with("plugin:"))
        .map(|i| format!("{}|{}|{}", i.rule, i.title, i.host))
        .collect()
}

#[tokio::test]
async fn a_loaded_plugin_checks_recorded_flows_and_its_findings_name_it() {
    let Some(wasm) = example_wasm("header_audit") else {
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let pkg = dir.path().join("header-audit");
    std::fs::create_dir_all(&pkg).unwrap();
    std::fs::write(
        pkg.join("manifest.json"),
        r#"{"name":"header-audit","version":"1.0.0","abi":1,"hooks":["passive_check"]}"#,
    )
    .unwrap();
    std::fs::copy(wasm, pkg.join("plugin.wasm")).unwrap();
    let path = dir.path().to_path_buf();
    let s = stack_with(true, move |c| c.plugin_dir = Some(path)).await;
    let (c, csrf) = s.admin().await;
    let project = s.state.inner.proxy.project();

    // Signatures are required and no key is trusted, so the plugin is not loaded and finds nothing.
    project
        .write_batch(
            &[flow(
                project.next_flow_id(),
                "HTTP/1.1 200 OK\r\nX-Debug: 1\r\n\r\n",
            )],
            &[],
        )
        .unwrap();
    assert!(plugin_issues(&s).await.is_empty());

    // The admin turns the requirement off (the plugin is one they wrote). It needs no capability, so it loads.
    let r = c
        .put(s.url("/plugins/trust"))
        .header("x-csrf-token", &csrf)
        .json(&json!({"keys": [], "require_signature": false}))
        .send()
        .await
        .unwrap();
    assert!(r.status().is_success());
    assert_eq!(s.state.inner.plugins.names(), ["header-audit"]);

    // Flows recorded from now on are checked; one without the header is not reported.
    project
        .write_batch(
            &[
                flow(project.next_flow_id(), "HTTP/1.1 200 OK\r\nX-Debug: 1\r\n\r\n"),
                flow(project.next_flow_id(), "HTTP/1.1 200 OK\r\n\r\n"),
            ],
            &[],
        )
        .unwrap();
    assert_eq!(
        plugin_issues(&s).await,
        ["plugin:header-audit|Debug header in a response|plugin.test"]
    );
}

const PROCESSING_REQUEST: &str = "GET /§a§ HTTP/1.1\r\nHost: x\r\n\r\n";

fn plan_body(sets: serde_json::Value) -> serde_json::Value {
    use base64::Engine as _;
    json!({
        "scheme": "http", "host": "127.0.0.1", "port": 9,
        "request": base64::engine::general_purpose::STANDARD.encode(PROCESSING_REQUEST),
        "attack_type": "sniper",
        "payload_sets": sets,
    })
}

#[tokio::test]
async fn intruder_payloads_come_from_and_pass_through_plugins() {
    let Some(wasm) = example_wasm("payload_tools") else {
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let pkg = dir.path().join("payload-tools");
    std::fs::create_dir_all(&pkg).unwrap();
    std::fs::write(
        pkg.join("manifest.json"),
        r#"{"name":"payload-tools","version":"1.0.0","abi":1,"hooks":["payload_generate","payload_process"]}"#,
    )
    .unwrap();
    std::fs::copy(wasm, pkg.join("plugin.wasm")).unwrap();
    let path = dir.path().to_path_buf();
    let s = stack_with(true, move |c| c.plugin_dir = Some(path)).await;
    let (c, csrf) = s.admin().await;
    let plan = |body: serde_json::Value| {
        let (c, csrf, url) = (c.clone(), csrf.clone(), s.url("/intruder/plan"));
        async move {
            let r = c
                .post(url)
                .header("x-csrf-token", csrf)
                .json(&body)
                .send()
                .await
                .unwrap();
            let status = r.status();
            (status, r.json::<serde_json::Value>().await.unwrap_or_default())
        }
    };

    // Not loaded yet (signatures are required and no key is trusted): a clear refusal, nothing sent.
    let sets = json!([{ "source": { "type": "plugin", "plugin": "payload-tools", "limit": 3 } }]);
    let (st, _) = plan(plan_body(sets.clone())).await;
    assert_eq!(st, reqwest::StatusCode::BAD_REQUEST);

    let r = c
        .put(s.url("/plugins/trust"))
        .header("x-csrf-token", &csrf)
        .json(&json!({"keys": [], "require_signature": false}))
        .send()
        .await
        .unwrap();
    assert!(r.status().is_success());

    // The plugin's payloads, cut to the limit.
    let (st, body) = plan(plan_body(sets)).await;
    assert_eq!(st, reqwest::StatusCode::OK, "{body}");
    assert_eq!(body["total"], 3);
    assert_eq!(body["preview"][0]["payloads"], json!(["../etc/passwd"]));

    // Processing: engine steps before the plugin run first, steps after it run on the plugin's output.
    let sets = json!([{
        "source": { "type": "list", "items": ["abc", "def"] },
        "processing": [
            { "type": "prefix", "value": "p-" },
            { "type": "plugin", "plugin": "payload-tools" },
            { "type": "suffix", "value": "!" },
        ],
    }]);
    let (st, body) = plan(plan_body(sets)).await;
    assert_eq!(st, reqwest::StatusCode::OK, "{body}");
    assert_eq!(body["preview"][0]["payloads"], json!(["x-P-ABC!"]));
    assert_eq!(body["preview"][1]["payloads"], json!(["x-P-DEF!"]));

    // A plugin that does not answer the hook is refused, and so is a name that is not a plugin.
    for plugin in ["nope", "../payload-tools"] {
        let sets = json!([{ "source": { "type": "list", "items": ["a"] },
            "processing": [{ "type": "plugin", "plugin": plugin }] }]);
        assert_eq!(
            plan(plan_body(sets)).await.0,
            reqwest::StatusCode::BAD_REQUEST,
            "{plugin}"
        );
    }
}

#[tokio::test]
async fn message_views_edits_and_menu_actions_run_through_the_api() {
    use base64::Engine as _;
    let b64 = base64::engine::general_purpose::STANDARD;
    let Some(wasm) = example_wasm("message_tools") else {
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let pkg = dir.path().join("message-tools");
    std::fs::create_dir_all(&pkg).unwrap();
    std::fs::write(
        pkg.join("manifest.json"),
        r#"{"name":"message-tools","version":"1.0.0","abi":1,
            "hooks":["message_edit","message_view","context_action","ui_panel"],
            "actions":[{"id":"count-headers","label":"Count the response headers"}],
            "panels":[{"id":"headers","title":"Response headers"}]}"#,
    )
    .unwrap();
    std::fs::copy(wasm, pkg.join("plugin.wasm")).unwrap();
    let path = dir.path().to_path_buf();
    let s = stack_with(true, move |c| c.plugin_dir = Some(path)).await;
    let (c, csrf) = s.admin().await;
    let post = |path: &'static str, body: serde_json::Value| {
        let (c, csrf, url) = (c.clone(), csrf.clone(), s.url(path));
        async move {
            let r = c
                .post(url)
                .header("x-csrf-token", csrf)
                .json(&body)
                .send()
                .await
                .unwrap();
            let st = r.status();
            (st, r.json::<serde_json::Value>().await.unwrap_or_default())
        }
    };
    let project = s.state.inner.proxy.project();
    let id = project.next_flow_id();
    project
        .write_batch(&[flow(id, "HTTP/1.1 200 OK\r\nA: 1\r\nB: 2\r\n\r\nhello")], &[])
        .unwrap();

    // Not loaded: refused, with nothing run.
    let (st, _) = post(
        "/plugins/action",
        json!({"plugin": "message-tools", "action": "count-headers", "flow_id": id}),
    )
    .await;
    assert_eq!(st, reqwest::StatusCode::BAD_REQUEST);
    let r = c
        .put(s.url("/plugins/trust"))
        .header("x-csrf-token", &csrf)
        .json(&json!({"keys": [], "require_signature": false}))
        .send()
        .await
        .unwrap();
    let list: serde_json::Value = r.json().await.unwrap();
    assert_eq!(
        list["plugins"][0]["actions"][0]["label"],
        "Count the response headers"
    );

    let (st, v) = post("/plugins/view", json!({"flow_id": id, "direction": "response"})).await;
    assert_eq!(st, reqwest::StatusCode::OK, "{v}");
    assert_eq!(
        v["views"],
        json!([{"plugin": "message-tools", "title": "Body size", "text": "5 bytes"}])
    );
    // A request with no body: the plugin has nothing to show, so there is no view.
    let (_, v) = post("/plugins/view", json!({"flow_id": id, "direction": "request"})).await;
    assert_eq!(v["views"], json!([]));
    let (st, _) = post(
        "/plugins/view",
        json!({"flow_id": 987_654, "direction": "request"}),
    )
    .await;
    assert_eq!(st, reqwest::StatusCode::NOT_FOUND);

    let msg = b64.encode("GET / HTTP/1.1\r\nHost: a\r\n\r\n");
    let (st, v) = post(
        "/plugins/edit",
        json!({"plugin": "message-tools", "direction": "request", "message": msg}),
    )
    .await;
    assert_eq!(st, reqwest::StatusCode::OK, "{v}");
    let edited = b64.decode(v["message"].as_str().unwrap()).unwrap();
    assert_eq!(
        edited,
        b"GET / HTTP/1.1\r\nHost: a\r\nX-Tested-By: message-tools\r\n\r\n"
    );
    let (st, _) = post(
        "/plugins/edit",
        json!({"plugin": "message-tools", "direction": "request", "message": "!!"}),
    )
    .await;
    assert_eq!(st, reqwest::StatusCode::BAD_REQUEST);

    let (st, v) = post(
        "/plugins/action",
        json!({"plugin": "message-tools", "action": "count-headers", "flow_id": id}),
    )
    .await;
    assert_eq!(st, reqwest::StatusCode::OK, "{v}");
    assert_eq!(v["message"], "2 response headers");
    // An action the manifest does not list is refused before the plugin runs.
    let (st, _) = post(
        "/plugins/action",
        json!({"plugin": "message-tools", "action": "other", "flow_id": id}),
    )
    .await;
    assert_eq!(st, reqwest::StatusCode::BAD_REQUEST);

    // The panel: the flow's headers as a table, with the target's text escaped (this flow's header carries markup).
    let id2 = project.next_flow_id();
    project
        .write_batch(
            &[flow(
                id2,
                "HTTP/1.1 200 OK\r\nX-Evil: <script>alert(1)</script>\r\n\r\n",
            )],
            &[],
        )
        .unwrap();
    let (st, v) = post(
        "/plugins/panel",
        json!({"plugin": "message-tools", "panel": "headers", "flow_id": id2}),
    )
    .await;
    assert_eq!(st, reqwest::StatusCode::OK, "{v}");
    let html = v["html"].as_str().unwrap();
    assert!(
        html.contains("<th>X-Evil</th>") && html.contains("&lt;script&gt;"),
        "{html}"
    );
    assert!(!html.contains("<script>"), "{html}");
    let (st, v) = post(
        "/plugins/panel",
        json!({"plugin": "message-tools", "panel": "headers"}),
    )
    .await;
    assert_eq!(st, reqwest::StatusCode::OK, "{v}");
    assert!(v["html"].as_str().unwrap().contains("Open a request"));
    let (st, _) = post(
        "/plugins/panel",
        json!({"plugin": "message-tools", "panel": "nope"}),
    )
    .await;
    assert_eq!(st, reqwest::StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn an_active_check_probes_through_the_gate_and_its_findings_become_issues() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let Some(wasm) = example_wasm("exposed_files") else {
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let pkg = dir.path().join("exposed-files");
    std::fs::create_dir_all(&pkg).unwrap();
    std::fs::write(
        pkg.join("manifest.json"),
        r#"{"name":"exposed-files","version":"1.0.0","abi":1,"hooks":["active_check"],"capabilities":["http"]}"#,
    )
    .unwrap();
    std::fs::copy(wasm, pkg.join("plugin.wasm")).unwrap();
    let path = dir.path().to_path_buf();
    let s = stack_with(true, move |c| c.plugin_dir = Some(path)).await;
    let (c, csrf) = s.admin().await;
    let send = |m: reqwest::Method, path: &'static str, body: serde_json::Value| {
        let (c, csrf, url) = (c.clone(), csrf.clone(), s.url(path));
        async move {
            let r = c
                .request(m, url)
                .header("x-csrf-token", csrf)
                .json(&body)
                .send()
                .await
                .unwrap();
            let st = r.status();
            (st, r.json::<serde_json::Value>().await.unwrap_or_default())
        }
    };

    // A target that has an exposed Git head (and counts what it was asked).
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let asked = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let a2 = asked.clone();
    tokio::spawn(async move {
        loop {
            let (mut sock, _) = l.accept().await.unwrap();
            let mut buf = vec![0u8; 4096];
            let n = sock.read(&mut buf).await.unwrap_or(0);
            let line = String::from_utf8_lossy(&buf[..n])
                .lines()
                .next()
                .unwrap_or("")
                .to_string();
            a2.lock().unwrap().push(line);
            let _ = sock
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 21\r\nConnection: close\r\n\r\nref: refs/heads/main\n")
                .await;
        }
    });
    let project = s.state.inner.proxy.project();
    let id = project.next_flow_id();
    let mut f = flow(id, "HTTP/1.1 200 OK\r\n\r\nhi");
    f.scheme = Scheme::Http;
    f.host = "127.0.0.1".into();
    f.port = port;
    project.write_batch(&[f], &[]).unwrap();

    // Not loaded yet (unsigned, and `http` not approved): refused, and nothing was sent.
    let body = json!({"plugin": "exposed-files", "flow_id": id});
    let (st, _) = send(reqwest::Method::POST, "/plugins/scan", body.clone()).await;
    assert_eq!(st, reqwest::StatusCode::BAD_REQUEST);
    let (_, list) = send(
        reqwest::Method::PUT,
        "/plugins/trust",
        json!({"keys": [], "require_signature": false}),
    )
    .await;
    let sha = list["plugins"][0]["sha256"].as_str().unwrap().to_string();
    let (st, _) = send(reqwest::Method::POST, "/plugins/scan", body.clone()).await;
    assert_eq!(st, reqwest::StatusCode::BAD_REQUEST);
    let (st, _) = send(
        reqwest::Method::PUT,
        "/plugins/exposed-files/approval",
        json!({"sha256": sha, "capabilities": ["http"]}),
    )
    .await;
    assert_eq!(st, reqwest::StatusCode::OK);

    // Loaded, but the target is out of scope: the gate refuses the probe, the plugin errors, nothing is sent.
    let (st, _) = send(reqwest::Method::POST, "/plugins/scan", body.clone()).await;
    assert_eq!(st, reqwest::StatusCode::BAD_REQUEST);
    assert!(asked.lock().unwrap().is_empty());

    // In scope: the plugin's own request goes out and its finding is an issue that names the plugin.
    let (st, _) = send(
        reqwest::Method::PUT,
        "/scope",
        json!({"include": [{"host": "127.0.0.1", "allow_private": true}], "exclude": []}),
    )
    .await;
    assert_eq!(st, reqwest::StatusCode::OK);
    let (st, v) = send(reqwest::Method::POST, "/plugins/scan", body).await;
    assert_eq!(st, reqwest::StatusCode::OK, "{v}");
    assert_eq!(v["findings"], 1);
    assert_eq!(*asked.lock().unwrap(), ["GET /.git/HEAD HTTP/1.1"]);
    assert_eq!(
        plugin_issues(&s).await,
        ["plugin:exposed-files|Git repository exposed|127.0.0.1"]
    );
}

/// Variables a coverage run sets that must not reach the nested wasm build.
fn coverage_env(name: &str) -> bool {
    name.contains("RUSTFLAGS")
        || name.starts_with("CARGO_LLVM_COV")
        || name == "LLVM_PROFILE_FILE"
        || name.starts_with("RUSTC_")
}
