#![allow(clippy::unwrap_used)]
mod common;

use common::{client, stack};
use reqwest::StatusCode;
use serde_json::{Value, json};

#[tokio::test]
async fn a_pasted_command_is_parsed_and_nothing_is_sent() {
    let s = stack(true).await;
    let (c, csrf) = s.admin().await;
    // A listener the command points at: it must see no connection.
    let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    probe.set_nonblocking(true).unwrap();
    let port = probe.local_addr().unwrap().port();
    let post = |b: Value| {
        let (c, csrf, url) = (c.clone(), csrf.clone(), s.url("/tools/curl/parse"));
        async move {
            c.post(url)
                .header("x-csrf-token", csrf)
                .json(&b)
                .send()
                .await
                .unwrap()
        }
    };

    let r = post(json!({ "command": format!(
        "curl -X POST 'http://127.0.0.1:{port}/api' -H 'Content-Type: application/json' -H 'Host: evil' -u a:b -k -d '{{\"x\":1}}'"
    ) }))
    .await;
    assert_eq!(r.status(), StatusCode::OK);
    let v: Value = r.json().await.unwrap();
    let req = &v["requests"][0];
    assert_eq!(req["method"], "POST");
    assert_eq!(req["url"], format!("http://127.0.0.1:{port}/api"));
    assert_eq!(
        req["headers"],
        json!([
            ["Content-Type", "application/json"],
            ["Authorization", "Basic YTpi"]
        ])
    );
    assert_eq!(req["body_text"], "{\"x\":1}");
    assert_eq!(req["body_base64"], "eyJ4IjoxfQ==");
    let notes = req["notes"].as_array().unwrap();
    assert!(
        notes
            .iter()
            .any(|n| n["kind"] == "dropped" && n["flag"] == "-H Host")
    );
    assert!(notes.iter().any(|n| n["kind"] == "ignored" && n["flag"] == "-k"));
    assert_eq!(v["rejected"], json!([]));
    assert!(
        matches!(probe.accept(), Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock),
        "parsing opened no connection"
    );

    // A command that reads a file is refused, and the others in the paste still parse.
    let v: Value = post(json!({ "command": "curl -d @/etc/passwd http://a.test/\ncurl http://b.test/" }))
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(v["requests"].as_array().unwrap().len(), 1);
    assert_eq!(v["rejected"][0]["command"], 1);
    assert_eq!(v["rejected"][0]["notes"][0]["kind"], "refused");

    // Binary bodies have no text form.
    let v: Value = post(json!({ "command": "curl --data-binary $'\\xff' http://a.test/" }))
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(v["requests"][0]["body_text"], Value::Null);
    assert_eq!(v["requests"][0]["body_base64"], "/w==");

    // Malformed quotes and nothing to parse are 422; a big command is 413.
    for cmd in ["curl 'oops", "echo hello"] {
        assert_eq!(
            post(json!({ "command": cmd })).await.status(),
            StatusCode::UNPROCESSABLE_ENTITY,
            "{cmd}"
        );
    }
    let big = format!("curl http://a.test/ -d {}", "x".repeat(300 << 10));
    assert_eq!(
        post(json!({ "command": big })).await.status(),
        StatusCode::PAYLOAD_TOO_LARGE
    );
}

#[tokio::test]
async fn a_viewer_may_parse_and_nobody_signed_out_may() {
    let s = stack(true).await;
    let (c, csrf) = s.admin().await;
    c.post(s.url("/users"))
        .header("x-csrf-token", &csrf)
        .json(&json!({ "username": "watcher", "password": "another long password", "role": "viewer" }))
        .send()
        .await
        .unwrap();
    let viewer = client();
    let v: Value = viewer
        .post(s.url("/auth/login"))
        .json(&json!({ "username": "watcher", "password": "another long password" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let r = viewer
        .post(s.url("/tools/curl/parse"))
        .header("x-csrf-token", v["csrf"].as_str().unwrap())
        .json(&json!({ "command": "curl http://a.test/" }))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);

    let r = client()
        .post(s.url("/tools/curl/parse"))
        .json(&json!({ "command": "curl http://a.test/" }))
        .send()
        .await
        .unwrap();
    assert!(
        matches!(r.status(), StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN),
        "{}",
        r.status()
    );
}
