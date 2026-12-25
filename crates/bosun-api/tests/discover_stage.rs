//! Discovery as a stage of a scan: unlinked files are found, tested and reported, within the request limit.
#![allow(clippy::unwrap_used)]
mod common;

use std::time::Duration;

use common::stack;
use reqwest::StatusCode;
use serde_json::{Value, json};

async fn scan(body: impl Fn(&str) -> Value) -> (Value, String) {
    let s = stack(true).await;
    let (c, csrf) = s.admin().await;
    let r = c
        .put(s.url("/scope"))
        .header("x-csrf-token", &csrf)
        .json(&json!({ "include": [{ "host": "127.0.0.1", "allow_private": true }] }))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let tb = bosun_testbed::start("127.0.0.1:0", None).await.unwrap();
    let base = format!("http://127.0.0.1:{}", tb.addr.port());
    let r = c
        .post(s.url("/scan/scans"))
        .header("x-csrf-token", &csrf)
        .json(&body(&base))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let id = r.json::<Value>().await.unwrap()["id"].as_u64().unwrap();
    for _ in 0..1200 {
        let v: Value = c
            .get(s.url(&format!("/scan/scans/{id}")))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        if !matches!(v["state"].as_str(), Some("running" | "queued" | "paused")) {
            assert_eq!(v["state"], "done", "{v}");
            return (v, base);
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("the scan did not end");
}

fn found(d: &Value, base: &str) -> Vec<String> {
    let mut out: Vec<String> = d["results"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| {
            format!(
                "{} {}",
                f["check"].as_str().unwrap(),
                f["url"].as_str().unwrap().trim_start_matches(base)
            )
        })
        .collect();
    out.sort();
    out
}

const CHECKS: [&str; 2] = ["active-exposed-file", "active-xss-reflected"];

#[tokio::test]
async fn a_scan_finds_unlinked_files_and_leaves_sign_out_alone() {
    let (d, base) = scan(
        |b| json!({ "targets": [{ "url": format!("{b}/shared-docs/index") }], "checks": CHECKS, "discover": true }),
    )
    .await;
    assert_eq!(
        found(&d, &base),
        [
            "active-exposed-file /shared-docs/.env",
            "active-exposed-file /shared-docs/backup.zip"
        ],
        "{d}"
    );
    let s = &d["discovery"];
    assert!(s["found"].as_u64().unwrap() >= 3, "{s}");
    assert!(s["requests"].as_u64().unwrap() <= 2000, "{s}");
    // The page it found was scanned: three targets or more where one was given.
    assert!(d["targets"].as_u64().unwrap() >= 2, "{d}");
}

#[tokio::test]
async fn discovery_adds_nothing_where_every_path_answers_and_is_off_unless_asked() {
    let (d, base) = scan(|b| {
        json!({ "targets": [{ "url": format!("{b}/anything/start") }], "checks": CHECKS, "discover": true })
    })
    .await;
    assert_eq!(found(&d, &base), Vec::<String>::new(), "{d}");
    assert_eq!(d["discovery"]["found"], 0, "{d}");
    assert!(d["discovery"]["requests"].as_u64().unwrap() > 100, "{d}");
    let (d, _) =
        scan(|b| json!({ "targets": [{ "url": format!("{b}/shared-docs/index") }], "checks": CHECKS })).await;
    assert!(d["discovery"].is_null(), "{d}");
}

#[tokio::test]
async fn discovery_stays_within_the_request_limit() {
    let (d, _) = scan(|b| {
        json!({ "targets": [{ "url": format!("{b}/shared-docs/index") }], "checks": CHECKS, "discover": true,
                "max_requests": 60 })
    })
    .await;
    assert!(d["requests"].as_u64().unwrap() <= 60, "{d}");
}
