#![allow(clippy::unwrap_used)]
//! The persistent scan queue: scans beyond the two running slots wait, and the waiting ones are kept in the project
//! file and come back with it.
mod common;

use std::time::Duration;

use common::{Stack, stack};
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

async fn state_of(s: &Stack, c: &reqwest::Client, id: u64) -> String {
    get(s, c, &format!("/scan/scans/{id}")).await["state"]
        .as_str()
        .unwrap_or("missing")
        .to_string()
}

async fn wait_state(s: &Stack, c: &reqwest::Client, id: u64, want: &str) {
    for _ in 0..200 {
        if state_of(s, c, id).await == want {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("scan {id} never became {want}");
}

fn body(base: &str) -> Value {
    json!({ "targets": [{ "url": format!("{base}/search?q=boat") }], "concurrency": 1 })
}

/// Starts a scan; the first two are paused at once so they keep their slots.
async fn start_three(s: &Stack, c: &reqwest::Client, csrf: &str, base: &str) -> Vec<u64> {
    let mut ids = Vec::new();
    for n in 0..3 {
        let (st, v) = post(s, c, csrf, "/scan/scans", body(base)).await;
        assert_eq!(st, StatusCode::OK, "{v}");
        let id = v["id"].as_u64().unwrap();
        ids.push(id);
        if n < 2 {
            post(s, c, csrf, &format!("/scan/scans/{id}/pause"), json!({})).await;
        }
    }
    ids
}

#[tokio::test]
async fn a_third_scan_waits_in_the_queue_and_starts_when_a_slot_frees() {
    let s = stack(true).await;
    let (c, csrf) = s.admin().await;
    in_scope(&s, &c, &csrf).await;
    let tb = bosun_testbed::start("127.0.0.1:0", None).await.unwrap();
    let base = format!("http://127.0.0.1:{}", tb.addr.port());
    let ids = start_three(&s, &c, &csrf, &base).await;
    // Regression: the third scan used to be refused with 429; now it waits, and its request is in the project file.
    assert_eq!(state_of(&s, &c, ids[2]).await, "queued");
    assert_eq!(s.project.scan_queue_list().unwrap().len(), 3);
    // A waiting scan has nothing to hold.
    let (_, p) = post(&s, &c, &csrf, &format!("/scan/scans/{}/pause", ids[2]), json!({})).await;
    assert_eq!(p["changed"], false);
    // Stopping a running scan frees its slot for the one that waited.
    let (_, r) = post(&s, &c, &csrf, &format!("/scan/scans/{}/stop", ids[0]), json!({})).await;
    assert_eq!(r["changed"], true);
    wait_state(&s, &c, ids[0], "stopped").await;
    wait_state(&s, &c, ids[2], "done").await;
    // Finished scans leave the queue; the paused one is still in it.
    let left: Vec<i64> = s
        .project
        .scan_queue_list()
        .unwrap()
        .iter()
        .map(|r| r.id)
        .collect();
    assert_eq!(left, vec![ids[1] as i64]);
    // Resume it, and the queue is empty once it ends.
    post(
        &s,
        &c,
        &csrf,
        &format!("/scan/scans/{}/resume", ids[1]),
        json!({}),
    )
    .await;
    wait_state(&s, &c, ids[1], "done").await;
    assert!(s.project.scan_queue_list().unwrap().is_empty());
}

#[tokio::test]
async fn a_scan_stopped_while_it_waits_never_runs() {
    let s = stack(true).await;
    let (c, csrf) = s.admin().await;
    in_scope(&s, &c, &csrf).await;
    let tb = bosun_testbed::start("127.0.0.1:0", None).await.unwrap();
    let base = format!("http://127.0.0.1:{}", tb.addr.port());
    let ids = start_three(&s, &c, &csrf, &base).await;
    let hits = tb.hits().len();
    let (_, r) = post(&s, &c, &csrf, &format!("/scan/scans/{}/stop", ids[2]), json!({})).await;
    assert_eq!(r["changed"], true);
    assert_eq!(state_of(&s, &c, ids[2]).await, "stopped");
    assert_eq!(s.project.scan_queue_list().unwrap().len(), 2);
    // Freeing a slot does not start it.
    post(&s, &c, &csrf, &format!("/scan/scans/{}/stop", ids[0]), json!({})).await;
    wait_state(&s, &c, ids[0], "stopped").await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(state_of(&s, &c, ids[2]).await, "stopped");
    assert!(tb.hits().len() <= hits + 2, "the stopped scan sent requests");
}

#[tokio::test]
async fn waiting_scans_come_back_with_their_project() {
    let s = stack(true).await;
    let (c, csrf) = s.admin().await;
    let tb = bosun_testbed::start("127.0.0.1:0", None).await.unwrap();
    let base = format!("http://127.0.0.1:{}", tb.addr.port());
    for name in ["alpha", "beta"] {
        let (st, v) = post(&s, &c, &csrf, "/projects", json!({ "name": name, "open": false })).await;
        assert!(st.is_success(), "{v}");
    }
    post(&s, &c, &csrf, "/projects/alpha/open", json!({})).await;
    in_scope(&s, &c, &csrf).await;
    let ids = start_three(&s, &c, &csrf, &base).await;
    assert_eq!(state_of(&s, &c, ids[2]).await, "queued");
    // Another project: nothing of alpha's is listed, and its running scans are stopped.
    post(&s, &c, &csrf, "/projects/beta/open", json!({})).await;
    assert!(
        get(&s, &c, "/scan/scans").await["scans"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    tokio::time::sleep(Duration::from_millis(400)).await;
    // Back in alpha the waiting scan is queued again; it starts and ends. The two that were running were stopped
    // by the switch, which removed their rows, so they do not return.
    post(&s, &c, &csrf, "/projects/alpha/open", json!({})).await;
    wait_state(&s, &c, ids[2], "done").await;
    let list = get(&s, &c, "/scan/scans").await;
    assert_eq!(list["scans"].as_array().unwrap().len(), 1, "{list}");
    let audit = get(&s, &c, "/audit").await.to_string();
    assert!(audit.contains("scan.restore"), "{audit}");
}
