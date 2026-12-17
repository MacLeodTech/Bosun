//! The desktop app's update status (WP-22): served read-only from the file the shell writes, the shell's events
//! land in the audit log, and the user's switch is an audited admin change that policy can lock.

#![allow(clippy::unwrap_used)]
mod common;

use common::stack_with;
use reqwest::StatusCode;
use serde_json::{Value, json};

fn status_file(dir: &std::path::Path, locked: bool) {
    std::fs::write(
        dir.join("desktop-update.json"),
        json!({"enabled": !locked, "locked": locked, "reason": "r", "current": "0.4.0", "checked_at": 5,
               "available": {"version": "0.5.0", "notes": "<b>n</b>"}, "error": null})
        .to_string(),
    )
    .unwrap();
}

async fn actions(c: &reqwest::Client, s: &common::Stack) -> Vec<(String, String)> {
    let a: Value = c.get(s.url("/audit")).send().await.unwrap().json().await.unwrap();
    a.as_array()
        .unwrap()
        .iter()
        .map(|e| {
            (
                e["action"].as_str().unwrap().to_string(),
                e["detail"].as_str().unwrap_or("").to_string(),
            )
        })
        .collect()
}

#[tokio::test]
async fn without_a_desktop_app_there_is_nothing_to_update() {
    let s = stack_with(true, |_| {}).await;
    let (c, csrf) = s.admin().await;
    let v: Value = c
        .get(s.url("/desktop/update"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(v["desktop"], false);
    let r = c
        .put(s.url("/desktop/update/settings"))
        .header("x-csrf-token", &csrf)
        .json(&json!({"check_updates": false}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn the_shells_status_is_served_and_its_events_are_audited_once() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().to_path_buf();
    let s = stack_with(true, move |c| c.desktop_dir = Some(path)).await;
    let (c, _) = s.admin().await;
    status_file(dir.path(), false);
    std::fs::write(
        dir.path().join("desktop-update-events.jsonl"),
        concat!(
            r#"{"at":1,"action":"update.available","detail":"0.5.0"}"#,
            "\n",
            r#"{"at":2,"action":"user.delete","detail":"not a shell event"}"#,
            "\n",
            "garbage\n",
        ),
    )
    .unwrap();
    let v: Value = c
        .get(s.url("/desktop/update"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        (v["desktop"].as_bool(), v["current"].as_str()),
        (Some(true), Some("0.4.0"))
    );
    assert_eq!(v["available"]["version"], "0.5.0");
    // A second read does not audit the same events again.
    c.get(s.url("/desktop/update")).send().await.unwrap();
    let got = actions(&c, &s).await;
    assert_eq!(
        got.iter()
            .filter(|(a, d)| a == "desktop.update.available" && d == "0.5.0")
            .count(),
        1,
        "{got:?}"
    );
    assert!(got.iter().all(|(a, _)| a != "desktop.user.delete"), "{got:?}");
}

#[tokio::test]
async fn the_switch_needs_an_admin_is_audited_and_policy_locks_it() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().to_path_buf();
    let s = stack_with(true, move |c| c.desktop_dir = Some(path)).await;
    let (c, csrf) = s.admin().await;
    status_file(dir.path(), false);

    // A viewer may read but not change.
    let r = c
        .post(s.url("/users"))
        .header("x-csrf-token", &csrf)
        .json(&json!({"username": "viewer", "password": "another long password", "role": "viewer"}))
        .send()
        .await
        .unwrap();
    assert!(r.status().is_success());
    let v = common::client();
    let login = v
        .post(s.url("/auth/login"))
        .json(&json!({"username": "viewer", "password": "another long password"}))
        .send()
        .await
        .unwrap();
    let vcsrf = login.json::<Value>().await.unwrap()["csrf"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(
        v.get(s.url("/desktop/update")).send().await.unwrap().status(),
        StatusCode::OK
    );
    let r = v
        .put(s.url("/desktop/update/settings"))
        .header("x-csrf-token", &vcsrf)
        .json(&json!({"check_updates": false}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::FORBIDDEN);
    assert!(!dir.path().join("desktop-settings.json").exists());

    // The admin changes it; the shell's file now says so and the change is audited.
    let r = c
        .put(s.url("/desktop/update/settings"))
        .header("x-csrf-token", &csrf)
        .json(&json!({"check_updates": false}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::NO_CONTENT);
    let saved: Value =
        serde_json::from_str(&std::fs::read_to_string(dir.path().join("desktop-settings.json")).unwrap())
            .unwrap();
    assert_eq!(saved["check_updates"], false);
    assert!(
        actions(&c, &s)
            .await
            .iter()
            .any(|(a, d)| a == "desktop.update_setting" && d == "checks off")
    );

    // Under machine policy the switch cannot be changed.
    status_file(dir.path(), true);
    let r = c
        .put(s.url("/desktop/update/settings"))
        .header("x-csrf-token", &csrf)
        .json(&json!({"check_updates": true}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::CONFLICT);
    let saved: Value =
        serde_json::from_str(&std::fs::read_to_string(dir.path().join("desktop-settings.json")).unwrap())
            .unwrap();
    assert_eq!(saved["check_updates"], false);
}
