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

/// A stand-in for the shell: listens on loopback, writes the port file the engine reads, and keeps what it receives.
fn fake_shell(dir: &std::path::Path) -> std::sync::mpsc::Receiver<Vec<u8>> {
    use std::io::Read;
    let l = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
    std::fs::write(
        dir.join("desktop.port"),
        l.local_addr().unwrap().port().to_string(),
    )
    .unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for mut c in l.incoming().flatten() {
            let mut b = Vec::new();
            let _ = c.read_to_end(&mut b);
            let _ = tx.send(b);
        }
    });
    rx
}

#[tokio::test]
async fn install_is_an_admins_audited_request_the_engine_only_passes_to_the_shell() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().to_path_buf();
    let s = stack_with(true, move |c| c.desktop_dir = Some(path)).await;
    let (c, csrf) = s.admin().await;
    let post = |c: &reqwest::Client, t: &str| {
        c.post(s.url("/desktop/update/install"))
            .header("x-csrf-token", t.to_string())
            .send()
    };

    // No update waiting: nothing is sent, nothing is audited.
    let shell = fake_shell(dir.path());
    std::fs::write(
        dir.path().join("desktop-update.json"),
        json!({"enabled": true, "locked": false, "reason": "r", "current": "0.4.0", "checked_at": 5,
               "available": null, "error": null})
        .to_string(),
    )
    .unwrap();
    assert_eq!(post(&c, &csrf).await.unwrap().status(), StatusCode::CONFLICT);
    assert!(shell.recv_timeout(std::time::Duration::from_millis(300)).is_err());

    // Updates off: refused even though a version is listed.
    status_file(dir.path(), true);
    assert_eq!(post(&c, &csrf).await.unwrap().status(), StatusCode::CONFLICT);
    assert!(shell.recv_timeout(std::time::Duration::from_millis(300)).is_err());

    // A viewer may not ask.
    status_file(dir.path(), false);
    c.post(s.url("/users"))
        .header("x-csrf-token", &csrf)
        .json(&json!({"username": "viewer", "password": "another long password", "role": "viewer"}))
        .send()
        .await
        .unwrap();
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
    assert_eq!(post(&v, &vcsrf).await.unwrap().status(), StatusCode::FORBIDDEN);
    assert!(shell.recv_timeout(std::time::Duration::from_millis(300)).is_err());

    // The admin's request reaches the shell as exactly one line and is audited with the version.
    assert_eq!(post(&c, &csrf).await.unwrap().status(), StatusCode::ACCEPTED);
    assert_eq!(
        shell.recv_timeout(std::time::Duration::from_secs(5)).unwrap(),
        b"install\n"
    );
    let log = actions(&c, &s).await;
    assert_eq!(
        log.iter().filter(|(a, _)| a == "desktop.update_install").count(),
        1
    );
    assert!(
        log.iter()
            .any(|(a, d)| a == "desktop.update_install" && d == "0.5.0")
    );
}

#[tokio::test]
async fn install_says_so_when_the_shell_does_not_answer_and_audits_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().to_path_buf();
    let s = stack_with(true, move |c| c.desktop_dir = Some(path)).await;
    let (c, csrf) = s.admin().await;
    status_file(dir.path(), false);
    // The port file names a port nobody listens on.
    let port = {
        let l = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
        l.local_addr().unwrap().port()
    };
    std::fs::write(dir.path().join("desktop.port"), port.to_string()).unwrap();
    let r = c
        .post(s.url("/desktop/update/install"))
        .header("x-csrf-token", &csrf)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::BAD_GATEWAY);
    assert!(
        !actions(&c, &s)
            .await
            .iter()
            .any(|(a, _)| a == "desktop.update_install")
    );
}
