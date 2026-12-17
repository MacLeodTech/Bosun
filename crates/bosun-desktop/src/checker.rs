//! The update check (WP-22): runs in the shell's own process, never in the webview, and only reports.
//!
//! It writes two files to the data directory:
//! - `desktop-update.json`: the latest verdict, which the engine serves read-only at `GET /api/v1/desktop/update`;
//! - `desktop-update-events.jsonl`: one line per check or refusal, which the engine copies into its audit log.
//!
//! With updates off the app makes no request at all. The policy and the refusal rules are in `update`; the signature
//! of a file is verified by the updater plugin when (later) the file is downloaded.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::{Value, json};
use tauri::AppHandle;
use tauri_plugin_updater::UpdaterExt;

use crate::update::{self, Decision, FEED_URL, Refusal};

pub const STATUS_FILE: &str = "desktop-update.json";
pub const EVENTS_FILE: &str = "desktop-update-events.jsonl";
pub const SETTINGS_FILE: &str = "desktop-settings.json";

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// The user's own switch, from `desktop-settings.json` (`{"check_updates": false}`); `None` when never set.
pub fn user_setting(data: &Path) -> Option<bool> {
    let text = std::fs::read_to_string(data.join(SETTINGS_FILE)).ok()?;
    serde_json::from_str::<Value>(&text)
        .ok()?
        .get("check_updates")?
        .as_bool()
}

/// Write a file the engine reads: to a temporary name first, so a reader never sees half of it.
fn write_atomic(path: &Path, body: &str) {
    let tmp = path.with_extension("tmp");
    if std::fs::write(&tmp, body).is_ok() {
        let _ = std::fs::rename(&tmp, path);
    }
}

fn event(data: &Path, action: &str, detail: &str) {
    tracing::info!(action, detail, "desktop update");
    let line = json!({ "at": now(), "action": action, "detail": detail }).to_string();
    if let Ok(mut f) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(data.join(EVENTS_FILE))
    {
        let _ = writeln!(f, "{line}");
    }
}

fn status(data: &Path, d: &Decision, current: &str, available: Option<(&str, &str)>, error: Option<&str>) {
    let v = json!({
        "enabled": d.enabled,
        "locked": d.locked,
        "reason": d.reason,
        "current": current,
        "checked_at": now(),
        "available": available.map(|(v, n)| json!({ "version": v, "notes": n })),
        "error": error,
    });
    write_atomic(&data.join(STATUS_FILE), &v.to_string());
}

/// Decide, record the decision, and (if allowed) check once in the background and then about every day.
pub fn start(app: &AppHandle, data: PathBuf) {
    let current = app.package_info().version.to_string();
    let exe = std::env::current_exe().unwrap_or_default();
    let kind = update::install_kind(&exe, std::env::var_os("APPIMAGE").is_some());
    let decision = update::decide(kind, update::read_machine(), user_setting(&data));
    if !decision.enabled {
        status(&data, &decision, &current, None, None);
        return;
    }
    let app = app.clone();
    tauri::async_runtime::spawn(async move {
        loop {
            // The setting is read again each round, so turning it off takes effect without a restart.
            let d = update::decide(kind, update::read_machine(), user_setting(&data));
            if d.enabled {
                check_once(&app, &data, &d, &current).await;
            } else {
                status(&data, &d, &current, None, None);
            }
            tokio_sleep(Duration::from_secs(24 * 3600)).await;
        }
    });
}

async fn tokio_sleep(d: Duration) {
    tauri::async_runtime::spawn_blocking(move || std::thread::sleep(d))
        .await
        .ok();
}

async fn check_once(app: &AppHandle, data: &Path, d: &Decision, current: &str) {
    let result = async {
        let endpoint = FEED_URL.parse().map_err(|e| format!("bad feed URL: {e}"))?;
        let updater = app
            .updater_builder()
            .endpoints(vec![endpoint])
            .map_err(|e| e.to_string())?
            .timeout(Duration::from_secs(20))
            .build()
            .map_err(|e| e.to_string())?;
        updater.check().await.map_err(|e| e.to_string())
    }
    .await;
    match result {
        Err(e) => {
            event(data, "update.check_failed", &e);
            status(data, d, current, None, Some(&e));
        }
        Ok(None) => {
            event(data, "update.check", "up to date");
            status(data, d, current, None, None);
        }
        Ok(Some(u)) => match update::vet(current, &u.version, u.download_url.as_str()) {
            Ok(()) => {
                event(data, "update.available", &u.version);
                status(
                    data,
                    d,
                    current,
                    Some((&u.version, u.body.as_deref().unwrap_or(""))),
                    None,
                );
            }
            Err(Refusal::Current) => {
                event(data, "update.check", "up to date");
                status(data, d, current, None, None);
            }
            Err(r) => {
                let why = format!("refused {}: {r:?}", u.version);
                event(data, "update.refused", &why);
                status(data, d, current, None, Some(&why));
            }
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_user_setting_is_read_from_the_data_directory() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(user_setting(dir.path()), None);
        std::fs::write(dir.path().join(SETTINGS_FILE), r#"{"check_updates": false}"#).unwrap();
        assert_eq!(user_setting(dir.path()), Some(false));
        std::fs::write(dir.path().join(SETTINGS_FILE), "not json").unwrap();
        assert_eq!(user_setting(dir.path()), None);
    }

    #[test]
    fn a_status_is_written_whole_and_events_are_appended() {
        let dir = tempfile::tempdir().unwrap();
        let d = update::decide(update::InstallKind::Package, update::Machine::SelfManaged, None);
        status(dir.path(), &d, "0.4.0", None, None);
        let v: Value =
            serde_json::from_str(&std::fs::read_to_string(dir.path().join(STATUS_FILE)).unwrap()).unwrap();
        assert_eq!(
            (
                v["enabled"].as_bool(),
                v["locked"].as_bool(),
                v["current"].as_str()
            ),
            (Some(false), Some(true), Some("0.4.0"))
        );
        event(dir.path(), "update.check", "a");
        event(dir.path(), "update.refused", "b");
        let lines = std::fs::read_to_string(dir.path().join(EVENTS_FILE)).unwrap();
        assert_eq!(lines.lines().count(), 2);
    }
}
