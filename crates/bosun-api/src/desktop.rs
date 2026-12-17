//! The desktop app's update status (WP-22, `docs/desktop-updates.md`).
//!
//! The shell checks for updates in its own process and writes `desktop-update.json` to the data directory; this
//! module only serves that file, read-only, and records the shell's events in the audit log. Nothing here makes a
//! request to the outside, and nothing here installs anything. A value from the file is shown as text and never as
//! a link, and the user's switch is a file the shell reads (`desktop-settings.json`), written only by an admin.

use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use bosun_store::Role;
use serde::{Deserialize, Serialize};

use crate::AppState;
use crate::auth::Caller;
use crate::security::{empty, reject};

type R = Result<Response, Response>;

const STATUS_FILE: &str = "desktop-update.json";
const EVENTS_FILE: &str = "desktop-update-events.jsonl";
const SETTINGS_FILE: &str = "desktop-settings.json";
/// The shell's event names that are copied into the audit log; anything else in the file is ignored.
const EVENTS: &[&str] = &[
    "update.check",
    "update.available",
    "update.check_failed",
    "update.refused",
];
const MAX_EVENTS: usize = 50;
const MAX_DETAIL: usize = 300;

#[derive(Serialize, Deserialize, Default, utoipa::ToSchema)]
pub struct UpdateAvailable {
    pub version: String,
    pub notes: String,
}

#[derive(Serialize, Deserialize, Default, utoipa::ToSchema)]
#[serde(default)]
pub struct DesktopUpdate {
    /// False when no desktop app is running this engine: there is nothing to update.
    pub desktop: bool,
    /// Whether the app checks for updates.
    pub enabled: bool,
    /// Machine policy or the install type decides it, so the switch cannot be changed here.
    pub locked: bool,
    /// Why updates are on or off, in words.
    pub reason: String,
    /// The version running now.
    pub current: String,
    /// When the last check ended, in seconds since 1970 (0: never).
    pub checked_at: u64,
    pub available: Option<UpdateAvailable>,
    /// What went wrong with the last check, if anything.
    pub error: Option<String>,
}

#[derive(Deserialize, utoipa::ToSchema)]
pub struct UpdateSetting {
    /// Check for updates (the app only ever checks and tells; installing needs a click).
    pub check_updates: bool,
}

fn clip(s: &str, max: usize) -> String {
    s.chars().filter(|c| !c.is_control()).take(max).collect()
}

/// Move the shell's events into the audit log. The file is renamed first, so an event is audited once even if
/// two requests arrive together, and the shell's next append starts a new file.
async fn take_events(st: &AppState, dir: &std::path::Path) {
    let (from, taken) = (dir.join(EVENTS_FILE), dir.join("desktop-update-events.taking"));
    if tokio::fs::rename(&from, &taken).await.is_err() {
        return;
    }
    let text = tokio::fs::read_to_string(&taken).await.unwrap_or_default();
    let _ = tokio::fs::remove_file(&taken).await;
    for line in text
        .lines()
        .rev()
        .take(MAX_EVENTS)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
    {
        let Ok(v) = serde_json::from_str::<serde_json::Value>(line) else {
            continue;
        };
        let Some(action) = v
            .get("action")
            .and_then(|a| a.as_str())
            .filter(|a| EVENTS.contains(a))
        else {
            continue;
        };
        let detail = clip(v.get("detail").and_then(|d| d.as_str()).unwrap_or(""), MAX_DETAIL);
        st.audit(None, &format!("desktop.{action}"), &detail, None).await;
    }
}

pub async fn get_update(State(st): State<AppState>, caller: Caller) -> R {
    caller.require(Role::Viewer)?;
    let Some(dir) = st.inner.desktop_dir.clone() else {
        return Ok(Json(DesktopUpdate::default()).into_response());
    };
    take_events(&st, &dir).await;
    let status = tokio::fs::read_to_string(dir.join(STATUS_FILE))
        .await
        .ok()
        .and_then(|t| serde_json::from_str::<DesktopUpdate>(&t).ok());
    Ok(Json(match status {
        // The text fields are shown as text; they are cut so a damaged file cannot fill the page.
        Some(mut s) => {
            s.desktop = true;
            s.reason = clip(&s.reason, MAX_DETAIL);
            s.current = clip(&s.current, 40);
            s.error = s.error.map(|e| clip(&e, MAX_DETAIL));
            s.available = s.available.map(|a| UpdateAvailable {
                version: clip(&a.version, 40),
                notes: a.notes.chars().take(4000).collect(),
            });
            s
        }
        None => DesktopUpdate::default(),
    })
    .into_response())
}

pub async fn put_setting(State(st): State<AppState>, caller: Caller, Json(b): Json<UpdateSetting>) -> R {
    caller.require(Role::Admin)?;
    let Some(dir) = st.inner.desktop_dir.clone() else {
        return Err(reject(StatusCode::NOT_FOUND, "there is no desktop app here"));
    };
    let locked = tokio::fs::read_to_string(dir.join(STATUS_FILE))
        .await
        .ok()
        .and_then(|t| serde_json::from_str::<DesktopUpdate>(&t).ok())
        .is_some_and(|s| s.locked);
    if locked {
        return Err(reject(
            StatusCode::CONFLICT,
            "machine policy or the install type decides this; it cannot be changed here",
        ));
    }
    let body = serde_json::json!({ "check_updates": b.check_updates }).to_string();
    let tmp = dir.join("desktop-settings.tmp");
    if tokio::fs::write(&tmp, body).await.is_err()
        || tokio::fs::rename(&tmp, dir.join(SETTINGS_FILE)).await.is_err()
    {
        return Err(reject(
            StatusCode::INTERNAL_SERVER_ERROR,
            "could not save the setting",
        ));
    }
    caller
        .audit(
            &st,
            "desktop.update_setting",
            if b.check_updates {
                "checks on"
            } else {
                "checks off"
            },
        )
        .await;
    Ok(empty(StatusCode::NO_CONTENT))
}
