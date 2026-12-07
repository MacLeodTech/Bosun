//! Interface preferences (per user, in the account database) and the project's scope label and summary.
//!
//! Preferences are data, not configuration: they change none of scope, rules, accounts or tokens, so they are not
//! audited. Only a fixed list of keys is stored, each value is size-capped and shallow, and the whole set per
//! user is capped. A user can only reach their own: there is no user id in the path.

use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use bosun_store::Role;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

use crate::auth::Caller;
use crate::handlers::{blocking, internal, save_setting};
use crate::security::{empty, reject};
use crate::{AppState, SETTING_SCOPE_LABEL};

type R = Result<Response, Response>;

/// The only preference keys that are stored.
pub const PREF_KEYS: &[&str] = &[
    "theme",
    "density",
    "tableDensity",
    "uiFontSize",
    "editorFontSize",
    "prefs",
    "bindings",
    "rail",
    "firstRun",
    "historyView",
];
/// The most one value may take as compact JSON.
pub const MAX_PREF_BYTES: usize = 16 * 1024;
/// The most one user's preferences may take in all (keys and values).
pub const MAX_PREFS_TOTAL: usize = 64 * 1024;
/// Deepest nesting of arrays and objects in a value.
pub const MAX_PREF_DEPTH: usize = 16;

#[derive(Serialize, utoipa::ToSchema)]
pub struct PrefsReply {
    /// Each stored key with its JSON value.
    #[schema(value_type = Object)]
    pub prefs: BTreeMap<String, serde_json::Value>,
}

#[derive(Deserialize, utoipa::ToSchema)]
pub struct PrefBody {
    /// Any JSON value, up to 16 KiB and 16 levels deep.
    #[schema(value_type = Object)]
    pub value: serde_json::Value,
}

fn check_key(key: &str) -> Result<(), Response> {
    if PREF_KEYS.contains(&key) {
        Ok(())
    } else {
        Err(reject(StatusCode::BAD_REQUEST, "unknown preference"))
    }
}

fn depth(v: &serde_json::Value) -> usize {
    match v {
        serde_json::Value::Array(a) => 1 + a.iter().map(depth).max().unwrap_or(0),
        serde_json::Value::Object(o) => 1 + o.values().map(depth).max().unwrap_or(0),
        _ => 0,
    }
}

pub async fn get_prefs(State(st): State<AppState>, caller: Caller) -> R {
    caller.require(Role::Viewer)?;
    let (app, id) = (st.inner.app.clone(), caller.user.id);
    let rows = blocking(move || app.user_prefs(id)).await?.map_err(internal)?;
    // A stored value that no longer parses is skipped rather than failing the whole read.
    let prefs = rows
        .into_iter()
        .filter_map(|(k, v)| serde_json::from_str(&v).ok().map(|v| (k, v)))
        .collect();
    Ok(Json(PrefsReply { prefs }).into_response())
}

/// A read-only API token cannot reach this: every non-GET request from one is refused when the caller is built.
pub async fn put_pref(
    State(st): State<AppState>,
    caller: Caller,
    Path(key): Path<String>,
    Json(body): Json<PrefBody>,
) -> R {
    caller.require(Role::Viewer)?;
    check_key(&key)?;
    if depth(&body.value) > MAX_PREF_DEPTH {
        return Err(reject(StatusCode::BAD_REQUEST, "the value is nested too deeply"));
    }
    let text = serde_json::to_string(&body.value).map_err(internal)?;
    if text.len() > MAX_PREF_BYTES {
        return Err(reject(StatusCode::PAYLOAD_TOO_LARGE, "the value is over 16 KiB"));
    }
    let (app, id) = (st.inner.app.clone(), caller.user.id);
    match blocking(move || app.set_user_pref(id, &key, &text, MAX_PREFS_TOTAL)).await? {
        Ok(()) => Ok(empty(StatusCode::NO_CONTENT)),
        Err(bosun_store::StoreError::Conflict(m)) => Err(reject(StatusCode::PAYLOAD_TOO_LARGE, &m)),
        Err(e) => Err(internal(e)),
    }
}

pub async fn delete_pref(State(st): State<AppState>, caller: Caller, Path(key): Path<String>) -> R {
    caller.require(Role::Viewer)?;
    check_key(&key)?;
    let (app, id) = (st.inner.app.clone(), caller.user.id);
    blocking(move || app.delete_user_pref(id, &key))
        .await?
        .map_err(internal)?;
    Ok(empty(StatusCode::NO_CONTENT))
}

// ---- Scope label and summary ------------------------------------------------------------------------------

/// The colours a scope label may use.
pub const LABEL_COLOURS: &[&str] = &[
    "red", "orange", "yellow", "green", "teal", "blue", "purple", "grey",
];
const MAX_LABEL_NAME: usize = 60;

/// A name and colour for the project's target, shown in the header. Empty name means unset.
#[derive(Clone, Default, Serialize, Deserialize, utoipa::ToSchema)]
pub struct ScopeLabel {
    pub name: String,
    #[serde(default)]
    pub colour: Option<String>,
}

#[derive(Serialize, utoipa::ToSchema)]
pub struct ScopeSummary {
    pub label: ScopeLabel,
    pub include_rules: usize,
    pub exclude_rules: usize,
    /// Distinct hosts seen in history that the scope covers.
    pub hosts_in_scope: usize,
    /// Distinct hosts seen in history that it does not.
    pub hosts_out_of_scope: usize,
}

async fn load_label(st: &AppState) -> Result<ScopeLabel, Response> {
    let p = st.project();
    let l: Option<ScopeLabel> = blocking(move || p.setting(SETTING_SCOPE_LABEL))
        .await?
        .map_err(internal)?;
    Ok(l.unwrap_or_default())
}

pub async fn get_label(State(st): State<AppState>, caller: Caller) -> R {
    caller.require(Role::Viewer)?;
    Ok(Json(load_label(&st).await?).into_response())
}

pub async fn put_label(State(st): State<AppState>, caller: Caller, Json(l): Json<ScopeLabel>) -> R {
    caller.require(Role::Tester)?;
    let name = l.name.trim().to_string();
    if name.is_empty() || name.chars().count() > MAX_LABEL_NAME || name.chars().any(char::is_control) {
        return Err(reject(
            StatusCode::BAD_REQUEST,
            "a scope label is 1 to 60 characters, without control characters",
        ));
    }
    let colour = match l.colour.as_deref().map(str::trim).filter(|c| !c.is_empty()) {
        Some(c) if LABEL_COLOURS.contains(&c) => Some(c.to_string()),
        Some(_) => {
            return Err(reject(
                StatusCode::BAD_REQUEST,
                &format!("the colour is one of: {}", LABEL_COLOURS.join(", ")),
            ));
        }
        None => None,
    };
    let label = ScopeLabel { name, colour };
    let _settings = st.inner.projects.settings_guard().await;
    save_setting(&st, SETTING_SCOPE_LABEL, label.clone()).await?;
    caller
        .audit(
            &st,
            "scope.label",
            &format!(
                "{} ({})",
                label.name,
                label.colour.as_deref().unwrap_or("no colour")
            ),
        )
        .await;
    Ok(Json(label).into_response())
}

/// One pass over the site map (at most 100 000 host/path groups, from one grouped query), then a regex match per
/// group. Fine for projects of any ordinary size; a project with very many distinct paths pays for the grouping.
pub async fn scope_summary(State(st): State<AppState>, caller: Caller) -> R {
    caller.require(Role::Viewer)?;
    let label = load_label(&st).await?;
    let scope = st.inner.gate.scope();
    let p = st.project();
    let counted = {
        let scope = scope.clone();
        blocking(move || -> Result<(usize, usize), bosun_store::StoreError> {
            let mut hosts: BTreeMap<String, bool> = BTreeMap::new();
            for e in p.site_map(None)? {
                let inside = scope.contains(e.scheme, &e.host, e.port, &e.path);
                *hosts.entry(e.host).or_insert(false) |= inside;
            }
            let n_in = hosts.values().filter(|v| **v).count();
            Ok((n_in, hosts.len() - n_in))
        })
        .await?
        .map_err(internal)?
    };
    let spec = scope.spec();
    Ok(Json(ScopeSummary {
        label,
        include_rules: spec.include.len(),
        exclude_rules: spec.exclude.len(),
        hosts_in_scope: counted.0,
        hosts_out_of_scope: counted.1,
    })
    .into_response())
}
