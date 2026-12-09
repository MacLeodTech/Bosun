//! Notifications when a scheduled scan ends (WP-84).
//!
//! Only to destinations an admin configured (`PUT /notifications`, audited). A destination is a webhook URL; its
//! host is the whole allow list: the request goes through the raw engine with a gate restricted to exactly the
//! configured destinations ([`bosun_scope::Gate::restricted_to`], as the issue trackers do), so the kill switch, the
//! per-host rate limit and the refusal of private and loopback addresses apply, and an address like that is reached
//! only when the destination says `allow_private`. Nothing a target sends decides where a notification goes.
//!
//! A message carries the schedule's name, the run's state and counts, and for new findings their check, title,
//! severity and URL (cut to a length and with control characters removed). That text came from the target: it is
//! sent to the user's own destination and is never rendered by the UI, and the Slack format escapes `&`, `<` and `>`
//! so it cannot ping a channel. The URL (which may hold a secret in its path) is shown to admins only and is never
//! put in an audit entry or an error; the optional bearer credential is a vault entry opened for the one request.

use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use bosun_scope::{RuleSpec, Scope, ScopeSpec};
use bosun_store::{Role, ScanRun};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::AppState;
use crate::auth::Caller;
use crate::schedule::{Diff, RunFinding};
use crate::security::reject;
use crate::trackers::{Base, Req, parse_base, transmit_scoped};

type R = Result<Response, Response>;

const SETTING: &str = "notifications";
/// Destinations a project may have.
pub const MAX_DESTINATIONS: usize = 10;
/// New findings listed in one message; the count says how many there are.
const MAX_LISTED: usize = 20;
const MAX_FIELD: usize = 200;

/// What the message looks like.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum NotifyFormat {
    /// A JSON object with the counts and the new findings (for your own receiver, n8n, Zapier and the like).
    #[default]
    Json,
    /// `{"text": "..."}`, which Slack, Mattermost and Rocket.Chat incoming webhooks take.
    Slack,
}

/// NotifyWhen a destination is told.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum NotifyWhen {
    /// Only when a run that ran to the end has findings the schedule's previous finished run did not have. The
    /// first run has nothing to compare with, so each of its findings counts as new.
    #[default]
    NewFindings,
    /// After every scheduled run, whatever its state, including a stopped or failed one.
    EveryRun,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct Destination {
    /// A label (1 to 40 characters, unique).
    pub name: String,
    /// The webhook URL: http or https, no credentials, query or fragment. Admins only see it.
    pub url: String,
    #[serde(default)]
    pub format: NotifyFormat,
    #[serde(default)]
    pub when: NotifyWhen,
    /// A vault entry whose secret is sent as `Authorization: Bearer <secret>`.
    #[serde(default)]
    pub vault_id: Option<i64>,
    /// Let a host name that resolves to loopback or a private network be this destination (a receiver on your own
    /// LAN). Off by default. A literal IP address in the URL is the admin's explicit choice and needs no flag, as in
    /// a scope rule.
    #[serde(default)]
    pub allow_private: bool,
}

/// The notification settings of the open project.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[schema(as = NotificationConfig)]
pub struct Config {
    #[serde(default)]
    pub destinations: Vec<Destination>,
}

fn internal<E: std::fmt::Display>(e: E) -> Response {
    tracing::error!(error = %e, "a notification task failed");
    reject(
        StatusCode::INTERNAL_SERVER_ERROR,
        "internal error (see the server log)",
    )
}

async fn blocking<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> Result<T, Response> {
    tokio::task::spawn_blocking(f).await.map_err(internal)
}

fn rule(d: &Destination, b: &Base) -> RuleSpec {
    RuleSpec {
        scheme: Some(b.scheme),
        host: b.host.clone(),
        port: Some(b.port),
        path: None,
        allow_private: d.allow_private,
    }
}

impl Config {
    /// The allow list: exactly the configured destinations' hosts.
    fn scope(&self) -> Result<Scope, String> {
        let mut include = Vec::new();
        for d in &self.destinations {
            include.push(rule(d, &parse_base(&d.url)?));
        }
        Scope::compile(ScopeSpec {
            include,
            exclude: Vec::new(),
        })
        .map_err(|e| e.to_string())
    }

    fn validate(&self, vault_ids: &[i64]) -> Result<(), String> {
        if self.destinations.len() > MAX_DESTINATIONS {
            return Err(format!("at most {MAX_DESTINATIONS} destinations"));
        }
        let mut seen = std::collections::BTreeSet::new();
        for d in &self.destinations {
            let n = d.name.trim();
            if n.is_empty() || n.chars().count() > 40 || n.chars().any(char::is_control) {
                return Err("a name must be 1 to 40 characters without control characters".into());
            }
            if !seen.insert(n.to_string()) {
                return Err(format!("two destinations are called {n:?}"));
            }
            let b = parse_base(&d.url).map_err(|e| format!("{n}: {e}"))?;
            if b.host.contains('*') {
                return Err(format!("{n}: the URL must name one host"));
            }
            if let Some(id) = d.vault_id
                && !vault_ids.contains(&id)
            {
                return Err(format!("{n}: vault entry {id} does not exist"));
            }
        }
        self.scope().map(|_| ())
    }
}

fn load(p: &bosun_store::Project) -> Result<Config, bosun_store::StoreError> {
    Ok(p.setting::<Config>(SETTING)?.unwrap_or_default())
}

/// `GET /notifications`: the settings. Admin only, because a webhook URL can carry a secret in its path.
pub async fn get(State(st): State<AppState>, caller: Caller) -> R {
    caller.require(Role::Admin)?;
    let p = st.project();
    let c = blocking(move || load(&p)).await?.map_err(internal)?;
    Ok(Json(c).into_response())
}

fn host_of(d: &Destination) -> String {
    parse_base(&d.url).map_or_else(|_| "?".into(), |b| format!("{}:{}", b.host, b.port))
}

/// `PUT /notifications`: replace the settings. Admin only, audited (names and hosts, never a URL's path).
pub async fn put(State(st): State<AppState>, caller: Caller, Json(mut c): Json<Config>) -> R {
    caller.require(Role::Admin)?;
    for d in &mut c.destinations {
        d.name = d.name.trim().to_string();
        d.url = d.url.trim().to_string();
    }
    let p = st.project();
    let (checked, c) = {
        let p = p.clone();
        blocking(move || {
            let ids: Vec<i64> = p.vault_list()?.iter().map(|e| e.id).collect();
            Ok::<_, bosun_store::StoreError>((c.validate(&ids), c))
        })
        .await?
        .map_err(internal)?
    };
    checked.map_err(|m| reject(StatusCode::BAD_REQUEST, &m))?;
    let c2 = c.clone();
    blocking(move || p.set_setting(SETTING, &c2))
        .await?
        .map_err(internal)?;
    let list: Vec<String> = c
        .destinations
        .iter()
        .map(|d| {
            format!(
                "{} -> {}{}",
                d.name,
                host_of(d),
                if d.allow_private { " (private allowed)" } else { "" }
            )
        })
        .collect();
    caller
        .audit(
            &st,
            "notifications.update",
            &format!("destinations [{}]", list.join(", ")),
        )
        .await;
    Ok(Json(c).into_response())
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct TestBody {
    /// The destination's name.
    pub name: String,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct Sent {
    /// The destination's HTTP status.
    pub status: u16,
}

/// What a message is about.
#[derive(Debug, Clone)]
pub struct Event {
    pub schedule_id: i64,
    pub schedule: String,
    pub run: i64,
    pub scan: i64,
    pub state: String,
    pub findings: usize,
    pub new: Vec<RunFinding>,
    pub fixed: usize,
    pub unchanged: usize,
    /// There was no earlier finished run, so every finding counts as new.
    pub baseline: bool,
    pub at_ms: i64,
}

/// Printable, one line, at most [`MAX_FIELD`] characters.
fn clean(s: &str) -> String {
    let t: String = s
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(MAX_FIELD)
        .collect();
    t.trim().to_string()
}

fn slack_escape(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;")
}

/// The request body for a destination.
pub fn render(format: NotifyFormat, e: &Event, test: bool) -> Vec<u8> {
    let listed: Vec<RunFinding> = e
        .new
        .iter()
        .take(MAX_LISTED)
        .map(|f| RunFinding {
            check: clean(&f.check),
            title: clean(&f.title),
            severity: clean(&f.severity),
            confidence: clean(&f.confidence),
            url: clean(&f.url),
            point: String::new(),
        })
        .collect();
    let v = match format {
        NotifyFormat::Json => serde_json::json!({
            "event": if test { "test" } else { "scan.run" },
            "schedule": { "id": e.schedule_id, "name": clean(&e.schedule) },
            "run": { "id": e.run, "scan": e.scan, "state": e.state, "findings": e.findings, "at_ms": e.at_ms },
            "baseline": e.baseline,
            "counts": { "new": e.new.len(), "fixed": e.fixed, "unchanged": e.unchanged },
            "new": listed.iter().map(|f| serde_json::json!({
                "check": f.check, "title": f.title, "severity": f.severity, "url": f.url
            })).collect::<Vec<_>>(),
            "truncated": e.new.len() > listed.len(),
        }),
        NotifyFormat::Slack => {
            let mut t = if test {
                "Bosun test notification: this destination works.".to_string()
            } else {
                format!(
                    "Bosun: scheduled scan \"{}\" {} with {} finding(s), {} new, {} fixed.{}",
                    slack_escape(&clean(&e.schedule)),
                    e.state,
                    e.findings,
                    e.new.len(),
                    e.fixed,
                    if e.baseline { " (first run)" } else { "" }
                )
            };
            for f in &listed {
                t.push_str(&format!(
                    "\n- [{}] {} ({}) {}",
                    slack_escape(&f.severity),
                    slack_escape(&f.title),
                    slack_escape(&f.check),
                    slack_escape(&f.url)
                ));
            }
            if e.new.len() > listed.len() {
                t.push_str(&format!("\n... and {} more", e.new.len() - listed.len()));
            }
            serde_json::json!({ "text": t })
        }
    };
    serde_json::to_vec(&v).unwrap_or_default()
}

/// Whether `d` wants to hear about this event.
pub fn wanted(d: &Destination, e: &Event) -> bool {
    match d.when {
        NotifyWhen::EveryRun => true,
        NotifyWhen::NewFindings => e.state == "done" && !e.new.is_empty(),
    }
}

/// Sends one message to one destination. The error is a message with no URL path and no credential.
async fn deliver(st: &AppState, cfg: &Config, d: &Destination, body: Vec<u8>) -> Result<u16, String> {
    let base = parse_base(&d.url)?;
    let scope = cfg.scope()?;
    let authorization = match d.vault_id {
        Some(id) => {
            let (p, key) = (st.project(), st.inner.data_key.clone());
            let secret = tokio::task::spawn_blocking(move || crate::vault::open_secret(&p, &key, id))
                .await
                .map_err(|e| e.to_string())?
                .map_err(|_| "could not open the destination's credential".to_string())?
                .and_then(|b| String::from_utf8(b).ok())
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty() && !s.chars().any(char::is_control))
                .ok_or("the destination's vault entry is missing or is not a single line of text")?;
            Some(format!("Bearer {secret}"))
        }
        None => None,
    };
    let path = if base.path.is_empty() {
        "/".to_string()
    } else {
        base.path.clone()
    };
    let r = Req {
        method: "POST",
        path,
        content_type: "application/json",
        authorization,
        github_version: false,
        extra: Vec::new(),
        body,
    };
    let (status, _) = transmit_scoped(st, scope, &base, r)
        .await
        .map_err(|(_, m)| clean(&m))?;
    if (200..300).contains(&status) {
        Ok(status)
    } else {
        Err(format!("the destination answered HTTP {status}"))
    }
}

/// `POST /notifications/test`: send a test message to one destination now. Admin only, audited.
pub async fn test(State(st): State<AppState>, caller: Caller, Json(b): Json<TestBody>) -> R {
    caller.require(Role::Admin)?;
    let p = st.project();
    let cfg = blocking(move || load(&p)).await?.map_err(internal)?;
    let Some(d) = cfg.destinations.iter().find(|d| d.name == b.name) else {
        return Err(reject(StatusCode::NOT_FOUND, "no such destination"));
    };
    let e = Event {
        schedule_id: 0,
        schedule: "test".into(),
        run: 0,
        scan: 0,
        state: "done".into(),
        findings: 0,
        new: Vec::new(),
        fixed: 0,
        unchanged: 0,
        baseline: false,
        at_ms: bosun_model::now_ms(),
    };
    let r = deliver(&st, &cfg, d, render(d.format, &e, true)).await;
    caller
        .audit(
            &st,
            "notifications.test",
            &format!(
                "destination {:?} ({}): {}",
                d.name,
                host_of(d),
                match &r {
                    Ok(s) => format!("HTTP {s}"),
                    Err(m) => format!("failed: {m}"),
                }
            ),
        )
        .await;
    match r {
        Ok(status) => Ok(Json(Sent { status }).into_response()),
        Err(m) => Err(reject(StatusCode::BAD_GATEWAY, &m)),
    }
}

fn empty_run(like: &ScanRun) -> ScanRun {
    ScanRun {
        id: 0,
        scan_id: 0,
        schedule_id: like.schedule_id,
        created_ms: 0,
        state: "done".into(),
        findings: "[]".into(),
    }
}

/// The event for a finished run of a schedule, compared with the schedule's previous finished run.
pub fn event_for(schedule_name: &str, run: &ScanRun, previous: Option<&ScanRun>) -> Event {
    let d: Diff = match previous {
        Some(prev) => crate::schedule::diff(prev, run),
        None => crate::schedule::diff(&empty_run(run), run),
    };
    Event {
        schedule_id: run.schedule_id.unwrap_or(0),
        schedule: schedule_name.to_string(),
        run: run.id,
        scan: run.scan_id,
        state: run.state.clone(),
        findings: d.to.findings,
        new: d.new,
        fixed: if previous.is_some() { d.fixed.len() } else { 0 },
        unchanged: d.unchanged.len(),
        baseline: previous.is_none(),
        at_ms: run.created_ms,
    }
}

/// Called when a scan that a schedule started has ended and its run is kept: tell the destinations that want to
/// know. Never fails the scan; every attempt (and its failure) is audited.
pub async fn after_run(st: AppState, run_id: i64) {
    let p = st.project();
    let loaded = tokio::task::spawn_blocking(move || {
        let Some(run) = p.scan_run_get(run_id)? else {
            return Ok(None);
        };
        let Some(sid) = run.schedule_id else {
            return Ok(None);
        };
        let name = p.schedule_get(sid)?.map(|s| s.name);
        let prev = p
            .scan_run_list(Some(sid), 50)?
            .into_iter()
            .find(|r| r.id < run.id && r.state == "done");
        Ok::<_, bosun_store::StoreError>(Some((run, name, prev, load(&p)?)))
    })
    .await;
    let Ok(Ok(Some((run, name, prev, cfg)))) = loaded else {
        return;
    };
    if cfg.destinations.is_empty() {
        return;
    }
    let name = name.unwrap_or_else(|| format!("schedule {}", run.schedule_id.unwrap_or(0)));
    let e = event_for(&name, &run, prev.as_ref());
    for d in cfg.destinations.iter().filter(|d| wanted(d, &e)) {
        let r = deliver(&st, &cfg, d, render(d.format, &e, false)).await;
        st.audit(
            None,
            if r.is_ok() { "notify.send" } else { "notify.fail" },
            &format!(
                "destination {:?} ({}): schedule {} run {}: {}",
                d.name,
                host_of(d),
                e.schedule_id,
                e.run,
                match &r {
                    Ok(s) => format!("HTTP {s}, {} new finding(s)", e.new.len()),
                    Err(m) => m.clone(),
                }
            ),
            None,
        )
        .await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bosun_model::Scheme;

    fn finding(check: &str, title: &str, url: &str) -> RunFinding {
        RunFinding {
            check: check.into(),
            title: title.into(),
            severity: "high".into(),
            confidence: "firm".into(),
            url: url.into(),
            point: "q".into(),
        }
    }

    fn run(id: i64, state: &str, f: &[RunFinding]) -> ScanRun {
        ScanRun {
            id,
            scan_id: id + 100,
            schedule_id: Some(3),
            created_ms: 5,
            state: state.into(),
            findings: serde_json::to_string(f).unwrap(),
        }
    }

    fn dest(when: NotifyWhen) -> Destination {
        Destination {
            name: "d".into(),
            url: "https://hooks.example/x".into(),
            format: NotifyFormat::Json,
            when,
            vault_id: None,
            allow_private: false,
        }
    }

    #[test]
    fn a_first_run_counts_everything_as_new_and_later_runs_compare_with_the_previous_finished_run() {
        let a = finding("sqli", "SQL injection", "http://t/a");
        let b = finding("xss", "XSS", "http://t/b");
        let first = run(1, "done", std::slice::from_ref(&a));
        let e = event_for("nightly", &first, None);
        assert!(e.baseline && e.new.len() == 1 && e.fixed == 0);
        let second = run(2, "done", &[a.clone(), b.clone()]);
        let e = event_for("nightly", &second, Some(&first));
        assert!(!e.baseline);
        assert_eq!((e.new.len(), e.fixed, e.unchanged, e.findings), (1, 0, 1, 2));
        assert_eq!(e.new[0].check, "xss");
        let third = run(3, "done", &[b]);
        let e = event_for("nightly", &third, Some(&second));
        assert_eq!((e.new.len(), e.fixed, e.unchanged), (0, 1, 1));
    }

    #[test]
    fn destinations_choose_between_new_findings_only_and_every_run() {
        let a = finding("sqli", "t", "u");
        let new = event_for(
            "n",
            &run(2, "done", std::slice::from_ref(&a)),
            Some(&run(1, "done", &[])),
        );
        let none = event_for("n", &run(2, "done", &[]), Some(&run(1, "done", &[])));
        let failed = event_for("n", &run(2, "failed", &[a]), Some(&run(1, "done", &[])));
        let (nf, er) = (dest(NotifyWhen::NewFindings), dest(NotifyWhen::EveryRun));
        assert!(wanted(&nf, &new) && !wanted(&nf, &none) && !wanted(&nf, &failed));
        assert!(wanted(&er, &new) && wanted(&er, &none) && wanted(&er, &failed));
    }

    #[test]
    fn messages_cut_target_text_and_slack_cannot_be_made_to_ping_a_channel() {
        let long = "x".repeat(1000);
        let mut f = vec![finding(
            "a",
            &format!("<!channel> & <b>\nline{long}"),
            "http://t/",
        )];
        for i in 0..40 {
            f.push(finding("c", &format!("t{i}"), &format!("http://t/{i}")));
        }
        let e = event_for("sched <!here>", &run(2, "done", &f), Some(&run(1, "done", &[])));
        let j: serde_json::Value = serde_json::from_slice(&render(NotifyFormat::Json, &e, false)).unwrap();
        assert_eq!(j["new"].as_array().unwrap().len(), MAX_LISTED);
        assert_eq!(j["truncated"], true);
        assert_eq!(j["counts"]["new"], 41);
        assert!(j["new"][0]["title"].as_str().unwrap().len() <= MAX_FIELD);
        assert!(!j["new"][0]["title"].as_str().unwrap().contains('\n'));
        assert!(j["new"][0].get("point").is_none());
        let s: serde_json::Value = serde_json::from_slice(&render(NotifyFormat::Slack, &e, false)).unwrap();
        let text = s["text"].as_str().unwrap();
        assert!(!text.contains('<') && !text.contains('>'), "{text}");
        assert!(text.contains("&lt;!channel&gt; &amp;") && text.contains("... and 21 more"));
        let t: serde_json::Value = serde_json::from_slice(&render(NotifyFormat::Json, &e, true)).unwrap();
        assert_eq!(t["event"], "test");
    }

    #[test]
    fn settings_are_checked_as_a_whole() {
        let ok = Config {
            destinations: vec![dest(NotifyWhen::NewFindings)],
        };
        assert!(ok.validate(&[]).is_ok());
        let scope = ok.scope().unwrap();
        assert!(scope.contains(Scheme::Https, "hooks.example", 443, "/anything"));
        assert!(!scope.contains(Scheme::Https, "evil.example", 443, "/"));
        assert!(!scope.contains(Scheme::Http, "hooks.example", 80, "/"));
        let mut bad = ok.clone();
        bad.destinations[0].url = "https://u:p@hooks.example/x".into();
        assert!(bad.validate(&[]).is_err());
        bad.destinations[0].url = "ftp://hooks.example/x".into();
        assert!(bad.validate(&[]).is_err());
        bad.destinations[0].url = "https://hooks.example/x?token=1".into();
        assert!(bad.validate(&[]).is_err());
        let mut dup = ok.clone();
        dup.destinations.push(dest(NotifyWhen::EveryRun));
        assert!(dup.validate(&[]).is_err());
        let mut v = ok.clone();
        v.destinations[0].vault_id = Some(9);
        assert!(v.validate(&[1]).is_err() && v.validate(&[9]).is_ok());
        let many = Config {
            destinations: (0..=MAX_DESTINATIONS)
                .map(|i| Destination {
                    name: format!("d{i}"),
                    ..dest(NotifyWhen::NewFindings)
                })
                .collect(),
        };
        assert!(many.validate(&[]).is_err());
    }
}
