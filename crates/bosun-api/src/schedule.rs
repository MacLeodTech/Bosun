//! WP-84: scans on a schedule, and the comparison of two runs.
//!
//! A schedule is a scan request (sealed with the data key, because it may name vault entries) and an interval. A
//! timer in the server starts a due schedule's scan through the same queue as a scan started by hand, so the running
//! limit, the gate, the kill switch and the request cap apply unchanged. Every finished scan, scheduled or not, leaves
//! a run (its findings) in the project file, so `diff` can tell new, fixed and unchanged findings apart after a
//! restart. A schedule runs every so many seconds or at cron times (UTC). When a scheduled run ends, the destinations
//! the user configured are told (see `notify`).

use std::collections::BTreeMap;
use std::time::Duration;

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use bosun_model::now_ms;
use bosun_store::cron::Cron;
use bosun_store::{Role, ScanRun, Schedule};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::AppState;
use crate::auth::Caller;
use crate::scan::{ScanFinding, ScanStartBody, apply_oast, enqueue};
use crate::security::reject;

type R = Result<Response, Response>;

/// The shortest and longest time between runs, seconds.
pub const MIN_EVERY_SECS: u64 = 300;
pub const MAX_EVERY_SECS: u64 = 30 * 24 * 3600;
/// How often the timer looks for due schedules.
const TICK: Duration = Duration::from_secs(15);

/// How many upcoming cron runs are checked for being too close together.
const CRON_GAP_SAMPLE: usize = 64;

/// When a schedule is next due after `now`: an interval after it, or the next cron time. `None`: never.
fn next_run(every_secs: i64, cron: Option<&str>, now: i64) -> Option<i64> {
    match cron {
        Some(c) => Cron::parse(c).ok()?.next_after(now),
        None => Some(now.saturating_add(every_secs.saturating_mul(1000))),
    }
}

/// The next run of a stored schedule, or a time so far off it never comes (a cron time that cannot occur).
fn next_of(s: &Schedule, now: i64) -> i64 {
    next_run(s.every_secs, s.cron.as_deref(), now).unwrap_or(i64::MAX / 4)
}

fn purpose(id: i64) -> String {
    format!("scan-schedule:{id}")
}

/// What a run keeps of a finding: enough to tell findings apart and show them, without the payloads or the
/// target's response text.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct RunFinding {
    pub check: String,
    pub title: String,
    pub severity: String,
    pub confidence: String,
    pub url: String,
    pub point: String,
}

impl RunFinding {
    /// What makes two findings the same one (as for issues: the check, the URL and the insertion point).
    fn key(&self) -> String {
        format!("{}|{}|{}", self.check, self.url, self.point)
    }
}

pub(crate) fn findings_json(f: &[ScanFinding]) -> String {
    let v: Vec<RunFinding> = f
        .iter()
        .map(|f| RunFinding {
            check: f.check.clone(),
            title: f.title.clone(),
            severity: f.severity.clone(),
            confidence: f.confidence.clone(),
            url: f.url.clone(),
            point: f.point.clone(),
        })
        .collect();
    serde_json::to_string(&v).unwrap_or_else(|_| "[]".into())
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ScheduleInfo {
    pub id: i64,
    pub name: String,
    /// Seconds between runs; 0 when the schedule uses `cron`.
    pub every_secs: u64,
    /// The cron expression (UTC), when the schedule runs at clock times.
    pub cron: Option<String>,
    pub enabled: bool,
    /// When the next run is due (milliseconds since the epoch).
    pub next_ms: i64,
    pub last_ms: Option<i64>,
    pub targets: usize,
    /// A scan this schedule started that has not ended.
    pub running: bool,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ScheduleList {
    pub schedules: Vec<ScheduleInfo>,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct ScheduleBody {
    /// A label (1 to 80 characters).
    pub name: String,
    /// Seconds between runs: 300 to 2592000 (30 days). The first run is one interval from now (or use `run`).
    /// Give this or `cron`.
    #[serde(default)]
    pub every_secs: Option<u64>,
    /// Or a cron expression in UTC: `minute hour day-of-month month day-of-week` (lists, ranges, steps, month and
    /// weekday names, and `@hourly`, `@daily`, `@weekly`, `@monthly`). Runs may not be closer than 5 minutes.
    #[serde(default)]
    pub cron: Option<String>,
    /// The scan to run, as for `POST /scan/scans`. An OAST server named here is set for the project now; a run uses
    /// the project's OAST settings.
    pub scan: ScanStartBody,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct EnabledBody {
    pub enabled: bool,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct RunInfo {
    pub id: i64,
    pub scan_id: i64,
    pub schedule_id: Option<i64>,
    pub created_ms: i64,
    /// `done`, `stopped` or `failed`.
    pub state: String,
    pub findings: usize,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct RunList {
    pub runs: Vec<RunInfo>,
}

#[derive(Debug, Deserialize)]
pub struct RunsQuery {
    pub schedule: Option<i64>,
    pub limit: Option<i64>,
}

#[derive(Debug, Deserialize)]
pub struct DiffQuery {
    /// The earlier run.
    pub from: i64,
    /// The later run.
    pub to: i64,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct Diff {
    pub from: RunInfo,
    pub to: RunInfo,
    /// In `to` and not in `from`.
    pub new: Vec<RunFinding>,
    /// In `from` and not in `to`. Only meaningful when `to` ran to the end: see `complete`.
    pub fixed: Vec<RunFinding>,
    pub unchanged: Vec<RunFinding>,
    /// Both runs ended normally. A stopped or failed run saw less, so what looks fixed may only be unvisited.
    pub complete: bool,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct Fired {
    pub scan_id: u64,
}

fn run_info(r: &ScanRun) -> RunInfo {
    RunInfo {
        id: r.id,
        scan_id: r.scan_id,
        schedule_id: r.schedule_id,
        created_ms: r.created_ms,
        state: r.state.clone(),
        findings: serde_json::from_str::<Vec<serde::de::IgnoredAny>>(&r.findings).map_or(0, |v| v.len()),
    }
}

fn parse(r: &ScanRun) -> Vec<RunFinding> {
    serde_json::from_str(&r.findings).unwrap_or_default()
}

/// Compares two runs by what makes a finding the same one. A finding that appears twice in a run counts once.
pub fn diff(from: &ScanRun, to: &ScanRun) -> Diff {
    let index = |r: &ScanRun| -> BTreeMap<String, RunFinding> {
        parse(r).into_iter().map(|f| (f.key(), f)).collect()
    };
    let (a, b) = (index(from), index(to));
    let mut d = Diff {
        from: run_info(from),
        to: run_info(to),
        new: Vec::new(),
        fixed: Vec::new(),
        unchanged: Vec::new(),
        complete: from.state == "done" && to.state == "done",
    };
    for (k, f) in &b {
        if a.contains_key(k) {
            d.unchanged.push(f.clone());
        } else {
            d.new.push(f.clone());
        }
    }
    d.fixed = a
        .iter()
        .filter(|(k, _)| !b.contains_key(*k))
        .map(|(_, f)| f.clone())
        .collect();
    d
}

async fn blocking<T: Send + 'static>(
    f: impl FnOnce() -> Result<T, bosun_store::StoreError> + Send + 'static,
) -> Result<T, Response> {
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|_| reject(StatusCode::INTERNAL_SERVER_ERROR, "the project could not be read"))?
        .map_err(|e| reject(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()))
}

fn open(st: &AppState, s: &Schedule) -> Option<ScanStartBody> {
    st.inner
        .data_key
        .open(&purpose(s.id), &s.sealed)
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
}

fn info(st: &AppState, s: &Schedule) -> ScheduleInfo {
    ScheduleInfo {
        id: s.id,
        name: s.name.clone(),
        every_secs: s.every_secs.max(0) as u64,
        cron: s.cron.clone(),
        enabled: s.enabled,
        next_ms: s.next_ms,
        last_ms: s.last_ms,
        targets: open(st, s).map_or(0, |b| b.targets.len()),
        running: crate::scan::schedule_running(st, s.id),
    }
}

pub async fn list(State(st): State<AppState>, caller: Caller) -> R {
    caller.require(Role::Viewer)?;
    let p = st.project();
    let rows = blocking(move || p.schedule_list()).await?;
    Ok(Json(ScheduleList {
        schedules: rows.iter().map(|s| info(&st, s)).collect(),
    })
    .into_response())
}

pub async fn add(State(st): State<AppState>, caller: Caller, Json(b): Json<ScheduleBody>) -> R {
    caller.require(Role::Tester)?;
    let name = b.name.trim().to_string();
    if name.is_empty() || name.chars().count() > 80 {
        return Err(reject(
            StatusCode::BAD_REQUEST,
            "the name must be 1 to 80 characters",
        ));
    }
    let now = now_ms();
    let (every, cron, first) = match (b.every_secs, b.cron.as_deref().map(str::trim)) {
        (Some(e), None) => {
            if !(MIN_EVERY_SECS..=MAX_EVERY_SECS).contains(&e) {
                return Err(reject(
                    StatusCode::BAD_REQUEST,
                    &format!("every_secs must be {MIN_EVERY_SECS} to {MAX_EVERY_SECS}"),
                ));
            }
            (e as i64, None, now + e as i64 * 1000)
        }
        (None, Some(c)) => {
            let parsed =
                Cron::parse(c).map_err(|e| reject(StatusCode::BAD_REQUEST, &format!("cron: {e}")))?;
            let Some(first) = parsed.next_after(now) else {
                return Err(reject(
                    StatusCode::BAD_REQUEST,
                    "cron: that expression never matches a date",
                ));
            };
            if parsed
                .min_gap_secs(now, CRON_GAP_SAMPLE)
                .is_some_and(|g| g < MIN_EVERY_SECS as i64)
            {
                return Err(reject(
                    StatusCode::BAD_REQUEST,
                    &format!("cron: runs must be at least {MIN_EVERY_SECS} seconds apart"),
                ));
            }
            (0, Some(c.to_string()), first)
        }
        _ => {
            return Err(reject(
                StatusCode::BAD_REQUEST,
                "give either every_secs or cron, not both and not neither",
            ));
        }
    };
    let mut scan = b.scan;
    // Its crawls are of one moment and gone after a restart.
    if scan.access.is_some() {
        return Err(reject(
            StatusCode::BAD_REQUEST,
            "access checks cannot be scheduled: start them as a scan",
        ));
    }
    let from = crate::targets::source_label(&scan);
    // A schedule keeps the list built now: a crawl lives only as long as this run of the server.
    crate::targets::resolve(&st, &mut scan).await?;
    // Each run's passive findings are those of that run, not of the crawl the list came from.
    scan.since_ms = None;
    // An intrusive check needs a person to confirm the targets for this run; a schedule would repeat it unattended.
    if scan.checks.iter().any(|c| bosun_active::is_intrusive(c)) {
        return Err(reject(
            StatusCode::BAD_REQUEST,
            "an intrusive check (the SQL injection fingerprint) cannot be scheduled: start it as a scan and confirm the targets",
        ));
    }
    // Checked now, so a mistake is a 400 and not a failed run in the night.
    crate::scan::build(&scan, &crate::scan::custom_active(&st).await)?;
    if let Some(s) = crate::sessionspec::resolve(&st, &scan.session, &scan.session_macro).await? {
        crate::sessionspec::build(&st, &s).await?;
    }
    apply_oast(&st, &caller, &scan).await?;
    if let Some(o) = &mut scan.oast {
        // The server is the project's now; a run reads it from there, so a schedule holds no copy.
        o.api_url = None;
        o.vault_key = None;
    }
    let body = serde_json::to_vec(&scan)
        .map_err(|_| reject(StatusCode::INTERNAL_SERVER_ERROR, "could not keep the schedule"))?;
    let (p, key) = (st.project(), st.inner.data_key.clone());
    let n = name.clone();
    let c2 = cron.clone();
    let id = match tokio::task::spawn_blocking(move || {
        p.schedule_add(&n, every, c2.as_deref(), first, |id| {
            key.seal(&purpose(id), &body)
                .map_err(|e| bosun_store::StoreError::Locked(e.to_string()))
        })
    })
    .await
    {
        Ok(Ok(id)) => id,
        Ok(Err(bosun_store::StoreError::Conflict(m))) => {
            return Err(reject(StatusCode::TOO_MANY_REQUESTS, &m));
        }
        Ok(Err(e)) => return Err(reject(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string())),
        Err(_) => {
            return Err(reject(
                StatusCode::INTERNAL_SERVER_ERROR,
                "could not keep the schedule",
            ));
        }
    };
    caller
        .audit(
            &st,
            "scan.schedule.add",
            &format!(
                "schedule {id} {name:?}: {} targets{from} {}",
                scan.targets.len(),
                match &cron {
                    Some(c) => format!("at cron {c:?} (UTC)"),
                    None => format!("every {every} s"),
                }
            ),
        )
        .await;
    let p = st.project();
    let row = blocking(move || p.schedule_get(id)).await?;
    let row = row.ok_or_else(|| reject(StatusCode::INTERNAL_SERVER_ERROR, "the schedule was not kept"))?;
    Ok(Json(info(&st, &row)).into_response())
}

pub async fn set_enabled(
    State(st): State<AppState>,
    caller: Caller,
    Path(id): Path<i64>,
    Json(b): Json<EnabledBody>,
) -> R {
    caller.require(Role::Tester)?;
    let p = st.project();
    let row = blocking({
        let p = p.clone();
        move || p.schedule_get(id)
    })
    .await?
    .ok_or_else(|| reject(StatusCode::NOT_FOUND, "no such schedule"))?;
    let next = next_of(&row, now_ms());
    let found = blocking(move || p.schedule_set_enabled(id, b.enabled, next)).await?;
    if !found {
        return Err(reject(StatusCode::NOT_FOUND, "no such schedule"));
    }
    caller
        .audit(
            &st,
            "scan.schedule.enable",
            &format!("schedule {id}: {}", if b.enabled { "on" } else { "off" }),
        )
        .await;
    let p = st.project();
    let row = blocking(move || p.schedule_get(id)).await?;
    let row = row.ok_or_else(|| reject(StatusCode::NOT_FOUND, "no such schedule"))?;
    Ok(Json(info(&st, &row)).into_response())
}

pub async fn remove(State(st): State<AppState>, caller: Caller, Path(id): Path<i64>) -> R {
    caller.require(Role::Tester)?;
    let p = st.project();
    if !blocking(move || p.schedule_remove(id)).await? {
        return Err(reject(StatusCode::NOT_FOUND, "no such schedule"));
    }
    caller
        .audit(&st, "scan.schedule.remove", &format!("schedule {id}"))
        .await;
    Ok(StatusCode::NO_CONTENT.into_response())
}

/// Why a due schedule did not start a scan.
#[derive(Debug, PartialEq, Eq)]
pub enum Skip {
    /// Its last scan has not ended.
    Running,
    /// The request could not be read or no longer checks out.
    Unusable(String),
    /// The queue is full.
    Full,
}

/// Starts the schedule's scan now and sets the next run an interval from now.
async fn fire(st: &AppState, s: &Schedule, now: i64) -> Result<u64, Skip> {
    if crate::scan::schedule_running(st, s.id) {
        return Err(Skip::Running);
    }
    let Some(body) = open(st, s) else {
        return Err(Skip::Unusable("the schedule's request could not be read".into()));
    };
    if body.checks.iter().any(|c| bosun_active::is_intrusive(c)) {
        return Err(Skip::Unusable(
            "an intrusive check cannot run from a schedule".into(),
        ));
    }
    if crate::scan::build(&body, &crate::scan::custom_active(st).await).is_err() {
        return Err(Skip::Unusable(
            "the schedule's request no longer passes the checks".into(),
        ));
    }
    let n = body.targets.len();
    let job = match enqueue(st, body, Some(s.id)).await {
        Ok(j) => j,
        Err(r) if r.status() == StatusCode::TOO_MANY_REQUESTS => return Err(Skip::Full),
        Err(_) => return Err(Skip::Unusable("the scan could not be queued".into())),
    };
    let (p, id) = (st.project(), s.id);
    let next = next_of(s, now);
    let _ = tokio::task::spawn_blocking(move || p.schedule_ran(id, now, next)).await;
    st.audit(
        None,
        "scan.schedule.run",
        &format!("schedule {} {:?}: scan {} with {n} targets", s.id, s.name, job.id),
        None,
    )
    .await;
    Ok(job.id)
}

/// Starts every schedule that is due at `now_ms`. Returns (schedule, scan) for each that started. A schedule whose
/// request cannot be used is switched off and the reason audited, so it does not fail every 15 seconds.
pub async fn tick(st: &AppState, now_ms: i64) -> Vec<(i64, u64)> {
    let p = st.project();
    let due = match tokio::task::spawn_blocking(move || p.schedule_due(now_ms)).await {
        Ok(Ok(d)) => d,
        _ => return Vec::new(),
    };
    let mut started = Vec::new();
    for s in due {
        match fire(st, &s, now_ms).await {
            Ok(scan) => started.push((s.id, scan)),
            Err(Skip::Running | Skip::Full) => {}
            Err(Skip::Unusable(why)) => {
                let (p, id) = (st.project(), s.id);
                let _ = tokio::task::spawn_blocking(move || p.schedule_set_enabled(id, false, 0)).await;
                st.audit(
                    None,
                    "scan.schedule.disable",
                    &format!("schedule {} {:?} switched off: {why}", s.id, s.name),
                    None,
                )
                .await;
            }
        }
    }
    started
}

/// The timer: every few seconds, start what is due. Runs until the server stops.
pub fn spawn_timer(st: AppState) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut t = tokio::time::interval(TICK);
        t.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            t.tick().await;
            tick(&st, now_ms()).await;
        }
    })
}

pub async fn run_now(State(st): State<AppState>, caller: Caller, Path(id): Path<i64>) -> R {
    caller.require(Role::Tester)?;
    let p = st.project();
    let row = blocking(move || p.schedule_get(id)).await?;
    let row = row.ok_or_else(|| reject(StatusCode::NOT_FOUND, "no such schedule"))?;
    match fire(&st, &row, now_ms()).await {
        Ok(scan_id) => {
            caller
                .audit(
                    &st,
                    "scan.schedule.run_now",
                    &format!("schedule {id}: scan {scan_id}"),
                )
                .await;
            Ok(Json(Fired { scan_id }).into_response())
        }
        Err(Skip::Running) => Err(reject(StatusCode::CONFLICT, "its last scan is still running")),
        Err(Skip::Full) => Err(reject(
            StatusCode::TOO_MANY_REQUESTS,
            "too many scans are waiting or running",
        )),
        Err(Skip::Unusable(m)) => Err(reject(StatusCode::UNPROCESSABLE_ENTITY, &m)),
    }
}

pub async fn runs(State(st): State<AppState>, caller: Caller, Query(q): Query<RunsQuery>) -> R {
    caller.require(Role::Viewer)?;
    let p = st.project();
    let limit = q.limit.unwrap_or(50).clamp(1, 200);
    let rows = blocking(move || p.scan_run_list(q.schedule, limit)).await?;
    Ok(Json(RunList {
        runs: rows.iter().map(run_info).collect(),
    })
    .into_response())
}

async fn get_run(st: &AppState, id: i64) -> Result<ScanRun, Response> {
    let p = st.project();
    blocking(move || p.scan_run_get(id))
        .await?
        .ok_or_else(|| reject(StatusCode::NOT_FOUND, &format!("no run {id}")))
}

pub async fn diff_runs(State(st): State<AppState>, caller: Caller, Query(q): Query<DiffQuery>) -> R {
    caller.require(Role::Viewer)?;
    let (a, b) = (get_run(&st, q.from).await?, get_run(&st, q.to).await?);
    Ok(Json(diff(&a, &b)).into_response())
}

/// The last two runs of one schedule, compared.
pub async fn diff_schedule(State(st): State<AppState>, caller: Caller, Path(id): Path<i64>) -> R {
    caller.require(Role::Viewer)?;
    let p = st.project();
    let mut rows = blocking(move || p.scan_run_list(Some(id), 2)).await?;
    if rows.len() < 2 {
        return Err(reject(
            StatusCode::CONFLICT,
            "the schedule has fewer than two runs to compare",
        ));
    }
    let to = rows.remove(0);
    let from = rows.remove(0);
    Ok(Json(diff(&from, &to)).into_response())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(id: i64, state: &str, f: &[(&str, &str, &str)]) -> ScanRun {
        let v: Vec<RunFinding> = f
            .iter()
            .map(|(c, u, p)| RunFinding {
                check: (*c).into(),
                title: format!("{c} title"),
                severity: "high".into(),
                confidence: "firm".into(),
                url: (*u).into(),
                point: (*p).into(),
            })
            .collect();
        ScanRun {
            id,
            scan_id: id,
            schedule_id: None,
            created_ms: id,
            state: state.into(),
            findings: serde_json::to_string(&v).unwrap(),
        }
    }

    #[test]
    fn a_diff_sorts_findings_into_new_fixed_and_unchanged_and_flags_a_cut_short_run() {
        let a = run(
            1,
            "done",
            &[
                ("sqli", "http://t/a", "q"),
                ("xss", "http://t/b", "p"),
                ("xss", "http://t/b", "p"),
            ],
        );
        let b = run(
            2,
            "done",
            &[("sqli", "http://t/a", "q"), ("ssrf", "http://t/c", "u")],
        );
        let d = diff(&a, &b);
        let keys = |v: &[RunFinding]| v.iter().map(RunFinding::key).collect::<Vec<_>>();
        assert_eq!(keys(&d.new), ["ssrf|http://t/c|u"]);
        assert_eq!(keys(&d.fixed), ["xss|http://t/b|p"]);
        assert_eq!(keys(&d.unchanged), ["sqli|http://t/a|q"]);
        assert!(d.complete);
        // Another insertion point of the same check is another finding.
        let c = run(3, "stopped", &[("sqli", "http://t/a", "other")]);
        let d = diff(&b, &c);
        assert_eq!((d.new.len(), d.fixed.len(), d.unchanged.len()), (1, 2, 0));
        assert!(!d.complete);
        // A damaged record reads as no findings and does not fail.
        let mut bad = a.clone();
        bad.findings = "not json".into();
        assert_eq!(diff(&bad, &b).new.len(), 2);
    }
}
