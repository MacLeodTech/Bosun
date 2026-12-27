//! The active scanner: start, watch, pause, resume and stop (see `bosun-active`).
//!
//! A scan is a background job of this run of the server (a few are kept, finished ones are dropped oldest first).
//! Every request goes through the Repeater's engine, so the scope gate (scope, kill switch, per-host rate limit)
//! decides each one first: a target outside the scope is listed in `refused`, never contacted. Each exchange is
//! recorded as a flow with source `scanner`, and each finding becomes an issue (rule = the check id) that points at
//! the flow that proves it. Starting, pausing, resuming and stopping are audited.
//!
//! Scans queue. At most two run at once; the rest wait their turn (oldest first), up to 50 in all. Every accepted scan
//! is kept in the project file (`scan_queue`, the request sealed with the data key) until it ends, so after a
//! restart the scans that were waiting start again by themselves (audited as `scan.restore`), and a scan that was
//! running is listed as failed (it was cut off; start it again). Opening another project stops this project's
//! scans and clears the list: their requests stay in the project they belong to. Active scanning sends attack
//! probes, so starting one needs the tester role.

use std::sync::{Arc, Mutex};

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use bosun_active::{Control, Finding, Options, Report, Sink, Strength, Target};
use bosun_http::Exchange;
use bosun_model::{FlowSource, now_ms};
use bosun_proxy::ProxyEvent;
use bosun_store::Project;

use bosun_store::{Confidence, NewIssue, Role, Severity};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::AppState;
use crate::auth::Caller;
use crate::security::reject;

type R = Result<Response, Response>;

/// Scans that may run at once, and scans kept (finished ones; waiting and running ones are never dropped).
const MAX_RUNNING: usize = 2;
const MAX_KEPT: usize = 8;
pub(crate) const MAX_TARGETS: usize = 2_000;
/// The most targets built from a crawl for one scan (a request may name at most [`MAX_TARGETS`] itself).
pub(crate) const MAX_BUILT_TARGETS: usize = 50_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ScanState {
    Running,
    /// Accepted and waiting for a free slot (at most two scans run at once).
    Queued,
    /// No request starts until it is resumed.
    Paused,
    /// Every unit was run (or the request cap ended it: see `truncated`).
    Done,
    /// The stop switch, or the gate's kill switch, ended it.
    Stopped,
    Failed,
}

#[derive(Default)]
struct Inner {
    /// Left the queue: its run was spawned.
    started: bool,
    done: bool,
    stopped: bool,
    units_done: usize,
    units_total: usize,
    requests: u64,
    findings: Vec<ScanFinding>,
    error: Option<String>,
    report: Option<Report>,
    access: Option<AccessSummary>,
    discovery: Option<crate::stage::DiscoverySummary>,
    /// Targets discovery added.
    discovered: usize,
    last_event: Option<std::time::Instant>,
}

pub(crate) struct Job {
    pub(crate) id: u64,
    /// The project whose queue holds this scan's row.
    project: Arc<Project>,
    /// The request, until the scan starts.
    spec: Mutex<Option<ScanStartBody>>,
    targets: usize,
    created_ms: i64,
    /// The schedule that started it (WP-84), if any.
    schedule: Option<i64>,
    /// The sites it tests (scheme, host, port) and since when their passive findings are this scan's.
    origins: Vec<Origin>,
    since_ms: i64,
    ctl: Control,
    inner: Mutex<Inner>,
}

type Origin = (String, String, u16);

fn origins(targets: &[ScanTarget]) -> Vec<Origin> {
    let mut out: Vec<Origin> = targets
        .iter()
        .filter_map(|t| bosun_crawl::parse_url(&t.url))
        .map(|u| (u.scheme.as_str().to_string(), bare(&u.host), u.port))
        .collect();
    out.sort();
    out.dedup();
    out
}

fn bare(host: &str) -> String {
    host.trim_start_matches('[')
        .trim_end_matches(']')
        .to_ascii_lowercase()
}

fn sure(c: Confidence) -> u8 {
    match c {
        Confidence::Tentative => 0,
        Confidence::Firm => 1,
        Confidence::Certain => 2,
    }
}

/// What the passive scanner reported on the sites scan `id` tests (404 when there is no such scan), at least as sure
/// as `min`. Blocks on the project.
pub(crate) fn passive_issues(
    st: &AppState,
    id: u64,
    min: Option<&str>,
) -> Result<Vec<bosun_store::Issue>, Response> {
    let job = find(st, id)?;
    let min = min.and_then(Confidence::parse).map_or(0, sure);
    let filter = bosun_store::IssueFilter {
        limit: Some(5000),
        ..Default::default()
    };
    let issues = st
        .project()
        .issues(&filter)
        .map_err(|_| reject(StatusCode::INTERNAL_SERVER_ERROR, "could not read the issues"))?;
    Ok(issues
        .into_iter()
        .filter(|i| !i.rule.starts_with("active-") && i.status != bosun_store::IssueStatus::FalsePositive)
        .filter(|i| i.last_seen_ms >= job.since_ms && sure(i.confidence) >= min)
        .filter(|i| job.origins.contains(&(i.scheme.clone(), bare(&i.host), i.port)))
        .collect())
}

#[derive(Debug, Deserialize)]
pub struct PassiveQuery {
    min_confidence: Option<String>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct PassiveFindings {
    pub issues: Vec<bosun_store::Issue>,
    /// Flows the passive scanner has not read yet: ask again until this is 0.
    pub pending: i64,
}

pub async fn passive(
    State(st): State<AppState>,
    caller: Caller,
    Path(id): Path<u64>,
    Query(q): Query<PassiveQuery>,
) -> R {
    caller.require(Role::Viewer)?;
    let p = st.project();
    let pending = p
        .scan_backlog()
        .map_err(|_| reject(StatusCode::INTERNAL_SERVER_ERROR, "could not read the backlog"))?;
    // The backlog is read first: what it still counted may be missing from the list, never the other way round.
    let issues = tokio::task::spawn_blocking(move || passive_issues(&st, id, q.min_confidence.as_deref()))
        .await
        .map_err(|_| reject(StatusCode::INTERNAL_SERVER_ERROR, "could not read the issues"))??;
    Ok(Json(PassiveFindings { issues, pending }).into_response())
}

/// The scans of this run of the server.
#[derive(Default)]
pub struct Scans {
    jobs: Mutex<Vec<Arc<Job>>>,
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn state_of(j: &Job) -> ScanState {
    let g = lock(&j.inner);
    if !g.done {
        return if !g.started {
            ScanState::Queued
        } else if j.ctl.is_paused() {
            ScanState::Paused
        } else {
            ScanState::Running
        };
    }
    if g.error.is_some() {
        ScanState::Failed
    } else if g.stopped {
        ScanState::Stopped
    } else {
        ScanState::Done
    }
}

fn live(j: &Job) -> bool {
    !lock(&j.inner).done
}

/// Started and not ended: it holds one of the running slots.
fn active(j: &Job) -> bool {
    let g = lock(&j.inner);
    g.started && !g.done
}

fn purpose(id: u64) -> String {
    format!("scan-queue:{id}")
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ScanTarget {
    /// Absolute `http` or `https` URL; its query values are insertion points.
    pub url: String,
    /// Default `GET`.
    #[serde(default)]
    pub method: Option<String>,
    /// Each `Name: value`. A `Cookie` header makes its cookies insertion points.
    #[serde(default)]
    pub headers: Vec<String>,
    #[serde(default)]
    pub body: Option<String>,
    /// `application/x-www-form-urlencoded` (default with a body) or `application/json`: their values are
    /// insertion points.
    #[serde(default)]
    pub content_type: Option<String>,
    /// What the form this request came from says each field is (`text`, `hidden`, `submit`, `checkbox`, `radio`,
    /// `select`...), by field name. Buttons and anti-forgery tokens get no injection check, and a field that is one
    /// of a fixed set gets no XPath or LDAP comparison. Leave it out for a request that did not come from a form.
    #[serde(default)]
    pub fields: std::collections::BTreeMap<String, String>,
}

impl ScanTarget {
    /// The target as the engine takes it; an error when a header is not `Name: value`.
    pub(crate) fn to_target(&self) -> Result<Target, Box<Response>> {
        Ok(Target {
            method: self.method.clone(),
            url: self.url.clone(),
            headers: self
                .headers
                .iter()
                .map(|h| header_pair(h).map_err(Box::new))
                .collect::<Result<_, _>>()?,
            body: self.body.clone(),
            content_type: self.content_type.clone(),
            fields: self.fields.clone(),
        })
    }
}

/// A page that shows whether the session is alive.
#[derive(Debug, Clone, Deserialize, Serialize, ToSchema)]
pub struct SessionPollSpec {
    pub url: String,
    /// The least seconds between two polls. Default 15.
    #[serde(default)]
    pub every_secs: Option<u64>,
}

#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct ScanStartBody {
    /// The target is a test system whose data may be changed (default false): with no checks named, the checks that
    /// save data run too, and with `from_crawl` the POST forms are included.
    #[serde(default)]
    pub test_system: bool,
    /// Set by the server: when the traffic this scan's targets came from began, so that what the passive scanner saw
    /// then counts as the scan's. Whatever a client sends is replaced.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(ignore)]
    pub since_ms: Option<i64>,
    /// The requests to test (1 to 2000). Give exactly one of `targets`, `from_crawl` and `from_flows`.
    #[serde(default)]
    pub targets: Vec<ScanTarget>,
    /// Test what a finished crawl found: its pages, forms and script requests.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from_crawl: Option<u64>,
    /// Test these requests from the history (at most 2000), with the headers and bodies they were sent with.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub from_flows: Vec<i64>,
    /// With `from_crawl`: also send POST forms and script requests with a body. They can change data. Default false.
    #[serde(default)]
    pub post_forms: bool,
    /// With `from_crawl`: test a few pages of each shape (`/product/{id}`), not every one. Default true.
    #[serde(default)]
    pub group: Option<bool>,
    /// With `from_crawl` and grouping: how many pages of each shape to test. Default 3.
    #[serde(default)]
    pub samples_per_shape: Option<usize>,
    /// Check ids (see scan_checks); empty runs the default checks; a destructive check (it saves data in the target), the opt-in prototype pollution and the intrusive SQL injection fingerprint run only when named.
    #[serde(default)]
    pub checks: Vec<String>,
    /// `low`, `medium` (default) or `high`: more insertion points and probes.
    #[serde(default)]
    pub strength: Option<String>,
    /// Units of work in flight at once (1 to 32, default 4).
    #[serde(default)]
    pub concurrency: Option<u32>,
    /// The least time between two request starts in one unit, milliseconds (at most 60000).
    #[serde(default)]
    pub delay_ms: Option<u64>,
    /// The most requests the scan may send. Omitted or 0 means no limit.
    #[serde(default)]
    pub max_requests: Option<u64>,
    /// Stay under a site's rate limit: `5/s`, `100/min`, `30/10s`. Each request waits for its slot, and a `429` (or
    /// rate-limit headers) slows the scan further. Omitted: no pace beyond the gate's own limit.
    #[serde(default)]
    pub rate: Option<String>,
    /// Leave out the points of a target that has answered everything alike (all 404, all 403) or that rejects the
    /// probes while serving the plain request (a WAF), keeping a spot check; each skip is listed in the result.
    /// Default true.
    #[serde(default)]
    pub prune: Option<bool>,
    /// What an answer looks like when the session your `headers` carry has ended (a status, a redirect to the login
    /// page, a phrase in the body). Such answers are never judged: their units are run again at the end and listed
    /// as unverified, and the scan stops when they keep coming. Not needed with `session`, which brings its own.
    #[serde(default)]
    pub logged_out: Option<crate::sessionspec::ExpirySpec>,
    /// A page to ask now and then, with the scan's credentials, to see whether the session is still alive; its answer
    /// is judged by `logged_out` or the session's own expiry rule. Needs one of them.
    #[serde(default)]
    pub session_poll: Option<SessionPollSpec>,
    /// Put a fresh anti-CSRF token into form posts that carry one (read from the page the form is on). Default true.
    #[serde(default)]
    pub csrf: Option<bool>,
    /// Report only findings at least this sure: `tentative` (everything), `firm` or `certain`. The rest are counted.
    #[serde(default)]
    pub min_confidence: Option<String>,
    /// The most findings one check may report (0, the default, sets no limit). The rest are counted by check.
    #[serde(default)]
    pub max_per_check: Option<usize>,
    /// Run a check that found something once more before reporting it, and drop the finding if the second run does
    /// not find it again (findings a callback or fingerprint proved are not run again). Default true.
    #[serde(default)]
    pub reverify: Option<bool>,
    /// Extra headers for every request, each `Name: value`.
    #[serde(default)]
    pub headers: Vec<String>,
    #[serde(default)]
    pub verify_tls: bool,
    /// Sign in before the scan and again whenever the session ends (vault entries may fill the login).
    #[serde(default)]
    pub session: Option<crate::sessionspec::SessionSpec>,
    /// The name of a saved login macro (see `/login-macros`) to use as `session`. Not together with `session`.
    #[serde(default)]
    pub session_macro: Option<String>,
    /// An out-of-band (OAST) server: turns on the blind SSRF check.
    #[serde(default)]
    pub oast: Option<OastSpec>,
    /// Test access control too: replay what only this scan's login was shown without a login and, given a second
    /// account, as that account. Needs `from_crawl` and this scan's credentials (`headers` or a login).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access: Option<AccessSpec>,
    /// Look for unlinked files and pages in the directories of the targets first, and test what is found. Default:
    /// on for a test system.
    #[serde(default)]
    pub discover: Option<bool>,
    /// Set by the server from `access` when the scan starts. Whatever a client sends is replaced.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(ignore)]
    pub access_plan: Option<crate::access::Candidates>,
    /// The targets (`host:port`) the user confirms for `active-sqli-fingerprint`, the intrusive SQL injection
    /// fingerprint (WP-83). The check is off unless named in `checks`, needs at least one, and never probes a target
    /// that is not listed. It only proves the injection and reads the DBMS, version, database name and user.
    #[serde(default)]
    pub confirm_fingerprint: Vec<String>,
}

/// The other identities of an access-control test (see [`ScanStartBody::access`]).
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct AccessSpec {
    /// A finished crawl of the same start made with no credentials.
    pub visitor_crawl: u64,
    /// A finished crawl made with the second account: what it was shown is not reported as another user's.
    #[serde(default)]
    pub other_crawl: Option<u64>,
    /// The second account's headers, each `Name: value`.
    #[serde(default)]
    pub other_headers: Vec<String>,
    /// Or its login, instead of headers.
    #[serde(default)]
    pub other_session: Option<crate::sessionspec::SessionSpec>,
    /// Or the name of a saved login macro.
    #[serde(default)]
    pub other_session_macro: Option<String>,
    /// Text that belongs to this scan's account (its user name or e-mail address). A finding whose answer holds it
    /// is `firm`, and an answer without it is not another's data at all.
    #[serde(default)]
    pub owner_marker: Option<String>,
}

/// What an access-control test compared.
#[derive(Debug, Clone, Default, Serialize, ToSchema)]
pub struct AccessSummary {
    /// Requests replayed with no credentials.
    pub without_login: usize,
    /// Of those, requests also replayed as the second account.
    pub as_second_account: usize,
    /// Requests these checks sent; they are in the scan's total and count against its limit.
    pub requests: u64,
    /// Answers not reported because the same page answers for something made up.
    pub generic: usize,
    /// What could not be tested, and why.
    pub warnings: Vec<String>,
}

/// Out-of-band checks use the project's one OAST session (see `/oast`), shared with Repeater and Intruder. Giving
/// `api_url` and `vault_key` sets the project's OAST server first (as `PUT /oast` does); leave both out to use the
/// one already set. The server's API address must be in scope.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct OastSpec {
    /// The server's API address, `http://host:port` or `https://host`.
    #[serde(default)]
    pub api_url: Option<String>,
    /// The vault entry (kind `oast_key`) holding the API key.
    #[serde(default)]
    pub vault_key: Option<i64>,
    /// How long to wait for callbacks after the last probe, seconds (1 to 300, default 20).
    #[serde(default)]
    pub wait_secs: Option<u32>,
}

fn header_pair(h: &str) -> Result<(String, String), Response> {
    let (k, v) = h
        .split_once(':')
        .ok_or_else(|| reject(StatusCode::BAD_REQUEST, "a header is `Name: value`"))?;
    Ok((k.trim().to_string(), v.trim().to_string()))
}

/// The most YAML checks one scan runs.
const MAX_CUSTOM: usize = 64;

/// The project's enabled active checks written in the YAML check language (WP-54), compiled. A stored check that
/// no longer compiles is skipped.
pub(crate) async fn custom_active(st: &AppState) -> Vec<Arc<bosun_checks::Compiled>> {
    let p = st.project();
    tokio::task::spawn_blocking(move || p.checks_enabled())
        .await
        .ok()
        .and_then(Result::ok)
        .unwrap_or_default()
        .iter()
        .filter_map(|(_, yaml)| bosun_checks::lang::parse(yaml).ok())
        .filter(|c| !c.is_passive())
        .take(MAX_CUSTOM)
        .map(Arc::new)
        .collect()
}

/// [`build`] knowing the project's YAML active checks, which `checks` may name.
pub(crate) fn build(
    b: &ScanStartBody,
    custom: &[Arc<bosun_checks::Compiled>],
) -> Result<(Options, Vec<Target>), Response> {
    let bad = |m: &str| reject(StatusCode::BAD_REQUEST, m);
    if b.targets.is_empty() || b.targets.len() > MAX_BUILT_TARGETS {
        return Err(bad("give 1 to 50000 targets"));
    }
    let strength = match b.strength.as_deref() {
        None | Some("medium") => Strength::Medium,
        Some("low") => Strength::Low,
        Some("high") => Strength::High,
        Some(_) => return Err(bad("strength is low, medium or high")),
    };
    let d = Options::default();
    let o = Options {
        checks: b.checks.clone(),
        strength,
        concurrency: b.concurrency.unwrap_or(d.concurrency),
        delay_ms: b.delay_ms.unwrap_or(0).min(60_000),
        pace: b
            .rate
            .as_deref()
            .map(bosun_http::Pace::parse)
            .transpose()
            .map_err(|e| bad(&e))?,
        max_requests: b.max_requests.unwrap_or(d.max_requests),
        prune: b.prune.unwrap_or(d.prune),
        session_poll: b.session_poll.as_ref().map(|p| bosun_active::SessionPoll {
            url: p.url.clone(),
            every_secs: p.every_secs.unwrap_or(15),
        }),
        csrf: b.csrf.unwrap_or(d.csrf),
        min_confidence: match b.min_confidence.as_deref() {
            None | Some("tentative") => None,
            Some("firm") => Some(bosun_active::Confidence::Firm),
            Some("certain") => Some(bosun_active::Confidence::Certain),
            Some(_) => return Err(bad("min_confidence is tentative, firm or certain")),
        },
        max_per_check: b.max_per_check.unwrap_or(d.max_per_check),
        reverify: b.reverify.unwrap_or(d.reverify),
        logged_out: b.logged_out.as_ref().map(|e| bosun_auth::Expiry {
            statuses: e.statuses.clone(),
            redirect_contains: e.redirect_contains.clone(),
            body_contains: e.body_contains.clone(),
            logged_in_contains: e.logged_in_contains.clone(),
        }),
        headers: b
            .headers
            .iter()
            .map(|h| header_pair(h))
            .collect::<Result<_, _>>()?,
        verify_tls: b.verify_tls,
        test_system: b.test_system,
        custom: custom.to_vec(),
        fingerprint_confirmed: b
            .confirm_fingerprint
            .iter()
            .map(|t| t.trim().to_ascii_lowercase())
            .collect(),
        ..d
    };
    // The OAST session is connected when the scan starts; here it only has to be asked for.
    let mut checked = o.clone();
    if let Some(s) = &b.oast {
        match (&s.api_url, s.vault_key) {
            (Some(u), Some(_)) if u.starts_with("http://") || u.starts_with("https://") => {}
            (Some(_), Some(_)) => return Err(bad("oast.api_url must start with http:// or https://")),
            (None, None) => {}
            _ => return Err(bad("give oast.api_url and oast.vault_key together, or neither")),
        }
        if s.wait_secs.is_some_and(|w| !(1..=300).contains(&w)) {
            return Err(bad("oast.wait_secs is 1 to 300"));
        }
        checked.checks.retain(|c| {
            !bosun_active::is_oast_check(c) && !custom.iter().any(|k| k.check.id == *c && k.uses_oast())
        });
    }
    checked.validate().map_err(|e| bad(&e.to_string()))?;
    let mut targets = Vec::new();
    for t in &b.targets {
        targets.push(t.to_target().map_err(|r| *r)?);
    }
    // Every target must parse now, so a typo is a 400 and not a failed scan.
    for t in &targets {
        bosun_active::Req::from_target(t, &o.headers).map_err(|e| bad(&e.to_string()))?;
    }
    Ok((o, targets))
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ScanFinding {
    pub check: String,
    pub title: String,
    pub severity: String,
    pub confidence: String,
    pub url: String,
    pub point: String,
    pub payload: String,
    pub detail: String,
    /// The flow that proves it; the issue list shows the finding too.
    pub flow_id: i64,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ScanInfo {
    pub id: u64,
    pub state: ScanState,
    pub targets: usize,
    pub created_ms: i64,
    /// Units of work (a target and one insertion point) finished, and planned.
    pub units_done: usize,
    pub units_total: usize,
    pub requests: u64,
    pub findings: usize,
    pub error: Option<String>,
    /// What the targets were built from. Only in the reply that starts a `from_crawl` or `from_flows` scan.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<crate::targets::SourceSummary>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ScanList {
    pub scans: Vec<ScanInfo>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ScanDetail {
    #[serde(flatten)]
    pub info: ScanInfo,
    pub results: Vec<ScanFinding>,
    /// What the access checks compared and could not; absent when the scan did not ask for them.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub access: Option<AccessSummary>,
    /// What discovery did, when the scan ran it.
    pub discovery: Option<crate::stage::DiscoverySummary>,
    /// Targets the gate refused (outside the scope). Never contacted. Filled when the scan has ended.
    pub refused: Vec<String>,
    /// The request cap ended the scan with work left.
    pub truncated: bool,
    /// Polling the OAST server failed, so callbacks may have been missed (the findings so far stand).
    #[serde(default)]
    pub oast_error: Option<String>,
    /// Responses by status code (`"200": 1234`), so a run can show rate limiting or overload.
    pub statuses: std::collections::BTreeMap<u16, u64>,
    /// Requests that got no response (connect failure, reset or timeout).
    pub no_answer: u64,
    /// Responses that carried a `Retry-After` header.
    pub retry_after: u64,
    /// Requests sent again because the host throttled the first try (a throttled answer never reaches a check).
    pub retries: u64,
    /// Requests still throttled after every try; they gave no answer.
    pub gave_up: u64,
    /// Times the scan cut the requests it keeps in flight to a host, and the lowest it went (0: never).
    pub backoffs: u64,
    pub lowest_concurrency: usize,
    /// Units that were throttled and run again at the end.
    pub retried_units: usize,
    /// Units still not verified after that: what they found rests on throttled answers. The first 100 as `url [point]`.
    pub unverified_units: usize,
    pub unverified: Vec<String>,
    /// Targets whose points were left out because they could not answer, and why.
    pub skipped: Vec<ScanSkipped>,
    /// Points whose value never changed the answer, so the boolean SQL injection, XPath and LDAP checks left them out.
    pub inert_points: u64,
    /// Points that had shown no reaction and got a shorter set of tests.
    pub quiet_points: u64,
    /// Fields that were a button's label or an anti-forgery token, per their form: no injection check was sent.
    pub fixed_points: u64,
    /// Fields that were one of a fixed set (checkbox, radio, select): the XPath and LDAP comparisons left them out.
    pub choice_points: u64,
    /// Answers that meant the session had ended; they reached no check and their units were run again.
    pub session_lost: u64,
    /// Fresh anti-CSRF tokens put into form posts.
    pub csrf_refreshes: u64,
    /// Requests to the session poll page.
    pub session_polls: u64,
    /// The page that showed, at the end, that the scan's own cookie or token had stopped working (see
    /// `logged_out`): what was tested after that was tested signed out.
    pub session_ended: Option<String>,
    /// Pages visited again after a sign-in, for the posts that came from them.
    pub state_restores: u64,
    /// Findings dropped because a second run of their check did not find them again, as `check url [point]`.
    pub not_reproduced: Vec<String>,
    /// Findings left out because their check had reported the most it may (`max_per_check`), by check.
    pub capped: std::collections::BTreeMap<String, u64>,
    /// Findings left out because they were less sure than `min_confidence`.
    pub below_threshold: u64,
    /// Requests sent, by check.
    pub by_check: std::collections::BTreeMap<String, u64>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ScanSkipped {
    pub url: String,
    pub reason: String,
    /// Points not tested.
    pub units: usize,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ScanCheck {
    pub id: String,
    pub description: String,
    /// Saves data in the target application: off unless named in `checks`.
    pub destructive: bool,
    /// Off unless named in `checks` (destructive checks, prototype pollution and the intrusive checks).
    pub opt_in: bool,
    /// Intrusive: needs each target confirmed in `confirm_fingerprint` (the SQL injection fingerprint).
    pub intrusive: bool,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ScanChecks {
    pub checks: Vec<ScanCheck>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ScanControlReply {
    /// False when the scan was not running (or, for resume, not paused).
    pub changed: bool,
}

fn info(j: &Job) -> ScanInfo {
    let state = state_of(j);
    let g = lock(&j.inner);
    ScanInfo {
        id: j.id,
        state,
        targets: j.targets + g.discovered,
        created_ms: j.created_ms,
        units_done: g.units_done,
        units_total: g.units_total,
        requests: g.requests,
        findings: g.findings.len(),
        error: g.error.clone(),
        source: None,
    }
}

fn detail(j: &Job) -> ScanDetail {
    let info = info(j);
    let g = lock(&j.inner);
    let r = g.report.clone().unwrap_or_default();
    ScanDetail {
        info,
        results: g.findings.clone(),
        refused: r.refused,
        truncated: r.truncated,
        oast_error: r.oast_error,
        statuses: r.answers.by_status,
        no_answer: r.answers.no_answer,
        retry_after: r.answers.retry_after,
        retries: r.answers.retries,
        gave_up: r.answers.gave_up,
        backoffs: r.answers.backoffs,
        lowest_concurrency: r.answers.lowest_concurrency,
        retried_units: r.retried_units,
        unverified_units: r.unverified_units,
        unverified: r.unverified,
        skipped: r
            .skipped
            .into_iter()
            .map(|k| ScanSkipped {
                url: k.url,
                reason: k.reason,
                units: k.units,
            })
            .collect(),
        inert_points: r.answers.inert_points,
        quiet_points: r.answers.quiet_points,
        fixed_points: r.answers.fixed_points,
        choice_points: r.answers.choice_points,
        session_lost: r.answers.session_lost,
        csrf_refreshes: r.answers.csrf_refreshes,
        session_polls: r.answers.session_polls,
        session_ended: r.session_ended,
        state_restores: r.answers.state_restores,
        not_reproduced: r.not_reproduced,
        capped: r.capped,
        below_threshold: r.below_threshold,
        by_check: r.answers.by_check,
        access: g.access.clone(),
        discovery: g.discovery.clone(),
    }
}

fn shown(f: &Finding) -> ScanFinding {
    let word = |v: &serde_json::Value| v.as_str().unwrap_or("").to_string();
    let sev = serde_json::to_value(f.severity).unwrap_or_default();
    let conf = serde_json::to_value(f.confidence).unwrap_or_default();
    ScanFinding {
        check: f.check.clone(),
        title: f.title.clone(),
        severity: word(&sev),
        confidence: word(&conf),
        url: f.url.clone(),
        point: f.point.clone(),
        payload: f.payload.clone(),
        detail: f.detail.clone(),
        flow_id: f.flow_id,
    }
}

/// A scan this schedule started is still waiting or running.
pub(crate) fn schedule_running(st: &AppState, schedule: i64) -> bool {
    lock(&st.inner.scans.jobs)
        .iter()
        .any(|j| j.schedule == Some(schedule) && live(j))
}

/// What makes two findings one issue.
fn fingerprint(check: &str, url: &str, point: &str) -> String {
    format!("{check}|{url}|{point}")
}

/// The fingerprints of the issues scan `id` found (404 when there is no such scan).
pub(crate) fn fingerprints(st: &AppState, id: u64) -> Result<Vec<String>, Response> {
    let job = find(st, id)?;
    let g = lock(&job.inner);
    Ok(g.findings
        .iter()
        .map(|f| fingerprint(&f.check, &f.url, &f.point))
        .collect())
}

fn issue_of(f: &Finding) -> Option<NewIssue> {
    let u = bosun_crawl::parse_url(&f.url)?;
    let path = u.path.split('?').next().unwrap_or("/").to_string();
    let sev = match f.severity {
        bosun_active::Severity::Info => Severity::Info,
        bosun_active::Severity::Low => Severity::Low,
        bosun_active::Severity::Medium => Severity::Medium,
        bosun_active::Severity::High => Severity::High,
    };
    let conf = match f.confidence {
        bosun_active::Confidence::Tentative => Confidence::Tentative,
        bosun_active::Confidence::Firm => Confidence::Firm,
        bosun_active::Confidence::Certain => Confidence::Certain,
    };
    Some(NewIssue {
        rule: f.check.clone(),
        title: format!("{} ({})", f.title, f.point),
        severity: sev,
        confidence: conf,
        flow_id: f.flow_id,
        scheme: u.scheme.as_str().to_string(),
        host: u.host,
        port: u.port,
        path: path.clone(),
        detail: format!("{}\nPayload: {}", f.detail, f.payload),
        evidence: Vec::new(),
        remediation: f.remediation.clone(),
        cwe: f.cwe.clone(),
        owasp: Vec::new(),
        fingerprint: fingerprint(&f.check, &f.url, &f.point),
        time_ms: now_ms(),
    })
}

/// Records every exchange as a flow and keeps the findings and counts for the status.
struct ApiSink {
    st: AppState,
    job: Arc<Job>,
}

impl Sink for ApiSink {
    fn exchange(&self, ex: &Exchange) -> i64 {
        let id = self.st.project().next_flow_id();
        self.st
            .inner
            .proxy
            .record(ex.to_new_flow(id, FlowSource::Scanner));
        id
    }

    fn finding(&self, f: &Finding) {
        lock(&self.job.inner).findings.push(shown(f));
    }

    fn progress(&self, done: usize, total: usize, requests: u64) {
        let ev = {
            let mut g = lock(&self.job.inner);
            g.units_done = done;
            g.units_total = total;
            g.requests = requests;
            // At most four events a second (the last unit always goes out).
            let quiet = g
                .last_event
                .is_some_and(|t| t.elapsed() < std::time::Duration::from_millis(250));
            if quiet && done < total {
                return;
            }
            g.last_event = Some(std::time::Instant::now());
            ProxyEvent::ScanProgress {
                id: self.job.id,
                units_done: done as u64,
                units_total: total as u64,
                requests,
                findings: g.findings.len() as u64,
            }
        };
        self.st.inner.events.send(ev);
    }
}

/// The text of an error response, for the failure a queued scan reports.
async fn why(r: Response) -> String {
    let bytes = axum::body::to_bytes(r.into_body(), 4096)
        .await
        .unwrap_or_default();
    serde_json::from_slice::<serde_json::Value>(&bytes)
        .ok()
        .and_then(|v| v["error"].as_str().map(str::to_string))
        .unwrap_or_else(|| "the scan could not be prepared".into())
}

async fn remove_row(job: &Arc<Job>) {
    let (p, id) = (job.project.clone(), job.id as i64);
    let _ = tokio::task::spawn_blocking(move || p.scan_queue_remove(id)).await;
}

/// Ends a scan that never ran (stopped while waiting, or its request could not be prepared).
async fn end_unrun(st: &AppState, job: &Arc<Job>, stopped: bool, error: Option<String>) {
    remove_row(job).await;
    let ev = {
        let mut g = lock(&job.inner);
        g.done = true;
        g.stopped = stopped;
        g.error = error;
        done_event(job.id, &g)
    };
    st.inner.events.send(ev);
}

fn done_event(id: u64, g: &Inner) -> ProxyEvent {
    ProxyEvent::ScanDone {
        id,
        state: match (&g.error, g.stopped) {
            (Some(_), _) => "failed",
            (None, true) => "stopped",
            (None, false) => "done",
        }
        .into(),
        requests: g.requests,
        findings: g.findings.len() as u64,
        error: g.error.clone(),
    }
}

/// The DBMS a technology points to, for the fingerprint check's probe order (a hint only: the check still tries the
/// others). Products are the names `bosun_checks::components` reads from banners, cookies and generator tags.
pub(crate) fn dbms_for_product(product: &str) -> Option<&'static str> {
    match product {
        "iis" | "asp.net" | "asp.net-mvc" | "asp" => Some("mssql"),
        "php" | "wordpress" | "laravel" | "codeigniter" | "drupal" | "joomla" | "phpmyadmin" => Some("mysql"),
        "django" | "rails" => Some("postgres"),
        _ => None,
    }
}

/// How many recorded flows of a target are read for its technology.
const HINT_FLOWS: u32 = 20;

/// For each confirmed target, the DBMS its recorded responses point to (WP-82's technology fingerprint, read from the
/// project's history; nothing is sent). The most frequent hint wins, ties go to the first seen.
async fn dbms_hints(st: &AppState, confirmed: &[String]) -> Vec<(String, String)> {
    let p = st.project();
    let confirmed = confirmed.to_vec();
    tokio::task::spawn_blocking(move || {
        let mut out = Vec::new();
        for t in &confirmed {
            let Some((host, port)) = t.rsplit_once(':') else {
                continue;
            };
            let Ok(port) = port.parse::<u16>() else { continue };
            let filter = bosun_store::FlowFilter {
                host: Some(host.to_string()),
                limit: Some(HINT_FLOWS * 4),
                ..Default::default()
            };
            let Ok(flows) = p.list_flows(&filter) else {
                continue;
            };
            let mut votes: Vec<(&'static str, u32)> = Vec::new();
            for f in flows
                .iter()
                .filter(|f| f.port == port && f.host.eq_ignore_ascii_case(host))
                .take(HINT_FLOWS as usize)
            {
                let Ok(Some(d)) = p.get_flow(f.id) else { continue };
                for c in bosun_checks::components::fingerprint(&d) {
                    if let Some(h) = dbms_for_product(&c.product) {
                        match votes.iter_mut().find(|(n, _)| *n == h) {
                            Some(v) => v.1 += 1,
                            None => votes.push((h, 1)),
                        }
                    }
                }
            }
            let mut best: Option<(&str, u32)> = None;
            for (n, c) in votes {
                if best.is_none_or(|(_, b)| c > b) {
                    best = Some((n, c));
                }
            }
            if let Some((n, _)) = best {
                out.push((t.clone(), n.to_string()));
            }
        }
        out
    })
    .await
    .unwrap_or_default()
}

struct Prepared {
    opts: Options,
    targets: Vec<Target>,
    session: Option<Arc<bosun_auth::Session>>,
    access: Option<Access>,
    discover: bool,
}

/// What the access checks replay, and as whom besides the scan's own login.
struct Access {
    plan: crate::access::Candidates,
    other_headers: Vec<(String, String)>,
    other_session: Option<Arc<bosun_auth::Session>>,
    marker: Option<String>,
}

async fn access_of(st: &AppState, b: &ScanStartBody) -> Result<Option<Access>, String> {
    let (Some(spec), Some(plan)) = (&b.access, &b.access_plan) else {
        return Ok(None);
    };
    let login = match crate::sessionspec::resolve(st, &spec.other_session, &spec.other_session_macro).await {
        Ok(s) => s,
        Err(r) => return Err(why(r).await),
    };
    let other_session = match &login {
        Some(s) => match crate::sessionspec::build(st, s).await {
            Ok(s) => Some(s),
            Err(r) => return Err(why(r).await),
        },
        None => None,
    };
    let mut other_headers = Vec::new();
    for h in &spec.other_headers {
        match header_pair(h) {
            Ok(p) => other_headers.push(p),
            Err(r) => return Err(why(r).await),
        }
    }
    Ok(Some(Access {
        plan: plan.clone(),
        other_headers,
        other_session,
        marker: spec.owner_marker.clone(),
    }))
}

/// The user name a login request sends, when it is written in its body (a form or a JSON object).
fn user_name(login: &crate::sessionspec::SessionSpec) -> Option<String> {
    let body = login.login.body.as_deref()?;
    let fields: Vec<(String, String)> = match serde_json::from_str::<serde_json::Value>(body) {
        Ok(serde_json::Value::Object(o)) => o
            .into_iter()
            .filter_map(|(k, v)| Some((k, v.as_str()?.to_string())))
            .collect(),
        _ => url::form_urlencoded::parse(body.as_bytes())
            .into_owned()
            .collect(),
    };
    let (user, _) = bosun_active::login_fields(&fields)?;
    fields
        .into_iter()
        .find(|(k, v)| *k == user && !v.is_empty() && !v.contains("{{"))
        .map(|(_, v)| v)
}

/// The scan's own user name, and the second account's when the lockout check may try it: only when it is known to be
/// another account than the scan's own.
async fn login_users(st: &AppState, b: &ScanStartBody) -> (Option<String>, Option<String>) {
    let own_login = crate::sessionspec::resolve(st, &b.session, &b.session_macro).await;
    let own = own_login
        .as_ref()
        .ok()
        .and_then(|s| s.as_ref().and_then(user_name));
    // A login given as headers names nobody.
    let by_header = b.headers.iter().any(|h| {
        let name = h.split(':').next().unwrap_or("").trim().to_ascii_lowercase();
        name == "cookie" || name == "authorization"
    });
    let signed_in = !matches!(own_login, Ok(None)) || by_header;
    let Some(spec) = b.access.as_ref() else {
        return (own, None);
    };
    let other = crate::sessionspec::resolve(st, &spec.other_session, &spec.other_session_macro)
        .await
        .ok()
        .flatten()
        .as_ref()
        .and_then(user_name);
    let other = other.filter(|other| match &own {
        Some(own) => !own.eq_ignore_ascii_case(other),
        None => !signed_in,
    });
    (own, other)
}

async fn prepare(st: &AppState, b: &ScanStartBody) -> Result<Prepared, String> {
    let custom = custom_active(st).await;
    let (opts, targets) = match build(b, &custom) {
        Ok(x) => x,
        Err(r) => return Err(why(r).await),
    };
    let spec = match crate::sessionspec::resolve(st, &b.session, &b.session_macro).await {
        Ok(s) => s,
        Err(r) => return Err(why(r).await),
    };
    let session = match &spec {
        Some(s) => match crate::sessionspec::build(st, s).await {
            Ok(s) => Some(s),
            Err(r) => return Err(why(r).await),
        },
        None => None,
    };
    let mut opts = opts;
    if opts.checks.iter().any(|c| bosun_active::is_intrusive(c)) {
        opts.dbms_hints = dbms_hints(st, &opts.fingerprint_confirmed).await;
    }
    if let Some(spec) = &b.oast {
        let view = crate::oast::view(st, "scan")
            .await
            .map_err(|e| format!("the OAST server: {}", e.message()))?;
        let wait = spec.wait_secs.map_or_else(
            || crate::oast::wait_of(st),
            |w| std::time::Duration::from_secs(u64::from(w)),
        );
        opts.oast = Some(bosun_active::OastOptions { client: view, wait });
    }
    (opts.own_user, opts.lockout_user) = login_users(st, b).await;
    Ok(Prepared {
        opts,
        targets,
        session,
        access: access_of(st, b).await?,
        discover: b.discover.unwrap_or(b.test_system),
    })
}

/// Starts the waiting scans, oldest first, while a running slot is free.
pub(crate) fn pump(st: &AppState) {
    loop {
        let next = {
            let jobs = lock(&st.inner.scans.jobs);
            if jobs.iter().filter(|j| active(j)).count() >= MAX_RUNNING {
                return;
            }
            let Some(j) = jobs.iter().find(|j| {
                let g = lock(&j.inner);
                !g.started && !g.done
            }) else {
                return;
            };
            lock(&j.inner).started = true;
            j.clone()
        };
        tokio::spawn(launch(st.clone(), next));
    }
}

async fn launch(st: AppState, job: Arc<Job>) {
    let spec = lock(&job.spec).take();
    let prepared = match &spec {
        Some(b) => prepare(&st, b).await,
        None => Err("the scan's request is missing".into()),
    };
    match prepared {
        Ok(prepared) => {
            let (p, id) = (job.project.clone(), job.id as i64);
            let _ = tokio::task::spawn_blocking(move || p.scan_queue_mark_running(id)).await;
            st.inner.events.send(ProxyEvent::ScanProgress {
                id: job.id,
                units_done: 0,
                units_total: 0,
                requests: 0,
                findings: 0,
            });
            run(st, job, prepared).await;
        }
        Err(e) => {
            end_unrun(&st, &job, false, Some(e)).await;
            pump(&st);
        }
    }
}

/// The headers the browser checks send: the scan's own, with the session login's over them as the engine does it (its
/// identity replaces any `Cookie` and `Authorization` given). The second value says why the session could not be used.
async fn browser_headers(
    given: &[(String, String)],
    session: Option<&bosun_auth::Session>,
) -> (Vec<(String, String)>, Option<String>) {
    let Some(session) = session else {
        return (given.to_vec(), None);
    };
    match session.headers().await {
        Ok((identity, _)) => {
            let replaced = |name: &str| {
                name.eq_ignore_ascii_case("cookie")
                    || name.eq_ignore_ascii_case("authorization")
                    || identity.iter().any(|(k, _)| k.eq_ignore_ascii_case(name))
            };
            let mut out: Vec<(String, String)> =
                given.iter().filter(|(k, _)| !replaced(k)).cloned().collect();
            out.extend(identity);
            (out, None)
        }
        Err(e) => (given.to_vec(), Some(e.to_string())),
    }
}

/// The targets the request checks are sent to: two that differ only in their fragment are one request to the server,
/// so a single-page app's routes are not each tested again.
fn without_route_twins(targets: &[Target]) -> Vec<Target> {
    // By what is sent: whether the first one had a fragment, and where it is in `out`.
    let mut seen = std::collections::HashMap::<_, (bool, usize)>::new();
    let mut out: Vec<Target> = Vec::new();
    for t in targets {
        let address = t.url.split('#').next().unwrap_or("");
        let fragment = address.len() != t.url.len();
        let key = (
            t.method.clone(),
            address.to_string(),
            t.headers.clone(),
            t.body.clone(),
            t.content_type.clone(),
        );
        match seen.get(&key) {
            Some(&(first_had_one, at)) if fragment || first_had_one => {
                // What a form says about the fields is kept, whichever twin came from it.
                if out[at].fields.is_empty() {
                    out[at].fields.clone_from(&t.fields);
                }
            }
            _ => {
                seen.insert(key, (fragment, out.len()));
                out.push(t.clone());
            }
        }
    }
    out
}

async fn run(st: AppState, job: Arc<Job>, prepared: Prepared) {
    let Prepared {
        opts,
        mut targets,
        session,
        access,
        discover,
    } = prepared;
    let signed_in = session.clone();
    let sink = Arc::new(ApiSink {
        st: st.clone(),
        job: job.clone(),
    });
    // Discovery first: what it finds is attacked like any other target.
    let mut stage = crate::stage::Stage::default();
    if discover && !job.ctl.is_stopped() {
        stage = crate::stage::discover(&st, &targets, &opts, session.clone(), &job.ctl, sink.as_ref()).await;
        let added = stage.targets.len();
        targets.append(&mut stage.targets);
        let mut g = lock(&job.inner);
        g.discovered = added;
        g.discovery = Some(stage.summary.clone());
        drop(g);
    }
    let found_requests = stage.summary.requests;
    // Access checks go first of the replays: the attacks change the target's data and can end the sessions they compare.
    let (mut access_found, mut access_requests, mut access_error) = (Vec::new(), 0, None);
    if let Some(a) = access.filter(|_| !job.ctl.is_stopped()) {
        let (own, error) = browser_headers(&opts.headers, signed_in.as_deref()).await;
        let (other, other_error) = browser_headers(&a.other_headers, a.other_session.as_deref()).await;
        let mut plan = a.plan;
        let second = a.other_session.is_some() || !a.other_headers.is_empty();
        let other = match other_error {
            Some(e) => {
                plan.skipped
                    .push(format!("the second account could not sign in: {e}"));
                None
            }
            None => second.then_some(other),
        };
        access_error = error;
        let mut within = opts.clone();
        if opts.max_requests > 0 {
            // 0 means no limit, so what is used up is left as a limit of one.
            within.max_requests = opts.max_requests.saturating_sub(found_requests).max(1);
        }
        let accounts = crate::access::Accounts {
            own,
            other,
            marker: a.marker,
        };
        let (found, summary) =
            crate::access::check(&st, &plan, &accounts, &within, &job.ctl, sink.as_ref()).await;
        access_requests = summary.requests;
        access_found = found;
        lock(&job.inner).access = Some(summary);
    }
    // What the access checks left of the request limit. 0 means no limit, so a scan that used it all is given
    // nothing to attack instead.
    let mut limited = opts.clone();
    let used = found_requests + access_requests;
    let spent = opts.max_requests > 0 && used >= opts.max_requests;
    let mut result = if spent {
        Ok(bosun_active::Report {
            truncated: true,
            ..bosun_active::Report::default()
        })
    } else {
        if opts.max_requests > 0 {
            limited.max_requests = opts.max_requests - used;
        }
        bosun_active::scan_with_session(
            &st.inner.repeater,
            &limited,
            &without_route_twins(&targets),
            sink.clone(),
            &job.ctl,
            session,
        )
        .await
    };
    if let Ok(r) = &mut result {
        r.requests += used;
        r.findings.append(&mut stage.findings);
        r.findings.append(&mut access_found);
        r.stopped |= job.ctl.is_stopped();
        if r.session_error.is_none() {
            r.session_error = access_error;
        }
    }
    // DOM XSS goes through the browser, after the checks that send requests, and only when named.
    if opts.checks.iter().any(|c| bosun_active::is_browser_check(c)) && !job.ctl.is_stopped() {
        let (headers, error) = browser_headers(&opts.headers, signed_in.as_deref()).await;
        if let (Some(e), Ok(r)) = (error, &mut result) {
            r.session_error.get_or_insert(e);
        }
        match crate::browsercrawl::browser_checks(
            &st,
            &targets,
            &job.ctl,
            &opts.checks,
            opts.verify_tls,
            &headers,
        )
        .await
        {
            Ok(found) => {
                for f in &found {
                    sink.finding(f);
                }
                if let Ok(r) = &mut result {
                    r.findings.extend(found);
                }
            }
            Err(e) => {
                if let Ok(r) = &mut result {
                    r.session_error.get_or_insert(e);
                }
            }
        }
    }
    let mut stored = Vec::new();
    {
        let mut g = lock(&job.inner);
        match &result {
            Ok(r) => {
                g.requests = r.requests;
                g.units_done = r.units_done;
                g.units_total = r.units_total;
                g.stopped = r.stopped;
                g.error = r.session_error.clone();
                stored = r.findings.iter().filter_map(issue_of).collect();
            }
            Err(e) => g.error = Some(e.to_string()),
        }
        g.report = result.ok();
    }
    if !stored.is_empty() {
        let p = st.project();
        let _ = tokio::task::spawn_blocking(move || p.scan_commit(&[], &stored)).await;
    }
    remove_row(&job).await;
    // Before the scan counts as ended, so whoever sees it done finds its run.
    let run_id = record_run(&job).await;
    let ev = {
        let mut g = lock(&job.inner);
        g.done = true;
        done_event(job.id, &g)
    };
    st.inner.events.send(ev);
    // A run a schedule started tells the configured destinations; not part of the scan, so a slow one holds nothing up.
    if let (Some(run), Some(_)) = (run_id, job.schedule) {
        tokio::spawn(crate::notify::after_run(st.clone(), run));
    }
    pump(&st);
}

/// Keeps the findings of a scan that ran, so it can be compared with another run after a restart.
async fn record_run(job: &Arc<Job>) -> Option<i64> {
    let (state, findings) = {
        let g = lock(&job.inner);
        let state = if g.error.is_some() {
            "failed"
        } else if g.stopped {
            "stopped"
        } else {
            "done"
        };
        (state, crate::schedule::findings_json(&g.findings))
    };
    let (p, id, sched) = (job.project.clone(), job.id as i64, job.schedule);
    tokio::task::spawn_blocking(move || p.scan_run_add(id, sched, now_ms(), state, &findings))
        .await
        .ok()
        .and_then(Result::ok)
}

fn evict(jobs: &mut Vec<Arc<Job>>) {
    while jobs.len() > MAX_KEPT {
        match jobs.iter().position(|j| !live(j)) {
            Some(p) => {
                jobs.remove(p);
            }
            None => break,
        }
    }
}

pub async fn start(State(st): State<AppState>, caller: Caller, Json(mut b): Json<ScanStartBody>) -> R {
    caller.require(Role::Tester)?;
    let from = crate::targets::source_label(&b);
    // Read before `resolve`, which turns `from_crawl` into targets.
    let access = crate::access::prepare(&st, &b)?;
    let source = crate::targets::resolve(&st, &mut b).await?;
    if let Some(a) = access {
        b.access_plan = Some(a.plan(&b.targets));
    }
    // Everything is checked now, so a mistake is a 400 and not a failure later in the queue.
    let custom = custom_active(&st).await;
    let (opts, targets) = build(&b, &custom)?;
    if let Some(s) = crate::sessionspec::resolve(&st, &b.session, &b.session_macro).await? {
        crate::sessionspec::build(&st, &s).await?;
    }
    let with_session = b.session.is_some() || b.session_macro.is_some();
    let access = match &b.access {
        Some(a) => {
            let other = crate::sessionspec::resolve(&st, &a.other_session, &a.other_session_macro).await?;
            if let Some(s) = &other {
                crate::sessionspec::build(&st, s).await?;
            }
            let second = !a.other_headers.is_empty() || other.is_some();
            format!(
                ", access checks as a visitor and {} account(s)",
                1 + usize::from(second)
            )
        }
        None => String::new(),
    };
    let fingerprint = if opts.checks.iter().any(|c| bosun_active::is_intrusive(c)) {
        format!(
            ", intrusive SQL injection fingerprint (proof only) confirmed for {}",
            opts.fingerprint_confirmed.join(", ")
        )
    } else {
        String::new()
    };
    let test_system = if opts.test_system {
        ", test system: checks that change data and POST forms allowed"
    } else {
        ""
    };
    let b_oast = apply_oast(&st, &caller, &b).await?;
    if b.checks.iter().any(|c| bosun_active::is_browser_check(c)) {
        let found = st
            .inner
            .crawl_browser
            .as_ref()
            .is_some_and(|l| l.find().is_some());
        if !found {
            return Err(reject(
                StatusCode::CONFLICT,
                "This check needs a browser: none is available on this server",
            ));
        }
    }
    let n_targets = targets.len();
    let job = enqueue(&st, b, None).await?;
    let id = job.id;
    caller
        .audit(
            &st,
            "scan.start",
            &format!(
                "scan {}: {} targets{from}{test_system}, strength {:?}, {}{}{}{}{access}",
                id,
                n_targets,
                opts.strength,
                if opts.max_requests == 0 {
                    "no request limit".to_string()
                } else {
                    format!("up to {} requests", opts.max_requests)
                },
                if with_session {
                    ", signed in by a login macro"
                } else {
                    ""
                },
                b_oast,
                fingerprint,
            ),
        )
        .await;
    let mut out = info(&job);
    out.source = source;
    Ok(Json(out).into_response())
}

/// A scan that asks for out-of-band checks: sets the project's OAST server when the request names one. Returns the
/// words the audit entry adds. Used when a scan is started or a schedule is made, never when a schedule fires.
pub(crate) async fn apply_oast(
    st: &AppState,
    caller: &Caller,
    b: &ScanStartBody,
) -> Result<String, Response> {
    let Some(o) = &b.oast else {
        return Ok(String::new());
    };
    let p = st.project();
    let cur = tokio::task::spawn_blocking(move || {
        p.setting::<crate::oast::OastSettings>(crate::oast::SETTING_OAST)
    })
    .await
    .ok()
    .and_then(Result::ok)
    .flatten();
    if let (Some(u), Some(k)) = (&o.api_url, o.vault_key) {
        let want = crate::oast::OastSettings {
            backend: crate::oast::BackendKind::Lookout,
            api_url: u.clone(),
            vault_key: Some(k),
            domain: None,
            wait_secs: cur.as_ref().and_then(|c| c.wait_secs),
        };
        if cur.as_ref() != Some(&want) {
            crate::oast::set_settings(st, caller, want).await?;
        }
    } else if cur.is_none() {
        return Err(reject(
            StatusCode::BAD_REQUEST,
            "no OAST server is set for this project: give oast.api_url and oast.vault_key",
        ));
    }
    Ok(", out-of-band checks through the project's OAST session".to_string())
}

/// Seals the request into the project's queue and adds the scan to the list. The caller has checked the request
/// (`build`) and audits. `schedule` is the schedule that fired it.
pub(crate) async fn enqueue(
    st: &AppState,
    b: ScanStartBody,
    schedule: Option<i64>,
) -> Result<Arc<Job>, Response> {
    let n_targets = b.targets.len();
    let body = serde_json::to_vec(&b)
        .map_err(|_| reject(StatusCode::INTERNAL_SERVER_ERROR, "could not queue the scan"))?;
    let (p, key) = (st.project(), st.inner.data_key.clone());
    let row = {
        let p = p.clone();
        tokio::task::spawn_blocking(move || {
            p.scan_queue_add(now_ms(), |id| {
                key.seal(&purpose(id as u64), &body)
                    .map_err(|e| bosun_store::StoreError::Locked(e.to_string()))
            })
        })
        .await
        .map_err(|_| reject(StatusCode::INTERNAL_SERVER_ERROR, "could not queue the scan"))?
    };
    let id = match row {
        Ok(id) => id as u64,
        Err(bosun_store::StoreError::Conflict(m)) => return Err(reject(StatusCode::TOO_MANY_REQUESTS, &m)),
        Err(e) => return Err(reject(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string())),
    };
    let job = Arc::new(Job {
        id,
        project: p,
        targets: n_targets,
        created_ms: now_ms(),
        schedule,
        origins: origins(&b.targets),
        since_ms: b.since_ms.unwrap_or_else(now_ms),
        ctl: Control::new(),
        spec: Mutex::new(Some(b)),
        inner: Mutex::new(Inner::default()),
    });
    {
        let mut jobs = lock(&st.inner.scans.jobs);
        jobs.push(job.clone());
        evict(&mut jobs);
    }
    st.inner.events.send(ProxyEvent::ScanStarted {
        id,
        targets: n_targets as u64,
    });
    pump(st);
    Ok(job)
}

/// Brings back the scans a project's queue holds: waiting ones are queued again, one that was running when the
/// server stopped is listed as failed. Called when the server starts and after another project is opened.
pub async fn restore(st: &AppState) {
    let (p, key) = (st.project(), st.inner.data_key.clone());
    let rows = {
        let p = p.clone();
        tokio::task::spawn_blocking(move || p.scan_queue_list()).await
    };
    let Ok(Ok(rows)) = rows else { return };
    for row in rows {
        let id = row.id as u64;
        if lock(&st.inner.scans.jobs).iter().any(|j| j.id == id) {
            continue;
        }
        let spec = key
            .open(&purpose(id), &row.sealed)
            .ok()
            .and_then(|b| serde_json::from_slice::<ScanStartBody>(&b).ok());
        let job = Arc::new(Job {
            id,
            project: p.clone(),
            targets: spec.as_ref().map_or(0, |b| b.targets.len()),
            created_ms: row.created_ms,
            schedule: None,
            origins: spec.as_ref().map(|b| origins(&b.targets)).unwrap_or_default(),
            since_ms: spec.as_ref().and_then(|b| b.since_ms).unwrap_or(row.created_ms),
            ctl: Control::new(),
            spec: Mutex::new(None),
            inner: Mutex::new(Inner::default()),
        });
        let (cut, bad) = (row.running, spec.is_none());
        if cut || bad {
            let reason = if cut {
                "the server stopped while this scan was running: start it again"
            } else {
                "the queued request could not be read"
            };
            {
                let mut g = lock(&job.inner);
                g.started = true;
                g.done = true;
                g.error = Some(reason.into());
            }
            remove_row(&job).await;
        } else {
            *lock(&job.spec) = spec;
        }
        {
            let mut jobs = lock(&st.inner.scans.jobs);
            jobs.push(job);
            evict(&mut jobs);
        }
        st.audit(
            None,
            "scan.restore",
            &format!(
                "scan {id}: {}",
                if cut || bad {
                    "listed as failed"
                } else {
                    "queued again"
                }
            ),
            None,
        )
        .await;
    }
    pump(st);
}

/// Another project was opened: stop what this one was running and forget its list. Waiting scans keep their rows,
/// so they are queued again when their project is opened.
pub(crate) fn project_closed(st: &AppState) {
    let jobs = std::mem::take(&mut *lock(&st.inner.scans.jobs));
    for j in jobs.iter().filter(|j| active(j)) {
        j.ctl.stop();
    }
}

pub async fn list(State(st): State<AppState>, caller: Caller) -> R {
    caller.require(Role::Viewer)?;
    let jobs = lock(&st.inner.scans.jobs).clone();
    Ok(Json(ScanList {
        scans: jobs.iter().rev().map(|j| info(j)).collect(),
    })
    .into_response())
}

pub async fn checks(caller: Caller) -> R {
    caller.require(Role::Viewer)?;
    Ok(Json(ScanChecks {
        checks: bosun_active::CHECKS
            .iter()
            .map(|(id, d)| ScanCheck {
                id: (*id).into(),
                description: (*d).into(),
                destructive: bosun_active::is_destructive(id),
                opt_in: bosun_active::is_destructive(id) || bosun_active::is_opt_in(id),
                intrusive: bosun_active::is_intrusive(id),
            })
            .collect(),
    })
    .into_response())
}

fn find(st: &AppState, id: u64) -> Result<Arc<Job>, Response> {
    lock(&st.inner.scans.jobs)
        .iter()
        .find(|j| j.id == id)
        .cloned()
        .ok_or_else(|| reject(StatusCode::NOT_FOUND, "no such scan"))
}

pub async fn get(State(st): State<AppState>, caller: Caller, Path(id): Path<u64>) -> R {
    caller.require(Role::Viewer)?;
    let job = find(&st, id)?;
    Ok(Json(detail(&job)).into_response())
}

pub async fn stop(State(st): State<AppState>, caller: Caller, Path(id): Path<u64>) -> R {
    caller.require(Role::Tester)?;
    let job = find(&st, id)?;
    let running = live(&job);
    if running {
        job.ctl.stop();
        caller.audit(&st, "scan.stop", &format!("scan {id}")).await;
        // One that is still waiting never runs, so it ends here.
        let waiting = {
            let mut g = lock(&job.inner);
            let w = !g.started;
            if w {
                g.started = true;
            }
            w
        };
        if waiting {
            lock(&job.spec).take();
            end_unrun(&st, &job, true, None).await;
        }
    }
    Ok(Json(ScanControlReply { changed: running }).into_response())
}

pub async fn pause(State(st): State<AppState>, caller: Caller, Path(id): Path<u64>) -> R {
    caller.require(Role::Tester)?;
    let job = find(&st, id)?;
    let changed = active(&job) && !job.ctl.is_paused();
    if changed {
        job.ctl.pause();
        caller.audit(&st, "scan.pause", &format!("scan {id}")).await;
    }
    Ok(Json(ScanControlReply { changed }).into_response())
}

pub async fn resume(State(st): State<AppState>, caller: Caller, Path(id): Path<u64>) -> R {
    caller.require(Role::Tester)?;
    let job = find(&st, id)?;
    let changed = active(&job) && job.ctl.is_paused();
    if changed {
        job.ctl.resume();
        caller.audit(&st, "scan.resume", &format!("scan {id}")).await;
    }
    Ok(Json(ScanControlReply { changed }).into_response())
}

#[cfg(test)]
mod hint_tests {
    use super::dbms_for_product;

    #[test]
    fn technologies_point_to_a_dbms_only_where_the_pairing_is_usual() {
        assert_eq!(dbms_for_product("iis"), Some("mssql"));
        assert_eq!(dbms_for_product("asp.net"), Some("mssql"));
        assert_eq!(dbms_for_product("php"), Some("mysql"));
        assert_eq!(dbms_for_product("django"), Some("postgres"));
        // Web servers and generic runtimes say nothing about the database.
        for p in ["nginx", "apache", "express", "java-servlet", "openresty", ""] {
            assert_eq!(dbms_for_product(p), None, "{p}");
        }
    }
}

#[cfg(test)]
mod browser_header_tests {
    use super::browser_headers;
    use bosun_auth::{Capture, Expiry, LoginMacro, Session};
    use bosun_scope::{Gate, RuleSpec, Scope, ScopeSpec};

    #[tokio::test]
    async fn the_browser_carries_the_session_over_a_given_cookie() {
        let bed = bosun_testbed::start("127.0.0.1:0", None).await.unwrap();
        let port = bed.addr.port();
        let scope = Scope::compile(ScopeSpec {
            include: vec![RuleSpec {
                scheme: None,
                host: "127.0.0.1".into(),
                port: Some(port),
                path: None,
                allow_private: true,
            }],
            exclude: vec![],
        })
        .unwrap();
        let engine =
            bosun_http::Engine::new(Gate::new(scope), bosun_proxy::budget::MemoryBudget::new(64 << 20));
        let body = "user=alice&pass=alicepw";
        let login = LoginMacro {
            target: bosun_model::Target::new(bosun_model::Scheme::Http, "127.0.0.1", port),
            request: format!(
                "POST /login HTTP/1.1\r\nHost: x\r\nContent-Type: application/x-www-form-urlencoded\r\n\
                 Content-Length: {}\r\n\r\n{body}",
                body.len()
            )
            .into_bytes(),
            capture: Capture::Cookies,
        };
        let session = Session::new(engine, login, Expiry::default());
        let given = [
            ("cookie".to_string(), "stale=1".to_string()),
            ("X-Tenant".to_string(), "a".to_string()),
        ];

        assert_eq!(browser_headers(&given, None).await, (given.to_vec(), None));

        let (headers, error) = browser_headers(&given, Some(&session)).await;
        assert_eq!(error, None);
        let cookies: Vec<&str> = headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case("cookie"))
            .map(|(_, v)| v.as_str())
            .collect();
        assert_eq!(cookies.len(), 1, "{headers:?}");
        assert!(!cookies[0].contains("stale"), "{headers:?}");
        assert!(headers.contains(&given[1]), "{headers:?}");
    }
}

#[cfg(test)]
mod route_twin_tests {
    use super::without_route_twins;
    use bosun_active::Target;

    #[test]
    fn a_route_of_a_page_already_tested_is_not_sent_to_the_server_again() {
        let target = |url: &str| Target {
            url: url.into(),
            ..Default::default()
        };
        let targets = [
            target("http://a/#/search?q=1"),
            target("http://a/#/find?q=1"),
            target("http://a/"),
            target("http://a/x?y=1"),
        ];
        let sent: Vec<String> = without_route_twins(&targets).into_iter().map(|t| t.url).collect();
        assert_eq!(sent, ["http://a/#/search?q=1", "http://a/x?y=1"]);
    }

    #[test]
    fn what_a_form_says_about_the_fields_is_kept_from_the_twin_that_has_it() {
        let plain = Target {
            url: "http://a/?a=1#/r?x=1".into(),
            ..Default::default()
        };
        let form = Target {
            url: "http://a/?a=1".into(),
            fields: [("a".to_string(), "submit".to_string())].into_iter().collect(),
            ..Default::default()
        };
        let sent = without_route_twins(&[plain, form.clone()]);
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].fields, form.fields);
    }
}

#[cfg(test)]
mod user_name_tests {
    use super::user_name;

    #[test]
    fn a_password_or_a_kind_of_user_is_not_the_user_name() {
        for (body, want) in [
            (r#"{"username":"bob","userPassword":"s3cret"}"#, "bob"),
            (
                "user_type=customer&email=bob%40x.test&password=s3cret",
                "bob@x.test",
            ),
        ] {
            let spec: crate::sessionspec::SessionSpec = serde_json::from_value(serde_json::json!({
                "login": { "url": "http://x.test/login", "body": body }, "capture": { "kind": "cookies" }
            }))
            .unwrap();
            assert_eq!(user_name(&spec).as_deref(), Some(want), "{body}");
        }
    }
}
