//! The spider: crawl from start URLs, following links, forms, `robots.txt` and sitemaps (see `bosun-crawl`).
//!
//! A crawl is a background job of this run of the server (a few are kept, finished ones are dropped oldest first).
//! Every request goes through the Repeater's engine, so the scope gate (scope, kill switch, per-host rate limit)
//! decides each one first: a link outside the scope is listed, never requested. Each exchange is recorded as a flow
//! with source `crawler`, so the pages show up in the history and the site map. `POST` forms are sent only when
//! the request asks for it. Starting and stopping are audited.

use std::sync::{Arc, Mutex};

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use bosun_crawl::{Options, Page, Report, Sink, Stop};
use bosun_http::Exchange;
use bosun_model::{FlowSource, now_ms};
use bosun_proxy::ProxyEvent;
use bosun_store::Role;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::AppState;
use crate::auth::Caller;
use crate::security::reject;

type R = Result<Response, Response>;

/// Crawls that may run at once, and crawls kept.
const MAX_RUNNING: usize = 2;
const MAX_KEPT: usize = 8;
/// The most pages one crawl may ask for.
const MAX_PAGES: u32 = 20_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum CrawlState {
    Running,
    /// The queue ran dry (or the page limit was reached: see `truncated`).
    Done,
    /// The stop switch, or the gate's kill switch, ended it.
    Stopped,
    Failed,
}

/// Which crawler ran a job.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum CrawlEngine {
    /// The HTTP spider.
    Spider,
    /// A real browser (Deckhand): finds what scripts build.
    Browser,
}

#[derive(Default)]
pub(crate) struct Inner {
    pub(crate) state: Option<CrawlState>,
    pub(crate) pages: Vec<Page>,
    pub(crate) requests: u64,
    pub(crate) error: Option<String>,
    pub(crate) report: Option<Report>,
    /// When the last progress event went out.
    pub(crate) last_event: Option<std::time::Instant>,
}

pub(crate) struct Job {
    pub(crate) id: u64,
    pub(crate) engine: CrawlEngine,
    pub(crate) start: Vec<String>,
    pub(crate) created_ms: i64,
    pub(crate) stop: Stop,
    pub(crate) inner: Mutex<Inner>,
}

/// The crawls of this run of the server.
#[derive(Default)]
pub struct Crawls {
    jobs: Mutex<Vec<Arc<Job>>>,
    next: Mutex<u64>,
}

pub(crate) fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

pub(crate) fn state_of(j: &Job) -> CrawlState {
    lock(&j.inner).state.unwrap_or(CrawlState::Running)
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct CrawlStartBody {
    /// Where to begin: absolute `http` or `https` URLs (at least one).
    pub start: Vec<String>,
    /// Links followed from a start URL (0 to 100, default 5).
    #[serde(default)]
    pub max_depth: Option<u32>,
    /// Most page requests (1 to 20000, default 1000).
    #[serde(default)]
    pub max_pages: Option<u32>,
    /// Requests in flight at once (1 to 32, default 5).
    #[serde(default)]
    pub concurrency: Option<u32>,
    /// The least time between two request starts, milliseconds (at most 60000).
    #[serde(default)]
    pub delay_ms: Option<u64>,
    /// Stay under a site's rate limit: `5/s`, `100/min`, `30/10s`. Each request waits for its slot, and a `429` slows
    /// the crawl further.
    #[serde(default)]
    pub rate: Option<String>,
    /// Do not fetch what `robots.txt` disallows (default true).
    #[serde(default)]
    pub respect_robots: Option<bool>,
    /// Read sitemaps and queue what they list (default true).
    #[serde(default)]
    pub use_sitemap: Option<bool>,
    /// Follow `script`, `img` and similar sources too (default true).
    #[serde(default)]
    pub follow_resources: Option<bool>,
    /// Send `GET` forms with the values the page gives them (default true).
    #[serde(default)]
    pub submit_get_forms: Option<bool>,
    /// Send `POST` forms with their default values. Off by default: a form can change data.
    #[serde(default)]
    pub submit_post_forms: bool,
    /// Extra headers for every request, each `Name: value`.
    #[serde(default)]
    pub headers: Vec<String>,
    /// Never request a URL whose path and query contain one of these strings (a `logout` link, say).
    #[serde(default)]
    pub exclude: Vec<String>,
    #[serde(default)]
    pub verify_tls: bool,
    /// Sign in before the crawl and again whenever the session ends (vault entries may fill the login).
    #[serde(default)]
    pub session: Option<crate::sessionspec::SessionSpec>,
    /// The name of a saved login macro (see `/login-macros`) to use as `session`. Not together with `session`.
    #[serde(default)]
    pub session_macro: Option<String>,
}

fn options(b: &CrawlStartBody) -> Result<Options, Response> {
    let bad = |m: &str| reject(StatusCode::BAD_REQUEST, m);
    let mut headers = Vec::new();
    for h in &b.headers {
        let (k, v) = h
            .split_once(':')
            .ok_or_else(|| bad("a header is `Name: value`"))?;
        headers.push((k.trim().to_string(), v.trim().to_string()));
    }
    let d = Options::default();
    let o = Options {
        start: b.start.clone(),
        max_depth: b.max_depth.unwrap_or(d.max_depth),
        max_pages: b.max_pages.unwrap_or(d.max_pages),
        concurrency: b.concurrency.unwrap_or(d.concurrency),
        delay_ms: b.delay_ms.unwrap_or(d.delay_ms).min(60_000),
        respect_robots: b.respect_robots.unwrap_or(d.respect_robots),
        use_sitemap: b.use_sitemap.unwrap_or(d.use_sitemap),
        follow_resources: b.follow_resources.unwrap_or(d.follow_resources),
        submit_get_forms: b.submit_get_forms.unwrap_or(d.submit_get_forms),
        submit_post_forms: b.submit_post_forms,
        headers,
        exclude: b.exclude.clone(),
        verify_tls: b.verify_tls,
        pace: b
            .rate
            .as_deref()
            .map(bosun_http::Pace::parse)
            .transpose()
            .map_err(|e| bad(&e))?,
        ..d
    };
    if o.max_pages > MAX_PAGES {
        return Err(bad("max_pages is at most 20000"));
    }
    o.validate().map_err(|e| bad(&e.to_string()))?;
    for s in &o.start {
        if bosun_crawl::parse_url(s).is_none() {
            return Err(bad(&format!("not a usable start URL: {s}")));
        }
    }
    Ok(o)
}

#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct CrawlPage {
    pub url: String,
    pub method: String,
    pub depth: u32,
    pub status: Option<u16>,
    pub content_type: Option<String>,
    pub bytes: usize,
    pub title: Option<String>,
    /// The page that led here.
    pub found_on: Option<String>,
    /// Where a redirect pointed.
    pub location: Option<String>,
    /// Why there is no answer, or why it is partial.
    pub error: Option<String>,
}

#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct CrawlField {
    pub name: String,
    pub value: String,
    pub kind: String,
    pub submitted: bool,
}

#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct CrawlForm {
    pub page: String,
    pub action: String,
    pub method: String,
    pub enctype: String,
    pub fields: Vec<CrawlField>,
}

/// A request a page's script made, seen by the browser crawl.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct CrawlCall {
    pub page: String,
    pub method: String,
    pub url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body: Option<String>,
}

/// The engine's types and these mirror each other field for field.
fn conv<A: Serialize, B: serde::de::DeserializeOwned>(a: &A) -> Option<B> {
    serde_json::from_value(serde_json::to_value(a).ok()?).ok()
}

#[derive(Debug, Serialize, ToSchema)]
pub struct CrawlInfo {
    pub id: u64,
    pub engine: CrawlEngine,
    pub state: CrawlState,
    pub start: Vec<String>,
    pub created_ms: i64,
    /// Pages the crawl has finished with so far.
    pub pages: usize,
    /// Requests sent, robots and sitemaps included.
    pub requests: u64,
    pub error: Option<String>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct CrawlList {
    pub crawls: Vec<CrawlInfo>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct CrawlDetail {
    #[serde(flatten)]
    pub info: CrawlInfo,
    /// The pages from index `from` on.
    pub results: Vec<CrawlPage>,
    pub from: usize,
    /// The lists below are filled when the crawl has ended.
    pub forms: Vec<CrawlForm>,
    /// Requests the pages' scripts made (a browser crawl): the API a single-page app talks to.
    pub calls: Vec<CrawlCall>,
    /// Links outside the scope, or that the gate refused. Never requested.
    pub out_of_scope: Vec<String>,
    pub robots_blocked: Vec<String>,
    pub robots_paths: Vec<String>,
    pub sitemap_urls: Vec<String>,
    /// The crawl ended at the page limit with links left over.
    pub truncated: bool,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct CrawlStopReply {
    /// False when the crawl was not running.
    pub stopped: bool,
}

#[derive(Debug, Deserialize)]
pub struct FromQuery {
    #[serde(default)]
    pub from: usize,
}

pub(crate) fn info(j: &Job) -> CrawlInfo {
    let g = lock(&j.inner);
    CrawlInfo {
        id: j.id,
        engine: j.engine,
        state: g.state.unwrap_or(CrawlState::Running),
        start: j.start.clone(),
        created_ms: j.created_ms,
        pages: g.pages.len(),
        requests: g.requests,
        error: g.error.clone(),
    }
}

fn detail(j: &Job, from: usize) -> CrawlDetail {
    let g = lock(&j.inner);
    let r = g.report.clone().unwrap_or_default();
    CrawlDetail {
        info: CrawlInfo {
            id: j.id,
            engine: j.engine,
            state: g.state.unwrap_or(CrawlState::Running),
            start: j.start.clone(),
            created_ms: j.created_ms,
            pages: g.pages.len(),
            requests: g.requests,
            error: g.error.clone(),
        },
        results: g.pages.iter().skip(from).filter_map(conv).collect(),
        from,
        forms: r.forms.iter().filter_map(conv).collect(),
        calls: r.calls.iter().filter_map(conv).collect(),
        out_of_scope: r.out_of_scope,
        robots_blocked: r.robots_blocked,
        robots_paths: r.robots_paths,
        sitemap_urls: r.sitemap_urls,
        truncated: r.truncated,
    }
}

/// Records every exchange as a flow and keeps the pages for the status.
struct ApiSink {
    st: AppState,
    job: Arc<Job>,
}

impl ApiSink {
    /// Tell the event stream how far the crawl is, at most four times a second.
    fn progress(&self, force: bool) {
        let (pages, requests) = {
            let mut g = lock(&self.job.inner);
            if !force
                && g.last_event
                    .is_some_and(|t| t.elapsed() < std::time::Duration::from_millis(250))
            {
                return;
            }
            g.last_event = Some(std::time::Instant::now());
            (g.pages.len() as u64, g.requests)
        };
        self.st.inner.events.send(ProxyEvent::CrawlProgress {
            id: self.job.id,
            pages,
            requests,
        });
    }
}

impl Sink for ApiSink {
    fn exchange(&self, ex: &Exchange) {
        let id = self.st.project().next_flow_id();
        self.st
            .inner
            .proxy
            .record(ex.to_new_flow(id, FlowSource::Crawler));
        lock(&self.job.inner).requests += 1;
        self.progress(false);
    }

    fn page(&self, page: &Page) {
        lock(&self.job.inner).pages.push(page.clone());
        self.progress(false);
    }
}

async fn run(st: AppState, job: Arc<Job>, opts: Options, session: Option<Arc<bosun_auth::Session>>) {
    let sink = ApiSink {
        st: st.clone(),
        job: job.clone(),
    };
    let result = bosun_crawl::crawl_with_session(&st.inner.repeater, &opts, &sink, &job.stop, session).await;
    finish(&st, &job, result.map_err(|e| e.to_string()));
}

/// Add a running job, or refuse when too many are running. Old finished jobs are dropped.
pub(crate) fn register(st: &AppState, engine: CrawlEngine, start: Vec<String>) -> Result<Arc<Job>, Response> {
    let mut jobs = lock(&st.inner.crawls.jobs);
    if jobs.iter().filter(|j| state_of(j) == CrawlState::Running).count() >= MAX_RUNNING {
        return Err(reject(
            StatusCode::TOO_MANY_REQUESTS,
            "two crawls are already running: stop one or wait",
        ));
    }
    let id = {
        let mut n = lock(&st.inner.crawls.next);
        *n += 1;
        *n
    };
    let job = Arc::new(Job {
        id,
        engine,
        start,
        created_ms: now_ms(),
        stop: Stop::new(),
        inner: Mutex::new(Inner::default()),
    });
    jobs.push(job.clone());
    while jobs.len() > MAX_KEPT {
        match jobs.iter().position(|j| state_of(j) != CrawlState::Running) {
            Some(p) => {
                jobs.remove(p);
            }
            None => break,
        }
    }
    Ok(job)
}

/// Record how a job ended and tell the event stream.
pub(crate) fn finish(st: &AppState, job: &Job, result: Result<Report, String>) {
    let mut g = lock(&job.inner);
    match result {
        Ok(r) => {
            g.requests = r.requests;
            g.state = Some(if r.stopped || job.stop.is_stopped() {
                CrawlState::Stopped
            } else {
                CrawlState::Done
            });
            g.report = Some(r);
        }
        Err(e) => {
            g.error = Some(e);
            g.state = Some(CrawlState::Failed);
        }
    }
    let state = match g.state {
        Some(CrawlState::Stopped) => "stopped",
        Some(CrawlState::Failed) => "failed",
        _ => "done",
    };
    let ev = ProxyEvent::CrawlDone {
        id: job.id,
        state: state.into(),
        pages: g.pages.len() as u64,
        requests: g.requests,
        error: g.error.clone(),
    };
    drop(g);
    st.inner.events.send(ev);
}

/// Tell the event stream how far a job is, at most four times a second unless `force`.
pub(crate) fn progress(st: &AppState, job: &Job, force: bool) {
    let (pages, requests) = {
        let mut g = lock(&job.inner);
        if !force
            && g.last_event
                .is_some_and(|t| t.elapsed() < std::time::Duration::from_millis(250))
        {
            return;
        }
        g.last_event = Some(std::time::Instant::now());
        (g.pages.len() as u64, g.requests)
    };
    st.inner.events.send(ProxyEvent::CrawlProgress {
        id: job.id,
        pages,
        requests,
    });
}

pub async fn start(State(st): State<AppState>, caller: Caller, Json(b): Json<CrawlStartBody>) -> R {
    caller.require(Role::Tester)?;
    let opts = options(&b)?;
    let session = match crate::sessionspec::resolve(&st, &b.session, &b.session_macro).await? {
        Some(s) => Some(crate::sessionspec::build(&st, &s).await?),
        None => None,
    };
    let job = register(&st, CrawlEngine::Spider, opts.start.clone())?;
    caller
        .audit(
            &st,
            "crawl.start",
            &format!(
                "crawl {}: {} (depth {}, up to {} pages{})",
                job.id,
                opts.start.join(", "),
                opts.max_depth,
                opts.max_pages,
                if opts.submit_post_forms {
                    ", POST forms on"
                } else {
                    ""
                }
            ),
        )
        .await;
    let out = info(&job);
    st.inner.events.send(ProxyEvent::CrawlStarted {
        id: job.id,
        start: job.start.clone(),
    });
    tokio::spawn(run(st.clone(), job, opts, session));
    Ok(Json(out).into_response())
}

/// The start URLs and report of a crawl that has ended (done or stopped), for a scan of what it found.
pub(crate) fn finished_report(st: &AppState, id: u64) -> Result<(Vec<String>, Report, i64), Response> {
    let job = find(st, id)?;
    let g = lock(&job.inner);
    let why = match g.state {
        None | Some(CrawlState::Running) => "the crawl is still running: wait for it or stop it".to_string(),
        Some(CrawlState::Failed) => format!("the crawl failed: {}", g.error.as_deref().unwrap_or("unknown")),
        Some(_) => {
            return Ok((
                job.start.clone(),
                g.report.clone().unwrap_or_default(),
                job.created_ms,
            ));
        }
    };
    Err(reject(StatusCode::CONFLICT, &why))
}

pub async fn list(State(st): State<AppState>, caller: Caller) -> R {
    caller.require(Role::Viewer)?;
    let jobs = lock(&st.inner.crawls.jobs).clone();
    Ok(Json(CrawlList {
        crawls: jobs.iter().rev().map(|j| info(j)).collect(),
    })
    .into_response())
}

fn find(st: &AppState, id: u64) -> Result<Arc<Job>, Response> {
    lock(&st.inner.crawls.jobs)
        .iter()
        .find(|j| j.id == id)
        .cloned()
        .ok_or_else(|| reject(StatusCode::NOT_FOUND, "no such crawl"))
}

pub async fn get(
    State(st): State<AppState>,
    caller: Caller,
    Path(id): Path<u64>,
    Query(q): Query<FromQuery>,
) -> R {
    caller.require(Role::Viewer)?;
    let job = find(&st, id)?;
    Ok(Json(detail(&job, q.from)).into_response())
}

pub async fn stop(State(st): State<AppState>, caller: Caller, Path(id): Path<u64>) -> R {
    caller.require(Role::Tester)?;
    let job = find(&st, id)?;
    let running = state_of(&job) == CrawlState::Running;
    if running {
        job.stop.stop();
        caller.audit(&st, "crawl.stop", &format!("crawl {id}")).await;
    }
    Ok(Json(CrawlStopReply { stopped: running }).into_response())
}
