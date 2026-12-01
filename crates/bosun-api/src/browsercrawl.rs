//! The browser crawl (Deckhand, WP-53): like the spider, but pages are loaded in a real browser so links and
//! forms that scripts build are found.
//!
//! It shares the spider's job list, so `/crawl/crawls`, `/crawl/crawls/{id}` and the stop switch work on both.
//! Bosun starts the browser itself for the crawl (clean environment, own profile directory, sandbox on unless
//! `browser.no_sandbox` is set, only the addresses the scope gate approved resolvable) and stops it when the crawl
//! ends. Every request the browser makes goes through the gate as source `crawler`. Starting is audited.

use std::sync::Arc;

use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use bosun_browser::crawl::{Options, crawl_recorded};
use bosun_browser::engine::GatePolicy;
use bosun_browser::launch::{LaunchConfig, Pins, ProcessEngine};
use bosun_browser::observe::{Observed, raw_request, raw_response};
use bosun_browser::pool::Pool;
use bosun_model::FlowSource;
use bosun_proxy::ProxyEvent;
use bosun_store::{NewFlow, Role};
use serde::Deserialize;
use utoipa::ToSchema;

use crate::AppState;
use crate::auth::Caller;
use crate::child::filter_env;
use crate::crawl::{CrawlEngine, Job, finish, info, lock, progress, register};
use crate::security::reject;

type R = Result<Response, Response>;

/// The most pages one browser crawl may load.
const MAX_PAGES: u32 = 5_000;

#[derive(Debug, Deserialize, ToSchema)]
pub struct BrowserCrawlStartBody {
    /// Where to begin: absolute `http` or `https` URLs (at least one), inside the scope.
    pub start: Vec<String>,
    /// Links followed from a start URL (0 to 50, default 5).
    #[serde(default)]
    pub max_depth: Option<u32>,
    /// Most pages loaded (1 to 5000, default 500).
    #[serde(default)]
    pub max_pages: Option<u32>,
    /// Pages open at once (1 to 8, default 2).
    #[serde(default)]
    pub concurrency: Option<u32>,
    /// Load `GET` forms with the values the page gives them (default false). `POST` forms are listed, never sent.
    #[serde(default)]
    pub submit_get_forms: bool,
}

fn options(b: &BrowserCrawlStartBody) -> Result<Options, Response> {
    let d = Options::default();
    let o = Options {
        start: b.start.clone(),
        max_depth: b.max_depth.unwrap_or(d.max_depth),
        max_pages: b.max_pages.unwrap_or(d.max_pages),
        concurrency: b.concurrency.unwrap_or(d.concurrency),
        submit_get_forms: b.submit_get_forms,
    };
    if o.max_pages > MAX_PAGES {
        return Err(reject(StatusCode::BAD_REQUEST, "max_pages is at most 5000"));
    }
    o.validate()
        .map_err(|e| reject(StatusCode::BAD_REQUEST, &e.to_string()))?;
    Ok(o)
}

/// The flow for a request the browser made. It is what the browser reports, put back into an HTTP/1.1 message:
/// the headers as DevTools gives them (the browser's own `Host`, cookies and so on may be missing), the decoded
/// body for text responses, and no body for the rest.
fn flow_of(o: &Observed, id: i64) -> Option<NewFlow> {
    let u = bosun_crawl::parse_url(&o.url)?;
    let request = raw_request(o, &u.authority(), &u.path);
    let response = raw_response(o);
    Some(NewFlow {
        id,
        source: FlowSource::Crawler,
        started_ms: if o.started_ms > 0 { o.started_ms } else { now_ms() },
        duration_ms: Some(i64::try_from(o.duration_ms).unwrap_or(i64::MAX)),
        ttfb_ms: None,
        scheme: u.scheme,
        host: u.host,
        port: u.port,
        method: o.method.clone(),
        path: u.path,
        http_version: "HTTP/1.1".into(),
        status: o.status,
        // The gate allowed it, or the browser would not have sent it.
        in_scope: true,
        edited: false,
        error: o.error.clone(),
        request,
        original_request: None,
        response_truncated: o.body_truncated,
        response,
        original_response: None,
    })
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

async fn run(st: AppState, job: Arc<Job>, opts: Options, bin: std::path::PathBuf, no_sandbox: bool) {
    let gate = st.inner.gate.clone();
    // Resolve through the gate now; the browser may then resolve only what it approved (no DNS rebinding).
    let pins = {
        let (gate, start) = (gate.clone(), opts.start.clone());
        tokio::task::spawn_blocking(move || Pins::resolve(&gate, &start))
            .await
            .unwrap_or_default()
    };
    let mut cfg = LaunchConfig::new(&bin, filter_env(std::env::vars_os()), pins);
    cfg.sandbox = !no_sandbox;
    let pool = Pool::new(ProcessEngine::new(cfg), opts.concurrency as usize);
    let policy = Arc::new(GatePolicy::new(gate.clone()));
    let observer = {
        let (st, job) = (st.clone(), job.clone());
        move |p: &bosun_crawl::Page| {
            lock(&job.inner).pages.push(p.clone());
            progress(&st, &job, false);
        }
    };
    // Every request the browser made becomes a crawler flow, so the history shows what the pages loaded.
    let recorder = {
        let (st, job) = (st.clone(), job.clone());
        move |o: &Observed| {
            let id = st.project().next_flow_id();
            if let Some(f) = flow_of(o, id) {
                st.inner.proxy.record(f);
            }
            lock(&job.inner).requests += 1;
        }
    };
    let result = crawl_recorded(&pool, &gate, policy, &opts, &job.stop, &observer, &recorder).await;
    pool.shutdown().await;
    finish(&st, &job, result.map_err(|e| e.to_string()));
}

pub async fn start(State(st): State<AppState>, caller: Caller, Json(b): Json<BrowserCrawlStartBody>) -> R {
    caller.require(Role::Tester)?;
    let opts = options(&b)?;
    let Some(launcher) = st.inner.crawl_browser.as_ref() else {
        return Err(reject(
            StatusCode::CONFLICT,
            "the browser crawl is not available on this server",
        ));
    };
    let Some(bin) = launcher.find() else {
        return Err(reject(
            StatusCode::CONFLICT,
            "no Chromium-based browser found: install Chromium or Chrome, set browser.path in the config, or set \
             BOSUN_BROWSER",
        ));
    };
    let no_sandbox = launcher.no_sandbox;
    let job = register(&st, CrawlEngine::Browser, opts.start.clone())?;
    caller
        .audit(
            &st,
            "crawl.browser.start",
            &format!(
                "crawl {}: {} (browser, depth {}, up to {} pages{})",
                job.id,
                opts.start.join(", "),
                opts.max_depth,
                opts.max_pages,
                if no_sandbox { ", browser sandbox off" } else { "" }
            ),
        )
        .await;
    let out = info(&job);
    st.inner.events.send(ProxyEvent::CrawlStarted {
        id: job.id,
        start: job.start.clone(),
    });
    tokio::spawn(run(st.clone(), job, opts, bin, no_sandbox));
    Ok(Json(out).into_response())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_the_browser_exchanged_is_stored_as_a_crawler_flow() {
        let o = Observed {
            method: "GET".into(),
            url: "https://app.test:8443/rest/products?q=a#frag".into(),
            request_headers: vec![("Accept".into(), "application/json".into())],
            status: Some(200),
            status_text: "OK".into(),
            response_headers: vec![("Content-Type".into(), "application/json".into())],
            mime: "application/json".into(),
            body: b"[]".to_vec(),
            started_ms: 1_700_000_000_000,
            duration_ms: 12,
            ..Observed::default()
        };
        let f = flow_of(&o, 9).unwrap();
        assert_eq!(
            (f.id, f.source, f.status, f.port),
            (9, FlowSource::Crawler, Some(200), 8443)
        );
        assert_eq!(
            (f.host.as_str(), f.path.as_str()),
            ("app.test", "/rest/products?q=a")
        );
        let req = String::from_utf8(f.request).unwrap();
        assert!(
            req.starts_with(
                "GET /rest/products?q=a HTTP/1.1\r\nAccept: application/json\r\nHost: app.test:8443\r\n"
            ),
            "{req}"
        );
        assert!(
            String::from_utf8(f.response.unwrap())
                .unwrap()
                .ends_with("\r\n\r\n[]")
        );
        // A request that was not for a web address is not a flow.
        assert!(
            flow_of(
                &Observed {
                    url: "data:,x".into(),
                    ..o
                },
                10
            )
            .is_none()
        );
    }
}
