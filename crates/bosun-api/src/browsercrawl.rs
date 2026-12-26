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
    /// Load `GET` forms with the values the page gives them (default false). Classic `POST` forms are listed, never sent.
    #[serde(default)]
    pub submit_get_forms: bool,
    /// Fill in and submit the forms that scripts handle (a `<form>` with no `action`, or loose inputs) with made-up
    /// values, to learn the requests they make (default false). These are real `POST`s: the target sees them.
    #[serde(default)]
    pub submit_forms: bool,
    /// Extra headers for every request, each `Name: value`. A `Cookie` header is set as cookies for the host of
    /// each page, so the crawl can run signed in. Only requests the scope allows are made, so they go nowhere else.
    #[serde(default)]
    pub headers: Vec<String>,
    /// Never follow a link whose path contains one of these strings (a `logout` link, say).
    #[serde(default)]
    pub exclude: Vec<String>,
    /// Refuse certificates the browser does not trust (default false, as for the spider and scans).
    #[serde(default)]
    pub verify_tls: bool,
}

fn parse_headers(raw: &[String]) -> Result<Vec<(String, String)>, Response> {
    let mut out = Vec::new();
    for h in raw {
        let Some((k, v)) = h.split_once(':') else {
            return Err(reject(StatusCode::BAD_REQUEST, "each header is `Name: value`"));
        };
        let (k, v) = (k.trim(), v.trim());
        if k.is_empty() || k.contains(char::is_whitespace) || v.contains(['\r', '\n']) {
            return Err(reject(StatusCode::BAD_REQUEST, "each header is `Name: value`"));
        }
        out.push((k.to_string(), v.to_string()));
    }
    Ok(out)
}

fn options(b: &BrowserCrawlStartBody) -> Result<Options, Response> {
    let d = Options::default();
    let o = Options {
        start: b.start.clone(),
        max_depth: b.max_depth.unwrap_or(d.max_depth),
        max_pages: b.max_pages.unwrap_or(d.max_pages),
        concurrency: b.concurrency.unwrap_or(d.concurrency),
        submit_get_forms: b.submit_get_forms,
        submit_forms: b.submit_forms,
        headers: parse_headers(&b.headers)?,
        exclude: b.exclude.clone(),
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

/// A pool for a browser Bosun starts itself (`local_network` only for the client-side desync probe, see
/// `LaunchConfig::local_network`): clean environment, own profile directory, sandbox on unless
/// `no_sandbox`, and only the addresses the gate approves for `urls` resolvable (no DNS rebinding).
pub(crate) async fn browser_pool(
    st: &AppState,
    urls: &[String],
    bin: &std::path::Path,
    no_sandbox: bool,
    pages: usize,
    local_network: bool,
    verify_tls: bool,
) -> Pool<ProcessEngine> {
    let pins = {
        let (gate, urls) = (st.inner.gate.clone(), urls.to_vec());
        tokio::task::spawn_blocking(move || Pins::resolve(&gate, &urls))
            .await
            .unwrap_or_default()
    };
    let mut cfg = LaunchConfig::new(bin, filter_env(std::env::vars_os()), pins);
    cfg.sandbox = !no_sandbox;
    cfg.local_network = local_network;
    cfg.verify_tls = verify_tls;
    Pool::new(ProcessEngine::new(cfg), pages)
}

/// The most URLs a scan loads in the browser for DOM XSS.
const MAX_DOM_URLS: usize = 50;

/// The pages a scan opens in the browser: each GET target once, keeping the fragment only when it is a route with
/// parameters (the rest of a fragment is replaced by the probes).
fn browser_urls(targets: &[bosun_active::Target]) -> Vec<String> {
    let mut urls: Vec<String> = Vec::new();
    for t in targets {
        let get = t.method.as_deref().is_none_or(|m| m.eq_ignore_ascii_case("GET"));
        let plain = t.url.split('#').next().unwrap_or("");
        let url = if bosun_browser::domxss::hash_query_names(&t.url).is_empty() {
            plain
        } else {
            &t.url
        };
        if get
            && t.body.is_none()
            && bosun_crawl::parse_url(plain).is_some()
            && !urls.iter().any(|u| u == url)
        {
            urls.push(url.to_string());
        }
    }
    urls.truncate(MAX_DOM_URLS);
    urls
}

/// For each URL, whether an earlier one is the same page: its query, fragment and `window.name` are probed once, and
/// a later route of it only for its own parameters.
fn probed_before(urls: &[String]) -> Vec<bool> {
    let mut seen = std::collections::HashSet::new();
    urls.iter()
        .map(|u| !seen.insert(u.split('#').next().unwrap_or("")))
        .collect()
}

/// Browser-driven checks for a scan (DOM XSS, client-side desync): each GET target is loaded in the browser with canaries in its sources, every request
/// through the gate as source `scanner`. Needs a browser; an `Err` says why there is none. Findings use the
/// active scanner's type so they show in the Scans panel, in diffs and as issues.
pub(crate) async fn browser_checks(
    st: &AppState,
    targets: &[bosun_active::Target],
    ctl: &bosun_active::Control,
    checks: &[String],
    verify_tls: bool,
    headers: &[(String, String)],
) -> Result<Vec<bosun_active::Finding>, String> {
    let want = |id: &str| checks.iter().any(|c| c == id);
    let Some(launcher) = st.inner.crawl_browser.as_ref() else {
        return Err("DOM XSS needs a browser, which is not available on this server".into());
    };
    let Some(bin) = launcher.find() else {
        return Err("DOM XSS needs a browser: no Chromium-based browser found".into());
    };
    let urls = browser_urls(targets);
    let pool = browser_pool(
        st,
        &urls,
        &bin,
        launcher.no_sandbox,
        2,
        want(bosun_active::CLIENT_SIDE_DESYNC),
        verify_tls,
    )
    .await;
    let policy: Arc<dyn bosun_browser::engine::RequestPolicy> = Arc::new(GatePolicy::with_source(
        st.inner.gate.clone(),
        FlowSource::Scanner,
    ));
    let seed = now_seed();
    let mut out = Vec::new();
    // Client-side desync: one probe per origin.
    if want(bosun_active::CLIENT_SIDE_DESYNC) {
        let mut origins: Vec<String> = Vec::new();
        for url in &urls {
            // The probe compares what it asked for with what the server saw, which has no fragment.
            let url = url.split('#').next().unwrap_or("");
            let origin = bosun_browser::desync::path_url(url, "/").unwrap_or_default();
            if origins.contains(&origin) {
                continue;
            }
            origins.push(origin);
            if ctl.is_stopped() {
                break;
            }
            let seed = seed.wrapping_add(500_000 + origins.len() as u64);
            // A refused or failed probe is no finding.
            if let Ok(Some(d)) =
                bosun_browser::desync::scan_url(&pool, policy.clone(), url, headers, seed).await
            {
                out.push(desync_finding(&d));
            }
        }
    }
    let again = probed_before(&urls);
    for (i, url) in urls.iter().enumerate() {
        if ctl.is_stopped() || !want(bosun_active::DOM_XSS) {
            break;
        }
        let found = bosun_browser::domxss::scan_url(
            &pool,
            policy.clone(),
            url,
            headers,
            seed.wrapping_add(i as u64 * 1_000),
            bosun_browser::domxss::Limits {
                routes_only: again[i],
                ..Default::default()
            },
            &|| ctl.is_stopped(),
        )
        .await;
        out.extend(found.xss.iter().map(dom_finding));
        out.extend(found.openers.iter().map(|to| opener_finding(url, to)));
    }
    pool.shutdown().await;
    Ok(out)
}

fn now_seed() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(1, |d| d.as_nanos() as u64)
}

/// A client-side desync as a scan finding. The browser saw the answer to the smuggled request, so it is certain.
fn desync_finding(d: &bosun_browser::desync::Desync) -> bosun_active::Finding {
    bosun_active::Finding {
        check: bosun_active::CLIENT_SIDE_DESYNC.into(),
        title: "Client-side desync".into(),
        severity: bosun_active::Severity::High,
        confidence: bosun_active::Confidence::Certain,
        url: d.url.clone(),
        point: "POST body".into(),
        payload: format!("GET {} HTTP/1.1", d.smuggled_path),
        detail: format!(
            "A cross-origin POST to this URL was answered without its body being read. The browser's next \
             request for the URL, on the same connection (id {}), got status {}, the answer to the request in \
             the body, instead of {}.",
            d.connection_id, d.poisoned_status, d.baseline_status
        ),
        remediation:
            "Read or discard the whole request body before answering, on every route (including ones that only \
             redirect or return an error), or close the connection after a response that did not consume it. \
             Serve over HTTP/2 end to end where possible."
                .into(),
        cwe: vec![444],
        flow_id: 0,
    }
}

/// A link a script built that hands the site it opens a way back to this tab.
fn opener_finding(url: &str, to: &str) -> bosun_active::Finding {
    bosun_active::Finding {
        check: "reverse-tabnabbing".into(),
        title: "Link hands the opened site this tab (reverse tabnabbing)".into(),
        severity: bosun_active::Severity::Low,
        confidence: bosun_active::Confidence::Firm,
        url: url.into(),
        point: format!("link to {to}"),
        payload: String::new(),
        detail: "A link to another site opens a new tab with `rel=\"opener\"`: the site it opens can move this tab \
                 elsewhere, to a copy of the login page for example."
            .into(),
        remediation: "Drop `rel=\"opener\"`, or use `rel=\"noopener\"`.".into(),
        cwe: vec![1022],
        flow_id: 0,
    }
}

/// A DOM XSS result as a scan finding. A payload that ran is certain; a canary in a sink is tentative.
fn dom_finding(d: &bosun_browser::domxss::DomXss) -> bosun_active::Finding {
    use bosun_active::{Confidence, Severity};
    let (confidence, severity) = if d.proven {
        (Confidence::Certain, Severity::High)
    } else {
        (Confidence::Tentative, Severity::Medium)
    };
    let how = if d.proven {
        "A payload from there ran in the page."
    } else {
        "The value reached the sink; no payload was shown to run."
    };
    bosun_active::Finding {
        check: bosun_active::DOM_XSS.into(),
        title: format!("DOM-based cross-site scripting into {}", d.sink),
        severity,
        confidence,
        url: d.url.clone(),
        point: format!("{} -> {}", d.source.label(), d.sink),
        payload: d.payload.clone().unwrap_or_else(|| d.evidence.clone()),
        detail: format!(
            "A script on the page passes the {} to `{}`. {how} Loaded as {}",
            d.source.label(),
            d.sink,
            d.probe_url
        ),
        remediation:
            "Check `event.origin` in message handlers, and do not pass data from the URL, `window.name`, the referrer or a message to an HTML, script or navigation sink. Use \
                      `textContent` or build elements with the DOM API, and validate what must be a URL."
                .into(),
        cwe: vec![79],
        // The browser's own load is not a flow of the scan's.
        flow_id: 0,
    }
}

async fn run(
    st: AppState,
    job: Arc<Job>,
    opts: Options,
    bin: std::path::PathBuf,
    no_sandbox: bool,
    verify_tls: bool,
) {
    let gate = st.inner.gate.clone();
    let pool = browser_pool(
        &st,
        &opts.start,
        &bin,
        no_sandbox,
        opts.concurrency as usize,
        false,
        verify_tls,
    )
    .await;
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
                "crawl {}: {} (browser, depth {}, up to {} pages{}{}{})",
                job.id,
                opts.start.join(", "),
                opts.max_depth,
                opts.max_pages,
                if opts.submit_forms {
                    ", forms submitted"
                } else {
                    ""
                },
                if opts.headers.is_empty() {
                    ""
                } else {
                    ", with request headers"
                },
                if no_sandbox { ", browser sandbox off" } else { "" }
            ),
        )
        .await;
    let out = info(&job);
    st.inner.events.send(ProxyEvent::CrawlStarted {
        id: job.id,
        start: job.start.clone(),
    });
    tokio::spawn(run(st.clone(), job, opts, bin, no_sandbox, b.verify_tls));
    Ok(Json(out).into_response())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_browser_checks_load_each_route_with_parameters_once_and_no_bare_anchor() {
        let target = |url: &str| bosun_active::Target {
            url: url.into(),
            ..Default::default()
        };
        let mut targets = vec![
            target("http://a/#/search?q=1"),
            target("http://a/#/find?q=1"),
            target("http://a/#/search?q=1"),
            target("http://a/#/about"),
            target("http://a/#top"),
            target("http://a/"),
        ];
        targets.push(bosun_active::Target {
            method: Some("POST".into()),
            ..target("http://a/post")
        });
        assert_eq!(
            browser_urls(&targets),
            ["http://a/#/search?q=1", "http://a/#/find?q=1", "http://a/"]
        );
        let many: Vec<_> = (0..80).map(|n| target(&format!("http://a/p{n}"))).collect();
        assert_eq!(browser_urls(&many).len(), 50);
    }

    #[test]
    fn only_the_first_url_of_a_page_has_the_whole_page_probed() {
        let urls = [
            "http://a/#/search?q=1",
            "http://a/#/find?q=1",
            "http://a/",
            "http://a/p?x=1",
        ]
        .map(String::from);
        assert_eq!(probed_before(&urls), [false, true, true, false]);
    }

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
