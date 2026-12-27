//! The `BrowserEngine` trait and what crosses it.
//!
//! An engine launches browsers; a browser hands out isolated pages (one browser context per task); a page
//! navigates and reports what the DOM holds afterwards. Every request the browser makes on its own (scripts,
//! images, frames, redirects) is put to a [`RequestPolicy`] before it goes out.

use std::future::Future;
use std::sync::Arc;

use bosun_crawl::Field;
use bosun_model::FlowSource;
use bosun_scope::Gate;
use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Clone, thiserror::Error)]
pub enum BrowserError {
    #[error("transport: {0}")]
    Transport(String),
    #[error("protocol: {0}")]
    Protocol(String),
    #[error("navigation failed: {0}")]
    Navigation(String),
    #[error("timed out: {0}")]
    Timeout(String),
    #[error("could not start the browser: {0}")]
    Launch(String),
}

/// Decides whether the browser may make a request. Called for the page navigation and for everything the page
/// loads. Blocking (the gate resolves names): drivers call it from `spawn_blocking`.
pub trait RequestPolicy: Send + Sync + 'static {
    /// `Err` carries the reason; the request is then failed inside the browser and never leaves.
    fn check(&self, url: &str) -> Result<(), String>;
}

/// The real policy: the scope gate, as source `crawler`. Schemes that send nothing (`data:`, `blob:`,
/// `about:blank`) pass; `ws`/`wss` are checked as `http`/`https`; everything else (`file:`, `ftp:`,
/// `chrome:`, ...) is refused.
#[derive(Debug, Clone)]
pub struct GatePolicy {
    gate: Gate,
    source: FlowSource,
}

impl GatePolicy {
    pub fn new(gate: Gate) -> Self {
        Self::with_source(gate, FlowSource::Crawler)
    }

    /// As [`GatePolicy::new`], checked as `source` (the DOM XSS scan checks as `scanner`).
    pub fn with_source(gate: Gate, source: FlowSource) -> Self {
        Self { gate, source }
    }
}

impl RequestPolicy for GatePolicy {
    fn check(&self, url: &str) -> Result<(), String> {
        let lower = url.to_ascii_lowercase();
        if lower == "about:blank" || lower.starts_with("data:") || lower.starts_with("blob:") {
            return Ok(());
        }
        let normal = if let Some(rest) = lower.strip_prefix("ws://") {
            format!("http://{rest}")
        } else if let Some(rest) = lower.strip_prefix("wss://") {
            format!("https://{rest}")
        } else {
            lower
        };
        let u = bosun_crawl::parse_url(&normal).ok_or_else(|| format!("not an http(s) URL: {url}"))?;
        let path = u.path.split('#').next().unwrap_or("/");
        self.gate
            .check(self.source, u.scheme, &u.host, u.port, path)
            .map(|_| ())
            .map_err(|e| e.to_string())
    }
}

/// A form as the DOM holds it, with `action` already resolved by the browser.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct FormSnapshot {
    pub action: String,
    pub method: String,
    pub enctype: String,
    pub fields: Vec<Field>,
}

/// What a page holds once its scripts have run.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct PageSnapshot {
    /// Where the page ended up (after redirects and `history.pushState`).
    pub url: String,
    pub title: String,
    /// Absolute link targets: anchors, area, frames, and what scripts added.
    pub links: Vec<String>,
    pub forms: Vec<FormSnapshot>,
    /// Requests the page made that the policy refused.
    pub blocked: Vec<String>,
    /// Requests the page made that the policy allowed.
    pub requests: u64,
    /// Those requests with what came back, for storing as flows.
    #[serde(default)]
    pub observed: Vec<crate::observe::Observed>,
}

pub const MAX_LINKS: usize = 5_000;
pub const MAX_FORMS: usize = 200;
pub const MAX_FIELDS: usize = 200;
const MAX_STR: usize = 4_096;

fn cap(v: Option<&Value>) -> String {
    v.and_then(Value::as_str)
        .unwrap_or("")
        .chars()
        .take(MAX_STR)
        .collect()
}

/// Read the JSON the in-page extraction script returns. The page wrote it, so it is untrusted: every list and
/// string is capped and any shape is tolerated.
pub fn parse_snapshot(text: &str) -> Result<PageSnapshot, BrowserError> {
    if text.len() > crate::cdp::MAX_MESSAGE {
        return Err(BrowserError::Protocol("page snapshot too large".into()));
    }
    let v: Value =
        serde_json::from_str(text).map_err(|e| BrowserError::Protocol(format!("page snapshot: {e}")))?;
    let list = |k: &str| v.get(k).and_then(Value::as_array).cloned().unwrap_or_default();
    let forms = list("forms")
        .iter()
        .take(MAX_FORMS)
        .map(|f| FormSnapshot {
            action: cap(f.get("action")),
            method: cap(f.get("method")).to_ascii_lowercase(),
            enctype: cap(f.get("enctype")),
            fields: f
                .get("fields")
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .take(MAX_FIELDS)
                        .map(|x| Field {
                            name: cap(x.get("name")),
                            value: cap(x.get("value")),
                            kind: cap(x.get("kind")),
                            submitted: x.get("submitted").and_then(Value::as_bool).unwrap_or(false),
                        })
                        .collect()
                })
                .unwrap_or_default(),
        })
        .collect();
    Ok(PageSnapshot {
        url: cap(v.get("url")),
        title: cap(v.get("title")),
        links: list("links")
            .iter()
            .take(MAX_LINKS)
            .filter_map(|l| l.as_str())
            .map(|s| s.chars().take(MAX_STR).collect())
            .collect(),
        forms,
        blocked: Vec::new(),
        requests: 0,
        observed: Vec::new(),
    })
}

pub trait BrowserEngine: Send + Sync + 'static {
    type Browser: Browser;
    /// Start (or connect to) a browser.
    fn launch(&self) -> impl Future<Output = Result<Self::Browser, BrowserError>> + Send;
}

pub trait Browser: Send + Sync + 'static {
    type Page: BrowserPage;
    /// A fresh, isolated page (own cookies and storage). Every request it makes goes through `policy`.
    fn new_page(
        &self,
        policy: Arc<dyn RequestPolicy>,
    ) -> impl Future<Output = Result<Self::Page, BrowserError>> + Send;
    /// Stop the browser. Pages still open are gone.
    fn close(&self) -> impl Future<Output = ()> + Send;
}

pub trait BrowserPage: Send + 'static {
    /// Load `url`, wait for it to settle, and report the DOM. Dropping the page discards its context.
    fn navigate(&mut self, url: &str) -> impl Future<Output = Result<PageSnapshot, BrowserError>> + Send;
    /// Load the probe's URL with the DOM XSS instrumentation injected first (which also sets `window.name` and the
    /// referrer and dispatches the message), and report which sinks were handed `canary` and whether a payload set
    /// the marker global to it.
    fn trace(
        &mut self,
        probe: &crate::domxss::Probe,
        canary: &str,
    ) -> impl Future<Output = Result<crate::domxss::Trace, BrowserError>> + Send;
    /// From a blank page, run `script` (an async function body that makes `fetch` calls to the origin of `target`)
    /// and report the exchanges the browser made, with the connection each came on. The policy is asked about
    /// every request; the page never reads a response.
    fn fetches(
        &mut self,
        target: &str,
        script: &str,
    ) -> impl Future<Output = Result<Vec<crate::observe::Observed>, BrowserError>> + Send;
    /// Load the login page at `url`, type `fill` into its form, submit it, and report every request the browser
    /// made on the way, with what came back. The policy is asked about each one. Fails when the page has no
    /// password field or no username field before it.
    fn login(
        &mut self,
        url: &str,
        fill: &crate::login::LoginFill,
    ) -> impl Future<Output = Result<Vec<crate::observe::Observed>, BrowserError>> + Send;
    /// Send `headers` with every request this page makes. A `Cookie` header becomes cookies for the host of `url`
    /// (so the page's own `Set-Cookie` can replace them); the rest go out as extra headers. Call it before the
    /// first load. The policy still decides which requests go out at all, so none reach a host it refuses.
    fn set_headers(
        &mut self,
        url: &str,
        headers: &[(String, String)],
    ) -> impl Future<Output = Result<(), BrowserError>> + Send;
    /// Load `url` and, one load per form, fill in and submit each form that a script handles (see
    /// [`crate::login::submit_script`]) with made-up values, then, one load per button, click the buttons that
    /// submission does not reach ([`crate::login::click_script`]), leaving out those `memory` no longer wants.
    /// Reports every request the browser made on the way. The policy is asked about each one. A page with no such
    /// form or button yields nothing.
    fn submit_forms(
        &mut self,
        url: &str,
        memory: &crate::clicks::ClickMemory,
    ) -> impl Future<Output = Result<Vec<crate::observe::Observed>, BrowserError>> + Send;
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn snapshot_tolerates_odd_shapes() {
        let s = parse_snapshot(
            r#"{"url":"http://a.test/","links":["http://a.test/x",5,null],"forms":[{"fields":7},3]}"#,
        )
        .unwrap();
        assert_eq!(s.links, vec!["http://a.test/x"]);
        assert_eq!(s.forms.len(), 2);
        assert!(parse_snapshot("nope").is_err());
        let many = format!(
            r#"{{"links":[{}]}}"#,
            vec!["\"http://a.test/\""; MAX_LINKS + 50].join(",")
        );
        assert_eq!(parse_snapshot(&many).unwrap().links.len(), MAX_LINKS);
    }

    proptest! {
        #[test]
        fn snapshot_never_panics(s in ".{0,300}") {
            let _ = parse_snapshot(&s);
        }
    }
}
