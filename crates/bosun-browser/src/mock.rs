//! Test doubles: a scripted CDP transport and an engine that serves a scripted site. Neither needs a browser.

use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use serde_json::Value;
use tokio::sync::mpsc;

use crate::domxss::Trace;
use crate::engine::{
    Browser, BrowserEngine, BrowserError, BrowserPage, FormSnapshot, PageSnapshot, RequestPolicy,
};
use crate::observe::Observed;
use crate::transport::{Connector, Transport};

/// A transport whose far end is a closure: every sent message is given to it as JSON, and the strings it
/// returns are what the "browser" says back.
type Handler = Box<dyn FnMut(&Value) -> Vec<String> + Send>;

pub struct ScriptedTransport {
    handler: Handler,
    tx: mpsc::UnboundedSender<String>,
    rx: mpsc::UnboundedReceiver<String>,
    closed: bool,
}

impl ScriptedTransport {
    pub fn new(handler: impl FnMut(&Value) -> Vec<String> + Send + 'static) -> Self {
        let (tx, rx) = mpsc::unbounded_channel();
        Self {
            handler: Box::new(handler),
            tx,
            rx,
            closed: false,
        }
    }

    /// Once its replies are read, `recv` reports the connection closed instead of waiting.
    pub fn closed(mut self) -> Self {
        self.closed = true;
        self
    }

    /// The default: `recv` waits for more. Here for readability in tests.
    pub fn hold_open(self) -> Self {
        self
    }
}

impl Transport for ScriptedTransport {
    async fn send(&mut self, text: String) -> Result<(), BrowserError> {
        let v: Value = serde_json::from_str(&text).map_err(|e| BrowserError::Protocol(e.to_string()))?;
        for r in (self.handler)(&v) {
            let _ = self.tx.send(r);
        }
        Ok(())
    }

    async fn recv(&mut self) -> Result<Option<String>, BrowserError> {
        if self.closed {
            return Ok(self.rx.try_recv().ok());
        }
        Ok(self.rx.recv().await)
    }
}

/// Hands out a fresh [`ScriptedTransport`] per connection.
pub struct ScriptedConnector {
    make: Box<dyn Fn() -> ScriptedTransport + Send + Sync>,
}

impl ScriptedConnector {
    pub fn new(make: impl Fn() -> ScriptedTransport + Send + Sync + 'static) -> Self {
        Self { make: Box::new(make) }
    }
}

impl Connector for ScriptedConnector {
    type Transport = ScriptedTransport;
    async fn connect(&self, _url: &str) -> Result<ScriptedTransport, BrowserError> {
        Ok((self.make)())
    }
}

/// One page of the scripted site, as the DOM looks after scripts have run.
#[derive(Debug, Clone, Default)]
pub struct MockPage {
    pub title: String,
    pub links: Vec<String>,
    pub forms: Vec<FormSnapshot>,
    /// Requests the page makes on its own while loading (scripts, images, XHR).
    pub subresources: Vec<String>,
    /// Answer with a redirect to this URL first.
    pub redirect_to: Option<String>,
    /// What the browser would report having exchanged (the page's own request is added by the engine).
    pub exchanges: Vec<Observed>,
    /// What the browser would report having exchanged when the forms a script handles are filled in and submitted.
    pub submitted: Vec<Observed>,
    /// Milliseconds the page takes to load, so a test can make one page finish after another.
    pub delay_ms: u64,
}

#[derive(Debug, Default)]
struct Stats {
    launches: AtomicUsize,
    closes: AtomicUsize,
    open_pages: AtomicUsize,
    max_open_pages: AtomicUsize,
    navigations: Mutex<Vec<String>>,
    headers: Mutex<Vec<(String, String)>>,
}

/// Plays a page's scripts for [`BrowserPage::trace`]: given the URL, the canary and the `window.name`, what the
/// instrumented sinks saw.
pub type Tracer = dyn Fn(&crate::domxss::Probe, &str) -> Trace + Send + Sync;

/// Plays a probe page's `fetch` calls for [`BrowserPage::fetches`]: given the target and the script, what the
/// browser saw.
pub type Fetcher = dyn Fn(&str, &str) -> Vec<Observed> + Send + Sync;

/// Plays a login form for [`BrowserPage::login`]: given the page URL and the credentials, what the browser saw.
pub type LoginPlayer = dyn Fn(&str, &crate::login::LoginFill) -> Vec<Observed> + Send + Sync;

#[derive(Clone, Default)]
struct LoginSlot(Option<Arc<LoginPlayer>>);

impl std::fmt::Debug for LoginSlot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("LoginSlot(..)")
    }
}

#[derive(Clone, Default)]
struct FetcherSlot(Option<Arc<Fetcher>>);

impl std::fmt::Debug for FetcherSlot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(if self.0.is_some() { "Fetcher(..)" } else { "None" })
    }
}

#[derive(Clone, Default)]
struct TracerSlot(Option<Arc<Tracer>>);

impl std::fmt::Debug for TracerSlot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(if self.0.is_some() { "Tracer(..)" } else { "None" })
    }
}

/// An engine over a map of URL to [`MockPage`]. Cloning shares the site and the counters.
#[derive(Debug, Clone, Default)]
pub struct MockEngine {
    site: Arc<HashMap<String, MockPage>>,
    stats: Arc<Stats>,
    tracer: TracerSlot,
    fetcher: FetcherSlot,
    login: LoginSlot,
}

impl MockEngine {
    pub fn new(pages: impl IntoIterator<Item = (String, MockPage)>) -> Self {
        Self {
            site: Arc::new(pages.into_iter().collect()),
            stats: Arc::default(),
            tracer: TracerSlot::default(),
            fetcher: FetcherSlot::default(),
            login: LoginSlot::default(),
        }
    }
    /// Make [`BrowserPage::trace`] answer with `f` (the policy is still asked about the URL first).
    #[must_use]
    pub fn with_tracer(
        mut self,
        f: impl Fn(&crate::domxss::Probe, &str) -> Trace + Send + Sync + 'static,
    ) -> Self {
        self.tracer = TracerSlot(Some(Arc::new(f)));
        self
    }
    /// Make [`BrowserPage::fetches`] answer with `f`.
    #[must_use]
    pub fn with_fetcher(mut self, f: impl Fn(&str, &str) -> Vec<Observed> + Send + Sync + 'static) -> Self {
        self.fetcher = FetcherSlot(Some(Arc::new(f)));
        self
    }
    /// Make [`BrowserPage::login`] answer with `f`.
    #[must_use]
    pub fn with_login(
        mut self,
        f: impl Fn(&str, &crate::login::LoginFill) -> Vec<Observed> + Send + Sync + 'static,
    ) -> Self {
        self.login = LoginSlot(Some(Arc::new(f)));
        self
    }
    pub fn launches(&self) -> usize {
        self.stats.launches.load(Ordering::SeqCst)
    }
    pub fn closes(&self) -> usize {
        self.stats.closes.load(Ordering::SeqCst)
    }
    pub fn max_open_pages(&self) -> usize {
        self.stats.max_open_pages.load(Ordering::SeqCst)
    }
    /// URLs asked of the browser, in order.
    /// The headers pages were told to send, in the order given.
    pub fn headers(&self) -> Vec<(String, String)> {
        self.stats
            .headers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub fn navigations(&self) -> Vec<String> {
        self.stats
            .navigations
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }
}

pub struct MockBrowser {
    engine: MockEngine,
}

pub struct MockBrowserPage {
    engine: MockEngine,
    policy: Arc<dyn RequestPolicy>,
}

impl BrowserEngine for MockEngine {
    type Browser = MockBrowser;
    async fn launch(&self) -> Result<MockBrowser, BrowserError> {
        self.stats.launches.fetch_add(1, Ordering::SeqCst);
        Ok(MockBrowser { engine: self.clone() })
    }
}

impl Browser for MockBrowser {
    type Page = MockBrowserPage;
    async fn new_page(&self, policy: Arc<dyn RequestPolicy>) -> Result<MockBrowserPage, BrowserError> {
        let s = &self.engine.stats;
        let n = s.open_pages.fetch_add(1, Ordering::SeqCst) + 1;
        s.max_open_pages.fetch_max(n, Ordering::SeqCst);
        Ok(MockBrowserPage {
            engine: self.engine.clone(),
            policy,
        })
    }
    async fn close(&self) {
        self.engine.stats.closes.fetch_add(1, Ordering::SeqCst);
    }
}

impl Drop for MockBrowserPage {
    fn drop(&mut self) {
        self.engine.stats.open_pages.fetch_sub(1, Ordering::SeqCst);
    }
}

impl BrowserPage for MockBrowserPage {
    async fn login(
        &mut self,
        url: &str,
        fill: &crate::login::LoginFill,
    ) -> Result<Vec<Observed>, BrowserError> {
        self.policy.check(url).map_err(BrowserError::Navigation)?;
        let f = self
            .engine
            .login
            .0
            .clone()
            .ok_or_else(|| BrowserError::Protocol("this mock has no login player".into()))?;
        let seen = f(url, fill);
        // The browser would have been refused these requests, so they do not appear.
        Ok(seen
            .into_iter()
            .filter(|o| self.policy.check(&o.url).is_ok())
            .collect())
    }

    async fn set_headers(&mut self, url: &str, headers: &[(String, String)]) -> Result<(), BrowserError> {
        self.policy.check(url).map_err(BrowserError::Navigation)?;
        self.engine
            .stats
            .headers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .extend(headers.iter().cloned());
        Ok(())
    }

    async fn submit_forms(
        &mut self,
        url: &str,
        _memory: &crate::clicks::ClickMemory,
    ) -> Result<Vec<Observed>, BrowserError> {
        self.policy.check(url).map_err(BrowserError::Navigation)?;
        let seen = self
            .engine
            .site
            .get(url)
            .map(|p| p.submitted.clone())
            .unwrap_or_default();
        // The browser would have been refused these requests, so they do not appear.
        Ok(seen
            .into_iter()
            .filter(|o| self.policy.check(&o.url).is_ok())
            .collect())
    }

    async fn fetches(&mut self, target: &str, script: &str) -> Result<Vec<Observed>, BrowserError> {
        self.policy.check(target).map_err(BrowserError::Navigation)?;
        let f = self
            .engine
            .fetcher
            .0
            .clone()
            .ok_or_else(|| BrowserError::Protocol("this mock has no fetcher".into()))?;
        Ok(f(target, script))
    }

    async fn trace(&mut self, probe: &crate::domxss::Probe, canary: &str) -> Result<Trace, BrowserError> {
        let url = probe.url.as_str();
        self.engine
            .stats
            .navigations
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(url.to_string());
        self.policy.check(url).map_err(BrowserError::Navigation)?;
        let f = self
            .engine
            .tracer
            .0
            .clone()
            .ok_or_else(|| BrowserError::Protocol("this mock has no tracer".into()))?;
        Ok(f(probe, canary))
    }

    async fn navigate(&mut self, url: &str) -> Result<PageSnapshot, BrowserError> {
        self.engine
            .stats
            .navigations
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(url.to_string());
        self.policy.check(url).map_err(BrowserError::Navigation)?;
        let mut at = url.to_string();
        let mut page = self.engine.site.get(&at);
        for _ in 0..5 {
            let Some(next) = page.and_then(|p| p.redirect_to.clone()) else {
                break;
            };
            self.policy.check(&next).map_err(BrowserError::Navigation)?;
            at = next;
            page = self.engine.site.get(&at);
        }
        let page = page.ok_or_else(|| BrowserError::Navigation(format!("404 {at}")))?;
        if page.delay_ms > 0 {
            tokio::time::sleep(std::time::Duration::from_millis(page.delay_ms)).await;
        }
        let (mut blocked, mut requests) = (Vec::new(), 0);
        for r in &page.subresources {
            match self.policy.check(r) {
                Ok(()) => requests += 1,
                Err(_) => blocked.push(r.clone()),
            }
        }
        Ok(PageSnapshot {
            url: at,
            title: page.title.clone(),
            links: page.links.clone(),
            forms: page.forms.clone(),
            blocked,
            requests,
            observed: page.exchanges.clone(),
        })
    }
}
