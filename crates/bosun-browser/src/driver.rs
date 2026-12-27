//! The CDP implementation of [`BrowserEngine`].
//!
//! One WebSocket per page, each with its own browser context (`disposeOnDetach`, so dropping the connection
//! discards cookies and storage). The session is sequential: `&mut self` calls read messages inline, so there is
//! no background reader to leak. While it waits it answers every `Fetch.requestPaused` through the
//! [`RequestPolicy`]: allowed requests continue, refused ones are failed inside the browser. WebSocket requests
//! (which `Fetch` does not see) are blocked outright with `Network.setBlockedURLs`.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use serde_json::{Value, json};
use tokio::time::{Instant, timeout_at};

use crate::cdp::{self, Incoming};
use crate::clicks::ClickMemory;
use crate::domxss::{self, Trace};
use crate::engine::{
    Browser, BrowserEngine, BrowserError, BrowserPage, PageSnapshot, RequestPolicy, parse_snapshot,
};
use crate::login::{self, LoginFill};
use crate::observe::{self, Observed, Recorder};
use crate::transport::{Connector, Transport};

/// Runs in the page after it settles and returns what the crawler needs as a JSON string.
pub const EXTRACT_JS: &str = r#"(() => {
  const links = [];
  for (const e of document.querySelectorAll('a[href],area[href],iframe[src],frame[src]')) {
    const u = e.href || e.src;
    if (typeof u === 'string') links.push(u);
  }
  // Single-page apps often route without an `href`: Angular's `routerLink` names the route. Where the app routes
  // by fragment (the address has `#/`) the route belongs after the `#`.
  const byHash = location.hash.startsWith('#/') || location.hash.startsWith('#!/');
  for (const e of document.querySelectorAll('[routerlink],[ng-reflect-router-link]')) {
    const r = e.getAttribute('routerlink') || e.getAttribute('ng-reflect-router-link');
    if (!r || r.length > 512) continue;
    try { links.push(new URL(byHash ? '#' + (r.startsWith('/') ? r : '/' + r) : r, location.href).href); } catch (_) {}
  }
  const forms = Array.from(document.forms).map(f => ({
    action: f.action, method: f.method, enctype: f.enctype,
    fields: Array.from(f.elements).filter(e => e.name).map(e => {
      const kind = e.tagName === 'TEXTAREA' ? 'textarea' : e.tagName === 'SELECT' ? 'select' : (e.type || 'text');
      const submitted = (kind === 'checkbox' || kind === 'radio') ? !!e.checked
        : !['button', 'submit', 'reset', 'file', 'image'].includes(kind);
      return { name: e.name, value: String(e.value || ''), kind, submitted };
    }),
  }));
  return JSON.stringify({ url: location.href, title: document.title, links, forms });
})()"#;

#[derive(Debug, Clone)]
pub struct CdpConfig {
    /// Browser-level DevTools URL, e.g. `ws://127.0.0.1:9222/devtools/browser/<id>`.
    pub ws_url: String,
    /// For one command, and for a page to load.
    pub timeout: Duration,
    /// How long scripts get to build the page after `load`.
    pub settle: Duration,
}

impl CdpConfig {
    pub fn new(ws_url: impl Into<String>) -> Self {
        Self {
            ws_url: ws_url.into(),
            timeout: Duration::from_secs(30),
            settle: Duration::from_millis(500),
        }
    }
}

/// An engine for a browser that is already listening on a DevTools endpoint.
pub struct CdpEngine<C: Connector> {
    connector: Arc<C>,
    cfg: CdpConfig,
}

impl<C: Connector> CdpEngine<C> {
    pub fn new(connector: C, cfg: CdpConfig) -> Self {
        Self {
            connector: Arc::new(connector),
            cfg,
        }
    }
}

pub struct CdpBrowser<C: Connector> {
    connector: Arc<C>,
    cfg: CdpConfig,
}

impl<C: Connector> BrowserEngine for CdpEngine<C> {
    type Browser = CdpBrowser<C>;
    async fn launch(&self) -> Result<CdpBrowser<C>, BrowserError> {
        // Prove the endpoint answers before the pool counts on it.
        drop(self.connector.connect(&self.cfg.ws_url).await?);
        Ok(CdpBrowser {
            connector: self.connector.clone(),
            cfg: self.cfg.clone(),
        })
    }
}

impl<C: Connector> Browser for CdpBrowser<C> {
    type Page = CdpPage<C::Transport>;
    async fn new_page(&self, policy: Arc<dyn RequestPolicy>) -> Result<Self::Page, BrowserError> {
        let t = self.connector.connect(&self.cfg.ws_url).await?;
        let mut s = Session::new(t, policy, self.cfg.timeout);
        let ctx = s
            .call("Target.createBrowserContext", json!({"disposeOnDetach": true}))
            .await?;
        let ctx = str_field(&ctx, "browserContextId")?;
        let target = s
            .call(
                "Target.createTarget",
                json!({"url": "about:blank", "browserContextId": ctx}),
            )
            .await?;
        let target = str_field(&target, "targetId")?;
        let att = s
            .call(
                "Target.attachToTarget",
                json!({"targetId": target, "flatten": true}),
            )
            .await?;
        s.session = Some(str_field(&att, "sessionId")?);
        s.call("Page.enable", json!({})).await?;
        s.call("Network.enable", json!({})).await?;
        s.call("Network.setBlockedURLs", json!({"urls": ["ws://*", "wss://*"]}))
            .await?;
        s.call("Fetch.enable", json!({"patterns": [{"urlPattern": "*"}]}))
            .await?;
        Ok(CdpPage {
            s,
            settle: self.cfg.settle,
            at: None,
        })
    }
    async fn close(&self) {}
}

fn str_field(v: &Value, k: &str) -> Result<String, BrowserError> {
    v.get(k)
        .and_then(Value::as_str)
        .map(str::to_string)
        .ok_or_else(|| BrowserError::Protocol(format!("no {k} in the reply")))
}

pub struct CdpPage<T: Transport> {
    s: Session<T>,
    settle: Duration,
    /// The URL last loaded, while the page is as that load left it.
    at: Option<String>,
}

impl<T: Transport + 'static> BrowserPage for CdpPage<T> {
    async fn navigate(&mut self, url: &str) -> Result<PageSnapshot, BrowserError> {
        self.load(url).await?;
        self.collect_bodies().await;
        let text = self.evaluate(EXTRACT_JS).await?;
        let mut snap = parse_snapshot(&text)?;
        snap.blocked = std::mem::take(&mut self.s.blocked);
        snap.requests = self.s.allowed;
        snap.observed = self.s.rec.take();
        Ok(snap)
    }

    async fn trace(&mut self, probe: &domxss::Probe, canary: &str) -> Result<Trace, BrowserError> {
        // Injected before the page's own scripts, and not subject to its CSP.
        let r = self
            .s
            .call(
                "Page.addScriptToEvaluateOnNewDocument",
                json!({"source": domxss::instrument_script(probe, canary)}),
            )
            .await?;
        let id = str_field(&r, "identifier")?;
        let loaded = self.load(&probe.url).await;
        let text = match loaded {
            Ok(()) => self.evaluate(domxss::READ_JS).await,
            Err(e) => Err(e),
        };
        // Best effort: the page is normally dropped next.
        let _ = self
            .s
            .call(
                "Page.removeScriptToEvaluateOnNewDocument",
                json!({"identifier": id}),
            )
            .await;
        domxss::parse_trace(&text?, canary)
    }

    async fn fetches(&mut self, target: &str, script: &str) -> Result<Vec<Observed>, BrowserError> {
        // The target is checked first (the blank page's own requests are checked as they are made, too).
        let policy = self.s.policy.clone();
        let t = target.to_string();
        match tokio::task::spawn_blocking(move || policy.check(&t)).await {
            Ok(Ok(())) => {}
            Ok(Err(why)) => return Err(BrowserError::Navigation(why)),
            Err(e) => return Err(BrowserError::Navigation(e.to_string())),
        }
        self.load("about:blank").await?;
        let r = self
            .s
            .call(
                "Runtime.evaluate",
                json!({"expression": script, "returnByValue": true, "awaitPromise": true}),
            )
            .await?;
        if r.get("exceptionDetails").is_some() {
            return Err(BrowserError::Protocol("the probe script failed".into()));
        }
        // Events that arrived after the last reply (the final response, its end).
        let end = Instant::now() + Duration::from_millis(200);
        while Instant::now() < end {
            if timeout_at(end, self.s.pump()).await.is_err() {
                break;
            }
        }
        Ok(self.s.rec.take())
    }

    async fn login(&mut self, url: &str, fill: &LoginFill) -> Result<Vec<Observed>, BrowserError> {
        self.load(url).await?;
        let answer = self.evaluate(&crate::login::fill_script(fill)).await?;
        match answer.as_str() {
            login::SUBMITTED => {}
            login::NO_PASSWORD_FIELD => {
                return Err(BrowserError::Protocol("the page has no password field".into()));
            }
            login::NO_USERNAME_FIELD => {
                return Err(BrowserError::Protocol(
                    "the page has no username field before its password field".into(),
                ));
            }
            _ => return Err(BrowserError::Protocol("the login form script failed".into())),
        }
        // The submit starts a navigation or a script request: keep answering requests until it has settled.
        self.s.loaded = false;
        let end = Instant::now() + self.settle * 2;
        while Instant::now() < end {
            match timeout_at(end, self.s.pump()).await {
                Err(_) => break,
                Ok(r) => r?,
            }
        }
        self.collect_bodies().await;
        Ok(self.s.rec.take())
    }

    async fn set_headers(&mut self, url: &str, headers: &[(String, String)]) -> Result<(), BrowserError> {
        let mut extra = serde_json::Map::new();
        for (k, v) in headers {
            if k.eq_ignore_ascii_case("cookie") {
                for c in v.split(';') {
                    let Some((n, val)) = c.trim().split_once('=') else {
                        continue;
                    };
                    if n.is_empty() {
                        continue;
                    }
                    let mut cookie = json!({"name": n, "value": val, "url": url, "path": "/"});
                    if url.starts_with("https:") {
                        // Required of a `__Host-` or `__Secure-` cookie.
                        cookie["secure"] = json!(true);
                    }
                    // A cookie the browser will not take costs that cookie, not the page. A lost connection shows
                    // at the next call.
                    let _ = self.s.call("Network.setCookie", cookie).await;
                }
            } else {
                extra.insert(k.clone(), Value::String(v.clone()));
            }
        }
        if !extra.is_empty() {
            self.s
                .call("Network.setExtraHTTPHeaders", json!({"headers": extra}))
                .await?;
        }
        Ok(())
    }

    async fn submit_forms(&mut self, url: &str, memory: &ClickMemory) -> Result<Vec<Observed>, BrowserError> {
        // The buttons are read from the page as `navigate` left it, so listing them costs no load.
        if self.at.as_deref() != Some(url) {
            self.load(url).await?;
        }
        let listed = self.evaluate(&login::list_buttons_script()).await?;
        let buttons: Vec<String> = serde_json::from_str(&listed).unwrap_or_default();
        let mut seen = Vec::new();
        for index in 0..login::MAX_SUBMITS {
            let script = login::submit_script(index);
            let Some(sent) = self
                .act(url, &script, login::SUBMITTED, memory, &mut seen)
                .await?
            else {
                break;
            };
            memory.learn(&sent);
        }
        let mut nth: HashMap<&str, usize> = HashMap::new();
        let mut clicks = 0;
        for button in buttons.iter().take(login::MAX_LISTED) {
            if clicks == login::MAX_CLICKS {
                break;
            }
            let n = nth.entry(button).or_default();
            let script = login::click_script(button, *n);
            *n += 1;
            if !memory.wanted(button) {
                continue;
            }
            if let Some(sent) = self.act(url, &script, login::CLICKED, memory, &mut seen).await? {
                memory.clicked(button, url, &sent);
                clicks += 1;
            }
        }
        Ok(seen)
    }
}

impl<T: Transport + 'static> CdpPage<T> {
    /// Load `url` afresh, run `script`, and if it answers `done` collect what the page sends for a while. Returns
    /// what was sent after the script ran, or `None` when it did not answer `done`; `seen` gets the load's requests
    /// too.
    async fn act(
        &mut self,
        url: &str,
        script: &str,
        done: &str,
        memory: &ClickMemory,
        seen: &mut Vec<Observed>,
    ) -> Result<Option<Vec<Observed>>, BrowserError> {
        // Loading `#/login` over a page already on the app only changes the fragment: no `load` event comes.
        self.load("about:blank").await?;
        self.load(url).await?;
        let loaded = self.s.rec.started();
        self.at = None;
        if self.evaluate(script).await? != done {
            return Ok(None);
        }
        self.s.loaded = false;
        let end = Instant::now() + self.settle * 2;
        while Instant::now() < end {
            match timeout_at(end, self.s.pump()).await {
                Err(_) => break,
                Ok(r) => r?,
            }
        }
        self.collect_bodies().await;
        let all = self.s.rec.take();
        let (after, before): (Vec<_>, Vec<_>) = all.iter().cloned().partition(|o| o.seq > loaded);
        memory.learn(&before);
        seen.extend(all);
        Ok(Some(after))
    }

    /// Navigate, wait for `load` and for scripts to settle, answering paused requests meanwhile.
    async fn load(&mut self, url: &str) -> Result<(), BrowserError> {
        // The document request is also paused and checked; checking here first saves the round trip and keeps
        // the reason.
        let policy = self.s.policy.clone();
        let u = url.to_string();
        match tokio::task::spawn_blocking(move || policy.check(&u)).await {
            Ok(Ok(())) => {}
            Ok(Err(why)) => return Err(BrowserError::Navigation(why)),
            Err(e) => return Err(BrowserError::Navigation(e.to_string())),
        }
        self.s.loaded = false;
        self.s.blocked.clear();
        self.s.allowed = 0;
        self.s.inflight.clear();
        self.s.rec.clear();
        self.at = None;
        let r = self.s.call("Page.navigate", json!({"url": url})).await?;
        if let Some(e) = r.get("errorText").and_then(Value::as_str) {
            return Err(BrowserError::Navigation(e.chars().take(200).collect()));
        }
        let deadline = Instant::now() + self.s.timeout;
        while !self.s.loaded {
            timeout_at(deadline, self.s.pump())
                .await
                .map_err(|_| BrowserError::Timeout(format!("loading {url}")))??;
        }
        // Keep answering requests while scripts run. A fixed wait loses pages that load their data late (a busy
        // machine, several tabs), so the crawl would see different links from one run to the next: wait for
        // requests still in flight too, up to a cap, then give the page one more quiet window to draw them.
        let cap = Instant::now() + self.settle * 8;
        loop {
            let settle_end = Instant::now() + self.settle;
            while Instant::now() < settle_end {
                if timeout_at(settle_end, self.s.pump()).await.is_err() {
                    break;
                }
            }
            if self.s.inflight.is_empty() {
                break;
            }
            while !self.s.inflight.is_empty() && Instant::now() < cap {
                let step = (Instant::now() + Duration::from_millis(100)).min(cap);
                // A timeout only means nothing arrived in this step.
                if let Ok(r) = timeout_at(step, self.s.pump()).await {
                    r?;
                }
            }
            if Instant::now() >= cap {
                break;
            }
        }
        self.at = Some(url.to_string());
        Ok(())
    }

    /// Run `expression` in the page and return the string it yields.
    async fn evaluate(&mut self, expression: &str) -> Result<String, BrowserError> {
        let r = self
            .s
            .call(
                "Runtime.evaluate",
                json!({"expression": expression, "returnByValue": true, "awaitPromise": false}),
            )
            .await?;
        if r.get("exceptionDetails").is_some() {
            return Err(BrowserError::Protocol("the page script failed".into()));
        }
        r.get("result")
            .and_then(|x| x.get("value"))
            .and_then(Value::as_str)
            .map(str::to_string)
            .ok_or_else(|| BrowserError::Protocol("no value from the page".into()))
    }

    /// Ask the browser for the bodies of the text responses it just loaded (what it holds is already decoded).
    /// A body that is gone, or a failure, only means that exchange is stored without one.
    async fn collect_bodies(&mut self) {
        let mut budget = observe::MAX_BODIES;
        for (id, index) in self.s.rec.wanted_bodies().into_iter().take(200) {
            if budget == 0 {
                break;
            }
            let Ok(r) = self
                .s
                .call("Network.getResponseBody", json!({"requestId": id}))
                .await
            else {
                continue;
            };
            let Some(text) = r.get("body").and_then(Value::as_str) else {
                continue;
            };
            // Binary bodies come base64-encoded; only text is kept.
            if r.get("base64Encoded").and_then(Value::as_bool) == Some(true) {
                continue;
            }
            let bytes = text.as_bytes().to_vec();
            budget = budget.saturating_sub(bytes.len().min(observe::MAX_BODY));
            self.s.rec.set_body(index, bytes);
        }
    }
}

/// One CDP connection.
pub struct Session<T: Transport> {
    t: T,
    next_id: u64,
    session: Option<String>,
    policy: Arc<dyn RequestPolicy>,
    timeout: Duration,
    loaded: bool,
    blocked: Vec<String>,
    allowed: u64,
    /// Requests the page has sent and not yet seen finish: a page that is still loading its data is not done.
    inflight: std::collections::HashSet<String>,
    rec: Recorder,
}

impl<T: Transport + 'static> Session<T> {
    pub fn new(t: T, policy: Arc<dyn RequestPolicy>, timeout: Duration) -> Self {
        Self {
            t,
            next_id: 0,
            session: None,
            policy,
            timeout,
            loaded: false,
            blocked: Vec::new(),
            allowed: 0,
            inflight: std::collections::HashSet::new(),
            rec: Recorder::default(),
        }
    }

    async fn send(&mut self, method: &str, params: Value) -> Result<u64, BrowserError> {
        self.next_id += 1;
        let id = self.next_id;
        self.t
            .send(cdp::encode_request(id, method, params, self.session.as_deref()))
            .await?;
        Ok(id)
    }

    /// Send a command and wait for its reply, answering paused requests meanwhile.
    pub async fn call(&mut self, method: &str, params: Value) -> Result<Value, BrowserError> {
        let id = self.send(method, params).await?;
        let deadline = Instant::now() + self.timeout;
        loop {
            let m = timeout_at(deadline, self.recv())
                .await
                .map_err(|_| BrowserError::Timeout(method.to_string()))??;
            match m {
                Incoming::Response { id: rid, result, .. } if rid == id => {
                    return result.map_err(|e| BrowserError::Protocol(format!("{method}: {e}")));
                }
                other => self.handle(other).await?,
            }
        }
    }

    /// Read and handle one message.
    async fn pump(&mut self) -> Result<(), BrowserError> {
        let m = self.recv().await?;
        self.handle(m).await
    }

    async fn recv(&mut self) -> Result<Incoming, BrowserError> {
        match self.t.recv().await? {
            None => Err(BrowserError::Transport(
                "the browser closed the connection".into(),
            )),
            Some(text) => cdp::parse_message(&text).map_err(|e| BrowserError::Protocol(e.to_string())),
        }
    }

    async fn handle(&mut self, m: Incoming) -> Result<(), BrowserError> {
        let Incoming::Event {
            method,
            session,
            params,
        } = m
        else {
            return Ok(()); // a late reply to something nobody waits for
        };
        if self.session.is_some() && session != self.session {
            return Ok(());
        }
        match method.as_str() {
            "Page.loadEventFired" => self.loaded = true,
            m if m.starts_with("Network.") => {
                let id = params.get("requestId").and_then(Value::as_str).unwrap_or("");
                match m {
                    "Network.requestWillBeSent" => {
                        self.inflight.insert(id.to_string());
                    }
                    "Network.loadingFinished" | "Network.loadingFailed" => {
                        self.inflight.remove(id);
                    }
                    _ => {}
                }
                self.rec.event(m, &params);
            }
            "Fetch.requestPaused" => {
                let Some((rid, url)) = cdp::paused_request(&params) else {
                    return Ok(());
                };
                let policy = self.policy.clone();
                let u = url.clone();
                let verdict = tokio::task::spawn_blocking(move || policy.check(&u))
                    .await
                    .unwrap_or_else(|e| Err(e.to_string()));
                // Fail closed: only an explicit `Ok` lets a request out.
                if verdict.is_ok() {
                    self.allowed += 1;
                    self.send("Fetch.continueRequest", json!({"requestId": rid}))
                        .await?;
                } else {
                    if self.blocked.len() < 1_000 {
                        self.blocked.push(url);
                    }
                    self.send(
                        "Fetch.failRequest",
                        json!({"requestId": rid, "errorReason": "BlockedByClient"}),
                    )
                    .await?;
                }
            }
            _ => {}
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::*;
    use crate::mock::{ScriptedConnector, ScriptedTransport};

    struct Allow(&'static str);
    impl RequestPolicy for Allow {
        fn check(&self, url: &str) -> Result<(), String> {
            if url.starts_with(self.0) {
                Ok(())
            } else {
                Err(format!("{url} refused"))
            }
        }
    }

    /// A browser that answers the setup commands, then on Page.navigate pauses one allowed and one refused
    /// request, fires load, and returns a scripted DOM.
    fn browser(log: Arc<Mutex<Vec<Value>>>) -> impl FnMut(&Value) -> Vec<String> + Send + 'static {
        move |m| {
            log.lock().unwrap().push(m.clone());
            let id = m["id"].clone();
            let method = m["method"].as_str().unwrap_or("");
            let reply = |result: Value| {
                json!({"id": id, "result": result, "sessionId": m.get("sessionId")}).to_string()
            };
            let ev = |method: &str, params: Value| {
                json!({"method": method, "params": params, "sessionId": "S1"}).to_string()
            };
            match method {
                "Target.createBrowserContext" => vec![reply(json!({"browserContextId": "C"}))],
                "Target.createTarget" => vec![reply(json!({"targetId": "T"}))],
                "Target.attachToTarget" => vec![reply(json!({"sessionId": "S1"}))],
                "Page.navigate" => vec![
                    reply(json!({"frameId": "F"})),
                    ev(
                        "Fetch.requestPaused",
                        json!({"requestId": "r1", "request": {"url": "http://ok.test/app.js"}}),
                    ),
                    ev(
                        "Fetch.requestPaused",
                        json!({"requestId": "r2", "request": {"url": "http://evil.test/t.gif"}}),
                    ),
                    ev("Page.loadEventFired", json!({})),
                ],
                "Runtime.evaluate" => {
                    let dom = json!({"url": "http://ok.test/", "title": "T", "links": ["http://ok.test/js-link"], "forms": []});
                    vec![reply(
                        json!({"result": {"type": "string", "value": dom.to_string()}}),
                    )]
                }
                _ => vec![reply(json!({}))],
            }
        }
    }

    #[tokio::test]
    async fn page_flow_gates_browser_requests() {
        let log = Arc::new(Mutex::new(Vec::new()));
        let conn = ScriptedConnector::new({
            let log = log.clone();
            move || ScriptedTransport::new(browser(log.clone()))
        });
        let mut cfg = CdpConfig::new("ws://127.0.0.1:1/devtools/browser/x");
        cfg.settle = Duration::ZERO;
        let engine = CdpEngine::new(conn, cfg);
        let b = engine.launch().await.unwrap();
        let mut p = b.new_page(Arc::new(Allow("http://ok.test"))).await.unwrap();
        let snap = p.navigate("http://ok.test/").await.unwrap();
        assert_eq!(snap.links, vec!["http://ok.test/js-link"]);
        assert_eq!(snap.blocked, vec!["http://evil.test/t.gif"]);
        assert_eq!(snap.requests, 1);

        let sent = log.lock().unwrap().clone();
        let find = |m: &str, rid: &str| {
            sent.iter()
                .any(|x| x["method"] == m && x["params"]["requestId"] == rid)
        };
        assert!(find("Fetch.continueRequest", "r1"));
        assert!(find("Fetch.failRequest", "r2"));
        assert!(!find("Fetch.continueRequest", "r2"));
        // Setup: sandboxed context, interception on, websockets blocked.
        let methods: Vec<_> = sent.iter().filter_map(|x| x["method"].as_str()).collect();
        for m in [
            "Target.createBrowserContext",
            "Fetch.enable",
            "Network.setBlockedURLs",
        ] {
            assert!(methods.contains(&m), "{m}");
        }
    }

    /// The scripted browser, plus one request the page sends after `load` (finished or never answered).
    fn with_late_request(
        log: Arc<Mutex<Vec<Value>>>,
        finish: bool,
    ) -> impl FnMut(&Value) -> Vec<String> + Send + 'static {
        let mut inner = browser(log);
        move |m| {
            let mut out = inner(m);
            if m["method"] == "Page.navigate" {
                let ev = |method: &str| {
                    json!({"method": method, "params": {"requestId": "late"}, "sessionId": "S1"}).to_string()
                };
                out.push(ev("Network.requestWillBeSent"));
                if finish {
                    out.push(ev("Network.loadingFinished"));
                }
            }
            out
        }
    }

    async fn navigate_taking(finish: bool) -> Duration {
        let log = Arc::new(Mutex::new(Vec::new()));
        let conn = ScriptedConnector::new({
            let log = log.clone();
            move || ScriptedTransport::new(with_late_request(log.clone(), finish))
        });
        let mut cfg = CdpConfig::new("ws://127.0.0.1:1/devtools/browser/x");
        cfg.settle = Duration::from_millis(50);
        let engine = CdpEngine::new(conn, cfg);
        let b = engine.launch().await.unwrap();
        let mut p = b.new_page(Arc::new(Allow("http://ok.test"))).await.unwrap();
        let t = std::time::Instant::now();
        p.navigate("http://ok.test/").await.unwrap();
        t.elapsed()
    }

    #[tokio::test]
    async fn a_page_with_a_request_still_in_flight_is_given_longer_to_settle_than_one_without() {
        let quiet = navigate_taking(true).await;
        let busy = navigate_taking(false).await;
        // Quiet: one settle window (50 ms). Busy: waits for the request up to the cap (8 windows).
        assert!(quiet < Duration::from_millis(200), "{quiet:?}");
        assert!(busy >= Duration::from_millis(350), "{busy:?}");
    }

    #[tokio::test]
    async fn a_cookie_header_becomes_cookies_for_the_host_and_other_headers_go_out_as_extras() {
        let log = Arc::new(Mutex::new(Vec::new()));
        let conn = ScriptedConnector::new({
            let log = log.clone();
            move || ScriptedTransport::new(browser(log.clone()))
        });
        let mut cfg = CdpConfig::new("ws://127.0.0.1:1/devtools/browser/x");
        cfg.settle = Duration::ZERO;
        let engine = CdpEngine::new(conn, cfg);
        let b = engine.launch().await.unwrap();
        let mut p = b.new_page(Arc::new(Allow("http://ok.test"))).await.unwrap();
        p.set_headers(
            "http://ok.test/app",
            &[
                ("Cookie".into(), "JSESSIONID=abc; theme=dark".into()),
                ("X-Test".into(), "1".into()),
            ],
        )
        .await
        .unwrap();
        let sent = log.lock().unwrap().clone();
        let cookies: Vec<_> = sent
            .iter()
            .filter(|x| x["method"] == "Network.setCookie")
            .map(|x| {
                (
                    x["params"]["name"].as_str().unwrap().to_string(),
                    x["params"]["url"].as_str().unwrap().to_string(),
                )
            })
            .collect();
        assert_eq!(
            cookies,
            vec![
                ("JSESSIONID".to_string(), "http://ok.test/app".to_string()),
                ("theme".to_string(), "http://ok.test/app".to_string())
            ]
        );
        let extra = sent
            .iter()
            .find(|x| x["method"] == "Network.setExtraHTTPHeaders")
            .unwrap();
        assert_eq!(extra["params"]["headers"], json!({"X-Test": "1"}));
    }

    #[tokio::test]
    async fn a_cookie_the_browser_refuses_costs_only_itself() {
        let log = Arc::new(Mutex::new(Vec::new()));
        let conn = ScriptedConnector::new({
            let log = log.clone();
            move || {
                let mut inner = browser(log.clone());
                let log = log.clone();
                ScriptedTransport::new(move |m| {
                    if m["method"] == "Network.setCookie" && m["params"]["name"] == "bad" {
                        log.lock().unwrap().push(m.clone());
                        let error = json!({"code": -32602, "message": "Sanitizing cookie failed"});
                        return vec![
                            json!({"id": m["id"], "sessionId": m["sessionId"], "error": error}).to_string(),
                        ];
                    }
                    inner(m)
                })
            }
        });
        let mut cfg = CdpConfig::new("ws://127.0.0.1:1/devtools/browser/x");
        cfg.settle = Duration::ZERO;
        let engine = CdpEngine::new(conn, cfg);
        let b = engine.launch().await.unwrap();
        let mut p = b.new_page(Arc::new(Allow("https://ok.test"))).await.unwrap();
        p.set_headers(
            "https://ok.test/app",
            &[
                ("Cookie".into(), "bad=1; __Host-sid=abc".into()),
                ("X-Test".into(), "1".into()),
            ],
        )
        .await
        .unwrap();
        let sent = log.lock().unwrap().clone();
        // A `__Host-` cookie is only taken marked secure and for the whole host.
        let host = sent.iter().find(|x| x["params"]["name"] == "__Host-sid").unwrap();
        assert_eq!(host["params"]["secure"], json!(true));
        assert_eq!(host["params"]["path"], json!("/"));
        assert!(sent.iter().any(|x| x["method"] == "Network.setExtraHTTPHeaders"));
    }

    #[tokio::test]
    async fn a_trace_injects_the_script_first_and_reads_the_record_back() {
        let log = Arc::new(Mutex::new(Vec::new()));
        let conn = ScriptedConnector::new({
            let log = log.clone();
            move || {
                let mut inner = browser(log.clone());
                let log = log.clone();
                ScriptedTransport::new(move |m| {
                    let method = m["method"].as_str().unwrap_or("");
                    let id = m["id"].clone();
                    match method {
                        "Page.addScriptToEvaluateOnNewDocument" => {
                            log.lock().unwrap().push(m.clone());
                            vec![json!({"id": id, "result": {"identifier": "I1"}, "sessionId": m.get("sessionId")}).to_string()]
                        }
                        "Runtime.evaluate" => {
                            log.lock().unwrap().push(m.clone());
                            let rec = json!({"hits": [{"sink": "innerHTML", "value": "x bsn1x1 y"}], "ran": "bsn1x1"});
                            vec![json!({"id": id, "result": {"result": {"type": "string", "value": rec.to_string()}}, "sessionId": m.get("sessionId")}).to_string()]
                        }
                        _ => inner(m),
                    }
                })
            }
        });
        let mut cfg = CdpConfig::new("ws://127.0.0.1:1/devtools/browser/x");
        cfg.settle = Duration::ZERO;
        let engine = CdpEngine::new(conn, cfg);
        let b = engine.launch().await.unwrap();
        let mut p = b.new_page(Arc::new(Allow("http://ok.test"))).await.unwrap();
        let probe = |url: &str, name: Option<&str>| domxss::Probe {
            url: url.into(),
            window_name: name.map(String::from),
            ..Default::default()
        };
        let t = p
            .trace(&probe("http://ok.test/#bsn1x1", Some("bsn1x1")), "bsn1x1")
            .await
            .unwrap();
        assert_eq!(t.hits.len(), 1);
        assert!(t.ran);
        let sent = log.lock().unwrap().clone();
        let at = |m: &str| sent.iter().position(|x| x["method"] == m);
        // The script goes in before the navigation, and the record is read after it.
        assert!(at("Page.addScriptToEvaluateOnNewDocument") < at("Page.navigate"));
        assert!(at("Page.navigate") < at("Runtime.evaluate"));
        assert!(at("Page.removeScriptToEvaluateOnNewDocument").is_some());
        let src = sent[at("Page.addScriptToEvaluateOnNewDocument").unwrap()]["params"]["source"]
            .as_str()
            .unwrap()
            .to_string();
        assert!(src.contains("\"bsn1x1\""));
        // A URL the policy refuses is not loaded.
        let e = p.trace(&probe("http://evil.test/", None), "c").await.unwrap_err();
        assert!(matches!(e, BrowserError::Navigation(_)));
    }

    #[tokio::test]
    async fn network_events_become_observed_exchanges_with_text_bodies() {
        let conn = ScriptedConnector::new(|| {
            ScriptedTransport::new(move |m| {
                let id = m["id"].clone();
                let reply = |result: Value| {
                    json!({"id": id, "result": result, "sessionId": m.get("sessionId")}).to_string()
                };
                let ev = |method: &str, params: Value| {
                    json!({"method": method, "params": params, "sessionId": "S1"}).to_string()
                };
                match m["method"].as_str().unwrap_or("") {
                    "Target.createBrowserContext" => vec![reply(json!({"browserContextId": "C"}))],
                    "Target.createTarget" => vec![reply(json!({"targetId": "T"}))],
                    "Target.attachToTarget" => vec![reply(json!({"sessionId": "S1"}))],
                    "Page.navigate" => vec![
                        reply(json!({"frameId": "F"})),
                        ev(
                            "Network.requestWillBeSent",
                            json!({"requestId": "n1", "timestamp": 5.0, "type": "Document",
                            "request": {"url": "http://ok.test/", "method": "GET", "headers": {"Accept": "*/*"}}}),
                        ),
                        ev(
                            "Network.responseReceived",
                            json!({"requestId": "n1", "response":
                            {"status": 200, "mimeType": "text/html", "headers": {"Content-Type": "text/html"}}}),
                        ),
                        ev(
                            "Network.loadingFinished",
                            json!({"requestId": "n1", "timestamp": 5.5, "encodedDataLength": 77}),
                        ),
                        ev(
                            "Network.requestWillBeSent",
                            json!({"requestId": "n2", "timestamp": 5.1, "type": "Image",
                            "request": {"url": "http://ok.test/a.png", "method": "GET"}}),
                        ),
                        ev(
                            "Network.responseReceived",
                            json!({"requestId": "n2", "response": {"status": 200, "mimeType": "image/png"}}),
                        ),
                        ev(
                            "Network.loadingFinished",
                            json!({"requestId": "n2", "encodedDataLength": 10}),
                        ),
                        ev("Page.loadEventFired", json!({})),
                    ],
                    "Network.getResponseBody" => {
                        assert_eq!(m["params"]["requestId"], "n1", "only text is asked for");
                        vec![reply(json!({"body": "<p>hi</p>", "base64Encoded": false}))]
                    }
                    "Runtime.evaluate" => {
                        let dom =
                            json!({"url": "http://ok.test/#/x", "title": "T", "links": [], "forms": []});
                        vec![reply(
                            json!({"result": {"type": "string", "value": dom.to_string()}}),
                        )]
                    }
                    _ => vec![reply(json!({}))],
                }
            })
        });
        let mut cfg = CdpConfig::new("ws://127.0.0.1:1/x");
        cfg.settle = Duration::ZERO;
        let b = CdpEngine::new(conn, cfg).launch().await.unwrap();
        let mut p = b.new_page(Arc::new(Allow("http://ok.test"))).await.unwrap();
        let snap = p.navigate("http://ok.test/").await.unwrap();
        assert_eq!(snap.observed.len(), 2);
        let (doc, img) = (&snap.observed[0], &snap.observed[1]);
        assert_eq!((doc.status, doc.bytes, doc.duration_ms), (Some(200), 77, 500));
        assert_eq!(doc.body, b"<p>hi</p>");
        assert_eq!((img.resource.as_str(), img.bytes), ("Image", 10));
        assert!(img.body.is_empty());
    }

    #[tokio::test]
    async fn a_login_types_the_credentials_and_reports_what_the_form_sent() {
        let sent_scripts = Arc::new(Mutex::new(Vec::new()));
        let conn = ScriptedConnector::new({
            let sent = sent_scripts.clone();
            move || {
                let sent = sent.clone();
                ScriptedTransport::new(move |m| {
                    let id = m["id"].clone();
                    let reply = |result: Value| {
                        json!({"id": id, "result": result, "sessionId": m.get("sessionId")}).to_string()
                    };
                    let ev = |method: &str, params: Value| {
                        json!({"method": method, "params": params, "sessionId": "S1"}).to_string()
                    };
                    match m["method"].as_str().unwrap_or("") {
                        "Target.createBrowserContext" => vec![reply(json!({"browserContextId": "C"}))],
                        "Target.createTarget" => vec![reply(json!({"targetId": "T"}))],
                        "Target.attachToTarget" => vec![reply(json!({"sessionId": "S1"}))],
                        "Page.navigate" => vec![
                            reply(json!({"frameId": "F"})),
                            ev("Page.loadEventFired", json!({})),
                        ],
                        "Runtime.evaluate" => {
                            sent.lock()
                                .unwrap()
                                .push(m["params"]["expression"].as_str().unwrap().to_string());
                            // The form's POST is made as the script submits it.
                            vec![
                                ev(
                                    "Network.requestWillBeSent",
                                    json!({"requestId": "p1", "timestamp": 1.0, "type": "Document",
                                    "request": {"url": "http://ok.test/session", "method": "POST",
                                    "headers": {"Content-Type": "application/x-www-form-urlencoded"},
                                    "postData": "u=alice&p=hunter22"}}),
                                ),
                                reply(json!({"result": {"type": "string", "value": "submitted"}})),
                            ]
                        }
                        _ => vec![reply(json!({}))],
                    }
                })
            }
        });
        let mut cfg = CdpConfig::new("ws://127.0.0.1:1/x");
        cfg.settle = Duration::ZERO;
        let b = CdpEngine::new(conn, cfg).launch().await.unwrap();
        let mut p = b.new_page(Arc::new(Allow("http://ok.test"))).await.unwrap();
        let fill = LoginFill {
            username: "alice".into(),
            password: "hunter22".into(),
        };
        let seen = p.login("http://ok.test/login", &fill).await.unwrap();
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0].method, "POST");
        assert_eq!(seen[0].post_data.as_deref(), Some("u=alice&p=hunter22"));
        let script = sent_scripts.lock().unwrap()[0].clone();
        assert!(script.contains(r#""hunter22""#) && script.contains(r#""alice""#));
        // A login page the policy refuses is not loaded.
        let e = p.login("http://evil.test/login", &fill).await.unwrap_err();
        assert!(matches!(e, BrowserError::Navigation(_)));
    }

    #[tokio::test]
    async fn a_page_without_a_password_field_is_an_error() {
        let conn = ScriptedConnector::new(|| {
            ScriptedTransport::new(|m| {
                let id = m["id"].clone();
                let reply = |result: Value| {
                    json!({"id": id, "result": result, "sessionId": m.get("sessionId")}).to_string()
                };
                match m["method"].as_str().unwrap_or("") {
                    "Target.createBrowserContext" => vec![reply(json!({"browserContextId": "C"}))],
                    "Target.createTarget" => vec![reply(json!({"targetId": "T"}))],
                    "Target.attachToTarget" => vec![reply(json!({"sessionId": "S1"}))],
                    "Page.navigate" => vec![
                        reply(json!({"frameId": "F"})),
                        json!({"method": "Page.loadEventFired", "params": {}, "sessionId": "S1"}).to_string(),
                    ],
                    "Runtime.evaluate" => {
                        vec![reply(
                            json!({"result": {"type": "string", "value": "no_password_field"}}),
                        )]
                    }
                    _ => vec![reply(json!({}))],
                }
            })
        });
        let mut cfg = CdpConfig::new("ws://127.0.0.1:1/x");
        cfg.settle = Duration::ZERO;
        let b = CdpEngine::new(conn, cfg).launch().await.unwrap();
        let mut p = b.new_page(Arc::new(Allow("http://ok.test"))).await.unwrap();
        let fill = LoginFill {
            username: "alice".into(),
            password: "hunter22".into(),
        };
        let e = p.login("http://ok.test/", &fill).await.unwrap_err();
        assert!(e.to_string().contains("no password field"), "{e}");
    }

    #[tokio::test]
    async fn refused_navigation_sends_nothing() {
        let log = Arc::new(Mutex::new(Vec::new()));
        let conn = ScriptedConnector::new({
            let log = log.clone();
            move || ScriptedTransport::new(browser(log.clone()))
        });
        let engine = CdpEngine::new(conn, CdpConfig::new("ws://127.0.0.1:1/x"));
        let b = engine.launch().await.unwrap();
        let mut p = b.new_page(Arc::new(Allow("http://ok.test"))).await.unwrap();
        let err = p.navigate("http://evil.test/").await.unwrap_err();
        assert!(matches!(err, BrowserError::Navigation(_)));
        assert!(!log.lock().unwrap().iter().any(|x| x["method"] == "Page.navigate"));
    }

    #[tokio::test]
    async fn garbage_and_closed_connections_are_errors() {
        let conn = ScriptedConnector::new(|| ScriptedTransport::new(|_m| vec!["not json".to_string()]));
        let engine = CdpEngine::new(conn, CdpConfig::new("ws://127.0.0.1:1/x"));
        let b = engine.launch().await.unwrap();
        let r = b.new_page(Arc::new(Allow("http://"))).await;
        assert!(matches!(r, Err(BrowserError::Protocol(_))));

        let conn = ScriptedConnector::new(|| ScriptedTransport::new(|_m| Vec::new()).closed());
        let engine = CdpEngine::new(conn, CdpConfig::new("ws://127.0.0.1:1/x"));
        let b = engine.launch().await.unwrap();
        let r = b.new_page(Arc::new(Allow("http://"))).await;
        assert!(matches!(r, Err(BrowserError::Transport(_))));
    }

    #[tokio::test]
    async fn silent_browser_times_out() {
        let conn = ScriptedConnector::new(|| ScriptedTransport::new(|_m| Vec::new()).hold_open());
        let mut cfg = CdpConfig::new("ws://127.0.0.1:1/x");
        cfg.timeout = Duration::from_millis(50);
        let engine = CdpEngine::new(conn, cfg);
        let b = engine.launch().await.unwrap();
        let r = b.new_page(Arc::new(Allow("http://"))).await;
        assert!(matches!(r, Err(BrowserError::Timeout(_))));
    }
}
