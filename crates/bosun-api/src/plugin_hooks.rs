//! Plugin hooks in the engine (WP-62): turning engine data into the contract in `bosun_plugin::hooks`, calling the
//! loaded plugins that answer a hook, and bounding what comes back.
//!
//! What a plugin returns is untrusted: it is parsed into the contract types (unknown fields refused), and every
//! field that lands in the project is truncated here. A plugin that fails, traps or runs out of fuel is logged and
//! skipped for that flow; it never stops the scanner or another plugin.
//!
//! A hook that asks for `http` is checked by the scope gate, and then sent by the engine's own send (`EngineNet`),
//! which asks the gate again.

use std::sync::{Arc, Weak};

use base64::Engine as _;
use bosun_checks::issue::{self, Spec};
use bosun_intruder::{MAX_ITEMS, PayloadSet, PayloadSource, Processing};
use bosun_model::{FlowDetail, FlowSource, RawResponse, Scheme, Target};
use bosun_plugin::hooks::{self as h, names};
use bosun_plugin::{Host, HttpRequest, Net, NetReply};
use bosun_scope::Pinned;
use bosun_store::{Confidence, NewIssue, Severity};

use crate::Inner;

/// Most of a message handed to a plugin; the rest is left out (the plugin's own input cap is 1 MiB).
const MAX_MESSAGE: usize = 256 * 1024;
const MAX_FINDINGS: usize = 16;

/// What a plugin's `http` capability sends with: the Repeater's engine, so the request goes through the gate again
/// (scope, stop switch, rate limits, address pinning), over a connection of its own, and is not recorded as a flow.
/// A hook runs on a thread that may not be in the runtime (the scanner's own), so the runtime handle is kept.
struct EngineNet {
    engine: bosun_http::Engine,
    handle: Option<tokio::runtime::Handle>,
}

impl EngineNet {
    fn new(inner: &Inner, fallback: Option<tokio::runtime::Handle>) -> Self {
        Self {
            engine: inner.repeater.clone(),
            handle: tokio::runtime::Handle::try_current().ok().or(fallback),
        }
    }
}

/// Most of a plugin's answer worth reading; the plugin crate cuts it again to its own limit.
const NET_MAX_RESPONSE: usize = 2 * 1024 * 1024;

impl Net for EngineNet {
    fn send(&self, pinned: &Pinned, req: &HttpRequest, body: &[u8]) -> Result<NetReply, String> {
        let handle = self.handle.as_ref().ok_or("no runtime to send with")?;
        let uri: http::Uri = req.url.parse().map_err(|_| "bad url".to_string())?;
        let path = uri.path_and_query().map_or("/", |p| p.as_str()).to_string();
        let method = req.method.to_ascii_uppercase();
        if method.is_empty() || !method.bytes().all(|b| b.is_ascii_alphabetic()) {
            return Err("bad method".into());
        }
        let bad = |s: &str| s.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0);
        let default_port = if pinned.scheme == Scheme::Https { 443 } else { 80 };
        let authority = if pinned.port == default_port {
            pinned.host.clone()
        } else {
            format!("{}:{}", pinned.host, pinned.port)
        };
        let mut raw = format!("{method} {path} HTTP/1.1\r\nHost: {authority}\r\n").into_bytes();
        for (k, v) in &req.headers {
            let lk = k.to_ascii_lowercase();
            // The framing and the connection are ours; a plugin cannot smuggle a second request or a bad length.
            if bad(k)
                || bad(v)
                || k.is_empty()
                || matches!(
                    lk.as_str(),
                    "host" | "content-length" | "transfer-encoding" | "connection"
                )
            {
                continue;
            }
            raw.extend_from_slice(format!("{k}: {v}\r\n").as_bytes());
        }
        raw.extend_from_slice(
            format!(
                "Connection: close\r\nAccept-Encoding: identity\r\nContent-Length: {}\r\n\r\n",
                body.len()
            )
            .as_bytes(),
        );
        raw.extend_from_slice(body);
        let opts = bosun_http::SendOptions {
            source: FlowSource::Plugin,
            verify_tls: true,
            total_timeout: std::time::Duration::from_secs(15),
            idle_timeout: std::time::Duration::from_secs(10),
            max_response: NET_MAX_RESPONSE,
            ..bosun_http::SendOptions::default()
        };
        let target = Target::new(pinned.scheme, pinned.host.clone(), pinned.port);
        let ex = handle
            .block_on(self.engine.send(&target, &raw, &opts))
            .map_err(|e| e.to_string())?;
        let r = RawResponse::parse(&ex.response).map_err(|_| "no usable response".to_string())?;
        let chunked = r.headers.iter().any(|(k, v)| {
            k.eq_ignore_ascii_case("transfer-encoding") && v.to_ascii_lowercase().ends_with(b"chunked")
        });
        let data = if chunked {
            bosun_crawl::dechunk(&r.body).unwrap_or_default()
        } else {
            r.body
        };
        let headers = r
            .headers
            .iter()
            .map(|(k, v)| (k.clone(), String::from_utf8_lossy(v).into_owned()))
            .collect();
        Ok((r.status, headers, data))
    }
}

fn clip(s: &str, n: usize) -> String {
    s.chars().take(n).collect()
}

fn encode(raw: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(&raw[..raw.len().min(MAX_MESSAGE)])
}

/// The contract's view of a recorded flow.
pub fn flow_for_plugin(f: &FlowDetail) -> h::Flow {
    let s = &f.summary;
    h::Flow {
        id: s.id,
        scheme: s.scheme.as_str().to_string(),
        host: s.host.clone(),
        port: s.port,
        method: s.method.clone(),
        path: clip(&s.path, 2048),
        status: s.status,
        request: encode(&f.request),
        response: f.response.as_deref().map(encode),
    }
}

fn severity(s: h::Severity) -> Severity {
    match s {
        h::Severity::Info => Severity::Info,
        h::Severity::Low => Severity::Low,
        h::Severity::Medium => Severity::Medium,
        h::Severity::High => Severity::High,
    }
}

fn confidence(c: h::Confidence) -> Confidence {
    match c {
        h::Confidence::Tentative => Confidence::Tentative,
        h::Confidence::Firm => Confidence::Firm,
        h::Confidence::Certain => Confidence::Certain,
    }
}

/// A finding as an issue. The rule is `plugin:<name>`, so an issue always says where it came from, and a plugin
/// cannot pose as a built-in rule.
fn to_issue(plugin: &str, flow: &FlowDetail, f: &h::Finding, now: i64) -> NewIssue {
    let rule = format!("plugin:{plugin}");
    issue::make(
        flow,
        &Spec {
            rule: &rule,
            title: &clip(&f.title, 200),
            severity: severity(f.severity),
            confidence: confidence(f.confidence),
            remediation: &clip(&f.remediation, 1000),
            cwe: &f.cwe[..f.cwe.len().min(8)],
            owasp: &[],
        },
        &clip(&f.key, 200),
        clip(&f.detail, 2000),
        Vec::new(),
        now,
    )
}

/// Run `passive_check` in every loaded plugin that lists it. Blocks (plugins run on the calling thread).
pub fn passive_check(
    inner: &Inner,
    flow: &FlowDetail,
    now: i64,
    handle: Option<tokio::runtime::Handle>,
) -> Vec<NewIssue> {
    let host = Host {
        gate: &inner.gate,
        net: &EngineNet::new(inner, handle),
    };
    let input = h::PassiveInput {
        flow: flow_for_plugin(flow),
    };
    let mut out = Vec::new();
    for name in inner.plugins.names() {
        let Some(p) = inner.plugins.get(&name) else {
            continue;
        };
        if !p.manifest().hooks.iter().any(|x| x == names::PASSIVE_CHECK) {
            continue;
        }
        match p.hook::<_, h::PassiveOutput>(names::PASSIVE_CHECK, &input, &host) {
            Ok(r) => out.extend(
                r.findings
                    .iter()
                    .take(MAX_FINDINGS)
                    .map(|f| to_issue(&name, flow, f, now)),
            ),
            Err(e) => {
                tracing::warn!(plugin = %name, flow = flow.summary.id, error = %e, "a plugin's passive check failed")
            }
        }
    }
    out
}

/// Install the passive hook in the proxy's scanners. The check holds the engine weakly, so it does not keep it
/// alive.
pub fn install(inner: &Arc<Inner>) {
    let weak: Weak<Inner> = Arc::downgrade(inner);
    let handle = tokio::runtime::Handle::try_current().ok();
    inner.proxy.extra_checks().set(Some(Arc::new(move |flow, now| {
        weak.upgrade()
            .map(|i| passive_check(&i, flow, now, handle.clone()))
            .unwrap_or_default()
    })));
}

/// The most plugin calls one Intruder request may cause across all its payload sets. Each call runs a fresh
/// instance of the module, so this bounds the time a start or a preview can take.
const MAX_PLUGIN_CALLS: usize = 20_000;

fn loaded(inner: &Inner, name: &str, hook: &str) -> Result<Arc<bosun_plugin::Plugin>, String> {
    let p = inner
        .plugins
        .get(name)
        .ok_or_else(|| format!("the plugin `{}` is not loaded", clip(name, 64)))?;
    if !p.manifest().hooks.iter().any(|x| x == hook) {
        return Err(format!(
            "the plugin `{}` does not answer `{hook}`",
            clip(name, 64)
        ));
    }
    Ok(p)
}

fn hook_error(name: &str, e: impl std::fmt::Display) -> String {
    format!(
        "the plugin `{}` failed: {}",
        clip(name, 64),
        clip(&e.to_string(), 300)
    )
}

/// Resolve the plugin parts of Intruder payload sets (a `plugin` source, `plugin` processing steps) into plain
/// payload lists, so the attack plan never calls a plugin. Blocks: run it from `spawn_blocking`. The error is a
/// message fit for the user; a plugin's output is bounded here (the number of payloads, and each payload's size
/// again by the plan).
pub fn expand_sets(inner: &Inner, sets: Vec<PayloadSet>) -> Result<Vec<PayloadSet>, String> {
    let host = Host {
        gate: &inner.gate,
        net: &EngineNet::new(inner, None),
    };
    let mut budget = MAX_PLUGIN_CALLS;
    let mut out = Vec::with_capacity(sets.len());
    for set in sets {
        let PayloadSet {
            mut source,
            processing,
        } = set;
        if let PayloadSource::Plugin { plugin, limit } = &source {
            let p = loaded(inner, plugin, names::PAYLOAD_GENERATE)?;
            let want = limit
                .map_or(MAX_ITEMS, |l| usize::try_from(l).unwrap_or(MAX_ITEMS))
                .min(MAX_ITEMS);
            let r: h::GenerateOutput = p
                .hook(names::PAYLOAD_GENERATE, &h::GenerateInput { limit: want }, &host)
                .map_err(|e| hook_error(plugin, e))?;
            source = PayloadSource::List {
                items: r.payloads.into_iter().take(want).collect(),
            };
        }
        if !processing.iter().any(|p| matches!(p, Processing::Plugin { .. })) {
            out.push(PayloadSet { source, processing });
            continue;
        }
        if matches!(source, PayloadSource::RecursiveGrep { .. }) {
            return Err("a recursive grep chain cannot use plugin processing".into());
        }
        // Everything before a plugin step runs in the engine as usual, then the plugin sees each result, and what
        // follows is applied to what the plugin returned.
        let mut segment: Vec<Processing> = Vec::new();
        for step in processing {
            let Processing::Plugin { plugin } = step else {
                segment.push(step);
                continue;
            };
            let p = loaded(inner, &plugin, names::PAYLOAD_PROCESS)?;
            let compiled = PayloadSet {
                source,
                processing: std::mem::take(&mut segment),
            }
            .compile()
            .map_err(|e| e.to_string())?;
            let n = usize::try_from(compiled.len()).unwrap_or(usize::MAX);
            if n > budget {
                return Err(format!(
                    "plugin processing is limited to {MAX_PLUGIN_CALLS} payloads in all; this set has {n}"
                ));
            }
            budget -= n;
            let mut items = Vec::with_capacity(n);
            for i in 0..compiled.len() {
                let Some(raw) = compiled.get(i) else { continue };
                let r: h::ProcessOutput = p
                    .hook(
                        names::PAYLOAD_PROCESS,
                        &h::ProcessInput {
                            payload: String::from_utf8_lossy(&raw).into_owned(),
                        },
                        &host,
                    )
                    .map_err(|e| hook_error(&plugin, e))?;
                items.push(r.payload);
            }
            source = PayloadSource::List { items };
        }
        out.push(PayloadSet {
            source,
            processing: segment,
        });
    }
    Ok(out)
}

// ---- The routes the UI uses -------------------------------------------------------------------------------

use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use bosun_store::Role;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::AppState;
use crate::auth::Caller;
use crate::security::reject;

type R = Result<Response, Response>;

/// Which way a message went.
#[derive(Debug, Clone, Copy, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "lowercase")]
#[schema(as = PluginDirection)]
pub enum Direction {
    Request,
    Response,
}

impl From<Direction> for h::Direction {
    fn from(d: Direction) -> Self {
        match d {
            Direction::Request => h::Direction::Request,
            Direction::Response => h::Direction::Response,
        }
    }
}

const MAX_VIEW_TEXT: usize = 64 * 1024;

async fn blocking<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> Result<T, Response> {
    tokio::task::spawn_blocking(f).await.map_err(|e| {
        tracing::error!(error = %e, "a plugin hook task failed");
        reject(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal error (see the server log)",
        )
    })
}

fn load_flow(st: &AppState, id: i64) -> Result<FlowDetail, Response> {
    match st.project().get_flow(id) {
        Ok(Some(f)) => Ok(f),
        Ok(None) => Err(reject(StatusCode::NOT_FOUND, "no such flow")),
        Err(e) => {
            tracing::error!(error = %e, "cannot read a flow for a plugin");
            Err(reject(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal error (see the server log)",
            ))
        }
    }
}

#[derive(Debug, Deserialize, ToSchema)]
#[schema(as = PluginViewBody)]
pub struct ViewBody {
    pub flow_id: i64,
    pub direction: Direction,
}

#[derive(Debug, Serialize, ToSchema)]
#[schema(as = PluginView)]
pub struct View {
    pub plugin: String,
    pub title: String,
    /// Plain text: show it as text.
    pub text: String,
}

#[derive(Debug, Serialize, ToSchema)]
#[schema(as = PluginViews)]
pub struct Views {
    pub views: Vec<View>,
}

/// Ask every loaded plugin that answers `message_view` to render one message of a flow. A plugin that has nothing to
/// show, or fails, is left out.
pub async fn view(State(st): State<AppState>, caller: Caller, Json(b): Json<ViewBody>) -> R {
    caller.require(Role::Viewer)?;
    let flow = load_flow(&st, b.flow_id)?;
    let raw = match b.direction {
        Direction::Request => Some(flow.request.clone()),
        Direction::Response => flow.response.clone(),
    };
    let Some(raw) = raw else {
        return Ok(Json(Views { views: Vec::new() }).into_response());
    };
    let inner = st.inner.clone();
    let dir: h::Direction = b.direction.into();
    let views = blocking(move || {
        let host = Host {
            gate: &inner.gate,
            net: &EngineNet::new(&inner, None),
        };
        let input = h::MessageInput {
            direction: dir,
            message: encode(&raw),
        };
        let mut out = Vec::new();
        for name in inner.plugins.names() {
            let Some(p) = inner.plugins.get(&name) else {
                continue;
            };
            if !p.manifest().hooks.iter().any(|x| x == names::MESSAGE_VIEW) {
                continue;
            }
            match p.hook::<_, h::ViewOutput>(names::MESSAGE_VIEW, &input, &host) {
                Ok(h::ViewOutput {
                    title: Some(title),
                    text,
                }) => out.push(View {
                    plugin: name.clone(),
                    title: clip(&title, 64),
                    text: clip(&text, MAX_VIEW_TEXT),
                }),
                Ok(_) => {}
                Err(e) => tracing::warn!(plugin = %name, error = %e, "a plugin's message view failed"),
            }
        }
        out
    })
    .await?;
    Ok(Json(Views { views }).into_response())
}

#[derive(Debug, Deserialize, ToSchema)]
#[schema(as = PluginEditBody)]
pub struct EditBody {
    pub plugin: String,
    pub direction: Direction,
    /// The raw message, base64.
    pub message: String,
}

#[derive(Debug, Serialize, ToSchema)]
#[schema(as = PluginEdited)]
pub struct Edited {
    /// The message the plugin wants sent instead (base64), or null to leave it as it is.
    pub message: Option<String>,
}

/// Run one plugin's `message_edit` over a message the user is about to send. The tool decides whether to use the
/// result; nothing is sent here.
pub async fn edit(State(st): State<AppState>, caller: Caller, Json(b): Json<EditBody>) -> R {
    caller.require(Role::Tester)?;
    let raw = base64::engine::general_purpose::STANDARD
        .decode(b.message.as_bytes())
        .map_err(|_| reject(StatusCode::BAD_REQUEST, "the message is not valid base64"))?;
    if raw.len() > MAX_MESSAGE {
        return Err(reject(
            StatusCode::PAYLOAD_TOO_LARGE,
            "the message is too large for a plugin",
        ));
    }
    let inner = st.inner.clone();
    let out = blocking(move || -> Result<h::EditOutput, String> {
        let p = loaded(&inner, &b.plugin, names::MESSAGE_EDIT)?;
        let host = Host {
            gate: &inner.gate,
            net: &EngineNet::new(&inner, None),
        };
        p.hook(
            names::MESSAGE_EDIT,
            &h::MessageInput {
                direction: b.direction.into(),
                message: encode(&raw),
            },
            &host,
        )
        .map_err(|e| hook_error(&b.plugin, e))
    })
    .await?
    .map_err(|m| reject(StatusCode::BAD_REQUEST, &m))?;
    // What comes back must be base64 and not larger than what a plugin may hand over.
    let message = match out.message {
        Some(m) => {
            let ok = base64::engine::general_purpose::STANDARD
                .decode(m.as_bytes())
                .is_ok_and(|v| v.len() <= 4 * MAX_MESSAGE);
            if !ok {
                return Err(reject(
                    StatusCode::BAD_REQUEST,
                    "the plugin returned an unusable message",
                ));
            }
            Some(m)
        }
        None => None,
    };
    Ok(Json(Edited { message }).into_response())
}

#[derive(Debug, Deserialize, ToSchema)]
#[schema(as = PluginActionBody)]
pub struct ActionBody {
    pub plugin: String,
    /// One of the `actions` ids the plugin's manifest lists.
    pub action: String,
    pub flow_id: i64,
}

#[derive(Debug, Serialize, ToSchema)]
#[schema(as = PluginActionResult)]
pub struct ActionResult {
    /// Plain text to show the user.
    pub message: String,
}

/// Run a plugin's menu action on a flow.
pub async fn action(State(st): State<AppState>, caller: Caller, Json(b): Json<ActionBody>) -> R {
    caller.require(Role::Tester)?;
    let flow = load_flow(&st, b.flow_id)?;
    let inner = st.inner.clone();
    let out = blocking(move || -> Result<h::ActionOutput, String> {
        let p = loaded(&inner, &b.plugin, names::CONTEXT_ACTION)?;
        if !p.manifest().actions.iter().any(|a| a.id == b.action) {
            return Err(format!("the plugin `{}` has no such action", clip(&b.plugin, 64)));
        }
        let host = Host {
            gate: &inner.gate,
            net: &EngineNet::new(&inner, None),
        };
        p.hook(
            names::CONTEXT_ACTION,
            &h::ActionInput {
                action: b.action.clone(),
                flow: flow_for_plugin(&flow),
            },
            &host,
        )
        .map_err(|e| hook_error(&b.plugin, e))
    })
    .await?
    .map_err(|m| reject(StatusCode::BAD_REQUEST, &m))?;
    Ok(Json(ActionResult {
        message: clip(&out.message, MAX_VIEW_TEXT),
    })
    .into_response())
}

#[derive(Debug, Deserialize, ToSchema)]
#[schema(as = PluginPanelBody)]
pub struct PanelBody {
    pub plugin: String,
    /// One of the `panels` ids the plugin's manifest lists.
    pub panel: String,
    /// The flow the user has open, when there is one.
    pub flow_id: Option<i64>,
}

#[derive(Debug, Serialize, ToSchema)]
#[schema(as = PluginPanelPage)]
pub struct PanelPage {
    /// Static markup for a frame that runs no script and reaches nothing (see the contract's `PanelOutput`).
    /// Never insert it into the page itself.
    pub html: String,
}

/// The most HTML one panel may be: more is cut off.
const MAX_PANEL_HTML: usize = 256 * 1024;

/// Draw a plugin's panel (the `ui_panel` hook) for the UI to show in a sandboxed frame.
pub async fn panel(State(st): State<AppState>, caller: Caller, Json(b): Json<PanelBody>) -> R {
    caller.require(Role::Viewer)?;
    let flow = match b.flow_id {
        Some(id) => Some(load_flow(&st, id)?),
        None => None,
    };
    let inner = st.inner.clone();
    let out = blocking(move || -> Result<h::PanelOutput, String> {
        let p = loaded(&inner, &b.plugin, names::UI_PANEL)?;
        if !p.manifest().panels.iter().any(|x| x.id == b.panel) {
            return Err(format!("the plugin `{}` has no such panel", clip(&b.plugin, 64)));
        }
        let host = Host {
            gate: &inner.gate,
            net: &EngineNet::new(&inner, None),
        };
        p.hook(
            names::UI_PANEL,
            &h::PanelInput {
                panel: b.panel.clone(),
                flow: flow.as_ref().map(flow_for_plugin),
            },
            &host,
        )
        .map_err(|e| hook_error(&b.plugin, e))
    })
    .await?
    .map_err(|m| reject(StatusCode::BAD_REQUEST, &m))?;
    let mut html = out.html;
    if html.len() > MAX_PANEL_HTML {
        let mut n = MAX_PANEL_HTML;
        while !html.is_char_boundary(n) {
            n -= 1;
        }
        html.truncate(n);
    }
    Ok(Json(PanelPage { html }).into_response())
}

#[derive(Debug, Deserialize, ToSchema)]
#[schema(as = PluginScanBody)]
pub struct ScanBody {
    pub plugin: String,
    pub flow_id: i64,
}

#[derive(Debug, Serialize, ToSchema)]
#[schema(as = PluginScanResult)]
pub struct ScanResult {
    /// How many findings the plugin reported (each is an issue named `plugin:<name>`; one already known is counted
    /// again, not duplicated).
    pub findings: usize,
}

/// Run a plugin's `active_check` from a flow: the plugin sends requests of its own, each through the scope gate, and
/// what it reports becomes issues. Started by the user, never by the proxy, so it needs the tester role.
pub async fn scan(State(st): State<AppState>, caller: Caller, Json(b): Json<ScanBody>) -> R {
    caller.require(Role::Tester)?;
    let flow = load_flow(&st, b.flow_id)?;
    let inner = st.inner.clone();
    let name = b.plugin.clone();
    let issues = blocking(move || -> Result<Vec<NewIssue>, String> {
        let p = loaded(&inner, &name, names::ACTIVE_CHECK)?;
        let host = Host {
            gate: &inner.gate,
            net: &EngineNet::new(&inner, None),
        };
        let out: h::ActiveOutput = p
            .hook(
                names::ACTIVE_CHECK,
                &h::ActiveInput {
                    flow: flow_for_plugin(&flow),
                },
                &host,
            )
            .map_err(|e| hook_error(&name, e))?;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_millis() as i64);
        Ok(out
            .findings
            .iter()
            .take(MAX_FINDINGS)
            .map(|f| to_issue(&name, &flow, f, now))
            .collect())
    })
    .await?
    .map_err(|m| reject(StatusCode::BAD_REQUEST, &m))?;
    let n = issues.len();
    st.project()
        .scan_commit(&[], &issues)
        .map_err(|e| reject(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()))?;
    Ok(Json(ScanResult { findings: n }).into_response())
}

#[cfg(test)]
mod tests {
    use super::*;
    use bosun_proxy::budget::MemoryBudget;
    use bosun_scope::{Gate, RuleSpec, Scope, ScopeSpec};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn net(scope: ScopeSpec) -> EngineNet {
        let gate = Gate::new(Scope::compile(scope).unwrap());
        EngineNet {
            engine: bosun_http::Engine::new(gate, MemoryBudget::new(64 << 20)),
            handle: Some(tokio::runtime::Handle::current()),
        }
    }

    fn pinned(port: u16) -> Pinned {
        Pinned {
            scheme: Scheme::Http,
            host: "127.0.0.1".into(),
            port,
            addrs: vec![([127, 0, 0, 1], port).into()],
        }
    }

    /// A plugin's request goes out as written (its own framing headers dropped), and its answer comes back with the
    /// chunking removed.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_plugin_request_is_sent_without_its_framing_headers_and_the_answer_is_decoded() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            let mut buf = vec![0u8; 4096];
            let n = s.read(&mut buf).await.unwrap();
            s.write_all(
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nX-A: b\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
            )
            .await
            .unwrap();
            buf.truncate(n);
            buf
        });
        let n = net(ScopeSpec {
            include: vec![RuleSpec {
                host: "127.0.0.1".into(),
                allow_private: true,
                ..Default::default()
            }],
            exclude: vec![],
        });
        let req = HttpRequest {
            method: "post".into(),
            url: format!("http://127.0.0.1:{port}/p?q=1"),
            headers: vec![
                ("X-Mine".into(), "1".into()),
                ("Content-Length".into(), "999".into()),
                ("Transfer-Encoding".into(), "chunked".into()),
                ("X-Bad".into(), "a\r\nInjected: 1".into()),
            ],
            body: String::new(),
        };
        let reply = tokio::task::spawn_blocking(move || n.send(&pinned(port), &req, b"abc"))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(reply.0, 200);
        assert_eq!(reply.2, b"hello");
        assert!(reply.1.iter().any(|(k, v)| k == "X-A" && v == "b"));
        let seen = String::from_utf8(server.await.unwrap()).unwrap();
        assert!(seen.starts_with("POST /p?q=1 HTTP/1.1\r\n"), "{seen}");
        assert!(seen.contains("X-Mine: 1\r\n"), "{seen}");
        assert!(seen.contains("Content-Length: 3\r\n"), "{seen}");
        assert!(
            !seen.contains("999") && !seen.contains("Injected") && !seen.contains("chunked"),
            "{seen}"
        );
        assert!(seen.ends_with("\r\n\r\nabc"), "{seen}");
    }

    /// The engine asks the gate again: a target outside the scope is refused even if the plugin layer let it by.
    #[tokio::test(flavor = "multi_thread")]
    async fn the_engine_refuses_what_the_gate_refuses() {
        let n = net(ScopeSpec::default());
        let req = HttpRequest {
            method: "GET".into(),
            url: "http://127.0.0.1:9/".into(),
            headers: vec![],
            body: String::new(),
        };
        let r = tokio::task::spawn_blocking(move || n.send(&pinned(9), &req, b""))
            .await
            .unwrap();
        assert!(r.is_err());
    }
}
