//! The project's out-of-band (OAST) session (WP-59): one per project, started on first use and shared by Repeater,
//! Intruder and scans.
//!
//! * The server (Lookout, or an interactsh-compatible one) is a project setting; its key is a vault entry.
//! * Every payload carries a tag of its own. The tag is recorded with the flow that carried it, and a callback is
//!   matched to that flow by the tag, listed here, tagged on the flow (`oast-callback`) and, for Repeater and
//!   Intruder payloads, raised as an issue. A scan reports its own findings, so for its probes the callback is only
//!   listed.
//! * One poller reads the server for everybody (a session has a single cursor), for ten minutes after the last
//!   probe was sent; `POST /oast/poll` reads it at once.
//!
//! Every request to the server goes through the scope gate.

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Json;
use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use bosun_intruder::OastLayout;
use bosun_model::now_ms;
use bosun_oast::{BoxFuture, Hit, Hub, Observer, Protocol, Session, View};
use bosun_proxy::{EventSender, ProxyEvent};
use bosun_scope::Gate;
use bosun_store::{CallbackFilter, Confidence, NewCallback, NewIssue, OastCallback, Project, Role, Severity};
use rand::Rng;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::AppState;
use crate::auth::Caller;
use crate::security::reject;

type R = Result<Response, Response>;

pub const SETTING_OAST: &str = "oast";
/// The tag a flow gets when a callback came back for a payload it carried.
pub const FLOW_TAG: &str = "oast-callback";
/// The rule of the issues raised for Repeater and Intruder payloads.
pub const RULE: &str = "oast-callback";

/// How long after the last probe the poller keeps reading the server.
const ACTIVE_MS: i64 = 10 * 60 * 1000;
const POLL_EVERY: Duration = Duration::from_secs(3);
/// Tags remembered in memory (the rest are looked up in the project).
const MAX_SOURCES: usize = 100_000;
/// The most `{{oast}}` tokens one request may have.
const MAX_TOKENS: usize = 20;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum BackendKind {
    /// Bosun's own Lookout server.
    #[default]
    Lookout,
    /// An interactsh-compatible server (needs RSA and AES, which this build may not include).
    Interactsh,
}

/// Which OAST server the project uses.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct OastSettings {
    #[serde(default)]
    pub backend: BackendKind,
    /// The server's API address, `http://host:port` or `https://host`. It must be in scope.
    pub api_url: String,
    /// The vault entry (kind `oast_key`) with the API key (Lookout) or the access token (interactsh, optional).
    #[serde(default)]
    pub vault_key: Option<i64>,
    /// interactsh only: the domain payload hosts end in, when it is not the server's host name.
    #[serde(default)]
    pub domain: Option<String>,
    /// How long a scan waits for callbacks after its last probe, seconds (1 to 300, default 20).
    #[serde(default)]
    pub wait_secs: Option<u32>,
}

impl OastSettings {
    pub fn validate(&self) -> Result<(), String> {
        if !self.api_url.starts_with("http://") && !self.api_url.starts_with("https://") {
            return Err("api_url must start with http:// or https://".into());
        }
        if self.api_url.len() > 300 {
            return Err("api_url is too long".into());
        }
        if self.wait_secs.is_some_and(|w| !(1..=300).contains(&w)) {
            return Err("wait_secs is 1 to 300".into());
        }
        match self.backend {
            BackendKind::Lookout => {
                if self.vault_key.is_none() {
                    return Err("a Lookout server needs a vault_key (an `oast_key` entry)".into());
                }
                if self.domain.is_some() {
                    return Err("domain is for interactsh servers".into());
                }
            }
            BackendKind::Interactsh => {
                if let Some(d) = &self.domain
                    && (d.is_empty()
                        || d.len() > 253
                        || !d
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-'))
                {
                    return Err("domain is not a host name".into());
                }
            }
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------------------------------------------
// The live session

/// Where the project's session is kept (in [`crate::Inner`]).
#[derive(Default)]
pub struct Live(tokio::sync::Mutex<Option<Running>>);

struct Running {
    project: Arc<Project>,
    settings: OastSettings,
    hub: Arc<Hub>,
    started_ms: i64,
    stop: Arc<AtomicBool>,
    active_until: Arc<AtomicI64>,
}

impl Running {
    fn end(&self) {
        self.stop.store(true, Ordering::SeqCst);
    }
}

#[derive(Default)]
struct Sources {
    map: HashMap<String, String>,
    order: VecDeque<String>,
}

/// Sees what the shared session sees and writes it to the project.
struct Obs {
    project: Arc<Project>,
    proxy: bosun_proxy::Proxy,
    events: EventSender,
    active_until: Arc<AtomicI64>,
    sources: Mutex<Sources>,
}

fn proto_str(p: Protocol) -> &'static str {
    match p {
        Protocol::Dns => "dns",
        Protocol::Http => "http",
        Protocol::Smtp => "smtp",
    }
}

impl Obs {
    async fn blocking<T: Send + 'static>(&self, f: impl FnOnce(&Project) -> T + Send + 'static) -> Option<T> {
        let p = self.project.clone();
        tokio::task::spawn_blocking(move || f(&p)).await.ok()
    }

    /// Who sent the probe `tag`: from memory, else from the project.
    async fn source_of(&self, tag: &str) -> Option<String> {
        if let Some(s) = self
            .sources
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .map
            .get(tag)
        {
            return Some(s.clone());
        }
        let t = tag.to_string();
        self.blocking(move |p| p.oast_probe(&t).ok().flatten())
            .await
            .flatten()
            .map(|p| p.source)
    }

    async fn on_hit(&self, h: &Hit) {
        let Some(tag) = h.tag.clone() else { return };
        if self.source_of(&tag).await.is_none() {
            return;
        }
        let cb = NewCallback {
            tag: tag.clone(),
            protocol: proto_str(h.protocol).into(),
            name: h.name.clone(),
            remote: h.remote.clone(),
            summary: h.summary.clone(),
            at_ms: now_ms(),
        };
        if !matches!(
            self.blocking(move |p| p.oast_callback_add(&cb)).await,
            Some(Ok(_))
        ) {
            tracing::error!("could not store an OAST callback");
            return;
        }
        let flow_id = self.settle(&tag).await;
        self.events.send(ProxyEvent::OastCallback {
            tag,
            flow_id,
            protocol: proto_str(h.protocol).into(),
            name: h.name.clone(),
        });
    }

    /// Bring a probe's flow and issue up to date with its callbacks. Returns the flow, when it is known.
    async fn settle(&self, tag: &str) -> Option<i64> {
        let t = tag.to_string();
        let source = self.source_of(tag).await?;
        let (probe, pending) = self
            .blocking(move |p| {
                let probe = p.oast_probe(&t).ok().flatten()?;
                let seen = !p
                    .oast_callbacks(&CallbackFilter {
                        tag: Some(t.clone()),
                        limit: Some(1),
                        ..Default::default()
                    })
                    .ok()?
                    .is_empty();
                let pending = p.oast_callbacks_without_issue(&t).ok()?;
                seen.then_some((probe, pending))
            })
            .await
            .flatten()?;
        let flow_id = probe.flow_id?;
        // Flows reach the project through the recorder's queue; the tag and the issue need this one to be there.
        let proxy = self.proxy.clone();
        let _ = tokio::task::spawn_blocking(move || proxy.flush()).await;
        self.blocking(move |p| p.change_tags(&[flow_id], &[FLOW_TAG.to_string()], &[], 50))
            .await;
        if source != "scan"
            && let Some(first) = pending.first()
        {
            self.raise(&probe, &source, first).await;
        }
        Some(flow_id)
    }

    async fn raise(&self, probe: &bosun_store::OastProbe, source: &str, cb: &OastCallback) {
        let (flow_id, tag) = (probe.flow_id.unwrap_or_default(), probe.tag.clone());
        let (label, cb) = (probe.label.clone(), cb.clone());
        let source = source.to_string();
        self.blocking(move |p| {
            let Some(s) = p.summaries(&[flow_id]).ok().and_then(|v| v.into_iter().next()) else {
                return;
            };
            let http = cb.protocol == "http";
            let fingerprint = format!("{RULE}|{tag}");
            let issue = NewIssue {
                rule: RULE.into(),
                title: format!(
                    "Out-of-band interaction ({}) from a {source} payload{}",
                    if http { "HTTP request" } else { &cb.protocol },
                    if label.is_empty() {
                        String::new()
                    } else {
                        format!(" ({label})")
                    }
                ),
                severity: Severity::Medium,
                confidence: if http { Confidence::Certain } else { Confidence::Firm },
                flow_id,
                scheme: s.scheme.as_str().to_string(),
                host: s.host,
                port: s.port,
                path: s.path.split('?').next().unwrap_or("/").to_string(),
                detail: format!(
                    "A payload with the unique tag {tag} was sent in this request. {} {} reached the OAST server from {} ({}). \
                     Something the target talks to fetched or looked up an address that only this request carried.",
                    cb.protocol, cb.name, cb.remote, cb.summary
                ),
                evidence: Vec::new(),
                remediation: "Find what handles the value (a URL fetcher, a mail sender, a parser that resolves \
                              external references) and stop it from reaching hosts of the requester's choosing."
                    .into(),
                cwe: vec![918],
                owasp: Vec::new(),
                fingerprint: fingerprint.clone(),
                time_ms: now_ms(),
            };
            if p.scan_commit(&[], &[issue]).is_err() {
                return;
            }
            if let Ok(Some(id)) = p.issue_id_by_fingerprint(&fingerprint) {
                let _ = p.oast_callbacks_set_issue(&tag, id);
            }
        })
        .await;
    }
}

impl Observer for Obs {
    fn minted(&self, source: &str, tag: &str) {
        self.active_until.store(now_ms() + ACTIVE_MS, Ordering::SeqCst);
        let mut s = self.sources.lock().unwrap_or_else(|e| e.into_inner());
        if s.map.insert(tag.to_string(), source.to_string()).is_none() {
            s.order.push_back(tag.to_string());
            if s.order.len() > MAX_SOURCES
                && let Some(old) = s.order.pop_front()
            {
                s.map.remove(&old);
            }
        }
    }

    fn hits<'a>(&'a self, hits: &'a [Hit]) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            for h in hits {
                self.on_hit(h).await;
            }
        })
    }

    fn note<'a>(&'a self, source: &'a str, tag: &'a str, flow_id: i64, label: &'a str) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            let (t, s, l) = (
                tag.to_string(),
                source.to_string(),
                label.chars().take(200).collect::<String>(),
            );
            self.blocking(move |p| p.oast_probe_note(&t, &s, Some(flow_id), &l, now_ms()))
                .await;
            // A callback may have come back before the flow was known.
            self.settle(tag).await;
        })
    }
}

/// A random tag. Its alphabet is what both kinds of server accept: an interactsh server only recognises a
/// correlation id made of `0-9a-v` and a nonce made of the z-base-32 alphabet (`ybndrfg8ejkmcpqxot1uwisza345h769`),
/// and Lookout takes anything of letters and digits, so the tag uses the characters common to all of them.
const TAG_ALPHABET: &[u8; 28] = b"bndrfg8ejkmcpqot1uisa345h769";

fn new_tag(len: usize) -> String {
    let mut b = vec![0u8; len];
    rand::rng().fill_bytes(&mut b);
    b.iter()
        .map(|x| char::from(TAG_ALPHABET[usize::from(*x) % TAG_ALPHABET.len()]))
        .collect()
}

fn load(p: &Project) -> Option<OastSettings> {
    p.setting::<OastSettings>(SETTING_OAST).ok().flatten()
}

async fn blocking<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> Result<T, Response> {
    tokio::task::spawn_blocking(f).await.map_err(|e| {
        tracing::error!(error = %e, "an OAST task failed");
        reject(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal error (see the server log)",
        )
    })
}

async fn open_secret(st: &AppState, id: i64) -> Result<String, String> {
    let (p, key) = (st.project(), st.inner.data_key.clone());
    let secret = tokio::task::spawn_blocking(move || crate::vault::open_secret(&p, &key, id))
        .await
        .map_err(|_| "could not open the vault".to_string())?
        .map_err(|e| e.to_string())?
        .ok_or("the OAST key's vault entry does not exist")?;
    Ok(String::from_utf8_lossy(&secret).trim().to_string())
}

async fn connect(st: &AppState, s: &OastSettings) -> Result<Arc<dyn Session>, String> {
    let secret = match s.vault_key {
        Some(id) => Some(open_secret(st, id).await?),
        None => None,
    };
    match s.backend {
        BackendKind::Lookout => {
            let c = bosun_oast::Oast::connect(
                &st.inner.gate,
                bosun_oast::OastConfig::new(s.api_url.clone(), secret.unwrap_or_default()),
            )
            .await
            .map_err(|e| format!("the OAST server: {e}"))?;
            Ok(Arc::new(c))
        }
        BackendKind::Interactsh => {
            let crypto = bosun_oast::interactsh::builtin_crypto().map_err(|e| e.to_string())?;
            let mut cfg =
                bosun_oast::interactsh::InteractshConfig::new(s.api_url.clone(), new_tag(20), new_tag(32));
            cfg.domain = s.domain.clone();
            cfg.token = secret;
            let c = bosun_oast::interactsh::Interactsh::connect(&st.inner.gate, cfg, crypto)
                .await
                .map_err(|e| format!("the OAST server: {e}"))?;
            Ok(Arc::new(c))
        }
    }
}

/// Why the shared session is not there.
pub enum Unavailable {
    NotConfigured,
    Failed(String),
}

impl Unavailable {
    pub fn message(&self) -> String {
        match self {
            Self::NotConfigured => {
                "no OAST server is set for this project (PUT /oast, or the OAST fields of the Scans panel)"
                    .into()
            }
            Self::Failed(m) => m.clone(),
        }
    }
    pub fn response(&self) -> Response {
        let status = match self {
            Self::NotConfigured => StatusCode::BAD_REQUEST,
            Self::Failed(_) => StatusCode::BAD_GATEWAY,
        };
        reject(status, &self.message())
    }
}

/// The project's session, started now if it is not running. A session made for another project or another
/// setting is closed first.
pub async fn ensure(st: &AppState) -> Result<Arc<Hub>, Unavailable> {
    let project = st.project();
    let p = project.clone();
    let settings = tokio::task::spawn_blocking(move || load(&p))
        .await
        .ok()
        .flatten()
        .ok_or(Unavailable::NotConfigured)?;
    let mut live = st.inner.oast.0.lock().await;
    if let Some(r) = live.as_ref() {
        if Arc::ptr_eq(&r.project, &project) && r.settings == settings && !r.stop.load(Ordering::SeqCst) {
            return Ok(r.hub.clone());
        }
        r.end();
        r.hub.close(&st.inner.gate).await;
        *live = None;
    }
    let session = connect(st, &settings).await.map_err(Unavailable::Failed)?;
    let active_until = Arc::new(AtomicI64::new(now_ms() + ACTIVE_MS));
    let obs = Arc::new(Obs {
        project: project.clone(),
        proxy: st.inner.proxy.clone(),
        events: st.inner.events.clone(),
        active_until: active_until.clone(),
        sources: Mutex::new(Sources::default()),
    });
    let hub = Hub::new(session, obs);
    let stop = Arc::new(AtomicBool::new(false));
    tokio::spawn(poller(
        hub.clone(),
        st.inner.gate.clone(),
        stop.clone(),
        active_until.clone(),
    ));
    *live = Some(Running {
        project,
        settings,
        hub: hub.clone(),
        started_ms: now_ms(),
        stop,
        active_until,
    });
    Ok(hub)
}

async fn poller(hub: Arc<Hub>, gate: Gate, stop: Arc<AtomicBool>, active_until: Arc<AtomicI64>) {
    loop {
        tokio::time::sleep(POLL_EVERY).await;
        if stop.load(Ordering::SeqCst) {
            return;
        }
        if now_ms() < active_until.load(Ordering::SeqCst) {
            // A failure is tried again at the next turn.
            let _ = hub.refresh(&gate).await;
        }
    }
}

/// Close the session (another project was opened, or the setting was removed).
pub(crate) fn project_closed(st: &AppState) {
    let st = st.clone();
    tokio::spawn(async move { drop_session(&st).await });
}

async fn drop_session(st: &AppState) {
    let mut live = st.inner.oast.0.lock().await;
    if let Some(r) = live.take() {
        r.end();
        r.hub.close(&st.inner.gate).await;
    }
}

/// A window on the shared session for one kind of user (`repeater`, `intruder`, `scan`, `manual`).
pub async fn view(st: &AppState, source: &'static str) -> Result<Arc<View>, Unavailable> {
    Ok(Arc::new(ensure(st).await?.view(source).await))
}

/// How long a scan waits for callbacks.
pub fn wait_of(st: &AppState) -> Duration {
    let w = load(&st.project()).and_then(|s| s.wait_secs).unwrap_or(20);
    Duration::from_secs(u64::from(w))
}

// ---------------------------------------------------------------------------------------------------------------
// `{{oast}}` in a request (Repeater)

/// A payload that was put in a request.
#[derive(Debug, Clone)]
pub struct Placed {
    pub tag: String,
    pub label: String,
}

pub fn has_token(raw: &[u8]) -> bool {
    raw.windows(6).any(|w| w == b"{{oast")
}

/// Replace each `{{oast}}`, `{{oast:http}}`, `{{oast:https}}` and `{{oast:email}}` with a payload that has a tag of
/// its own. What is not exactly one of those is left as it is.
pub fn expand(raw: &[u8], session: &dyn Session) -> (Vec<u8>, Vec<Placed>) {
    let mut out = Vec::with_capacity(raw.len() + 64);
    let mut placed = Vec::new();
    let mut i = 0;
    while i < raw.len() {
        if raw[i..].starts_with(b"{{oast") && placed.len() < MAX_TOKENS {
            let rest = &raw[i + 6..];
            let end = rest.windows(2).position(|w| w == b"}}");
            let form = end.map(|e| &rest[..e]);
            let kind = match form {
                Some(b"") | Some(b":host") => Some("host"),
                Some(b":http") => Some("http"),
                Some(b":https") => Some("https"),
                Some(b":email") => Some("email"),
                _ => None,
            };
            if let (Some(kind), Some(end)) = (kind, end) {
                let p = session.payload(&new_tag(session.tag_len()));
                let text = match kind {
                    "http" => p.http_url(),
                    "https" => p.https_url(),
                    "email" => p.email(),
                    _ => p.host.clone(),
                };
                out.extend_from_slice(text.as_bytes());
                placed.push(Placed {
                    tag: p.tag,
                    label: format!("{{{{oast}}}} number {}", placed.len() + 1),
                });
                i += 6 + end + 2;
                continue;
            }
        }
        out.push(raw[i]);
        i += 1;
    }
    (out, placed)
}

// ---------------------------------------------------------------------------------------------------------------
// Intruder

/// What an Intruder attack needs of the session: the window to report flows to, and the layouts of its OAST sets.
pub struct AttackCtx {
    pub view: Arc<View>,
    pub layouts: Vec<OastLayout>,
}

/// A layout for a set that draws on the session. With `live` false (a preview) a session that is not running is
/// not started: the hosts show a placeholder zone.
pub async fn layout(st: &AppState, live: bool) -> Result<(OastLayout, Option<Arc<View>>), Response> {
    let (prefix, suffix, tag_len, view) = if live {
        let v = view(st, "intruder").await.map_err(|e| e.response())?;
        let (a, b) = v.host_parts();
        let n = v.tag_len();
        (a, b, n, Some(v))
    } else {
        let live = st.inner.oast.0.lock().await;
        match live.as_ref().filter(|r| Arc::ptr_eq(&r.project, &st.project())) {
            Some(r) => {
                let (a, b) = r.hub.session().host_parts();
                (a, b, r.hub.session().tag_len(), None)
            }
            None => (String::new(), ".session.oast.invalid".to_string(), 13, None),
        }
    };
    let nonce_len = tag_len.saturating_sub(4).max(1);
    Ok((
        OastLayout {
            prefix,
            suffix,
            nonce: new_tag(nonce_len),
        },
        view,
    ))
}

// ---------------------------------------------------------------------------------------------------------------
// Handlers

#[derive(Debug, Serialize, ToSchema)]
pub struct OastStatus {
    /// The project's OAST server, when one is set.
    pub settings: Option<OastSettings>,
    /// The session is running now (it starts on first use).
    pub running: bool,
    pub started_ms: Option<i64>,
    /// The name payload hosts end in, while the session runs.
    pub zone: Option<String>,
    pub probes: i64,
    pub callbacks: i64,
    /// This build can talk to an interactsh server.
    pub interactsh_available: bool,
}

async fn status_of(st: &AppState) -> Result<OastStatus, Response> {
    let p = st.project();
    let (settings, counts) = blocking(move || (load(&p), p.oast_counts().unwrap_or((0, 0)))).await?;
    let live = st.inner.oast.0.lock().await;
    let ok_now = live.as_ref().filter(|r| Arc::ptr_eq(&r.project, &st.project()));
    let zone = ok_now.map(|r| {
        let (a, b) = r.hub.session().host_parts();
        format!("{a}<tag>{b}")
    });
    Ok(OastStatus {
        settings,
        running: ok_now.is_some(),
        started_ms: ok_now.map(|r| r.started_ms),
        zone,
        probes: counts.0,
        callbacks: counts.1,
        interactsh_available: true,
    })
}

pub async fn status(State(st): State<AppState>, caller: Caller) -> R {
    caller.require(Role::Viewer)?;
    Ok(Json(status_of(&st).await?).into_response())
}

/// Set the project's OAST server. A running session for the old setting is closed; the new one starts on first use.
pub async fn put_settings(State(st): State<AppState>, caller: Caller, Json(b): Json<OastSettings>) -> R {
    caller.require(Role::Tester)?;
    set_settings(&st, &caller, b).await?;
    Ok(Json(status_of(&st).await?).into_response())
}

pub(crate) async fn set_settings(st: &AppState, caller: &Caller, b: OastSettings) -> Result<(), Response> {
    b.validate().map_err(|m| reject(StatusCode::BAD_REQUEST, &m))?;
    if let Some(id) = b.vault_key {
        open_secret(st, id)
            .await
            .map_err(|m| reject(StatusCode::BAD_REQUEST, &m))?;
    }
    let p = st.project();
    let b2 = b.clone();
    let unchanged = blocking({
        let p = p.clone();
        move || load(&p) == Some(b2)
    })
    .await?;
    if unchanged {
        return Ok(());
    }
    let b2 = b.clone();
    blocking(move || p.set_setting(SETTING_OAST, &b2))
        .await?
        .map_err(|e| reject(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()))?;
    drop_session(st).await;
    caller
        .audit(
            st,
            "oast.set",
            &format!(
                "{:?} server {} (vault entry {})",
                b.backend,
                b.api_url,
                b.vault_key.map_or("none".to_string(), |v| v.to_string())
            ),
        )
        .await;
    Ok(())
}

pub async fn delete_settings(State(st): State<AppState>, caller: Caller) -> R {
    caller.require(Role::Tester)?;
    let p = st.project();
    blocking(move || p.delete_setting(SETTING_OAST))
        .await?
        .map_err(|e| reject(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()))?;
    drop_session(&st).await;
    caller
        .audit(&st, "oast.clear", "the project's OAST server was removed")
        .await;
    Ok(Json(status_of(&st).await?).into_response())
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct PayloadBody {
    /// A note on where the payload will go (shown with its callbacks).
    #[serde(default)]
    pub label: Option<String>,
    /// The flow it was sent in, when it already was.
    #[serde(default)]
    pub flow_id: Option<i64>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct PayloadReply {
    pub tag: String,
    pub host: String,
    pub http_url: String,
    pub https_url: String,
    pub email: String,
}

/// A fresh payload with a tag of its own, for pasting by hand. Starts the session if it is not running.
pub async fn payload(State(st): State<AppState>, caller: Caller, Json(b): Json<PayloadBody>) -> R {
    caller.require(Role::Tester)?;
    let v = view(&st, "manual").await.map_err(|e| e.response())?;
    let p = v.payload(&new_tag(v.tag_len()));
    let label: String = b.label.unwrap_or_default().chars().take(200).collect();
    let (project, tag) = (st.project(), p.tag.clone());
    blocking(move || project.oast_probe_note(&tag, "manual", b.flow_id, &label, now_ms()))
        .await?
        .map_err(|e| reject(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()))?;
    caller.audit(&st, "oast.payload", &format!("tag {}", p.tag)).await;
    Ok(Json(PayloadReply {
        tag: p.tag.clone(),
        host: p.host.clone(),
        http_url: p.http_url(),
        https_url: p.https_url(),
        email: p.email(),
    })
    .into_response())
}

#[derive(Debug, Serialize, ToSchema)]
pub struct PollReply {
    pub callbacks: i64,
}

/// Ask the server now (the poller reads it every few seconds for ten minutes after a probe; later callbacks need
/// this). Does nothing, and starts nothing, when the session is not running.
pub async fn poll(State(st): State<AppState>, caller: Caller) -> R {
    caller.require(Role::Tester)?;
    let hub = {
        let live = st.inner.oast.0.lock().await;
        live.as_ref()
            .filter(|r| Arc::ptr_eq(&r.project, &st.project()))
            .map(|r| {
                r.active_until.store(now_ms() + ACTIVE_MS, Ordering::SeqCst);
                r.hub.clone()
            })
    };
    if let Some(h) = hub {
        h.refresh(&st.inner.gate)
            .await
            .map_err(|e| reject(StatusCode::BAD_GATEWAY, &format!("the OAST server: {e}")))?;
    }
    let p = st.project();
    let n = blocking(move || p.oast_counts().map(|c| c.1).unwrap_or(0)).await?;
    Ok(Json(PollReply { callbacks: n }).into_response())
}

#[derive(Debug, Deserialize)]
pub struct CallbackQuery {
    pub flow_id: Option<i64>,
    pub tag: Option<String>,
    pub after: Option<i64>,
    pub limit: Option<u32>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct CallbackList {
    /// Newest first.
    pub callbacks: Vec<OastCallback>,
}

pub async fn callbacks(State(st): State<AppState>, caller: Caller, Query(q): Query<CallbackQuery>) -> R {
    caller.require(Role::Viewer)?;
    let p = st.project();
    let f = CallbackFilter {
        flow_id: q.flow_id,
        tag: q.tag,
        after: q.after,
        limit: q.limit,
    };
    let callbacks = blocking(move || p.oast_callbacks(&f))
        .await?
        .map_err(|e| reject(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()))?;
    Ok(Json(CallbackList { callbacks }).into_response())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug)]
    struct Fake;
    impl Session for Fake {
        fn backend(&self) -> &'static str {
            "fake"
        }
        fn host_parts(&self) -> (String, String) {
            (String::new(), ".tok.oast.test".into())
        }
        fn payload(&self, tag: &str) -> bosun_oast::Payload {
            bosun_oast::Payload {
                tag: tag.into(),
                host: format!("{tag}.tok.oast.test"),
            }
        }
        fn poll<'a>(&'a self, _: &'a Gate) -> BoxFuture<'a, Result<Vec<Hit>, bosun_oast::OastError>> {
            Box::pin(async { Ok(Vec::new()) })
        }
        fn close<'a>(&'a self, _: &'a Gate) -> BoxFuture<'a, ()> {
            Box::pin(async {})
        }
    }

    #[test]
    fn tags_use_only_characters_every_server_accepts() {
        const XID: &str = "0123456789abcdefghijklmnopqrstuv";
        const ZBASE32: &str = "ybndrfg8ejkmcpqxot1uwisza345h769";
        assert_eq!(TAG_ALPHABET.len(), 28);
        for c in TAG_ALPHABET {
            let c = char::from(*c);
            assert!(XID.contains(c) && ZBASE32.contains(c), "{c}");
        }
        let t = new_tag(200);
        assert_eq!(t.len(), 200);
        assert!(t.bytes().all(|b| TAG_ALPHABET.contains(&b)));
    }

    #[test]
    fn each_token_becomes_a_payload_with_a_tag_of_its_own() {
        let raw = b"GET /?u={{oast:http}} HTTP/1.1\r\nHost: {{oast}}\r\nX: {{oast:email}} {{oast:bad}} {{oast\r\n\r\n";
        let (out, placed) = expand(raw, &Fake);
        let out = String::from_utf8(out).unwrap();
        assert_eq!(placed.len(), 3);
        assert_ne!(placed[0].tag, placed[1].tag);
        assert!(out.contains(&format!("u=http://{}.tok.oast.test/", placed[0].tag)));
        assert!(out.contains(&format!("Host: {}.tok.oast.test\r\n", placed[1].tag)));
        assert!(out.contains(&format!(
            "X: bosun@{}.tok.oast.test {{{{oast:bad}}}} {{{{oast\r\n",
            placed[2].tag
        )));
        assert_eq!(placed[0].tag.len(), 13);
    }

    #[test]
    fn a_request_without_a_token_is_untouched() {
        assert!(!has_token(b"GET / HTTP/1.1\r\n\r\n"));
        assert!(has_token(b"x {{oast}}"));
        let (out, placed) = expand(b"abc {{oast:nope}}", &Fake);
        assert_eq!(out, b"abc {{oast:nope}}");
        assert!(placed.is_empty());
    }

    #[test]
    fn settings_are_checked() {
        let ok = OastSettings {
            backend: BackendKind::Lookout,
            api_url: "http://127.0.0.1:1".into(),
            vault_key: Some(1),
            domain: None,
            wait_secs: Some(5),
        };
        assert!(ok.validate().is_ok());
        assert!(
            OastSettings {
                vault_key: None,
                ..ok.clone()
            }
            .validate()
            .is_err()
        );
        assert!(
            OastSettings {
                api_url: "ftp://x".into(),
                ..ok.clone()
            }
            .validate()
            .is_err()
        );
        assert!(
            OastSettings {
                wait_secs: Some(0),
                ..ok.clone()
            }
            .validate()
            .is_err()
        );
        // interactsh is accepted: the build has its RSA and AES.
        assert!(
            OastSettings {
                backend: BackendKind::Interactsh,
                ..ok
            }
            .validate()
            .is_ok()
        );
    }
}
