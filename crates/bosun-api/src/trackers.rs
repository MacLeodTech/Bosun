//! Pushing an issue to GitHub, Jira or Linear (WP-85).
//!
//! The settings (which hosts may be contacted, where each tracker's issues go, which vault entry holds its
//! credential) live in the project and are changed by admins only, with an audit entry. The credential is
//! referred to by its vault id and opened here, on the server, for the one request; it is never returned, logged
//! or put in an audit entry. The request goes through the raw engine with a gate restricted to the allow list
//! ([`bosun_scope::Gate::restricted_to`]): the host must be on the list, the kill switch and rate limit apply, and
//! a name that resolves to a private address is refused unless its rule allows that. The answer is untrusted and
//! only a key and a link are read from it ([`bosun_report::parse_created`]).

use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use base64::Engine as _;
use bosun_http::{SendError, SendOptions};
use bosun_model::{FlowSource, RawResponse, Scheme, Target};
use bosun_report::{Dest, Tracker};
use bosun_scope::{RuleSpec, Scope, ScopeSpec};
use bosun_store::Role;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::AppState;
use crate::auth::Caller;
use crate::security::reject;

type R = Result<Response, Response>;

const SETTING: &str = "trackers";
const GITHUB_DEFAULT: &str = "https://api.github.com";
const LINEAR_DEFAULT: &str = "https://api.linear.app/graphql";
/// An answer longer than this is cut off (a create-issue answer is a few hundred bytes).
const MAX_ANSWER: usize = 256 * 1024;

fn internal<E: std::fmt::Display>(e: E) -> Response {
    tracing::error!(error = %e, "a tracker task failed");
    reject(
        StatusCode::INTERNAL_SERVER_ERROR,
        "internal error (see the server log)",
    )
}

async fn blocking<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> Result<T, Response> {
    tokio::task::spawn_blocking(f).await.map_err(internal)
}

/// How the credential in the vault is sent.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum AuthKind {
    /// The tracker's own scheme: GitHub `Bearer` token, Linear personal API key as is, Jira basic credentials
    /// (account email and API token).
    #[default]
    Token,
    /// `Authorization: Bearer <secret>`: a Jira Server or Data Center personal access token, an OAuth access
    /// token (Jira Cloud, Linear, GitHub).
    Bearer,
}

/// How the refresh request's body is encoded.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum TokenFormat {
    /// `application/x-www-form-urlencoded`, as RFC 6749 section 6 says (GitHub, Linear).
    #[default]
    Form,
    /// `application/json` with the same fields (Atlassian's token endpoint, which Jira Cloud's OAuth uses).
    Json,
}

/// Refreshing an OAuth access token. When the tracker answers 401 the refresh token is exchanged, through the
/// token endpoint, for a new access token and the push is tried once more. The new access token and a rotated
/// refresh token are written back to the vault.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct OAuthRefresh {
    /// The token endpoint (RFC 6749 section 6, form-encoded). Its host must be on the allowed list too.
    pub token_url: String,
    pub client_id: String,
    /// The vault entry holding the client secret; leave out for a public client.
    #[serde(default)]
    pub client_secret_vault_id: Option<i64>,
    /// The vault entry holding the refresh token.
    pub refresh_vault_id: i64,
    /// How the request to the token endpoint is encoded. Default `form`; Atlassian wants `json`.
    #[serde(default)]
    pub token_format: TokenFormat,
}

/// Where GitHub issues go.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct GithubDest {
    /// The API's base URL; empty means `https://api.github.com`. GitHub Enterprise Server: `https://host/api/v3`.
    #[serde(default)]
    pub base_url: Option<String>,
    /// `owner/name`.
    pub repo: String,
    /// The vault entry holding a personal access token (or an OAuth access token).
    pub vault_id: i64,
    /// How the credential is sent. Default `token`.
    #[serde(default)]
    pub auth: AuthKind,
    /// Refresh of an OAuth access token (needs `auth: bearer`). The vault entry above holds the access token.
    #[serde(default)]
    pub oauth: Option<OAuthRefresh>,
}

/// Where Jira issues go (Jira Cloud or a site that takes the v3 REST API; Server and Data Center use a personal
/// access token as bearer).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct JiraDest {
    /// The site's base URL, such as `https://example.atlassian.net`.
    pub base_url: String,
    pub project_key: String,
    /// An issue type name of the project, such as `Bug` or `Task`.
    pub issue_type: String,
    /// The account's email, the user half of the basic credentials (not used with `auth: bearer`).
    #[serde(default)]
    pub email: String,
    /// The vault entry holding the account's API token, or with `auth: bearer` a Server/Data Center personal
    /// access token or an OAuth access token.
    pub vault_id: i64,
    /// How the credential is sent. Default `token`.
    #[serde(default)]
    pub auth: AuthKind,
    /// Refresh of an OAuth access token (needs `auth: bearer`). The vault entry above holds the access token.
    #[serde(default)]
    pub oauth: Option<OAuthRefresh>,
}

/// Where Linear issues go.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct LinearDest {
    /// The GraphQL endpoint; empty means `https://api.linear.app/graphql`.
    #[serde(default)]
    pub base_url: Option<String>,
    pub team_id: String,
    /// The vault entry holding a personal API key.
    pub vault_id: i64,
    /// How the credential is sent. Default `token`.
    #[serde(default)]
    pub auth: AuthKind,
    /// Refresh of an OAuth access token (needs `auth: bearer`). The vault entry above holds the access token.
    #[serde(default)]
    pub oauth: Option<OAuthRefresh>,
}

/// The tracker settings of the open project. No secrets: each tracker names a vault entry.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[schema(as = TrackerConfig)]
pub struct Config {
    /// The only hosts Bosun may send an issue to. A rule without a scheme means `https`. Empty means none:
    /// pushing is off. Private and loopback addresses stay refused unless a rule sets `allow_private`.
    #[serde(default)]
    pub allowed_hosts: Vec<RuleSpec>,
    #[serde(default)]
    pub github: Option<GithubDest>,
    #[serde(default)]
    pub jira: Option<JiraDest>,
    #[serde(default)]
    pub linear: Option<LinearDest>,
}

/// A destination's base URL, parsed.
pub(crate) struct Base {
    pub(crate) scheme: Scheme,
    pub(crate) host: String,
    pub(crate) port: u16,
    /// The path prefix without a trailing slash (empty for none).
    pub(crate) path: String,
    /// The URL as text, without a trailing slash.
    #[allow(dead_code)]
    pub(crate) text: String,
}

pub(crate) fn parse_base(raw: &str) -> Result<Base, String> {
    let u = url::Url::parse(raw.trim()).map_err(|e| format!("not a URL: {e}"))?;
    let scheme = match u.scheme() {
        "https" => Scheme::Https,
        "http" => Scheme::Http,
        _ => return Err("the URL must be http or https".into()),
    };
    let Some(host) = u.host_str().filter(|h| !h.is_empty()) else {
        return Err("the URL has no host".into());
    };
    if !u.username().is_empty() || u.password().is_some() {
        return Err("the URL must not carry credentials (they go in the vault)".into());
    }
    if u.query().is_some() || u.fragment().is_some() {
        return Err("the URL must not have a query or fragment".into());
    }
    let path = u.path().trim_end_matches('/').to_string();
    let port = u.port_or_known_default().unwrap_or(443);
    let host = host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_ascii_lowercase();
    let mut text = format!("{}://{}", u.scheme(), u.host_str().unwrap_or_default());
    if let Some(p) = u.port() {
        text.push_str(&format!(":{p}"));
    }
    text.push_str(&path);
    Ok(Base {
        scheme,
        host,
        port,
        path,
        text,
    })
}

impl Config {
    /// The allow list as a scope. A rule with no scheme is https only.
    fn scope(&self) -> Result<Scope, bosun_scope::ScopeError> {
        Scope::compile(ScopeSpec {
            include: self
                .allowed_hosts
                .iter()
                .map(|r| RuleSpec {
                    scheme: Some(r.scheme.unwrap_or(Scheme::Https)),
                    ..r.clone()
                })
                .collect(),
            exclude: Vec::new(),
        })
    }

    fn base_of(&self, t: Tracker) -> Option<Result<Base, String>> {
        let raw = match t {
            Tracker::Github => self.github.as_ref().map(|g| {
                g.base_url
                    .as_deref()
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or(GITHUB_DEFAULT)
            }),
            Tracker::Jira => self.jira.as_ref().map(|j| j.base_url.as_str()),
            Tracker::Linear => self.linear.as_ref().map(|l| {
                l.base_url
                    .as_deref()
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or(LINEAR_DEFAULT)
            }),
        }?;
        Some(parse_base(raw))
    }

    fn vault_id(&self, t: Tracker) -> Option<i64> {
        match t {
            Tracker::Github => self.github.as_ref().map(|g| g.vault_id),
            Tracker::Jira => self.jira.as_ref().map(|j| j.vault_id),
            Tracker::Linear => self.linear.as_ref().map(|l| l.vault_id),
        }
    }

    fn auth_of(&self, t: Tracker) -> Option<(AuthKind, Option<&OAuthRefresh>)> {
        match t {
            Tracker::Github => self.github.as_ref().map(|g| (g.auth, g.oauth.as_ref())),
            Tracker::Jira => self.jira.as_ref().map(|j| (j.auth, j.oauth.as_ref())),
            Tracker::Linear => self.linear.as_ref().map(|l| (l.auth, l.oauth.as_ref())),
        }
    }

    fn dest(&self, t: Tracker) -> Option<Dest<'_>> {
        Some(match t {
            Tracker::Github => Dest::Github {
                repo: &self.github.as_ref()?.repo,
            },
            Tracker::Jira => {
                let j = self.jira.as_ref()?;
                Dest::Jira {
                    project_key: &j.project_key,
                    issue_type: &j.issue_type,
                }
            }
            Tracker::Linear => Dest::Linear {
                team_id: &self.linear.as_ref()?.team_id,
            },
        })
    }

    /// Check the settings as a whole: the rules compile, every configured destination is valid and its host is
    /// on the allow list. `vault_ids` are the ids that exist.
    fn validate(&self, vault_ids: &[i64]) -> Result<(), String> {
        if self.allowed_hosts.len() > 50 {
            return Err("at most 50 allowed hosts".into());
        }
        for r in &self.allowed_hosts {
            if r.host.trim().is_empty() || r.host.trim().chars().all(|c| c == '*' || c == '.') {
                return Err("an allowed host must name a host, not just a wildcard".into());
            }
        }
        let scope = self.scope().map_err(|e| e.to_string())?;
        for t in [Tracker::Github, Tracker::Jira, Tracker::Linear] {
            let name = format!("{t:?}").to_ascii_lowercase();
            let Some(base) = self.base_of(t) else { continue };
            let base = base.map_err(|e| format!("{name}: {e}"))?;
            if !scope.contains(base.scheme, &base.host, base.port, &base.path) {
                return Err(format!(
                    "{name}: {}:{} is not on the allowed hosts list (a rule without a scheme means https)",
                    base.host, base.port
                ));
            }
            if let Some(d) = self.dest(t) {
                d.validate().map_err(|e| format!("{name}: {e}"))?;
            }
            if let Some(id) = self.vault_id(t)
                && !vault_ids.contains(&id)
            {
                return Err(format!("{name}: vault entry {id} does not exist"));
            }
            if let Some((auth, Some(o))) = self.auth_of(t) {
                if auth != AuthKind::Bearer {
                    return Err(format!("{name}: oauth refresh needs auth `bearer`"));
                }
                let tb = parse_base(&o.token_url).map_err(|e| format!("{name}: token_url: {e}"))?;
                if !scope.contains(tb.scheme, &tb.host, tb.port, &tb.path) {
                    return Err(format!(
                        "{name}: the token endpoint {}:{} is not on the allowed hosts list",
                        tb.host, tb.port
                    ));
                }
                if o.client_id.trim().is_empty()
                    || o.client_id.len() > 200
                    || o.client_id.chars().any(char::is_control)
                {
                    return Err(format!(
                        "{name}: the client id must be 1 to 200 characters without control characters"
                    ));
                }
                for id in std::iter::once(o.refresh_vault_id).chain(o.client_secret_vault_id) {
                    if !vault_ids.contains(&id) {
                        return Err(format!("{name}: vault entry {id} does not exist"));
                    }
                }
            }
        }
        if let Some(j) = &self.jira
            && j.auth == AuthKind::Token
            && (j.email.trim().is_empty()
                || j.email.chars().any(|c| c.is_control() || c == ':')
                || j.email.len() > 254)
        {
            return Err(
                "jira: the email must be 1 to 254 characters without `:` or control characters".into(),
            );
        }
        Ok(())
    }
}

/// The settings, from the open project.
fn load(p: &bosun_store::Project) -> Result<Config, bosun_store::StoreError> {
    Ok(p.setting::<Config>(SETTING)?.unwrap_or_default())
}

/// `GET /trackers`: the settings. Never a secret.
pub async fn get(State(st): State<AppState>, caller: Caller) -> R {
    caller.require(Role::Viewer)?;
    let p = st.project();
    let c = blocking(move || load(&p)).await?.map_err(internal)?;
    Ok(Json(c).into_response())
}

/// `PUT /trackers`: replace the settings. Admin only, audited. Every destination must be on the allow list and
/// name a vault entry that exists.
pub async fn put(State(st): State<AppState>, caller: Caller, Json(mut c): Json<Config>) -> R {
    caller.require(Role::Admin)?;
    for r in &mut c.allowed_hosts {
        r.host = r.host.trim().to_ascii_lowercase();
        r.path = None;
        r.scheme = Some(r.scheme.unwrap_or(Scheme::Https));
    }
    let p = st.project();
    let (checked, c) = {
        let p = p.clone();
        blocking(move || {
            let ids: Vec<i64> = p.vault_list()?.iter().map(|e| e.id).collect();
            Ok::<_, bosun_store::StoreError>((c.validate(&ids), c))
        })
        .await?
        .map_err(internal)?
    };
    checked.map_err(|m| reject(StatusCode::BAD_REQUEST, &m))?;
    let c2 = c.clone();
    blocking(move || p.set_setting(SETTING, &c2))
        .await?
        .map_err(internal)?;
    let configured: Vec<&str> = [
        c.github.is_some().then_some("github"),
        c.jira.is_some().then_some("jira"),
        c.linear.is_some().then_some("linear"),
    ]
    .into_iter()
    .flatten()
    .collect();
    let hosts: Vec<String> = c.allowed_hosts.iter().map(|r| r.host.clone()).collect();
    caller
        .audit(
            &st,
            "trackers.update",
            &format!(
                "trackers [{}], allowed hosts [{}]",
                configured.join(", "),
                hosts.join(", ")
            ),
        )
        .await;
    Ok(Json(c).into_response())
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct PushBody {
    /// github, jira or linear.
    pub tracker: String,
    /// `false` keeps secrets in the issue text. Default `true`: they are redacted.
    #[serde(default)]
    pub redact: Option<bool>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct PushReply {
    pub tracker: String,
    /// The tracker's reference for the new issue, such as `#12` or `SEC-7`.
    pub key: String,
    /// A web link to it.
    pub url: String,
    /// `true` when this issue had already been pushed to that tracker: nothing was sent and this is the link
    /// kept from the first push.
    pub already: bool,
}

/// `GET /issues/{id}/links`: the tracker issues already created for this issue. Viewer role: a key and a link,
/// no secret and no request.
pub async fn links(State(st): State<AppState>, caller: Caller, Path(id): Path<i64>) -> R {
    caller.require(Role::Viewer)?;
    let p = st.project();
    let l = blocking(move || p.issue_links(id)).await?.map_err(internal)?;
    Ok(Json(l).into_response())
}

fn secret_text(bytes: Vec<u8>) -> Option<String> {
    let s = String::from_utf8(bytes).ok()?;
    let s = s.trim().to_string();
    (!s.is_empty() && !s.chars().any(char::is_control)).then_some(s)
}

/// The `Authorization` header value for a tracker and a credential.
fn authorization(cfg: &Config, tracker: Tracker, auth: AuthKind, secret: &str) -> Option<String> {
    Some(match (auth, tracker) {
        (AuthKind::Bearer, _) | (AuthKind::Token, Tracker::Github) => format!("Bearer {secret}"),
        (AuthKind::Token, Tracker::Linear) => secret.to_string(),
        (AuthKind::Token, Tracker::Jira) => {
            let j = cfg.jira.as_ref()?;
            format!(
                "Basic {}",
                base64::engine::general_purpose::STANDARD.encode(format!("{}:{secret}", j.email.trim()))
            )
        }
    })
}

/// One request to a tracker or a token endpoint.
pub(crate) struct Req<'a> {
    pub(crate) method: &'a str,
    /// Path and nothing else; the base's prefix is already in it.
    pub(crate) path: String,
    pub(crate) content_type: &'a str,
    pub(crate) authorization: Option<String>,
    pub(crate) github_version: bool,
    /// More headers (names are fixed strings; values have no control characters).
    pub(crate) extra: Vec<(&'static str, String)>,
    pub(crate) body: Vec<u8>,
}

/// Send one request through the raw engine with the gate restricted to the allow list. Everything else about the
/// gate (kill switch, rate limit, private-address refusal) still applies. The error is a status and a message
/// that never contains a credential.
async fn transmit(
    st: &AppState,
    cfg: &Config,
    base: &Base,
    r: Req<'_>,
) -> Result<(u16, Vec<u8>), (StatusCode, String)> {
    let scope = cfg.scope().map_err(|e| (StatusCode::CONFLICT, e.to_string()))?;
    transmit_scoped(st, scope, base, r).await
}

/// [`transmit`] with the allow list given as a scope: the issue trackers' and the notification destinations' both
/// come through here, so the gate view, the timeouts and the answer cap are the same.
pub(crate) async fn transmit_scoped(
    st: &AppState,
    scope: Scope,
    base: &Base,
    r: Req<'_>,
) -> Result<(u16, Vec<u8>), (StatusCode, String)> {
    let t = std::time::Duration::from_secs(30);
    transmit_scoped_timeout(st, scope, base, r, t, std::time::Duration::from_secs(15)).await
}

/// Like [`transmit_scoped`] with the whole-call and idle timeouts given.
pub(crate) async fn transmit_scoped_timeout(
    st: &AppState,
    scope: Scope,
    base: &Base,
    r: Req<'_>,
    total_timeout: std::time::Duration,
    idle_timeout: std::time::Duration,
) -> Result<(u16, Vec<u8>), (StatusCode, String)> {
    let path = if r.path.is_empty() {
        "/".to_string()
    } else {
        r.path
    };
    let authority = match (base.scheme, base.port) {
        (Scheme::Https, 443) | (Scheme::Http, 80) => base.host.clone(),
        (_, p) => format!("{}:{p}", base.host),
    };
    let host_header = if base.host.contains(':') {
        format!("[{}]", base.host)
    } else {
        authority
    };
    let mut raw = format!(
        "{} {path} HTTP/1.1\r\nHost: {host_header}\r\nUser-Agent: bosun\r\nAccept: application/json\r\nAccept-Encoding: identity\r\nContent-Type: {}\r\nConnection: close\r\nContent-Length: {}\r\n",
        r.method,
        r.content_type,
        r.body.len()
    );
    if let Some(a) = &r.authorization {
        raw.push_str(&format!("Authorization: {a}\r\n"));
    }
    if r.github_version {
        raw.push_str("X-GitHub-Api-Version: 2022-11-28\r\n");
    }
    for (k, v) in &r.extra {
        raw.push_str(&format!("{k}: {v}\r\n"));
    }
    raw.push_str("\r\n");
    let mut raw = raw.into_bytes();
    raw.extend_from_slice(&r.body);

    let engine = st
        .inner
        .repeater
        .clone()
        .with_gate(st.inner.repeater.gate().restricted_to(scope));
    let opts = SendOptions {
        source: FlowSource::Plugin,
        verify_tls: true,
        total_timeout,
        idle_timeout,
        max_response: MAX_ANSWER,
        ..SendOptions::default()
    };
    let ex = engine
        .send(
            &Target::new(base.scheme, base.host.clone(), base.port),
            &raw,
            &opts,
        )
        .await
        .map_err(|e| match &e {
            SendError::Refused(e) => (
                StatusCode::FORBIDDEN,
                format!("refused by the gate (the host must be on the allow list): {e}"),
            ),
            e => (StatusCode::BAD_GATEWAY, e.to_string()),
        })?;
    let answer = RawResponse::parse(&ex.response).ok().map(|r| {
        let chunked = r.headers.iter().any(|(k, v)| {
            k.eq_ignore_ascii_case("transfer-encoding") && v.to_ascii_lowercase().ends_with(b"chunked")
        });
        let body = if chunked {
            bosun_crawl::dechunk(&r.body).unwrap_or_default()
        } else {
            r.body
        };
        (r.status, body)
    });
    answer.ok_or((
        StatusCode::BAD_GATEWAY,
        "the tracker sent no usable response".into(),
    ))
}

/// A short, safe reading of an OAuth error answer: only the `error` code, restricted to a plain charset. The
/// answer's other fields (which could echo a token) are never shown.
fn oauth_error_code(body: &[u8]) -> String {
    serde_json::from_slice::<serde_json::Value>(body)
        .ok()
        .and_then(|v| v.get("error").and_then(|e| e.as_str().map(str::to_string)))
        .filter(|c| {
            c.len() <= 64
                && c.chars()
                    .all(|ch| ch.is_ascii_alphanumeric() || "_- .".contains(ch))
        })
        .unwrap_or_else(|| "no error code".into())
}

/// A token worth storing: one line of text, not absurdly long.
fn token_value(v: &serde_json::Value, field: &str) -> Option<String> {
    let t = v.get(field)?.as_str()?.trim();
    (!t.is_empty() && t.len() <= 16 * 1024 && !t.chars().any(char::is_control)).then(|| t.to_string())
}

/// Exchange the refresh token for a new access token and write the new secrets back to the vault. Returns the
/// new access token. Errors are messages without any secret. Called with the push lock held, so a rotating
/// refresh token is never spent twice.
async fn refresh_access_token(
    st: &AppState,
    caller: &Caller,
    cfg: &Config,
    name: &str,
    access_id: i64,
    o: &OAuthRefresh,
) -> Result<String, String> {
    let p = st.project();
    let key = st.inner.data_key.clone();
    let (refresh_id, client_id) = (o.refresh_vault_id, o.client_secret_vault_id);
    let (refresh, client_secret) = {
        let (p, key) = (p.clone(), key.clone());
        tokio::task::spawn_blocking(move || {
            let r = crate::vault::open_secret(&p, &key, refresh_id)?;
            let c = match client_id {
                Some(id) => Some(crate::vault::open_secret(&p, &key, id)?),
                None => None,
            };
            Ok::<_, bosun_store::StoreError>((r, c))
        })
        .await
        .map_err(|e| e.to_string())?
        .map_err(|e| {
            tracing::error!(error = %e, "could not open the OAuth secrets");
            "could not open the OAuth secrets (see the server log)".to_string()
        })?
    };
    let refresh = refresh
        .and_then(secret_text)
        .ok_or("the refresh token's vault entry is missing or is not a single line of text")?;
    let client_secret = match client_secret {
        Some(c) => Some(
            c.and_then(secret_text)
                .ok_or("the client secret's vault entry is missing or is not a single line of text")?,
        ),
        None => None,
    };
    let base = parse_base(&o.token_url)?;
    // Built in a block: the serializer is not `Send` and must not live across the await below.
    let (content_type, form_body) = match o.token_format {
        TokenFormat::Form => {
            let mut form = url::form_urlencoded::Serializer::new(String::new());
            form.append_pair("grant_type", "refresh_token")
                .append_pair("refresh_token", &refresh)
                .append_pair("client_id", o.client_id.trim());
            if let Some(c) = &client_secret {
                form.append_pair("client_secret", c);
            }
            ("application/x-www-form-urlencoded", form.finish().into_bytes())
        }
        TokenFormat::Json => {
            let mut v = serde_json::json!({
                "grant_type": "refresh_token",
                "refresh_token": refresh,
                "client_id": o.client_id.trim(),
            });
            if let (Some(c), Some(m)) = (&client_secret, v.as_object_mut()) {
                m.insert("client_secret".into(), serde_json::Value::String(c.clone()));
            }
            (
                "application/json",
                serde_json::to_vec(&v).map_err(|e| e.to_string())?,
            )
        }
    };
    let (status, body) = transmit(
        st,
        cfg,
        &base,
        Req {
            method: "POST",
            path: base.path.clone(),
            content_type,
            authorization: None,
            github_version: false,
            extra: Vec::new(),
            body: form_body,
        },
    )
    .await
    .map_err(|(_, m)| format!("the token endpoint could not be reached: {m}"))?;
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap_or(serde_json::Value::Null);
    let access = token_value(&json, "access_token");
    let (true, Some(access)) = ((200..300).contains(&status), access) else {
        return Err(format!(
            "the token endpoint refused the refresh (status {status}, error: {})",
            oauth_error_code(&body)
        ));
    };
    let rotated = token_value(&json, "refresh_token").filter(|r| *r != refresh);
    {
        let (p, access) = (p.clone(), access.clone());
        let rotated = rotated.clone();
        tokio::task::spawn_blocking(move || {
            crate::vault::replace_secret(&p, &key, access_id, &access)?;
            if let Some(r) = rotated {
                crate::vault::replace_secret(&p, &key, refresh_id, &r)?;
            }
            Ok::<_, bosun_store::StoreError>(())
        })
        .await
        .map_err(|e| e.to_string())?
        .map_err(|e| {
            tracing::error!(error = %e, "could not store the refreshed OAuth token");
            "could not store the refreshed token (see the server log)".to_string()
        })?;
    }
    caller
        .audit(
            st,
            "trackers.oauth_refresh",
            &format!(
                "refreshed the access token for {name}: vault entry {access_id}{}",
                if rotated.is_some() {
                    format!(" and the rotated refresh token in entry {refresh_id}")
                } else {
                    String::new()
                }
            ),
        )
        .await;
    Ok(access)
}

/// `POST /issues/{id}/push`: create the issue in the configured tracker. Tester role (the text leaves Bosun),
/// secrets redacted unless `redact` is `false`, audited whatever the outcome. The check for an earlier link, the
/// send and the storing of the new link happen under one lock, so two pushes of an issue at once cannot both
/// reach the tracker: the second waits and returns the first's link.
pub async fn push(
    State(st): State<AppState>,
    caller: Caller,
    Path(id): Path<i64>,
    Json(b): Json<PushBody>,
) -> R {
    caller.require(Role::Tester)?;
    let tracker = Tracker::parse(&b.tracker).map_err(|e| reject(StatusCode::BAD_REQUEST, &e.to_string()))?;
    let redact = b.redact != Some(false);
    let p = st.project();
    let name = b.tracker.to_ascii_lowercase();
    let _one_at_a_time = st.inner.tracker_push.lock().await;
    // A second push of the same issue to the same tracker makes no request: the first link is returned.
    let known = {
        let (p, name) = (p.clone(), name.clone());
        blocking(move || p.issue_link(id, &name))
            .await?
            .map_err(internal)?
    };
    if let Some(l) = known {
        caller
            .audit(
                &st,
                "issues.tracker_push",
                &format!(
                    "issue {id} was already pushed to {name} as {}; nothing sent",
                    l.key
                ),
            )
            .await;
        return Ok(Json(PushReply {
            tracker: name,
            key: l.key,
            url: l.url,
            already: true,
        })
        .into_response());
    }
    let cfg = {
        let p = p.clone();
        blocking(move || load(&p)).await?.map_err(internal)?
    };
    let not_set = || {
        reject(
            StatusCode::CONFLICT,
            &format!("{name} is not set up: an admin configures it under PUT /trackers"),
        )
    };
    let dest = cfg.dest(tracker).ok_or_else(not_set)?;
    let vault_id = cfg.vault_id(tracker).ok_or_else(not_set)?;
    let (auth, oauth) = cfg.auth_of(tracker).ok_or_else(not_set)?;
    let base = cfg
        .base_of(tracker)
        .ok_or_else(not_set)?
        .map_err(|e| reject(StatusCode::CONFLICT, &format!("{name}: {e}")))?;
    cfg.scope()
        .map_err(|e| reject(StatusCode::CONFLICT, &e.to_string()))?;

    let issue = {
        let p = p.clone();
        blocking(move || crate::issues::report_issue_by_id(&p, id))
            .await?
            .map_err(internal)?
    };
    let Some(issue) = issue else {
        return Err(reject(StatusCode::NOT_FOUND, "no such issue"));
    };
    let export = bosun_report::tracker_export(&issue, tracker, bosun_report::Options { redact });
    let plan = bosun_report::push_plan(&export, &dest).map_err(|e| reject(StatusCode::CONFLICT, &e))?;

    let secret = {
        let (p, key) = (p.clone(), st.inner.data_key.clone());
        blocking(move || crate::vault::open_secret(&p, &key, vault_id)).await?
    }
    .map_err(internal)?
    .and_then(secret_text);
    let mut secret = match (secret, oauth) {
        (Some(s), _) => s,
        // An OAuth access token that has never been fetched: the vault entry may hold a placeholder, but an
        // empty or missing one is refreshed right away.
        (None, Some(o)) => refresh_access_token(&st, &caller, &cfg, &name, vault_id, o)
            .await
            .map_err(|m| reject(StatusCode::BAD_GATEWAY, &format!("{name}: {m}")))?,
        (None, None) => {
            return Err(reject(
                StatusCode::CONFLICT,
                &format!("{name}: the vault entry is missing or is not a single line of text"),
            ));
        }
    };

    let body = serde_json::to_vec(&plan.body).map_err(internal)?;
    let path = format!("{}{}", base.path, plan.path);
    let kept = if redact { "" } else { ", secrets kept" };
    let mut refreshed = false;
    let (status, answer) = loop {
        let authz = authorization(&cfg, tracker, auth, &secret).ok_or_else(not_set)?;
        let sent = transmit(
            &st,
            &cfg,
            &base,
            Req {
                method: "POST",
                path: path.clone(),
                content_type: "application/json",
                authorization: Some(authz),
                github_version: tracker == Tracker::Github,
                extra: Vec::new(),
                body: body.clone(),
            },
        )
        .await;
        match sent {
            Ok((401, _)) if !refreshed && oauth.is_some() => {
                refreshed = true;
                let Some(o) = oauth else { unreachable!() };
                match refresh_access_token(&st, &caller, &cfg, &name, vault_id, o).await {
                    Ok(t) => secret = t,
                    Err(m) => {
                        caller
                            .audit(
                                &st,
                                "issues.tracker_push",
                                &format!(
                                    "issue {id} to {name} was refused (401) and the token refresh failed: {m}"
                                ),
                            )
                            .await;
                        return Err(reject(StatusCode::BAD_GATEWAY, &format!("{name}: {m}")));
                    }
                }
            }
            Ok(a) => break a,
            Err((status, msg)) => {
                caller
                    .audit(
                        &st,
                        "issues.tracker_push",
                        &format!("issue {id} to {name} failed before it was sent: {msg}"),
                    )
                    .await;
                return Err(reject(status, &msg));
            }
        }
    };
    match bosun_report::parse_created(tracker, &base.text, status, &answer) {
        Ok(c) => {
            // Keep the link so a second push is not a duplicate. A failure to write it must not hide the
            // issue that now exists in the tracker, so it is logged and the link is still returned.
            let link = bosun_store::IssueLink {
                tracker: name.clone(),
                key: c.key.clone(),
                url: c.url.clone(),
                created_ms: bosun_model::now_ms(),
            };
            let p2 = p.clone();
            if let Ok(Err(e)) = blocking(move || p2.issue_link_add(id, &link)).await {
                tracing::error!(error = %e, "could not keep the tracker link");
            }
            caller
                .audit(
                    &st,
                    "issues.tracker_push",
                    &format!("issue {id} pushed to {name} as {}{kept}", c.key),
                )
                .await;
            Ok(Json(PushReply {
                tracker: name,
                key: c.key,
                url: c.url,
                already: false,
            })
            .into_response())
        }
        Err(m) => {
            caller
                .audit(
                    &st,
                    "issues.tracker_push",
                    &format!("issue {id} to {name} was sent{kept} but not created: {m}"),
                )
                .await;
            Err(reject(StatusCode::BAD_GATEWAY, &m))
        }
    }
}
