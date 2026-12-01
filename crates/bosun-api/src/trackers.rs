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

/// Where GitHub issues go.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct GithubDest {
    /// The API's base URL; empty means `https://api.github.com`. GitHub Enterprise Server: `https://host/api/v3`.
    #[serde(default)]
    pub base_url: Option<String>,
    /// `owner/name`.
    pub repo: String,
    /// The vault entry holding a personal access token.
    pub vault_id: i64,
}

/// Where Jira issues go (Jira Cloud or a site that takes the v3 REST API and basic authentication).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct JiraDest {
    /// The site's base URL, such as `https://example.atlassian.net`.
    pub base_url: String,
    pub project_key: String,
    /// An issue type name of the project, such as `Bug` or `Task`.
    pub issue_type: String,
    /// The account's email, the user half of the basic credentials.
    pub email: String,
    /// The vault entry holding the account's API token.
    pub vault_id: i64,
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
struct Base {
    scheme: Scheme,
    host: String,
    port: u16,
    /// The path prefix without a trailing slash (empty for none).
    path: String,
    /// The URL as text, without a trailing slash.
    text: String,
}

fn parse_base(raw: &str) -> Result<Base, String> {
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
        }
        if let Some(j) = &self.jira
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

/// `POST /issues/{id}/push`: create the issue in the configured tracker. Tester role (the text leaves Bosun),
/// secrets redacted unless `redact` is `false`, audited whatever the outcome.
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
    let base = cfg
        .base_of(tracker)
        .ok_or_else(not_set)?
        .map_err(|e| reject(StatusCode::CONFLICT, &format!("{name}: {e}")))?;
    let scope = cfg
        .scope()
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

    let key = st.inner.data_key.clone();
    let secret = {
        let p = p.clone();
        blocking(move || crate::vault::open_secret(&p, &key, vault_id)).await?
    }
    .map_err(internal)?
    .and_then(secret_text)
    .ok_or_else(|| {
        reject(
            StatusCode::CONFLICT,
            &format!("{name}: the vault entry is missing or is not a single line of text"),
        )
    })?;
    let authorization = match (tracker, &cfg.jira) {
        (Tracker::Github, _) => format!("Bearer {secret}"),
        (Tracker::Linear, _) => secret,
        (Tracker::Jira, Some(j)) => format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode(format!("{}:{secret}", j.email.trim()))
        ),
        (Tracker::Jira, None) => return Err(not_set()),
    };

    let body = serde_json::to_vec(&plan.body).map_err(internal)?;
    let path = format!("{}{}", base.path, plan.path);
    let path = if path.is_empty() { "/".to_string() } else { path };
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
        "POST {path} HTTP/1.1\r\nHost: {host_header}\r\nUser-Agent: bosun\r\nAccept: application/json\r\nAccept-Encoding: identity\r\nContent-Type: application/json\r\nAuthorization: {authorization}\r\nConnection: close\r\nContent-Length: {}\r\n",
        body.len()
    );
    if tracker == Tracker::Github {
        raw.push_str("X-GitHub-Api-Version: 2022-11-28\r\n");
    }
    raw.push_str("\r\n");
    let mut raw = raw.into_bytes();
    raw.extend_from_slice(&body);

    // Only the allow list is in scope for this send; everything else about the gate still applies.
    let engine = st
        .inner
        .repeater
        .clone()
        .with_gate(st.inner.repeater.gate().restricted_to(scope));
    let opts = SendOptions {
        source: FlowSource::Plugin,
        verify_tls: true,
        total_timeout: std::time::Duration::from_secs(30),
        idle_timeout: std::time::Duration::from_secs(15),
        max_response: MAX_ANSWER,
        ..SendOptions::default()
    };
    let kept = if redact { "" } else { ", secrets kept" };
    let sent = engine
        .send(
            &Target::new(base.scheme, base.host.clone(), base.port),
            &raw,
            &opts,
        )
        .await;
    let ex = match sent {
        Ok(ex) => ex,
        Err(e) => {
            let (status, msg) = match &e {
                SendError::Refused(e) => (
                    StatusCode::FORBIDDEN,
                    format!("refused by the gate (the host must be on the trackers allow list): {e}"),
                ),
                e => (StatusCode::BAD_GATEWAY, e.to_string()),
            };
            caller
                .audit(
                    &st,
                    "issues.tracker_push",
                    &format!("issue {id} to {name} failed before it was sent: {msg}"),
                )
                .await;
            return Err(reject(status, &msg));
        }
    };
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
    let result = match answer {
        Some((status, body)) => bosun_report::parse_created(tracker, &base.text, status, &body),
        None => Err("the tracker sent no usable response".into()),
    };
    match result {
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
