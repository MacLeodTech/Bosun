//! Recorded browser logins (WP-56): Bosun opens the login page in its own browser, types the credentials from the
//! vault into the form, submits it, and turns the requests the browser made into steps of a login macro.
//!
//! * The password (and the username, if it is a vault entry too) is opened on the server and goes into the browser
//!   page only. In the recording every place it appears is a `{{vault:ID}}` placeholder (see
//!   `bosun_auth::record`); a recording that would still hold it is refused. The recorded requests are not stored
//!   as flows, so they are not in the history either.
//! * Every request the browser makes goes through the scope gate (source `crawler`), like the browser crawl.
//! * Recording is audited by URL and vault entry id, never by value. Saved macros are project settings, in the same
//!   shape as a scan's `session` (so they hold placeholders only), and saving or deleting one is audited.

use std::collections::BTreeMap;

use std::sync::Arc;

use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use bosun_auth::record::Recording;
use bosun_auth::record::{RecordError, RecordedRequest, Secret, record};
use bosun_browser::engine::{BrowserEngine, GatePolicy, RequestPolicy};
use bosun_browser::login::LoginFill;
use bosun_browser::pool::Pool;
use bosun_store::Role;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::AppState;
use crate::auth::Caller;
use crate::security::{empty, reject};
use crate::sessionspec::{CaptureSpec, LoginSpec, SessionSpec};

type R = Result<Response, Response>;

const SETTING: &str = "login_macros";
const MAX_MACROS: usize = 50;
const MAX_NAME: usize = 64;

#[derive(Debug, Deserialize, ToSchema)]
pub struct RecordLoginBody {
    /// The login page: an absolute `http` or `https` URL inside the scope.
    pub url: String,
    /// The username to type, when it is not a secret.
    #[serde(default)]
    pub username: Option<String>,
    /// A vault entry holding the username, instead of `username`.
    #[serde(default)]
    pub username_vault_id: Option<i64>,
    /// The vault entry holding the password. It is typed into the form and replaced by a placeholder in the result.
    pub password_vault_id: i64,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct RecordLoginResult {
    /// What the browser sent, secrets replaced by placeholders, to review and edit.
    pub recording: Recording,
    /// A session to start from: the step that sent the password as the login, and the suggested capture.
    pub draft: Option<SessionSpec>,
}

#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct LoginMacro {
    pub name: String,
    pub session: SessionSpec,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct LoginMacroList {
    pub macros: Vec<LoginMacro>,
}

fn internal<E: std::fmt::Display>(e: E) -> Response {
    tracing::error!(error = %e, "a login macro task failed");
    reject(
        StatusCode::INTERNAL_SERVER_ERROR,
        "internal error (see the server log)",
    )
}

fn bad(m: &str) -> Response {
    reject(StatusCode::BAD_REQUEST, m)
}

/// The draft session for a recording: the login step as the login request.
fn draft(rec: &bosun_auth::record::Recording) -> Option<SessionSpec> {
    let s = &rec.steps[rec.login_step?];
    let capture = match rec.capture.kind.as_str() {
        "body" => CaptureSpec::Body {
            pattern: rec.capture.pattern.clone().unwrap_or_default(),
            header: rec.capture.header.clone().unwrap_or_default(),
            prefix: rec.capture.prefix.clone().unwrap_or_default(),
        },
        _ => CaptureSpec::Cookies,
    };
    Some(SessionSpec {
        login: LoginSpec {
            url: s.url.clone(),
            method: Some(s.method.clone()),
            headers: s.headers.clone(),
            body: s.body.clone(),
            content_type: s.content_type.clone(),
        },
        capture,
        expiry: None,
        refresh: None,
        prefetch: None,
    })
}

fn request_of(o: bosun_browser::observe::Observed) -> RecordedRequest {
    RecordedRequest {
        method: o.method,
        url: o.url,
        resource: o.resource,
        request_headers: o.request_headers,
        post_data: o.post_data,
        status: o.status,
        response_headers: o.response_headers,
        response_body: o.body,
    }
}

async fn open_secret(st: &AppState, id: i64) -> Result<String, Response> {
    let (p, key) = (st.project(), st.inner.data_key.clone());
    let s = tokio::task::spawn_blocking(move || crate::vault::open_secret(&p, &key, id))
        .await
        .map_err(internal)?
        .map_err(|e| bad(&e.to_string()))?
        .ok_or_else(|| bad(&format!("no vault entry {id}")))?;
    String::from_utf8(s).map_err(|_| bad("a vault entry used for the login is not text"))
}

/// Record a login through `pool`: the browser types `fill` into the form at `url`, and what it sent comes back with
/// every secret replaced. Every request of the browser is put to `policy`.
pub async fn record_with<E: BrowserEngine>(
    pool: &Pool<E>,
    policy: Arc<dyn RequestPolicy>,
    url: &str,
    fill: LoginFill,
    secrets: &[Secret],
) -> Result<Recording, Response> {
    let seen = async {
        let mut page = pool.page(policy).await?;
        page.login(url, &fill).await
    }
    .await
    .map_err(|e| {
        reject(
            StatusCode::BAD_GATEWAY,
            &format!("the browser could not record the login: {e}"),
        )
    })?;
    let requests: Vec<RecordedRequest> = seen.into_iter().map(request_of).collect();
    record(&requests, secrets).map_err(|e| match e {
        RecordError::TooShort => bad(&e.to_string()),
        RecordError::Leak(_) => reject(StatusCode::UNPROCESSABLE_ENTITY, &e.to_string()),
    })
}

pub async fn record_login(State(st): State<AppState>, caller: Caller, Json(b): Json<RecordLoginBody>) -> R {
    caller.require(Role::Tester)?;
    let url = bosun_crawl::parse_url(&b.url)
        .ok_or_else(|| bad("the login page URL is not an absolute http or https URL"))?;
    let Some(launcher) = st.inner.crawl_browser.as_ref() else {
        return Err(reject(
            StatusCode::CONFLICT,
            "recording a login needs a browser, which is not available on this server",
        ));
    };
    let Some(bin) = launcher.find() else {
        return Err(reject(
            StatusCode::CONFLICT,
            "no Chromium-based browser found: install Chromium or Chrome, or set browser.path in the config",
        ));
    };
    let (bin, no_sandbox) = (bin, launcher.no_sandbox);

    let password = open_secret(&st, b.password_vault_id).await?;
    let mut secrets = vec![Secret {
        value: password.clone(),
        vault_id: b.password_vault_id,
    }];
    let username = match (&b.username, b.username_vault_id) {
        (_, Some(id)) => {
            let u = open_secret(&st, id).await?;
            secrets.push(Secret {
                value: u.clone(),
                vault_id: id,
            });
            u
        }
        (Some(u), None) if !u.is_empty() => u.clone(),
        _ => return Err(bad("give a username or a vault entry that holds it")),
    };
    if secrets
        .iter()
        .any(|s| s.value.chars().count() < bosun_auth::record::MIN_SECRET_LEN)
    {
        return Err(bad(&RecordError::TooShort.to_string()));
    }

    let policy: Arc<dyn RequestPolicy> = Arc::new(GatePolicy::new(st.inner.gate.clone()));
    let pool = crate::browsercrawl::browser_pool(
        &st,
        std::slice::from_ref(&b.url),
        &bin,
        no_sandbox,
        1,
        false,
        true,
    )
    .await;
    let recording = record_with(&pool, policy, &b.url, LoginFill { username, password }, &secrets).await;
    pool.shutdown().await;
    let recording = recording?;
    caller
        .audit(
            &st,
            "auth.record_login",
            &format!(
                "recorded a login at {}://{}{} (password: vault entry {}, {} requests)",
                url.scheme.as_str(),
                url.authority(),
                url.path.split('?').next().unwrap_or("/"),
                b.password_vault_id,
                recording.steps.len()
            ),
        )
        .await;
    let draft = draft(&recording);
    Ok(Json(RecordLoginResult { recording, draft }).into_response())
}

pub(crate) fn load(p: &bosun_store::Project) -> BTreeMap<String, SessionSpec> {
    p.setting::<BTreeMap<String, SessionSpec>>(SETTING)
        .ok()
        .flatten()
        .unwrap_or_default()
}

pub async fn list(State(st): State<AppState>, caller: Caller) -> R {
    caller.require(Role::Viewer)?;
    let p = st.project();
    let all = tokio::task::spawn_blocking(move || load(&p))
        .await
        .map_err(internal)?;
    let macros = all
        .into_iter()
        .map(|(name, session)| LoginMacro { name, session })
        .collect();
    Ok(Json(LoginMacroList { macros }).into_response())
}

fn check_name(n: &str) -> Result<(), Response> {
    if n.is_empty() || n.chars().count() > MAX_NAME || n.chars().any(char::is_control) {
        return Err(bad(
            "the name must be 1 to 64 characters without control characters",
        ));
    }
    Ok(())
}

pub async fn put(
    State(st): State<AppState>,
    caller: Caller,
    Path(name): Path<String>,
    Json(spec): Json<SessionSpec>,
) -> R {
    caller.require(Role::Tester)?;
    check_name(&name)?;
    // The same checks a scan makes: URL, placeholders that name existing vault entries, capture rule, headers.
    crate::sessionspec::build(&st, &spec).await?;
    let p = st.project();
    let n = name.clone();
    let result = tokio::task::spawn_blocking(move || {
        let mut all = load(&p);
        if !all.contains_key(&n) && all.len() >= MAX_MACROS {
            return Ok(false);
        }
        all.insert(n, spec);
        p.set_setting(SETTING, &all).map(|()| true)
    })
    .await
    .map_err(internal)?
    .map_err(internal)?;
    if !result {
        return Err(reject(
            StatusCode::CONFLICT,
            "a project holds at most 50 login macros",
        ));
    }
    caller
        .audit(&st, "auth.login_macro_save", &format!("login macro `{name}`"))
        .await;
    Ok(empty(StatusCode::NO_CONTENT))
}

pub async fn delete(State(st): State<AppState>, caller: Caller, Path(name): Path<String>) -> R {
    caller.require(Role::Tester)?;
    let p = st.project();
    let n = name.clone();
    let found = tokio::task::spawn_blocking(move || {
        let mut all = load(&p);
        let found = all.remove(&n).is_some();
        if found {
            p.set_setting(SETTING, &all)?;
        }
        Ok::<_, bosun_store::StoreError>(found)
    })
    .await
    .map_err(internal)?
    .map_err(internal)?;
    if !found {
        return Err(reject(StatusCode::NOT_FOUND, "no such login macro"));
    }
    caller
        .audit(&st, "auth.login_macro_delete", &format!("login macro `{name}`"))
        .await;
    Ok(empty(StatusCode::NO_CONTENT))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use bosun_browser::mock::MockEngine;
    use bosun_browser::observe::Observed;

    const PW: &str = "Tr0ub4dor&3 x";

    struct Only(&'static str);
    impl RequestPolicy for Only {
        fn check(&self, url: &str) -> Result<(), String> {
            if url.starts_with(self.0) {
                Ok(())
            } else {
                Err(format!("{url} is out of scope"))
            }
        }
    }

    fn exchange(method: &str, url: &str, body: Option<String>, set_cookie: bool) -> Observed {
        Observed {
            method: method.into(),
            url: url.into(),
            resource: "Document".into(),
            request_headers: vec![("Content-Type".into(), "application/x-www-form-urlencoded".into())],
            post_data: body,
            status: Some(302),
            response_headers: if set_cookie {
                vec![("Set-Cookie".into(), "sid=abc; HttpOnly".into())]
            } else {
                vec![]
            },
            ..Default::default()
        }
    }

    /// A site whose form posts the password form-encoded, as a browser would.
    fn engine() -> MockEngine {
        MockEngine::default().with_login(|url, fill| {
            let enc: String = fill
                .password
                .bytes()
                .map(|b| {
                    if b.is_ascii_alphanumeric() {
                        (b as char).to_string()
                    } else {
                        format!("%{b:02X}")
                    }
                })
                .collect();
            vec![
                exchange("GET", url, None, false),
                exchange(
                    "POST",
                    "http://shop.test/session",
                    Some(format!("user={}&pw={enc}", fill.username)),
                    true,
                ),
                exchange("GET", "http://elsewhere.test/track", None, false),
            ]
        })
    }

    fn secrets() -> Vec<Secret> {
        vec![Secret {
            value: PW.into(),
            vault_id: 3,
        }]
    }

    fn fill() -> LoginFill {
        LoginFill {
            username: "alice".into(),
            password: PW.into(),
        }
    }

    #[tokio::test]
    async fn the_password_never_reaches_the_recording_or_the_draft() {
        let pool = Pool::new(engine(), 1);
        let policy: Arc<dyn RequestPolicy> = Arc::new(Only("http://shop.test/"));
        let rec = record_with(&pool, policy, "http://shop.test/login", fill(), &secrets())
            .await
            .map_err(|_| "refused")
            .unwrap();
        let d = draft(&rec).unwrap();
        let text = format!(
            "{}{}",
            serde_json::to_string(&rec).unwrap(),
            serde_json::to_string(&d).unwrap()
        );
        assert!(!text.contains(PW) && !text.contains("Tr0ub4dor"), "{text}");
        assert_eq!(d.login.body.as_deref(), Some("user=alice&pw={{vault:3|url}}"));
        assert_eq!(d.login.url, "http://shop.test/session");
        assert!(matches!(d.capture, CaptureSpec::Cookies));
        // The request the policy refused never reached the recording (the browser would not have sent it).
        assert!(rec.steps.iter().all(|s| !s.url.contains("elsewhere")));
        pool.shutdown().await;
    }

    #[tokio::test]
    async fn a_login_page_out_of_scope_is_refused_and_nothing_is_recorded() {
        let pool = Pool::new(engine(), 1);
        let policy: Arc<dyn RequestPolicy> = Arc::new(Only("http://other.test/"));
        let r = record_with(&pool, policy, "http://shop.test/login", fill(), &secrets()).await;
        assert_eq!(r.err().map(|e| e.status()), Some(StatusCode::BAD_GATEWAY));
        pool.shutdown().await;
    }

    #[tokio::test]
    async fn a_password_that_cannot_be_replaced_is_refused() {
        // The page sends the password base64-encoded: not a form this recorder can swap for a placeholder.
        let engine = MockEngine::default().with_login(|_, fill| {
            let b64 = base64_of(fill.password.as_bytes());
            vec![exchange(
                "POST",
                "http://shop.test/s",
                Some(format!("auth={b64}")),
                true,
            )]
        });
        let pool = Pool::new(engine, 1);
        let policy: Arc<dyn RequestPolicy> = Arc::new(Only("http://shop.test/"));
        let r = record_with(&pool, policy, "http://shop.test/login", fill(), &secrets()).await;
        assert_eq!(
            r.err().map(|e| e.status()),
            Some(StatusCode::UNPROCESSABLE_ENTITY)
        );
        pool.shutdown().await;
    }

    fn base64_of(data: &[u8]) -> String {
        const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::new();
        for c in data.chunks(3) {
            let n = (u32::from(c[0]) << 16)
                | (u32::from(*c.get(1).unwrap_or(&0)) << 8)
                | u32::from(*c.get(2).unwrap_or(&0));
            out.push(T[(n >> 18) as usize & 63] as char);
            out.push(T[(n >> 12) as usize & 63] as char);
            out.push(if c.len() > 1 {
                T[(n >> 6) as usize & 63] as char
            } else {
                '='
            });
            out.push(if c.len() > 2 {
                T[n as usize & 63] as char
            } else {
                '='
            });
        }
        out
    }
}
