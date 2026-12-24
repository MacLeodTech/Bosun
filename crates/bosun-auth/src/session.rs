//! Session handling: sign in with a login macro, keep the session's headers, and sign in again when it expires.
//!
//! The macro is a recorded login request (with its credentials already filled in from the vault by the caller) and
//! a rule for what to keep from the answer: every cookie it sets, or a token from its body or a header. The
//! session's headers then replace the `Cookie` and `Authorization` headers of whatever the caller sends. When an
//! answer looks like an expired session ([`Expiry`]), the caller asks for a refresh and tries once more.

use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use bosun_http::{Engine, SendError, SendOptions};
use bosun_model::{FlowSource, Target};
use regex::Regex;

/// Sign-ins one session will do before it gives up (a wrong password must not loop).
pub const MAX_SIGN_INS: u32 = 25;

/// What to keep from the login answer.
#[derive(Debug, Clone)]
pub enum Capture {
    /// Every `Set-Cookie` of the answer, sent back as one `Cookie` header.
    Cookies,
    /// The first capture group of `pattern` on the body, sent as `header: {prefix}{value}`.
    Body {
        pattern: Regex,
        header: String,
        prefix: String,
    },
    /// The value of a response header, sent as `header: {prefix}{value}`.
    Header {
        from: String,
        header: String,
        prefix: String,
    },
}

/// When an answer means the session has ended.
#[derive(Debug, Clone)]
pub struct Expiry {
    pub statuses: Vec<u16>,
    /// A redirect whose `Location` contains this (the login page).
    pub redirect_contains: Option<String>,
    /// A body that contains this.
    pub body_contains: Option<String>,
    /// Text every page of the signed-in app has (a logout link, the user's name). A successful HTML answer without
    /// it counts as logged out. Weaker than the rules above: an error page can lack the text without the session
    /// having ended, so a scan that signs in again for such an answer takes the second answer as it comes
    /// ([`Expiry::definite`]).
    pub logged_in_contains: Option<String>,
}

impl Default for Expiry {
    fn default() -> Self {
        Self {
            statuses: vec![401],
            redirect_contains: Some("login".into()),
            body_contains: None,
            logged_in_contains: None,
        }
    }
}

impl Expiry {
    /// An answer that says the session has ended by what it is (a status, a redirect to the login page, a phrase),
    /// not by what it lacks. `headers` are lowercased names and text values.
    pub fn definite(&self, status: u16, headers: &[(String, String)], body: &str) -> bool {
        if self.statuses.contains(&status) {
            return true;
        }
        if (300..400).contains(&status)
            && let Some(frag) = &self.redirect_contains
            && headers
                .iter()
                .any(|(k, v)| k == "location" && v.to_ascii_lowercase().contains(&frag.to_ascii_lowercase()))
        {
            return true;
        }
        self.body_contains
            .as_ref()
            .is_some_and(|b| body.contains(b.as_str()))
    }

    /// Whether the answer means the session has ended: [`Expiry::definite`], or a successful HTML page without the
    /// logged-in text.
    pub fn expired(&self, status: u16, headers: &[(String, String)], body: &str) -> bool {
        if self.definite(status, headers, body) {
            return true;
        }
        self.logged_in_contains.as_ref().is_some_and(|text| {
            (200..300).contains(&status)
                && headers
                    .iter()
                    .any(|(k, v)| k == "content-type" && v.to_ascii_lowercase().contains("html"))
                && !body.contains(text.as_str())
        })
    }
}

#[derive(Debug, Clone)]
pub struct LoginMacro {
    pub target: Target,
    pub request: Vec<u8>,
    pub capture: Capture,
}

/// Longest token read from a login page.
pub const MAX_PREFETCH_TOKEN: usize = 4096;

/// A request sent before every sign-in, to read a one-time token (a CSRF token, say) from the login page. The first
/// capture group of `pattern` on its answer replaces `{{token}}` (as it is), `{{token|url}}` (percent-encoded) or
/// `{{token|json}}` (escaped for a JSON string) in the login request. The cookies the answer sets go with the login
/// request in place of any `Cookie` or `Authorization` header it has.
#[derive(Debug, Clone)]
pub struct Prefetch {
    pub target: Target,
    pub request: Vec<u8>,
    pub pattern: Regex,
}

/// A token refresh call: a request that renews the session without signing in again (the credentials stay in the
/// vault and are not sent). It goes out with the session's current headers (`Cookie`, `Authorization`) in place of
/// its own, and what `capture` keeps from the answer is merged into them: a cookie replaces the cookie of the same
/// name, any other header the header of the same name.
#[derive(Debug, Clone)]
pub struct RefreshMacro {
    pub target: Target,
    pub request: Vec<u8>,
    pub capture: Capture,
}

#[derive(Debug, thiserror::Error)]
pub enum SessionError {
    #[error("the login request was refused: {0}")]
    Refused(String),
    #[error("the login request failed: {0}")]
    Send(String),
    #[error("the login did not give a session (status {0:?}); check the credentials and the capture rule")]
    NoSession(Option<u16>),
    #[error("{0}")]
    Failed(String),
    #[error("gave up after {0} sign-ins")]
    TooMany(u32),
}

#[derive(Default)]
struct State {
    headers: Vec<(String, String)>,
    signed_in: bool,
    /// The first sign-in failure. Nothing signs in again after it: a wrong password must not be tried over and
    /// over (it could lock the account).
    failed: Option<String>,
    /// A refresh that did not work is not tried again until the next sign-in.
    refresh_failed: bool,
}

/// A live session. Share it behind an `Arc`.
pub struct Session {
    engine: Engine,
    login: LoginMacro,
    refresh_macro: Option<RefreshMacro>,
    prefetch: Option<Prefetch>,
    pub expiry: Expiry,
    state: tokio::sync::Mutex<State>,
    generation: AtomicU64,
    sign_ins: AtomicU32,
    refreshes: AtomicU32,
}

impl Session {
    pub fn new(engine: Engine, login: LoginMacro, expiry: Expiry) -> Self {
        Self {
            engine,
            login,
            refresh_macro: None,
            prefetch: None,
            expiry,
            state: tokio::sync::Mutex::default(),
            generation: AtomicU64::new(0),
            sign_ins: AtomicU32::new(0),
            refreshes: AtomicU32::new(0),
        }
    }

    /// Renew the session with this request when it ends, and sign in only if the refresh does not work.
    #[must_use]
    pub fn with_refresh(mut self, refresh: RefreshMacro) -> Self {
        self.refresh_macro = Some(refresh);
        self
    }

    /// Read a one-time token from the login page before every sign-in.
    #[must_use]
    pub fn with_prefetch(mut self, prefetch: Prefetch) -> Self {
        self.prefetch = Some(prefetch);
        self
    }

    /// The login request for this sign-in: with the page's token and cookies in it if there is a prefetch.
    async fn login_request(&self, opts: &SendOptions) -> Result<Vec<u8>, SessionError> {
        let Some(p) = &self.prefetch else {
            return Ok(self.login.request.clone());
        };
        let ex = self
            .engine
            .send(&p.target, &p.request, opts)
            .await
            .map_err(|e| match e {
                SendError::Refused(e) => SessionError::Refused(e.to_string()),
                e => SessionError::Send(format!("the login page: {e}")),
            })?;
        let (_, body) = split(&ex.response);
        let token = p
            .pattern
            .captures(&body)
            .and_then(|c| c.get(1))
            .map(|m| m.as_str().to_string())
            .ok_or_else(|| {
                SessionError::Failed(format!(
                    "the login page (status {:?}) has no token matching the pattern",
                    ex.status
                ))
            })?;
        if token.is_empty()
            || token.len() > MAX_PREFETCH_TOKEN
            || token.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0)
        {
            return Err(SessionError::Failed(
                "the token from the login page is empty, too long, or has a line break".into(),
            ));
        }
        let request = fill_token(&self.login.request, &token);
        let cookies = capture(&Capture::Cookies, &ex.response);
        Ok(if cookies.is_empty() {
            request
        } else {
            super::matrix::with_identity(&request, &cookies)
        })
    }

    /// How many times this session has been renewed by a refresh call.
    pub fn refreshes(&self) -> u32 {
        self.refreshes.load(Ordering::SeqCst)
    }

    /// How many times this session has signed in.
    pub fn sign_ins(&self) -> u32 {
        self.sign_ins.load(Ordering::SeqCst)
    }

    /// The session's headers and their generation, signing in first if there is no session yet.
    pub async fn headers(&self) -> Result<(Vec<(String, String)>, u64), SessionError> {
        let mut st = self.state.lock().await;
        if !st.signed_in {
            self.sign_in(&mut st).await?;
        }
        Ok((st.headers.clone(), self.generation.load(Ordering::SeqCst)))
    }

    /// Renew the session (with the refresh call if there is one, else by signing in again), unless another caller
    /// already has since `stale` (the generation the failing request used).
    pub async fn refresh(&self, stale: u64) -> Result<(), SessionError> {
        let mut st = self.state.lock().await;
        if self.generation.load(Ordering::SeqCst) != stale && st.signed_in {
            return Ok(());
        }
        if st.signed_in && !st.refresh_failed && self.refresh_macro.is_some() {
            if self.try_refresh(&mut st).await {
                return Ok(());
            }
            st.refresh_failed = true;
        }
        self.sign_in(&mut st).await
    }

    /// One refresh call; false if it was refused, failed, or gave nothing to keep.
    async fn try_refresh(&self, st: &mut State) -> bool {
        let Some(m) = &self.refresh_macro else {
            return false;
        };
        if self.refreshes.fetch_add(1, Ordering::SeqCst) >= MAX_SIGN_INS {
            self.refreshes.fetch_sub(1, Ordering::SeqCst);
            return false;
        }
        let opts = SendOptions {
            source: FlowSource::Scanner,
            update_content_length: true,
            ..SendOptions::default()
        };
        let request = super::matrix::with_identity(&m.request, &st.headers);
        let Ok(ex) = self.engine.send(&m.target, &request, &opts).await else {
            return false;
        };
        let kept = capture(&m.capture, &ex.response);
        if kept.is_empty() {
            return false;
        }
        st.headers = merge(&st.headers, kept);
        self.generation.fetch_add(1, Ordering::SeqCst);
        true
    }

    async fn sign_in(&self, st: &mut State) -> Result<(), SessionError> {
        if let Some(why) = &st.failed {
            return Err(SessionError::Failed(why.clone()));
        }
        let r = self.try_sign_in(st).await;
        if let Err(e) = &r {
            st.signed_in = false;
            st.failed = Some(e.to_string());
        }
        r
    }

    async fn try_sign_in(&self, st: &mut State) -> Result<(), SessionError> {
        if self.sign_ins.fetch_add(1, Ordering::SeqCst) >= MAX_SIGN_INS {
            self.sign_ins.fetch_sub(1, Ordering::SeqCst);
            return Err(SessionError::TooMany(MAX_SIGN_INS));
        }
        let opts = SendOptions {
            source: FlowSource::Scanner,
            update_content_length: true,
            ..SendOptions::default()
        };
        let request = self.login_request(&opts).await?;
        let ex = self
            .engine
            .send(&self.login.target, &request, &opts)
            .await
            .map_err(|e| match e {
                SendError::Refused(e) => SessionError::Refused(e.to_string()),
                e => SessionError::Send(e.to_string()),
            })?;
        let headers = capture(&self.login.capture, &ex.response);
        if headers.is_empty() {
            st.signed_in = false;
            return Err(SessionError::NoSession(ex.status));
        }
        st.headers = headers;
        st.signed_in = true;
        st.refresh_failed = false;
        self.generation.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
}

/// `request` with `{{token}}`, `{{token|url}}` and `{{token|json}}` replaced by `token`, plain, percent-encoded or
/// escaped for a JSON string.
fn fill_token(request: &[u8], token: &str) -> Vec<u8> {
    let url: String = token
        .bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
                (b as char).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect();
    let json = serde_json::to_string(token).unwrap_or_default();
    let json = json[1..json.len().saturating_sub(1)].to_string();
    let mut out = request.to_vec();
    for (marker, value) in [
        ("{{token|url}}", &url),
        ("{{token|json}}", &json),
        ("{{token}}", &token.to_string()),
    ] {
        let m = marker.as_bytes();
        let mut i = 0;
        while i + m.len() <= out.len() {
            if &out[i..i + m.len()] == m {
                out.splice(i..i + m.len(), value.bytes());
                i += value.len();
            } else {
                i += 1;
            }
        }
    }
    out
}

fn split(raw: &[u8]) -> (Vec<(String, String)>, String) {
    let end = raw.windows(4).position(|w| w == b"\r\n\r\n");
    let (head, body) = match end {
        Some(p) => (&raw[..p], &raw[p + 4..]),
        None => (raw, &[][..]),
    };
    let headers = String::from_utf8_lossy(head)
        .lines()
        .skip(1)
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_string()))
        .collect();
    (headers, String::from_utf8_lossy(body).into_owned())
}

/// `new` over `old`: a header replaces the one of the same name; a `Cookie` header replaces cookie by cookie.
fn merge(old: &[(String, String)], new: Vec<(String, String)>) -> Vec<(String, String)> {
    let mut out = old.to_vec();
    for (k, v) in new {
        match out.iter_mut().find(|(ok, _)| ok.eq_ignore_ascii_case(&k)) {
            Some((_, ov)) if k.eq_ignore_ascii_case("cookie") => {
                let mut jar: Vec<(String, String)> = ov
                    .split(';')
                    .filter_map(|c| c.trim().split_once('='))
                    .map(|(a, b)| (a.to_string(), b.to_string()))
                    .collect();
                for c in v.split(';').filter_map(|c| c.trim().split_once('=')) {
                    match jar.iter_mut().find(|(n, _)| n == c.0) {
                        Some(e) => e.1 = c.1.to_string(),
                        None => jar.push((c.0.to_string(), c.1.to_string())),
                    }
                }
                *ov = jar
                    .iter()
                    .map(|(a, b)| format!("{a}={b}"))
                    .collect::<Vec<_>>()
                    .join("; ");
            }
            Some((_, ov)) => *ov = v,
            None => out.push((k, v)),
        }
    }
    out
}

fn capture(rule: &Capture, response: &[u8]) -> Vec<(String, String)> {
    let (headers, body) = split(response);
    match rule {
        Capture::Cookies => {
            let jar: Vec<String> = headers
                .iter()
                .filter(|(k, _)| k == "set-cookie")
                .filter_map(|(_, v)| v.split(';').next())
                .filter(|c| c.contains('=') && !c.ends_with('=')) // an emptied cookie clears it
                .map(str::to_string)
                .collect();
            if jar.is_empty() {
                vec![]
            } else {
                vec![("Cookie".into(), jar.join("; "))]
            }
        }
        Capture::Body {
            pattern,
            header,
            prefix,
        } => pattern
            .captures(&body)
            .and_then(|c| c.get(1))
            .map(|m| vec![(header.clone(), format!("{prefix}{}", m.as_str()))])
            .unwrap_or_default(),
        Capture::Header { from, header, prefix } => headers
            .iter()
            .find(|(k, _)| *k == from.to_ascii_lowercase())
            .map(|(_, v)| vec![(header.clone(), format!("{prefix}{v}"))])
            .unwrap_or_default(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn h(k: &str, v: &str) -> (String, String) {
        (k.into(), v.into())
    }

    #[test]
    fn expiry_matches_status_login_redirect_and_body() {
        let e = Expiry::default();
        assert!(e.expired(401, &[], ""));
        assert!(e.expired(302, &[h("location", "/Login?next=/app")], ""));
        assert!(!e.expired(302, &[h("location", "/app/next")], ""));
        assert!(!e.expired(200, &[], "welcome"));
        let e = Expiry {
            body_contains: Some("session expired".into()),
            ..Expiry::default()
        };
        assert!(e.expired(200, &[], "error: session expired"));
        // The logged-in text: a successful HTML page without it is logged out, but not by a definite sign.
        let e = Expiry {
            logged_in_contains: Some("Sign out".into()),
            ..Expiry::default()
        };
        let html = [h("content-type", "text/html; charset=utf-8")];
        assert!(e.expired(200, &html, "<p>Welcome</p>"));
        assert!(!e.definite(200, &html, "<p>Welcome</p>"));
        assert!(!e.expired(200, &html, "<a>Sign out</a>"));
        assert!(
            !e.expired(200, &[h("content-type", "application/json")], "{}"),
            "only HTML pages are judged"
        );
        assert!(
            !e.expired(500, &html, "<p>oops</p>"),
            "an error status says nothing about the session"
        );
    }

    #[test]
    fn merge_replaces_cookies_by_name_and_headers_by_name() {
        let old = vec![h("Cookie", "sid=old; rt=r1"), h("X-A", "1")];
        let got = merge(&old, vec![h("Cookie", "sid=new; extra=2"), h("x-a", "2")]);
        assert_eq!(got, [h("Cookie", "sid=new; rt=r1; extra=2"), h("X-A", "2")]);
        assert_eq!(merge(&[], vec![h("A", "b")]), [h("A", "b")]);
    }

    #[test]
    fn fill_token_replaces_plain_url_and_json_forms() {
        let req = b"POST /l HTTP/1.1\r\nX-T: {{token}}\r\n\r\n{\"t\":\"{{token|json}}\"}&t={{token|url}}";
        let got = fill_token(req, "a\"b c&d");
        let got = String::from_utf8(got).unwrap();
        assert!(got.contains("X-T: a\"b c&d\r\n"), "{got}");
        assert!(got.contains(r#"{"t":"a\"b c&d"}"#), "{got}");
        assert!(got.ends_with("&t=a%22b%20c%26d"), "{got}");
        assert_eq!(fill_token(b"no marker", "x"), b"no marker");
    }

    #[test]
    fn capture_keeps_cookies_a_body_token_or_a_header() {
        let resp = b"HTTP/1.1 200 OK\r\nSet-Cookie: sid=abc; Path=/; HttpOnly\r\nSet-Cookie: gone=; Max-Age=0\r\nSet-Cookie: t=1\r\nX-Token: hdr\r\n\r\n{\"token\":\"tok123\"}";
        assert_eq!(capture(&Capture::Cookies, resp), [h("Cookie", "sid=abc; t=1")]);
        let body = Capture::Body {
            pattern: Regex::new(r#""token":"([^"]+)""#).unwrap(),
            header: "Authorization".into(),
            prefix: "Bearer ".into(),
        };
        assert_eq!(capture(&body, resp), [h("Authorization", "Bearer tok123")]);
        let hdr = Capture::Header {
            from: "X-Token".into(),
            header: "X-Auth".into(),
            prefix: String::new(),
        };
        assert_eq!(capture(&hdr, resp), [h("X-Auth", "hdr")]);
        assert!(capture(&Capture::Cookies, b"HTTP/1.1 401 No\r\n\r\n").is_empty());
    }
}
