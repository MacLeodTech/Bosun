//! Turning a login the browser recorded into steps a login macro can be made from.
//!
//! The browser typed real credentials (opened from the vault by the caller). Here every place those credentials
//! appear in the recorded requests is swapped for a vault placeholder (`{{vault:ID}}`, or `|url` or `|json` where the
//! request carries the value encoded), so what is returned and saved holds no secret. The session's own headers
//! (`Cookie`, `Authorization`) and the browser's housekeeping headers are dropped: the macro sends its own. If a
//! secret is still in a step in a form this module does not know how to replace (base64, say), recording fails
//! rather than hand it back.

use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

/// A secret that must not survive, and the vault entry that stands for it.
#[derive(Clone)]
pub struct Secret {
    pub value: String,
    pub vault_id: i64,
}

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Secret(vault {})", self.vault_id)
    }
}

/// The shortest secret that is swapped out. A shorter one would match inside unrelated text.
pub const MIN_SECRET_LEN: usize = 4;
/// Most steps kept from one recording.
pub const MAX_STEPS: usize = 50;
/// Longest body kept in a step.
pub const MAX_BODY: usize = 64 * 1024;

/// One request the browser made, as it reported it. Not serialised: it holds the real secret.
#[derive(Clone, Default)]
pub struct RecordedRequest {
    pub method: String,
    pub url: String,
    /// The browser's resource type (`Document`, `XHR`, `Fetch`, `Image`, ...).
    pub resource: String,
    pub request_headers: Vec<(String, String)>,
    pub post_data: Option<String>,
    pub status: Option<u16>,
    pub response_headers: Vec<(String, String)>,
    pub response_body: Vec<u8>,
}

impl std::fmt::Debug for RecordedRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "RecordedRequest({} {})",
            self.method,
            self.url.split('?').next().unwrap_or("")
        )
    }
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum RecordError {
    #[error(
        "a secret to hide is shorter than {MIN_SECRET_LEN} characters, so it cannot be told apart from other text"
    )]
    TooShort,
    #[error(
        "the password is in the recording in a form that cannot be replaced (step {0}); nothing was kept"
    )]
    Leak(usize),
}

/// One recorded request with its secrets replaced. Fields match the API's login request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct RecordedStep {
    /// Position in the recording, from 0.
    pub index: usize,
    pub method: String,
    pub url: String,
    /// Each `Name: value`.
    pub headers: Vec<String>,
    pub body: Option<String>,
    pub content_type: Option<String>,
    pub resource: String,
    pub status: Option<u16>,
    /// The answer set a cookie.
    pub sets_cookie: bool,
    /// A secret was in this request (now a placeholder).
    pub has_secret: bool,
}

/// How the session could be kept from the login answer. Strings, so the API maps it to its own capture rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct CaptureHint {
    /// `cookies`, `body` or `none`.
    pub kind: String,
    pub pattern: Option<String>,
    pub header: Option<String>,
    pub prefix: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct Recording {
    pub steps: Vec<RecordedStep>,
    /// The step that looks like the login request: the last one that sent a secret.
    pub login_step: Option<usize>,
    pub capture: CaptureHint,
}

/// Every form `secret` may take inside a request, with the placeholder that stands for it, longest first.
fn variants(s: &Secret) -> Vec<(String, String)> {
    let id = s.vault_id;
    let url: String = s
        .value
        .bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
                (b as char).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect();
    let json = {
        let q = serde_json::to_string(&s.value).unwrap_or_default();
        q[1..q.len().saturating_sub(1)].to_string()
    };
    let mut v = vec![
        (s.value.clone(), format!("{{{{vault:{id}}}}}")),
        (url.clone(), format!("{{{{vault:{id}|url}}}}")),
        // Form encoding writes a space as `+`.
        (url.replace("%20", "+"), format!("{{{{vault:{id}|url}}}}")),
        (json, format!("{{{{vault:{id}|json}}}}")),
    ];
    v.retain(|(from, _)| !from.is_empty());
    // A form that is the same text as another keeps the first (plainest) placeholder.
    let mut seen: Vec<String> = Vec::new();
    v.retain(|(from, _)| {
        if seen.contains(from) {
            false
        } else {
            seen.push(from.clone());
            true
        }
    });
    v.sort_by_key(|(from, _)| std::cmp::Reverse(from.len()));
    v
}

/// `text` with every secret replaced, in one pass (a placeholder is never searched again). `true` if any was.
fn redact(text: &str, secrets: &[Secret]) -> (String, bool) {
    let table: Vec<(String, String)> = {
        let mut t: Vec<_> = secrets.iter().flat_map(variants).collect();
        t.sort_by_key(|(from, _)| std::cmp::Reverse(from.len()));
        t
    };
    let mut out = String::with_capacity(text.len());
    let (mut i, mut hit) = (0, false);
    'scan: while i < text.len() {
        for (from, to) in &table {
            if text[i..].starts_with(from.as_str()) {
                out.push_str(to);
                i += from.len();
                hit = true;
                continue 'scan;
            }
        }
        let c = text[i..].chars().next().unwrap_or(' ');
        out.push(c);
        i += c.len_utf8();
    }
    (out, hit)
}

/// Whether a secret still shows in `text`, plain or as base64 (what a `Basic` header or a body field would hold).
fn leaks(text: &str, secrets: &[Secret]) -> bool {
    // Our own placeholders are not leaks, even for a secret such as "vault".
    let mut bare = String::new();
    let mut rest = text;
    while let Some(p) = rest.find("{{vault:") {
        bare.push_str(&rest[..p]);
        match rest[p..].find("}}") {
            Some(e) => rest = &rest[p + e + 2..],
            None => {
                rest = "";
                break;
            }
        }
    }
    bare.push_str(rest);
    let text = bare.as_str();
    secrets.iter().any(|s| {
        text.contains(&s.value)
            || text.contains(&b64(s.value.as_bytes()))
            || variants(s).iter().any(|(f, _)| text.contains(f.as_str()))
    })
}

/// Headers the macro sends on its own or that only describe the browser.
fn dropped(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    n.starts_with(':')
        || n.starts_with("sec-")
        || matches!(
            n.as_str(),
            "cookie"
                | "authorization"
                | "proxy-authorization"
                | "host"
                | "content-length"
                | "connection"
                | "user-agent"
                | "accept-encoding"
                | "accept-language"
                | "origin"
                | "referer"
                | "upgrade-insecure-requests"
                | "cache-control"
                | "pragma"
                | "priority"
        )
}

fn is_static(resource: &str) -> bool {
    matches!(
        resource,
        "Image"
            | "Stylesheet"
            | "Script"
            | "Font"
            | "Media"
            | "Manifest"
            | "TextTrack"
            | "Ping"
            | "Preflight"
    )
}

/// What to keep from the answer of the login request.
fn capture_hint(req: Option<&RecordedRequest>) -> CaptureHint {
    let none = CaptureHint {
        kind: "none".into(),
        pattern: None,
        header: None,
        prefix: None,
    };
    let Some(r) = req else { return none };
    if r.response_headers
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("set-cookie"))
    {
        return CaptureHint {
            kind: "cookies".into(),
            ..none
        };
    }
    let body = String::from_utf8_lossy(&r.response_body);
    for key in ["access_token", "id_token", "token", "jwt", "authToken"] {
        if let Some(p) = body.find(&format!("\"{key}\""))
            && body[p + key.len() + 2..].trim_start().starts_with(':')
        {
            return CaptureHint {
                kind: "body".into(),
                pattern: Some(format!(r#""{key}"\s*:\s*"([^"]+)""#)),
                header: Some("Authorization".into()),
                prefix: Some("Bearer ".into()),
            };
        }
    }
    none
}

/// Make steps from what the browser recorded. `secrets` are the typed password (and the username, if it too is a
/// vault entry). Fails, keeping nothing, if a secret is too short to swap out safely or is still in a step.
pub fn record(requests: &[RecordedRequest], secrets: &[Secret]) -> Result<Recording, RecordError> {
    if secrets.iter().any(|s| s.value.chars().count() < MIN_SECRET_LEN) {
        return Err(RecordError::TooShort);
    }
    let mut steps = Vec::new();
    let mut kept: Vec<&RecordedRequest> = Vec::new();
    for r in requests {
        if is_static(&r.resource) || r.method.eq_ignore_ascii_case("OPTIONS") {
            continue;
        }
        if steps.len() >= MAX_STEPS {
            break;
        }
        let mut has_secret = false;
        let mut red = |t: &str| {
            let (o, h) = redact(t, secrets);
            has_secret |= h;
            o
        };
        let url = red(&r.url);
        let mut headers = Vec::new();
        let mut content_type = None;
        for (k, v) in &r.request_headers {
            if dropped(k) {
                continue;
            }
            let v = red(v);
            if k.eq_ignore_ascii_case("content-type") {
                content_type = Some(v);
            } else {
                headers.push(format!("{k}: {v}"));
            }
        }
        let body = r.post_data.as_deref().map(|b| {
            let b: String = b.chars().take(MAX_BODY).collect();
            red(&b)
        });
        let step = RecordedStep {
            index: steps.len(),
            method: r.method.to_ascii_uppercase(),
            url,
            headers,
            body,
            content_type,
            resource: r.resource.clone(),
            status: r.status,
            sets_cookie: r
                .response_headers
                .iter()
                .any(|(k, _)| k.eq_ignore_ascii_case("set-cookie")),
            has_secret,
        };
        // Nothing that is returned or saved may still hold a secret.
        let text = format!(
            "{}\n{}\n{}\n{}",
            step.url,
            step.headers.join("\n"),
            step.body.as_deref().unwrap_or(""),
            step.content_type.as_deref().unwrap_or("")
        );
        if leaks(&text, secrets) {
            return Err(RecordError::Leak(step.index));
        }
        steps.push(step);
        kept.push(r);
    }
    let login_step = steps.iter().rposition(|s| s.has_secret);
    let capture = capture_hint(login_step.map(|i| kept[i]));
    Ok(Recording {
        steps,
        login_step,
        capture,
    })
}

/// A minimal standard base64 encoder, for the leak check only.
fn b64(data: &[u8]) -> String {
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

#[cfg(test)]
mod tests {
    use super::*;

    fn pw(v: &str) -> Secret {
        Secret {
            value: v.into(),
            vault_id: 7,
        }
    }

    fn post(url: &str, ct: &str, body: &str) -> RecordedRequest {
        RecordedRequest {
            method: "POST".into(),
            url: url.into(),
            resource: "Document".into(),
            request_headers: vec![
                ("Content-Type".into(), ct.into()),
                ("Cookie".into(), "sid=old".into()),
                ("User-Agent".into(), "Chrome".into()),
                ("X-CSRF".into(), "t1".into()),
            ],
            post_data: Some(body.into()),
            status: Some(302),
            response_headers: vec![("Set-Cookie".into(), "sid=new".into())],
            ..Default::default()
        }
    }

    #[test]
    fn form_password_becomes_a_url_placeholder() {
        let r = record(
            &[post(
                "http://a.test/login",
                "application/x-www-form-urlencoded",
                "u=alice&p=p%40ss+w%26rd%21",
            )],
            &[pw("p@ss w&rd!")],
        )
        .unwrap();
        let s = &r.steps[0];
        assert_eq!(s.body.as_deref(), Some("u=alice&p={{vault:7|url}}"));
        assert_eq!(r.login_step, Some(0));
        assert_eq!(r.capture.kind, "cookies");
        assert_eq!(s.headers, vec!["X-CSRF: t1"]);
        assert_eq!(
            s.content_type.as_deref(),
            Some("application/x-www-form-urlencoded")
        );
    }

    #[test]
    fn json_password_becomes_a_json_placeholder() {
        let body = r#"{"user":"alice","password":"a\"b\\c"}"#;
        let r = record(
            &[post("http://a.test/api/login", "application/json", body)],
            &[pw("a\"b\\c")],
        )
        .unwrap();
        assert_eq!(
            r.steps[0].body.as_deref(),
            Some(r#"{"user":"alice","password":"{{vault:7|json}}"}"#)
        );
    }

    #[test]
    fn plain_password_and_url_query() {
        let r = record(
            &[post("http://a.test/login?p=hunter22", "text/plain", "hunter22")],
            &[pw("hunter22")],
        )
        .unwrap();
        assert_eq!(r.steps[0].url, "http://a.test/login?p={{vault:7}}");
        assert_eq!(r.steps[0].body.as_deref(), Some("{{vault:7}}"));
    }

    #[test]
    fn the_secret_is_in_no_part_of_the_recording() {
        let mut req = post("http://a.test/login", "application/json", r#"{"p":"s3cretpass"}"#);
        req.request_headers.push(("X-Echo".into(), "s3cretpass".into()));
        let r = record(&[req], &[pw("s3cretpass")]).unwrap();
        let out = serde_json::to_string(&r).unwrap();
        assert!(!out.contains("s3cretpass"), "{out}");
        assert!(out.contains("{{vault:7}}"));
    }

    #[test]
    fn a_placeholder_is_not_searched_again() {
        // A password that is a piece of the placeholder text must not corrupt it.
        let r = record(
            &[post("http://a.test/l", "text/plain", "vault vault7")],
            &[pw("vault")],
        )
        .unwrap();
        assert_eq!(r.steps[0].body.as_deref(), Some("{{vault:7}} {{vault:7}}7"));
    }

    #[test]
    fn base64_in_a_body_is_refused() {
        let enc = b64(b"s3cretpass");
        let e = record(
            &[post("http://a.test/l", "text/plain", &format!("tok={enc}"))],
            &[pw("s3cretpass")],
        );
        assert_eq!(e.unwrap_err(), RecordError::Leak(0));
    }

    #[test]
    fn short_secrets_are_refused() {
        assert_eq!(record(&[], &[pw("abc")]).unwrap_err(), RecordError::TooShort);
    }

    #[test]
    fn static_loads_are_skipped_and_the_token_is_suggested() {
        let img = RecordedRequest {
            method: "GET".into(),
            url: "http://a.test/x.png".into(),
            resource: "Image".into(),
            ..Default::default()
        };
        let mut login = post(
            "http://a.test/api/login",
            "application/json",
            r#"{"p":"pass1234"}"#,
        );
        login.resource = "XHR".into();
        login.response_headers.clear();
        login.response_body = br#"{"access_token":"abc.def"}"#.to_vec();
        let r = record(&[img, login], &[pw("pass1234")]).unwrap();
        assert_eq!(r.steps.len(), 1);
        assert_eq!(r.capture.kind, "body");
        assert_eq!(r.capture.header.as_deref(), Some("Authorization"));
        assert_eq!(r.capture.prefix.as_deref(), Some("Bearer "));
    }

    #[test]
    fn debug_output_hides_the_secret() {
        let s = format!("{:?}", pw("hunter22"));
        assert!(!s.contains("hunter22"));
    }
}
