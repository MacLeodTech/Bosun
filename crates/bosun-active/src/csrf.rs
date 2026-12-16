//! Anti-CSRF tokens in form posts.
//!
//! A form that carries a token rejects every probe that repeats the token it was recorded with: the token was used
//! once, or belongs to a session that is gone. Every check then reads a wall of rejections as a page that ignores
//! its input. This module finds the token field of a form post, reads a fresh token from the page that holds the
//! form, and puts it into the request in place of the stale one. It never touches a request whose probe is in the
//! token field itself.

use crate::points::{Req, dec, enc};

/// Whether a form field is named like an anti-forgery token. Names of API credentials are not.
pub(crate) fn is_token_name(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    if ["access", "refresh", "api", "auth_token", "bearer", "session"]
        .iter()
        .any(|p| n.starts_with(p))
    {
        return false;
    }
    [
        "csrf",
        "xsrf",
        "authenticity",
        "verificationtoken",
        "antiforgery",
        "anti-forgery",
        "nonce",
    ]
    .iter()
    .any(|k| n.contains(k))
        || n == "token"
        || n.ends_with("_token")
        || n.ends_with("-token")
}

/// The name of the token field of a form post, if it has one.
pub(crate) fn token_field(req: &Req) -> Option<String> {
    if !req.method().eq_ignore_ascii_case("POST") {
        return None;
    }
    req.form_fields()?
        .iter()
        .map(|(k, _)| k)
        .find(|k| is_token_name(k))
        .cloned()
}

fn body_start(raw: &[u8]) -> Option<usize> {
    raw.windows(4).position(|w| w == b"\r\n\r\n").map(|i| i + 4)
}

/// The decoded value of form field `name` in the body of a raw request.
pub(crate) fn body_value(raw: &[u8], name: &str) -> Option<String> {
    let body = String::from_utf8_lossy(&raw[body_start(raw)?..]).into_owned();
    body.split('&').find_map(|p| {
        let (k, v) = p.split_once('=').unwrap_or((p, ""));
        (dec(k) == name).then(|| dec(v))
    })
}

/// `raw` with form field `name` set to `value` (the length header is corrected when the request is sent).
pub(crate) fn with_value(raw: &[u8], name: &str, value: &str) -> Vec<u8> {
    let Some(at) = body_start(raw) else {
        return raw.to_vec();
    };
    let body = String::from_utf8_lossy(&raw[at..]).into_owned();
    let joined = body
        .split('&')
        .map(|p| {
            let (k, _) = p.split_once('=').unwrap_or((p, ""));
            if dec(k) == name {
                format!("{k}={}", enc(value))
            } else {
                p.to_string()
            }
        })
        .collect::<Vec<_>>()
        .join("&");
    let mut out = raw[..at].to_vec();
    out.extend_from_slice(joined.as_bytes());
    out
}

fn unescape(s: &str) -> String {
    s.replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&#x27;", "'")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&#x2B;", "+")
        .replace("&#x3D;", "=")
        .replace("&amp;", "&")
}

/// The value of attribute `key` in the text of one tag.
fn attr(tag: &str, key: &str) -> Option<String> {
    let lower = tag.to_ascii_lowercase();
    let mut from = 0;
    while let Some(i) = lower[from..].find(key) {
        let at = from + i;
        from = at + key.len();
        let before_ok = at == 0 || lower.as_bytes()[at - 1].is_ascii_whitespace();
        let rest = tag[at + key.len()..].trim_start();
        if !before_ok || !rest.starts_with('=') {
            continue;
        }
        let rest = rest[1..].trim_start();
        let value = match rest.chars().next()? {
            q @ ('"' | '\'') => rest[1..].split(q).next()?.to_string(),
            _ => rest
                .split(|c: char| c.is_ascii_whitespace() || c == '>')
                .next()?
                .to_string(),
        };
        return Some(unescape(&value));
    }
    None
}

/// The token a page offers for form field `name`: the value of its `<input name=...>`, else the content of a
/// `<meta name="csrf-token">`.
pub(crate) fn find_token(html: &str, name: &str) -> Option<String> {
    let mut meta = None;
    for (i, _) in html.match_indices('<') {
        let rest = &html[i + 1..];
        let Some(end) = rest.find('>') else { break };
        let tag = &rest[..end];
        let lower = tag.to_ascii_lowercase();
        if lower.starts_with("input") && attr(tag, "name").is_some_and(|n| n.eq_ignore_ascii_case(name)) {
            if let Some(v) = attr(tag, "value").filter(|v| !v.is_empty()) {
                return Some(v);
            }
        } else if lower.starts_with("meta")
            && attr(tag, "name").is_some_and(|n| {
                let n = n.to_ascii_lowercase();
                n == "csrf-token" || n == "csrf_token" || n == "x-csrf-token" || n == "_csrf"
            })
        {
            meta = meta.or_else(|| attr(tag, "content").filter(|v| !v.is_empty()));
        }
    }
    meta
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_that_look_like_anti_forgery_tokens() {
        for n in [
            "csrf",
            "_csrf",
            "user_token",
            "authenticity_token",
            "__RequestVerificationToken",
            "XSRF-TOKEN",
            "token",
            "nonce",
        ] {
            assert!(is_token_name(n), "{n}");
        }
        for n in [
            "access_token",
            "api_token",
            "refresh_token",
            "username",
            "tokens_left",
            "session_token",
        ] {
            assert!(!is_token_name(n), "{n}");
        }
    }

    #[test]
    fn a_token_is_read_from_an_input_in_either_attribute_order_or_from_a_meta_tag() {
        let a = r#"<form><input type="hidden" name="user_token" value="abc123"><input name=q></form>"#;
        assert_eq!(find_token(a, "user_token").as_deref(), Some("abc123"));
        let b = "<input value='x&amp;y' type=hidden NAME='csrf'>";
        assert_eq!(find_token(b, "csrf").as_deref(), Some("x&y"));
        let c = r#"<head><meta name="csrf-token" content="m3ta"></head><form></form>"#;
        assert_eq!(find_token(c, "authenticity_token").as_deref(), Some("m3ta"));
        assert_eq!(find_token("<input name=other value=1>", "csrf"), None);
        assert_eq!(find_token("<input name=csrf value=>", "csrf"), None);
    }

    #[test]
    fn a_token_is_swapped_in_the_body_and_only_there() {
        let raw = b"POST /p HTTP/1.1\r\nHost: a\r\nContent-Length: 30\r\n\r\nq=a%27b&user_token=old&z=1";
        assert_eq!(body_value(raw, "user_token").as_deref(), Some("old"));
        assert_eq!(body_value(raw, "q").as_deref(), Some("a'b"));
        let got = with_value(raw, "user_token", "n+w=");
        assert!(got.starts_with(b"POST /p HTTP/1.1\r\nHost: a\r\n"));
        assert!(String::from_utf8_lossy(&got).ends_with("q=a%27b&user_token=n%2Bw%3D&z=1"));
    }
}
