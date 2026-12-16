//! Anti-CSRF tokens in form, JSON and multipart posts and in request headers.
//!
//! A form that carries a token rejects every probe that repeats the token it was recorded with: the token was used
//! once, or belongs to a session that is gone. Every check then reads a wall of rejections as a page that ignores
//! its input. This module finds where a state-changing request carries its token, reads a fresh token from the page that holds the
//! form, and puts it into the request in place of the stale one. It never touches a request whose probe is in the
//! token field itself.

use crate::points::{dec, enc};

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

/// Where a request carries its anti-forgery token.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Slot {
    /// A field of a urlencoded form body.
    Form(String),
    /// A top-level string member of a JSON body.
    Json(String),
    /// A text part of a multipart body.
    Multipart(String),
    /// A request header, such as `X-CSRF-Token`.
    Header(String),
    /// A parameter of the query string (a GET form that carries its token).
    Query(String),
}

impl Slot {
    pub(crate) fn name(&self) -> &str {
        match self {
            Self::Form(n) | Self::Json(n) | Self::Multipart(n) | Self::Header(n) | Self::Query(n) => n,
        }
    }

    fn kind(&self) -> &'static str {
        match self {
            Self::Form(_) => "form",
            Self::Json(_) => "json",
            Self::Multipart(_) => "multipart",
            Self::Header(_) => "header",
            Self::Query(_) => "query",
        }
    }

    /// A key that tells this slot from the others of one page.
    pub(crate) fn key(&self) -> String {
        format!("{} {}", self.kind(), self.name())
    }

    /// The token the raw request carries in this slot.
    pub(crate) fn value(&self, raw: &[u8]) -> Option<String> {
        match self {
            Self::Form(n) => body_value(raw, n),
            Self::Json(n) => {
                let body = body_text(raw)?;
                json_string(&body, n).map(|(_, _, v)| v)
            }
            Self::Multipart(n) => {
                let body = body_text(raw)?;
                let (s, e) = part_value(&body, n)?;
                Some(body[s..e].to_string())
            }
            Self::Header(n) => {
                header_range(raw, n).map(|(s, e)| String::from_utf8_lossy(&raw[s..e]).into_owned())
            }
            Self::Query(n) => query_range(raw, n).map(|(s, e)| dec(&String::from_utf8_lossy(&raw[s..e]))),
        }
    }

    /// `raw` with `token` in this slot (the length header is corrected when the request is sent).
    pub(crate) fn with(&self, raw: &[u8], token: &str) -> Vec<u8> {
        let splice = |s: usize, e: usize, text: &str| {
            let mut out = raw[..s].to_vec();
            out.extend_from_slice(text.as_bytes());
            out.extend_from_slice(&raw[e..]);
            out
        };
        let at = body_start(raw).unwrap_or(raw.len());
        match self {
            Self::Form(n) => with_value(raw, n, token),
            Self::Json(n) => {
                let Some(body) = body_text(raw) else {
                    return raw.to_vec();
                };
                match json_string(&body, n) {
                    Some((s, e, _)) => splice(at + s, at + e, &serde_json::Value::from(token).to_string()),
                    None => raw.to_vec(),
                }
            }
            Self::Multipart(n) => {
                let Some(body) = body_text(raw) else {
                    return raw.to_vec();
                };
                match part_value(&body, n) {
                    Some((s, e)) => splice(at + s, at + e, token),
                    None => raw.to_vec(),
                }
            }
            Self::Header(n) => match header_range(raw, n) {
                Some((s, e)) => splice(s, e, token),
                None => raw.to_vec(),
            },
            Self::Query(n) => match query_range(raw, n) {
                Some((s, e)) => splice(s, e, &enc(token)),
                None => raw.to_vec(),
            },
        }
    }
}

/// Header names that carry an anti-forgery token (a narrower test than for fields: `X-Api-Token` is a credential).
fn is_token_header(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    ["csrf", "xsrf", "antiforgery", "anti-forgery", "verificationtoken"]
        .iter()
        .any(|k| n.contains(k))
}

/// Where a state-changing request keeps its anti-forgery token, if it has one. `raw` is the request as the target
/// was recorded, with no probe in it.
pub(crate) fn find_slot(raw: &[u8]) -> Option<Slot> {
    let at = body_start(raw)?;
    let head = String::from_utf8_lossy(&raw[..at]).into_owned();
    let mut lines = head.split("\r\n");
    let method = lines.next()?.split(' ').next()?;
    if ["HEAD", "OPTIONS", "TRACE"]
        .iter()
        .any(|m| method.eq_ignore_ascii_case(m))
    {
        return None;
    }
    let headers: Vec<(String, String)> = lines
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
        .collect();
    let ctype = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
        .map(|(_, v)| v.to_ascii_lowercase())
        .unwrap_or_default();
    let body = String::from_utf8_lossy(&raw[at..]).into_owned();
    let from_body = if ctype.contains("x-www-form-urlencoded") {
        body.split('&')
            .map(|p| dec(p.split_once('=').map_or(p, |(k, _)| k)))
            .find(|k| is_token_name(k))
            .map(Slot::Form)
    } else if ctype.contains("json") {
        match serde_json::from_str::<serde_json::Value>(&body).ok()? {
            serde_json::Value::Object(m) => m
                .iter()
                .find(|(k, v)| v.is_string() && is_token_name(k))
                .map(|(k, _)| Slot::Json(k.clone())),
            _ => None,
        }
    } else if ctype.contains("multipart/form-data") {
        body.match_indices("name=\"")
            .filter_map(|(i, m)| {
                let name = body[i + m.len()..].split('"').next()?;
                let line_end = body[i..].find("\r\n").map_or(body.len(), |e| i + e);
                (!body[i..line_end].contains("filename=") && is_token_name(name)).then(|| name.to_string())
            })
            .next()
            .map(Slot::Multipart)
    } else {
        None
    };
    from_body.or_else(|| query_token(&head)).or_else(|| {
        headers
            .iter()
            .find(|(k, v)| is_token_header(k) && !v.is_empty())
            .map(|(k, _)| Slot::Header(k.clone()))
    })
}

/// The first query parameter of the request line that is named like a token.
fn query_token(head: &str) -> Option<Slot> {
    let query = head.lines().next()?.split(' ').nth(1)?.split_once('?')?.1;
    query
        .split('&')
        .map(|p| dec(p.split_once('=').map_or(p, |(k, _)| k)))
        .find(|k| is_token_name(k))
        .map(Slot::Query)
}

/// The byte range of the value of query parameter `name` in the request line of a raw request.
fn query_range(raw: &[u8], name: &str) -> Option<(usize, usize)> {
    let line_end = raw.windows(2).position(|w| w == b"\r\n")?;
    let line = &raw[..line_end];
    let q = line.iter().position(|&b| b == b'?')? + 1;
    let q_end = line[q..]
        .iter()
        .position(|&b| b == b' ')
        .map_or(line_end, |i| q + i);
    let mut at = q;
    while at <= q_end {
        let p_end = raw[at..q_end]
            .iter()
            .position(|&b| b == b'&')
            .map_or(q_end, |i| at + i);
        let param = String::from_utf8_lossy(&raw[at..p_end]).into_owned();
        let (k, _) = param.split_once('=').unwrap_or((&param, ""));
        if dec(k) == name {
            let v = param.find('=').map_or(p_end, |i| at + i + 1);
            return Some((v, p_end));
        }
        at = p_end + 1;
    }
    None
}

fn body_start(raw: &[u8]) -> Option<usize> {
    raw.windows(4).position(|w| w == b"\r\n\r\n").map(|i| i + 4)
}

fn body_text(raw: &[u8]) -> Option<String> {
    Some(String::from_utf8_lossy(&raw[body_start(raw)?..]).into_owned())
}

/// The cookie whose value is `token`, when the request carries it twice (the double-submit pattern: the same random
/// value in a cookie and in a field or header, and the server checks that they match). Short values are left alone,
/// so a small number that happens to be equal does not count.
pub(crate) fn cookie_twin(raw: &[u8], token: &str) -> Option<String> {
    if token.len() < 8 {
        return None;
    }
    let (s, e) = header_range(raw, "cookie")?;
    String::from_utf8_lossy(&raw[s..e])
        .split(';')
        .filter_map(|c| c.trim().split_once('='))
        .find(|(_, v)| *v == token)
        .map(|(n, _)| n.to_string())
}

/// The request with the value of cookie `name` in its `Cookie` header replaced.
pub(crate) fn with_cookie(raw: &[u8], name: &str, value: &str) -> Vec<u8> {
    let Some((s, e)) = header_range(raw, "cookie") else {
        return raw.to_vec();
    };
    let line = String::from_utf8_lossy(&raw[s..e]).into_owned();
    let line = line
        .split(';')
        .map(|c| match c.trim().split_once('=') {
            Some((n, _)) if n == name => format!(" {name}={value}"),
            _ => c.to_string(),
        })
        .collect::<Vec<_>>()
        .join(";");
    let line = line.trim_start().to_string();
    let mut out = raw[..s].to_vec();
    out.extend_from_slice(line.as_bytes());
    out.extend_from_slice(&raw[e..]);
    out
}

/// The value cookie `name` was given by a `Set-Cookie` header among `headers` (names lowercased).
pub(crate) fn set_cookie_value(headers: &[(String, String)], name: &str) -> Option<String> {
    headers
        .iter()
        .filter(|(k, _)| k == "set-cookie")
        .filter_map(|(_, v)| v.split(';').next()?.trim().split_once('='))
        .find(|(n, _)| *n == name)
        .map(|(_, v)| v.to_string())
}

/// The byte range of the value of header `name` in a raw request.
fn header_range(raw: &[u8], name: &str) -> Option<(usize, usize)> {
    let end = body_start(raw)? - 4;
    let mut at = raw[..end].windows(2).position(|w| w == b"\r\n")? + 2;
    while at <= end {
        let line_end = raw[at..end]
            .windows(2)
            .position(|w| w == b"\r\n")
            .map_or(end, |i| at + i);
        let line = &raw[at..line_end];
        if let Some(c) = line.iter().position(|&b| b == b':')
            && line[..c].eq_ignore_ascii_case(name.as_bytes())
        {
            let mut s = at + c + 1;
            while s < line_end && raw[s] == b' ' {
                s += 1;
            }
            return Some((s, line_end));
        }
        at = line_end + 2;
    }
    None
}

/// The string literal of member `name` of a JSON body: where it starts and ends (the quotes included) and its value.
fn json_string(body: &str, name: &str) -> Option<(usize, usize, String)> {
    let needle = format!("\"{name}\"");
    let mut from = 0;
    while let Some(i) = body[from..].find(&needle) {
        let after = from + i + needle.len();
        from = after;
        let Some(t) = body[after..].trim_start().strip_prefix(':') else {
            continue;
        };
        let t = t.trim_start();
        if !t.starts_with('"') {
            continue;
        }
        let start = body.len() - t.len();
        let b = t.as_bytes();
        let mut k = 1;
        while k < b.len() && b[k] != b'"' {
            k += if b[k] == b'\\' { 2 } else { 1 };
        }
        if k >= b.len() {
            return None;
        }
        let value = serde_json::from_str::<String>(&t[..=k]).ok()?;
        return Some((start, start + k + 1, value));
    }
    None
}

/// The byte range of the value of text part `name` of a multipart body.
fn part_value(body: &str, name: &str) -> Option<(usize, usize)> {
    let at = body.find(&format!("name=\"{name}\""))?;
    let start = at + body[at..].find("\r\n\r\n")? + 4;
    let end = start + body[start..].find("\r\n--")?;
    Some((start, end))
}

/// The decoded value of form field `name` in the body of a raw request.
pub(crate) fn body_value(raw: &[u8], name: &str) -> Option<String> {
    let body = body_text(raw)?;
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

    fn req(head: &str, body: &str) -> Vec<u8> {
        format!("{head}\r\n\r\n{body}").into_bytes()
    }

    #[test]
    fn the_token_slot_is_found_in_a_form_a_json_body_a_multipart_part_or_a_header() {
        let f = req(
            "POST /p HTTP/1.1\r\nContent-Type: application/x-www-form-urlencoded",
            "a=1&_csrf=t",
        );
        assert_eq!(find_slot(&f), Some(Slot::Form("_csrf".into())));
        let j = req(
            "PUT /p HTTP/1.1\r\nContent-Type: application/json",
            r#"{"a":1,"csrfToken": "t\"x","b":{"csrf":"no"}}"#,
        );
        assert_eq!(find_slot(&j), Some(Slot::Json("csrfToken".into())));
        let m = req(
            "POST /p HTTP/1.1\r\nContent-Type: multipart/form-data; boundary=zz",
            "--zz\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n--zz\r\nContent-Disposition: form-data; name=\"authenticity_token\"\r\n\r\ntok\r\n--zz--\r\n",
        );
        assert_eq!(find_slot(&m), Some(Slot::Multipart("authenticity_token".into())));
        let h = req(
            "POST /p HTTP/1.1\r\nX-CSRF-Token: abc\r\nContent-Type: application/json",
            "{\"a\":1}",
        );
        assert_eq!(find_slot(&h), Some(Slot::Header("X-CSRF-Token".into())));
        // HEAD, other credentials and plain posts have none.
        assert_eq!(find_slot(&req("HEAD /p HTTP/1.1\r\nX-CSRF-Token: abc", "")), None);
        let k = req(
            "POST /p HTTP/1.1\r\nX-Api-Token: abc\r\nContent-Type: application/json",
            "{\"access_token\":\"a\"}",
        );
        assert_eq!(find_slot(&k), None);
    }

    #[test]
    fn a_token_is_read_and_swapped_in_each_slot_and_nowhere_else() {
        let j = req(
            "PUT /p HTTP/1.1\r\nContent-Type: application/json\r\nContent-Length: 40",
            r#"{"a":"x","csrfToken": "old","b":"old"}"#,
        );
        let s = Slot::Json("csrfToken".into());
        assert_eq!(s.value(&j).as_deref(), Some("old"));
        assert!(
            String::from_utf8_lossy(&s.with(&j, "n\"w"))
                .ends_with(r#"{"a":"x","csrfToken": "n\"w","b":"old"}"#)
        );
        let m = req(
            "POST /p HTTP/1.1\r\nContent-Type: multipart/form-data; boundary=zz",
            "--zz\r\nContent-Disposition: form-data; name=\"_csrf\"\r\n\r\nold\r\n--zz\r\nContent-Disposition: form-data; name=\"q\"\r\n\r\nold\r\n--zz--\r\n",
        );
        let s = Slot::Multipart("_csrf".into());
        assert_eq!(s.value(&m).as_deref(), Some("old"));
        let got = String::from_utf8_lossy(&s.with(&m, "fresh")).into_owned();
        assert!(
            got.contains("name=\"_csrf\"\r\n\r\nfresh\r\n--zz") && got.contains("name=\"q\"\r\n\r\nold\r\n"),
            "{got}"
        );
        let h = req(
            "POST /p HTTP/1.1\r\nHost: a\r\nx-xsrf-token:  old\r\nAccept: */*",
            "body",
        );
        let s = Slot::Header("x-xsrf-token".into());
        assert_eq!(s.value(&h).as_deref(), Some("old"));
        assert_eq!(
            String::from_utf8_lossy(&s.with(&h, "new")),
            "POST /p HTTP/1.1\r\nHost: a\r\nx-xsrf-token:  new\r\nAccept: */*\r\n\r\nbody"
        );
    }

    #[test]
    fn a_token_sent_in_a_cookie_and_a_field_is_swapped_in_both() {
        let raw = b"POST /p HTTP/1.1\r\nHost: a\r\nCookie: sid=abc; XSRF=0123456789ab\r\nX-XSRF: 0123456789ab\r\n\r\n";
        assert_eq!(cookie_twin(raw, "0123456789ab").as_deref(), Some("XSRF"));
        assert_eq!(cookie_twin(raw, "abc"), None, "a short value is not a token");
        assert_eq!(cookie_twin(raw, "other-value-1"), None);
        let out = String::from_utf8(with_cookie(raw, "XSRF", "newvalue1234")).unwrap();
        assert!(out.contains("Cookie: sid=abc; XSRF=newvalue1234\r\n"), "{out}");
        let h = vec![
            ("set-cookie".to_string(), "other=1; Path=/".to_string()),
            (
                "set-cookie".to_string(),
                "XSRF=fresh0000000; Path=/; Secure".to_string(),
            ),
        ];
        assert_eq!(set_cookie_value(&h, "XSRF").as_deref(), Some("fresh0000000"));
        assert_eq!(set_cookie_value(&h, "nope"), None);
    }

    #[test]
    fn a_token_in_the_query_of_a_get_is_found_read_and_swapped() {
        let g = req(
            "GET /b/?user=a&user_token=old%2B1&Login=Login HTTP/1.1\r\nHost: a",
            "",
        );
        let s = find_slot(&g).unwrap();
        assert_eq!(s, Slot::Query("user_token".into()));
        assert_eq!(s.value(&g).as_deref(), Some("old+1"));
        assert_eq!(
            String::from_utf8_lossy(&s.with(&g, "n+w")),
            "GET /b/?user=a&user_token=n%2Bw&Login=Login HTTP/1.1\r\nHost: a\r\n\r\n"
        );
        let last = req("GET /b/?user_token=x HTTP/1.1\r\nHost: a", "");
        assert_eq!(
            Slot::Query("user_token".into()).value(&last).as_deref(),
            Some("x")
        );
        assert_eq!(find_slot(&req("GET /b/?q=1 HTTP/1.1\r\nHost: a", "")), None);
    }
}
