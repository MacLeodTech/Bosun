//! Planted reflected XSS behind the body formats WP-54 reads: XML, multipart, a value with a Base64 or JSON layer
//! inside, and the variables of a GraphQL request. Each decodes the way a real server does, then writes the value into
//! an HTML page unescaped; the `-safe` twins escape it.

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD_NO_PAD, URL_SAFE_NO_PAD};
use serde_json::Value;

use super::{Reply, Rq, escape, html, param};

/// The text of `<tag>...</tag>` or the attribute `attr="..."` with the predefined entities resolved.
fn xml_text(body: &str, tag: &str) -> String {
    let open = format!("<{tag}");
    let Some((_, r)) = body.split_once(&open) else {
        return String::new();
    };
    let Some((_, r)) = r.split_once('>') else {
        return String::new();
    };
    let t = r.split('<').next().unwrap_or("");
    unescape(t)
}

fn xml_attr(body: &str, attr: &str) -> String {
    let key = format!("{attr}=\"");
    body.split_once(&key)
        .and_then(|(_, r)| r.split_once('"'))
        .map(|(v, _)| unescape(v))
        .unwrap_or_default()
}

fn unescape(s: &str) -> String {
    s.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

/// The body of the multipart text part called `name`.
fn part(rq: &Rq<'_>, name: &str) -> String {
    let ct = rq.header("content-type");
    let Some(b) = ct.split_once("boundary=").map(|(_, b)| b.trim_matches('"')) else {
        return String::new();
    };
    let want = format!("name=\"{name}\"");
    for p in rq.body.split(&format!("--{b}")).skip(1) {
        let Some((head, body)) = p.split_once("\r\n\r\n") else {
            continue;
        };
        if head.contains(&want) && !head.contains("filename=") {
            return body.strip_suffix("\r\n").unwrap_or(body).to_string();
        }
    }
    String::new()
}

fn b64(s: &str) -> String {
    let t = s.trim_end_matches('=');
    URL_SAFE_NO_PAD
        .decode(t)
        .or_else(|_| STANDARD_NO_PAD.decode(t))
        .ok()
        .and_then(|b| String::from_utf8(b).ok())
        .unwrap_or_default()
}

fn json_str(doc: &str, ptr: &str) -> String {
    serde_json::from_str::<Value>(doc)
        .ok()
        .and_then(|v| v.pointer(ptr).and_then(Value::as_str).map(str::to_string))
        .unwrap_or_default()
}

pub fn route(rq: &Rq<'_>) -> Option<Reply> {
    let (path, query) = rq.target.split_once('?').unwrap_or((rq.target, ""));
    let (safe, base) = match path.strip_suffix("-safe") {
        Some(b) => (true, b),
        None => (false, path),
    };
    let show = |s: String| if safe { escape(&s) } else { s };
    Some(match (rq.method, base) {
        ("POST", "/xml/echo") => html(&format!(
            "Order {} for {}",
            show(xml_attr(rq.body, "id")),
            show(xml_text(rq.body, "name"))
        )),
        ("POST", "/multipart/echo") => html(&format!("Thanks {}", show(part(rq, "name")))),
        ("GET", "/nested/b64") => html(&format!("Token says {}", show(b64(&param(query, "token"))))),
        ("GET", "/nested/json") => html(&format!(
            "Filter for {}",
            show(json_str(&param(query, "filter"), "/user/name"))
        )),
        ("GET", "/nested/b64json") => html(&format!(
            "Data for {}",
            show(json_str(&b64(&param(query, "data")), "/user/name"))
        )),
        ("POST", "/graphql-vars") => html(&format!("Hello {}", show(json_str(rq.body, "/variables/name")))),
        _ => return None,
    })
}
