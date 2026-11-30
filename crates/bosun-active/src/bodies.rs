//! Bounded, hand-written readers for the request bodies that have insertion points of their own: XML text and
//! attribute values, the text parts of a multipart body, and values with a Base64 or JSON layer inside. They read
//! untrusted input (a crawled form, a pasted request) and must never panic or grow without limit; the `active_bodies`
//! fuzz target feeds them arbitrary bytes.

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use serde_json::Value;

/// Largest XML or multipart body that is taken apart; a bigger one stays raw.
pub(crate) const MAX_BODY: usize = 1 << 20;
/// Most XML values or multipart parts read from one body.
const MAX_ITEMS: usize = 64;
/// Longest value looked into for a Base64 or JSON layer.
const MAX_NESTED: usize = 64 * 1024;

/// A layer inside a value: the part of the value that is really the insertion point.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Layer {
    /// The value is Base64 (standard or URL-safe) of text.
    Base64,
    /// The value is a JSON document; the string or number at this JSON pointer.
    Json(String),
    /// The value is Base64 of a JSON document; the string or number at this JSON pointer.
    Base64Json(String),
}

impl Layer {
    pub(crate) fn label(&self) -> String {
        match self {
            Self::Base64 => "base64".into(),
            Self::Json(p) => format!("json:{p}"),
            Self::Base64Json(p) => format!("base64>json:{p}"),
        }
    }
}

// ---- XML ----

/// Where a value sits in an XML text: a byte range, and whether it is inside an attribute.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Span {
    pub start: usize,
    pub end: usize,
    pub attr: bool,
}

/// The text nodes and attribute values of an XML document, in order. Comments, CDATA, processing instructions, the
/// DOCTYPE and `xmlns` declarations are skipped (a CDATA section is left alone so it is never half rewritten).
/// Reading stops at the first thing that is not well formed enough to follow, keeping what was found.
pub(crate) fn xml_spans(s: &str) -> Vec<Span> {
    let b = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() && out.len() < MAX_ITEMS {
        if b[i] != b'<' {
            let end = s[i..].find('<').map_or(s.len(), |p| i + p);
            let seg = &s[i..end];
            let trimmed = seg.trim();
            if !trimmed.is_empty() {
                let start = i + (seg.len() - seg.trim_start().len());
                out.push(Span {
                    start,
                    end: start + trimmed.len(),
                    attr: false,
                });
            }
            i = end;
            continue;
        }
        let rest = &s[i..];
        let skip_to = |close: &str, from: usize| rest[from..].find(close).map(|p| i + from + p + close.len());
        let next = if rest.starts_with("<!--") {
            skip_to("-->", 4)
        } else if rest.starts_with("<![CDATA[") {
            skip_to("]]>", 9)
        } else if rest.starts_with("<?") {
            skip_to("?>", 2)
        } else if rest.starts_with("<!") {
            doctype_end(b, i)
        } else {
            tag(s, i, &mut out)
        };
        match next {
            Some(n) => i = n,
            None => break,
        }
    }
    out.truncate(MAX_ITEMS);
    out
}

/// The index after the `>` that ends a `<!DOCTYPE ...>` starting at `i` (brackets for an internal subset nest).
fn doctype_end(b: &[u8], i: usize) -> Option<usize> {
    let mut depth = 0usize;
    let mut j = i + 2;
    while j < b.len() {
        match b[j] {
            b'[' => depth += 1,
            b']' => depth = depth.saturating_sub(1),
            b'>' if depth == 0 => return Some(j + 1),
            q @ (b'"' | b'\'') => {
                j += b[j + 1..].iter().position(|c| *c == q)? + 1;
            }
            _ => {}
        }
        j += 1;
    }
    None
}

/// Read one tag starting at `i`, pushing its attribute values; the index after its `>`.
fn tag(s: &str, i: usize, out: &mut Vec<Span>) -> Option<usize> {
    let b = s.as_bytes();
    let mut j = i + 1;
    while j < b.len() {
        match b[j] {
            b'>' => return Some(j + 1),
            q @ (b'"' | b'\'') => {
                let close = j + 1 + b[j + 1..].iter().position(|c| *c == q)?;
                // The value of an attribute follows `name=`.
                let before = s[i..j].trim_end();
                if let Some(head) = before.strip_suffix('=') {
                    let name = head
                        .trim_end()
                        .rsplit(|c: char| c.is_whitespace())
                        .next()
                        .unwrap_or("");
                    if name != "xmlns" && !name.starts_with("xmlns:") && out.len() < MAX_ITEMS {
                        out.push(Span {
                            start: j + 1,
                            end: close,
                            attr: true,
                        });
                    }
                }
                j = close;
            }
            _ => {}
        }
        j += 1;
    }
    None
}

/// The text with the predefined entities and numeric character references resolved.
pub(crate) fn xml_unescape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(p) = rest.find('&') {
        out.push_str(&rest[..p]);
        rest = &rest[p..];
        let decoded = rest.find(';').filter(|e| *e <= 10).and_then(|e| {
            let c = match &rest[1..e] {
                "lt" => '<',
                "gt" => '>',
                "amp" => '&',
                "quot" => '"',
                "apos" => '\'',
                n if n.starts_with("#x") || n.starts_with("#X") => {
                    char::from_u32(u32::from_str_radix(&n[2..], 16).ok()?)?
                }
                n if n.starts_with('#') => char::from_u32(n[1..].parse().ok()?)?,
                _ => return None,
            };
            Some((c, e + 1))
        });
        match decoded {
            Some((c, n)) => {
                out.push(c);
                rest = &rest[n..];
            }
            None => {
                out.push('&');
                rest = &rest[1..];
            }
        }
    }
    out.push_str(rest);
    out
}

/// The text escaped for an element's content, or for an attribute value (which also escapes both quotes).
pub(crate) fn xml_escape(s: &str, attr: bool) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' if attr => out.push_str("&quot;"),
            '\'' if attr => out.push_str("&apos;"),
            c => out.push(c),
        }
    }
    out
}

// ---- multipart ----

#[derive(Debug, Clone)]
pub(crate) struct Part {
    /// The header lines as written, without line endings.
    pub headers: Vec<String>,
    /// The `name` of the part's `Content-Disposition`.
    pub name: String,
    /// The part carries a file (`filename`): its content is not an insertion point.
    pub file: bool,
    pub body: String,
}

#[derive(Debug, Clone)]
pub(crate) struct Multipart {
    pub boundary: String,
    pub parts: Vec<Part>,
}

/// The `boundary` parameter of a `multipart/form-data` `Content-Type`.
pub(crate) fn boundary(content_type: &str) -> Option<String> {
    let mut it = content_type.split(';');
    if !it.next()?.trim().eq_ignore_ascii_case("multipart/form-data") {
        return None;
    }
    let v = it.find_map(|p| {
        let (k, v) = p.split_once('=')?;
        k.trim().eq_ignore_ascii_case("boundary").then(|| v.trim())
    })?;
    let v = v.strip_prefix('"').and_then(|x| x.strip_suffix('"')).unwrap_or(v);
    (!v.is_empty() && v.len() <= 70 && !v.contains(['\r', '\n', '\0'])).then(|| v.to_string())
}

fn disposition(headers: &[String]) -> (String, bool) {
    let mut name = String::new();
    let mut file = false;
    for h in headers {
        let Some((k, v)) = h.split_once(':') else { continue };
        if !k.trim().eq_ignore_ascii_case("content-disposition") {
            continue;
        }
        for p in v.split(';').map(str::trim) {
            if let Some(n) = p.strip_prefix("name=") {
                name = n.trim_matches('"').to_string();
            } else if p.starts_with("filename=") || p.starts_with("filename*=") {
                file = true;
            }
        }
    }
    (name, file)
}

type Open = Option<(Vec<String>, String, bool)>;

fn close(cur: &mut Open, parts: &mut Vec<Part>) {
    if let Some((headers, mut body, _)) = cur.take() {
        if body.ends_with("\r\n") {
            body.truncate(body.len() - 2);
        } else if body.ends_with('\n') {
            body.truncate(body.len() - 1);
        }
        let (name, file) = disposition(&headers);
        parts.push(Part {
            headers,
            name,
            file,
            body,
        });
    }
}

/// Take a multipart body apart. `None` when it has no part, too many, or is too big. Line endings are read as CRLF
/// or LF; the body is written again with CRLF. Anything before the first boundary is dropped.
pub(crate) fn parse_multipart(body: &str, boundary: &str) -> Option<Multipart> {
    if body.len() > MAX_BODY {
        return None;
    }
    let delim = format!("--{boundary}");
    let last = format!("{delim}--");
    let mut parts: Vec<Part> = Vec::new();
    let mut cur: Open = None;
    let mut done = false;
    for line in body.split_inclusive('\n') {
        let t = line.trim_end_matches(['\r', '\n']);
        if t == delim || t == last {
            close(&mut cur, &mut parts);
            if parts.len() > MAX_ITEMS {
                return None;
            }
            if t == last {
                done = true;
                break;
            }
            cur = Some((Vec::new(), String::new(), false));
        } else if let Some((headers, b, in_body)) = &mut cur {
            if *in_body {
                b.push_str(line);
            } else if t.is_empty() {
                *in_body = true;
            } else {
                headers.push(t.to_string());
            }
        }
    }
    if !done {
        close(&mut cur, &mut parts);
    }
    (!parts.is_empty() && parts.len() <= MAX_ITEMS).then(|| Multipart {
        boundary: boundary.to_string(),
        parts,
    })
}

pub(crate) fn write_multipart(m: &Multipart) -> String {
    let mut out = String::new();
    for p in &m.parts {
        out.push_str(&format!("--{}\r\n", m.boundary));
        for h in &p.headers {
            out.push_str(h);
            out.push_str("\r\n");
        }
        out.push_str("\r\n");
        out.push_str(&p.body);
        out.push_str("\r\n");
    }
    out.push_str(&format!("--{}--\r\n", m.boundary));
    out
}

// ---- nested encodings ----

/// Text a value decodes to as Base64 (standard or URL-safe alphabet, with or without padding). Only text that is
/// valid UTF-8 without control characters counts, so an ordinary word that happens to be valid Base64 is not one.
pub(crate) fn b64_text(v: &str) -> Option<String> {
    if v.len() < 8 || v.len() > MAX_NESTED {
        return None;
    }
    let body = v.trim_end_matches('=');
    if v.len() - body.len() > 2
        || !body
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'+' | b'/' | b'-' | b'_'))
    {
        return None;
    }
    let url = body.contains(['-', '_']);
    if url && body.contains(['+', '/']) {
        return None;
    }
    let bytes = if url {
        URL_SAFE_NO_PAD.decode(body)
    } else {
        STANDARD_NO_PAD.decode(body)
    }
    .ok()?;
    let text = String::from_utf8(bytes).ok()?;
    (!text.is_empty()
        && !text
            .chars()
            .any(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t')))
    .then_some(text)
}

/// `text` as Base64 in the style of `like` (alphabet and padding).
fn b64_like(like: &str, text: &str) -> String {
    let url = like.contains(['-', '_']);
    let pad = like.contains('=') || like.len().is_multiple_of(4);
    match (url, pad) {
        (true, true) => URL_SAFE.encode(text),
        (true, false) => URL_SAFE_NO_PAD.encode(text),
        (false, true) => STANDARD.encode(text),
        (false, false) => STANDARD_NO_PAD.encode(text),
    }
}

fn json_doc(v: &str) -> Option<Value> {
    let t = v.trim_start();
    if !(t.starts_with('{') || t.starts_with('[')) || v.len() > MAX_NESTED {
        return None;
    }
    serde_json::from_str(v).ok()
}

/// JSON pointers of the string and number leaves of `v` (at most [`MAX_ITEMS`]).
pub(crate) fn json_leaves(v: &Value, at: &str, out: &mut Vec<String>) {
    if out.len() >= MAX_ITEMS {
        return;
    }
    match v {
        Value::String(_) | Value::Number(_) => out.push(at.to_string()),
        Value::Array(a) => {
            for (i, x) in a.iter().enumerate() {
                json_leaves(x, &format!("{at}/{i}"), out);
            }
        }
        Value::Object(o) => {
            for (k, x) in o {
                json_leaves(
                    x,
                    &format!("{at}/{}", k.replace('~', "~0").replace('/', "~1")),
                    out,
                );
            }
        }
        _ => {}
    }
}

fn leaves_of(d: &Value) -> Vec<String> {
    let mut p = Vec::new();
    json_leaves(d, "", &mut p);
    p
}

/// The layers a value has: one per JSON leaf if it is a JSON document, one per leaf of the JSON inside it if it is
/// Base64 of one, or just Base64 if it is Base64 of other text. Empty when the value is plain.
pub(crate) fn layers(v: &str) -> Vec<Layer> {
    if let Some(d) = json_doc(v) {
        return leaves_of(&d).into_iter().map(Layer::Json).collect();
    }
    let Some(text) = b64_text(v) else {
        return Vec::new();
    };
    if let Some(d) = json_doc(&text) {
        let l: Vec<Layer> = leaves_of(&d).into_iter().map(Layer::Base64Json).collect();
        if !l.is_empty() {
            return l;
        }
    }
    vec![Layer::Base64]
}

/// The text at the layer.
pub(crate) fn inner(v: &str, l: &Layer) -> Option<String> {
    let leaf = |d: &Value, p: &str| {
        d.pointer(p).map(|x| match x {
            Value::String(s) => s.clone(),
            o => o.to_string(),
        })
    };
    match l {
        Layer::Base64 => b64_text(v),
        Layer::Json(p) => leaf(&json_doc(v)?, p),
        Layer::Base64Json(p) => leaf(&json_doc(&b64_text(v)?)?, p),
    }
}

/// `v` with the text at the layer replaced and everything encoded again; `v` itself if it has no such layer.
pub(crate) fn put(v: &str, l: &Layer, new: &str) -> String {
    let set = |mut d: Value, p: &str| {
        *d.pointer_mut(p)? = Value::String(new.to_string());
        Some(d.to_string())
    };
    match l {
        Layer::Base64 => b64_text(v).map(|_| b64_like(v, new)),
        Layer::Json(p) => json_doc(v).and_then(|d| set(d, p)),
        Layer::Base64Json(p) => b64_text(v)
            .and_then(|t| json_doc(&t))
            .and_then(|d| set(d, p))
            .map(|t| b64_like(v, &t)),
    }
    .unwrap_or_else(|| v.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xml_values_are_found_and_skips_hold() {
        let s = "<?xml version=\"1.0\"?><!DOCTYPE a [<!ENTITY x \"y\">]><a xmlns=\"u\" id='7'><!-- c --><b>hi &amp; bye</b><![CDATA[raw]]></a>";
        let v: Vec<&str> = xml_spans(s).iter().map(|x| &s[x.start..x.end]).collect();
        assert_eq!(v, ["7", "hi &amp; bye"]);
    }

    #[test]
    fn xml_escape_round_trips_and_unclosed_input_stops() {
        assert_eq!(xml_unescape(&xml_escape("a<b>&\"'", true)), "a<b>&\"'");
        assert_eq!(xml_unescape("&#60;&#x3e;&nope;&"), "<>&nope;&");
        assert!(xml_spans("<a b=\"x").is_empty());
        assert!(xml_spans("<!-- never closed").is_empty());
    }

    #[test]
    fn multipart_parts_round_trip() {
        let body = "--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\none\r\n--B\r\nContent-Disposition: form-data; name=\"f\"; filename=\"x.txt\"\r\n\r\ndata\r\n--B--\r\n";
        let m = parse_multipart(body, "B").unwrap();
        assert_eq!(m.parts.len(), 2);
        assert_eq!((m.parts[0].name.as_str(), m.parts[0].file), ("a", false));
        assert_eq!((m.parts[1].name.as_str(), m.parts[1].file), ("f", true));
        assert_eq!(write_multipart(&m), body);
        assert!(parse_multipart("nothing here", "B").is_none());
        assert_eq!(
            boundary("multipart/form-data; boundary=\"B\""),
            Some("B".to_string())
        );
        assert_eq!(boundary("text/plain; boundary=B"), None);
    }

    #[test]
    fn layers_are_found_and_plain_words_are_not_layers() {
        assert!(layers("boat").is_empty());
        assert!(layers("administrator").is_empty());
        assert!(layers("{}").is_empty());
        let j = r#"{"a":{"b":"x"},"n":1}"#;
        assert_eq!(layers(j), [Layer::Json("/a/b".into()), Layer::Json("/n".into())]);
        let b = STANDARD.encode("name=sam&x=1");
        assert_eq!(layers(&b), [Layer::Base64]);
        assert_eq!(inner(&b, &Layer::Base64).unwrap(), "name=sam&x=1");
        assert_eq!(
            b64_text(&put(&b, &Layer::Base64, "zzzzzzzz")).unwrap(),
            "zzzzzzzz"
        );
        let bj = URL_SAFE_NO_PAD.encode(j);
        let ls = layers(&bj);
        assert_eq!(ls[0], Layer::Base64Json("/a/b".into()));
        let changed = put(&bj, &ls[0], "'q");
        assert_eq!(inner(&changed, &ls[0]).unwrap(), "'q");
    }
}
