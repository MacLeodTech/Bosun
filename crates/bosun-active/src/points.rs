//! Requests as parts that can be changed, and the insertion points in them.

use bosun_model::Scheme;
use serde_json::Value;

use crate::bodies::{self, Layer, Multipart, Span};
use crate::{ScanError, Strength, Target};

/// Most points one request gets, so a huge JSON body cannot make a huge scan.
const MAX_POINTS: usize = 40;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Point {
    Query(usize),
    Form(usize),
    /// A JSON pointer to a string or number value.
    Json(String),
    /// The text or attribute value number `n` of an XML body (entities are resolved for the value and escaped again
    /// when a payload is put in).
    Xml(usize),
    /// A text part (not a file) of a multipart body, by position.
    Multipart(usize),
    /// A JSON pointer to a string or number in the `variables` of a GraphQL request body.
    GraphQl(String),
    /// A value inside another point's value: Base64, or a JSON document (maybe Base64 as well). The outer point
    /// carries the encoded value; the layer says which part of it is changed.
    Nested(Box<Point>, Layer),
    Cookie(usize),
    /// The name of query parameter number `n`, its value kept: some applications read the name itself.
    QueryName(usize),
    /// The name of form field number `n`, its value kept.
    FormName(usize),
    Header(String),
    /// The last path segment.
    Path,
    /// The request as a whole: carries the checks that need no value changed (CORS, Host header). Never returned
    /// by [`Req::points`]; the scan adds one per target.
    Whole,
}

#[derive(Debug, Clone)]
enum Body {
    None,
    Form(Vec<(String, String)>),
    Json(Value),
    /// An XML text and the byte ranges of its values.
    Xml(String, Vec<Span>),
    Multipart(Multipart),
    Raw(Vec<u8>),
}

/// A request taken apart.
#[derive(Debug, Clone)]
pub struct Req {
    method: String,
    pub scheme: Scheme,
    pub host: String,
    pub port: u16,
    authority: String,
    /// The path without the query, as written (still percent-encoded).
    path: String,
    query: Option<Vec<(String, String)>>,
    headers: Vec<(String, String)>,
    cookies: Vec<(String, String)>,
    body: Body,
    /// What the form this request came from says each field is, by name (see [`Target::fields`]).
    kinds: std::collections::BTreeMap<String, String>,
}

/// What a field is worth to the injection checks, from what its form says it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FieldClass {
    /// Free text, a number, or a field nothing is known about: every check applies.
    Free,
    /// One of a fixed set (a checkbox, a radio button, a `select`): the server usually compares the value to the
    /// set, so the checks that need many requests per point are left out and the cheap ones still run (a sort
    /// order or a category id from a `select` does end up in queries).
    Choice,
    /// A button's label or an anti-forgery token: the server reads it to decide what was pressed or whether the
    /// request is genuine, and does not use it as data.
    Fixed,
}

/// Most form fields that are also tried as request headers.
const MAX_FIELD_HEADERS: usize = 4;

/// Whether a form field name can be sent as a request header in a second try: a plain token that does not touch how
/// the request is framed or routed.
fn field_as_header(name: &str) -> bool {
    const SKIP: [&str; 12] = [
        "host",
        "cookie",
        "content-length",
        "content-type",
        "transfer-encoding",
        "connection",
        "expect",
        "upgrade",
        "te",
        "trailer",
        "proxy-authorization",
        "authorization",
    ];
    !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_'))
        && !SKIP.iter().any(|k| name.eq_ignore_ascii_case(k))
}

pub(crate) fn clean_header(k: &str, v: &str) -> bool {
    let clean = |s: &str| !s.contains(['\r', '\n', '\0']);
    clean(k) && clean(v) && !k.is_empty() && !k.contains([':', ' '])
}

/// Whether a header carries who the caller is.
fn is_credential(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    n == "cookie"
        || n.contains("auth")
        || n.contains("token")
        || n.contains("api-key")
        || n.contains("apikey")
}

pub(crate) fn enc(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => out.push(b as char),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

pub(crate) fn dec(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'+' => out.push(b' '),
            b'%' if b
                .get(i + 1..i + 3)
                .is_some_and(|h| h.iter().all(u8::is_ascii_hexdigit)) =>
            {
                out.push(u8::from_str_radix(&s[i + 1..i + 3], 16).unwrap_or(b'?'));
                i += 2;
            }
            c => out.push(c),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn pairs(s: &str) -> Vec<(String, String)> {
    s.split('&')
        .filter(|p| !p.is_empty())
        .map(|p| {
            let (k, v) = p.split_once('=').unwrap_or((p, ""));
            (dec(k), dec(v))
        })
        .collect()
}

fn join_pairs(p: &[(String, String)]) -> String {
    p.iter()
        .map(|(k, v)| format!("{}={}", enc(k), enc(v)))
        .collect::<Vec<_>>()
        .join("&")
}

/// A GraphQL request body (one operation, or a batch of them): the JSON pointer prefix of each operation.
fn graphql_ops(v: &Value) -> Vec<String> {
    let is_op = |o: &Value| {
        o.get("query").and_then(Value::as_str).is_some_and(|q| {
            let q = q.trim_start();
            q.starts_with('{')
                || ["query", "mutation", "subscription", "fragment"]
                    .iter()
                    .any(|k| q.starts_with(k))
        })
    };
    match v {
        Value::Object(_) if is_op(v) => vec![String::new()],
        Value::Array(a) if !a.is_empty() && a.iter().all(is_op) => {
            (0..a.len()).map(|i| format!("/{i}")).collect()
        }
        _ => Vec::new(),
    }
}

impl Req {
    pub fn from_target(t: &Target, extra: &[(String, String)]) -> Result<Self, ScanError> {
        let bad = |m: &str| ScanError::BadTarget(format!("{}: {m}", t.url));
        let u = bosun_crawl::parse_url(&t.url).ok_or_else(|| bad("not an absolute http or https URL"))?;
        let method = t
            .method
            .clone()
            .unwrap_or_else(|| "GET".into())
            .to_ascii_uppercase();
        if method.is_empty() || !method.bytes().all(|b| b.is_ascii_alphabetic()) {
            return Err(bad("bad method"));
        }
        let (path, query) = match u.path.split_once('?') {
            Some((p, q)) => (p.to_string(), Some(pairs(q))),
            None => (u.path.clone(), None),
        };
        let mut headers: Vec<(String, String)> = extra.to_vec();
        for (k, v) in &t.headers {
            if !clean_header(k, v) {
                return Err(bad("headers must be single lines"));
            }
            headers.retain(|(h, _)| !h.eq_ignore_ascii_case(k));
            headers.push((k.clone(), v.clone()));
        }
        let mut cookies = Vec::new();
        headers.retain(|(k, v)| {
            if k.eq_ignore_ascii_case("cookie") {
                for c in v.split(';') {
                    if let Some((n, val)) = c.trim().split_once('=') {
                        cookies.push((n.to_string(), val.to_string()));
                    }
                }
                false
            } else {
                !(k.eq_ignore_ascii_case("host")
                    || k.eq_ignore_ascii_case("content-length")
                    || k.eq_ignore_ascii_case("content-type"))
            }
        });
        let ct = t.content_type.clone().unwrap_or_default().to_ascii_lowercase();
        let body = match &t.body {
            None => Body::None,
            Some(b) if ct.starts_with("application/json") => {
                serde_json::from_str(b).map_or_else(|_| Body::Raw(b.clone().into_bytes()), Body::Json)
            }
            Some(b)
                if b.len() <= bodies::MAX_BODY && ct.split(';').next().is_some_and(|m| m.contains("xml")) =>
            {
                Body::Xml(b.clone(), bodies::xml_spans(b))
            }
            Some(b)
                if ct.starts_with("multipart/form-data")
                    && let Some(m) = t
                        .content_type
                        .as_deref()
                        .and_then(bodies::boundary)
                        .and_then(|bd| bodies::parse_multipart(b, &bd)) =>
            {
                Body::Multipart(m)
            }
            Some(b) if ct.is_empty() || ct.starts_with("application/x-www-form-urlencoded") => {
                Body::Form(pairs(b))
            }
            Some(b) => Body::Raw(b.clone().into_bytes()),
        };
        let raw_ct = match (&body, &t.content_type) {
            (_, Some(c)) => Some(c.clone()),
            (Body::Form(_), None) => Some("application/x-www-form-urlencoded".into()),
            _ => None,
        };
        if let Some(c) = raw_ct {
            if !clean_header("Content-Type", &c) {
                return Err(bad("bad content type"));
            }
            headers.push(("Content-Type".into(), c));
        }
        Ok(Self {
            method,
            scheme: u.scheme,
            host: u.host.clone(),
            port: u.port,
            authority: u.authority(),
            path,
            query,
            headers,
            cookies,
            body,
            kinds: t.fields.clone(),
        })
    }

    /// The name of the field a point carries: the query or form name, the last JSON key, a header or cookie name.
    fn field_name(&self, p: &Point) -> Option<String> {
        let label = self.label(p);
        let (kind, name) = label.split_once(':')?;
        match kind {
            "query" | "form" | "multipart" | "header" | "cookie" => Some(name.to_string()),
            "json" => name.rsplit('/').next().map(str::to_string),
            _ => None,
        }
    }

    /// What the form says the point's field is worth (see [`FieldClass`]). A request that did not come from a form
    /// says nothing, and every point is free.
    pub(crate) fn field_class(&self, p: &Point) -> FieldClass {
        let Some(kind) = self.field_name(p).and_then(|n| self.kinds.get(&n)) else {
            return FieldClass::Free;
        };
        let name = self.field_name(p).unwrap_or_default().to_ascii_lowercase();
        match kind.to_ascii_lowercase().as_str() {
            "submit" | "button" | "image" | "reset" => FieldClass::Fixed,
            // A hidden anti-forgery token is checked before anything is read; any other hidden field is data.
            "hidden"
                if [
                    "csrf",
                    "xsrf",
                    "authenticity",
                    "antiforgery",
                    "anti-forgery",
                    "verificationtoken",
                ]
                .iter()
                .any(|k| name.contains(k)) =>
            {
                FieldClass::Fixed
            }
            "checkbox" | "radio" | "select" => FieldClass::Choice,
            _ => FieldClass::Free,
        }
    }

    /// The `Referer` the request carries, if any.
    pub(crate) fn referer(&self) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("referer"))
            .map(|(_, v)| v.as_str())
    }

    /// This request as a plain GET of the same URL: no body, no content type. What a browser sends to read a page
    /// before it submits a form on it.
    pub(crate) fn as_page_get(&self) -> Self {
        let mut r = self.clone();
        r.method = "GET".into();
        r.body = Body::None;
        r.headers.retain(|(k, _)| !k.eq_ignore_ascii_case("content-type"));
        r
    }

    pub(crate) fn is_get(&self) -> bool {
        self.method == "GET"
    }

    /// This request without its cookies and `Authorization`, or `None` when it carries neither.
    pub(crate) fn signed_out(&self) -> Option<Self> {
        let auth = |k: &str| k.eq_ignore_ascii_case("authorization") || k.eq_ignore_ascii_case("cookie");
        if self.cookies.is_empty() && !self.headers.iter().any(|(k, _)| auth(k)) {
            return None;
        }
        let mut r = self.clone();
        r.cookies.clear();
        r.headers.retain(|(k, _)| !auth(k));
        Some(r)
    }

    /// A key for the page this request reads: scheme, authority and path, so one GET serves every target on it.
    pub(crate) fn page_key(&self) -> String {
        format!("{}://{}{}", self.scheme.as_str(), self.authority, self.path)
    }

    /// The folder this request's page is in: scheme, authority and path up to the last `/`.
    pub(crate) fn dir_key(&self) -> String {
        let dir = self.path.rfind('/').map_or("/", |i| &self.path[..=i]);
        format!("{}://{}{}", self.scheme.as_str(), self.authority, dir)
    }

    /// A form post to send once to see which cookies it makes the server set: the same request with each empty
    /// field filled in (a cookie with no value is not kept). `None` for anything but a form post.
    pub(crate) fn as_posted_form(&self) -> Option<Self> {
        let Body::Form(fields) = &self.body else {
            return None;
        };
        if !self.method.eq_ignore_ascii_case("POST") {
            return None;
        }
        let mut r = self.clone();
        r.body = Body::Form(
            fields
                .iter()
                .map(|(k, v)| (k.clone(), if v.is_empty() { "1".to_string() } else { v.clone() }))
                .collect(),
        );
        Some(r)
    }

    /// Cookies a server set (`Set-Cookie` header values), kept as cookies of this request unless it already sends
    /// one of that name. Each is then an insertion point and is sent with every request, as a browser would.
    pub(crate) fn learn_cookies<'a>(&mut self, set_cookie: impl IntoIterator<Item = &'a str>) -> usize {
        let mut n = 0;
        for line in set_cookie {
            let first = line.split(';').next().unwrap_or("");
            let Some((name, value)) = first.trim().split_once('=') else {
                continue;
            };
            let (name, value) = (name.trim(), value.trim());
            if name.is_empty()
                || value.is_empty()
                || value.contains(['"', ' ', ',', '\r', '\n'])
                || self.cookies.iter().any(|(k, _)| k == name)
            {
                continue;
            }
            self.cookies.push((name.to_string(), value.to_string()));
            n += 1;
        }
        n
    }

    /// `scheme://authority`: where a YAML check's `{{BaseURL}}` and `{{RootURL}}` point.
    pub fn origin(&self) -> String {
        format!("{}://{}", self.scheme.as_str(), self.authority)
    }

    /// The authority (`host` or `host:port`) as the target wrote it.
    pub fn authority(&self) -> &str {
        &self.authority
    }

    /// The URL without a query, for reports and the refused list.
    /// What the scan judges as one endpoint: the method and the URL without its query.
    pub(crate) fn prune_key(&self) -> String {
        format!("{} {}", self.method, self.base_url())
    }

    pub fn base_url(&self) -> String {
        format!("{}://{}{}", self.scheme.as_str(), self.authority, self.path)
    }

    /// The insertion points this strength tests.
    pub fn points(&self, s: Strength) -> Vec<Point> {
        let mut out = Vec::new();
        if let Some(q) = &self.query {
            for (i, (_, v)) in q.iter().enumerate() {
                Self::push_point(&mut out, Point::Query(i), v);
            }
        }
        match &self.body {
            Body::Form(f) => {
                for (i, (_, v)) in f.iter().enumerate() {
                    Self::push_point(&mut out, Point::Form(i), v);
                }
            }
            Body::Json(v) => {
                let ops = graphql_ops(v);
                if ops.is_empty() {
                    let mut l = Vec::new();
                    bodies::json_leaves(v, "", &mut l);
                    for ptr in l {
                        let val = self.value(&Point::Json(ptr.clone()));
                        Self::push_point(&mut out, Point::Json(ptr), &val);
                    }
                } else {
                    // Only the variables of an operation are values; the query text and the operation name are not.
                    for op in ops {
                        let prefix = format!("{op}/variables");
                        if let Some(vars) = v.pointer(&prefix) {
                            let mut l = Vec::new();
                            bodies::json_leaves(vars, &prefix, &mut l);
                            for ptr in l {
                                let val = self.value(&Point::GraphQl(ptr.clone()));
                                Self::push_point(&mut out, Point::GraphQl(ptr), &val);
                            }
                        }
                    }
                }
            }
            Body::Xml(text, spans) => {
                for (i, sp) in spans.iter().enumerate() {
                    Self::push_point(
                        &mut out,
                        Point::Xml(i),
                        &bodies::xml_unescape(&text[sp.start..sp.end]),
                    );
                }
            }
            Body::Multipart(m) => {
                for (i, p) in m.parts.iter().enumerate().filter(|(_, p)| !p.file) {
                    Self::push_point(&mut out, Point::Multipart(i), &p.body);
                }
            }
            _ => {}
        }
        if s != Strength::Low {
            for (i, (_, v)) in self.cookies.iter().enumerate() {
                Self::push_point(&mut out, Point::Cookie(i), v);
            }
            let seg = self.path.rsplit('/').next().unwrap_or("");
            if !seg.is_empty() && self.path.matches('/').count() >= 2 {
                out.push(Point::Path);
            }
        }
        if s != Strength::Low
            && let Body::Form(f) = &self.body
        {
            // Some applications read a value from a header or another place than the form says (the page's script
            // sets it, or the framework merges the sources). Each form field is also tried as a header of that name,
            // with the field's value as the starting point.
            let mut names: Vec<&str> = Vec::new();
            for (k, _) in f {
                if names.len() < MAX_FIELD_HEADERS
                    && field_as_header(k)
                    && !names.iter().any(|n| n.eq_ignore_ascii_case(k))
                    && !self.headers.iter().any(|(h, _)| h.eq_ignore_ascii_case(k))
                {
                    names.push(k);
                }
            }
            out.extend(names.into_iter().map(|n| Point::Header(n.to_string())));
        }
        if s == Strength::High {
            out.push(Point::Header("User-Agent".into()));
            out.push(Point::Header("Referer".into()));
        }
        if s != Strength::Low {
            let form = match &self.body {
                Body::Form(f) => f.len(),
                _ => 0,
            };
            let query = self.query.as_ref().map_or(0, Vec::len);
            // A button's label or an anti-forgery token has a name nothing reads.
            let read = |p: Point| self.field_class(&p) != FieldClass::Fixed;
            out.extend(
                (0..query)
                    .filter(|i| read(Point::Query(*i)))
                    .map(Point::QueryName),
            );
            out.extend((0..form).filter(|i| read(Point::Form(*i))).map(Point::FormName));
        }
        out.truncate(MAX_POINTS);
        out
    }

    /// `p`, or one point per layer inside `val` if it holds a Base64 or JSON layer (the encoded value itself is
    /// then not worth testing).
    fn push_point(out: &mut Vec<Point>, p: Point, val: &str) {
        let layers = bodies::layers(val);
        if layers.is_empty() {
            out.push(p);
        } else {
            out.extend(layers.into_iter().map(|l| Point::Nested(Box::new(p.clone()), l)));
        }
    }

    /// The value now at `p`.
    pub fn value(&self, p: &Point) -> String {
        match p {
            Point::Query(i) => self.query.as_ref().and_then(|q| q.get(*i)).map(|x| x.1.clone()),
            Point::Form(i) => match &self.body {
                Body::Form(f) => f.get(*i).map(|x| x.1.clone()),
                _ => None,
            },
            Point::Json(ptr) | Point::GraphQl(ptr) => match &self.body {
                Body::Json(v) => v.pointer(ptr).map(|x| match x {
                    Value::String(s) => s.clone(),
                    o => o.to_string(),
                }),
                _ => None,
            },
            Point::Xml(i) => match &self.body {
                Body::Xml(t, spans) => spans.get(*i).map(|sp| bodies::xml_unescape(&t[sp.start..sp.end])),
                _ => None,
            },
            Point::Multipart(i) => match &self.body {
                Body::Multipart(m) => m.parts.get(*i).map(|p| p.body.clone()),
                _ => None,
            },
            Point::Nested(outer, l) => bodies::inner(&self.value(outer), l),
            Point::Cookie(i) => self.cookies.get(*i).map(|x| x.1.clone()),
            Point::QueryName(i) => self.query.as_ref().and_then(|q| q.get(*i)).map(|x| x.0.clone()),
            Point::FormName(i) => match &self.body {
                Body::Form(f) => f.get(*i).map(|x| x.0.clone()),
                _ => None,
            },
            Point::Header(h) => self
                .headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(h))
                .map(|x| x.1.clone())
                .or_else(|| match &self.body {
                    // A form field tried as a header starts from the field's own value.
                    Body::Form(f) => f
                        .iter()
                        .find(|(k, _)| k.eq_ignore_ascii_case(h))
                        .map(|x| x.1.clone()),
                    _ => None,
                }),
            Point::Path => self.path.rsplit('/').next().map(dec),
            Point::Whole => None,
        }
        .unwrap_or_default()
    }

    /// A readable name, e.g. `query:q`.
    pub fn label(&self, p: &Point) -> String {
        match p {
            Point::Query(i) => format!(
                "query:{}",
                self.query.as_ref().and_then(|q| q.get(*i)).map_or("", |x| &x.0)
            ),
            Point::Form(i) => format!(
                "form:{}",
                match &self.body {
                    Body::Form(f) => f.get(*i).map_or("", |x| &x.0),
                    _ => "",
                }
            ),
            Point::Json(ptr) => format!("json:{ptr}"),
            Point::GraphQl(ptr) => format!("graphql:{ptr}"),
            Point::Xml(i) => format!("xml:#{}", i + 1),
            Point::Multipart(i) => format!(
                "multipart:{}",
                match &self.body {
                    Body::Multipart(m) => m.parts.get(*i).map_or("", |x| &x.name),
                    _ => "",
                }
            ),
            Point::Nested(outer, l) => format!("{}>{}", self.label(outer), l.label()),
            Point::Cookie(i) => format!("cookie:{}", self.cookies.get(*i).map_or("", |x| &x.0)),
            Point::Header(h) => format!("header:{h}"),
            Point::QueryName(i) => format!("query-name:{}", self.value(&Point::QueryName(*i))),
            Point::FormName(i) => format!("form-name:{}", self.value(&Point::FormName(*i))),
            Point::Path => "path:last-segment".into(),
            Point::Whole => "request".into(),
        }
    }

    /// The request as bytes with `value` at `p` (`None` is the request unchanged).
    /// The request with the value at `point` sent as an operator object: `name[op]=value` in a query or form,
    /// `{op: value}` in JSON. `None` for a point that cannot carry one.
    pub(crate) fn bytes_operator(&self, point: &Point, op: &str, value: &str) -> Option<Vec<u8>> {
        let mut changed = self.clone();
        match point {
            Point::Query(i) => {
                let x = changed.query.as_mut()?.get_mut(*i)?;
                *x = (format!("{}[{op}]", x.0), value.into());
            }
            Point::Form(i) => {
                let Body::Form(f) = &mut changed.body else {
                    return None;
                };
                let x = f.get_mut(*i)?;
                *x = (format!("{}[{op}]", x.0), value.into());
            }
            Point::Json(ptr) => {
                let Body::Json(j) = &mut changed.body else {
                    return None;
                };
                let mut object = serde_json::Map::new();
                object.insert(op.into(), Value::String(value.into()));
                *j.pointer_mut(ptr)? = Value::Object(object);
            }
            _ => return None,
        }
        Some(changed.bytes(None))
    }

    pub fn bytes(&self, at: Option<(&Point, &str)>) -> Vec<u8> {
        let mut path = self.path.clone();
        let mut query = self.query.clone();
        let mut headers = self.headers.clone();
        let mut cookies = self.cookies.clone();
        let mut body = self.body.clone();
        // A nested point is its outer point with the encoded value changed.
        let resolved;
        let at = match at {
            Some((Point::Nested(outer, l), v)) => {
                resolved = (outer.as_ref().clone(), bodies::put(&self.value(outer), l, v));
                Some((&resolved.0, resolved.1.as_str()))
            }
            other => other,
        };
        if let Some((p, v)) = at {
            match p {
                Point::Query(i) => {
                    if let Some(x) = query.as_mut().and_then(|q| q.get_mut(*i)) {
                        x.1 = v.into();
                    }
                }
                Point::Form(i) => {
                    if let Body::Form(f) = &mut body
                        && let Some(x) = f.get_mut(*i)
                    {
                        x.1 = v.into();
                    }
                }
                Point::Json(ptr) | Point::GraphQl(ptr) => {
                    if let Body::Json(j) = &mut body
                        && let Some(x) = j.pointer_mut(ptr)
                    {
                        *x = Value::String(v.into());
                    }
                }
                Point::Xml(i) => {
                    if let Body::Xml(t, spans) = &mut body
                        && let Some(sp) = spans.get(*i).copied()
                    {
                        t.replace_range(sp.start..sp.end, &bodies::xml_escape(v, sp.attr));
                    }
                }
                Point::Multipart(i) => {
                    if let Body::Multipart(m) = &mut body
                        && let Some(x) = m.parts.get_mut(*i)
                    {
                        x.body = v.into();
                    }
                }
                Point::Nested(..) => {}
                Point::Cookie(i) => {
                    if let Some(x) = cookies.get_mut(*i) {
                        // A cookie value may not hold `;` or whitespace to stay one cookie.
                        x.1 = v.replace(';', "%3B");
                    }
                }
                Point::QueryName(i) => {
                    if let Some(x) = query.as_mut().and_then(|q| q.get_mut(*i)) {
                        x.0 = v.into();
                    }
                }
                Point::FormName(i) => {
                    if let Body::Form(f) = &mut body
                        && let Some(x) = f.get_mut(*i)
                    {
                        x.0 = v.into();
                    }
                }
                Point::Header(h) => {
                    let v = v.replace(['\r', '\n'], "");
                    match headers.iter_mut().find(|(k, _)| k.eq_ignore_ascii_case(h)) {
                        Some(x) => x.1 = v,
                        None => headers.push((h.clone(), v)),
                    }
                }
                Point::Path => {
                    if let Some((head, _)) = path.rsplit_once('/') {
                        path = format!("{head}/{}", enc(v));
                    }
                }
                Point::Whole => {}
            }
        }
        let body_bytes: Vec<u8> = match &body {
            Body::None => Vec::new(),
            Body::Form(f) => join_pairs(f).into_bytes(),
            Body::Json(j) => j.to_string().into_bytes(),
            Body::Xml(t, _) => t.clone().into_bytes(),
            Body::Multipart(m) => bodies::write_multipart(m).into_bytes(),
            Body::Raw(r) => r.clone(),
        };
        let target = match &query {
            Some(q) => format!("{path}?{}", join_pairs(q)),
            None => path,
        };
        let mut out = format!(
            "{} {target} HTTP/1.1\r\nHost: {}\r\n",
            self.method, self.authority
        );
        for (k, v) in &headers {
            out.push_str(&format!("{k}: {v}\r\n"));
        }
        if !headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("user-agent")) {
            out.push_str("User-Agent: bosun-active\r\n");
        }
        if !cookies.is_empty() {
            let c: Vec<String> = cookies.iter().map(|(k, v)| format!("{k}={v}")).collect();
            out.push_str(&format!("Cookie: {}\r\n", c.join("; ")));
        }
        out.push_str("Accept-Encoding: identity\r\nConnection: close\r\n");
        if !matches!(body, Body::None) {
            out.push_str(&format!("Content-Length: {}\r\n", body_bytes.len()));
        }
        out.push_str("\r\n");
        let mut b = out.into_bytes();
        b.extend_from_slice(&body_bytes);
        b
    }

    /// This request as a plain `GET` of the same path without query or body (or of `path` when given): how the
    /// stored-XSS check reads a page back without sending the payload again.
    pub fn page(&self, path: Option<&str>) -> Req {
        let mut r = self.clone();
        r.method = "GET".into();
        r.body = Body::None;
        r.query = None;
        r.headers
            .retain(|(k, _)| !k.eq_ignore_ascii_case("content-type") && !k.eq_ignore_ascii_case("origin"));
        if let Some(p) = path {
            r.path = p.to_string();
        }
        r
    }

    /// This request as a visitor would send it: without the `Cookie` and `Authorization` the scan was given.
    pub(crate) fn into_visitor(mut self) -> Req {
        self.headers
            .retain(|(k, _)| !k.eq_ignore_ascii_case("cookie") && !k.eq_ignore_ascii_case("authorization"));
        self
    }

    /// The `Content-Type` of the request as written (empty if none).
    pub fn content_type(&self) -> String {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
            .map_or(String::new(), |(_, v)| v.clone())
    }

    /// The body as it was given (a form or JSON body is written out again).
    pub fn body_text(&self) -> Option<String> {
        match &self.body {
            Body::None => None,
            Body::Form(f) => Some(join_pairs(f)),
            Body::Json(j) => Some(j.to_string()),
            Body::Xml(t, _) => Some(t.clone()),
            Body::Multipart(m) => Some(bodies::write_multipart(m)),
            Body::Raw(r) => Some(String::from_utf8_lossy(r).into_owned()),
        }
    }

    pub fn method(&self) -> &str {
        &self.method
    }

    /// This request with another method, content type and body.
    pub fn with_body(&self, method: &str, content_type: &str, body: &str) -> Req {
        let mut r = self.clone();
        r.method = method.into();
        r.body = Body::Raw(body.as_bytes().to_vec());
        r.headers.retain(|(k, _)| !k.eq_ignore_ascii_case("content-type"));
        r.headers.push(("Content-Type".into(), content_type.into()));
        r
    }

    /// This request as a body-less `GET` of the same path with the query `name=value`.
    pub fn with_query(&self, name: &str, value: &str) -> Req {
        let mut r = self.page(None);
        r.query = Some(vec![(name.into(), value.into())]);
        r
    }

    /// This request with the query parameter `name=value` added after the ones it has (a cache buster: a key
    /// nobody else uses).
    pub fn with_param(&self, name: &str, value: &str) -> Req {
        let mut r = self.clone();
        r.query
            .get_or_insert_with(Vec::new)
            .push((name.into(), value.into()));
        r
    }

    /// This request as a visitor sends it: without session cookies and `Authorization`, other cookies kept.
    pub(crate) fn without_session(&self) -> Req {
        let mut r = self.clone();
        r.cookies.retain(|(n, _)| !crate::extra::session_name(n));
        r.headers
            .retain(|(k, _)| !k.eq_ignore_ascii_case("authorization"));
        r
    }

    pub(crate) fn without_query(mut self) -> Req {
        self.query = None;
        self
    }

    /// Method, address without its query, and the sorted parameter names.
    pub(crate) fn shape(&self) -> String {
        let mut names: Vec<String> = self.params().into_iter().map(|(n, _)| n).collect();
        names.sort();
        let url = self.base_url();
        let url = url.split('?').next().unwrap_or("");
        format!("{} {url} {}", self.method(), names.join("&"))
    }

    /// The named values of the query and of a form or JSON body.
    pub(crate) fn params(&self) -> Vec<(String, String)> {
        let mut out = self.query.clone().unwrap_or_default();
        match &self.body {
            Body::Form(f) => out.extend(f.iter().cloned()),
            Body::Json(Value::Object(o)) => {
                out.extend(
                    o.iter()
                        .filter_map(|(k, v)| Some((k.clone(), v.as_str()?.to_string()))),
                );
            }
            _ => {}
        }
        out
    }

    /// This request with the value of the parameter `name` changed.
    pub(crate) fn set(&self, name: &str, value: &str) -> Req {
        let mut r = self.clone();
        for (k, v) in r.query.iter_mut().flatten() {
            if k == name {
                *v = value.into();
            }
        }
        match &mut r.body {
            Body::Form(f) => {
                for (k, v) in f {
                    if k == name {
                        *v = value.into();
                    }
                }
            }
            Body::Json(Value::Object(o)) => {
                if let Some(v) = o.get_mut(name) {
                    *v = Value::String(value.into());
                }
            }
            _ => {}
        }
        r
    }

    /// This request without the query parameter `name`.
    pub fn without_param(&self, name: &str) -> Req {
        let mut r = self.clone();
        if let Some(q) = r.query.as_mut() {
            q.retain(|(k, _)| k != name);
        }
        r
    }

    /// The index of the query parameter `name` (the first one), as a [`Point::Query`] takes it.
    pub fn query_index(&self, name: &str) -> Option<usize> {
        self.query.as_ref()?.iter().position(|(k, _)| k == name)
    }

    /// Whether the request carries a login of its own: a cookie, or a header that looks like a credential.
    pub fn has_credentials(&self) -> bool {
        !self.cookies.is_empty() || self.headers.iter().any(|(k, _)| is_credential(k))
    }

    /// This request as a stranger would send it: no cookies and no credential headers.
    pub fn anonymous(&self) -> Req {
        let mut r = self.clone();
        r.cookies.clear();
        r.headers.retain(|(k, _)| !is_credential(k));
        r
    }

    /// This request with `/name` added to the path (before the query): a URL the server may treat as the same page
    /// but that no cache has seen.
    pub fn with_path_suffix(&self, name: &str) -> Req {
        let mut r = self.clone();
        r.path = format!("{}/{name}", r.path.trim_end_matches('/'));
        r
    }

    /// This request with `raw` added to the path exactly as given (before the query), with no `/` of its own:
    /// the cache deception check tries delimiters (`;`, `%2f`, `%0a`) a server may ignore and a cache may not.
    pub fn with_raw_path_suffix(&self, raw: &str) -> Req {
        let mut r = self.clone();
        r.path = format!("{}{raw}", r.path.trim_end_matches('/'));
        r
    }

    /// This request with the cookie `name` set to `value` (added if it was not there).
    pub fn with_cookie(&self, name: &str, value: &str) -> Req {
        let mut r = self.clone();
        match r.cookies.iter_mut().find(|(k, _)| k == name) {
            Some(c) => c.1 = value.into(),
            None => r.cookies.push((name.into(), value.into())),
        }
        r
    }

    /// A `POST` of `body` to this request's path (no query) with exactly the headers given, after `Host` and
    /// `Connection: close`. Lengths are the caller's: the request smuggling check sends bodies whose framing
    /// headers disagree on purpose.
    pub fn framing_probe(&self, headers: &[&str], body: &str) -> Vec<u8> {
        self.post_with_framing(headers, body, true)
    }

    /// [`Req::framing_probe`] without `Connection: close`: the connection is left open for the request after it
    /// (the confirming request of the smuggling check sends one that is read as two).
    pub fn framing_probe_open(&self, headers: &[&str], body: &str) -> Vec<u8> {
        self.post_with_framing(headers, body, false)
    }

    fn post_with_framing(&self, headers: &[&str], body: &str, close: bool) -> Vec<u8> {
        let mut out = format!(
            "POST {} HTTP/1.1\r\nHost: {}\r\n{}",
            if self.path.is_empty() { "/" } else { &self.path },
            self.authority,
            if close { "Connection: close\r\n" } else { "" }
        );
        for h in headers {
            out.push_str(h);
            out.push_str("\r\n");
        }
        out.push_str("\r\n");
        out.push_str(body);
        out.into_bytes()
    }

    /// The path of this request without its query, `/` when empty.
    pub(crate) fn page_path(&self) -> &str {
        if self.path.is_empty() { "/" } else { &self.path }
    }

    /// A bodiless `GET` of `path` (exactly as given) with nothing but `Host`, on a connection left open.
    pub fn get_of(&self, path: &str) -> Vec<u8> {
        format!("GET {path} HTTP/1.1\r\nHost: {}\r\n\r\n", self.authority).into_bytes()
    }

    /// A `POST` of `body` to this request's path over HTTP/2 with exactly the headers given (plus nothing else):
    /// its `content-length` and `transfer-encoding` are the caller's, so they may disagree with the body.
    pub fn h2_probe(&self, headers: &[(&str, &str)], body: &[u8]) -> bosun_http::h2::H2Request {
        let mut r = bosun_http::h2::H2Request::new(
            "POST",
            "https",
            &self.authority,
            if self.path.is_empty() { "/" } else { &self.path },
            headers,
        );
        r.body = body.to_vec();
        r
    }

    /// `:port` as written in the target's authority, or nothing when it had no port.
    pub fn port_suffix(&self) -> String {
        match self.authority.rsplit_once(':') {
            Some((_, p)) if !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) => format!(":{p}"),
            _ => String::new(),
        }
    }

    /// The request unchanged, but with `host` as the `Host` header (the connection still goes to the target's own
    /// address) and `extra` headers added right after it.
    pub fn bytes_with(&self, host: Option<&str>, extra: &[(&str, &str)]) -> Vec<u8> {
        let b = self.bytes(None);
        let text_end = b
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .map_or(b.len(), |p| p + 2);
        let head = String::from_utf8_lossy(&b[..text_end]).into_owned();
        let mut out = String::new();
        for (i, line) in head.split("\r\n").filter(|l| !l.is_empty()).enumerate() {
            if i == 1 {
                out.push_str(&format!("Host: {}\r\n", host.unwrap_or(&self.authority)));
                for (k, v) in extra {
                    if clean_header(k, v) {
                        out.push_str(&format!("{k}: {v}\r\n"));
                    }
                }
            } else {
                out.push_str(line);
                out.push_str("\r\n");
            }
        }
        let mut res = out.into_bytes();
        res.extend_from_slice(&b[text_end..]);
        res
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn post(body: &str, headers: Vec<(String, String)>) -> Req {
        let t = Target {
            method: Some("POST".into()),
            url: "http://h/p".into(),
            headers,
            body: Some(body.into()),
            content_type: None,
            fields: Default::default(),
        };
        Req::from_target(&t, &[]).unwrap()
    }

    #[test]
    fn form_fields_are_also_header_points_with_the_field_value() {
        let r = post("X-File=a.txt&q=1&host=evil&Content-Type=x", vec![]);
        let pts = r.points(Strength::Medium);
        assert!(pts.contains(&Point::Header("X-File".into())));
        assert!(pts.contains(&Point::Header("q".into())));
        // Names that frame or route the request are never sent as headers.
        assert!(!pts.contains(&Point::Header("host".into())));
        assert!(!pts.contains(&Point::Header("Content-Type".into())));
        assert_eq!(r.value(&Point::Header("X-File".into())), "a.txt");
        let sent = String::from_utf8(r.bytes(Some((&Point::Header("X-File".into()), "../x")))).unwrap();
        assert!(sent.contains("X-File: ../x\r\n"), "{sent}");
        // Low strength keeps to the form values; a header the target already sends is not repeated.
        assert!(
            !r.points(Strength::Low)
                .iter()
                .any(|p| matches!(p, Point::Header(_)))
        );
        let r = post("X-File=a", vec![("x-file".into(), "own".into())]);
        assert!(
            !r.points(Strength::Medium)
                .contains(&Point::Header("X-File".into()))
        );
    }
}
