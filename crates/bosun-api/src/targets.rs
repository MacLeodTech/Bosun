//! Turning what Bosun has seen (a crawl, a request in the history) into the requests a scan tests.

use std::collections::{BTreeMap, HashSet};

use axum::http::StatusCode;
use axum::response::Response;
use bosun_crawl::{Page, Report};
use bosun_model::FlowSource;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::AppState;
use crate::scan::{MAX_BUILT_TARGETS, MAX_TARGETS, ScanStartBody, ScanTarget};
use crate::security::reject;
use crate::shapes::body_names;

/// One target as the start reply names it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct TargetRef {
    pub method: String,
    pub url: String,
}

/// What was built from a crawl or from history requests.
#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema)]
pub struct SourceSummary {
    pub targets: Vec<TargetRef>,
    /// What grouping look-alike pages left out; absent when nothing was grouped.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub grouped: Option<crate::shapes::Summary>,
    /// Requests left out because they are outside the scope.
    pub out_of_scope: usize,
    /// Requests left out because their host is a local or internal address and the scope rule does not allow that.
    pub private_address: usize,
    /// History requests that cannot be sent again as they were (binary body, a tunnel, unreadable).
    pub unusable: usize,
    /// The addresses counted in `out_of_scope` and `private_address`.
    pub refused: Vec<String>,
    /// Targets whose method is not `GET`, `HEAD` or `OPTIONS`.
    pub can_change_data: usize,
}

/// The most bytes of requests one scan built from a source may hold: all of it is kept in memory and in the queue.
const MAX_BUILT_BYTES: usize = 64 << 20;
const TOO_LARGE: &str = "these requests are too large to scan together (64 MiB at most): choose fewer";

fn size(t: &ScanTarget) -> usize {
    t.url.len() + t.body.as_ref().map_or(0, String::len) + t.headers.iter().map(String::len).sum::<usize>()
}

/// Where a request's targets come from, for the audit log; empty when it lists them itself.
pub(crate) fn source_label(b: &ScanStartBody) -> String {
    match (b.from_crawl, b.from_flows.len()) {
        (Some(id), _) if b.post_forms || b.test_system => format!(", from crawl {id} with POST forms"),
        (Some(id), _) => format!(", from crawl {id}"),
        (None, 0) => String::new(),
        (None, n) => format!(", from {n} history requests"),
    }
}

/// Turns `from_crawl` or `from_flows` into `targets`, so that everything after this sees an ordinary scan request.
/// `None` for a request that listed its own targets.
pub(crate) async fn resolve(st: &AppState, b: &mut ScanStartBody) -> Result<Option<SourceSummary>, Response> {
    let bad = |m: &str| reject(StatusCode::BAD_REQUEST, m);
    b.since_ms = None;
    // Only the server says what is replayed as whom.
    b.access_plan = None;
    let sources = [
        !b.targets.is_empty(),
        b.from_crawl.is_some(),
        !b.from_flows.is_empty(),
    ];
    if sources.iter().filter(|s| **s).count() != 1 {
        return Err(bad("give exactly one of targets, from_crawl and from_flows"));
    }
    if b.targets.len() > MAX_TARGETS || b.from_flows.len() > MAX_TARGETS {
        return Err(bad("give 1 to 2000 targets"));
    }
    if !b.targets.is_empty() {
        return Ok(None);
    }
    let mut summary = SourceSummary::default();
    let (built, start) = match b.from_crawl {
        Some(id) => {
            let (start, report, began) = crate::crawl::finished_report(st, id)?;
            b.since_ms = Some(began);
            if !report.pages.iter().any(|p| p.error.is_none()) {
                return Err(reject(
                    StatusCode::CONFLICT,
                    &format!("the crawl could not load any page: {}", nothing_loaded(&report)),
                ));
            }
            (from_crawl(&report, b.post_forms || b.test_system), start)
        }
        None => {
            let (p, ids) = (st.project(), b.from_flows.clone());
            let (built, unusable) = tokio::task::spawn_blocking(move || from_history(&p, &ids))
                .await
                .map_err(|_| reject(StatusCode::INTERNAL_SERVER_ERROR, "could not read the history"))?
                .ok_or_else(|| bad(TOO_LARGE))?;
            summary.unusable = unusable;
            (built, Vec::new())
        }
    };
    // A crawl that loaded pages but holds nothing to build from still tests where it began.
    let built = if built.is_empty() {
        start
            .iter()
            .map(|u| from_request("GET", u, &[], None, &[]))
            .collect()
    } else {
        built
    };
    let gate = st.inner.gate.clone();
    let (mut targets, out_of_scope, private_address, refused) =
        tokio::task::spawn_blocking(move || reachable(&gate, built))
            .await
            .map_err(|_| reject(StatusCode::INTERNAL_SERVER_ERROR, "could not check the scope"))?;
    summary.out_of_scope = out_of_scope;
    summary.private_address = private_address;
    summary.refused = refused;
    if targets.is_empty() {
        return Err(bad(if private_address > 0 {
            "every request is to a local or internal address: add allow_private to its scope rule"
        } else if out_of_scope > 0 {
            "every request is outside the scope"
        } else {
            "no request can be scanned"
        }));
    }
    if b.from_crawl.is_some() && b.group != Some(false) {
        let (kept, grouped) = crate::shapes::group(targets, b.samples_per_shape.unwrap_or(3));
        targets = kept;
        summary.grouped = Some(grouped);
    }
    if let Some(m) = too_many(targets.len()) {
        return Err(bad(&m));
    }
    if targets.iter().map(size).sum::<usize>() > MAX_BUILT_BYTES {
        return Err(bad(TOO_LARGE));
    }
    summary.targets = targets
        .iter()
        .map(|t| TargetRef {
            method: t.method.clone().unwrap_or_else(|| "GET".into()),
            url: t.url.clone(),
        })
        .collect();
    summary.can_change_data = summary
        .targets
        .iter()
        .filter(|t| !matches!(t.method.as_str(), "GET" | "HEAD" | "OPTIONS"))
        .count();
    b.targets = targets;
    b.from_crawl = None;
    b.from_flows.clear();
    Ok(Some(summary))
}

fn too_many(n: usize) -> Option<String> {
    (n > MAX_BUILT_TARGETS).then(|| {
        format!(
            "{n} requests were built: at most {MAX_BUILT_TARGETS} go in one scan. Group look-alike pages, or crawl less"
        )
    })
}

/// Why a crawl has no page to test, in words that say what to change.
fn nothing_loaded(report: &Report) -> String {
    if let Some(e) = report.pages.iter().find_map(|p| p.error.as_deref()) {
        e.to_string()
    } else if !report.robots_blocked.is_empty() {
        "robots.txt disallows it (`bosun scan --ignore-robots`, or untick Respect robots.txt)".to_string()
    } else if !report.out_of_scope.is_empty() {
        "the start address is outside the scope".to_string()
    } else {
        "it has none".to_string()
    }
}

/// The targets the gate would send, and how many it would refuse as outside the scope and as a private address. A name
/// that does not resolve is kept: the scan reports it. Each host is asked about once per path.
fn reachable(
    gate: &bosun_scope::Gate,
    built: Vec<ScanTarget>,
) -> (Vec<ScanTarget>, usize, usize, Vec<String>) {
    let (mut outside, mut private) = (0, 0);
    let mut left_out = Vec::new();
    // Whether a host and port is refused as private, so that one host is resolved once.
    let mut hosts: BTreeMap<String, bool> = BTreeMap::new();
    let scope = gate.scope();
    let kept = built
        .into_iter()
        .filter(|t| {
            let Some(u) = bosun_crawl::parse_url(&t.url) else {
                outside += 1;
                left_out.push(t.url.clone());
                return false;
            };
            let path = u.path.split('?').next().unwrap_or("");
            if !scope.contains(u.scheme, &u.host, u.port, path) {
                outside += 1;
                left_out.push(t.url.clone());
                return false;
            }
            let refused = *hosts
                .entry(format!("{}://{}:{}", u.scheme.as_str(), u.host, u.port))
                .or_insert_with(|| {
                    matches!(
                        gate.permitted(FlowSource::Scanner, u.scheme, &u.host, u.port, path),
                        Err(bosun_scope::ScopeError::PrivateAddress { .. })
                    )
                });
            if refused {
                private += 1;
                left_out.push(t.url.clone());
            }
            !refused
        })
        .collect();
    (kept, outside, private, left_out)
}

/// The chosen history requests as targets, each distinct one once, and how many could not be used. `None` when
/// together they are larger than a scan may hold.
fn from_history(project: &bosun_store::Project, ids: &[i64]) -> Option<(Vec<ScanTarget>, usize)> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    let mut unusable = 0;
    let mut bytes = 0;
    for id in ids {
        match project.get_flow(*id).ok().flatten().map(|f| from_flow(&f)) {
            Some(Ok(t)) => {
                if seen.insert((t.method.clone(), t.url.clone(), t.body.clone())) {
                    bytes += size(&t);
                    if bytes > MAX_BUILT_BYTES {
                        return None;
                    }
                    out.push(t);
                }
            }
            _ => unusable += 1,
        }
    }
    Some((out, unusable))
}

/// A request as a scan target. `Content-Type` moves to its own field with its parameters (a multipart body cannot be
/// read without its boundary); `Content-Length` is dropped, as the engine writes its own.
pub fn from_request(
    method: &str,
    url: &str,
    headers: &[(String, String)],
    body: Option<String>,
    fields: &[(String, String)],
) -> ScanTarget {
    let content_type = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
        .map(|(_, v)| v.clone());
    let headers = headers
        .iter()
        .filter(|(k, _)| !k.eq_ignore_ascii_case("content-type") && !k.eq_ignore_ascii_case("content-length"))
        .map(|(k, v)| format!("{k}: {v}"))
        .collect();
    ScanTarget {
        url: url.to_string(),
        method: Some(method.to_string()),
        headers,
        body,
        content_type,
        fields: fields.iter().cloned().collect::<BTreeMap<_, _>>(),
    }
}

/// A script, style sheet, image, font or source map: the browser loads it, but there is nothing in it to attack
/// (scripts are read for the addresses they name, which the crawler does).
pub(crate) fn is_static_file(path: &str) -> bool {
    let ext = path
        .rsplit('/')
        .next()
        .and_then(|f| f.rsplit_once('.'))
        .map_or("", |(_, e)| e);
    [
        "js", "mjs", "css", "map", "png", "jpg", "jpeg", "gif", "svg", "ico", "webp", "woff", "woff2", "ttf",
        "eot",
    ]
    .iter()
    .any(|x| ext.eq_ignore_ascii_case(x))
}

fn is_page(p: &Page) -> bool {
    let ok = p.status.is_some_and(|s| (200..400).contains(&s));
    let ct = p.content_type.as_deref().unwrap_or("").to_ascii_lowercase();
    ok && p.method == "GET"
        && (ct.is_empty()
            || ["html", "json", "xml", "text/plain"]
                .iter()
                .any(|k| ct.contains(k)))
}

/// A form's fields as a `multipart/form-data` body. A file field gets a small text file. Field names come from the
/// target's page, so what could end the part header is taken out of them.
fn multipart(fields: &[bosun_crawl::Field]) -> (String, String) {
    // Values come from the target's page too: the boundary is one that none of them holds.
    let mut boundary = "----bosunform".to_string();
    let mut n = 0;
    while fields
        .iter()
        .any(|f| f.value.contains(&boundary) || f.name.contains(&boundary))
    {
        n += 1;
        boundary = format!("----bosunform{n}");
    }
    let mut out = String::new();
    for f in fields.iter().filter(|f| !f.name.is_empty()) {
        let name = f.name.replace(['"', '\r', '\n'], "");
        out.push_str(&format!(
            "--{boundary}\r\nContent-Disposition: form-data; name=\"{name}\""
        ));
        if f.kind == "file" {
            out.push_str("; filename=\"bosun.txt\"\r\nContent-Type: text/plain\r\n\r\nbosun\r\n");
        } else {
            out.push_str(&format!("\r\n\r\n{}\r\n", f.value));
        }
    }
    out.push_str(&format!("--{boundary}--\r\n"));
    (boundary, out)
}

/// Why a request in the history cannot be scanned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unusable {
    Unparseable,
    /// The body is not text: sending it altered would test a different request.
    BinaryBody,
    /// A tunnel or a protocol upgrade.
    NotHttp,
}

/// Headers that belong to one connection or that the engine writes itself.
const DROPPED: &[&str] = &[
    "host",
    "content-length",
    "connection",
    "proxy-connection",
    "transfer-encoding",
    "accept-encoding",
];

/// A recorded request as a scan target, credentials included. The bytes are untrusted: anything that cannot be sent
/// again as it was is refused, not repaired.
pub fn from_flow(flow: &bosun_model::FlowDetail) -> Result<ScanTarget, Unusable> {
    let s = &flow.summary;
    let error = s.error.as_deref().unwrap_or("");
    let bodiless = ["GET", "HEAD", "OPTIONS"].contains(&s.method.as_str());
    if error.contains(bosun_model::REQUEST_CUT)
        || (error.contains(bosun_model::BODIES_NOT_RECORDED) && !bodiless)
    {
        return Err(Unusable::Unparseable);
    }
    // The proxy records a body as it read it: chunk framing is already gone, the header that announced it is not.
    let decoded = s.source == FlowSource::Proxy;
    from_request_bytes(s.scheme.as_str(), &s.host, s.port, &flow.request, decoded)
}

fn from_request_bytes(
    scheme: &str,
    host: &str,
    port: u16,
    raw: &[u8],
    decoded: bool,
) -> Result<ScanTarget, Unusable> {
    let end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or(Unusable::Unparseable)?;
    let head = std::str::from_utf8(&raw[..end]).map_err(|_| Unusable::Unparseable)?;
    let mut lines = head.split("\r\n");
    let mut first = lines.next().unwrap_or("").split(' ');
    let (method, target) = match (first.next(), first.next(), first.next(), first.next()) {
        (Some(m), Some(t), Some(v), None) if !m.is_empty() && v.starts_with("HTTP/") => (m, t),
        _ => return Err(Unusable::Unparseable),
    };
    if method.eq_ignore_ascii_case("CONNECT") {
        return Err(Unusable::NotHttp);
    }
    let mut headers = Vec::new();
    let mut chunked = false;
    let mut length = None;
    for line in lines {
        let (k, v) = line.split_once(':').ok_or(Unusable::Unparseable)?;
        let v = v.trim();
        if k.is_empty() || k.contains(char::is_whitespace) {
            return Err(Unusable::Unparseable);
        }
        if k.eq_ignore_ascii_case("upgrade") {
            return Err(Unusable::NotHttp);
        }
        if k.eq_ignore_ascii_case("content-length") {
            length = Some(v.parse::<usize>().ok());
        }
        if k.eq_ignore_ascii_case("transfer-encoding") {
            chunked = v.to_ascii_lowercase().contains("chunked");
        }
        if !DROPPED.iter().any(|d| k.eq_ignore_ascii_case(d)) {
            headers.push((k.to_string(), v.to_string()));
        }
    }
    // The history keeps only the start of a very large body: a request that announces more than it holds is refused.
    let mut body = raw[end + 4..].to_vec();
    if chunked {
        if complete_chunked(&body) {
            body = bosun_crawl::dechunk(&body).ok_or(Unusable::Unparseable)?;
        } else if !decoded {
            return Err(Unusable::Unparseable);
        }
    } else if length.is_some_and(|n| n != Some(body.len())) {
        return Err(Unusable::Unparseable);
    }
    let body = if body.is_empty() {
        None
    } else {
        Some(String::from_utf8(body).map_err(|_| Unusable::BinaryBody)?)
    };
    // A request sent to a proxy names the whole URL; only its path and query are used, on the flow's own host.
    let path = match target.split_once("://") {
        Some((_, rest)) if !target.starts_with('/') => rest.find('/').map_or("/", |i| &rest[i..]),
        _ => target,
    };
    if !path.starts_with('/') {
        return Err(Unusable::Unparseable);
    }
    let authority = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    let out = from_request(
        method,
        &format!("{scheme}://{authority}{path}"),
        &headers,
        body,
        &[],
    );
    // One request the engine cannot take would refuse the whole scan, so it is left out here.
    let t = out.to_target().map_err(|_| Unusable::Unparseable)?;
    bosun_active::Req::from_target(&t, &[]).map_err(|_| Unusable::Unparseable)?;
    Ok(out)
}

/// Whether a chunked body reaches its last chunk with every chunk whole.
fn complete_chunked(mut b: &[u8]) -> bool {
    loop {
        let Some(eol) = b.windows(2).position(|w| w == b"\r\n") else {
            return false;
        };
        let size = std::str::from_utf8(&b[..eol])
            .ok()
            .and_then(|l| l.split(';').next())
            .and_then(|n| usize::from_str_radix(n.trim(), 16).ok());
        b = &b[eol + 2..];
        match size {
            Some(0) => return true,
            Some(n) => match n.checked_add(2).and_then(|end| b.get(end..)) {
                Some(rest) => b = rest,
                None => return false,
            },
            None => return false,
        }
    }
}

/// For the `flow_target` fuzz target: whatever a recorded request holds, building a target from it must not panic.
#[doc(hidden)]
pub fn fuzz_from_request_bytes(raw: &[u8]) {
    for decoded in [false, true] {
        let _ = from_request_bytes("http", "a.test", 80, raw, decoded);
    }
}

#[derive(Default)]
struct Found {
    out: Vec<ScanTarget>,
    seen: HashSet<String>,
}

impl Found {
    /// Keeps the first target of each method, address, set of query names and set of body field names.
    fn add(&mut self, target: ScanTarget, mut fields: Vec<String>) {
        let Ok(u) = url::Url::parse(&target.url) else {
            return;
        };
        if is_static_file(u.path()) {
            return;
        }
        let mut query: Vec<String> = u.query_pairs().map(|(k, _)| k.into_owned()).collect();
        query.sort();
        fields.sort();
        fields.dedup();
        // A single-page app's route with parameters is a page of its own, though the server sees one address.
        let route = bosun_browser::domxss::hash_query_names(&target.url);
        let route = match bosun_browser::domxss::hash_route(&target.url) {
            Some((path, _)) if !route.is_empty() => {
                let mut names = route;
                names.sort();
                format!("#{path}?{}", names.join("&"))
            }
            _ => String::new(),
        };
        let key = format!(
            "{} {}://{}:{}{}?{} [{}] {route}",
            target.method.as_deref().unwrap_or("GET"),
            u.scheme(),
            u.host_str().unwrap_or(""),
            u.port_or_known_default().unwrap_or(0),
            u.path(),
            query.join("&"),
            fields.join("&"),
        );
        if self.seen.insert(key) {
            self.out.push(target);
        }
    }
}

/// What to scan after a crawl: its pages, the requests its scripts made, and its forms filled with their default
/// values. Requests with a body, forms and script calls alike, only when `post_forms` allows sending them.
pub(crate) fn from_crawl(report: &Report, post_forms: bool) -> Vec<ScanTarget> {
    let mut found = Found::default();
    for p in report.pages.iter().filter(|p| is_page(p)) {
        found.add(from_request("GET", &p.url, &[], None, &[]), Vec::new());
    }
    for c in &report.calls {
        match c.method.as_str() {
            "GET" => found.add(from_request("GET", &c.url, &[], None, &[]), Vec::new()),
            m @ ("POST" | "PUT" | "PATCH") if post_forms => {
                let headers: Vec<(String, String)> = c
                    .content_type
                    .iter()
                    .map(|t| ("Content-Type".to_string(), t.clone()))
                    .collect();
                let t = from_request(m, &c.url, &headers, c.body.clone(), &[]);
                let names = body_names(&t);
                found.add(t, names);
            }
            _ => {}
        }
    }
    for f in &report.forms {
        let method = f.method.to_ascii_uppercase();
        // As a browser sends it: with the one button that was pressed (the first, as Enter presses), never with all.
        let mut pressed = false;
        let mut sent: Vec<bosun_crawl::Field> = f
            .fields
            .iter()
            .filter(|x| {
                !x.name.is_empty()
                    && match x.kind.as_str() {
                        "button" | "reset" => false,
                        "submit" | "image" => !std::mem::replace(&mut pressed, true),
                        _ => true,
                    }
            })
            .cloned()
            .collect();
        bosun_crawl::keep_passwords_apart(&mut sent);
        let fields: Vec<&bosun_crawl::Field> = sent.iter().collect();
        let pairs: Vec<(&str, &str)> = fields
            .iter()
            .map(|x| (x.name.as_str(), x.value.as_str()))
            .collect();
        let kinds: Vec<(String, String)> = fields.iter().map(|x| (x.name.clone(), x.kind.clone())).collect();
        let mut headers = Vec::new();
        // As a browser would say it: the scanner visits this page again before posting the form.
        if !f.page.is_empty() {
            headers.push(("Referer".to_string(), f.page.clone()));
        }
        // Cookies the form's page says it uses: sent with a placeholder value, which makes each an insertion point.
        if !f.cookies.is_empty() {
            let jar: Vec<String> = f.cookies.iter().map(|n| format!("{n}=test")).collect();
            headers.push(("Cookie".to_string(), jar.join("; ")));
        }
        if method == "GET" {
            let Ok(mut u) = url::Url::parse(&f.action) else {
                continue;
            };
            u.set_query(None);
            u.query_pairs_mut().extend_pairs(pairs.iter().copied());
            found.add(
                from_request("GET", u.as_str(), &headers, None, &kinds),
                Vec::new(),
            );
        } else if method == "POST" && post_forms {
            let (content_type, body) = if f.enctype.contains("multipart") {
                let (boundary, body) = multipart(&sent);
                (format!("multipart/form-data; boundary={boundary}"), body)
            } else {
                let body = url::form_urlencoded::Serializer::new(String::new())
                    .extend_pairs(pairs.iter().copied())
                    .finish();
                ("application/x-www-form-urlencoded".to_string(), body)
            };
            headers.insert(0, ("Content-Type".to_string(), content_type));
            let names = fields.iter().map(|x| x.name.clone()).collect();
            found.add(
                from_request("POST", &f.action, &headers, Some(body), &kinds),
                names,
            );
        }
    }
    found.out
}

#[cfg(test)]
mod tests {
    use super::*;
    use bosun_crawl::{Call, Field, FormFound, Page, Report};
    use serde_json::json;

    fn parse<T: serde::de::DeserializeOwned>(v: serde_json::Value) -> T {
        serde_json::from_value(v).unwrap()
    }
    fn page(url: &str, content_type: &str) -> Page {
        parse(
            json!({"url": url, "method": "GET", "depth": 0, "bytes": 0, "status": 200, "content_type": content_type}),
        )
    }
    fn call(method: &str, url: &str, content_type: Option<&str>, body: Option<&str>) -> Call {
        parse(
            json!({"page": "http://x/", "method": method, "url": url, "content_type": content_type, "body": body}),
        )
    }
    fn field(name: &str, value: &str, kind: &str) -> Field {
        parse(json!({"name": name, "value": value, "kind": kind, "submitted": true}))
    }
    fn form(method: &str, action: &str, enctype: &str, fields: Vec<Field>, cookies: &[&str]) -> FormFound {
        parse(
            json!({"page": action, "action": action, "method": method, "enctype": enctype,
                     "fields": fields, "cookies": cookies}),
        )
    }
    fn forms(forms: Vec<FormFound>) -> Report {
        Report {
            forms,
            ..Default::default()
        }
    }

    #[test]
    fn hash_routes_with_parameters_are_targets_of_their_own() {
        let routes = [
            "/",
            "/#/search?q=1",
            "/#/find?q=1",
            "/#/track?id=1",
            "/#/user?n=1",
            "/#/about",
            "/#top",
        ];
        let r = Report {
            pages: routes
                .iter()
                .map(|p| page(&format!("http://x{p}"), "text/html"))
                .collect(),
            ..Default::default()
        };
        let found = from_crawl(&r, false);
        let urls: Vec<&str> = found.iter().map(|t| t.url.as_str()).collect();
        assert_eq!(
            urls,
            [
                "http://x/",
                "http://x/#/search?q=1",
                "http://x/#/find?q=1",
                "http://x/#/track?id=1",
                "http://x/#/user?n=1",
            ]
        );
        // Nor does grouping by shape take them for samples of one page.
        assert_eq!(crate::shapes::group(found, 3).0.len(), 5);
    }

    #[test]
    fn routes_that_differ_by_an_id_are_samples_of_one_page() {
        let r = Report {
            pages: (1..=10)
                .map(|n| page(&format!("http://x/#/product/{n}?ref=a"), "text/html"))
                .collect(),
            ..Default::default()
        };
        assert_eq!(crate::shapes::group(from_crawl(&r, false), 3).0.len(), 3);
    }

    #[test]
    fn requests_a_page_script_made_become_targets() {
        let r = Report {
            calls: vec![
                call("GET", "http://x/rest/products/search?q=", None, None),
                call(
                    "POST",
                    "http://x/rest/user/login",
                    Some("application/json"),
                    Some(r#"{"email":"a"}"#),
                ),
                call("DELETE", "http://x/api/x/1", None, None),
            ],
            ..Default::default()
        };
        let get_only = from_crawl(&r, false);
        assert_eq!(get_only.len(), 1);
        assert_eq!(get_only[0].url, "http://x/rest/products/search?q=");
        let all = from_crawl(&r, true);
        assert_eq!(all.len(), 2);
        assert_eq!(all[1].method.as_deref(), Some("POST"));
        assert_eq!(all[1].content_type.as_deref(), Some("application/json"));
    }

    #[test]
    fn a_forms_target_says_which_page_the_form_was_on() {
        let mut f = form("POST", "http://x/pay", "", vec![field("q", "1", "text")], &[]);
        f.page = "http://x/basket".into();
        let t = from_crawl(&forms(vec![f]), true);
        assert_eq!(
            t[0].headers.first().map(String::as_str),
            Some("Referer: http://x/basket")
        );
    }

    #[test]
    fn static_files_are_not_targets_but_pages_and_endpoints_are() {
        for p in [
            "/js/app.js",
            "/a/b.CSS",
            "/x/logo.png",
            "/m.js.map",
            "/f/font.woff2",
        ] {
            assert!(is_static_file(p), "{p}");
        }
        for p in [
            "/",
            "/page.html",
            "/rest/products/search",
            "/v1.2/users",
            "/a.b/c",
            "/lesson/x.lesson",
        ] {
            assert!(!is_static_file(p), "{p}");
        }
    }

    #[test]
    fn a_crawl_with_static_files_and_many_products_yields_few_targets() {
        let mut pages: Vec<Page> = (1..=50)
            .map(|n| page(&format!("http://x/product/{n}?ref=a"), "text/html"))
            .collect();
        pages.push(page("http://x/app.js", "text/plain"));
        pages.push(page("http://x/logo.png", "image/png"));
        let r = Report {
            pages,
            ..Default::default()
        };
        let (kept, s) = crate::shapes::group(from_crawl(&r, false), 3);
        assert_eq!((s.seen, s.kept), (50, 3));
        assert_eq!(kept.len(), 3);
    }

    #[test]
    fn a_forms_field_types_go_with_its_target() {
        let t = from_crawl(
            &forms(vec![form(
                "GET",
                "http://x/q",
                "",
                vec![field("q", "boat", "text"), field("go", "Go", "submit")],
                &[],
            )]),
            false,
        );
        assert_eq!(t.len(), 1);
        assert_eq!(t[0].url, "http://x/q?q=boat&go=Go");
        assert_eq!(t[0].fields.get("q").map(String::as_str), Some("text"));
        assert_eq!(t[0].fields.get("go").map(String::as_str), Some("submit"));
    }

    /// Both boxes of a change-password form filled alike would change the signed-in user's password.
    #[test]
    fn a_change_password_form_is_never_filled_with_two_matching_passwords() {
        let password = |n| field(n, "", "password");
        let t = from_crawl(
            &forms(vec![
                form(
                    "GET",
                    "http://x/change",
                    "",
                    vec![password("new"), password("conf")],
                    &[],
                ),
                // A sign-up needs them to match.
                form(
                    "GET",
                    "http://x/join",
                    "",
                    vec![field("user", "", "text"), password("pw"), password("again")],
                    &[],
                ),
            ]),
            false,
        );
        assert_eq!(t[0].url, "http://x/change?new=bosun-1&conf=bosun-2");
        assert_eq!(t[1].url, "http://x/join?user=&pw=&again=");
    }

    /// A browser sends the one button that was pressed. Sending them all presses "Clear" with every "Sign".
    #[test]
    fn a_form_is_sent_with_its_first_button_only() {
        let fields = || {
            vec![
                field("msg", "hi", "textarea"),
                field("sign", "Sign", "submit"),
                field("clear", "Clear", "submit"),
                field("undo", "Undo", "reset"),
                field("help", "Help", "button"),
            ]
        };
        for (method, enctype) in [("POST", ""), ("POST", "multipart/form-data")] {
            let t = from_crawl(
                &forms(vec![form(method, "http://x/g", enctype, fields(), &[])]),
                true,
            );
            let body = t[0].body.as_deref().unwrap_or_default();
            assert!(body.contains("sign"), "{body}");
            for unpressed in ["clear", "undo", "help"] {
                assert!(!body.contains(unpressed), "{unpressed} in {body}");
            }
        }
        let t = from_crawl(&forms(vec![form("GET", "http://x/g", "", fields(), &[])]), false);
        assert_eq!(t[0].url, "http://x/g?msg=hi&sign=Sign");
    }

    #[test]
    fn a_form_that_names_a_cookie_is_scanned_with_it() {
        let t = from_crawl(
            &forms(vec![
                form("POST", "http://x/dl", "", vec![], &["a-1", "b"]),
                form("POST", "http://x/plain", "", vec![], &[]),
            ]),
            true,
        );
        assert_eq!(t.len(), 2);
        assert!(
            t[0].headers.contains(&"Cookie: a-1=test; b=test".to_string()),
            "{:?}",
            t[0].headers
        );
        assert!(!t[1].headers.iter().any(|h| h.starts_with("Cookie:")));
    }

    fn upload() -> Report {
        forms(vec![form(
            "POST",
            "http://x/up",
            "multipart/form-data",
            vec![field("title", "hi", "text"), field("photo", "", "file")],
            &[],
        )])
    }

    #[test]
    fn a_multipart_form_becomes_a_target_only_when_posting() {
        assert!(from_crawl(&upload(), false).is_empty());
        let t = from_crawl(&upload(), true);
        assert_eq!(t.len(), 1);
        assert_eq!(t[0].method.as_deref(), Some("POST"));
        assert!(
            t[0].content_type
                .as_deref()
                .unwrap()
                .starts_with("multipart/form-data; boundary=")
        );
        let req = bosun_active::Req::from_target(&t[0].to_target().ok().unwrap(), &[]).unwrap();
        let labels: Vec<String> = req
            .points(bosun_active::Strength::Medium)
            .iter()
            .map(|p| req.label(p))
            .collect();
        assert!(labels.contains(&"multipart:title".to_string()), "{labels:?}");
        assert!(!labels.iter().any(|l| l.contains("photo")), "{labels:?}");
    }

    #[test]
    fn a_hostile_field_name_cannot_add_a_header() {
        let r = forms(vec![form(
            "POST",
            "http://x/up",
            "multipart/form-data",
            vec![field("a\"\r\nX-Evil: 1", "v", "text")],
            &[],
        )]);
        let t = from_crawl(&r, true);
        let body = t[0].body.as_deref().unwrap();
        assert!(!body.lines().any(|l| l.starts_with("X-Evil")), "{body}");
    }

    #[test]
    fn a_script_call_keeps_its_xml_content_type() {
        let r = Report {
            calls: vec![call(
                "POST",
                "http://x/api",
                Some("application/xml"),
                Some("<a>1</a>"),
            )],
            ..Default::default()
        };
        assert_eq!(
            from_crawl(&r, true)[0].content_type.as_deref(),
            Some("application/xml")
        );
    }

    #[test]
    fn two_forms_on_one_address_with_different_fields_are_both_targets() {
        let r = forms(vec![
            form(
                "POST",
                "http://s.test/index.php",
                "",
                vec![field("q", "", "text")],
                &[],
            ),
            form(
                "POST",
                "http://s.test/index.php",
                "",
                vec![field("user", "", "text")],
                &[],
            ),
        ]);
        assert_eq!(from_crawl(&r, true).len(), 2);
    }

    fn flow(request: &[u8]) -> bosun_model::FlowDetail {
        parse(
            json!({"summary": {"id": 1, "source": "proxy", "started_ms": 1, "duration_ms": 1, "scheme": "https",
            "host": "a.test", "port": 8443, "method": "POST", "path": "/x", "http_version": "HTTP/1.1",
            "status": 200, "request_len": 0, "response_len": 0, "mime": null, "in_scope": true, "edited": false,
            "error": null, "tags": [], "note": null},
            "request": base64(request), "original_request": null, "response": null, "original_response": null,
            "response_truncated": false}),
        )
    }
    fn base64(b: &[u8]) -> String {
        use base64::Engine as _;
        base64::engine::general_purpose::STANDARD.encode(b)
    }

    #[test]
    fn a_history_post_keeps_its_headers_and_body() {
        let t = from_flow(&flow(b"POST /login?n=1 HTTP/1.1\r\nHost: a.test\r\nCookie: s=1\r\nContent-Type: application/json\r\nContent-Length: 9\r\n\r\n{\"u\":\"a\"}")).unwrap();
        assert_eq!(t.url, "https://a.test:8443/login?n=1");
        assert_eq!(t.method.as_deref(), Some("POST"));
        assert_eq!(t.body.as_deref(), Some("{\"u\":\"a\"}"));
        assert_eq!(t.content_type.as_deref(), Some("application/json"));
        assert_eq!(t.headers, ["Cookie: s=1"]);
    }

    #[test]
    fn a_chunked_body_is_joined() {
        let t = from_flow(&flow(
            b"POST /x HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n3\r\na=1\r\n3\r\n&b=\r\n0\r\n\r\n",
        ))
        .unwrap();
        assert_eq!(t.body.as_deref(), Some("a=1&b="));
        assert!(t.headers.is_empty(), "{:?}", t.headers);
    }

    #[test]
    fn a_binary_body_is_unusable() {
        let mut r = b"POST /x HTTP/1.1\r\nHost: a.test\r\n\r\n".to_vec();
        r.extend_from_slice(&[0xff, 0xfe, 0x00]);
        assert_eq!(from_flow(&flow(&r)).unwrap_err(), Unusable::BinaryBody);
    }

    #[test]
    fn junk_is_unusable() {
        assert_eq!(from_flow(&flow(b"nonsense")).unwrap_err(), Unusable::Unparseable);
        assert_eq!(
            from_flow(&flow(b"GET /x HTTP/1.1\r\nbad header\r\n\r\n")).unwrap_err(),
            Unusable::Unparseable
        );
    }

    #[test]
    fn a_tunnel_or_an_upgrade_is_not_a_request_to_scan() {
        assert_eq!(
            from_flow(&flow(b"CONNECT a.test:443 HTTP/1.1\r\n\r\n")).unwrap_err(),
            Unusable::NotHttp
        );
        assert_eq!(
            from_flow(&flow(b"GET /ws HTTP/1.1\r\nUpgrade: websocket\r\n\r\n")).unwrap_err(),
            Unusable::NotHttp
        );
    }

    /// The proxy records only the start of a very large body. Sending that would test a different request.
    #[test]
    fn a_request_whose_body_was_cut_off_is_unusable() {
        let take = |raw: &[u8]| from_request_bytes("http", "a.test", 80, raw, false).map(|t| t.body);
        assert_eq!(
            take(b"POST /a HTTP/1.1\r\nContent-Length: 100\r\n\r\na=1"),
            Err(Unusable::Unparseable)
        );
        assert_eq!(
            take(b"POST /a HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n10\r\nabc"),
            Err(Unusable::Unparseable)
        );
        assert_eq!(
            take(b"POST /a HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n"),
            Err(Unusable::Unparseable)
        );
        assert_eq!(
            take(b"POST /a HTTP/1.1\r\nContent-Length: 3\r\n\r\na=1"),
            Ok(Some("a=1".into()))
        );
        assert_eq!(
            take(b"POST /a HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n3\r\na=1\r\n0\r\n\r\n"),
            Ok(Some("a=1".into()))
        );
    }

    /// A default value taken from the target's page cannot end its own part and start another.
    #[test]
    fn a_form_value_holding_the_boundary_cannot_add_a_part() {
        let evil = "x\r\n------bosunform\r\nContent-Disposition: form-data; name=\"admin\"\r\n\r\n1";
        let fields = [field("note", evil, "text"), field("up", "", "file")];
        let (boundary, body) = multipart(&fields);
        assert!(!evil.contains(&boundary), "{boundary}");
        assert_eq!(body.matches(&format!("--{boundary}\r\n")).count(), 2, "{body}");
    }

    #[test]
    fn too_many_built_requests_are_refused_with_advice() {
        assert_eq!(too_many(50_000), None);
        let m = too_many(50_001).unwrap();
        assert!(
            m.contains("50001") && m.contains("50000") && m.contains("crawl less"),
            "{m}"
        );
    }
}
