//! What the browser actually sent and got back, from the DevTools `Network` events, so a crawl can store the
//! requests as flows (status, headers and, for text, the body) instead of only listing pages.
//!
//! Everything in an event came from the target, so every string and list is capped and any shape is tolerated.

use std::collections::HashMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Most exchanges kept for one page load.
pub const MAX_OBSERVED: usize = 2_000;
const MAX_HEADERS: usize = 100;
const MAX_STR: usize = 4_096;
/// Largest body kept for one exchange.
pub const MAX_BODY: usize = 256 * 1024;
/// Most body bytes kept for one page load, over all exchanges.
pub const MAX_BODIES: usize = 8 * 1024 * 1024;

/// One request the browser made and was allowed to make, with what came back.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct Observed {
    pub method: String,
    pub url: String,
    /// The browser's resource type: `Document`, `Script`, `XHR`, `Fetch`, `Image` ...
    pub resource: String,
    pub request_headers: Vec<(String, String)>,
    pub post_data: Option<String>,
    /// `None` when no response arrived.
    pub status: Option<u16>,
    pub status_text: String,
    pub response_headers: Vec<(String, String)>,
    pub mime: String,
    /// Bytes on the wire, as the browser counted them.
    pub bytes: u64,
    /// The decoded body, for text types, up to [`MAX_BODY`].
    pub body: Vec<u8>,
    pub body_truncated: bool,
    pub error: Option<String>,
    pub started_ms: i64,
    pub duration_ms: u64,
    /// The browser's id of the connection the response came on, when it said (client-side desync compares them).
    #[serde(default)]
    pub connection_id: Option<u64>,
    /// The response came on a connection an earlier request had used.
    #[serde(default)]
    pub connection_reused: bool,
    /// The order the browser started the requests in, from 1 within one page load.
    #[serde(default)]
    pub seq: u64,
    /// For a script: the routes a single-page app's router lists in it (`path: 'login'`), read from the whole body,
    /// which is longer than what is kept. At most [`MAX_ROUTES`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub routes: Vec<String>,
    /// For a script: addresses with a query it names in a string (`./redirect?to=...`, `/rest/products/search?q=`),
    /// read from the whole body. At most [`MAX_ROUTES`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub urls: Vec<String>,
}

/// Most routes taken from one script.
pub const MAX_ROUTES: usize = 200;

/// The routes a script's router lists: `path: 'name'` (any quote or backtick) followed by what a route has next (a
/// component, a lazy load, a redirect or children). Routes with a parameter (`:id`) or a wildcard are left out, and
/// so are names that are not plain path pieces. In order, without repeats.
pub fn script_routes(js: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut rest = js;
    while let Some(i) = rest.find("path:") {
        rest = &rest[i + 5..];
        let t = rest.trim_start();
        let Some(q) = t.chars().next().filter(|c| matches!(c, '"' | '\'' | '`')) else {
            continue;
        };
        let t = &t[1..];
        let Some(end) = t.find(q).filter(|e| *e <= 60) else {
            continue;
        };
        let name = &t[..end];
        let after = t[end + 1..].trim_start();
        let next = after.strip_prefix(',').map(str::trim_start).unwrap_or("");
        let route_like = [
            "component",
            "loadComponent",
            "loadChildren",
            "redirectTo",
            "children",
            "canActivate",
        ]
        .iter()
        .any(|k| next.starts_with(k));
        let plain = !name.is_empty()
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'_' | b'-' | b'.'))
            && !name.starts_with('/')
            && !name.contains("..");
        if route_like && plain && !out.iter().any(|x| x == name) {
            out.push(name.to_string());
            if out.len() >= MAX_ROUTES {
                break;
            }
        }
    }
    out
}

/// The addresses with a query that a script holds as plain strings: `"./redirect?to=https://x.test"`,
/// `` `/rest/products/search?q=` ``. Only strings that start with `/` or `./` and have a `name=` after the `?` count,
/// and not template strings with a `${}` hole or text with spaces or markup. In order, without repeats.
pub fn script_urls(js: &str) -> Vec<String> {
    let b = js.as_bytes();
    let mut out: Vec<String> = Vec::new();
    let mut i = 0;
    while i + 2 < b.len() && out.len() < MAX_ROUTES {
        let q = b[i];
        let starts = matches!(q, b'"' | b'\'' | b'`')
            && (b[i + 1] == b'/' && b[i + 2] != b'/' || b[i + 1] == b'.' && b[i + 2] == b'/');
        if !starts {
            i += 1;
            continue;
        }
        let rest = &b[i + 1..];
        let end = rest.iter().take(400).position(|c| *c == q);
        let Some(end) = end else {
            i += 1;
            continue;
        };
        let lit = &rest[..end];
        let ok = lit.iter().all(|c| {
            c.is_ascii_graphic() && !matches!(c, b'<' | b'>' | b'{' | b'}' | b'\\' | b'"' | b'\'' | b'`')
        }) && lit
            .iter()
            .position(|c| *c == b'?')
            .is_some_and(|m| m > 1 && lit[m + 1..].contains(&b'='));
        if ok {
            let u = String::from_utf8_lossy(lit).into_owned();
            if !out.contains(&u) {
                out.push(u);
            }
        }
        i += 1 + end;
    }
    out
}

impl Observed {
    /// Whether the body of a response of this type is worth keeping (text a person or a check would read).
    pub fn wants_body(&self) -> bool {
        let m = self.mime.to_ascii_lowercase();
        self.status.is_some()
            && (m.starts_with("text/")
                || m.contains("json")
                || m.contains("xml")
                || m.contains("javascript")
                || m.contains("html")
                || m.contains("x-www-form-urlencoded"))
    }
}

fn cap(v: Option<&Value>) -> String {
    v.and_then(Value::as_str)
        .unwrap_or("")
        .chars()
        .take(MAX_STR)
        .collect()
}

/// A DevTools header object (`{"Name": "value"}`) as a list. Values may be numbers or multi-line strings.
fn headers(v: Option<&Value>) -> Vec<(String, String)> {
    let Some(o) = v.and_then(Value::as_object) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for (k, v) in o.iter().take(MAX_HEADERS) {
        let text: String = match v {
            Value::String(s) => s.chars().take(MAX_STR).collect(),
            Value::Number(n) => n.to_string(),
            _ => continue,
        };
        // A header value with a newline is several headers in DevTools' flattened form.
        for line in text.split('\n') {
            // Names and values go back into a raw message: nothing that could end a line or the head.
            let line: String = line.chars().filter(|c| *c != '\r' && *c != '\0').collect();
            let name: String = k
                .chars()
                .filter(|c| c.is_ascii_graphic() && *c != ':')
                .take(256)
                .collect();
            if !name.is_empty() {
                out.push((name, line));
            }
        }
    }
    out
}

struct Live {
    o: Observed,
    /// The browser's monotonic clock at the request, in seconds.
    t0: f64,
}

/// Collects `Network.*` events for one page load.
#[derive(Default)]
pub struct Recorder {
    live: HashMap<String, Live>,
    done: Vec<Observed>,
    dropped: bool,
    started: u64,
    /// Ids of finished exchanges, in the order of `done`, whose body should be fetched.
    bodies: Vec<(String, usize)>,
}

impl Recorder {
    pub fn clear(&mut self) {
        *self = Self::default();
    }

    /// Whether anything was dropped for the caps.
    pub fn overflowed(&self) -> bool {
        self.dropped
    }

    /// Requests started so far: [`Observed::seq`] of any later one is higher.
    pub fn started(&self) -> u64 {
        self.started
    }

    /// Feed one event. Unknown events and odd shapes are ignored.
    pub fn event(&mut self, method: &str, p: &Value) {
        let id = cap(p.get("requestId"));
        if id.is_empty() {
            return;
        }
        match method {
            "Network.requestWillBeSent" => {
                // A redirect reuses the request id: the earlier hop ends with the redirect response.
                if let Some(r) = p.get("redirectResponse") {
                    self.response(&id, r);
                    self.finish(&id, p.get("timestamp").and_then(Value::as_f64), None);
                }
                let req = p.get("request");
                let url = cap(req.and_then(|r| r.get("url")));
                if !(url.starts_with("http://") || url.starts_with("https://")) {
                    return;
                }
                self.started += 1;
                let seq = self.started;
                let wall = p.get("wallTime").and_then(Value::as_f64).unwrap_or(0.0);
                self.live.insert(
                    id,
                    Live {
                        o: Observed {
                            method: cap(req.and_then(|r| r.get("method"))).to_ascii_uppercase(),
                            url,
                            resource: cap(p.get("type")),
                            request_headers: headers(req.and_then(|r| r.get("headers"))),
                            post_data: req
                                .and_then(|r| r.get("postData"))
                                .and_then(Value::as_str)
                                .map(|s| s.chars().take(MAX_STR).collect()),
                            started_ms: (wall * 1000.0) as i64,
                            seq,
                            ..Observed::default()
                        },
                        t0: p.get("timestamp").and_then(Value::as_f64).unwrap_or(0.0),
                    },
                );
            }
            "Network.responseReceived" => {
                if let Some(r) = p.get("response") {
                    self.response(&id, r);
                }
            }
            "Network.loadingFinished" => {
                let bytes = p
                    .get("encodedDataLength")
                    .and_then(Value::as_f64)
                    .unwrap_or(0.0)
                    .max(0.0) as u64;
                self.finish(&id, p.get("timestamp").and_then(Value::as_f64), Some(bytes));
            }
            "Network.loadingFailed" => {
                let why = cap(p.get("errorText"));
                // Requests the policy refused were never sent: they are listed as blocked, not as exchanges.
                if why.contains("BLOCKED_BY_CLIENT") || p.get("blockedReason").is_some() {
                    self.live.remove(&id);
                    return;
                }
                if let Some(l) = self.live.get_mut(&id) {
                    l.o.error = Some(if why.is_empty() { "failed".into() } else { why });
                }
                self.finish(&id, p.get("timestamp").and_then(Value::as_f64), None);
            }
            _ => {}
        }
    }

    fn response(&mut self, id: &str, r: &Value) {
        let Some(l) = self.live.get_mut(id) else { return };
        l.o.status = r
            .get("status")
            .and_then(Value::as_u64)
            .and_then(|s| u16::try_from(s).ok());
        l.o.status_text = cap(r.get("statusText"));
        l.o.mime = cap(r.get("mimeType"));
        l.o.response_headers = headers(r.get("headers"));
        l.o.connection_id = r
            .get("connectionId")
            .and_then(Value::as_f64)
            .filter(|n| *n >= 0.0 && n.fract() == 0.0)
            .map(|n| n as u64);
        l.o.connection_reused = r
            .get("connectionReused")
            .and_then(Value::as_bool)
            .unwrap_or(false);
    }

    fn finish(&mut self, id: &str, at: Option<f64>, bytes: Option<u64>) {
        let Some(mut l) = self.live.remove(id) else { return };
        if self.done.len() >= MAX_OBSERVED {
            self.dropped = true;
            return;
        }
        if let Some(b) = bytes {
            l.o.bytes = b;
        }
        if let Some(t) = at {
            l.o.duration_ms = ((t - l.t0).max(0.0) * 1000.0) as u64;
        }
        if l.o.wants_body() && bytes.is_some() {
            self.bodies.push((id.to_string(), self.done.len()));
        }
        self.done.push(l.o);
    }

    /// Exchanges whose body should be asked for: `(request id, index)`. Taken once.
    pub fn wanted_bodies(&mut self) -> Vec<(String, usize)> {
        std::mem::take(&mut self.bodies)
    }

    /// Store a body the browser returned for exchange `index`.
    pub fn set_body(&mut self, index: usize, body: Vec<u8>) {
        if let Some(o) = self.done.get_mut(index) {
            o.body_truncated = body.len() > MAX_BODY;
            if o.mime.to_ascii_lowercase().contains("javascript") {
                let text = String::from_utf8_lossy(&body);
                o.routes = script_routes(&text);
                o.urls = script_urls(&text);
            }
            o.body = body.into_iter().take(MAX_BODY).collect();
        }
    }

    /// What was seen, in the order the exchanges finished. Exchanges still open (no `loadingFinished` before the
    /// page was read) are included without a body.
    pub fn take(&mut self) -> Vec<Observed> {
        let mut out = std::mem::take(&mut self.done);
        let mut open: Vec<Live> = self.live.drain().map(|(_, l)| l).collect();
        open.sort_by(|a, b| a.t0.total_cmp(&b.t0));
        for l in open {
            if out.len() >= MAX_OBSERVED {
                break;
            }
            out.push(l.o);
        }
        self.bodies.clear();
        out
    }
}

/// A raw request as the proxy stores it: request line, `Host`, the headers the browser sent, and the body.
pub fn raw_request(o: &Observed, host: &str, target: &str) -> Vec<u8> {
    let mut out = format!("{} {target} HTTP/1.1\r\n", clean_token(&o.method, "GET")).into_bytes();
    let mut has_host = false;
    for (k, v) in &o.request_headers {
        // HTTP/2 pseudo headers have no place in an HTTP/1.1 head.
        if k.starts_with(':') {
            continue;
        }
        has_host |= k.eq_ignore_ascii_case("host");
        out.extend_from_slice(format!("{k}: {v}\r\n").as_bytes());
    }
    if !has_host {
        out.extend_from_slice(format!("Host: {host}\r\n").as_bytes());
    }
    out.extend_from_slice(b"\r\n");
    if let Some(b) = &o.post_data {
        out.extend_from_slice(b.as_bytes());
    }
    out
}

/// A raw response for what the browser got. The body is the decoded text, so the framing headers describing the
/// encoding on the wire are replaced by the length of what is stored.
pub fn raw_response(o: &Observed) -> Option<Vec<u8>> {
    let status = o.status?;
    let reason = if o.status_text.is_empty() {
        String::new()
    } else {
        format!(" {}", o.status_text.replace(['\r', '\n'], " "))
    };
    let mut out = format!("HTTP/1.1 {status}{reason}\r\n").into_bytes();
    for (k, v) in &o.response_headers {
        if k.starts_with(':')
            || ["content-encoding", "transfer-encoding", "content-length"]
                .iter()
                .any(|h| k.eq_ignore_ascii_case(h))
        {
            continue;
        }
        out.extend_from_slice(format!("{k}: {v}\r\n").as_bytes());
    }
    out.extend_from_slice(format!("Content-Length: {}\r\n\r\n", o.body.len()).as_bytes());
    out.extend_from_slice(&o.body);
    Some(out)
}

fn clean_token(s: &str, default: &str) -> String {
    let t: String = s.chars().filter(|c| c.is_ascii_alphabetic()).take(16).collect();
    if t.is_empty() { default.to_string() } else { t }
}

#[cfg(test)]
mod tests {
    #[test]
    fn routes_are_read_from_a_router_table_and_nothing_else() {
        let js = "{path:`wallet`,component:Ef},{path:`login`,component:ig},{path:\"a/b\",loadChildren:()=>x},\
                  {path:'item/:id',component:Y},{path:'**',redirectTo:'x'},{path:`login`,component:ig},\
                  {path:'',redirectTo:'home'},{path: 'about-us', component: A},var o={path:'/etc/passwd',component:1},\
                  {path:'not a route'},{path:'plain',other:1}";
        assert_eq!(super::script_routes(js), ["wallet", "login", "a/b", "about-us"]);
        // A huge table is cut.
        let big: String = (0..500)
            .map(|i| format!("{{path:'p{i}',component:C}},"))
            .collect();
        assert_eq!(super::script_routes(&big).len(), super::MAX_ROUTES);
    }
    #[test]
    fn addresses_with_a_query_are_read_from_strings_and_nothing_else() {
        let js = "a=`./redirect?to=https://x.test/y`,b='/rest/products/search?q=',c=\"/plain\",d=`/a?b=${x}`,\
                  e='//cdn.test/x?a=1',f='/has space?a=1',g=`./redirect?to=https://x.test/y`,h='/a?b';";
        assert_eq!(
            super::script_urls(js),
            ["./redirect?to=https://x.test/y", "/rest/products/search?q="]
        );
    }
    use proptest::prelude::*;
    use serde_json::json;

    use super::*;

    fn sent(r: &mut Recorder, id: &str, url: &str, ts: f64) {
        r.event(
            "Network.requestWillBeSent",
            &json!({"requestId": id, "timestamp": ts, "wallTime": 1700000000.5, "type": "XHR",
                    "request": {"url": url, "method": "post", "headers": {"X-A": "1", "Cookie": "a=b\nc=d"}, "postData": "k=v"}}),
        );
    }

    #[test]
    fn a_request_response_and_size_become_one_exchange() {
        let mut r = Recorder::default();
        sent(&mut r, "1", "http://a.test/api?x=1", 10.0);
        r.event(
            "Network.responseReceived",
            &json!({"requestId": "1", "response": {"status": 201, "statusText": "Created", "mimeType": "application/json",
                    "headers": {"Content-Type": "application/json", "Content-Length": 5},
                    "connectionId": 77, "connectionReused": true}}),
        );
        r.event(
            "Network.loadingFinished",
            &json!({"requestId": "1", "timestamp": 10.25, "encodedDataLength": 321}),
        );
        assert_eq!(r.wanted_bodies(), vec![("1".to_string(), 0)]);
        r.set_body(0, b"{\"a\":1}".to_vec());
        let o = r.take();
        assert_eq!(o.len(), 1);
        let o = &o[0];
        assert_eq!((o.connection_id, o.connection_reused), (Some(77), true));
        assert_eq!(
            (o.method.as_str(), o.status, o.bytes, o.duration_ms, o.started_ms),
            ("POST", Some(201), 321, 250, 1_700_000_000_500)
        );
        // A header with a newline is two headers; numbers are kept.
        assert_eq!(
            o.request_headers,
            vec![
                ("Cookie".into(), "a=b".into()),
                ("Cookie".into(), "c=d".into()),
                ("X-A".into(), "1".into())
            ]
        );
        assert!(
            o.response_headers
                .contains(&("Content-Length".into(), "5".into()))
        );
        let raw = String::from_utf8(raw_response(o).unwrap()).unwrap();
        assert!(raw.starts_with("HTTP/1.1 201 Created\r\n"), "{raw}");
        assert!(raw.ends_with("Content-Length: 7\r\n\r\n{\"a\":1}"), "{raw}");
        let req = String::from_utf8(raw_request(o, "a.test", "/api?x=1")).unwrap();
        assert!(req.starts_with("POST /api?x=1 HTTP/1.1\r\n"), "{req}");
        assert!(
            req.contains("Host: a.test\r\n") && req.ends_with("\r\n\r\nk=v"),
            "{req}"
        );
    }

    #[test]
    fn a_redirect_is_two_exchanges_and_a_refused_request_none() {
        let mut r = Recorder::default();
        sent(&mut r, "1", "http://a.test/old", 1.0);
        r.event(
            "Network.requestWillBeSent",
            &json!({"requestId": "1", "timestamp": 1.1, "request": {"url": "http://a.test/new", "method": "GET"},
                    "redirectResponse": {"status": 302, "headers": {"Location": "/new"}}}),
        );
        sent(&mut r, "2", "http://evil.test/t.gif", 1.2);
        r.event(
            "Network.loadingFailed",
            &json!({"requestId": "2", "errorText": "net::ERR_BLOCKED_BY_CLIENT"}),
        );
        sent(&mut r, "3", "http://a.test/down", 1.3);
        r.event(
            "Network.loadingFailed",
            &json!({"requestId": "3", "errorText": "net::ERR_CONNECTION_REFUSED"}),
        );
        let o = r.take();
        let seen: Vec<_> = o.iter().map(|x| (x.url.as_str(), x.status)).collect();
        assert_eq!(
            seen,
            [
                ("http://a.test/old", Some(302)),
                ("http://a.test/down", None),
                ("http://a.test/new", None)
            ]
        );
        assert_eq!(o[1].error.as_deref(), Some("net::ERR_CONNECTION_REFUSED"));
    }

    #[test]
    fn data_urls_and_odd_events_are_ignored_and_the_list_is_capped() {
        let mut r = Recorder::default();
        r.event(
            "Network.requestWillBeSent",
            &json!({"requestId": "d", "request": {"url": "data:text/plain,hi", "method": "GET"}}),
        );
        r.event("Network.responseReceived", &json!({"requestId": "zz"}));
        r.event("Network.loadingFinished", &json!("junk"));
        for i in 0..MAX_OBSERVED + 5 {
            let id = i.to_string();
            sent(&mut r, &id, "http://a.test/x", 0.0);
            r.event("Network.loadingFinished", &json!({"requestId": id}));
        }
        assert_eq!(r.take().len(), MAX_OBSERVED);
    }

    #[test]
    fn a_header_cannot_end_the_head() {
        let o = Observed {
            method: "GE\r\nT".into(),
            request_headers: vec![("X".into(), "a".into())],
            ..Observed::default()
        };
        let raw = String::from_utf8(raw_request(&o, "h", "/")).unwrap();
        assert!(
            raw.starts_with("GET / HTTP/1.1\r\nX: a\r\nHost: h\r\n\r\n"),
            "{raw}"
        );
        let hs = headers(Some(&json!({"A\r\nB": "x\r\ny: z"})));
        assert_eq!(
            hs,
            vec![("AB".to_string(), "x".to_string()), ("AB".into(), "y: z".into())]
        );
    }

    proptest! {
        #[test]
        fn events_never_panic(m in "Network\\.[a-zA-Z]{0,20}", s in ".{0,200}") {
            let mut r = Recorder::default();
            let v: Value = serde_json::from_str(&s).unwrap_or(Value::String(s));
            r.event(&m, &v);
            r.event("Network.requestWillBeSent", &json!({"requestId": "a", "request": v}));
            r.event("Network.responseReceived", &json!({"requestId": "a", "response": v}));
            let _ = r.take();
        }
    }
}
