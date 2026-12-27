//! DOM-based cross-site scripting by instrumenting the page (WP-63).
//!
//! The browser loads a URL that carries a fresh canary in one source (a query parameter, the fragment or
//! `window.name`). A script injected before the page's own ([`INSTRUMENT_JS`], through
//! `Page.addScriptToEvaluateOnNewDocument`, which the page's CSP does not apply to) wraps the sinks and records
//! the ones that are handed the canary. A canary that reaches a sink is tentative; a payload that makes the page
//! set [`RAN_GLOBAL`] to the canary is proof. The page wrote the record, so [`parse_trace`] caps everything and
//! tolerates any shape (it is fuzzed).

use std::sync::Arc;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::engine::{BrowserEngine, BrowserError, RequestPolicy};
use crate::pool::Pool;

/// The global a payload sets to the canary when it runs. Read back after the load; never an `alert`.
pub const RAN_GLOBAL: &str = "__bosun_ran";

const MAX_HITS: usize = 50;
const MAX_VALUE: usize = 200;
const MAX_NAME: usize = 64;

/// Wraps the sinks and plays the sources a load cannot carry. `%CANARY%`, `%NAME%`, `%MESSAGE%` and `%REFERRER%`
/// are replaced with JSON strings (all but the first may be `null`).
/// Direct `eval` becomes indirect while wrapped, which is acceptable for a probe.
pub const INSTRUMENT_JS: &str = r#"(() => {
  const C = %CANARY%;
  const NAME = %NAME%;
  if (NAME !== null && window.name === '') window.name = NAME;
  const REFERRER = %REFERRER%;
  if (REFERRER !== null) {
    // Encoded as a browser would send it: a page that does not decode it gets nothing that runs.
    const href = new URL('https://bosun.invalid/?' + REFERRER).href;
    Object.defineProperty(Document.prototype, 'referrer', { configurable: true, get: () => href });
  }
  const MESSAGE = %MESSAGE%;
  if (MESSAGE !== null) {
    // The shapes a handler reads: the value, JSON text of it, and an object with it under any name.
    const keys = ['data', 'message', 'msg', 'html', 'url', 'text', 'content', 'value', 'type'];
    const any = new Proxy({}, {
      get: (_, k) => k === 'toString' || k === 'valueOf' || k === Symbol.toPrimitive ? () => MESSAGE
        : typeof k === 'symbol' ? undefined : MESSAGE,
    });
    const shapes = [MESSAGE, JSON.stringify(Object.fromEntries(keys.map(k => [k, MESSAGE]))), any];
    addEventListener('load', () => setTimeout(() => {
      for (const data of shapes) dispatchEvent(new MessageEvent('message', { data, origin: 'https://bosun.invalid' }));
    }, 0));
  }
  const hits = [];
  const note = (sink, v) => {
    try {
      const s = typeof v === 'string' ? v : String(v);
      const i = s.indexOf(C);
      if (i >= 0 && hits.length < 50) hits.push({ sink, value: s.slice(Math.max(0, i - 40), i + C.length + 40) });
    } catch (_) {}
  };
  const setter = (proto, prop, sink) => {
    const d = proto && Object.getOwnPropertyDescriptor(proto, prop);
    if (!d || !d.set) return;
    Object.defineProperty(proto, prop, { ...d, set(v) { note(sink, v); return d.set.call(this, v); } });
  };
  const method = (obj, name, sink, pick) => {
    const f = obj && obj[name];
    if (typeof f !== 'function') return;
    Object.defineProperty(obj, name, { configurable: true, writable: true, value: function (...a) {
      note(sink, pick(a)); return f.apply(this, a);
    } });
  };
  setter(Element.prototype, 'innerHTML', 'innerHTML');
  setter(Element.prototype, 'outerHTML', 'outerHTML');
  setter(HTMLIFrameElement.prototype, 'srcdoc', 'iframe.srcdoc');
  setter(HTMLIFrameElement.prototype, 'src', 'iframe.src');
  setter(HTMLScriptElement.prototype, 'src', 'script.src');
  setter(HTMLScriptElement.prototype, 'text', 'script.text');
  setter(HTMLAnchorElement.prototype, 'href', 'a.href');
  method(Element.prototype, 'insertAdjacentHTML', 'insertAdjacentHTML', a => a[1]);
  method(Document.prototype, 'write', 'document.write', a => a.join(''));
  method(Document.prototype, 'writeln', 'document.writeln', a => a.join(''));
  method(window, 'open', 'window.open', a => a[0]);
  method(window, 'eval', 'eval', a => a[0]);
  for (const t of ['setTimeout', 'setInterval']) {
    const f = window[t];
    if (typeof f === 'function') window[t] = function (h, ...r) { if (typeof h === 'string') note(t, h); return f.call(this, h, ...r); };
  }
  try {
    window.Function = new Proxy(Function, {
      construct(t, a, n) { note('Function', a.join(',')); return Reflect.construct(t, a, n); },
      apply(t, th, a) { note('Function', a.join(',')); return Reflect.apply(t, th, a); },
    });
  } catch (_) {}
  Object.defineProperty(window, '__bosunDom', { value: { hits }, enumerable: false });
})();"#;

/// Read back after the page has settled.
pub const READ_JS: &str = r#"(() => {
  const d = window.__bosunDom;
  const openers = Array.from(document.querySelectorAll('a[target="_blank"][rel~="opener"]'))
    .filter(a => a.origin !== location.origin).slice(0, 50).map(a => a.href);
  return JSON.stringify({ openers, hits: d && Array.isArray(d.hits) ? d.hits : [], ran: window.__bosun_ran === undefined ? null : String(window.__bosun_ran) });
})()"#;

/// The script to inject for one probe.
pub fn instrument_script(probe: &Probe, canary: &str) -> String {
    let j = |s: &str| serde_json::to_string(s).unwrap_or_else(|_| "\"\"".into());
    let opt = |s: &Option<String>| s.as_deref().map_or_else(|| "null".to_string(), j);
    // One pass over the template, so that a value holding a placeholder's name is left as it is.
    let mut out = String::new();
    for (i, part) in INSTRUMENT_JS.split('%').enumerate() {
        match (i % 2, part) {
            (1, "CANARY") => out.push_str(&j(canary)),
            (1, "NAME") => out.push_str(&opt(&probe.window_name)),
            (1, "REFERRER") => out.push_str(&opt(&probe.referrer)),
            (1, "MESSAGE") => out.push_str(&opt(&probe.message)),
            _ => out.push_str(part),
        }
    }
    out
}

/// A sink that was given the canary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SinkHit {
    pub sink: String,
    /// The value the sink got, around the canary.
    pub value: String,
}

/// What a page did with a probe.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Trace {
    pub hits: Vec<SinkHit>,
    /// The payload ran: [`RAN_GLOBAL`] holds the canary.
    pub ran: bool,
    /// Links to another origin that open a new tab and hand it this one.
    pub openers: Vec<String>,
}

fn cap(v: Option<&Value>, n: usize) -> String {
    v.and_then(Value::as_str).unwrap_or("").chars().take(n).collect()
}

/// Read what [`READ_JS`] returned. The page wrote it, so any shape is tolerated and every list and string capped.
/// `ran` is true only when the page reports the canary itself, so a page cannot claim it without knowing it.
pub fn parse_trace(text: &str, canary: &str) -> Result<Trace, BrowserError> {
    if text.len() > crate::cdp::MAX_MESSAGE {
        return Err(BrowserError::Protocol("DOM trace too large".into()));
    }
    let v: Value =
        serde_json::from_str(text).map_err(|e| BrowserError::Protocol(format!("DOM trace: {e}")))?;
    let hits = v
        .get("hits")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .take(MAX_HITS)
                .map(|h| SinkHit {
                    sink: cap(h.get("sink"), MAX_NAME),
                    value: cap(h.get("value"), MAX_VALUE),
                })
                .filter(|h| !h.sink.is_empty() && h.value.contains(canary))
                .collect()
        })
        .unwrap_or_default();
    let ran = v.get("ran").and_then(Value::as_str) == Some(canary);
    let openers = v
        .get("openers")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .take(MAX_HITS)
                .filter_map(Value::as_str)
                .filter(|u| u.starts_with("http://") || u.starts_with("https://"))
                .map(|u| u.chars().take(MAX_VALUE).collect())
                .collect()
        })
        .unwrap_or_default();
    Ok(Trace { hits, ran, openers })
}

/// Where the canary went.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Source {
    Query(String),
    /// A parameter of a single-page app's route: `q` in `#/search?q=1`.
    HashQuery(String),
    Fragment,
    WindowName,
    /// The data of a `message` event from another origin.
    Message,
    Referrer,
}

impl Source {
    pub fn label(&self) -> String {
        match self {
            Source::Query(n) => format!("query parameter `{n}`"),
            Source::HashQuery(n) => format!("hash route parameter `{n}`"),
            Source::Fragment => "URL fragment".into(),
            Source::WindowName => "window.name".into(),
            Source::Message => "data of a message from another origin".into(),
            Source::Referrer => "referring page's address".into(),
        }
    }
}

/// One probe: a URL, and what the other sources hold while it loads.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Probe {
    pub url: String,
    /// Set before the page's scripts run.
    pub window_name: Option<String>,
    /// Dispatched as a `message` event after the load.
    pub message: Option<String>,
    /// What `document.referrer` ends with.
    pub referrer: Option<String>,
}

/// Minimal percent-encoding for a value in a query component or fragment (everything but unreserved characters).
fn enc(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            o.push(b as char);
        } else {
            o.push_str(&format!("%{b:02X}"));
        }
    }
    o
}

/// The query parameter names of `url`, in order, once each.
pub fn query_names(url: &str) -> Vec<String> {
    let no_frag = url.split('#').next().unwrap_or("");
    no_frag.split_once('?').map_or_else(Vec::new, |(_, q)| names(q))
}

/// The route of a single-page app in `url`'s fragment and that route's query: `("/search", "q=1")`. A fragment is a
/// route when it starts `/` or `!/`; any other is an anchor.
pub fn hash_route(url: &str) -> Option<(&str, &str)> {
    let (_, f) = url.split_once('#')?;
    (f.starts_with('/') || f.starts_with("!/")).then(|| f.split_once('?').unwrap_or((f, "")))
}

/// The parameter names of the route in `url`'s fragment, in order, once each.
pub fn hash_query_names(url: &str) -> Vec<String> {
    hash_route(url).map_or_else(Vec::new, |(_, q)| names(q))
}

fn names(q: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for pair in q.split('&') {
        let name = pair.split('=').next().unwrap_or("");
        if !name.is_empty() && !out.iter().any(|n| n == name) {
            out.push(name.to_string());
        }
    }
    out
}

/// `q` with `value` for every parameter called `name`.
fn with_param(q: &str, name: &str, value: &str) -> String {
    let parts: Vec<String> = q
        .split('&')
        .filter(|p| !p.is_empty())
        .map(|p| {
            if p.split('=').next() == Some(name) {
                format!("{name}={}", enc(value))
            } else {
                p.to_string()
            }
        })
        .collect();
    parts.join("&")
}

/// The probe that puts `value` in `source` of `url`. The URL's own fragment is dropped (it is a source too), except
/// for a route's parameter, which lives in it.
pub fn probe_for(url: &str, source: &Source, value: &str) -> Probe {
    let base = url.split('#').next().unwrap_or("");
    match source {
        Source::Fragment => Probe {
            url: format!("{base}#{}", enc(value)),
            ..Default::default()
        },
        Source::WindowName => Probe {
            url: base.to_string(),
            window_name: Some(value.to_string()),
            ..Default::default()
        },
        Source::Message => Probe {
            url: base.to_string(),
            message: Some(value.to_string()),
            ..Default::default()
        },
        Source::Referrer => Probe {
            url: base.to_string(),
            referrer: Some(value.to_string()),
            ..Default::default()
        },
        Source::Query(name) => {
            let (path, q) = base.split_once('?').unwrap_or((base, ""));
            Probe {
                url: format!("{path}?{}", with_param(q, name, value)),
                ..Default::default()
            }
        }
        Source::HashQuery(name) => {
            let (route, q) = hash_route(url).unwrap_or(("/", ""));
            Probe {
                url: format!("{base}#{route}?{}", with_param(q, name, value)),
                ..Default::default()
            }
        }
    }
}

/// Payloads to try for a sink, each setting [`RAN_GLOBAL`] to `canary`. The context a value lands in is not known,
/// so each sink kind gets the few shapes that break out of the usual ones.
pub fn payloads(sink: &str, canary: &str) -> Vec<String> {
    let set = format!("window.{RAN_GLOBAL}='{canary}'");
    match sink {
        "innerHTML" | "outerHTML" | "insertAdjacentHTML" | "document.write" | "document.writeln"
        | "iframe.srcdoc" => vec![
            format!("<img src=x onerror=\"{set}\">"),
            format!("\"><img src=x onerror=\"{set}\">"),
            format!("'><img src=x onerror=\"{set}\">"),
            // A list swallows an `<img>` in most HTML parsers, so leave it first.
            format!("</option></select><img src=x onerror=\"{set}\">"),
        ],
        "eval" | "Function" | "setTimeout" | "setInterval" | "script.text" => vec![
            set.clone(),
            format!("';{set};//"),
            format!("\";{set};//"),
            format!("-({set})-"),
        ],
        "script.src" => vec![format!("data:text/javascript,{set}")],
        // `javascript:` in a navigation sink runs in the page's own origin for `window.open`; for the rest the
        // user has to click or the frame is a different window, so these stay tentative.
        "window.open" => vec![format!("javascript:{set}")],
        _ => Vec::new(),
    }
}

/// A DOM XSS finding for one URL.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DomXss {
    /// The URL as scanned (without the probe).
    pub url: String,
    pub source: Source,
    pub sink: String,
    /// A payload ran. Otherwise the canary only reached the sink.
    pub proven: bool,
    /// What the sink was given (the canary, or the payload that ran).
    pub evidence: String,
    pub payload: Option<String>,
    /// The URL that was loaded to show it.
    pub probe_url: String,
}

/// What probing one URL found.
#[derive(Debug, Clone, Default)]
pub struct Scanned {
    pub xss: Vec<DomXss>,
    /// [`Trace::openers`] of the first load.
    pub openers: Vec<String>,
}

#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// Page loads for one URL, probes and proofs together.
    pub max_loads: u32,
    /// Query parameters tried (each is a source).
    pub max_params: usize,
    /// Probe only the parameters of the URL's hash route: the rest of the page was probed under another route.
    pub routes_only: bool,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_loads: 40,
            max_params: 12,
            routes_only: false,
        }
    }
}

/// A fresh canary: letters and digits only, so it survives any sink and URL encoding unchanged.
pub fn canary(seed: u64, n: u32) -> String {
    format!("bsn{:x}x{n}", seed & 0xffff_ffff_ffff)
}

/// Load `p` in a fresh page, injecting the instrumentation first, and read what the sinks saw.
async fn run_probe<E: BrowserEngine>(
    pool: &Pool<E>,
    policy: &Arc<dyn RequestPolicy>,
    p: &Probe,
    canary: &str,
    headers: &[(String, String)],
) -> Result<Trace, BrowserError> {
    let mut page = pool.page(policy.clone()).await?;
    if !headers.is_empty() {
        page.set_headers(&p.url, headers).await?;
    }
    page.trace(p, canary).await
}

/// Scan one URL: a canary in each source, then a payload for each sink a canary reached.
///
/// Every load carries `headers` (the scan's login), to whichever hosts the policy lets through.
/// A failed load (the page is gone, a timeout) skips that probe. The pool, the policy and the loads cap bound
/// what this sends. `stop` is checked between loads.
pub async fn scan_url<E: BrowserEngine>(
    pool: &Pool<E>,
    policy: Arc<dyn RequestPolicy>,
    url: &str,
    headers: &[(String, String)],
    seed: u64,
    limits: Limits,
    stop: &(dyn Fn() -> bool + Sync),
) -> Scanned {
    let whole = !limits.routes_only;
    let mut sources: Vec<Source> = query_names(url)
        .into_iter()
        .take(if whole { limits.max_params } else { 0 })
        .map(Source::Query)
        .collect();
    sources.extend(
        hash_query_names(url)
            .into_iter()
            .take(limits.max_params)
            .map(Source::HashQuery),
    );
    if whole {
        sources.push(Source::Fragment);
        sources.push(Source::WindowName);
        sources.push(Source::Message);
        sources.push(Source::Referrer);
    }

    let mut out = Vec::new();
    let mut openers: Option<Vec<String>> = None;
    let mut loads = 0u32;
    let mut serial = 0u32;
    'sources: for source in sources {
        if stop() || loads >= limits.max_loads {
            break;
        }
        serial += 1;
        let c = canary(seed, serial);
        let probe = probe_for(url, &source, &c);
        loads += 1;
        let Ok(trace) = run_probe(pool, &policy, &probe, &c, headers).await else {
            continue;
        };
        openers.get_or_insert_with(|| {
            let mut seen = trace.openers.clone();
            seen.sort_unstable();
            seen.dedup();
            seen
        });
        // One finding per sink, however many times it was reached.
        let mut sinks: Vec<&SinkHit> = Vec::new();
        for h in &trace.hits {
            if !sinks.iter().any(|s| s.sink == h.sink) {
                sinks.push(h);
            }
        }
        for hit in sinks {
            let mut found = DomXss {
                url: url.to_string(),
                source: source.clone(),
                sink: hit.sink.clone(),
                proven: false,
                evidence: hit.value.clone(),
                payload: None,
                probe_url: probe.url.clone(),
            };
            for payload in payloads(&hit.sink, &c) {
                if stop() || loads >= limits.max_loads {
                    out.push(found);
                    break 'sources;
                }
                loads += 1;
                let pp = probe_for(url, &source, &payload);
                let Ok(t) = run_probe(pool, &policy, &pp, &c, headers).await else {
                    continue;
                };
                if t.ran {
                    found.proven = true;
                    found.evidence = payload.clone();
                    found.payload = Some(payload);
                    found.probe_url = pp.url;
                    break;
                }
            }
            out.push(found);
        }
    }
    Scanned {
        xss: out,
        openers: openers.unwrap_or_default(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mock::MockEngine;
    use proptest::prelude::*;

    struct Open;
    impl RequestPolicy for Open {
        fn check(&self, _: &str) -> Result<(), String> {
            Ok(())
        }
    }

    fn scan(engine: MockEngine, url: &str) -> Vec<DomXss> {
        let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
        rt.block_on(async {
            let pool = Pool::new(engine, 2);
            scan_url(&pool, Arc::new(Open), url, &[], 7, Limits::default(), &|| false)
                .await
                .xss
        })
    }

    /// A page that writes the fragment into `innerHTML`: the canary reaches the sink, and an `<img onerror>`
    /// payload runs. `safe` escapes it first, so the sink is never handed the canary.
    fn hash_page(safe: bool) -> MockEngine {
        MockEngine::default().with_tracer(move |p, canary| {
            let url = p.url.as_str();
            let Some((_, frag)) = url.split_once('#') else {
                return Trace::default();
            };
            if safe {
                return Trace::default();
            }
            // What `location.hash` gives a page that decodes it.
            let bytes = frag.as_bytes();
            let mut raw = Vec::new();
            let mut i = 0;
            while i < bytes.len() {
                if bytes[i] == b'%'
                    && let Some(b) = frag
                        .get(i + 1..i + 3)
                        .and_then(|h| u8::from_str_radix(h, 16).ok())
                {
                    raw.push(b);
                    i += 3;
                    continue;
                }
                raw.push(bytes[i]);
                i += 1;
            }
            let v = String::from_utf8_lossy(&raw).into_owned();
            Trace {
                hits: if v.contains(canary) {
                    vec![SinkHit {
                        sink: "innerHTML".into(),
                        value: v.clone(),
                    }]
                } else {
                    vec![]
                },
                ran: v.contains(&format!("onerror=\"window.{RAN_GLOBAL}='{canary}'\"")),
                openers: Vec::new(),
            }
        })
    }

    #[test]
    fn every_probe_is_loaded_with_the_headers_given() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let loads = Arc::new(AtomicUsize::new(0));
        let counted = loads.clone();
        let engine = MockEngine::default().with_tracer(move |_, _| {
            counted.fetch_add(1, Ordering::SeqCst);
            Trace::default()
        });
        let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
        let headers = [("Cookie".to_string(), "s=1".to_string())];
        let run = |headers: &[(String, String)]| {
            rt.block_on(async {
                let pool = Pool::new(engine.clone(), 2);
                let url = "http://a.test/p?q=1";
                scan_url(&pool, Arc::new(Open), url, headers, 7, Limits::default(), &|| {
                    false
                })
                .await
            })
        };
        run(&[]);
        assert!(engine.headers().is_empty(), "nothing is set unless given");
        let before = loads.load(Ordering::SeqCst);
        run(&headers);
        let probes = loads.load(Ordering::SeqCst) - before;
        assert!(probes > 1, "{probes}");
        assert_eq!(engine.headers(), vec![headers[0].clone(); probes]);
    }

    #[test]
    fn the_parameters_of_a_hash_route_are_sources_and_an_anchor_has_none() {
        assert_eq!(hash_query_names("http://a/#/search?q=1&n=2"), ["q", "n"]);
        assert_eq!(hash_query_names("http://a/#!/search?q=1"), ["q"]);
        assert!(hash_query_names("http://a/p#top?x=1").is_empty());
        assert!(hash_query_names("http://a/p?x=1").is_empty());
        let source = Source::HashQuery("q".into());
        assert_eq!(source.label(), "hash route parameter `q`");
        assert_eq!(
            probe_for("http://a/?s=1#/search?q=1&n=2", &source, "v w").url,
            "http://a/?s=1#/search?q=v%20w&n=2"
        );
    }

    #[test]
    fn an_html_sink_inside_a_list_is_proved_by_leaving_the_list_first() {
        // An HTML parser that drops an `<img>` while a `<select>` is open, as browsers long have.
        let engine = MockEngine::default().with_tracer(move |p, canary| {
            let url = p.url.as_str();
            let Some((_, frag)) = url.split_once('#') else {
                return Trace::default();
            };
            if !frag.contains(canary) {
                return Trace::default();
            }
            Trace {
                hits: vec![SinkHit {
                    sink: "document.write".into(),
                    value: frag.to_string(),
                }],
                ran: frag.contains("select%3E%3Cimg"),
                openers: Vec::new(),
            }
        });
        let f = scan(engine, "http://a.test/p");
        assert_eq!(f.len(), 1, "{f:?}");
        assert!(f[0].proven, "{f:?}");
    }

    #[test]
    fn a_route_of_a_page_already_probed_has_only_its_own_parameters_probed() {
        let limits = Limits {
            routes_only: true,
            ..Limits::default()
        };
        let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
        let found = rt.block_on(async {
            let pool = Pool::new(hash_page(false), 2);
            let url = "http://a.test/?s=1#/r?q=1";
            scan_url(&pool, Arc::new(Open), url, &[], 7, limits, &|| false)
                .await
                .xss
        });
        // The page writes its whole fragment, so only the route's parameter is left to find it through.
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(found[0].source, Source::HashQuery("q".into()));
    }

    #[test]
    fn the_trace_keeps_only_hits_that_hold_the_canary() {
        let t = parse_trace(
            r#"{"hits":[{"sink":"innerHTML","value":"a bsn1x1 b"},{"sink":"eval","value":"nothing"},{"sink":"","value":"bsn1x1"},3],"ran":"bsn1x1"}"#,
            "bsn1x1",
        )
        .unwrap();
        assert_eq!(
            t.hits,
            vec![SinkHit {
                sink: "innerHTML".into(),
                value: "a bsn1x1 b".into()
            }]
        );
        assert!(t.ran);
        // The page cannot claim a run without the canary.
        assert!(!parse_trace(r#"{"ran":true}"#, "c").unwrap().ran);
        assert!(!parse_trace(r#"{"ran":"other"}"#, "c").unwrap().ran);
        assert!(parse_trace("nope", "c").is_err());
        let many = format!(
            r#"{{"hits":[{}]}}"#,
            vec![r#"{"sink":"eval","value":"c"}"#; MAX_HITS + 20].join(",")
        );
        assert_eq!(parse_trace(&many, "c").unwrap().hits.len(), MAX_HITS);
    }

    #[test]
    fn probes_put_the_value_in_one_source() {
        let u = "http://a.test/p?x=1&q=old&x=2#frag";
        assert_eq!(query_names(u), ["x", "q"]);
        assert_eq!(
            probe_for(u, &Source::Query("q".into()), "<b>").url,
            "http://a.test/p?x=1&q=%3Cb%3E&x=2"
        );
        assert_eq!(
            probe_for(u, &Source::Fragment, "c1").url,
            "http://a.test/p?x=1&q=old&x=2#c1"
        );
        let p = probe_for(u, &Source::WindowName, "c1");
        assert_eq!(
            (p.url.as_str(), p.window_name.as_deref()),
            ("http://a.test/p?x=1&q=old&x=2", Some("c1"))
        );
        assert!(query_names("http://a.test/").is_empty());
    }

    #[test]
    fn payloads_set_the_marker_and_use_only_the_canary() {
        for sink in [
            "innerHTML",
            "document.write",
            "eval",
            "Function",
            "script.src",
            "window.open",
        ] {
            let ps = payloads(sink, "bsn1x1");
            assert!(!ps.is_empty(), "{sink}");
            assert!(
                ps.iter().all(|p| p.contains("window.__bosun_ran='bsn1x1'")),
                "{sink}"
            );
        }
        assert!(payloads("a.href", "c").is_empty());
        assert!(!payloads("innerHTML", "c").iter().any(|p| p.contains("alert")));
    }

    #[test]
    fn the_script_is_filled_in_with_json_strings() {
        let probe = Probe {
            window_name: Some("bsn1x2".into()),
            ..Default::default()
        };
        let s = instrument_script(&probe, "bsn1x1");
        assert!(s.contains("const C = \"bsn1x1\";") && s.contains("const NAME = \"bsn1x2\";"));
        assert!(instrument_script(&Probe::default(), "c").contains("const NAME = null;"));
        assert!(!s.contains('%'));
    }

    #[test]
    fn a_canary_in_a_sink_is_tentative_and_a_running_payload_is_proof() {
        let found = scan(hash_page(false), "http://a.test/app?q=1");
        assert_eq!(found.len(), 1, "{found:?}");
        let f = &found[0];
        assert_eq!(
            (f.source.clone(), f.sink.as_str()),
            (Source::Fragment, "innerHTML")
        );
        assert!(f.proven);
        assert!(f.payload.as_deref().unwrap().contains("onerror"));
        assert!(f.probe_url.starts_with("http://a.test/app?q=1#"));
    }

    #[test]
    fn a_sink_the_canary_reaches_without_running_stays_tentative() {
        let engine = MockEngine::default().with_tracer(|p, canary| Trace {
            hits: if p.window_name.as_deref() == Some(canary) {
                vec![SinkHit {
                    sink: "eval".into(),
                    value: canary.into(),
                }]
            } else {
                vec![]
            },
            ran: false,
            openers: Vec::new(),
        });
        let found = scan(engine, "http://a.test/");
        assert_eq!(found.len(), 1);
        assert_eq!(
            (found[0].source.clone(), found[0].sink.as_str()),
            (Source::WindowName, "eval")
        );
        assert!(!found[0].proven && found[0].payload.is_none());
    }

    #[test]
    fn the_safe_twin_has_no_finding() {
        assert!(scan(hash_page(true), "http://a.test/app?q=1").is_empty());
    }

    #[test]
    fn a_message_that_reaches_a_sink_is_reported_with_that_source() {
        let engine = MockEngine::default().with_tracer(|p, canary| Trace {
            hits: if p.message.as_deref() == Some(canary) {
                vec![SinkHit {
                    sink: "innerHTML".into(),
                    value: canary.into(),
                }]
            } else {
                vec![]
            },
            ..Default::default()
        });
        let found = scan(engine, "http://a.test/p");
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(found[0].source, Source::Message);
    }

    #[test]
    fn the_openers_a_page_lists_are_capped_and_only_web_addresses_are_kept() {
        let many: Vec<String> = (0..80).map(|n| format!("\"http://o.test/{n}\"")).collect();
        let text = format!("{{\"openers\":[7,\"javascript:x\",{}]}}", many.join(","));
        let t = parse_trace(&text, "c").unwrap();
        assert_eq!(t.openers.len(), MAX_HITS - 2);
        assert!(t.openers.iter().all(|o| o.starts_with("http://o.test/")), "{t:?}");
    }

    #[test]
    fn loads_are_capped_and_stop_is_honoured() {
        let n = Arc::new(std::sync::atomic::AtomicU32::new(0));
        let engine = MockEngine::default().with_tracer({
            let n = n.clone();
            move |_, canary| {
                n.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                Trace {
                    hits: vec![SinkHit {
                        sink: "eval".into(),
                        value: canary.into(),
                    }],
                    ran: false,
                    openers: Vec::new(),
                }
            }
        });
        let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
        rt.block_on(async {
            let pool = Pool::new(engine, 1);
            let l = Limits {
                routes_only: false,
                max_loads: 5,
                max_params: 12,
            };
            scan_url(
                &pool,
                Arc::new(Open),
                "http://a.test/?a=1&b=2&c=3",
                &[],
                1,
                l,
                &|| false,
            )
            .await;
            assert_eq!(n.load(std::sync::atomic::Ordering::SeqCst), 5);
            n.store(0, std::sync::atomic::Ordering::SeqCst);
            assert!(
                scan_url(
                    &pool,
                    Arc::new(Open),
                    "http://a.test/",
                    &[],
                    1,
                    Limits::default(),
                    &|| true
                )
                .await
                .xss
                .is_empty()
            );
            assert_eq!(n.load(std::sync::atomic::Ordering::SeqCst), 0);
        });
    }

    #[test]
    fn a_refused_url_is_never_loaded() {
        struct No;
        impl RequestPolicy for No {
            fn check(&self, _: &str) -> Result<(), String> {
                Err("out of scope".into())
            }
        }
        let engine = hash_page(false);
        let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
        let found = rt.block_on(async {
            let pool = Pool::new(engine, 1);
            scan_url(
                &pool,
                Arc::new(No),
                "http://a.test/",
                &[],
                1,
                Limits::default(),
                &|| false,
            )
            .await
        });
        assert!(found.xss.is_empty());
    }

    proptest! {
        #[test]
        fn trace_never_panics(s in ".{0,300}") {
            let _ = parse_trace(&s, "c");
        }

        #[test]
        fn probes_never_panic(u in ".{0,80}", v in ".{0,40}") {
            for s in [Source::Fragment, Source::WindowName, Source::Query("a".into())] {
                let _ = probe_for(&u, &s, &v);
            }
            let _ = query_names(&u);
        }
    }
}
