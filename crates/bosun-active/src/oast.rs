//! Out-of-band checks (WP-59). A probe puts a host from the scan's OAST session (a Lookout server) in an insertion
//! point; if the application fetches or resolves it, even long after it answered, the server records it. The check
//! only sends the probes and remembers which probe went where: after the units have run, [`collect`] polls the server
//! for a while and reports the probes that were called back. A callback names its probe by the tag in front of the
//! session token, so a callback proves only the probe that carried that tag.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bosun_oast::{Hit, Oast, Protocol};

use crate::{Confidence, Finding, Point, Req, Severity, Shared, Strength};

pub const SSRF_OAST: &str = "active-ssrf-oast";

/// The OAST session a scan uses and how long it waits for callbacks once the probes are sent.
#[derive(Clone)]
pub struct OastOptions {
    pub client: Arc<Oast>,
    pub wait: Duration,
}

impl std::fmt::Debug for OastOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OastOptions")
            .field("client", &self.client)
            .field("wait", &self.wait)
            .finish()
    }
}

/// A probe that was sent and may still be called back.
pub(crate) struct Pending {
    check: &'static str,
    url: String,
    point: String,
    payload: String,
    flow_id: i64,
}

/// Names that suggest the value is fetched by the server; at low strength only these points are probed.
fn urlish(name: &str) -> bool {
    const HINTS: &[&str] = &[
        "url", "uri", "src", "href", "link", "redirect", "next", "dest", "callback", "host", "feed", "image",
        "img", "proxy", "target", "site", "domain", "webhook", "fetch", "load", "return",
    ];
    let n = name.to_ascii_lowercase();
    HINTS.iter().any(|h| n.contains(h))
}

pub(crate) async fn ssrf(sh: &Shared, req: &Req, point: &Point) {
    let Some(o) = &sh.opts.oast else { return };
    let label = req.label(point);
    let name = label.split_once(':').map_or(label.as_str(), |(_, n)| n);
    let value = req.value(point);
    if sh.opts.strength == Strength::Low && !urlish(name) && !value.starts_with("http") {
        return;
    }
    let tag = sh.marker();
    let probe = o.client.payload(&tag);
    let payload = probe.http_url();
    let Some(a) = sh.send(req, req.bytes(Some((point, &payload)))).await else {
        return;
    };
    sh.pending
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .insert(
            probe.tag,
            Pending {
                check: SSRF_OAST,
                url: req.base_url(),
                point: label,
                payload,
                flow_id: a.flow_id,
            },
        );
}

/// Poll for callbacks until every probe has had an HTTP callback, the wait is over or the scan is stopped; report
/// the probes that were called back. Returns why polling failed, if it did.
pub(crate) async fn collect(sh: &Shared) -> Option<String> {
    let o = sh.opts.oast.as_ref()?;
    if sh
        .pending
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .is_empty()
    {
        return None;
    }
    let deadline = Instant::now() + o.wait;
    let mut seen: HashMap<String, Hit> = HashMap::new();
    let mut error = None;
    loop {
        match o.client.poll(sh.engine.gate()).await {
            Ok(hits) => {
                let pending = sh
                    .pending
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                for h in hits {
                    let Some(tag) = h.tag.clone().filter(|t| pending.contains_key(t)) else {
                        continue;
                    };
                    // Keep the strongest evidence: an HTTP request over a name lookup.
                    let better = seen
                        .get(&tag)
                        .is_none_or(|old| old.protocol != Protocol::Http && h.protocol == Protocol::Http);
                    if better {
                        seen.insert(tag, h);
                    }
                }
                let all = pending
                    .keys()
                    .all(|t| seen.get(t).is_some_and(|h| h.protocol == Protocol::Http));
                if all {
                    break;
                }
            }
            Err(e) => {
                error = Some(e.to_string());
                break;
            }
        }
        if Instant::now() >= deadline || sh.ctl.is_stopped() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    let pending = sh
        .pending
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut tags: Vec<&String> = seen.keys().collect();
    tags.sort();
    for tag in tags {
        let (Some(p), Some(h)) = (pending.get(tag), seen.get(tag)) else {
            continue;
        };
        let http = h.protocol == Protocol::Http;
        sh.report(Finding {
            check: p.check.into(),
            title: if http {
                "Server-side request forgery (out-of-band)".into()
            } else {
                "Server-side name lookup of an injected host (out-of-band)".into()
            },
            severity: if http { Severity::High } else { Severity::Medium },
            // A request from the application proves the fetch; a bare name lookup may come from a resolver
            // or a filter on the way, so it is a firm finding at most.
            confidence: if http {
                Confidence::Certain
            } else {
                Confidence::Firm
            },
            url: p.url.clone(),
            point: p.point.clone(),
            payload: p.payload.clone(),
            detail: format!(
                "The host {} sent in {} was {} by {} ({}); nothing else could have sent that name.",
                h.name,
                p.point,
                if http { "requested" } else { "looked up" },
                h.remote,
                h.summary
            ),
            remediation:
                "Do not fetch URLs taken from requests; if you must, resolve the name yourself, refuse \
                          internal addresses, and allow only listed hosts."
                    .into(),
            cwe: vec![918],
            flow_id: p.flow_id,
        });
    }
    error
}
