//! Active checks written in the YAML check language (WP-54). A check's `requests` are sent once per origin the scan
//! reaches, through the same gate as every other request, with `{{BaseURL}}` and the other variables filled in.
//!
//! A request marked `insertion-point: true` is not sent once per origin: for each insertion point of each request
//! the scan reaches, the scan's own request goes out with each of the request's `payloads` put in the point, and the
//! matchers judge the answer (see [`run_point`]).
//!
//! A request that carries `{{interactsh-url}}` gets a fresh host from the scan's OAST session (WP-59) with its own
//! tag. If a matcher reads an `interactsh_*` part, the request is not judged when the answer arrives: it waits for
//! the callback, and is matched against the interaction that the tag names (so a callback proves only the request
//! that carried that tag). Without an OAST session a check that needs one does not run.

use std::sync::Arc;

use bosun_checks::lang::{Compiled, Conf, Interaction, Message, Part, Request, Sev, expand};
use bosun_oast::{Hit, Protocol};

use crate::oast::Pending;
use crate::{Confidence, Finding, Point, Req, Severity, Shared, Target};

/// A request sent and waiting for its callback.
pub(crate) struct Deferred {
    check: Arc<Compiled>,
    index: usize,
    request: Vec<u8>,
    response: Vec<u8>,
    status: u16,
}

fn severity(s: Sev) -> Severity {
    match s {
        Sev::Info => Severity::Info,
        Sev::Low => Severity::Low,
        Sev::Medium => Severity::Medium,
        Sev::High => Severity::High,
    }
}

fn confidence(c: Conf) -> Confidence {
    match c {
        Conf::Tentative => Confidence::Tentative,
        Conf::Firm => Confidence::Firm,
        Conf::Certain => Confidence::Certain,
    }
}

fn has_hook(r: &Request) -> bool {
    r.path
        .iter()
        .chain(r.headers.values())
        .any(|s| s.contains("{{interactsh-url}}"))
        || r.body.contains("{{interactsh-url}}")
}

fn waits_for_callback(r: &Request) -> bool {
    r.matchers
        .iter()
        .any(|m| matches!(m.part, Part::InteractshProtocol | Part::InteractshRequest))
}

/// Run every enabled YAML check against the origin of `req`, once per check and origin.
pub(crate) async fn run(sh: &Shared, req: &Req) {
    for c in &sh.opts.custom {
        if c.is_passive() || !sh.opts.custom_enabled(c) {
            continue;
        }
        if !sh.first_once(&format!("yaml:{}", c.check.id), req) {
            continue;
        }
        for (index, r) in c.check.requests.iter().enumerate() {
            if !r.insertion_point {
                request(sh, req, c, index).await;
            }
        }
    }
}

/// Run the per-insertion-point requests of every enabled YAML check at `point`.
pub(crate) async fn run_point(sh: &Shared, req: &Req, point: &Point) {
    for c in &sh.opts.custom {
        if c.is_passive() || !sh.opts.custom_enabled(c) {
            continue;
        }
        for (index, r) in c.check.requests.iter().enumerate() {
            if !r.insertion_point {
                continue;
            }
            for payload in &r.payloads {
                let raw = req.bytes(Some((point, payload)));
                let Some(a) = sh.send(req, raw.clone()).await else {
                    continue;
                };
                let msg = Message {
                    request: &raw,
                    response: &a.raw,
                    status: a.status,
                    interaction: None,
                };
                if let Some(hit) = c.eval_request(index, &msg) {
                    let label = req.label(point);
                    finish(sh, c, &req.base_url(), &raw, a.flow_id, &hit, "", &label);
                    break;
                }
            }
        }
    }
}

async fn request(sh: &Shared, req: &Req, c: &Arc<Compiled>, index: usize) {
    let r = &c.check.requests[index];
    let defer = waits_for_callback(r);
    if defer && !has_hook(r) {
        // Nothing could call back: the matchers would never hold.
        return;
    }
    let origin = req.origin();
    let port = req.port.to_string();
    for path in &r.path {
        let probe = if has_hook(r) {
            sh.opts.oast.as_ref().map(|o| (o, o.client.payload(&sh.marker())))
        } else {
            None
        };
        if has_hook(r) && probe.is_none() {
            return;
        }
        let hook = probe.as_ref().map_or("", |(_, p)| p.host.as_str());
        let vars = [
            ("BaseURL", origin.as_str()),
            ("RootURL", origin.as_str()),
            ("Hostname", req.host.as_str()),
            ("Host", req.authority()),
            ("Port", port.as_str()),
            ("Scheme", req.scheme.as_str()),
            ("interactsh-url", hook),
        ];
        let mut url = expand(path, &vars);
        if url.starts_with('/') {
            url.insert_str(0, &origin);
        }
        // A check cannot choose another host: what follows the origin must start a path or a query.
        let ok = url
            .strip_prefix(&origin)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with(['/', '?']));
        if !ok {
            continue;
        }
        let headers: Vec<(String, String)> = r
            .headers
            .iter()
            .map(|(k, v)| (k.clone(), expand(v, &vars)))
            .collect();
        let body = expand(&r.body, &vars);
        let content_type = headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
            .map(|(_, v)| v.clone());
        let t = Target {
            method: Some(r.method.clone()),
            url,
            headers,
            // A body goes out as written, not re-encoded as a form.
            content_type: if body.is_empty() {
                content_type
            } else {
                Some(content_type.unwrap_or_else(|| "text/plain".into()))
            },
            body: (!body.is_empty()).then_some(body),
            fields: Default::default(),
        };
        let Ok(probe_req) = Req::from_target(&t, &sh.opts.headers) else {
            continue;
        };
        let raw = probe_req.bytes(None);
        let Some(a) = sh.send(&probe_req, raw.clone()).await else {
            continue;
        };
        if defer {
            let Some((o, p)) = probe else { continue };
            let label = format!("yaml:{}", c.check.id);
            o.client.note(&p.tag, a.flow_id, &label).await;
            sh.pending
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .insert(
                    p.tag.clone(),
                    Pending {
                        check: c.check.id.clone(),
                        url: probe_req.base_url(),
                        point: label,
                        payload: request_line(&raw),
                        flow_id: a.flow_id,
                        yaml: Some(Deferred {
                            check: c.clone(),
                            index,
                            request: raw,
                            response: a.raw,
                            status: a.status,
                        }),
                    },
                );
            continue;
        }
        let msg = Message {
            request: &raw,
            response: &a.raw,
            status: a.status,
            interaction: None,
        };
        if let Some(hit) = c.eval_request(index, &msg) {
            let point = format!("yaml:{}", c.check.id);
            finish(sh, c, &probe_req.base_url(), &raw, a.flow_id, &hit, "", &point);
        }
    }
}

fn request_line(raw: &[u8]) -> String {
    let end = raw
        .iter()
        .position(|b| *b == b'\r' || *b == b'\n')
        .unwrap_or(raw.len());
    String::from_utf8_lossy(&raw[..end.min(300)]).into_owned()
}

#[allow(clippy::too_many_arguments)]
fn finish(
    sh: &Shared,
    c: &Compiled,
    url: &str,
    raw: &[u8],
    flow_id: i64,
    hit: &bosun_checks::lang::Hit,
    callback: &str,
    point: &str,
) {
    let i = &c.check.info;
    let mut detail = if i.description.is_empty() {
        format!("The check `{}` matched.", c.check.id)
    } else {
        i.description.clone()
    };
    for (name, value) in &hit.extracted {
        detail.push_str(&format!(
            " Extracted {name}: {}.",
            value.chars().take(200).collect::<String>()
        ));
    }
    if !callback.is_empty() {
        detail.push(' ');
        detail.push_str(callback);
    }
    sh.report(Finding {
        check: c.check.id.clone(),
        title: i.name.clone(),
        severity: severity(i.severity),
        confidence: confidence(i.confidence),
        url: url.to_string(),
        point: point.to_string(),
        payload: request_line(raw),
        detail,
        remediation: i.remediation.clone(),
        cwe: i.cwe.clone(),
        flow_id,
    });
}

/// A callback arrived for a deferred request: match the check against it and report if it holds.
pub(crate) fn report_callback(sh: &Shared, p: &Pending, d: &Deferred, h: &Hit) {
    let protocol = match h.protocol {
        Protocol::Dns => "dns",
        Protocol::Http => "http",
        Protocol::Smtp => "smtp",
    };
    let interaction = Interaction {
        protocol: protocol.into(),
        request: format!("{} {} from {}", h.summary, h.name, h.remote).into_bytes(),
    };
    let msg = Message {
        request: &d.request,
        response: &d.response,
        status: d.status,
        interaction: Some(&interaction),
    };
    if let Some(hit) = d.check.eval_request(d.index, &msg) {
        let note = format!(
            "The host {} sent in the request was {} by {} ({}).",
            h.name,
            if h.protocol == Protocol::Http {
                "requested"
            } else {
                "looked up"
            },
            h.remote,
            h.summary
        );
        let point = format!("yaml:{}", d.check.check.id);
        finish(sh, &d.check, &p.url, &d.request, p.flow_id, &hit, &note, &point);
    }
}
