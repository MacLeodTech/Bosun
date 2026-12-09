//! Active checks written in the check language (WP-54): the `requests:` section of a YAML check, run against each
//! target of the scan.
//!
//! A check cannot choose a host: the request is always sent to the target's own origin (the `Host` header and the
//! connection come from the target, whatever the path text says), through [`Shared::send`] like every other check,
//! so the scope gate, the request cap, the pause and stop switches and flow recording (as `FlowSource::Scanner`)
//! all apply. Checks that need an out-of-band callback are not run here yet.

use std::sync::Arc;

use bosun_checks::lang::{self, Compiled, Conf, Message, Sev};

use crate::points::Req;
use crate::{Answer, Confidence, Finding, Severity, Shared};

/// The most custom checks one scan runs.
pub const MAX_CHECKS: usize = 64;

/// Whether the scan engine can run `c`: it has requests and none of them needs an out-of-band callback.
pub fn runnable(c: &Compiled) -> bool {
    !c.is_passive() && !c.uses_oast()
}

/// Where a request template's path points, as a path and query on the target's own origin. `None` when the text
/// would not make a clean request target.
fn target_of(template: &str, req: &Req, vars: &[(&str, &str)]) -> Option<String> {
    let target = if let Some(rest) = template.strip_prefix("{{BaseURL}}") {
        format!("{}{}", req.path_str(), lang::expand(rest, vars))
    } else if let Some(rest) = template.strip_prefix("{{RootURL}}") {
        lang::expand(rest, vars)
    } else {
        lang::expand(template, vars)
    };
    let clean =
        target.starts_with('/') && !target.bytes().any(|b| b <= b' ' || b == 0x7f) && target.len() <= 4096;
    clean.then_some(target)
}

/// The response as the matchers read it: a status line, the headers and the body.
fn response_bytes(a: &Answer) -> Vec<u8> {
    let mut out = format!("HTTP/1.1 {}\r\n", a.status);
    for (k, v) in &a.headers {
        out.push_str(&format!("{k}: {v}\r\n"));
    }
    out.push_str("\r\n");
    out.push_str(&a.body);
    out.into_bytes()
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

/// Run every custom check the scan was given against one target.
pub(crate) async fn run(sh: &Shared, req: &Req) {
    let checks: Vec<Arc<Compiled>> = sh.opts.custom.iter().take(MAX_CHECKS).cloned().collect();
    for c in checks.iter().filter(|c| runnable(c)) {
        one(sh, req, c).await;
    }
}

async fn one(sh: &Shared, req: &Req, c: &Compiled) {
    let (base, root, port) = (req.base_url(), req.root_url(), req.port.to_string());
    let hostname = format!("{}:{port}", req.host);
    let vars: [(&str, &str); 6] = [
        ("BaseURL", &base),
        ("RootURL", &root),
        ("Hostname", &hostname),
        ("Host", &req.host),
        ("Port", &port),
        ("Scheme", req.scheme.as_str()),
    ];
    for (i, r) in c.check.requests.iter().enumerate() {
        let headers: Vec<(String, String)> = r
            .headers
            .iter()
            .map(|(k, v)| (k.clone(), lang::expand(v, &vars)))
            .collect();
        if headers.iter().any(|(k, v)| !crate::points::clean_header(k, v)) {
            continue;
        }
        let body = lang::expand(&r.body, &vars);
        for p in &r.path {
            if sh.ctl.is_stopped() {
                return;
            }
            let Some(target) = target_of(p, req, &vars) else {
                continue;
            };
            let raw = req.custom_bytes(&r.method, &target, &headers, &body);
            let Some(a) = sh.send(req, raw.clone()).await else {
                return;
            };
            let resp = response_bytes(&a);
            let msg = Message {
                request: &raw,
                response: &resp,
                status: a.status,
                interaction: None,
            };
            let Some(hit) = c.eval_request(i, &msg) else {
                continue;
            };
            let mut detail = c.check.info.description.clone();
            if !hit.extracted.is_empty() {
                let v: Vec<String> = hit.extracted.iter().map(|(n, v)| format!("{n}={v}")).collect();
                detail.push_str(&format!("\nExtracted: {}", v.join(", ")));
            }
            detail.push_str(&format!("\nMatched by the custom check `{}`.", c.check.id));
            let path_only = target.split('?').next().unwrap_or("/");
            sh.report(Finding {
                check: format!("custom-{}", c.check.id),
                title: c.check.info.name.clone(),
                severity: severity(c.check.info.severity),
                confidence: confidence(c.check.info.confidence),
                url: format!("{root}{path_only}"),
                point: format!("{} {}", r.method, target.chars().take(200).collect::<String>()),
                payload: format!("{} {target}", r.method),
                detail,
                remediation: c.check.info.remediation.clone(),
                cwe: c.check.info.cwe.clone(),
                flow_id: a.flow_id,
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Target;

    fn req() -> Req {
        Req::from_target(
            &Target {
                method: None,
                url: "http://127.0.0.1:8080/app/page?x=1".into(),
                headers: vec![],
                body: None,
                content_type: None,
            },
            &[],
        )
        .unwrap()
    }

    fn vars(r: &Req) -> Vec<(&'static str, String)> {
        vec![("BaseURL", r.base_url()), ("RootURL", r.root_url())]
    }

    fn target(t: &str) -> Option<String> {
        let r = req();
        let v = vars(&r);
        let v: Vec<(&str, &str)> = v.iter().map(|(k, x)| (*k, x.as_str())).collect();
        target_of(t, &r, &v)
    }

    #[test]
    fn targets_stay_on_the_scanned_origin() {
        assert_eq!(target("{{BaseURL}}/x").as_deref(), Some("/app/page/x"));
        assert_eq!(target("{{RootURL}}/.git/config").as_deref(), Some("/.git/config"));
        assert_eq!(target("/a?b=1").as_deref(), Some("/a?b=1"));
        // Text glued to the root cannot make another host: it is not a path, so it is dropped.
        assert_eq!(target("{{RootURL}}@evil.test/"), None);
        assert_eq!(target("{{RootURL}}.evil.test/"), None);
        assert_eq!(target("/a b"), None);
        assert_eq!(target("/a\r\nHost: evil.test"), None);
    }

    #[test]
    fn the_request_carries_the_targets_host_and_the_checks_headers() {
        let r = req();
        let raw = r.custom_bytes(
            "GET",
            "/p",
            &[
                ("X-Probe".into(), "1".into()),
                ("Host".into(), "evil.test".into()),
            ],
            "",
        );
        let t = String::from_utf8(raw).unwrap();
        assert!(
            t.starts_with("GET /p HTTP/1.1\r\nHost: 127.0.0.1:8080\r\n"),
            "{t}"
        );
        assert!(t.contains("X-Probe: 1\r\n"));
        assert!(!t.contains("evil.test"));
    }
}
