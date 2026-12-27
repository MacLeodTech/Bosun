//! What sits at the root of a host, asked once per host and never with a method that changes anything: risky HTTP
//! methods, and management consoles and metrics left open to a visitor.

use crate::checks::Hit;
use crate::extra::report_at;
use crate::{Confidence, Req, Severity, Shared};

pub const HTTP_METHODS: &str = "active-http-methods";
pub const EXPOSED_CONSOLE: &str = "active-exposed-console";
pub const PREDICTABLE_SESSION: &str = "active-predictable-session";

/// The WebDAV methods: none of them belongs on an ordinary web root.
const WEBDAV: &[&str] = &["PROPFIND", "PROPPATCH", "MKCOL", "COPY", "MOVE", "LOCK", "UNLOCK"];

/// `(point, path, content type wanted, text the answer must hold, title, severity)`.
type Console = (
    &'static str,
    &'static str,
    &'static str,
    &'static str,
    &'static str,
    Severity,
);

const CONSOLES: &[Console] = &[
    (
        "console:spring-env",
        "/actuator/env",
        "json",
        "\"propertySources\"",
        "Spring Boot environment endpoint open",
        Severity::High,
    ),
    (
        "console:prometheus",
        "/metrics",
        "text/plain",
        "\n# TYPE ",
        "Metrics endpoint open",
        Severity::Low,
    ),
    (
        "console:apache-status",
        "/server-status",
        "html",
        "Apache Server Status for",
        "Apache server status open",
        Severity::Medium,
    ),
    (
        "console:go-pprof",
        "/debug/pprof/",
        "html",
        "Types of profiles available",
        "Go profiler open",
        Severity::Medium,
    ),
    (
        "console:h2",
        "/console",
        "html",
        "<title>H2 Console</title>",
        "H2 database console open",
        Severity::High,
    ),
    (
        "console:phpmyadmin",
        "/phpmyadmin/",
        "html",
        "<title>phpMyAdmin</title>",
        "phpMyAdmin reachable",
        Severity::Low,
    ),
];

/// The request for `path` at the host's root, without the scan's own credentials: "open" means open to a visitor.
fn root(req: &Req, path: &str) -> Req {
    req.page(Some(path)).into_visitor()
}

/// `OPTIONS /` and `TRACE /`, once per host.
pub(crate) async fn methods(sh: &Shared, req: &Req) {
    if sh.is_refused(req) || !sh.first_once("methods", req) {
        return;
    }
    let page = root(req, "/");
    let as_method = |method: &str, extra: &str| {
        let raw = String::from_utf8_lossy(&page.bytes(None)).replacen("GET ", &format!("{method} "), 1);
        raw.replacen("\r\n\r\n", &format!("\r\n{extra}\r\n"), 1)
            .into_bytes()
    };
    let marker = sh.marker();
    if let Some(a) = sh
        .send_anonymous(&page, as_method("TRACE", &format!("X-Trace-Probe: {marker}\r\n")))
        .await
        && a.status == 200
        && a.body.contains("TRACE / ")
        && a.body.contains(&marker)
    {
        report_at(
            sh,
            &page,
            "methods:trace".into(),
            a.flow_id,
            Hit {
                check: HTTP_METHODS,
                title: "TRACE is enabled",
                severity: Severity::Low,
                confidence: Confidence::Certain,
                payload: "TRACE /".into(),
                detail: "The server sent the request back, headers included.".into(),
                remediation: "Turn TRACE off in the web server.",
                cwe: 16,
            },
        );
    }
    let Some(a) = sh.send_anonymous(&page, as_method("OPTIONS", "")).await else {
        return;
    };
    let allowed: Vec<&str> = a
        .headers
        .iter()
        .filter(|(k, _)| k == "allow")
        .flat_map(|(_, v)| v.split(','))
        .map(str::trim)
        .filter(|m| WEBDAV.contains(m))
        .collect();
    if !allowed.is_empty() {
        let detail = format!(
            "`OPTIONS /` answers that {} may be used. None of them was tried.",
            allowed.join(", ")
        );
        report_at(
            sh,
            &page,
            "methods:webdav".into(),
            a.flow_id,
            Hit {
                check: HTTP_METHODS,
                title: "WebDAV methods allowed",
                severity: Severity::Low,
                confidence: Confidence::Tentative,
                payload: "OPTIONS /".into(),
                detail,
                remediation: "Turn WebDAV off, or require a login for it.",
                cwe: 650,
            },
        );
    }
}

/// One `GET` for each well-known console, once per host.
pub(crate) async fn consoles(sh: &Shared, req: &Req) {
    if sh.is_refused(req) || !sh.first_once("consoles", req) {
        return;
    }
    for &(point, path, kind, text, title, severity) in CONSOLES {
        let page = root(req, path);
        let Some(a) = sh.send_anonymous(&page, page.bytes(None)).await else {
            continue;
        };
        let right_type = a.content_type.to_ascii_lowercase().contains(kind);
        if a.status != 200 || !right_type || !a.body.contains(text) {
            continue;
        }
        report_at(
            sh,
            &page,
            point.into(),
            a.flow_id,
            Hit {
                check: EXPOSED_CONSOLE,
                title,
                severity,
                confidence: Confidence::Certain,
                payload: format!("GET {path}"),
                detail: format!("A visitor without a login is answered at `{path}`."),
                remediation: "Turn it off in production, or allow it only to the people who run the service.",
                cwe: 200,
            },
        );
    }
}

/// The session cookie a visitor is given at `page`, if any: its name, value and the answer's flow.
async fn session_id(sh: &Shared, page: &Req, name: Option<&str>) -> Option<(String, String, i64)> {
    let a = sh.send_anonymous(page, page.bytes(None)).await?;
    let (n, value) = crate::extra::cookie_values(&a).into_iter().find(|(n, _)| {
        name.map_or_else(
            || crate::extra::session_name(n) && !n.to_ascii_lowercase().contains("srf"),
            |want| n == want,
        )
    })?;
    Some((n, value, a.flow_id))
}

/// Session ids handed to a visitor are sampled and judged by the sequencer, once per host: the root page, and this
/// request's path when the root sets none. Only `NotRandom` is reported, which twenty samples are enough for
/// (repeats, counting up, hardly varying); how good a random-looking id is needs far more of them.
pub(crate) async fn predictable_session(sh: &Shared, req: &Req) {
    if sh.is_refused(req) || !sh.first_once("session-id", req) {
        return;
    }
    let root = req.page(Some("/")).into_visitor();
    let own = req.page(None).into_visitor();
    let mut found = None;
    for page in [root, own] {
        if let Some(first) = session_id(sh, &page, None).await {
            found = Some((page, first));
            break;
        }
    }
    let Some((page, (name, first, flow_id))) = found else {
        return;
    };
    let mut ids = vec![first];
    while ids.len() < bosun_sequencer::MIN_TOKENS {
        let Some((_, value, _)) = session_id(sh, &page, Some(&name)).await else {
            return;
        };
        ids.push(value);
    }
    let Ok(analysis) = bosun_sequencer::analyze(&ids) else {
        return;
    };
    if analysis.verdict != bosun_sequencer::Verdict::NotRandom {
        return;
    }
    let detail = format!(
        "{} values of the `{name}` cookie, each handed to a new visitor: {}.",
        ids.len(),
        analysis.reasons.first().map_or("", String::as_str)
    );
    report_at(
        sh,
        &page,
        format!("cookie:{name}"),
        flow_id,
        Hit {
            check: PREDICTABLE_SESSION,
            title: "Session ids can be predicted",
            severity: Severity::High,
            confidence: Confidence::Firm,
            payload: ids.iter().take(3).cloned().collect::<Vec<_>>().join(", "),
            detail,
            remediation: "Make session ids with the platform's session manager, or a cryptographic random generator with at least 128 bits.",
            cwe: 340,
        },
    );
}
