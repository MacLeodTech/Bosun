//! What sits at the root of a host, asked once per host and never with a method that changes anything: risky HTTP
//! methods, and management consoles and metrics left open to a visitor.

use crate::checks::Hit;
use crate::extra::report_at;
use crate::{Confidence, Req, Severity, Shared};

pub const HTTP_METHODS: &str = "active-http-methods";
pub const EXPOSED_CONSOLE: &str = "active-exposed-console";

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
