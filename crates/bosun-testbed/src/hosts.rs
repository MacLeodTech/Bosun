//! What sits at the root of a host: risky HTTP methods, management consoles and metrics, and their harmless
//! lookalikes at the same addresses. Served only by [`super::start_with_consoles`].

use super::{Reply, Rq};

pub(super) fn route(rq: &Rq<'_>, exposed: bool) -> Option<Reply> {
    let path = rq.target.split_once('?').map_or(rq.target, |(p, _)| p);
    let text = |ct: &'static str, body: &str| Reply::new(200, ct, body);
    Some(match (rq.method, path, exposed) {
        ("TRACE", "/", true) => {
            let echoed: String = rq.headers.iter().map(|(k, v)| format!("{k}: {v}\r\n")).collect();
            text("message/http", &format!("TRACE / HTTP/1.1\r\n{echoed}\r\n"))
        }
        ("TRACE", "/", false) => Reply::new(405, "text/plain", "TRACE is not allowed"),
        ("OPTIONS", "/", true) => {
            text("text/plain", "").header("Allow: OPTIONS, GET, HEAD, PUT, DELETE, PROPFIND")
        }
        ("OPTIONS", "/", false) => text("text/plain", "").header("Allow: OPTIONS, GET, HEAD, POST"),
        ("GET", "/actuator/env", true) => text(
            "application/json",
            r#"{"activeProfiles":["prod"],"propertySources":[{"name":"systemProperties"}]}"#,
        ),
        ("GET", "/metrics", true) => text(
            "text/plain",
            "# HELP process_cpu_seconds_total CPU time.\n# TYPE process_cpu_seconds_total counter\nprocess_cpu_seconds_total 12\n",
        ),
        ("GET", "/server-status", true) => text("text/html", "<h1>Apache Server Status for shop.test</h1>"),
        ("GET", "/console", true) => text("text/html", "<html><title>H2 Console</title></html>"),
        ("GET", "/phpmyadmin/", true) => text("text/html", "<html><title>phpMyAdmin</title></html>"),
        // The twins: the same addresses, holding ordinary things of the application's own.
        ("GET", "/actuator/env", false) => text("application/json", r#"{"error":"no such actuator"}"#),
        ("GET", "/metrics", false) => text("application/json", r#"{"visits":12}"#),
        ("GET", "/server-status", false) => text("text/html", "<p>The server status page moved.</p>"),
        ("GET", "/console", false) => text("text/html", "<title>Game console shop</title>"),
        ("GET", "/phpmyadmin/", false) => text("text/html", "<p>We do not use phpMyAdmin.</p>"),
        _ => return None,
    })
}
