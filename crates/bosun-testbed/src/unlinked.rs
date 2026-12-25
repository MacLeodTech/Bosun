//! Files and pages nothing links to, for discovery during a scan: under `/shared-docs/` a left-behind backup, an
//! environment file and a page with a reflected flaw; under `/anything/` a server that answers 200 to every path.

use super::{Reply, Rq, escape, html, param};

pub(super) fn route(rq: &Rq) -> Option<Reply> {
    let (path, query) = rq.target.split_once('?').unwrap_or((rq.target, ""));
    Some(match path {
        "/shared-docs/index" => html("<a href=/about>About</a>"),
        "/shared-docs/.env" => Reply::new(200, "text/plain", "APP_KEY=planted\nDB_PASSWORD=planted\n"),
        "/shared-docs/backup.zip" => Reply::new(200, "application/zip", "PK\u{3}\u{4}planted archive"),
        "/shared-docs/admin" => html(&format!("Admin {}", escape(&param(query, "q")))),
        // A sign-out link a scan must not follow while it is looking around.
        "/shared-docs/logout" => html("Signed out."),
        p if p.starts_with("/anything/") => html("Nothing to see."),
        _ => return None,
    })
}
