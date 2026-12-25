//! Planted cross-site request forgery, with safe twins: a change accepted from any origin with a cookie that has no
//! `SameSite` (`/account/email`, `GET /account/password`), one the server refuses from a foreign origin
//! (`/account/email-origin`), and one whose session cookie is `SameSite=Strict` (`/strict/email`).

use super::{Reply, Rq, html};

fn signed_in(rq: &Rq) -> bool {
    rq.header("cookie").contains("sid=")
}

/// The page, setting a session cookie for a visitor without one.
fn page(rq: &Rq, attributes: &str) -> Reply {
    let p = html("<form method=post><input name=email><input type=submit></form>");
    if signed_in(rq) {
        p
    } else {
        p.header(format!("Set-Cookie: sid=visitor000; Path=/{attributes}"))
    }
}

pub(super) fn route(rq: &Rq) -> Option<Reply> {
    let path = rq.target.split('?').next().unwrap_or("");
    let origin = rq.header("origin");
    let foreign = !origin.is_empty() && !origin.ends_with(rq.header("host"));
    Some(match (rq.method, path) {
        ("GET", "/account/email" | "/account/email-origin" | "/account/email-token") => page(rq, ""),
        ("GET", "/strict/email") => page(rq, "; SameSite=Strict"),
        ("POST", "/account/email" | "/account/email-token" | "/strict/email") => html("Saved."),
        ("POST", "/account/email-origin") if foreign => {
            Reply::new(403, "text/html", "That request came from another site.")
        }
        ("POST", "/account/email-origin") => html("Saved."),
        ("GET", "/account/password") if rq.target.contains("password_new=") => page(rq, ""),
        _ => return None,
    })
}
