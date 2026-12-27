//! Planted cross-site request forgery, with safe twins: a change accepted from any origin with a cookie that has no
//! `SameSite` (`/settings/email`, `GET /settings/password`), one the server refuses from a foreign origin
//! (`/settings/email-origin`), and one whose session cookie is `SameSite=Strict` (`/strict/email`),
//! or `Lax`, which protects a `POST` (`/lax/email`) and not a `GET` (`/lax/password`).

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
        ("GET", "/settings/email" | "/settings/email-origin" | "/settings/email-token") => page(rq, ""),
        ("GET", "/strict/email") => page(rq, "; SameSite=Strict"),
        // `Lax` keeps a cookie off another site's `POST`, not off a visit to a `GET` address.
        ("GET", "/lax/password") if rq.target.contains("Change=") => html("Password changed."),
        ("GET", "/lax/email" | "/lax/password") => page(rq, "; SameSite=Lax"),
        ("POST", "/lax/email") => html("Saved."),
        // Refuses a foreign origin with one line inside an otherwise ordinary, large page.
        ("GET", "/settings/email-inline") => page(rq, ""),
        ("POST", "/settings/email-inline") => {
            let menu: String = (0..300)
                .map(|i| format!("<li><a href=/m{i}>Menu entry {i}</a></li>\n"))
                .collect();
            let said = if foreign {
                "That request did not look correct."
            } else {
                "Saved."
            };
            html(&format!("<ul>{menu}</ul>\n<p>{said}</p>"))
        }
        // Sets its cookie at sign-in only, so no visit shows how it is set.
        ("GET", "/quiet/email") => html("<form method=post><input name=email></form>"),
        ("POST", "/quiet/email") => html("Saved."),
        ("POST", "/settings/email" | "/settings/email-token" | "/strict/email") => html("Saved."),
        ("POST", "/settings/email-origin") if foreign => {
            Reply::new(403, "text/html", "That request came from another site.")
        }
        ("POST", "/settings/email-origin") => html("Saved."),
        ("GET", "/settings/password") if rq.target.contains("password_new=") && signed_in(rq) => {
            html("Password changed.")
        }
        ("GET", "/settings/password") => page(rq, ""),
        _ => return None,
    })
}
