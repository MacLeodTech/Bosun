//! Cross-site request forgery. A browser sends a cookie with a form another site submits, unless the cookie says
//! `SameSite=Strict`, or `Lax` and the request is not a `GET`. So a request that changes something, signed in by cookie, with no anti-forgery token and a form-shaped
//! body, can be made by any page its user visits. Without a test system nothing is re-sent and the finding is
//! tentative; on one, the request is sent again as if from another site and reported as firm only when accepted.

use crate::checks::Hit;
use crate::extra::{cookie_attributes, report_at, session_name};
use crate::points::{Req, dec};
use crate::{Confidence, Severity, Shared, csrf};

pub const CSRF: &str = "active-csrf";

const FOREIGN: &str = "https://bosun-cross-site.invalid";

/// The raw request split into its head lines and the rest.
fn split(raw: &[u8]) -> Option<(Vec<String>, &[u8])> {
    let end = raw.windows(4).position(|w| w == b"\r\n\r\n")?;
    let head = String::from_utf8_lossy(&raw[..end]);
    Some((head.split("\r\n").map(str::to_string).collect(), &raw[end + 4..]))
}

fn join(head: &[String], body: &[u8]) -> Vec<u8> {
    let mut out = format!("{}\r\n\r\n", head.join("\r\n")).into_bytes();
    out.extend_from_slice(body);
    out
}

fn header<'a>(head: &'a [String], name: &str) -> Option<&'a str> {
    head.iter().skip(1).find_map(|l| {
        let (k, v) = l.split_once(':')?;
        k.eq_ignore_ascii_case(name).then(|| v.trim())
    })
}

fn without(head: &mut Vec<String>, name: &str) {
    head.retain(|l| {
        !l.split_once(':')
            .is_some_and(|(k, _)| k.eq_ignore_ascii_case(name))
    });
}

/// Parameter names of a urlencoded query or body.
fn names(s: &str) -> impl Iterator<Item = String> {
    s.split('&')
        .filter_map(|p| p.split('=').next())
        .map(|n| dec(n).to_ascii_lowercase())
}

/// Whether the request changes something of a signed-in user's. A `GET` counts only when it carries a new password
/// twice (password change forms are sometimes `GET`); a login and a search change nothing of theirs.
fn changes_something(method: &str, target: &str, body: &str) -> bool {
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let params: Vec<String> = names(query).chain(names(body)).collect();
    let passwords = params
        .iter()
        .filter(|n| n.contains("pass") || n.contains("pwd"))
        .count();
    let path = path.to_ascii_lowercase();
    let login = ["login", "signin", "sign-in", "sign_in"]
        .iter()
        .any(|k| path.contains(k));
    let search = params
        .iter()
        .any(|n| matches!(n.as_str(), "q" | "search" | "query"));
    match method {
        "GET" => passwords >= 2,
        "POST" | "PUT" | "PATCH" | "DELETE" => !login && !search,
        _ => false,
    }
}

pub(crate) async fn csrf_check(sh: &Shared, req: &Req) {
    let mut raw = req.bytes(None);
    // Only a session login puts its own cookie in place of the request's.
    if let Some(s) = &sh.session {
        let Ok((identity, _)) = s.headers().await else {
            return;
        };
        raw = bosun_auth::with_identity(&raw, &identity);
    }
    let Some((head, body)) = split(&raw) else {
        return;
    };
    let target = head[0].split(' ').nth(1).unwrap_or("").to_string();
    let content = header(&head, "content-type").unwrap_or("").to_ascii_lowercase();
    // Another site's page can send these without asking; anything else needs the server's permission first.
    let form_shaped = content.is_empty()
        || content.starts_with("application/x-www-form-urlencoded")
        || content.starts_with("multipart/form-data")
        || content.starts_with("text/plain");
    let text = if content.starts_with("multipart/") {
        std::borrow::Cow::Borrowed("")
    } else {
        String::from_utf8_lossy(body)
    };
    if !changes_something(req.method(), &target, &text)
        || !form_shaped
        || header(&head, "authorization").is_some()
        || header(&head, "x-requested-with").is_some()
        || csrf::find_slot(&raw).is_some()
    {
        return;
    }
    let cookies = header(&head, "cookie").unwrap_or("");
    let (session, other): (Vec<&str>, Vec<&str>) = cookies
        .split(';')
        .map(str::trim)
        .filter(|c| !c.is_empty())
        .partition(|c| session_name(c.split('=').next().unwrap_or("")));
    if session.is_empty() {
        return;
    }
    // `Lax` still sends the cookie when another site sends its visitor to a `GET` address.
    let get = req.method() == "GET";
    let path = target.split('?').next().unwrap_or("");
    let once = format!("csrf {} {path}", req.method());
    // A crawler also records a `GET` form without its button, which the page ignores: on a test system, a request
    // answered exactly like the bare page does nothing, and another form of it may.
    if sh.opts.test_system && get {
        let blank = req.as_page_get().without_query();
        let (Some(nothing), Some(own)) = (
            sh.send(&blank, blank.bytes(None)).await,
            sh.send(req, req.bytes(None)).await,
        ) else {
            return;
        };
        if own.status == nothing.status && own.body == nothing.body {
            return;
        }
    }
    if !sh.first_once(&once, req) {
        return;
    }
    // Ask for the page without the session (other cookies kept) to see how the server sets the session cookie.
    let Some((mut probe, _)) = split(&req.as_page_get().bytes(None)).map(|(h, b)| (h, b.to_vec())) else {
        return;
    };
    without(&mut probe, "cookie");
    without(&mut probe, "authorization");
    if !other.is_empty() {
        probe.push(format!("Cookie: {}", other.join("; ")));
    }
    let Some(anon) = sh.send_anonymous(req, join(&probe, b"")).await else {
        return;
    };
    let protected = cookie_attributes(&anon).iter().any(|(name, attributes)| {
        session.iter().any(|c| c.split('=').next() == Some(name.as_str()))
            && attributes
                .iter()
                .any(|a| a == "samesite=strict" || (a == "samesite=lax" && !get))
    });
    if protected {
        return;
    }
    let mut confidence = Confidence::Tentative;
    let mut flow = anon.flow_id;
    if sh.opts.test_system {
        let Some(own) = sh.send(req, req.bytes(None)).await else {
            return;
        };
        let Some((mut forged, rest)) = split(&req.bytes(None)).map(|(h, b)| (h, b.to_vec())) else {
            return;
        };
        without(&mut forged, "origin");
        without(&mut forged, "referer");
        forged.push(format!("Origin: {FOREIGN}"));
        forged.push(format!("Referer: {FOREIGN}/"));
        let Some(theirs) = sh.send(req, join(&forged, &rest)).await else {
            return;
        };
        flow = theirs.flow_id;
        if (200..400).contains(&own.status) {
            let same = theirs.status == own.status
                && bosun_auth::similarity(own.body.as_bytes(), theirs.body.as_bytes()) >= 90;
            if !same {
                return;
            }
            confidence = Confidence::Firm;
        }
    }
    report_at(
        sh,
        req,
        "request".into(),
        flow,
        Hit {
            check: CSRF,
            title: "Cross-site request forgery",
            severity: Severity::Medium,
            confidence,
            payload: format!("Origin: {FOREIGN}"),
            detail: "This request changes something, is signed in by a cookie that another site's page can make its \
                     visitor's browser send, and carries no anti-forgery token."
                .into(),
            remediation: "Require a per-session anti-forgery token, and set the session cookie SameSite=Lax or Strict. Change nothing on a GET.",
            cwe: 352,
        },
    );
}
