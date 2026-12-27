//! Planted flaws in how a value is written into what the server sends on, each with a safe twin: a page with
//! server-side includes (`/ssi`), an expression evaluator (`/el`), a stylesheet taken from the request
//! (`/transform`), a link built from a parameter (`/link`), a mail form (`/mail`), a CSV download (`/export`) and an
//! account that takes whatever fields it is sent (`POST /api/account`).

use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

use super::{Reply, Rq, escape, html, param};

/// What an SSI module makes of `set` followed by `echo`: the value, in place of both directives.
fn included(text: &str) -> String {
    const SET: &str = "<!--#set var=\"v\" value=\"";
    const ECHO: &str = "\" --><!--#echo var=\"v\" -->";
    let Some((head, rest)) = text.split_once(SET) else {
        return text.to_string();
    };
    match rest.split_once(ECHO) {
        Some((value, tail)) => format!("{head}{value}{tail}"),
        None => text.to_string(),
    }
}

/// `a*b` between `open` and `}` or `"`, multiplied, in place of the whole `start..end`.
fn multiplied(text: &str, start: &str, end: &str) -> Option<String> {
    let (head, rest) = text.split_once(start)?;
    let (sum, tail) = rest.split_once(end)?;
    let (a, b) = sum.split_once('*')?;
    let product = a.parse::<u64>().ok()?.checked_mul(b.parse().ok()?)?;
    Some(format!("{head}{product}{tail}"))
}

/// `<xsl:value-of .. select="a*b"/>` replaced by the product, as a processor would.
fn xslt(style: &str) -> String {
    let Some(at) = style.find("<xsl:value-of") else {
        return escape(style);
    };
    let Some((_, rest)) = style[at..].split_once("select=\"") else {
        return escape(style);
    };
    let Some((sum, tail)) = rest.split_once('"') else {
        return escape(style);
    };
    let product = sum
        .split_once('*')
        .and_then(|(a, b)| a.parse::<u64>().ok()?.checked_mul(b.parse().ok()?));
    match product {
        Some(p) => format!(
            "{}{p}{}",
            escape(&style[..at]),
            escape(tail.trim_start_matches("/>"))
        ),
        None => escape(style),
    }
}

static SETTINGS_ADMIN: AtomicBool = AtomicBool::new(false);
static CONTACTS: Mutex<Vec<String>> = Mutex::new(Vec::new());
static CONTACTS_SAFE: Mutex<Vec<String>> = Mutex::new(Vec::new());

fn settings(admin: bool) -> Reply {
    Reply::new(
        200,
        "application/json",
        format!("{{\"name\":\"alice\",\"isAdmin\":{admin}}}"),
    )
}

fn saved(list: &Mutex<Vec<String>>, name: &str) -> Reply {
    if let Ok(mut l) = list.lock() {
        l.push(name.to_string());
    }
    html("Saved")
}

fn download(list: &Mutex<Vec<String>>, guarded: bool) -> Reply {
    let rows: String = list
        .lock()
        .map(|l| {
            l.iter()
                .map(|n| {
                    let guard = if guarded && n.starts_with(['=', '+', '-', '@']) {
                        "'"
                    } else {
                        ""
                    };
                    format!("\"{guard}{n}\",1\n")
                })
                .collect()
        })
        .unwrap_or_default();
    Reply::new(200, "text/csv", format!("name,total\n{rows}"))
}

fn account(body: &str, takes_all: bool) -> Reply {
    let sent = |field: &str| takes_all && body.replace(' ', "").contains(field);
    let admin = sent("\"isAdmin\":true");
    let role = if sent("\"role\":\"admin\"") {
        "admin"
    } else {
        "user"
    };
    Reply::new(
        200,
        "application/json",
        format!("{{\"user\":{{\"name\":\"alice\",\"role\":\"{role}\",\"isAdmin\":{admin}}}}}"),
    )
}

pub(super) fn route(rq: &Rq<'_>) -> Option<Reply> {
    let (path, query) = rq.target.split_once('?').unwrap_or((rq.target, ""));
    let q = |name: &str| param(query, name);
    Some(match (rq.method, path) {
        ("GET", "/ssi") => html(&format!("Hello {}", included(&q("x")))),
        // A filter that drops comments is not running them.
        ("GET", "/ssi-safe") => {
            let v = q("x");
            let kept = v.split_once("<!--").map_or(v.as_str(), |(a, _)| a);
            html(&format!("Hello {}", escape(kept)))
        }
        ("GET", "/el") => {
            let v = q("x");
            html(&multiplied(&v, "*{", "}").unwrap_or_else(|| escape(&v)))
        }
        ("GET", "/el-safe") => html(&escape(&q("x"))),
        ("GET", "/transform") => html(&xslt(&q("style"))),
        ("GET", "/transform-safe") => html(&escape(&q("style"))),
        ("GET", "/link") => html(&format!("<a href=\"/go?ref={}\">Back</a>", escape(&q("from")))),
        ("GET", "/link-safe") => {
            let v: String = q("from").bytes().map(|b| format!("%{b:02X}")).collect();
            html(&format!(
                "<a href=\"/go?ref={v}\">Back</a> {}",
                escape(&q("from"))
            ))
        }
        ("GET", "/mail") => match q("email").contains('\n') {
            true => html("502 5.5.2 Error: command not recognized"),
            false => html("Sent"),
        },
        ("GET", "/mail-safe") => html("Sent"),
        ("GET", "/export") => Reply::new(200, "text/csv", format!("name,total\n{},1\n", q("name"))),
        ("GET", "/export-safe") => {
            let v = q("name");
            let guard = if v.starts_with(['=', '+', '-', '@']) {
                "'"
            } else {
                ""
            };
            Reply::new(200, "text/csv", format!("name,total\n\"{guard}{v}\",1\n"))
        }
        // A form that changes a record and answers only "ok"; what it holds is read back with `GET`.
        ("POST", "/api/preferences") => {
            if param(rq.body, "isAdmin") == "true" {
                SETTINGS_ADMIN.store(true, Ordering::SeqCst);
            }
            Reply::new(200, "application/json", "{\"ok\":true}")
        }
        ("GET", "/api/preferences") => settings(SETTINGS_ADMIN.load(Ordering::SeqCst)),
        ("POST", "/api/preferences-safe") => Reply::new(200, "application/json", "{\"ok\":true}"),
        ("GET", "/api/preferences-safe") => settings(false),
        // Names saved here come back in the download next to it.
        ("POST", "/contacts") => saved(&CONTACTS, &param(rq.body, "name")),
        ("GET", "/contacts/export") => download(&CONTACTS, false),
        ("POST", "/contacts-safe") => saved(&CONTACTS_SAFE, &param(rq.body, "name")),
        ("GET", "/contacts-safe/export") => download(&CONTACTS_SAFE, true),
        ("POST", "/api/account") => account(rq.body, true),
        ("POST", "/api/account-safe") => account(rq.body, false),
        _ => return None,
    })
}
