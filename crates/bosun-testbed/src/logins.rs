//! Planted login weaknesses, with a safe twin. `/portal/login` accepts `admin`/`admin`, says whether the user or
//! the password was wrong and never locks. `/portal-safe/login` has a strong password, answers every failure alike
//! and locks a name after five. `GET /portal/brute` accepts `admin`/`password` and shows the form again either way.

use std::collections::HashMap;
use std::sync::Mutex;

use super::{Reply, Rq, escape, html, param};

const FORM: &str = "<form method=post><input name=user><input type=password name=pass></form>";

fn tries(rq: &Rq, name: &str) -> u32 {
    // Counted per testbed (its `Host` names the port), so parallel tests do not lock each other out.
    static TRIES: Mutex<Option<HashMap<String, u32>>> = Mutex::new(None);
    let mut t = TRIES.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let n = t
        .get_or_insert_with(HashMap::new)
        .entry(format!("{} {name}", rq.header("host")))
        .or_insert(0);
    *n += 1;
    *n
}

/// The session a request belongs to, told apart by testbed as well.
fn session(rq: &Rq) -> String {
    format!("{} {}", rq.header("host"), rq.header("cookie"))
}

fn tokens() -> std::sync::MutexGuard<'static, std::collections::BTreeMap<String, String>> {
    static TOKENS: Mutex<std::collections::BTreeMap<String, String>> =
        Mutex::new(std::collections::BTreeMap::new());
    TOKENS.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

pub(super) fn route(rq: &Rq) -> Option<Reply> {
    let (path, query) = rq.target.split_once('?').unwrap_or((rq.target, ""));
    let field = |n: &str| param(rq.body, n);
    Some(match (rq.method, path) {
        ("GET", "/portal/login" | "/portal2/login" | "/portal/users" | "/portal-safe/login") => html(FORM),
        // A hardened login with a minimum length: a short password is answered differently, right or wrong.
        ("GET", "/portal-short/login") => html(FORM),
        ("POST", "/portal-short/login") => {
            if field("pass").len() < 8 {
                html(&format!("Password must be at least 8 characters.{FORM}"))
            } else {
                html(&format!("Invalid credentials.{FORM}"))
            }
        }
        // The weak account on a page that sends a signed-in visitor away.
        ("GET", "/portal-away/login") if rq.header("cookie").contains("sid=") => {
            Reply::new(302, "text/html", "").header("Location: /app")
        }
        ("POST", "/portal-away/login") if rq.header("cookie").contains("sid=") => {
            Reply::new(302, "text/html", "").header("Location: /app")
        }
        ("GET", "/portal-away/login") => html(FORM),
        ("POST", "/portal-away/login") if field("user") == "admin" && field("pass") == "admin" => {
            html("<h1>Dashboard</h1>")
        }
        ("POST", "/portal-away/login") => html(&format!("Invalid credentials.{FORM}")),
        // Every attempt is turned away for a stale token: it says nothing about the password.
        ("GET", "/portal-stale/login") => html(FORM),
        ("POST", "/portal-stale/login") => Reply::new(419, "text/html", "Page expired."),
        ("POST", "/portal/login" | "/portal2/login" | "/portal/users") => {
            let (u, p) = (field("user"), field("pass"));
            match (u.as_str(), p.as_str()) {
                ("admin", "admin") => html("<h1>Dashboard</h1><a href=/portal/out>Sign out</a>"),
                ("admin" | "carol", _) => html(&format!("Wrong password.{FORM}")),
                _ => html(&format!("No such user: {}.{FORM}", escape(&u))),
            }
        }
        // The same weak account behind a one-time token the server keeps for each session.
        ("GET", "/portal-token/login") => {
            let t = format!("tk{:x}", tries(rq, "token") * 7919);
            tokens().insert(session(rq), t.clone());
            html(&format!(
                "<form method=post><input type=hidden name=csrf_token value={t}><input name=user><input type=password name=pass></form>"
            ))
        }
        ("POST", "/portal-token/login") => {
            let sent = field("csrf_token");
            if sent.is_empty() || tokens().remove(&session(rq)) != Some(sent) {
                Reply::new(403, "text/html", "bad token")
            } else if field("user") == "admin" && field("pass") == "admin" {
                html("<h1>Dashboard</h1>")
            } else {
                html("Invalid credentials.")
            }
        }
        ("POST", "/portal-safe/login") => {
            let (u, p) = (field("user"), field("pass"));
            if u == "admin" && p == "b7#kQ2!vXz-long" {
                html("<h1>Dashboard</h1>")
            } else if tries(rq, &u) > 5 {
                Reply::new(429, "text/html", "Too many attempts. Try again later.")
            } else {
                html(&format!("Invalid credentials for {}.{FORM}", escape(&u)))
            }
        }
        // Acts only when its button was pressed; its menu names words a lockout page would use.
        ("GET", "/portal/brute") => {
            let (u, p) = (param(query, "username"), param(query, "password"));
            let said = if !query.contains("Login=") {
                ""
            } else if u == "admin" && p == "password" {
                "<p>Welcome to the protected area, admin</p>"
            } else {
                "<pre>Username and/or password incorrect.</pre>"
            };
            html(&format!(
                "<ul><li><a href=/captcha>Insecure CAPTCHA</a></li><li><a href=/help>Locked out? Try again later</a></li></ul>\
                 <form method=get><input name=username><input type=password name=password><input type=submit name=Login></form>{said}"
            ))
        }
        _ => return None,
    })
}
