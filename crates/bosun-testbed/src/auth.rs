//! The logged-in area: a login form, per-user orders, and two planted access-control bugs (with safe twins).
//!
//! - `POST /login` (`user=`, `pass=`) sets `sid=` and redirects to `/app`; users are `alice`/`alicepw`,
//!   `bob`/`bobpw` and `admin`/`adminpw`. `POST /logout` ends the session; `POST /auth/expire` ends every one (a
//!   test hook for re-authentication).
//! - `GET /app` greets the user and links to their own first order and the pages below, or redirects to `/login`
//!   without a session. `/login` links to `/app/help`, which is public.
//! - `GET /app/report` is private by intent and answers without a session (missing authentication); `/app/report-safe`
//!   needs one. `GET /app/any/{id}` answers anyone with the same page whatever the id: nothing to report.
//! - `GET /app/orders/{id}`: orders 1 and 2 are alice's, 3 and 4 are bob's. Any signed-in user can read any (IDOR);
//!   `/app/orders-safe/{id}` checks the owner.
//! - `GET /app/admin/users`: needs a session but not the admin role (vertical bypass); `/app/admin-safe/users`
//!   checks the role.
//! - `GET /app/ledger` exists only for a signed-in session (404 otherwise), for signed-in discovery.
//! - `POST /login` with `remember=1` also sets an `rt=` refresh cookie. `POST /auth/expire-access` ends every session
//!   but keeps the refresh tokens; `POST /auth/refresh` with a valid `rt=` cookie sets a new `sid=` (the user is not
//!   asked for a password), and answers 401 for an unknown token.
//! - `GET /csrf/login` is a login page with a hidden `token` field and a matching `csrf=` cookie; `POST /csrf/login`
//!   is `POST /login` that answers 403 unless the form's `token` equals the `csrf=` cookie.
//! - `GET /api/token` returns a bearer token for a session; `GET /api/me` accepts `Authorization: Bearer`.

use super::{Reply, Rq, State, html};

const USERS: &[(&str, &str)] = &[("alice", "alicepw"), ("bob", "bobpw"), ("admin", "adminpw")];
const ORDERS: &[(u32, &str, &str)] = &[
    (1, "alice", "2 x anchor chain"),
    (2, "alice", "1 x sextant"),
    (3, "bob", "40 m of rope"),
    (4, "bob", "1 x brass bell"),
];

fn form(body: &str, key: &str) -> String {
    super::param(body, key)
}

/// The user a request is signed in as, from the `sid` cookie or a bearer token.
fn user_of(rq: &Rq<'_>, st: &State) -> Option<String> {
    let cookie = rq.header("cookie");
    let sid = cookie
        .split(';')
        .filter_map(|c| c.trim().split_once('='))
        .find(|(k, _)| *k == "sid")
        .map(|(_, v)| v.to_string())
        .or_else(|| {
            rq.header("authorization")
                .strip_prefix("Bearer ")
                .map(str::to_string)
        })?;
    sessions(st)
        .iter()
        .find(|(t, _)| *t == sid)
        .map(|(_, u)| u.clone())
}

fn sessions(st: &State) -> std::sync::MutexGuard<'_, Vec<(String, String)>> {
    st.sessions
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn login_required() -> Reply {
    Reply::new(302, "text/html", "login required").header("Location: /login")
}

fn login(rq: &Rq<'_>, st: &State) -> Reply {
    let (u, p) = (form(rq.body, "user"), form(rq.body, "pass"));
    if !USERS.iter().any(|(n, pw)| *n == u && *pw == p) {
        return Reply::new(401, "text/html", "bad credentials");
    }
    let n = st.seq.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let sid = format!("s{n:x}{:x}", u.len() * 7919 + n as usize * 104729);
    let remember = form(rq.body, "remember") == "1";
    sessions(st).push((sid.clone(), u.clone()));
    let mut r = Reply::new(302, "text/html", "ok").header(format!("Set-Cookie: sid={sid}; Path=/; HttpOnly"));
    if remember {
        let rt = format!("r{sid}");
        refresh_tokens(st).push((rt.clone(), u));
        r = r.header(format!("Set-Cookie: rt={rt}; Path=/; HttpOnly"));
    }
    r.header("Location: /app")
}

fn refresh_tokens(st: &State) -> std::sync::MutexGuard<'_, Vec<(String, String)>> {
    st.refresh_tokens
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn refresh(rq: &Rq<'_>, st: &State) -> Reply {
    let rt = rq
        .header("cookie")
        .split(';')
        .filter_map(|c| c.trim().strip_prefix("rt="))
        .next()
        .unwrap_or("")
        .to_string();
    let Some(user) = refresh_tokens(st)
        .iter()
        .find(|(t, _)| *t == rt)
        .map(|(_, u)| u.clone())
    else {
        return Reply::new(401, "text/html", "bad refresh token");
    };
    let n = st.seq.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let sid = format!("f{n:x}{:x}", user.len() * 7919 + n as usize * 104729);
    sessions(st).push((sid.clone(), user));
    Reply::new(200, "text/html", "refreshed").header(format!("Set-Cookie: sid={sid}; Path=/; HttpOnly"))
}

fn orders(rq: &Rq<'_>, st: &State, id: &str, check_owner: bool) -> Reply {
    let Some(me) = user_of(rq, st) else {
        return login_required();
    };
    let Some((_, owner, what)) = ORDERS.iter().find(|(i, ..)| id.parse() == Ok(*i)) else {
        return Reply::new(404, "text/html", "no such order");
    };
    if check_owner && *owner != me && me != "admin" {
        return Reply::new(403, "text/html", "forbidden");
    }
    html(&format!("Order {id} for {owner}: {what}"))
}

const REPORT: &str = "Quarterly report for alice: 12 open invoices, 3 overdue, owed by the harbour office.";

const STAFF: &str = "Staff list: harbour master Ines Calder, deck chief Tomas Verne, quartermaster Liv Aas, \
    purser Noor Haddad, pilot Sam Okafor, rigger Petra Lind, cook Yusuf Demir, surgeon Mara Quint.";

fn home(user: &str) -> Reply {
    let own = ORDERS.iter().find(|(_, o, _)| *o == user).map_or(1, |(i, ..)| *i);
    let staff = if user == "alice" {
        "<a href=\"/app/staff\">staff</a>"
    } else {
        ""
    };
    html(&format!(
        "Welcome {user} {staff} <a href=\"/app/orders/{own}\">order</a> <a href=\"/app/orders-safe/{own}\">safe order</a> \
         <a href=\"/app/report\">report</a> <a href=\"/app/report-safe\">safe report</a> \
         <a href=\"/app/help\">help</a> <a href=\"/app/any/7\">any</a>"
    ))
}

fn admin(rq: &Rq<'_>, st: &State, check_role: bool) -> Reply {
    let Some(me) = user_of(rq, st) else {
        return login_required();
    };
    if check_role && me != "admin" {
        return Reply::new(403, "text/html", "forbidden");
    }
    html("Users: alice, bob, admin")
}

pub fn route(rq: &Rq<'_>, st: &State) -> Option<Reply> {
    let path = rq.target.split_once('?').map_or(rq.target, |(p, _)| p);
    Some(match (rq.method, path) {
        ("GET", "/login") => html(
            "<form method=\"post\" action=\"/login\"><input name=\"user\"><input type=\"password\" name=\"pass\"></form><a href=\"/app/help\">help</a>",
        ),
        ("POST", "/login") => login(rq, st),
        ("GET", "/csrf/login") => {
            let n = st.seq.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let t = format!("t{n:x}z{:x}", n as usize * 7919 + 17);
            html(&format!(
                "<form method=\"post\" action=\"/csrf/login\"><input type=\"hidden\" name=\"token\" value=\"{t}\"><input name=\"user\"><input name=\"pass\"></form>"
            ))
            .header(format!("Set-Cookie: csrf={t}; Path=/; HttpOnly"))
        }
        ("POST", "/csrf/login") => {
            let token = form(rq.body, "token");
            let cookie = rq
                .header("cookie")
                .split(';')
                .filter_map(|c| c.trim().strip_prefix("csrf="))
                .next()
                .unwrap_or("");
            if token.is_empty() || token != cookie {
                return Some(Reply::new(403, "text/html", "bad token"));
            }
            login(rq, st)
        }
        ("POST", "/logout") => {
            if let Some(me) = user_of(rq, st) {
                let cookie = rq.header("cookie");
                sessions(st).retain(|(t, u)| *u != me || !cookie.contains(t.as_str()));
            }
            Reply::new(302, "text/html", "bye").header("Location: /login")
        }
        ("POST", "/auth/expire") => {
            sessions(st).clear();
            html("expired")
        }
        ("POST", "/auth/expire-access") => {
            sessions(st).clear();
            html("access tokens expired")
        }
        ("POST", "/auth/refresh") => refresh(rq, st),
        ("GET", "/app") => match user_of(rq, st) {
            Some(u) => home(&u),
            None => login_required(),
        },
        ("GET", "/app/help") => html("Help: how orders are numbered, and whom to write to."),
        ("GET", "/app/report") => html(REPORT),
        ("GET", "/app/report-safe") => match user_of(rq, st) {
            Some(_) => html(REPORT),
            None => login_required(),
        },
        // Alice's home links it; any signed-in user can read it, under their own name.
        ("GET", "/app/staff") => match user_of(rq, st) {
            Some(u) => html(&format!("Signed in as {u}. {STAFF}")),
            None => login_required(),
        },
        ("GET", p) if p.starts_with("/app/any/") => {
            html("Nothing to see here: the same page for every number.")
        }
        ("GET", "/api/token") => match user_of(rq, st) {
            Some(_) => html(
                rq.header("cookie")
                    .split(';')
                    .filter_map(|c| c.trim().strip_prefix("sid="))
                    .next()
                    .unwrap_or(""),
            ),
            None => Reply::new(401, "text/html", "unauthorised"),
        },
        ("GET", "/api/me") => match user_of(rq, st) {
            Some(u) => Reply::new(200, "application/json", format!("{{\"user\":\"{u}\"}}")),
            None => Reply::new(401, "application/json", "{\"error\":\"unauthorised\"}"),
        },
        ("GET", p) if p.starts_with("/app/orders/") => orders(rq, st, &p[12..], false),
        ("GET", p) if p.starts_with("/app/orders-safe/") => orders(rq, st, &p[17..], true),
        // Not linked from anywhere, and a plain 404 without a session: only a signed-in discovery run finds it.
        ("GET", "/app/ledger") => match user_of(rq, st) {
            Some(_) => html("Ledger: 12 open invoices"),
            None => return None,
        },
        ("GET", "/app/admin/users") => admin(rq, st, false),
        ("GET", "/app/admin-safe/users") => admin(rq, st, true),
        _ => return None,
    })
}
