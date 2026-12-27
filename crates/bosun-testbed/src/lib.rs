//! The testbed: a tiny HTTP server with planted vulnerabilities and matching safe twins, so tests of the crawler and
//! the active scanner have exact answers. It holds no data.
//!
//! Planted (the scanner must find these):
//! - `GET /search?q=` reflects `q` into HTML unescaped (reflected XSS);
//! - `GET /item?id=` answers a database error page when `id` holds a quote (SQL injection, error based);
//! - `POST /comment` (form field `text`) and `POST /api/echo` (JSON `{"name": ...}`) reflect unescaped;
//! - `GET /prefs` reflects the `theme` cookie unescaped;
//! - `GET /files/<name>` reflects the last path segment unescaped;
//! - `GET /user?id=` evaluates `AND a=b` conditions in the id (SQL injection, boolean blind);
//! - `GET /report?id=` sleeps for `SLEEP(n)`, `pg_sleep(n)` or `WAITFOR DELAY '0:0:n'` in the id (SQL injection, time);
//! - `GET`/`POST /guestbook` (form field `msg`) stores unescaped and lists everything (stored XSS);
//! - `GET /render?name=` evaluates `{{a*b}}` and `${a*b}` (template injection);
//! - `GET /ping?host=` runs `;`, `|`, `&` and `$(..)` commands, `echo` and `sleep` (OS command injection); and `/ping-blind` runs them but prints nothing (only the delay shows);
//! - `GET /download?file=` reads from a virtual file system without checking `..` (path traversal);
//! - `GET /open?file=` opens the file it is given and says only whether that worked (path traversal found by the answer changing between a path that exists and one that does not); `/open-safe` opens its own file;
//! - `GET /download-enc?file=` is `/download` printing the file with every punctuation mark as a character reference (`root&#x3a;x&#x3a;0`), like an ESAPI-encoded page; `/download-enc-safe` checks the name;
//! - `POST /download-hdr` reads the file name from the `X-File` request header and `POST /download-cookie` from the `dlfile` cookie (printed as in `/download-enc`); `/download-cookie-form` is a form page that names that cookie in its text; each has a `-safe` twin that checks the name;
//! - `POST /lab/set` (form field `id`) sets the cookie `id`, which `GET /lab/view` reads like `/user` reads its `id` (boolean blind SQL injection in a cookie the page never sets itself); `/lab-safe/*` keeps the digits;
//! - `GET /sqlecho?name=` runs `SELECT .. WHERE name='<name>'`, prints the query (HTML-encoded) with the rows or "No results", and answers a 500 with a Spring-style `BadSqlGrammarException` when the quotes are unbalanced; `/sqlecho-safe` doubles the quotes;
//! - `GET /fetch?url=` fetches the URL in the background and answers the same page either way (blind SSRF; `/fetch-safe`);
//! - blind, out-of-band (see `oast.rs`): `GET /blind-cmd?addr=`, `GET /blind-sql?id=`, `POST /blind-xml` (entities), `POST /blind-xml-xinclude`, `POST /blind-xml-dtd` (external DTD), `POST /api/convert-blind` (XML chosen by the `Content-Type`) and `POST /blind-note` (form field `text`), each with a `-safe` twin;
//! - `GET /go?url=` redirects anywhere (open redirect);
//! - `GET /lang?set=` writes the value into a `Set-Cookie` header as it is (CRLF injection);
//! - `GET /api/profile` reflects `Origin` and allows credentials (CORS);
//! - `GET /reset` builds a link from `X-Forwarded-Host` or `Host` (Host header attack).
//!
//! WP-63 polish pages (see `extra.rs`): `/profile` (a signed-in page that answers for `;`, `%2f` and `%0a` after its
//! name, not for an extra segment), `/cached-alt` (cache poisoning through `X-HTTP-Host-Override`, `X-Original-Host`
//! or `Forwarded`), `POST /likes` (a counter that loses updates; `/likes-safe`), `/oauth2/authorize` (no `state`, no
//! PKCE, the implicit flow; `/oauth2-safe/authorize` requires all three), and `Framing::ClTeObfuscated`.
//!
//! More planted issues, each with a safe twin (see `extra.rs`): `GET /cached` (a cache in front of a page that builds a link from `X-Forwarded-Host`, keyed by URL only: cache poisoning; `/cached-safe` keys on the header too), `POST /xml/import` (XXE; `/xml/import-blind` shows only errors; `/xml/import-safe`),
//! `POST /upload` (any file type; `/upload-safe`), `GET /api/jwt` (accepts `alg: none`, signed with a weak secret),
//! `/api/jwt-unsigned` (never checks the signature; `/api/jwt-safe`), `/api/jwt-rs` (RS256 key confusion, key at
//! `/.well-known/jwks.json`; `/api/jwt-rs-safe`), `/api/jwt-jwk` (trusts a `jwk` header; `/api/jwt-jwk-safe`), `/internal/console` (answers for any `Host`, so it is open to DNS rebinding; `/internal/console-safe` answers 421 to a `Host` that is not its own), `/api/jwt-jku` (fetches the key set named by a `jku` or `x5u` header, blind; `/api/jwt-jku-safe`), `GET /session/restore?data=` (deserialization
//! errors; `/session/restore-safe`), `POST /api/settings` (prototype pollution; `/api/settings-safe`),
//! `POST /xml/import-param` (parameter entities only, error shown), `/xml/import-xinclude` (no DOCTYPE, XInclude
//! included), `POST /api/convert` (JSON, but XML with entities when the `Content-Type` says so; `/api/convert-safe`),
//! `GET /api/jwt-kid` (the `kid` is read as a path; `/api/jwt-kid-safe`),
//! `POST /graphql` (introspection, suggestions, batching, aliases, directives, GET and form requests, stack traces in errors, no depth or cost limit; `/graphql-safe`), `GET /session/start` (cookie
//! without flags, adopts a client's session id; `/session/start-safe`), and [`start_tls`] servers (expired,
//! self-signed, legacy protocols and ciphers; `Good` is the twin). With the `legacy-tls` feature, `start_legacy_tls`
//! completes real handshakes at TLS 1.0, TLS 1.1 and with the NULL cipher, and `Modern` is its safe twin; with
//! `legacy-tls-vendored` it also serves SSLv3, RC4 and 3DES.
//! - Other body formats (WP-54), each reflecting a decoded value unescaped, with a `-safe` twin that escapes:
//!   `POST /xml/echo` (the `id` attribute and the `<name>` text), `POST /multipart/echo` (text part `name`),
//!   `GET /nested/b64?token=` (Base64 text), `GET /nested/json?filter=` (JSON, `/user/name`), `GET /nested/b64json?data=`
//!   (Base64 of that JSON) and `POST /graphql-vars` (variable `name`).
//! - The logged-in area (see `auth.rs`): `POST /login`, `/app`, `/app/orders/{id}` (IDOR; `/app/orders-safe/{id}`),
//!   `/app/admin/users` (no role check; `/app/admin-safe/users`), `/api/token` and `/api/me` (bearer), `POST /auth/refresh` (a refresh token renews an expired session).
//!
//! SQL injection fingerprint targets (WP-83, see `sqlsim.rs`): `/sqli/error/{mysql,pg,mssql}`, `/sqli/blind/{mysql,pg,mssql,sqlite}` and `/sqli/time/{mysql,pg,mssql}`, `/sqli/diff/*` and `/sqli/diffstr/*` (pages that carry a nonce and need no error), and `-hdr` variants that send a stack's headers, each with a `-safe` twin. They hold no tables.
//!
//! Safe twins (the scanner must stay quiet): `GET /greet?name=` escapes, `GET /safe?id=` never errors, and
//! `/user-safe`, `/report-safe`, `/notes`, `/render-safe`, `/ping-safe`, `/download-safe`, `/go-safe`, `/lang-safe`,
//! `/api/profile-safe` (allow list), `/api/public` (`*` without credentials) and `/reset-safe`.

mod acme;
mod auth;
mod bodies;
mod eval;
mod extra;
mod forms;
mod found;
mod h2;
mod h3;
mod hosts;
mod jwtkeys;
#[cfg(feature = "legacy-tls")]
mod legacytls;
mod logins;
mod markup;
mod oast;
mod smuggle;
mod unlinked;
pub use h2::{Downgrade, start_secure, start_secure_with};
pub use h3::start_h3;
pub use smuggle::{Framing, framing_addr, start_desync, start_framing};
mod sqlsim;

pub use acme::{AcmeMock, AcmeOptions, AcmeStats, start_acme};
pub use extra::{STRONG_SECRET, TlsKind, jwt_hs256, jwt_hs256_kid, start_tls};
pub use jwtkeys::{RS256_TOKEN, RSA_N, RSA_PUBLIC_PEM};
#[cfg(feature = "legacy-tls")]
pub use legacytls::{LegacyKind, start_legacy_tls};

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

/// What a running testbed lets the test see.
#[derive(Clone)]
pub struct Testbed {
    pub addr: SocketAddr,
    hits: Arc<Mutex<Vec<String>>>,
}

impl Testbed {
    pub(crate) fn from_parts(addr: SocketAddr, hits: Arc<Mutex<Vec<String>>>) -> Self {
        Self { addr, hits }
    }

    /// Every request line the server has seen, `METHOD target`, in order.
    pub fn hits(&self) -> Vec<String> {
        self.hits
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }
}

/// Start the testbed on `bind` (use `127.0.0.1:0` for a free port). `external` is a URL the home page links to,
/// for testing that a crawl or scan does not leave the scope.
pub async fn start(bind: &str, external: Option<String>) -> std::io::Result<Testbed> {
    start_with_fetch(bind, external, None).await
}

/// [`start`], and `/.well-known/openid-configuration` answers with a provider document that has weak options.
pub async fn start_with_oidc(bind: &str) -> std::io::Result<Testbed> {
    spawn(bind, None, None, true, None, None).await
}

/// [`start`], with a root that allows risky methods and serves management consoles (`exposed`), or with
/// harmless pages at the same addresses.
pub async fn start_with_consoles(bind: &str, exposed: bool) -> std::io::Result<Testbed> {
    spawn(bind, None, None, false, Some(exposed), None).await
}

/// [`start`], with `/mail-blind?email=` handing its messages to the mail server at `mail_to`.
pub async fn start_with_mail(bind: &str, mail_to: SocketAddr) -> std::io::Result<Testbed> {
    spawn(bind, None, None, false, None, Some(mail_to)).await
}

/// [`start`], with `/fetch?url=` (a blind SSRF) connecting to `fetch_to` for any `http://` URL it is given.
pub async fn start_with_fetch(
    bind: &str,
    external: Option<String>,
    fetch_to: Option<SocketAddr>,
) -> std::io::Result<Testbed> {
    spawn(bind, external, fetch_to, false, None, None).await
}

async fn spawn(
    bind: &str,
    external: Option<String>,
    fetch_to: Option<SocketAddr>,
    oidc: bool,
    consoles: Option<bool>,
    mail_to: Option<SocketAddr>,
) -> std::io::Result<Testbed> {
    let l = TcpListener::bind(bind).await?;
    let addr = l.local_addr()?;
    let hits: Arc<Mutex<Vec<String>>> = Arc::default();
    let log = hits.clone();
    let state = Arc::new(State {
        fetch_to,
        oidc,
        consoles,
        mail_to,
        ..State::default()
    });
    tokio::spawn(async move {
        loop {
            let Ok((s, _)) = l.accept().await else { return };
            tokio::spawn(conn(s, log.clone(), external.clone(), state.clone()));
        }
    });
    Ok(Testbed { addr, hits })
}

fn decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'+' => out.push(b' '),
            b'%' if b
                .get(i + 1..i + 3)
                .is_some_and(|h| h.iter().all(u8::is_ascii_hexdigit)) =>
            {
                out.push(u8::from_str_radix(&s[i + 1..i + 3], 16).unwrap_or(b'?'));
                i += 2;
            }
            c => out.push(c),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn param(q: &str, name: &str) -> String {
    q.split('&')
        .filter_map(|p| p.split_once('='))
        .find(|(k, _)| decode(k) == name)
        .map(|(_, v)| decode(v))
        .unwrap_or_default()
}

fn escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

/// Escape only the characters in `which`, as a sloppy or context-blind encoder does.
fn escape_some(s: &str, which: &str) -> String {
    s.chars()
        .map(|c| match c {
            _ if !which.contains(c) => c.to_string(),
            '&' => "&amp;".into(),
            '<' => "&lt;".into(),
            '>' => "&gt;".into(),
            '"' => "&quot;".into(),
            _ => "&#39;".into(),
        })
        .collect()
}

/// Pull `"name":"value"` out of a flat JSON object (enough for the testbed; only `\"` and `\\` are unescaped).
fn json_name(body: &str) -> String {
    let Some((_, r)) = body.split_once("\"name\"") else {
        return String::new();
    };
    let Some((_, r)) = r.split_once('"') else {
        return String::new();
    };
    let mut out = String::new();
    let mut it = r.chars();
    while let Some(c) = it.next() {
        match c {
            '"' => break,
            '\\' => out.extend(it.next()),
            c => out.push(c),
        }
    }
    out
}

/// What the testbed remembers between requests: the two guest books.
#[derive(Default)]
struct State {
    guestbook: Mutex<Vec<String>>,
    notes: Mutex<Vec<String>>,
    /// The properties a polluted `__proto__` gave every object (`/api/settings`).
    proto: Mutex<Vec<(String, String)>>,
    seq: std::sync::atomic::AtomicU64,
    /// Signed-in sessions: (token, user), see `auth.rs`.
    sessions: Mutex<Vec<(String, String)>>,
    /// Refresh tokens: (token, user), see `auth.rs`.
    refresh_tokens: Mutex<Vec<(String, String)>>,
    /// Pages a shared cache holds, by key (`/cached`, see `extra.rs`).
    cache: Mutex<std::collections::HashMap<String, String>>,
    /// Whether `/.well-known/openid-configuration` is served (a weak provider document). Off by default so a
    /// default scan of the testbed does not find it everywhere.
    oidc: bool,
    /// The host-root pages of `hosts.rs`, and whether they are the exposed ones.
    consoles: Option<bool>,
    /// When each single-use action was first claimed (the race pages).
    claims: Mutex<std::collections::HashMap<String, std::time::Instant>>,
    /// Where `/mail-blind` sends its messages; `None`: it sends none.
    mail_to: Option<SocketAddr>,
    /// Where `/fetch` connects, whatever the name (see `oast.rs`); `None`: it fetches nothing.
    fetch_to: Option<SocketAddr>,
}

struct Reply {
    status: u16,
    ct: &'static str,
    body: String,
    /// Extra header lines, written as they are (so a value with a line break splits the response).
    headers: Vec<String>,
    delay: Duration,
}

impl Reply {
    fn new(status: u16, ct: &'static str, body: impl Into<String>) -> Self {
        Self {
            status,
            ct,
            body: body.into(),
            headers: Vec::new(),
            delay: Duration::ZERO,
        }
    }

    fn header(mut self, line: impl Into<String>) -> Self {
        self.headers.push(line.into());
        self
    }
}

/// A blind target: whatever calls out in `text` is fetched in the background; the page is always the same.
fn blind(st: &State, kind: oast::Kind, text: &str) -> Reply {
    if let Some(to) = st.fetch_to {
        for url in oast::callbacks(kind, text) {
            tokio::spawn(oast::fetch(url, to));
        }
    }
    html("queued")
}

/// Pages whose own script moves a source into a sink (DOM XSS), and twins that do it safely. The pages carry no
/// server-side reflection: everything happens in the browser.
fn dom_page(name: &str) -> Reply {
    let script = match name {
        // The fragment into `innerHTML`, decoded as a client-side router would.
        "hash" => "document.getElementById('o').innerHTML = decodeURIComponent(location.hash.slice(1));",
        "hash-safe" => {
            "document.getElementById('o').textContent = decodeURIComponent(location.hash.slice(1));"
        }
        // A query parameter into `document.write`.
        "query" => {
            "var q = new URLSearchParams(location.search).get('q') || ''; document.write('<p>' + q + '</p>');"
        }
        // The same inside a list: a payload has to leave the `<select>` before its image is one.
        "select" => {
            "var q = new URLSearchParams(location.search).get('q') || ''; \
             document.write('<select><option>' + q + '</option></select>');"
        }
        // A parameter of a single-page app's route, `#/search?q=`, into `innerHTML`.
        "route" => {
            "var q = new URLSearchParams(location.hash.split('?')[1] || '').get('q') || ''; \
             document.getElementById('o').innerHTML = q;"
        }
        "route-safe" => {
            "var q = new URLSearchParams(location.hash.split('?')[1] || '').get('q') || ''; \
             document.getElementById('o').textContent = q;"
        }
        "query-safe" => {
            "var q = new URLSearchParams(location.search).get('q') || ''; \
             document.getElementById('o').textContent = q;"
        }
        // `window.name` into `eval`.
        "name" => "eval('var shown = \\'' + window.name + '\\';');",
        "name-safe" => "document.getElementById('o').textContent = window.name;",
        // A message from any window into `innerHTML`; the twin listens only to its own origin.
        "message" => {
            "addEventListener('message', e => { document.getElementById('o').innerHTML = e.data.html; });"
        }
        "message-safe" => {
            "addEventListener('message', e => { if (e.origin !== location.origin) return; \
             document.getElementById('o').innerHTML = e.data.html; });"
        }
        // The referring page's address into `innerHTML`, decoded; the twin leaves it encoded, so it cannot run.
        "referrer" => "document.getElementById('o').innerHTML = decodeURIComponent(document.referrer);",
        "referrer-safe" => "document.getElementById('o').innerHTML = document.referrer;",
        // Links a script builds: only the first hands the page it opens this tab.
        "links" => {
            "for (const [path, rel] of [['with-opener', 'opener'], ['without', 'noopener']]) { \
             const a = document.createElement('a'); a.href = 'http://other.test/' + path; a.target = '_blank'; \
             a.rel = rel; a.textContent = path; document.body.appendChild(a); }"
        }
        _ => return Reply::new(404, "text/plain", "no such page"),
    };
    html(&format!("<div id=\"o\"></div><script>{script}</script>"))
}

/// Buttons that send requests only when clicked. The first is shaped like the OWASP Benchmark's parameter-name
/// pages: a plain button in a form that posts elsewhere, and a parameter named after a field's value.
const CLICKS: &str = r#"<form action="/clicks/form" method="POST">
<input type="text" id="t" name="t" value="secretName"><input type="text" id="note" name="note">
<input type="button" id="login-btn" value="Login"></form>
<button type="button" id="hello">Show details</button>
<div onclick="fetch('/clicks/panel')">Open panel</div>
<button type="button" onclick="alert('hi'); fetch('/clicks/after-alert')">Help</button>
<button type="button" onclick="if (confirm('sure?')) fetch('/clicks/confirmed')">Apply</button>
<button type="button" onclick="fetch('/clicks/delete')">Delete account</button>
<button type="button" id="logOutBtn" onclick="fetch('/clicks/logout')">Bye</button>
<button type="button" onclick="fetch('/clicks/checkout')">Checkout</button>
<button type="button" onclick="fetch('/clicks/payment')">Continue to payment</button>
<button type="button" onclick="fetch('/clicks/deposit')">Deposit</button>
<script>
document.getElementById('login-btn').addEventListener('click', () => {
  const x = new XMLHttpRequest();
  x.open('POST', '/clicks/save');
  x.setRequestHeader('content-type', 'application/x-www-form-urlencoded');
  x.send(encodeURIComponent(document.getElementById('t').value) + '=' + encodeURIComponent(document.getElementById('note').value));
});
document.getElementById('hello').addEventListener('click', () => fetch('/clicks/details'));
</script>"#;

/// The same two buttons on each of several pages: one sends the same request wherever it is, one sends a request of
/// the page's own.
const TOOLBAR: &str = r#"<button type="button" onclick="fetch('/toolbar/ping')">Refresh</button>
<button type="button" onclick="fetch(location.pathname + '/data')">Show</button>"#;

const TOOLBAR_INDEX: &str = r#"<a href="/toolbar/1">1</a> <a href="/toolbar/2">2</a> <a href="/toolbar/3">3</a>
<a href="/toolbar/4">4</a>"#;

fn html(body: &str) -> Reply {
    Reply::new(200, "text/html", format!("<html><body>{body}</body></html>"))
}

struct Rq<'a> {
    method: &'a str,
    target: &'a str,
    headers: &'a [(String, String)],
    body: &'a str,
}

impl Rq<'_> {
    fn header(&self, name: &str) -> &str {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map_or("", |(_, v)| v)
    }
}

/// `a=b` conditions joined by AND after a number, as a query `WHERE id = <id>` would evaluate them. `None` when the
/// text is not valid SQL for it.
fn sql_true(id: &str) -> Option<bool> {
    let id = id.split("-- ").next().unwrap_or(id);
    let mut parts = id.split(" AND ");
    let first = parts.next()?.trim().trim_end_matches(['\'', '"']);
    first.parse::<u32>().ok()?;
    let mut ok = true;
    for c in parts {
        let (l, r) = c.split_once('=')?;
        let q = |x: &str| x.trim().trim_matches(['\'', '"']).to_string();
        ok &= q(l) == q(r);
    }
    Some(ok)
}

/// A product search like `WHERE ((name LIKE '%<q>%') AND deleted IS NULL)`: a query that closes the quote and the
/// brackets and ends in a comment runs its own condition (`')) OR 1=1-- -` lists everything); one that does not parse
/// is swallowed, and the page says "no products", never an error. `safe` doubles the quotes.
fn product_search(q: &str, safe: bool) -> Reply {
    const ALL: [&str; 3] = ["Apple Juice", "Banana Juice", "Sticker"];
    let names = |hit: &dyn Fn(&str) -> bool| {
        let list: Vec<String> = ALL
            .iter()
            .filter(|n| hit(n))
            .map(|n| format!("{{\"name\":\"{n}\"}}"))
            .collect();
        Reply::new(
            200,
            "application/json",
            format!("{{\"status\":\"success\",\"data\":[{}]}}", list.join(",")),
        )
    };
    let has = |t: &str, n: &str| n.to_lowercase().contains(&t.to_lowercase());
    let Some((term, rest)) = q.split_once('\'').filter(|_| !safe) else {
        let t = q.replace('\'', "''");
        return names(&|n| has(&t, n));
    };
    if rest.starts_with('\'') {
        return names(&|_| false);
    }
    let Some(rest) = rest.strip_prefix("))") else {
        return names(&|_| false);
    };
    let Some((cond, _comment)) = rest.split_once("-- ") else {
        return names(&|_| false);
    };
    let cond = cond.trim();
    let (and, c) = match (cond.strip_prefix("AND "), cond.strip_prefix("OR ")) {
        (Some(c), _) => (true, c),
        (_, Some(c)) => (false, c),
        _ => return names(&|_| false),
    };
    let Some((l, r)) = c.split_once('=') else {
        return names(&|_| false);
    };
    let truth = l.trim() == r.trim();
    names(&|n| {
        if and {
            has(term, n) && truth
        } else {
            has(term, n) || truth
        }
    })
}

/// `a*b` of two whole numbers (empty when it is anything else).
fn arith(e: &str) -> String {
    match e.split_once('*') {
        Some((a, b)) => match (a.trim().parse::<u64>(), b.trim().parse::<u64>()) {
            (Ok(a), Ok(b)) => (a * b).to_string(),
            _ => String::new(),
        },
        None => String::new(),
    }
}

/// Replace `{{a*b}}` and `${a*b}` with the product, like a template engine that is handed the user's text.
fn template(s: &str) -> String {
    let mut out = s.to_string();
    for (open, close) in [("{{", "}}"), ("${", "}")] {
        while let Some(i) = out.find(open) {
            let Some(j) = out[i + open.len()..].find(close) else {
                break;
            };
            let inner = out[i + open.len()..i + open.len() + j].to_string();
            let r = arith(&inner);
            if r.is_empty() {
                break;
            }
            out.replace_range(i..i + open.len() + j + close.len(), &r);
        }
    }
    out
}

/// A pretend shell: expands `$((a*b))` and `$(cmd)`, runs `echo` and `sleep` (the sleeps add up in `delay`).
fn expand(s: &str, delay: &mut u64) -> String {
    let mut out = String::new();
    let mut i = 0;
    while i < s.len() {
        let rest = &s[i..];
        if rest.starts_with("$((")
            && let Some(j) = rest.find("))")
        {
            out.push_str(&arith(&rest[3..j]));
            i += j + 2;
        } else if rest.starts_with("$(") {
            let mut depth = 0;
            let mut end = None;
            for (k, c) in rest.char_indices() {
                match c {
                    '(' => depth += 1,
                    ')' => {
                        depth -= 1;
                        if depth == 0 {
                            end = Some(k);
                            break;
                        }
                    }
                    _ => {}
                }
            }
            let Some(end) = end else { break };
            out.push_str(&run(&rest[2..end], delay));
            i += end + 1;
        } else {
            let c = rest.chars().next().unwrap_or(' ');
            out.push(c);
            i += c.len_utf8();
        }
    }
    out
}

fn run(cmd: &str, delay: &mut u64) -> String {
    let cmd = expand(cmd.trim(), delay);
    if let Some(a) = cmd.strip_prefix("echo ") {
        a.trim().to_string()
    } else if let Some(n) = cmd.strip_prefix("sleep ") {
        *delay += n.trim().parse::<u64>().unwrap_or(0).min(10);
        String::new()
    } else {
        String::new()
    }
}

/// The virtual file system `/download` reads: the directory it serves, and a system file.
/// The value of cookie `name` in a `Cookie` header.
fn cookie_value(header: &str, name: &str) -> String {
    header
        .split(';')
        .filter_map(|c| c.trim().split_once('='))
        .find(|(k, _)| *k == name)
        .map_or_else(String::new, |(_, v)| v.to_string())
}

/// A file named by a header or a cookie, printed with character references; the safe form allows two names.
fn source_download(name: &str, safe: bool) -> Reply {
    let listed = ["report.txt", "notes.txt"].contains(&name);
    match read_file("/var/www/docs", name).filter(|_| listed || !safe) {
        Some(c) => html(&format!("The beginning of file is:<br>{}", entity_encode(c))),
        None => html("Problem getting FileInputStream"),
    }
}

/// `name` joined to `base` the way a file system resolves it: `..` and `.` folded away, no leading slash.
fn resolve(base: &str, name: &str) -> String {
    let full = if name.starts_with('/') {
        name.to_string()
    } else {
        format!("{base}/{name}")
    };
    let mut parts: Vec<&str> = Vec::new();
    for p in full.split('/') {
        match p {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            p => parts.push(p),
        }
    }
    parts.join("/")
}

fn read_file(base: &str, name: &str) -> Option<&'static str> {
    match resolve(base, name).as_str() {
        "var/www/docs/report.txt" => Some("Quarterly report\n"),
        "var/www/docs/notes.txt" => Some("Meeting notes\n"),
        "etc/passwd" => {
            Some("root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n")
        }
        _ => None,
    }
}

/// A page that opens the file it is given (as an upload would) and says only whether that worked: it prints no file
/// content, so only the difference between a path that exists and one that does not shows the traversal. `/dev/null`
/// opens, as on a real system; a path below a file (`/dev/null/x`) does not. The safe form opens its own file.
fn open_file(name: &str, safe: bool) -> Reply {
    let path = if safe {
        "uploads/last.txt".to_string()
    } else {
        resolve("/var/www/uploads", name)
    };
    let shown = entity_encode(if safe { "uploads/last.txt" } else { name });
    if ["dev/null", "var/www/uploads/last.txt", "etc/passwd"].contains(&path.as_str()) {
        html(&format!("Now ready to write to file: {shown}"))
    } else {
        html(&format!("Could not open: {shown}"))
    }
}

fn user(id: &str, eval: fn(&str) -> Option<bool>) -> Reply {
    // The page never repeats the id, so it changes only with the condition.
    match eval(id) {
        Some(true) if id.trim_start().starts_with('1') => html("User: alice"),
        _ => html("No such user"),
    }
}

/// Every character but letters and digits as a numeric character reference, as a strict HTML encoder prints it.
fn entity_encode(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_string()
            } else {
                format!("&#x{:x};", c as u32)
            }
        })
        .collect()
}

/// A query built by concatenation that the page prints back: odd quotes are a syntax error (a 500 with the
/// exception), an `OR` whose two sides are equal matches the row, anything else matches nothing.
fn sqlecho(name: &str, safe: bool) -> Reply {
    let name = if safe {
        name.replace('\'', "''")
    } else {
        name.to_string()
    };
    let query = format!("SELECT userid FROM users WHERE name='{name}'");
    let shown = entity_encode(&query);
    if query.matches('\'').count() % 2 == 1 {
        return Reply::new(
            500,
            "text/html",
            format!(
                "<html><body><h1>HTTP Status 500</h1><pre>org.springframework.jdbc.BadSqlGrammarException: bad SQL \
                 grammar [{shown}]</pre></body></html>"
            ),
        );
    }
    // Only an `OR` after an odd number of quotes is outside the string literal.
    let matched = name.split_once(" OR ").is_some_and(|(l, c)| {
        l.matches('\'').count() % 2 == 1 && {
            let c = c.trim().trim_end_matches('\'');
            c.split_once('=')
                .is_some_and(|(l, r)| l.trim().trim_matches('\'') == r.trim().trim_matches('\''))
        }
    });
    let verdict = if matched {
        "Your results are: [1]"
    } else {
        "No results returned for query:"
    };
    html(&format!("{verdict} {shown}"))
}

fn download(content: Option<&'static str>) -> Reply {
    match content {
        Some(c) => Reply::new(200, "text/plain", c),
        None => Reply::new(404, "text/plain", "no such file"),
    }
}

fn guestbook(store: &Mutex<Vec<String>>, method: &str, body: &str, show: fn(&str) -> String) -> Reply {
    let mut g = store.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    if method == "POST" {
        g.push(param(body, "msg"));
        return html("Saved");
    }
    let items: String = g.iter().map(|m| format!("<li>{}</li>", show(m))).collect();
    html(&format!("<ul>{items}</ul>"))
}

fn sleep_secs(id: &str) -> u64 {
    let id = id.to_ascii_lowercase();
    let digits = |r: &str| r.chars().take_while(char::is_ascii_digit).collect::<String>();
    id.split_once("sleep(")
        .map(|(_, r)| digits(r))
        .or_else(|| id.split_once("delay '0:0:").map(|(_, r)| digits(r)))
        .and_then(|n| n.parse::<u64>().ok())
        .unwrap_or(0)
        .min(10)
}

fn ping(host: &str) -> Reply {
    let mut delay = 0;
    let mut segs = host.split([';', '|', '&', '\n']);
    let mut out = format!("PING {}\n", expand(segs.next().unwrap_or(""), &mut delay));
    for c in segs {
        let o = run(c, &mut delay);
        if !o.is_empty() {
            out.push_str(&o);
            out.push('\n');
        }
    }
    let mut r = html(&format!("<pre>{}</pre>", escape(&out)));
    r.delay = Duration::from_secs(delay);
    r
}

fn route(rq: &Rq<'_>, st: &State, external: Option<&str>) -> Reply {
    let (method, body) = (rq.method, rq.body);
    let cookie = rq.header("cookie");
    let (path, query) = rq.target.split_once('?').unwrap_or((rq.target, ""));
    match (method, path) {
        ("GET", "/") => html(&format!(
            "<title>Testbed</title><a href=\"/search?q=boat\">search</a><a href=\"/item?id=1\">item</a>\
             <a href=\"/greet?name=sam\">greet</a><a href=\"/safe?id=1\">safe</a><a href=\"/prefs\">prefs</a>\
             <a href=\"/files/readme.txt\">file</a><a href=\"/about\">about</a>{}\
             <form action=\"/comment\" method=\"post\"><input name=\"text\" value=\"hi\"></form>",
            external.map_or(String::new(), |e| format!(
                "<a href=\"{e}/outside\">elsewhere</a>"
            ))
        )),
        ("GET", "/fetch") => {
            // Blind: the page is the same whether or not the fetch worked.
            if let Some(to) = st.fetch_to {
                tokio::spawn(oast::fetch(param(query, "url"), to));
            }
            html("queued")
        }
        ("GET", "/fetch-safe") => html("queued"),
        ("GET", "/mail-blind" | "/mail-blind-safe") => {
            // The flaw: the address is written into the headers as it came. The twin keeps its first line.
            let value = param(query, "email");
            let value = match path {
                "/mail-blind" => value.as_str(),
                _ => value.lines().next().unwrap_or(""),
            };
            if let Some(to) = st.mail_to {
                tokio::spawn(oast::send_mail(format!("To: {value}"), to));
            }
            html("Sent")
        }
        ("GET", "/blind-cmd") => blind(st, oast::Kind::Command, &param(query, "addr")),
        ("GET", "/blind-sql") => blind(st, oast::Kind::Sql, &param(query, "id")),
        ("POST", "/blind-xml") => blind(st, oast::Kind::Xml, body),
        ("POST", "/blind-xml-xinclude") => blind(st, oast::Kind::XmlInclude, body),
        ("POST", "/blind-xml-dtd") => blind(st, oast::Kind::XmlDtd, body),
        // JSON, but a framework that picks the parser from the `Content-Type` resolves entities in XML.
        ("POST", "/api/convert-blind") => {
            if rq.header("content-type").contains("xml") {
                blind(st, oast::Kind::Xml, body)
            } else {
                html("queued")
            }
        }
        ("POST", "/blind-note") => blind(st, oast::Kind::Note, &param(body, "text")),
        ("GET", "/blind-cmd-safe" | "/blind-sql-safe")
        | (
            "POST",
            "/blind-xml-safe"
            | "/blind-xml-xinclude-safe"
            | "/blind-xml-dtd-safe"
            | "/api/convert-blind-safe"
            | "/blind-note-safe",
        ) => html("queued"),
        ("GET", "/about") => html("<a href=\"/\">home</a><a href=\"/about/team\">team</a>"),
        ("GET", "/about/team") => html("the crew"),
        ("GET", "/search") => html(&format!("Results for {}", param(query, "q"))),
        ("GET", "/greet") => html(&format!("Hello {}", escape(&param(query, "name")))),
        ("GET", "/item") => {
            // An odd number of quotes breaks the "query"; a doubled quote is an escaped quote and does not.
            let id = param(query, "id");
            if id.matches('\'').count() % 2 == 1 || id.matches('"').count() % 2 == 1 {
                Reply::new(
                    500,
                    "text/html",
                    "<html>You have an error in your SQL syntax; check the manual that corresponds to your MySQL \
                     server version for the right syntax to use near ''' at line 1</html>",
                )
            } else {
                html(&format!("Item {}", escape(&param(query, "id"))))
            }
        }
        ("GET", "/safe") => html(&format!("Item {}", escape(&param(query, "id")))),
        // The same sink as `/dom/query`, behind a login: DOM XSS finds it only when the browser is signed in.
        ("GET", "/dom/private-query") if !cookie.split(';').any(|c| c.trim() == "s=1") => {
            Reply::new(403, "text/plain", "sign in first")
        }
        ("GET", "/dom/private-query") => dom_page("query"),
        ("GET", "/clicks") => html(CLICKS),
        ("GET", "/toolbar") => html(TOOLBAR_INDEX),
        ("GET", "/toolbar/1" | "/toolbar/2" | "/toolbar/3" | "/toolbar/4") => html(TOOLBAR),
        ("GET", p) if p.starts_with("/dom/") => dom_page(&p[5..]),
        ("GET", "/prefs") => {
            let theme = cookie
                .split(';')
                .filter_map(|c| c.trim().split_once('='))
                .find(|(k, _)| *k == "theme")
                .map_or("light", |(_, v)| v);
            html(&format!("Theme: {theme}"))
        }
        // An unknown path under it answers an error page that prints the path as it was sent (percent-encoded), like
        // an Express "Unexpected path" error: the page differs between two probes only in what they say.
        ("GET", p) if p.starts_with("/echo404/") => Reply::new(
            500,
            "text/html",
            format!("<html><title>Error: Unexpected path: {p}</title></html>"),
        ),
        // An order tracker that answers with the id it was given, cut down to its letters and digits (Juice Shop's
        // `/rest/track-order/<id>` does): the answer repeats the probe, but not in a form that is the probe.
        ("GET", p) if p.starts_with("/track/") => {
            let id: String = decode(&p[7..])
                .chars()
                .filter(char::is_ascii_alphanumeric)
                .collect();
            Reply::new(
                200,
                "application/json",
                format!(r#"{{"status":"success","data":[{{"orderId":"{id}"}}]}}"#),
            )
        }
        ("GET", p) if p.starts_with("/files/") => html(&format!("File {}", decode(&p[7..]))),
        ("POST", "/comment") => html(&format!("Thanks: {}", param(body, "text"))),
        ("POST", "/api/echo") => html(&format!("Hello {}", json_name(body))),

        ("GET", "/products") => product_search(&param(query, "q"), false),
        ("GET", "/products-safe") => product_search(&param(query, "q"), true),
        ("GET", "/user") => user(&param(query, "id"), sql_true),
        // A cookie the app hands out only to a form post and reads on the page next to it (boolean blind SQL injection).
        ("POST", "/lab/set" | "/lab-safe/set") => {
            let id = param(body, "id");
            html("Cookie ID set!").header(format!(
                "Set-Cookie: id={}; Path=/",
                if id.is_empty() { "1" } else { &id }
            ))
        }
        ("GET", "/lab/view") => user(&cookie_value(cookie, "id"), sql_true),
        ("GET", "/lab-safe/view") => {
            let id: String = cookie_value(cookie, "id")
                .chars()
                .take_while(char::is_ascii_digit)
                .collect();
            user(&id, |i| i.parse::<u32>().ok().map(|_| true))
        }
        ("GET", "/user-safe") => {
            let id: String = param(query, "id")
                .chars()
                .take_while(char::is_ascii_digit)
                .collect();
            user(&id, |i| i.parse::<u32>().ok().map(|_| true))
        }
        ("GET", "/report") => {
            let mut r = html("Report 1");
            r.delay = Duration::from_secs(sleep_secs(&param(query, "id")));
            r
        }
        ("GET", "/report-safe") => html("Report 1"),
        ("GET" | "POST", "/guestbook") => guestbook(&st.guestbook, method, body, ToString::to_string),
        ("GET" | "POST", "/notes") => guestbook(&st.notes, method, body, escape),
        ("GET", "/render") => html(&format!("Hello {}", escape(&template(&param(query, "name"))))),
        ("GET", "/render-safe") => html(&format!("Hello {}", escape(&param(query, "name")))),
        ("GET", "/ping") => ping(&param(query, "host")),
        ("GET", "/ping-blind") => {
            // Runs the command but shows nothing of it.
            let mut r = html("queued");
            r.delay = ping(&param(query, "host")).delay;
            r
        }
        ("GET", "/ping-safe") => {
            let host = param(query, "host");
            if !host.is_empty()
                && host
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
            {
                html(&format!("<pre>PING {host}</pre>"))
            } else {
                Reply::new(400, "text/html", "<html>invalid host</html>")
            }
        }
        ("GET", "/download") => download(read_file("/var/www/docs", &param(query, "file"))),
        ("GET", "/download-safe") => {
            let f = param(query, "file");
            let listed = ["report.txt", "notes.txt"].contains(&f.as_str());
            download(read_file("/var/www/docs", &f).filter(|_| listed))
        }
        ("GET", "/download-enc") => match read_file("/var/www/docs", &param(query, "file")) {
            Some(c) => html(&format!("The beginning of file is:<br>{}", entity_encode(c))),
            None => html("Problem getting FileInputStream"),
        },
        ("GET", "/download-enc-safe") => {
            let f = param(query, "file");
            let listed = ["report.txt", "notes.txt"].contains(&f.as_str());
            match read_file("/var/www/docs", &f).filter(|_| listed) {
                Some(c) => html(&format!("The beginning of file is:<br>{}", entity_encode(c))),
                None => html("Problem getting FileInputStream"),
            }
        }
        // A page that has the word "null" in its script whatever it is sent: not a file that opens.
        ("GET", "/open-noise") => html("<script>var user = null;</script>Done"),
        // A value in a format the page accepts (letters and digits) is looked up and not found; anything with other
        // characters is refused as malformed. The two answers differ by character class, not by what matches.
        ("GET", "/lookup-format") => {
            if param(query, "id").chars().all(|c| c.is_ascii_alphanumeric()) {
                Reply::new(302, "text/html", "").header("Location: /login")
            } else {
                html("bad format")
            }
        }
        // An include that only accepts names starting with "file" (a prefix filter) and takes a `file://` URL as a path.
        ("GET", "/include") => {
            let page = param(query, "page");
            match page.strip_prefix("file://") {
                _ if !page.starts_with("file") => html("ERROR: File not found!"),
                Some(path) => match read_file("/var/www/pages", path) {
                    Some(c) => Reply::new(200, "text/plain", c),
                    None => html("ERROR: File not found!"),
                },
                None => html("Page one"),
            }
        }
        ("GET", "/include-safe") => {
            let page = param(query, "page");
            if ["file1.php", "file2.php"].contains(&page.as_str()) {
                html("Page one")
            } else {
                html("ERROR: File not found!")
            }
        }
        // A redirect that only checks the target still names the app's own page.
        ("GET", "/go-contains") => {
            let u = param(query, "url");
            if u.contains("/app/") && !u.contains(['\r', '\n']) {
                Reply::new(302, "text/html", "").header(format!("Location: {u}"))
            } else {
                Reply::new(500, "text/html", "only the app's pages")
            }
        }
        // Slower when the value has a quote in it: the application does more with it. Nothing on the page says so.
        ("GET", "/quote-slow") => {
            let mut r = html("Item 1");
            if param(query, "id").contains('\'') {
                r.delay = Duration::from_millis(200);
            }
            r
        }
        // The same time whatever the value is, but never the same twice: noise only.
        ("GET", "/jitter") => {
            static TICK: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
            let t = TICK.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let mut r = html("Item 1");
            r.delay = Duration::from_millis((t.wrapping_mul(2_654_435_761) >> 7) % 120);
            r
        }
        ("GET", "/open") => open_file(&param(query, "file"), false),
        ("GET", "/open-safe") => open_file(&param(query, "file"), true),
        ("POST", "/download-hdr") => source_download(rq.header("x-file"), false),
        ("POST", "/download-hdr-safe") => source_download(rq.header("x-file"), true),
        ("POST", "/download-cookie") => source_download(&cookie_value(cookie, "dlfile"), false),
        ("POST", "/download-cookie-safe") => source_download(&cookie_value(cookie, "dlfile"), true),
        ("GET", "/download-cookie-form") => html(
            "<form action=\"/download-cookie\" method=\"POST\"><p>The server automatically generated the cookie \
             \"dlfile\" for this test case. Press the button to send it back.</p>\
             <input type=\"submit\" value=\"Test it!\"></form>",
        ),
        ("GET", "/sqlecho") => sqlecho(&param(query, "name"), false),
        ("GET", "/sqlecho-safe") => sqlecho(&param(query, "name"), true),
        ("GET", "/go") => Reply::new(302, "text/html", "").header(format!(
            "Location: {}",
            param(query, "url").replace(['\r', '\n'], "")
        )),
        ("GET", "/go-safe") => {
            let u = param(query, "url");
            let ok = u.starts_with('/') && !u.starts_with("//") && !u.contains(['\\', '\r', '\n']);
            Reply::new(302, "text/html", "").header(format!("Location: {}", if ok { u } else { "/".into() }))
        }
        // Variants of how real pages escape what they print: only some characters, so the context decides.
        ("GET", "/xss-attr") => html(&format!(
            "<input value=\"{}\">",
            escape_some(&param(query, "v"), "<>&")
        )),
        ("GET", "/xss-attr-safe") => html(&format!("<input value=\"{}\">", escape(&param(query, "v")))),
        ("GET", "/xss-text") => html(&format!("<p>{}</p>", escape_some(&param(query, "v"), "\"'&"))),
        ("GET", "/xss-text-safe") => html(&format!("<p>{}</p>", escape(&param(query, "v")))),
        ("GET", "/xss-script") => html(&format!(
            "<script>var q = \"{}\";</script>",
            escape_some(&param(query, "v"), "<>&")
        )),
        ("GET", "/xss-script-safe") => html(&format!(
            "<script>var q = \"{}\";</script>",
            param(query, "v")
                .replace('\\', "\\\\")
                .replace('"', "\\\"")
                .replace('\'', "\\'")
                .replace('<', "\\x3c")
                .replace('>', "\\x3e")
        )),
        // A page that hides its errors: a broken query is a bare 500.
        ("GET", "/err-generic") => {
            let id = param(query, "id");
            if id.matches('\'').count() % 2 == 1 {
                Reply::new(500, "text/html", "<html>Internal Server Error</html>")
            } else {
                html(&format!("Item {}", escape(&id)))
            }
        }
        // Rejects any quote, doubled or not: input validation, not injection.
        ("GET", "/err-validate") => {
            let id = param(query, "id");
            if id.contains(['\'', '"']) {
                Reply::new(500, "text/html", "<html>Internal Server Error</html>")
            } else {
                html(&format!("Item {}", escape(&id)))
            }
        }
        // Redirects that are not a Location header.
        ("GET", "/go-meta") => html(&format!(
            "<meta http-equiv=\"refresh\" content=\"0;url={}\">",
            escape_some(&param(query, "url"), "<>\"")
        )),
        ("GET", "/go-refresh") => html("moved").header(format!(
            "Refresh: 0; url={}",
            param(query, "url").replace(['\r', '\n'], "")
        )),
        ("GET", "/go-meta-safe") => {
            let u = param(query, "url");
            let ok = u.starts_with('/') && !u.starts_with("//") && !u.contains(['\\', '\r', '\n']);
            html(&format!(
                "<meta http-equiv=\"refresh\" content=\"0;url={}\">",
                escape(if ok { &u } else { "/" })
            ))
        }
        ("GET", "/lang") => html("ok").header(format!("Set-Cookie: lang={}", param(query, "set"))),
        ("GET", "/lang-safe") => html("ok").header(format!(
            "Set-Cookie: lang={}",
            param(query, "set").replace(['\r', '\n'], "")
        )),
        ("GET", "/api/profile") => {
            let o = rq.header("origin");
            let mut r = Reply::new(200, "application/json", "{\"user\":\"alice\"}");
            if !o.is_empty() {
                r = r
                    .header(format!("Access-Control-Allow-Origin: {o}"))
                    .header("Access-Control-Allow-Credentials: true");
            }
            r
        }
        ("GET", "/api/profile-safe") => {
            let mut r = Reply::new(200, "application/json", "{\"user\":\"alice\"}");
            if rq.header("origin") == "https://app.example" {
                r = r
                    .header("Access-Control-Allow-Origin: https://app.example")
                    .header("Access-Control-Allow-Credentials: true");
            }
            r
        }
        ("GET", "/api/public") => {
            Reply::new(200, "application/json", "{\"build\":\"1\"}").header("Access-Control-Allow-Origin: *")
        }
        ("GET", "/reset") => {
            let fwd = rq.header("x-forwarded-host");
            let host = if fwd.is_empty() { rq.header("host") } else { fwd };
            html(&format!(
                "<a href=\"http://{}/reset/confirm?token=abc123\">Reset your password</a>",
                escape(host)
            ))
        }
        ("GET", "/reset-safe") => {
            html("<a href=\"https://testbed.example/reset/confirm?token=abc123\">Reset your password</a>")
        }
        _ => st
            .consoles
            .and_then(|exposed| hosts::route(rq, exposed))
            .or_else(|| auth::route(rq, st))
            .or_else(|| extra::route(rq, st))
            .or_else(|| sqlsim::route(rq))
            .or_else(|| bodies::route(rq))
            .or_else(|| found::route(rq))
            .or_else(|| eval::route(rq))
            .or_else(|| forms::route(rq))
            .or_else(|| logins::route(rq))
            .or_else(|| unlinked::route(rq))
            .or_else(|| markup::route(rq))
            .unwrap_or_else(|| Reply::new(404, "text/html", "not found")),
    }
}

async fn conn<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
    mut s: S,
    log: Arc<Mutex<Vec<String>>>,
    external: Option<String>,
    st: Arc<State>,
) {
    let mut got = Vec::new();
    let mut buf = [0u8; 4096];
    let head_end = loop {
        if let Some(p) = got.windows(4).position(|w| w == b"\r\n\r\n") {
            break p + 4;
        }
        if got.len() > 64 * 1024 {
            return;
        }
        match s.read(&mut buf).await {
            Ok(0) | Err(_) => return,
            Ok(n) => got.extend_from_slice(&buf[..n]),
        }
    };
    let head = String::from_utf8_lossy(&got[..head_end]).into_owned();
    let mut lines = head.split("\r\n");
    let mut first = lines.next().unwrap_or("").split(' ');
    let (method, target) = (first.next().unwrap_or(""), first.next().unwrap_or("/"));
    let headers: Vec<(String, String)> = lines
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| (k.to_string(), v.trim().to_string()))
        .collect();
    let want: usize = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
        .and_then(|(_, v)| v.parse().ok())
        .unwrap_or(0)
        .min(1 << 20);
    while got.len() < head_end + want {
        match s.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => got.extend_from_slice(&buf[..n]),
        }
    }
    let body = String::from_utf8_lossy(&got[head_end..]).into_owned();
    log.lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .push(format!("{method} {target}"));
    let rq = Rq {
        method,
        target,
        headers: &headers,
        body: &body,
    };
    let r = route(&rq, &st, external.as_deref());
    if !r.delay.is_zero() {
        tokio::time::sleep(r.delay).await;
    }
    let extra: String = r.headers.iter().map(|h| format!("{h}\r\n")).collect();
    let reply = format!(
        "HTTP/1.1 {} X\r\nContent-Type: {}\r\n{extra}Content-Length: {}\r\nConnection: close\r\n\r\n{}",
        r.status,
        r.ct,
        r.body.len(),
        r.body
    );
    let _ = s.write_all(reply.as_bytes()).await;
    let _ = s.shutdown().await;
}
