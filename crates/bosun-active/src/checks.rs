//! The Rust active checks. Each one probes one insertion point (or, for [`Point::Whole`], one request) and reports
//! only what the answer proves.

use std::time::Duration;

use crate::{Answer, Confidence, Finding, Options, Point, Req, Severity, Shared, Strength};

pub const SQLI_ERROR: &str = "active-sqli-error";
pub const XSS_REFLECTED: &str = "active-xss-reflected";
pub const SQLI_BOOLEAN: &str = "active-sqli-boolean";
pub const SQLI_TIME: &str = "active-sqli-time";
pub const XSS_STORED: &str = "active-xss-stored";
pub const SSTI: &str = "active-ssti";
pub const CMD_INJECTION: &str = "active-cmd-injection";
pub const PATH_TRAVERSAL: &str = "active-path-traversal";
pub const OPEN_REDIRECT: &str = "active-open-redirect";
pub const CRLF_INJECTION: &str = "active-crlf-injection";
pub const CORS: &str = "active-cors";
pub const HOST_HEADER: &str = "active-host-header";
pub use crate::extra::{DESERIALIZATION, FILE_UPLOAD, GRAPHQL, JWT, PROTOTYPE_POLLUTION, SESSION, TLS, XXE};

/// How long an injected sleep lasts. The answer must take at least this long with the sleep and not with a sleep of
/// zero, twice.
pub(crate) const DELAY: Duration = Duration::from_secs(2);
pub(crate) const DELAY_SECS: u64 = 2;

/// Database error text that has no business in a page.
const SQL_ERRORS: &[&str] = &[
    "you have an error in your sql syntax",
    "warning: mysql",
    "mysql_fetch",
    "unclosed quotation mark after the character string",
    "quoted string not properly terminated",
    "ora-00933",
    "ora-01756",
    "pg_query()",
    "syntax error at or near",
    "unterminated quoted string at or near",
    "sqlite3::",
    "sqlite_error",
    "sqlstate[",
    "incorrect syntax near",
    "system.data.sqlclient.sqlexception",
    "ole db provider for sql server",
    "db2 sql error",
    "sqlcode=-",
    "mysqli_sql_exception",
    // SQLite: `near "<token>": syntax error`.
    "\": syntax error",
    // Java stacks and drivers print the exception class, whatever the database underneath.
    "badsqlgrammarexception",
    "bad sql grammar",
    "sqlsyntaxerrorexception",
    "org.hsqldb",
    "org.postgresql.util.psqlexception",
    "com.mysql.jdbc",
    "com.microsoft.sqlserver",
    "java.sql.sqlexception",
];

/// The text with HTML character references (`&#x3a;`, `&#58;`, `&amp;`, ...) turned into the characters. Pages that
/// encode what they print (ESAPI, `htmlspecialchars`) hide file contents and error text from a plain search.
pub(crate) fn decode_entities(s: &str) -> String {
    if !s.contains('&') {
        return s.to_string();
    }
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(i) = rest.find('&') {
        out.push_str(&rest[..i]);
        rest = &rest[i..];
        let end = rest
            .char_indices()
            .take(12)
            .find(|(_, c)| *c == ';')
            .map(|(j, _)| j);
        let decoded = end.and_then(|j| {
            let name = &rest[1..j];
            let c = match name {
                "amp" => Some('&'),
                "lt" => Some('<'),
                "gt" => Some('>'),
                "quot" => Some('"'),
                "apos" => Some('\''),
                _ => name.strip_prefix('#').and_then(|n| {
                    match n.strip_prefix(['x', 'X']) {
                        Some(h) => u32::from_str_radix(h, 16).ok(),
                        None => n.parse().ok(),
                    }
                    .and_then(char::from_u32)
                }),
            };
            c.map(|c| (c, j))
        });
        match decoded {
            Some((c, j)) => {
                out.push(c);
                rest = &rest[j + 1..];
            }
            None => {
                out.push('&');
                rest = &rest[1..];
            }
        }
    }
    out.push_str(rest);
    out
}

pub(crate) fn sql_error(body: &str) -> Option<&'static str> {
    let low = decode_entities(body).to_ascii_lowercase();
    SQL_ERRORS.iter().copied().find(|e| low.contains(e))
}

/// The checks of a kind of input (what a response-time hint was about), by id.
pub(crate) fn family(kind: &str) -> &'static [&'static str] {
    use crate::injection::{LDAP_INJECTION, XPATH_INJECTION};
    match kind {
        "quote" => &[
            SQLI_ERROR,
            SQLI_BOOLEAN,
            SQLI_TIME,
            XPATH_INJECTION,
            LDAP_INJECTION,
        ],
        "dots" => &[PATH_TRAVERSAL],
        "angle" => &[XSS_REFLECTED, SSTI],
        "shell" => &[CMD_INJECTION],
        "wild" => &[LDAP_INJECTION, XPATH_INJECTION],
        _ => &[],
    }
}

/// Run one check of [`family`] on one point.
pub(crate) async fn run_check(sh: &Shared, req: &Req, point: &Point, id: &str) {
    match id {
        SQLI_ERROR => step(SQLI_ERROR, || sqli_error(sh, req, point)).await,
        SQLI_BOOLEAN => step(SQLI_BOOLEAN, || sqli_boolean(sh, req, point)).await,
        SQLI_TIME => step(SQLI_TIME, || sqli_time(sh, req, point)).await,
        PATH_TRAVERSAL => step(PATH_TRAVERSAL, || path_traversal(sh, req, point)).await,
        XSS_REFLECTED => step(XSS_REFLECTED, || xss_reflected(sh, req, point)).await,
        SSTI => step(SSTI, || ssti(sh, req, point)).await,
        CMD_INJECTION => step(CMD_INJECTION, || cmd_injection(sh, req, point)).await,
        crate::injection::XPATH_INJECTION => {
            step(crate::injection::XPATH_INJECTION, || {
                crate::injection::xpath(sh, req, point, true)
            })
            .await;
        }
        crate::injection::LDAP_INJECTION => {
            step(crate::injection::LDAP_INJECTION, || {
                crate::injection::ldap(sh, req, point, true)
            })
            .await;
        }
        OPEN_REDIRECT => step(OPEN_REDIRECT, || open_redirect(sh, req, point)).await,
        CRLF_INJECTION => step(CRLF_INJECTION, || crlf_injection(sh, req, point)).await,
        _ => {
            if let Some(id) = crate::markup::POINT.iter().find(|m| **m == id) {
                step(id, || crate::markup::run(sh, req, point, id)).await;
            }
        }
    }
}

/// A parameter's name is read far less often than its value, so it gets only the checks for the common injections.
async fn run_name(sh: &Shared, req: &Req, point: &Point) {
    let o: &Options = &sh.opts;
    if o.enabled(SQLI_ERROR) {
        step(SQLI_ERROR, || sqli_error(sh, req, point)).await;
    }
    if o.enabled(XSS_REFLECTED) {
        step(XSS_REFLECTED, || xss_reflected(sh, req, point)).await;
    }
    if !skip_differential(sh, crate::points::FieldClass::Free) && o.enabled(SQLI_BOOLEAN) {
        step(SQLI_BOOLEAN, || sqli_boolean(sh, req, point)).await;
    }
    if o.enabled(CMD_INJECTION) {
        step(CMD_INJECTION, || cmd_injection(sh, req, point)).await;
    }
    if o.enabled(PATH_TRAVERSAL) {
        step(PATH_TRAVERSAL, || path_traversal(sh, req, point)).await;
    }
}

pub(crate) async fn run(sh: &Shared, req: &Req, point: &Point) {
    let o: &Options = &sh.opts;
    if *point == Point::Whole {
        if o.enabled(CORS) {
            step(CORS, || cors(sh, req, point)).await;
        }
        if o.enabled(HOST_HEADER) {
            step(HOST_HEADER, || host_header(sh, req, point)).await;
        }
        step("whole-page checks", || crate::extra::whole(sh, req)).await;
        step("custom checks", || crate::yaml::run(sh, req)).await;
        // At low strength no header is tried; at high it is a point of its own as well.
        if o.enabled(XSS_REFLECTED) && sh.strength() != Strength::Low {
            step(XSS_REFLECTED, || xss_referer(sh, req)).await;
        }
        return;
    }
    if matches!(point, Point::QueryName(_) | Point::FormName(_)) {
        return run_name(sh, req, point).await;
    }
    step("custom checks", || crate::yaml::run_point(sh, req, point)).await;
    let class = req.field_class(point);
    if class == crate::points::FieldClass::Fixed {
        sh.count(|a| a.fixed_points += 1);
        return;
    }
    // One of a fixed set: the XPath and LDAP comparisons are not spent on it, the single probe that draws a parser error
    // still is. SQL injection is tested in full: a server that never checks the list takes any value.
    let choice = o.prune && class == crate::points::FieldClass::Choice;
    if o.enabled(SQLI_ERROR) {
        step(SQLI_ERROR, || sqli_error(sh, req, point)).await;
    }
    if o.enabled(XSS_REFLECTED) {
        step(XSS_REFLECTED, || xss_reflected(sh, req, point)).await;
    }
    if !skip_differential(sh, crate::points::FieldClass::Free) && o.enabled(SQLI_BOOLEAN) {
        step(SQLI_BOOLEAN, || sqli_boolean(sh, req, point)).await;
    }
    if o.enabled(SQLI_TIME) {
        step(SQLI_TIME, || sqli_time(sh, req, point)).await;
    }
    if o.enabled(crate::fingerprint::SQLI_FINGERPRINT) {
        step(crate::fingerprint::SQLI_FINGERPRINT, || {
            crate::fingerprint::run(sh, req, point)
        })
        .await;
    }
    if o.enabled(XSS_STORED) {
        step(XSS_STORED, || xss_stored(sh, req, point)).await;
    }
    if o.enabled(SSTI) {
        step(SSTI, || ssti(sh, req, point)).await;
    }
    if o.enabled(CMD_INJECTION) {
        step(CMD_INJECTION, || cmd_injection(sh, req, point)).await;
    }
    if o.enabled(PATH_TRAVERSAL) {
        step(PATH_TRAVERSAL, || path_traversal(sh, req, point)).await;
    }
    if o.enabled(crate::code::NOSQL_INJECTION) {
        step(crate::code::NOSQL_INJECTION, || {
            crate::code::nosql(sh, req, point)
        })
        .await;
    }
    if !choice && o.enabled(crate::code::CODE_INJECTION) {
        step(crate::code::CODE_INJECTION, || {
            crate::code::code_injection(sh, req, point)
        })
        .await;
    }
    if o.enabled(crate::code::RFI) {
        step(crate::code::RFI, || crate::code::rfi(sh, req, point)).await;
    }
    if o.enabled(crate::injection::XPATH_INJECTION) {
        let compare = !skip_differential(sh, class);
        if compare || choice {
            step(crate::injection::XPATH_INJECTION, || {
                crate::injection::xpath(sh, req, point, compare)
            })
            .await;
        }
    }
    if o.enabled(crate::injection::LDAP_INJECTION) {
        let compare = !skip_differential(sh, class);
        // Its error probes are brackets, which no earlier check sends: a point that ignores quotes can still fail on
        // one, so a quiet point gets them too.
        if compare || choice || crate::inert::is_quiet() {
            step(crate::injection::LDAP_INJECTION, || {
                crate::injection::ldap(sh, req, point, compare)
            })
            .await;
        }
    }
    // Output flaws, each asking first whether it could work here (see `markup.rs`); after the reflection check,
    // whose probe answers for them whether the value comes back.
    for id in crate::markup::POINT {
        if o.enabled(id) {
            step(id, || crate::markup::run(sh, req, point, id)).await;
        }
    }
    if o.enabled(OPEN_REDIRECT) {
        step(OPEN_REDIRECT, || open_redirect(sh, req, point)).await;
    }
    if o.enabled(CRLF_INJECTION) {
        step(CRLF_INJECTION, || crlf_injection(sh, req, point)).await;
    }
    if o.enabled(crate::oast::SSRF_OAST) {
        step(crate::oast::SSRF_OAST, || crate::oast::ssrf(sh, req, point)).await;
    }
    if o.enabled(crate::oast::CMDI_OAST) {
        step(crate::oast::CMDI_OAST, || crate::oast::cmdi(sh, req, point)).await;
    }
    if o.enabled(crate::oast::SQLI_OAST) {
        step(crate::oast::SQLI_OAST, || crate::oast::sqli(sh, req, point)).await;
    }
    if o.enabled(crate::oast::XSS_BLIND) {
        step(crate::oast::XSS_BLIND, || crate::oast::blind_xss(sh, req, point)).await;
    }
    if o.enabled(DESERIALIZATION) {
        step(DESERIALIZATION, || crate::extra::deserialization(sh, req, point)).await;
    }
}

/// Whether a differential check (boolean SQL injection, XPath, LDAP) leaves this point alone: its value has not
/// changed the page in any answer so far, or (XPath and LDAP only) it is one of a fixed set. Counted once per point.
fn skip_differential(sh: &Shared, class: crate::points::FieldClass) -> bool {
    if sh.opts.prune && class == crate::points::FieldClass::Choice {
        // One of a fixed set: the cheap checks cover it. Counted once per point, like an inert one.
        if crate::inert::first_skip() {
            sh.count(|a| a.choice_points += 1);
        }
        return true;
    }
    if !sh.opts.prune || !crate::inert::is_inert() {
        return false;
    }
    if crate::inert::first_skip() {
        sh.count(|a| a.inert_points += 1);
    }
    true
}

/// Whether the check about to run gives this point its short set: the textbook tests, one that prints or errors and
/// one control pair where the check compares. Only at medium strength (high asks for everything, low is short already),
/// and only while the point is quiet, so one that starts reacting part-way gets the full set from then on.
pub(crate) fn short(sh: &Shared) -> bool {
    if !(sh.opts.prune && sh.strength() == Strength::Medium && crate::inert::is_quiet()) {
        return false;
    }
    if crate::inert::first_short() {
        sh.count(|a| a.quiet_points += 1);
    }
    true
}

tokio::task_local! {
    /// The check whose requests are being sent, for the count of requests by check.
    pub(crate) static CHECK: &'static str;
    /// Where a unit's findings wait until its checks have been run again; see [`settle`].
    pub(crate) static HELD: std::sync::Arc<std::sync::Mutex<Vec<Finding>>>;
}

/// Whether check `id` has found something at this point, held for its second run or already reported.
pub(crate) fn already_found(sh: &Shared, req: &Req, point: &Point, id: &str) -> bool {
    let label = req.label(point);
    let held = HELD.try_with(|h| {
        h.lock()
            .is_ok_and(|h| h.iter().any(|f| f.check == id && f.point == label))
    });
    held.unwrap_or(false) || sh.has_finding(req, point, id)
}

/// Whether [`run_check`] can run the check again on one point.
fn reproducible(id: &str) -> bool {
    use crate::injection::{LDAP_INJECTION, XPATH_INJECTION};
    [
        SQLI_ERROR,
        SQLI_BOOLEAN,
        SQLI_TIME,
        PATH_TRAVERSAL,
        XSS_REFLECTED,
        SSTI,
        CMD_INJECTION,
        XPATH_INJECTION,
        LDAP_INJECTION,
        OPEN_REDIRECT,
        CRLF_INJECTION,
        crate::markup::SSI,
        crate::markup::EL_INJECTION,
        crate::markup::XSLT,
        crate::markup::PARAMETER_POLLUTION,
        crate::markup::MAIL_INJECTION,
        crate::markup::CSV_INJECTION,
    ]
    .contains(&id)
}

/// Publish the findings a unit's checks made. One that a check proved only by what a page said (not by a callback
/// or a fingerprint) is first checked again: the check runs once more on the point, with new payloads and markers,
/// and the finding stands only if the second run finds it too. A page that changes on its own, a reflection that
/// was a coincidence, or a timing that was luck does not do that twice. A second run that could not finish (the
/// host throttled it, the scan stopped, nothing was sent) says nothing, and the finding stands.
pub(crate) async fn settle(sh: &Shared, req: &Req, point: &Point, held: Vec<Finding>) {
    for f in held {
        if f.confidence == Confidence::Certain || !reproducible(&f.check) || sh.ctl.is_stopped() {
            sh.publish(f);
            continue;
        }
        let before = sh.requests.load(std::sync::atomic::Ordering::SeqCst);
        let again: std::sync::Arc<std::sync::Mutex<Vec<Finding>>> = std::sync::Arc::default();
        HELD.scope(again.clone(), Box::pin(run_check(sh, req, point, &f.check)))
            .await;
        let sent = sh.requests.load(std::sync::atomic::Ordering::SeqCst) - before;
        let found = again
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .any(|g| g.check == f.check && g.title == f.title);
        if found || sent == 0 || crate::health::unit_marked() || sh.ctl.is_stopped() {
            sh.publish(f);
        } else {
            sh.not_reproduced
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(format!("{} {} [{}]", f.check, f.url, f.point));
        }
    }
}

/// Run one step of a point's work under its name, so the requests it sends are counted for it.
///
/// Takes a closure that makes the work and hands back a boxed future. The caller then holds a pointer, not the work's
/// whole state: in a debug build every `.await` site reserves its future's full size in the caller's stack frame, so
/// a function with thirty of them (`run`) overflowed a 2 MB stack when nested a few deep.
pub(crate) fn step<'a, T, F, W>(
    id: &'static str,
    work: F,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = T> + Send + 'a>>
where
    T: 'a,
    F: FnOnce() -> W + Send + 'a,
    W: std::future::Future<Output = T> + Send + 'a,
{
    boxed(move || CHECK.scope(id, work()))
}

/// Make a future inside a box, so the caller holds a pointer (see [`step`]).
pub(crate) fn boxed<'a, T, F, W>(
    work: F,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = T> + Send + 'a>>
where
    T: 'a,
    F: FnOnce() -> W + Send + 'a,
    W: std::future::Future<Output = T> + Send + 'a,
{
    Box::pin(async move { work().await })
}

/// The check the running request belongs to.
pub(crate) fn current_check() -> &'static str {
    CHECK.try_with(|c| *c).unwrap_or("other (baselines, setup)")
}

/// A quote breaks the query and a doubled quote does not: the database error is a response to the quote, not
/// static text. Without the second request the finding would only be tentative, so it is always sent.
async fn sqli_error(sh: &Shared, req: &Req, point: &Point) {
    let orig = req.value(point);
    let quotes: &[&str] = if sh.strength() == Strength::Low {
        &["'"]
    } else {
        &["'", "\""]
    };
    for q in quotes {
        let probe = format!("{orig}{q}");
        let Some(a) = sh.send(req, req.bytes(Some((point, &probe)))).await else {
            return;
        };
        let bare = sql_error(&a.body).is_none();
        if bare && a.status < 500 {
            continue;
        }
        let err = sql_error(&a.body).unwrap_or("an internal server error with no message");
        let control = format!("{orig}{q}{q}");
        let Some(c) = sh.send(req, req.bytes(Some((point, &control)))).await else {
            return;
        };
        if sql_error(&c.body).is_some() || (bare && c.status >= 500) {
            // The page says so either way.
            continue;
        }
        if bare {
            // A failure with no message could be the handler of every odd input (a parser, a validator). Characters
            // that mean nothing to SQL tell: if they fail the same way, the quote was not the cause.
            let junk = format!("{orig}^~");
            let Some(j) = sh.send(req, req.bytes(Some((point, &junk)))).await else {
                return;
            };
            if j.status >= 500 {
                continue;
            }
        }
        sh.report(Finding {
            check: SQLI_ERROR.into(),
            title: "SQL injection (error based)".into(),
            severity: Severity::High,
            // A page that hides its errors still failed on the odd quote and not on the even one, but a bare
            // failure could be anything that chokes on a quote.
            confidence: if bare {
                Confidence::Tentative
            } else {
                Confidence::Certain
            },
            url: req.base_url(),
            point: req.label(point),
            payload: probe,
            detail: format!(
                "A single {q} in {} made the application answer a database error (\"{err}\", status {}), \
                 and a doubled {q} did not.",
                req.label(point),
                a.status
            ),
            remediation: "Use parameterised queries; never build SQL from request data.".into(),
            cwe: vec![89],
            flow_id: a.flow_id,
        });
        return;
    }
}

/// A marker with the characters HTML needs escaped comes back untouched in an HTML page.
async fn xss_reflected(sh: &Shared, req: &Req, point: &Point) {
    let marker = sh.marker();
    let payload = format!("{marker}'\"<>");
    xss_probe(sh, req, point, &marker, payload.clone(), &payload).await;
}

/// A `Referer` the application decodes before printing. It is sent percent-encoded, as a browser sends a link's
/// quotes and angle brackets, so a page that prints it as received is not reported.
async fn xss_referer(sh: &Shared, req: &Req) {
    let marker = sh.marker();
    let sent = format!("{}?q={marker}%27%22%3C%3E", req.base_url());
    let point = Point::Header("Referer".into());
    xss_probe(sh, req, &point, &marker, sent, &format!("{marker}'\"<>")).await;
}

/// Send `sent` at `point`; report when the page holds `payload` (what `sent` means) in a way that breaks out.
async fn xss_probe(sh: &Shared, req: &Req, point: &Point, marker: &str, sent: String, payload: &str) {
    let Some(a) = sh.send(req, req.bytes(Some((point, &sent)))).await else {
        return;
    };
    if !is_html(&a) {
        return;
    }
    let detail = if a.body.contains(payload) {
        format!(
            "A value sent in {} comes back in an HTML page with its quotes and angle brackets unescaped.",
            req.label(point)
        )
    } else if let Some(why) = reflection_breaks_out(&a.body, marker) {
        format!(
            "A value sent in {} comes back in an HTML page with {why}.",
            req.label(point)
        )
    } else {
        return;
    };
    sh.report(Finding {
        check: XSS_REFLECTED.into(),
        title: "Reflected cross-site scripting".into(),
        severity: Severity::Medium,
        confidence: Confidence::Firm,
        url: req.base_url(),
        point: req.label(point),
        payload: sent,
        detail,
        remediation:
            "Encode untrusted data for the context it is written into, and send a Content-Security-Policy."
                .into(),
        cwe: vec![79],
        flow_id: a.flow_id,
    });
}

/// Which of `'` `"` `<` `>` (sent in that order right after the marker) come back as themselves.
fn surviving(after: &str) -> [bool; 4] {
    let mut raw = [false; 4];
    let mut rest = after;
    for (i, c) in ['\'', '"', '<', '>'].into_iter().enumerate() {
        if let Some(r) = rest.strip_prefix(c) {
            raw[i] = true;
            rest = r;
        } else if rest.starts_with('&') {
            let Some(j) = rest.find(';').filter(|j| *j <= 10) else {
                return raw;
            };
            rest = &rest[j + 1..];
        } else if let Some(r) = rest.strip_prefix('\\') {
            // `\"`, `\'`, or `\x3c`, `\u003c`.
            let skip = match r.chars().next() {
                Some('x') => 3,
                Some('u') => 5,
                _ => 1,
            };
            rest = r.get(skip..).unwrap_or("");
        } else {
            return raw;
        }
    }
    raw
}

/// A marker reflected with only some of its characters escaped is still a way out when the character left alone is
/// the one the place it sits in needs: a quote that closes the attribute or string it is inside, or both angle
/// brackets in running text.
fn reflection_breaks_out(body: &str, marker: &str) -> Option<&'static str> {
    for (at, _) in body.match_indices(marker) {
        let raw = surviving(&body[at + marker.len()..]);
        let before = &body[..at];
        let low = before.to_ascii_lowercase();
        let quote_before = before.chars().next_back().filter(|c| matches!(c, '\'' | '"'));
        let in_script = low
            .rfind("<script")
            .is_some_and(|o| low.rfind("</script").is_none_or(|c| c < o))
            && low[low.rfind("<script").unwrap_or(0)..].contains('>');
        if in_script {
            match quote_before {
                Some('\'') if raw[0] => {
                    return Some("a single quote that is not escaped, inside a script string");
                }
                Some('"') if raw[1] => {
                    return Some("a double quote that is not escaped, inside a script string");
                }
                _ => {}
            }
            continue;
        }
        if low
            .rfind("<!--")
            .is_some_and(|o| low.rfind("-->").is_none_or(|c| c < o))
        {
            // A comment is not rendered.
            continue;
        }
        let in_tag = before.rfind('<') > before.rfind('>');
        if in_tag {
            match quote_before {
                Some('\'') if raw[0] => {
                    return Some("a single quote that is not escaped, inside an attribute");
                }
                Some('"') if raw[1] => {
                    return Some("a double quote that is not escaped, inside an attribute");
                }
                None if raw[3] => return Some("a closing angle bracket that is not escaped, inside a tag"),
                _ => {}
            }
        } else if raw[2] && raw[3] {
            return Some("its angle brackets unescaped");
        }
    }
    None
}

pub(crate) fn is_html(a: &Answer) -> bool {
    a.content_type.is_empty() || a.content_type.contains("html")
}

/// The fields every finding of the checks below shares.
pub(crate) struct Hit<'a> {
    pub check: &'a str,
    pub title: &'a str,
    pub severity: Severity,
    pub confidence: Confidence,
    pub payload: String,
    pub detail: String,
    pub remediation: &'a str,
    pub cwe: u32,
}

pub(crate) fn report(sh: &Shared, req: &Req, point: &Point, flow_id: i64, h: Hit<'_>) {
    sh.report(Finding {
        check: h.check.into(),
        title: h.title.into(),
        severity: h.severity,
        confidence: h.confidence,
        url: req.base_url(),
        point: req.label(point),
        payload: h.payload,
        detail: h.detail,
        remediation: h.remediation.into(),
        cwe: vec![h.cwe],
        flow_id,
    });
}

const SQLI_FIX: &str = "Use parameterised queries; never build SQL from request data.";
const CMD_FIX: &str =
    "Do not pass request data to a shell; call the program with an argument list and validate the value.";

/// Two numbers and their product, new for every probe, so the product cannot be on the page by chance.
pub(crate) fn sum(sh: &Shared) -> (u64, u64, u64) {
    let n = u64::from_str_radix(sh.marker().trim_start_matches("bsn"), 16).unwrap_or(7);
    let (a, b) = (1000 + n % 9000, 1000 + (n / 9000) % 9000);
    (a, b, a * b)
}

/// A page that answers an always-true condition like the original and an always-false one differently, and keeps
/// doing so with other constants, is evaluating the condition.
/// What an answer says apart from the text sent: character references decoded and the payload (the input, when
/// `orig` is given) blanked out, so a page that echoes the query it ran (an error page, a debug line) answers alike
/// to conditions that differ only in what they say.
pub(crate) fn shape(a: &Answer, payload: &str) -> (u16, String) {
    let body = decode_entities(&a.body);
    let body = if payload.len() >= 3 {
        body.replace(payload, "\u{0}")
    } else {
        body
    };
    (a.status, body)
}

async fn sqli_boolean(sh: &Shared, req: &Req, point: &Point) {
    let orig = match req.value(point) {
        v if v.is_empty() => "1".to_string(),
        v => v,
    };
    let Some(base) = sh.send(req, req.bytes(Some((point, &orig)))).await else {
        return;
    };
    let base_shape = shape(&base, &orig);
    // Each: the suffixes for true, false, another true and another false, and which of the two the unchanged
    // value answers like: `AND` leaves a match a match, `OR` leaves a miss a miss.
    let mut variants: Vec<([&str; 4], bool)> = vec![
        ([" AND 1=1", " AND 1=2", " AND 2=2", " AND 2=3"], true),
        (
            ["' AND '1'='1", "' AND '1'='2", "' AND '2'='2", "' AND '2'='3"],
            true,
        ),
        ([" OR 1=1", " OR 1=2", " OR 2=2", " OR 2=3"], false),
        (
            ["' OR '1'='1", "' OR '1'='2", "' OR '2'='2", "' OR '2'='3"],
            false,
        ),
    ];
    if sh.strength() != Strength::Low {
        variants.push((
            [
                "\" AND \"1\"=\"1",
                "\" AND \"1\"=\"2",
                "\" AND \"2\"=\"2",
                "\" AND \"2\"=\"3",
            ],
            true,
        ));
        variants.push((
            [
                "\" OR \"1\"=\"1",
                "\" OR \"1\"=\"2",
                "\" OR \"2\"=\"2",
                "\" OR \"2\"=\"3",
            ],
            false,
        ));
    }
    if sh.strength() != Strength::Low {
        // A query that carries the value inside a quote and brackets (`WHERE ((name LIKE '%<v>%') AND ..)`) breaks on
        // the forms above and needs its quote and brackets closed and the rest commented out.
        variants.extend([
            (
                [" AND 1=1-- -", " AND 1=2-- -", " AND 2=2-- -", " AND 2=3-- -"],
                true,
            ),
            (
                ["' AND 1=1-- -", "' AND 1=2-- -", "' AND 2=2-- -", "' AND 2=3-- -"],
                true,
            ),
            (
                [
                    "') AND 1=1-- -",
                    "') AND 1=2-- -",
                    "') AND 2=2-- -",
                    "') AND 2=3-- -",
                ],
                true,
            ),
            (
                [
                    "')) AND 1=1-- -",
                    "')) AND 1=2-- -",
                    "')) AND 2=2-- -",
                    "')) AND 2=3-- -",
                ],
                true,
            ),
            (
                ["' OR 1=1-- -", "' OR 1=2-- -", "' OR 2=2-- -", "' OR 2=3-- -"],
                false,
            ),
            (
                ["') OR 1=1-- -", "') OR 1=2-- -", "') OR 2=2-- -", "') OR 2=3-- -"],
                false,
            ),
            (
                [
                    "')) OR 1=1-- -",
                    "')) OR 1=2-- -",
                    "')) OR 2=2-- -",
                    "')) OR 2=3-- -",
                ],
                false,
            ),
        ]);
    }
    for (v, and) in variants {
        let [t, f, t2, f2] = v.map(|c| format!("{orig}{c}"));
        // A commented-out tail also drops whatever the query had after the value, so even the side the unchanged
        // value answers like need not look like it: only the true and false forms must differ, twice.
        let anchored = !v[0].contains("-- -");
        let Some(at) = sh.send(req, req.bytes(Some((point, &t)))).await else {
            return;
        };
        let st = shape(&at, &t);
        // The side the unchanged value answers like must look like it.
        if anchored && and && st != base_shape {
            continue;
        }
        let Some(af) = sh.send(req, req.bytes(Some((point, &f)))).await else {
            return;
        };
        let sf = shape(&af, &f);
        if anchored && !and && sf != base_shape {
            continue;
        }
        if sf == st {
            continue;
        }
        let Some(at2) = sh.send(req, req.bytes(Some((point, &t2)))).await else {
            return;
        };
        let Some(af2) = sh.send(req, req.bytes(Some((point, &f2)))).await else {
            return;
        };
        if shape(&at2, &t2) == st && shape(&af2, &f2) == sf {
            report(
                sh,
                req,
                point,
                af.flow_id,
                Hit {
                    check: SQLI_BOOLEAN,
                    title: "SQL injection (boolean blind)",
                    severity: Severity::High,
                    confidence: Confidence::Firm,
                    detail: format!(
                        "In {} the conditions `{}` and `{}` gave one page (status {}), and `{}` and `{}` gave a \
                         different one (status {}), twice with different constants.",
                        req.label(point),
                        v[0].trim(),
                        v[2].trim(),
                        at.status,
                        v[1].trim(),
                        v[3].trim(),
                        af.status,
                    ),
                    payload: f,
                    remediation: SQLI_FIX,
                    cwe: 89,
                },
            );
            return;
        }
    }
}

/// The proof by time shared by the sleep checks: `slow` takes at least [`DELAY`], `fast` does not, and `slow` takes
/// it again. Outer `None`: the scan must stop; inner `None`: not proven.
pub(crate) async fn timed(
    sh: &Shared,
    req: &Req,
    point: &Point,
    slow: &str,
    fast: &str,
) -> Option<Option<Answer>> {
    let a = sh.send(req, req.bytes(Some((point, slow)))).await?;
    if a.elapsed < DELAY {
        return Some(None);
    }
    let c = sh.send(req, req.bytes(Some((point, fast)))).await?;
    if c.elapsed >= DELAY * 3 / 4 {
        return Some(None);
    }
    let a2 = sh.send(req, req.bytes(Some((point, slow)))).await?;
    Some((a2.elapsed >= DELAY).then_some(a))
}

/// A page too slow on its own proves nothing by time.
pub(crate) async fn is_quick(sh: &Shared, req: &Req, point: &Point, orig: &str) -> bool {
    match sh.send(req, req.bytes(Some((point, orig)))).await {
        Some(b) => b.elapsed < DELAY * 3 / 4,
        None => false,
    }
}

async fn sqli_time(sh: &Shared, req: &Req, point: &Point) {
    let orig = req.value(point);
    if !is_quick(sh, req, point, &orig).await {
        return;
    }
    let n = DELAY_SECS;
    let mut variants: Vec<(String, String)> = vec![
        (
            format!("{orig}' AND SLEEP({n})-- -"),
            format!("{orig}' AND SLEEP(0)-- -"),
        ),
        (
            format!("{orig} AND SLEEP({n})-- -"),
            format!("{orig} AND SLEEP(0)-- -"),
        ),
    ];
    if sh.strength() != Strength::Low {
        // Each is what comes after the value, with `{n}` standing for the seconds. A second statement needs a
        // driver that runs one; the `AND` forms do not.
        for after in [
            // PostgreSQL
            "';SELECT pg_sleep({n})--",
            "' AND 1=(SELECT 1 FROM PG_SLEEP({n}))-- -",
            " AND 1=(SELECT 1 FROM PG_SLEEP({n}))-- -",
            // SQL Server
            "';WAITFOR DELAY '0:0:{n}'--",
            ";WAITFOR DELAY '0:0:{n}'--",
            // Oracle
            "' AND 1=DBMS_PIPE.RECEIVE_MESSAGE('a',{n})-- -",
            " AND 1=DBMS_PIPE.RECEIVE_MESSAGE('a',{n})-- -",
            // MySQL, in double quotes
            "\" AND SLEEP({n})-- -",
        ] {
            let with = |secs: u64| format!("{orig}{}", after.replace("{n}", &secs.to_string()));
            variants.push((with(n), with(0)));
        }
    }
    for (slow, fast) in variants {
        let Some(r) = timed(sh, req, point, &slow, &fast).await else {
            return;
        };
        if let Some(a) = r {
            report(
                sh,
                req,
                point,
                a.flow_id,
                Hit {
                    check: SQLI_TIME,
                    title: "SQL injection (time based)",
                    severity: Severity::High,
                    confidence: Confidence::Firm,
                    detail: format!(
                        "In {} an injected sleep of {n} seconds delayed the answer ({} ms) and a sleep of zero \
                         did not; the delay came again on a second try.",
                        req.label(point),
                        a.elapsed.as_millis()
                    ),
                    payload: slow,
                    remediation: SQLI_FIX,
                    cwe: 89,
                },
            );
            return;
        }
    }
}

/// A marker saved by one request and read back by a plain `GET` of the same page (or the site root), which carries
/// no payload: it can only be there because the application stored it. Destructive: it saves data.
async fn xss_stored(sh: &Shared, req: &Req, point: &Point) {
    let marker = sh.marker();
    let payload = format!("{marker}'\"<>");
    if sh.send(req, req.bytes(Some((point, &payload)))).await.is_none() {
        return;
    }
    let mut pages = vec![req.page(None)];
    let root = req.page(Some("/"));
    if root.base_url() != pages[0].base_url() {
        pages.push(root);
    }
    for page in pages {
        let Some(a) = sh.send(&page, page.bytes(None)).await else {
            return;
        };
        if is_html(&a) && a.body.contains(&payload) {
            report(
                sh,
                req,
                point,
                a.flow_id,
                Hit {
                    check: XSS_STORED,
                    title: "Stored cross-site scripting",
                    severity: Severity::High,
                    confidence: Confidence::Firm,
                    detail: format!(
                        "A value sent in {} was saved and came back, with its quotes and angle brackets \
                         unescaped, when {} was read again without it.",
                        req.label(point),
                        page.base_url()
                    ),
                    payload,
                    remediation: "Encode stored data for the context it is written into when it is shown, and \
                                  send a Content-Security-Policy.",
                    cwe: 79,
                },
            );
            return;
        }
    }
}

/// Template syntax with arithmetic in it: the product coming back means the engine evaluated it.
async fn ssti(sh: &Shared, req: &Req, point: &Point) {
    let (a, b, p) = sum(sh);
    let mut payloads = vec![format!("{{{{{a}*{b}}}}}"), format!("${{{a}*{b}}}")];
    if sh.strength() != Strength::Low {
        payloads.push(format!("<%= {a}*{b} %>"));
        payloads.push(format!("#{{{a}*{b}}}"));
    }
    let product = p.to_string();
    for payload in payloads {
        let Some(r) = sh.send(req, req.bytes(Some((point, &payload)))).await else {
            return;
        };
        if r.body.contains(&product) {
            report(
                sh,
                req,
                point,
                r.flow_id,
                Hit {
                    check: SSTI,
                    title: "Server-side template injection",
                    severity: Severity::High,
                    confidence: Confidence::Firm,
                    detail: format!(
                        "`{payload}` sent in {} came back as {product}: the application evaluates template \
                         syntax in the value.",
                        req.label(point)
                    ),
                    payload,
                    remediation: "Never build templates from request data; pass it to the template as a value.",
                    cwe: 1336,
                },
            );
            return;
        }
    }
}

/// An injected command that prints a computed number, or one that sleeps.
/// What RFC 6265 does not allow in a cookie value (space, `"`, `,`, `;`, `\`, control and non-ASCII bytes) as
/// `%XX`, the way an application's own script would set it.
fn cookie_encoded(v: &str) -> String {
    let mut out = String::with_capacity(v.len());
    for b in v.bytes() {
        if b.is_ascii_graphic() && !matches!(b, b'"' | b',' | b';' | b'\\') {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Some servers drop a cookie holding a space; others never decode one. Payloads for a cookie go both ways.
fn encode_for_cookie(point: &Point, payloads: &mut Vec<String>) {
    if matches!(point, Point::Cookie(_)) {
        let encoded: Vec<String> = payloads.iter().map(|p| cookie_encoded(p)).collect();
        payloads.extend(encoded);
    }
}

async fn cmd_injection(sh: &Shared, req: &Req, point: &Point) {
    let orig = req.value(point);
    let (a, b, p) = sum(sh);
    let product = p.to_string();
    let mut echoes = vec![
        format!("{orig};echo $(({a}*{b}))"),
        format!("{orig}|echo $(({a}*{b}))"),
    ];
    let short = short(sh);
    if short {
        echoes.truncate(1);
    } else if sh.strength() != Strength::Low {
        echoes.push(format!("{orig}$(echo $(({a}*{b})))"));
        echoes.push(format!("{orig}&& echo $(({a}*{b}))"));
        // Out of single quotes, and on a line of its own for a filter that only knows `;`, `|` and `&`.
        echoes.push(format!("{orig}';echo $(({a}*{b}));'"));
        echoes.push(format!("{orig}\necho $(({a}*{b}))"));
    }
    if sh.strength() == Strength::High {
        echoes.push(format!("{orig}&set /a {a}*{b}"));
    }
    encode_for_cookie(point, &mut echoes);
    let mut probes: Vec<(String, String)> = echoes.into_iter().map(|p| (p, product.clone())).collect();
    if !short && sh.strength() != Strength::Low {
        // The value run as the command itself, with no shell: nothing can be appended, but it can be a command.
        // `expr` subtracts, so the number it prints is not in the request.
        let number = a * 1_000_000 + b;
        let mut command = vec![format!("expr {} - 7", number + 7)];
        encode_for_cookie(point, &mut command);
        probes.extend(command.into_iter().map(|p| (p, number.to_string())));
    }
    for (payload, product) in probes {
        let Some(r) = sh.send(req, req.bytes(Some((point, &payload)))).await else {
            return;
        };
        if r.body.contains(&product) {
            report(
                sh,
                req,
                point,
                r.flow_id,
                Hit {
                    check: CMD_INJECTION,
                    title: "OS command injection",
                    severity: Severity::High,
                    confidence: Confidence::Certain,
                    detail: format!(
                        "In {} the injected command `{}` printed {product}, a number the shell had to compute.",
                        req.label(point),
                        payload.trim_start_matches(&orig)
                    ),
                    payload,
                    remediation: CMD_FIX,
                    cwe: 78,
                },
            );
            return;
        }
    }
    if !is_quick(sh, req, point, &orig).await {
        return;
    }
    let n = DELAY_SECS;
    let mut variants = vec![(format!("{orig};sleep {n}"), format!("{orig};sleep 0"))];
    if sh.strength() != Strength::Low {
        if !short {
            variants.push((format!("{orig}|sleep {n}"), format!("{orig}|sleep 0")));
        }
        // Between double quotes only this one runs, and a value used there answers like any other.
        variants.push((format!("{orig}$(sleep {n})"), format!("{orig}$(sleep 0)")));
    }
    if matches!(point, Point::Cookie(_)) {
        let encoded: Vec<_> = variants
            .iter()
            .map(|(s, f)| (cookie_encoded(s), cookie_encoded(f)))
            .collect();
        variants.extend(encoded);
    }
    for (slow, fast) in variants {
        let Some(r) = timed(sh, req, point, &slow, &fast).await else {
            return;
        };
        if let Some(a) = r {
            report(
                sh,
                req,
                point,
                a.flow_id,
                Hit {
                    check: CMD_INJECTION,
                    title: "OS command injection (time based)",
                    severity: Severity::High,
                    confidence: Confidence::Firm,
                    detail: format!(
                        "In {} an injected `sleep {n}` delayed the answer ({} ms) and `sleep 0` did not; the \
                         delay came again on a second try.",
                        req.label(point),
                        a.elapsed.as_millis()
                    ),
                    payload: slow,
                    remediation: CMD_FIX,
                    cwe: 78,
                },
            );
            return;
        }
    }
}

/// The start of a system file only a traversal could have made the application read.
pub(crate) fn file_signature(body: &str) -> Option<&'static str> {
    let decoded = decode_entities(body);
    let body = decoded.as_str();
    if body.contains("root:x:0:0:") || body.contains("root:*:0:0:") {
        Some("/etc/passwd")
    } else if body.contains("; for 16-bit app support")
        || (body.contains("[fonts]") && body.contains("[extensions]"))
    {
        Some("win.ini")
    } else {
        None
    }
}

async fn path_traversal(sh: &Shared, req: &Req, point: &Point) {
    let mut payloads = vec!["../../../../../../../../etc/passwd".to_string()];
    if short(sh) {
        payloads.push("..\\..\\..\\..\\..\\..\\windows\\win.ini".into());
    } else if sh.strength() != Strength::Low {
        payloads.push("/etc/passwd".into());
        payloads.push("....//....//....//....//....//....//etc/passwd".into());
        payloads.push("..%2f..%2f..%2f..%2f..%2f..%2f..%2fetc%2fpasswd".into());
        payloads.push("..\\..\\..\\..\\..\\..\\windows\\win.ini".into());
        // An include that insists on a name starting with `file` (a prefix filter) takes a file URL.
        payloads.push("file:///etc/passwd".into());
    }
    for payload in payloads {
        let Some(r) = sh.send(req, req.bytes(Some((point, &payload)))).await else {
            return;
        };
        let Some(file) = file_signature(&r.body) else {
            continue;
        };
        // The unchanged request must not already show it.
        let Some(base) = sh.send(req, req.bytes(None)).await else {
            return;
        };
        if file_signature(&base.body).is_some() {
            return;
        }
        report(
            sh,
            req,
            point,
            r.flow_id,
            Hit {
                check: PATH_TRAVERSAL,
                title: "Path traversal",
                severity: Severity::High,
                confidence: Confidence::Certain,
                detail: format!(
                    "`{payload}` in {} made the application return {file}.",
                    req.label(point)
                ),
                payload,
                remediation: "Map names to files with an allow list, or resolve the path and check that it stays \
                              inside the intended directory.",
                cwe: 22,
            },
        );
        return;
    }
    if sh.strength() != Strength::Low {
        path_open_oracle(sh, req, point).await;
    }
}

/// The answer with every string in `echoes` (and their decoded, slash-flipped, encoded and letters-and-digits forms) blanked out, the same ones
/// whichever probe it answered, so a page that repeats what it was sent reads alike for probes that differ only in
/// what they say. Longer strings go first so a probe is blanked whole.
fn without_echoes(r: &Answer, echoes: &[&str]) -> (u16, String) {
    let mut body = decode_entities(&r.body);
    // A path point sends the probe percent-encoded, and an error page prints the path as it arrived.
    let encoded = |e: &str, hex: fn(u8) -> String| -> String {
        e.bytes()
            .map(|b| {
                if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
                    char::from(b).to_string()
                } else {
                    hex(b)
                }
            })
            .collect()
    };
    let mut all: Vec<String> = echoes
        .iter()
        .flat_map(|e| {
            [
                (*e).to_string(),
                e.replace('\\', "/"),
                encoded(e, |b| format!("%{b:02X}")),
                encoded(e, |b| format!("%{b:02x}")),
                // An id cut down to its letters and digits, as order trackers and slug builders do.
                e.chars().filter(char::is_ascii_alphanumeric).collect(),
            ]
        })
        .collect();
    all.sort_by_key(|e| std::cmp::Reverse(e.len()));
    for e in all.iter().filter(|e| !e.is_empty()) {
        body = body.replace(e.as_str(), "\u{1}");
    }
    (r.status, body)
}

/// A page that opens, or checks for, the file it is given and tells so (`Now ready to write`, `file exists`, a 404)
/// but never prints the file shows the traversal only as a difference: a path that can be opened, reached through
/// dot-dot sequences, answers differently from one that cannot. `/dev/null` is the file: it opens for reading and
/// for writing on any Unix system and nothing sent to it, or truncated, is lost. The control is a path below that
/// file (`/dev/null/<marker>`), which no system can open, so both probes differ only in whether the path exists.
/// Each answer is taken twice, so a page that changes by itself (a clock, a token) is not read as an answer.
async fn path_open_oracle(sh: &Shared, req: &Req, point: &Point) {
    let opens = "../../../../../../../../dev/null".to_string();
    let missing = format!("{opens}/{}", sh.marker());
    let mut seen = Vec::with_capacity(4);
    let tail = missing.rsplit('/').next().unwrap_or_default().to_string();
    for payload in [&opens, &missing, &opens, &missing] {
        let Some(r) = sh.send(req, req.bytes(Some((point, payload)))).await else {
            return;
        };
        // The same strings are blanked in every answer: blanking `null` only in the answers to the first probe
        // would make a page that merely contains the word look different.
        seen.push((without_echoes(&r, &[&opens, &missing, &tail]), r.flow_id));
    }
    let [(a, flow), (b, _), (a2, _), (b2, _)] = &seen[..] else {
        return;
    };
    if a != a2 || b != b2 || a == b {
        return;
    }
    report(
        sh,
        req,
        point,
        *flow,
        Hit {
            check: PATH_TRAVERSAL,
            title: "Path traversal (the answer shows whether a file opens)",
            severity: Severity::High,
            confidence: Confidence::Firm,
            detail: format!(
                "The application answered differently for `{opens}` in {} (a file every Unix system can open) than \
                 for `{missing}` (a path below it, which no system can open), each time it was asked. The \
                 dot-dot sequences reach the file system and the path is used to open or test a file, though the \
                 page does not print the file. Whether it reads, writes or only tests the file is not known.",
                req.label(point)
            ),
            payload: opens,
            remediation: "Map names to files with an allow list, or resolve the path and check that it stays \
                          inside the intended directory.",
            cwe: 22,
        },
    );
}

/// The host a `Location` value sends the browser to, if it names one (`https://h/`, `//h/`, `/\h`, `https:h`).
pub(crate) fn redirect_host(location: &str) -> Option<String> {
    let l = location.trim();
    let rest = l
        .strip_prefix("https:")
        .or_else(|| l.strip_prefix("http:"))
        .unwrap_or(l);
    let rest = rest.trim_start_matches(['/', '\\']);
    if rest.len() == l.len() {
        // No scheme and no leading slash: a relative reference.
        return None;
    }
    if rest.len() + 1 == l.len() && !l.starts_with("https:") && !l.starts_with("http:") {
        // One slash: a path on this host.
        return None;
    }
    let host: String = rest
        .chars()
        .take_while(|c| !matches!(c, '/' | '\\' | '?' | '#' | ':' | '@'))
        .collect();
    (!host.is_empty()).then(|| host.to_ascii_lowercase())
}

/// The URL in `0; url=...` (a `Refresh` header or a meta refresh `content`).
fn refresh_target(v: &str) -> Option<String> {
    let low = v.to_ascii_lowercase();
    let i = low.find("url")? + 3;
    let u = v[i..].trim_start().strip_prefix('=')?;
    Some(u.trim().trim_matches(['\'', '"']).to_string())
}

/// The target of the first `<meta http-equiv="refresh" content="0;url=...">` in a page.
fn meta_refresh_target(body: &str) -> Option<String> {
    let low = body.to_ascii_lowercase();
    let at = low.find("http-equiv")?;
    let tag_end = low[at..].find('>')? + at;
    let tag = decode_entities(&body[at..tag_end]);
    if !tag.to_ascii_lowercase().contains("refresh") {
        return None;
    }
    let c = tag.to_ascii_lowercase().find("content")?;
    let content = tag[c..].split_once('=')?.1.trim_start();
    let q = content.chars().next().filter(|c| matches!(c, '\'' | '"'));
    let inner = match q {
        Some(q) => content[1..].split(q).next()?,
        None => content.split_whitespace().next()?,
    };
    refresh_target(inner)
}

async fn open_redirect(sh: &Shared, req: &Req, point: &Point) {
    let host = format!("{}.invalid", sh.marker());
    let mut payloads = vec![format!("https://{host}/")];
    if sh.strength() != Strength::Low {
        payloads.push(format!("//{host}/"));
    }
    if sh.strength() == Strength::High {
        payloads.push(format!("/\\{host}"));
    }
    // A check that the target still contains something of the page's own (`info.php`, `/app/`) is met by keeping the
    // original value after the host.
    let orig = req.value(point);
    if sh.strength() != Strength::Low && !orig.is_empty() && !orig.contains(['\r', '\n']) {
        payloads.push(format!("//{host}/?{orig}"));
    }
    for payload in payloads {
        let Some(r) = sh.send(req, req.bytes(Some((point, &payload)))).await else {
            return;
        };
        let to = header(&r, "location").and_then(redirect_host);
        // A page can also send the browser on with a `Refresh` header or a `<meta http-equiv="refresh">`.
        let refreshed = header(&r, "refresh")
            .and_then(refresh_target)
            .or_else(|| meta_refresh_target(&r.body))
            .and_then(|u| redirect_host(&u));
        if ((300..400).contains(&r.status) && to.as_deref() == Some(host.as_str()))
            || refreshed.as_deref() == Some(host.as_str())
        {
            report(
                sh,
                req,
                point,
                r.flow_id,
                Hit {
                    check: OPEN_REDIRECT,
                    title: "Open redirect",
                    severity: Severity::Medium,
                    confidence: Confidence::Certain,
                    detail: format!(
                        "A host sent in {} came back as the Location of a {} response.",
                        req.label(point),
                        r.status
                    ),
                    payload,
                    remediation: "Redirect only to relative paths or to hosts on an allow list.",
                    cwe: 601,
                },
            );
            return;
        }
    }
}

/// A line break in the value starts a new header in the response, with a name only this probe could have chosen.
async fn crlf_injection(sh: &Shared, req: &Req, point: &Point) {
    // A cookie or request header value would put the line break into the request itself.
    if matches!(point, Point::Cookie(_) | Point::Header(_)) {
        return;
    }
    let orig = req.value(point);
    let name = format!("x-bosun-{}", sh.marker());
    let mut payloads = vec![format!("{orig}\r\n{name}: injected")];
    if sh.strength() != Strength::Low {
        payloads.push(format!("{orig}\n{name}: injected"));
    }
    for payload in payloads {
        let Some(r) = sh.send(req, req.bytes(Some((point, &payload)))).await else {
            return;
        };
        if header(&r, &name).is_some() {
            report(
                sh,
                req,
                point,
                r.flow_id,
                Hit {
                    check: CRLF_INJECTION,
                    title: "CRLF injection (header injection)",
                    severity: Severity::Medium,
                    confidence: Confidence::Certain,
                    detail: format!(
                        "A line break in {} added the response header {name}.",
                        req.label(point)
                    ),
                    payload,
                    remediation: "Reject or strip CR and LF in any value written into a response header.",
                    cwe: 113,
                },
            );
            return;
        }
    }
}

pub(crate) fn header<'a>(a: &'a Answer, name: &str) -> Option<&'a str> {
    a.headers.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str())
}

/// An origin of the scanner's choosing (and `null`) allowed together with credentials: any site can read the
/// answer as the signed-in user.
async fn cors(sh: &Shared, req: &Req, point: &Point) {
    let mut origins = vec![format!("https://{}.invalid", sh.marker())];
    if sh.strength() != Strength::Low {
        origins.push("null".to_string());
    }
    for origin in origins {
        let Some(r) = sh.send(req, req.bytes_with(None, &[("Origin", &origin)])).await else {
            return;
        };
        let allowed =
            header(&r, "access-control-allow-origin").is_some_and(|v| v.eq_ignore_ascii_case(&origin));
        let credentials =
            header(&r, "access-control-allow-credentials").is_some_and(|v| v.eq_ignore_ascii_case("true"));
        if allowed && credentials {
            report(
                sh,
                req,
                point,
                r.flow_id,
                Hit {
                    check: CORS,
                    title: "CORS misconfiguration",
                    severity: Severity::Medium,
                    confidence: Confidence::Certain,
                    detail: format!(
                        "With `Origin: {origin}` the answer carries `Access-Control-Allow-Origin: {origin}` and \
                         `Access-Control-Allow-Credentials: true`: a page on any origin can read it with the \
                         user's cookies."
                    ),
                    payload: format!("Origin: {origin}"),
                    remediation: "Allow only an explicit list of origins; never reflect the request's Origin or \
                                  allow null with credentials.",
                    cwe: 942,
                },
            );
            return;
        }
    }
}

/// A `Host` or `X-Forwarded-Host` of the scanner's choosing used to build links or redirects (password reset
/// poisoning, cache poisoning). The marker must come back as a host: after `//` in the body or in `Location`.
async fn host_header(sh: &Shared, req: &Req, point: &Point) {
    let host = format!("{}.invalid", sh.marker());
    let mut probes: Vec<(String, Vec<u8>)> = vec![(
        format!("X-Forwarded-Host: {host}"),
        req.bytes_with(None, &[("X-Forwarded-Host", &host)]),
    )];
    if sh.strength() != Strength::Low {
        probes.push((format!("Host: {host}"), req.bytes_with(Some(&host), &[])));
    }
    let link = format!("//{host}");
    for (payload, raw) in probes {
        let Some(r) = sh.send(req, raw).await else { return };
        let in_location = header(&r, "location").is_some_and(|l| l.contains(&host));
        if in_location || r.body.contains(&link) {
            report(
                sh,
                req,
                point,
                r.flow_id,
                Hit {
                    check: HOST_HEADER,
                    title: "Host header attack",
                    severity: Severity::Medium,
                    confidence: Confidence::Firm,
                    detail: format!(
                        "The host from `{payload}` came back in {}: the application builds links from a header \
                         the client controls.",
                        if in_location {
                            "the Location header"
                        } else {
                            "a link in the page"
                        }
                    ),
                    payload,
                    remediation: "Build absolute URLs from a configured host name, and reject unknown Host values.",
                    cwe: 644,
                },
            );
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redirect_hosts() {
        assert_eq!(redirect_host("https://a.invalid/x").as_deref(), Some("a.invalid"));
        assert_eq!(redirect_host("//A.invalid").as_deref(), Some("a.invalid"));
        assert_eq!(redirect_host("/\\a.invalid").as_deref(), Some("a.invalid"));
        assert_eq!(redirect_host("https:a.invalid").as_deref(), Some("a.invalid"));
        assert_eq!(redirect_host("http://u@a.invalid").as_deref(), Some("u"));
        assert_eq!(redirect_host("/home"), None);
        assert_eq!(redirect_host("home?x=//a.invalid"), None);
        assert_eq!(redirect_host(""), None);
        assert_eq!(redirect_host("///"), None);
    }

    #[test]
    fn a_reflection_is_a_way_out_only_for_the_character_its_place_needs() {
        let m = "bsn1";
        // Text: only whole angle brackets matter; a quote is harmless there.
        assert!(reflection_breaks_out("<p>bsn1'\"<></p>", m).is_some());
        assert!(reflection_breaks_out("<p>bsn1&#39;&quot;<></p>", m).is_some());
        assert!(reflection_breaks_out("<p>bsn1'\"&lt;&gt;</p>", m).is_none());
        // Attribute: the quote that closes it.
        assert!(reflection_breaks_out("<input value=\"bsn1'\"&lt;&gt;\">", m).is_some());
        assert!(reflection_breaks_out("<input value='bsn1'\"&lt;&gt;'>", m).is_some());
        assert!(reflection_breaks_out("<input value=\"bsn1&#39;&quot;&lt;&gt;\">", m).is_none());
        // A quote of the other kind does not close it.
        assert!(reflection_breaks_out("<input value=\"bsn1'&quot;&lt;&gt;\">", m).is_none());
        // Script string.
        assert!(reflection_breaks_out("<script>var q = \"bsn1'\"&lt;&gt;\";</script>", m).is_some());
        assert!(reflection_breaks_out("<script>var q = \"bsn1\\'\\\"\\x3c\\x3e\";</script>", m).is_none());
        // Once the script is closed it is text again.
        assert!(reflection_breaks_out("<script>1</script><p>bsn1'\"&lt;&gt;</p>", m).is_none());
        // A comment is not rendered.
        assert!(reflection_breaks_out("<!-- bsn1'\"<> -->", m).is_none());
        // The marker is not on the page.
        assert!(reflection_breaks_out("<p>nothing</p>", m).is_none());
    }

    #[test]
    fn refresh_targets() {
        assert_eq!(
            refresh_target("0; url=https://a.invalid/").as_deref(),
            Some("https://a.invalid/")
        );
        assert_eq!(
            refresh_target("5;URL='//a.invalid'").as_deref(),
            Some("//a.invalid")
        );
        assert_eq!(refresh_target("5"), None);
        assert_eq!(
            meta_refresh_target("<meta http-equiv=\"refresh\" content=\"0;url=//a.invalid/x\">").as_deref(),
            Some("//a.invalid/x")
        );
        assert_eq!(
            meta_refresh_target("<meta http-equiv=\"content-type\" content=\"text/html\">"),
            None
        );
        assert_eq!(meta_refresh_target("<p>hi</p>"), None);
    }

    #[test]
    fn database_errors_of_the_common_engines_are_recognised() {
        let mut missed = vec![];
        for e in [
            "You have an error in your SQL syntax; check the manual",
            "ERROR: syntax error at or near \"'\" LINE 1",
            "org.postgresql.util.PSQLException: ERROR: unterminated quoted string at or near \"'\"",
            "Unclosed quotation mark after the character string ''.",
            "ORA-01756: quoted string not properly terminated",
            "ORA-00933: SQL command not properly ended",
            "SQLite3::SQLException: unrecognized token: \"'\"",
            "[SQLITE_ERROR] SQL error or missing database (unrecognized token: \"'\")",
            "SQLSTATE[42000]: Syntax error or access violation: 1064",
            "java.sql.SQLSyntaxErrorException: Syntax error in SQL statement",
            "System.Data.SqlClient.SqlException: Incorrect syntax near",
            "psycopg2.errors.SyntaxError: syntax error at or near",
            "django.db.utils.OperationalError: near \"'\": syntax error",
            "DB2 SQL Error: SQLCODE=-104, SQLSTATE=42601",
            "org.h2.jdbc.JdbcSQLSyntaxErrorException: Syntax error in SQL statement",
            "com.microsoft.sqlserver.jdbc.SQLServerException: Unclosed quotation mark",
            "Warning: pg_query(): Query failed: ERROR:",
            "mysqli_sql_exception: You have an error",
            "Npgsql.PostgresException: 42601: syntax error at or near",
            "Incorrect syntax near ''.",
            "Microsoft OLE DB Provider for SQL Server error '80040e14'",
        ] {
            if sql_error(e).is_none() {
                missed.push(e);
            }
        }
        assert!(missed.is_empty(), "not recognised: {missed:#?}");
        for e in [
            "Item 1",
            "No such user",
            "an error occurred",
            "syntax highlighting",
        ] {
            assert!(sql_error(e).is_none(), "{e}");
        }
    }

    #[test]
    fn file_signatures() {
        assert!(file_signature("root:x:0:0:root:/root:/bin/sh").is_some());
        assert!(file_signature("[fonts]\n[extensions]").is_some());
        assert!(file_signature("a page about root").is_none());
        // Printed through an HTML encoder.
        assert!(file_signature("root&#x3a;x&#x3a;0&#x3a;0&#x3a;root").is_some());
    }

    #[test]
    fn entities_are_decoded() {
        assert_eq!(decode_entities("a&#x3a;b&#58;c&amp;d&lt;&quot;"), "a:b:c&d<\"");
        assert_eq!(
            decode_entities("&#x110000; & &bogus; &#zz;"),
            "&#x110000; & &bogus; &#zz;"
        );
        assert_eq!(decode_entities("plain"), "plain");
        assert_eq!(
            sql_error("BadSqlGrammarException: x"),
            Some("badsqlgrammarexception")
        );
    }
}
