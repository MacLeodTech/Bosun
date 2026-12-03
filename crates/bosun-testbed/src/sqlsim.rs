//! Vulnerable "databases" for the SQL injection fingerprint check (WP-83): one endpoint per DBMS style and technique,
//! each with a safe twin. Nothing here runs SQL: a tiny evaluator understands only the conditions the check sends
//! (constants compared, the DBMS probes, a character of a version, name or user compared with a number, a sleep, and
//! the error-based extraction forms) and answers them the way that DBMS would, in the page, the error or the delay.
//! It holds no tables, so there is nothing to dump, and a statement it does not know is an error or a plain `false`.
//!
//! - `GET /sqli/error/{mysql,pg,mssql}?id=`: the error message of the DBMS, with the extracted text in it;
//! - `GET /sqli/blind/{mysql,pg,mssql,sqlite,oracle}?id=`: `User: alice` when the condition is true, `No such user` otherwise
//!   (errors are hidden, as in a blind injection);
//! - `GET /sqli/time/{mysql,pg,mssql}?id=`: the same page, after the sleep the condition asks for (SQL Server: a
//!   `WAITFOR DELAY '0:0:N'` after the id, which it reads as a second statement);
//! - each with a `-safe` twin that treats the id as a number and ignores anything after it;
//! - `-waf-case`, `-waf-space` and `-waf-strip` after the name (`/sqli/blind/mysql-waf-case`): the same endpoint behind
//!   a filter that answers 403 to the exact words `AND` or `and`, to any space, or that removes `AND` once, so only a
//!   respelled probe (mixed case, tabs, a doubled `AND`) gets through;
//! - `GET /sqli/diff/{mysql,pg,mssql,sqlite,oracle}?id=1` (a number) and `GET /sqli/diffstr/...?id=alice` (a string): blind
//!   like the above, but every page carries a nonce, a timestamp and a CSRF-like token that change on each request, the
//!   id is evaluated as arithmetic (`1-0`, `1+7-7` give the page of `1`, `1+7` does not) or as a string (a lone quote is the
//!   DBMS's syntax error, a balanced pair is a valid miss, and only the concatenation operator of that DBMS joins two
//!   halves of `alice`), so the page-comparison stage of the check has something to read without any error or wait;
//! - `-hdr` after the name (`/sqli/blind/mssql-hdr`): the same endpoint with the headers and cookie a stack on that DBMS
//!   tends to send (`Server`, `X-Powered-By`, a session cookie), so the check tries that DBMS first.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime};

use super::{Reply, Rq, html, param};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Db {
    MySql,
    Pg,
    Mssql,
    Sqlite,
    Oracle,
}

impl Db {
    fn from(s: &str) -> Option<Self> {
        Some(match s {
            "mysql" => Self::MySql,
            "pg" => Self::Pg,
            "mssql" => Self::Mssql,
            "sqlite" => Self::Sqlite,
            "oracle" => Self::Oracle,
            _ => return None,
        })
    }

    /// What an expression evaluates to here.
    fn value(self, expr: &str) -> Option<&'static str> {
        let e = expr.to_ascii_uppercase();
        match (self, e.as_str()) {
            (Self::MySql, "VERSION()") => Some("8.0.36-0ubuntu0.22.04.1"),
            (Self::MySql, "DATABASE()") => Some("shopdb"),
            (Self::MySql, "CURRENT_USER()") => Some("app@localhost"),
            (Self::Pg, "VERSION()") => Some("PostgreSQL 15.4 on x86_64-pc-linux-gnu"),
            (Self::Pg, "CURRENT_DATABASE()") => Some("shopdb"),
            (Self::Pg, "CURRENT_USER") => Some("app_rw"),
            (Self::Mssql, "@@VERSION") => Some("Microsoft SQL Server 2019 (RTM) - 15.0.2000.5"),
            (Self::Mssql, "DB_NAME()") => Some("ShopDB"),
            (Self::Mssql, "SYSTEM_USER") => Some("shop_app"),
            (Self::Sqlite, "SQLITE_VERSION()") => Some("3.45.1"),
            (Self::Oracle, "SELECT BANNER FROM V$VERSION WHERE ROWNUM=1") => {
                Some("Oracle Database 19c Enterprise Edition Release 19.0.0.0.0")
            }
            (Self::Oracle, "SYS_CONTEXT('USERENV','DB_NAME')") => Some("ORCLPDB1"),
            (Self::Oracle, "USER") => Some("SHOP_APP"),
            _ => None,
        }
    }

    /// The headers and cookie of a stack that usually runs on this DBMS.
    fn stack_headers(self) -> &'static [&'static str] {
        match self {
            Self::MySql => &[
                "X-Powered-By: PHP/8.2.12",
                "Set-Cookie: PHPSESSID=0a1b2c3d; Path=/",
            ],
            Self::Pg => &[
                "Server: gunicorn/21.2.0",
                "Set-Cookie: csrftoken=0a1b2c3d; Path=/",
            ],
            Self::Mssql => &[
                "Server: Microsoft-IIS/10.0",
                "X-Powered-By: ASP.NET",
                "Set-Cookie: ASP.NET_SessionId=0a1b2c3d; Path=/",
            ],
            Self::Oracle => &[
                "X-Powered-By: Servlet/4.0 JSP/2.3",
                "Set-Cookie: JSESSIONID=0a1b2c3d; Path=/",
            ],
            Self::Sqlite => &[],
        }
    }

    /// The error a bare quote makes.
    fn syntax_error(self) -> &'static str {
        match self {
            Self::MySql => "You have an error in your SQL syntax; check the manual near ''' at line 1",
            Self::Pg => "ERROR: unterminated quoted string at or near \"'\"",
            Self::Mssql => "Unclosed quotation mark after the character string ''.",
            Self::Sqlite => "SQLITE_ERROR: unrecognized token",
            Self::Oracle => "ORA-01756: quoted string not properly terminated",
        }
    }
}

/// `(a)` at the start of `s`: the text inside the first balanced pair of parentheses and what follows it.
fn parens(s: &str) -> Option<(&str, &str)> {
    let s = s.strip_prefix('(')?;
    let mut depth = 1;
    for (i, c) in s.char_indices() {
        match c {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    return Some((&s[..i], &s[i + 1..]));
                }
            }
            _ => {}
        }
    }
    None
}

/// The condition in an id such as `1 AND cond` or `1' AND cond AND '1'='1`.
fn condition(id: &str) -> Option<&str> {
    let rest = id.trim_start_matches(|c: char| c.is_ascii_digit());
    if rest.len() == id.len() {
        return None;
    }
    let rest = rest.strip_prefix('\'').unwrap_or(rest);
    let c = rest.strip_prefix(" AND ")?;
    Some(c.strip_suffix(" AND '1'='1").unwrap_or(c))
}

fn constant(s: &str) -> &str {
    s.trim().trim_matches('\'')
}

/// Evaluates a condition on `db`. `Err`: the DBMS would refuse it (the text is its error); `Ok(b)`: its value.
fn eval(db: Db, c: &str) -> Result<bool, String> {
    // 1=1, 2=3
    if let Some((l, r)) = c.split_once('=')
        && !l.contains('(')
        && !r.contains('(')
    {
        return Ok(constant(l) == constant(r));
    }
    // The probes.
    let probe = match db {
        Db::MySql => "CONNECTION_ID()>0",
        Db::Pg => "PG_BACKEND_PID()>0",
        Db::Mssql => "@@SPID>0",
        Db::Sqlite => "LENGTH(SQLITE_VERSION())>0",
        Db::Oracle => "ROWNUM>0",
    };
    if c.eq_ignore_ascii_case(probe) {
        return Ok(true);
    }
    // A character code compared with a number.
    let func = match db {
        Db::MySql | Db::Mssql => "ASCII(SUBSTRING",
        Db::Pg | Db::Oracle => "ASCII(SUBSTR",
        Db::Sqlite => "UNICODE(SUBSTR",
    };
    let up = c.to_ascii_uppercase();
    if up.starts_with(func) {
        let args = &c[func.len()..];
        // `((expr),pos,1))>n`
        if let Some((inside, rest)) = parens(args) {
            let (expr, tail) = parens(inside).ok_or("syntax")?;
            let mut it = tail.trim_start_matches(',').split(',');
            let pos: usize = it.next().and_then(|p| p.parse().ok()).ok_or("syntax")?;
            let n: u32 = rest
                .trim_start_matches(')')
                .strip_prefix('>')
                .and_then(|n| n.parse().ok())
                .ok_or("syntax")?;
            let v = db.value(expr).ok_or_else(|| format!("unknown function {expr}"))?;
            let code = v.chars().nth(pos.saturating_sub(1)).map_or(0, |ch| ch as u32);
            return Ok(code > n);
        }
    }
    Err(format!("cannot evaluate {c}"))
}

fn sleep_of(db: Db, c: &str) -> Option<u64> {
    let up = c.to_ascii_uppercase();
    let digits = |r: &str| {
        r.chars()
            .take_while(char::is_ascii_digit)
            .collect::<String>()
            .parse()
            .ok()
    };
    match db {
        Db::MySql => up.strip_prefix("SLEEP(").and_then(digits),
        Db::Pg => up.strip_prefix("1=(SELECT 1 FROM PG_SLEEP(").and_then(digits),
        _ => None,
    }
    .map(|n: u64| n.min(5))
}

/// SQL Server's `WAITFOR DELAY '0:0:N'` after the id (`1 WAITFOR DELAY '0:0:2'`, or `1' WAITFOR DELAY '0:0:2` where
/// the query's own quote closes the literal): the seconds. Nothing may follow it, as in a statement of its own.
fn waitfor_of(id: &str) -> Option<u64> {
    let rest = id.trim_start_matches(|c: char| c.is_ascii_digit());
    if rest.len() == id.len() {
        return None;
    }
    let rest = rest.strip_prefix('\'').unwrap_or(rest);
    let n = rest.strip_prefix(" WAITFOR DELAY '0:0:")?;
    let n = n.strip_suffix('\'').unwrap_or(n);
    n.parse::<u64>().ok().map(|n| n.min(5))
}

fn error_page(msg: &str) -> Reply {
    Reply::new(
        500,
        "text/html",
        format!(
            "<html><body><pre>{}</pre></body></html>",
            // Tags and entities only: a database error shows its quotes as they are.
            msg.replace('&', "&amp;")
                .replace('<', "&lt;")
                .replace('>', "&gt;")
        ),
    )
}

/// The error-based form: `EXTRACTVALUE(1,CONCAT(0x7e,(expr)))`, `1=CAST(('m'||(expr)) AS INT)`,
/// `1=CONVERT(INT,('m'+(expr)))`. `Some` with the error page when it is one of them for this DBMS.
fn extraction(db: Db, c: &str) -> Option<Reply> {
    match db {
        Db::MySql => {
            let rest = c.strip_prefix("EXTRACTVALUE(1,CONCAT(0x7e,")?;
            let (expr, _) = parens(rest)?;
            let v = db.value(expr)?;
            let v: String = v.chars().take(31).collect();
            Some(error_page(&format!("XPATH syntax error: '~{v}'")))
        }
        Db::Pg => {
            let rest = c.strip_prefix("1=CAST(('")?;
            let (marker, rest) = rest.split_once("'||")?;
            let (expr, _) = parens(rest)?;
            let v = db.value(expr)?;
            Some(error_page(&format!(
                "ERROR: invalid input syntax for type integer: \"{marker}{v}\""
            )))
        }
        Db::Mssql => {
            let rest = c.strip_prefix("1=CONVERT(INT,('")?;
            let (marker, rest) = rest.split_once("'+")?;
            let (expr, _) = parens(rest)?;
            let v = db.value(expr)?;
            Some(error_page(&format!(
                "Conversion failed when converting the varchar value '{marker}{v}' to data type int."
            )))
        }
        Db::Sqlite | Db::Oracle => None,
    }
}

/// What the filter in front of a `-waf-*` endpoint does to an id: turn it away (`Err`) or pass it on, changed or not.
#[derive(Clone, Copy)]
enum Waf {
    None,
    Case,
    Space,
    Strip,
}

impl Waf {
    fn filter(self, id: &str) -> Result<String, ()> {
        match self {
            Self::None => Ok(id.to_string()),
            Self::Case if id.contains("AND") || id.contains("and") => Err(()),
            Self::Space if id.contains(' ') => Err(()),
            Self::Case | Self::Space => Ok(id.to_string()),
            // Removes the word once, wherever the case: `ANANDD` is left with `AND`.
            Self::Strip => {
                let up = id.to_ascii_uppercase();
                Ok(up
                    .find("AND")
                    .map_or_else(|| id.to_string(), |i| format!("{}{}", &id[..i], &id[i + 3..])))
            }
        }
    }
}

/// What a database reads of the id: whitespace is a space and words are case-blind, except inside quotes and numbers
/// (`0x7e` stays hex).
fn normalise(id: &str) -> String {
    let (mut out, mut word, mut quoted) = (String::new(), String::new(), false);
    let flush = |w: &mut String, out: &mut String| {
        if w.chars().next().is_some_and(|c| c.is_ascii_digit()) {
            out.push_str(w);
        } else {
            out.push_str(&w.to_ascii_uppercase());
        }
        w.clear();
    };
    for c in id.chars() {
        if quoted {
            out.push(c);
            quoted = c != '\'';
        } else if c == '\'' {
            flush(&mut word, &mut out);
            out.push(c);
            quoted = true;
        } else if c.is_ascii_alphanumeric() || matches!(c, '_' | '$' | '@') {
            word.push(c);
        } else {
            flush(&mut word, &mut out);
            out.push(if matches!(c, '\t' | '\n' | '\r') { ' ' } else { c });
        }
    }
    flush(&mut word, &mut out);
    out
}

pub fn route(rq: &Rq<'_>) -> Option<Reply> {
    let (path, _) = rq.target.split_once('?').unwrap_or((rq.target, ""));
    let rest = path.strip_prefix("/sqli/")?;
    let (_, name) = rest.split_once('/')?;
    let name = name.strip_suffix("-safe").unwrap_or(name);
    let Some(name) = name.strip_suffix("-hdr") else {
        return plain(rq);
    };
    let db = Db::from(name)?;
    let mut r = plain(&Rq {
        target: &rq.target.replacen("-hdr", "", 1),
        ..*rq
    })?;
    for h in db.stack_headers() {
        r = r.header(*h);
    }
    Some(r)
}

static NONCE: AtomicU64 = AtomicU64::new(1);

/// A page that differs in every request in a nonce, a timestamp and a CSRF-like token, and in nothing else.
fn page(text: &str) -> Reply {
    let n = NONCE.fetch_add(1, Ordering::SeqCst);
    let t = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    html(&format!(
        "{text}<!-- req {:012x} at {t} csrf {:016x} -->",
        n.wrapping_mul(0x9E37_79B9) + 0x10_0000_0000,
        n.wrapping_mul(0x2545_F491_4F6C_DD1D) | 0x1000_0000_0000_0000
    ))
}

/// `1+7-7`: a number followed by `+n` and `-n`, then what is left.
fn arithmetic(s: &str) -> Option<(i64, &str)> {
    let digits = |r: &str| r.chars().take_while(char::is_ascii_digit).count();
    let n = digits(s);
    let mut v: i64 = s[..n].parse().ok()?;
    let mut rest = &s[n..];
    while let Some(sign) = rest.chars().next().filter(|c| matches!(c, '+' | '-')) {
        let m = digits(&rest[1..]);
        if m == 0 {
            break;
        }
        let x: i64 = rest[1..=m].parse().ok()?;
        v += if sign == '+' { x } else { -x };
        rest = &rest[m + 1..];
    }
    Some((v, rest))
}

/// The `diff` endpoints: a number evaluated as arithmetic, with visible syntax errors and a page that always varies.
fn diff_number(db: Db, id: &str, safe: bool) -> Reply {
    let yes = if safe {
        id.chars().take_while(char::is_ascii_digit).collect::<String>() == "1"
    } else {
        if id.contains('\'') {
            return error_page(db.syntax_error());
        }
        match arithmetic(id) {
            Some((v, "")) => v == 1,
            Some((v, rest)) => match rest.strip_prefix(" AND ") {
                Some(c) => v == 1 && eval(db, c) == Ok(true),
                None => return error_page(db.syntax_error()),
            },
            None => false,
        }
    };
    page(if yes { "User: alice" } else { "No such user" })
}

/// The `diffstr` endpoints: a string in quotes. A lone quote is the DBMS's syntax error, a balanced pair a valid value
/// with a quote in it, and `'||'`, `'+'` and `' '` join two halves only on the DBMSs that spell it so.
fn diff_string(db: Db, raw: &str, safe: bool) -> Reply {
    let fail = || error_page(db.syntax_error());
    let hit = |yes: bool| page(if yes { "User: alice" } else { "No such user" });
    let Some(i) = raw.find('\'').filter(|_| !safe) else {
        return hit(raw == "alice");
    };
    let (left, tail) = (&raw[..i], normalise(&raw[i..]));
    let rest = &tail[1..];
    if rest.is_empty() {
        return fail();
    }
    if rest.chars().all(|c| c == '\'') {
        return if rest.len() % 2 == 0 { fail() } else { hit(false) };
    }
    if let Some(c) = rest.strip_prefix(" AND ") {
        let c = c.strip_suffix(" AND '1'='1").unwrap_or(c);
        return hit(left == "alice" && eval(db, c) == Ok(true));
    }
    let (ok, right) = if let Some(r) = rest.strip_prefix("||'") {
        (matches!(db, Db::Pg | Db::Oracle | Db::Sqlite), r)
    } else if let Some(r) = rest.strip_prefix("+'") {
        (db == Db::Mssql, r)
    } else if let Some(r) = rest.strip_prefix(" '") {
        (db == Db::MySql, r)
    } else {
        return fail();
    };
    if !ok || right.contains('\'') {
        return fail();
    }
    // `normalise` upper-cased the right half; the database does not.
    let right = &raw[raw.len() - right.len()..];
    hit(format!("{left}{right}") == "alice")
}

fn plain(rq: &Rq<'_>) -> Option<Reply> {
    let (path, query) = rq.target.split_once('?').unwrap_or((rq.target, ""));
    if rq.method != "GET" {
        return None;
    }
    let rest = path.strip_prefix("/sqli/")?;
    let (kind, name) = rest.split_once('/')?;
    let (name, safe) = match name.strip_suffix("-safe") {
        Some(n) => (n, true),
        None => (name, false),
    };
    let (name, waf) = match name.split_once("-waf-") {
        Some((n, "case")) => (n, Waf::Case),
        Some((n, "space")) => (n, Waf::Space),
        Some((n, "strip")) => (n, Waf::Strip),
        Some(_) => return None,
        None => (name, Waf::None),
    };
    let db = Db::from(name)?;
    let Ok(id) = waf.filter(&param(query, "id")) else {
        return Some(Reply::new(
            403,
            "text/html",
            "<html><body>Request blocked by the web application firewall.</body></html>".to_string(),
        ));
    };
    if kind == "diff" {
        return Some(diff_number(db, &normalise(&id), safe));
    }
    if kind == "diffstr" {
        return Some(diff_string(db, &id, safe));
    }
    let id = normalise(&id);
    if safe {
        // A number is read from the front; the rest is never part of a statement.
        let n: String = id.chars().take_while(char::is_ascii_digit).collect();
        return Some(if kind == "error" {
            html(&format!("Item {n}"))
        } else {
            html(if n == "1" { "User: alice" } else { "No such user" })
        });
    }
    let quotes = id.matches('\'').count() % 2 == 1;
    Some(match kind {
        "error" => {
            if let Some(r) = condition(&id).and_then(|c| extraction(db, c)) {
                return Some(r);
            }
            if quotes || condition(&id).is_some_and(|c| eval(db, c).is_err()) {
                // Another DBMS's function, or a stray quote: this DBMS's own complaint, with nothing to read.
                error_page(db.syntax_error())
            } else {
                html("Item 1")
            }
        }
        "blind" => {
            let yes = match condition(&id) {
                None => id.trim() == "1",
                Some(c) => eval(db, c) == Ok(true),
            };
            html(if yes { "User: alice" } else { "No such user" })
        }
        // An error page that quotes the request URL as it came (percent-encoded), like Express's "Unexpected path":
        // it shows the payload's text and no database value, so it is no proof of an injection.
        "echo" => html(&format!("Error: Unexpected path: {path}?{query}")),
        "time" => {
            let mut r = html("Item 1");
            let secs = match db {
                Db::Mssql => waitfor_of(&id),
                _ => condition(&id).and_then(|c| sleep_of(db, c)),
            };
            if let Some(n) = secs {
                r.delay = Duration::from_secs(n);
            }
            r
        }
        _ => return None,
    })
}
