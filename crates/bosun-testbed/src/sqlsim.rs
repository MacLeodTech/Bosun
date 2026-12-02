//! Vulnerable "databases" for the SQL injection fingerprint check (WP-83): one endpoint per DBMS style and technique,
//! each with a safe twin. Nothing here runs SQL: a tiny evaluator understands only the conditions the check sends
//! (constants compared, the DBMS probes, a character of a version, name or user compared with a number, a sleep, and
//! the error-based extraction forms) and answers them the way that DBMS would, in the page, the error or the delay.
//! It holds no tables, so there is nothing to dump, and a statement it does not know is an error or a plain `false`.
//!
//! - `GET /sqli/error/{mysql,pg,mssql}?id=`: the error message of the DBMS, with the extracted text in it;
//! - `GET /sqli/blind/{mysql,pg,mssql,sqlite}?id=`: `User: alice` when the condition is true, `No such user` otherwise
//!   (errors are hidden, as in a blind injection);
//! - `GET /sqli/time/{mysql,pg}?id=`: the same page, after the sleep the condition asks for;
//! - each with a `-safe` twin that treats the id as a number and ignores anything after it.

use std::time::Duration;

use super::{Reply, Rq, html, param};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Db {
    MySql,
    Pg,
    Mssql,
    Sqlite,
}

impl Db {
    fn from(s: &str) -> Option<Self> {
        Some(match s {
            "mysql" => Self::MySql,
            "pg" => Self::Pg,
            "mssql" => Self::Mssql,
            "sqlite" => Self::Sqlite,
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
            _ => None,
        }
    }

    /// The error a bare quote makes.
    fn syntax_error(self) -> &'static str {
        match self {
            Self::MySql => "You have an error in your SQL syntax; check the manual near ''' at line 1",
            Self::Pg => "ERROR: unterminated quoted string at or near \"'\"",
            Self::Mssql => "Unclosed quotation mark after the character string ''.",
            Self::Sqlite => "SQLITE_ERROR: unrecognized token",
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
    };
    if c.eq_ignore_ascii_case(probe) {
        return Ok(true);
    }
    // A character code compared with a number.
    let func = match db {
        Db::MySql | Db::Mssql => "ASCII(SUBSTRING",
        Db::Pg => "ASCII(SUBSTR",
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
        Db::Sqlite => None,
    }
}

pub fn route(rq: &Rq<'_>) -> Option<Reply> {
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
    let db = Db::from(name)?;
    let id = param(query, "id");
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
        "time" => {
            let mut r = html("Item 1");
            if let Some(n) = condition(&id).and_then(|c| sleep_of(db, c)) {
                r.delay = Duration::from_secs(n);
            }
            r
        }
        _ => return None,
    })
}
