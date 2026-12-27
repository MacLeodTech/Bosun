//! The active scan engine.
//!
//! A scan takes a list of [`Target`]s (requests the user or the crawler found), finds the **insertion points** in
//! each (query, form and JSON body values, cookies, headers, the last path segment) and runs the enabled checks
//! on every point. The units of work (one target and one point) go through a queue with a fixed number in flight;
//! the scan can be paused, resumed and stopped, and the sink sees progress as it goes.
//!
//! Safety rules, all enforced here and not left to the caller:
//! - every request is sent by [`bosun_http::Engine::send`], which calls [`bosun_scope::Gate::check`] first: a target
//!   outside the scope is never contacted (it is listed in [`Report::refused`]), the kill switch ends the scan, and
//!   the gate's per-host rate limit applies on top of the scan's own delay;
//! - the number of requests is capped by [`Options::max_requests`];
//! - checks only read answers; the built-in ones send nothing destructive (a quote, a marker, a sleep, an
//!   arithmetic expression). The ones that save data in the application ([`DESTRUCTIVE`]) are off unless named.
//!
//! The checks here are Rust checks ([`CHECKS`]), plus the `requests:` section of the project's YAML checks
//! ([`Options::custom`], see the `yaml` module).

mod bodies;
mod cache;
mod canary;
mod checks;
mod code;
mod csrf;
mod forgery;
mod login_checks;
mod markup;
pub use csrf::is_token_name;
mod extra;
mod fingerprint;
mod health;
mod hosts;
mod inert;
mod injection;
mod oast;
mod oauth;
mod points;
mod prune;
mod race;
mod smuggle;
mod timing;
mod tokens;
mod yaml;

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bosun_http::{Engine, Exchange, SendError, SendOptions};
use bosun_model::{FlowSource, RawResponse, Target as Origin};
use bosun_scope::ScopeError;
use serde::{Deserialize, Serialize};
use tokio::task::JoinSet;

pub use bodies::Layer;
pub use fingerprint::SQLI_FINGERPRINT;
pub use oast::{
    CMDI_OAST, DNS_REBINDING_OAST, JWT_JKU_OAST, OAST_CHECKS, OastOptions, SQLI_OAST, SSRF_OAST, XSS_BLIND,
    XXE_OAST, is_oast_check,
};
pub use points::{Point, Req};
pub use prune::Skipped;

/// The checks this engine has: `(id, what it looks for)`.
pub const CHECKS: &[(&str, &str)] = &[
    (
        markup::SSI,
        "Server-side include injection: include directives in a value are run, tried where the value comes back",
    ),
    (
        markup::EL_INJECTION,
        "Expression language injection (`*{..}`, `%{..}`, preprocessing): a product is computed, tried where the value comes back",
    ),
    (
        markup::XSLT,
        "XSLT injection: a stylesheet element prints a product; tried on XML inputs and inputs that name a stylesheet or template",
    ),
    (
        markup::PARAMETER_POLLUTION,
        "Parameter pollution: a value written unencoded into a link adds parameters to it",
    ),
    (
        markup::MAIL_INJECTION,
        "Mail command injection: a line break in an address or subject draws the mail server's error; tried on inputs whose name says mail",
    ),
    (
        markup::CSV_INJECTION,
        "CSV formula injection: a value starts a cell of a CSV download as written",
    ),
    (
        markup::MASS_ASSIGNMENT,
        "Mass assignment (changes data: test systems or when named): a role or admin field the answer names can be set by sending it",
    ),
    (
        hosts::PREDICTABLE_SESSION,
        "Predictable session ids: the session cookie handed to a visitor repeats, counts up or hardly varies over twenty visits (once per host)",
    ),
    (
        hosts::HTTP_METHODS,
        "Risky HTTP methods: `TRACE /` sends the request back, or `OPTIONS /` allows WebDAV methods (none is tried; once per host)",
    ),
    (
        hosts::EXPOSED_CONSOLE,
        "Consoles and metrics open to a visitor: Spring Boot environment, Prometheus metrics, Apache server status, Go profiler, H2 console, phpMyAdmin (one GET each, once per host)",
    ),
    (
        MISSING_AUTH,
        "A request the scan's login made and a visitor was never shown is answered the same without any login (run by a scan that has crawled as a visitor too)",
    ),
    (
        BROKEN_ACCESS,
        "A request the scan's login made and a second account was never shown is answered the same to that account (run by a scan that was given a second account)",
    ),
    (
        CUSTOM_YAML,
        "The project's enabled YAML checks that send requests (opt-in): each request template is sent to every target's own origin, through the gate, and its matchers decide the finding",
    ),
    (
        timing::TIMING_HINT,
        "Response-time hint: a point whose answer time moves with one kind of input (a quote, dot-dot sequences, brackets) is noted, never reported as a finding, and gets more probes of the checks that go with it",
    ),
    (
        checks::SQLI_ERROR,
        "SQL injection, error based: a quote makes the database complain and a doubled quote does not",
    ),
    (
        checks::XSS_REFLECTED,
        "Reflected cross-site scripting: a marker with HTML metacharacters comes back unescaped in an HTML page",
    ),
    (
        checks::SQLI_BOOLEAN,
        "SQL injection, boolean blind: an always-true condition leaves the page as it was and an always-false one changes it, every time",
    ),
    (
        checks::SQLI_TIME,
        "SQL injection, time based: a sleep in the injected condition delays the answer, a sleep of zero does not",
    ),
    (
        fingerprint::SQLI_FINGERPRINT,
        "SQL injection fingerprint (intrusive, opt-in, proof only; needs each target confirmed): confirms an injection by error, boolean-blind or time-based technique and reads only the DBMS type, its version, the current database name and the current user. It never reads tables, rows, credentials or files and never sends stacked or destructive statements. It sends many requests (up to a few hundred per insertion point for the boolean technique) and, for the time-based technique, makes the server sleep",
    ),
    (
        checks::XSS_STORED,
        "Stored cross-site scripting (destructive: saves a marker in the application): a marker sent in one request comes back unescaped when the page is read again without it",
    ),
    (
        checks::SSTI,
        "Server-side template injection: an arithmetic expression in template syntax is evaluated and its result comes back",
    ),
    (
        checks::CMD_INJECTION,
        "OS command injection: an injected command's output (a computed number) comes back, or an injected sleep delays the answer",
    ),
    (
        EXPOSED_FILE,
        "Files served that should not be (backups, database dumps, environment files, repository data): found by discovery, which a scan of a test system runs",
    ),
    (
        login_checks::DEFAULT_CREDENTIALS,
        "Default credentials (tries passwords: test systems or when named): at most five well-known pairs on a login form",
    ),
    (
        login_checks::USER_ENUMERATION,
        "User enumeration (tries passwords: test systems or when named): a wrong password is answered differently for `admin` and a made-up name",
    ),
    (
        login_checks::NO_LOCKOUT,
        "No lockout (tries passwords: test systems or when named): eleven wrong passwords for the second account change nothing; it can leave that account locked",
    ),
    (
        forgery::CSRF,
        "Cross-site request forgery: a change signed in by a cookie that is not SameSite, with no anti-forgery token; on a test system it is sent again as if from another site",
    ),
    (
        code::NOSQL_INJECTION,
        "NoSQL injection: a value sent as an operator (`name[$ne]`, `{\"$ne\": ..}`) is acted on by the database, or an unknown operator draws its error",
    ),
    (
        code::CODE_INJECTION,
        "Code injection (PHP, Python, JavaScript): an expression is run by the language and prints products the request does not hold",
    ),
    (
        code::RFI,
        "Remote file inclusion: a data: address holding code is included and run",
    ),
    (
        checks::PATH_TRAVERSAL,
        "Path traversal and local file inclusion: dot-dot sequences make the application return a well-known system file, or (above low strength) answer differently for `/dev/null`, which opens, than for a path below it, which cannot, when the page prints nothing of the file",
    ),
    (
        injection::XPATH_INJECTION,
        "XPath injection: a lone quote makes the XPath engine complain and a balanced condition does not, or true and false conditions give different answers every time",
    ),
    (
        injection::LDAP_INJECTION,
        "LDAP injection: a lone bracket makes the directory client complain and a balanced filter does not, or filter wildcards give different answers from random values",
    ),
    (
        checks::OPEN_REDIRECT,
        "Open redirect: a value naming another host is returned as the target of a redirect",
    ),
    (
        checks::CRLF_INJECTION,
        "CRLF and header injection: a line break in a value starts a new response header",
    ),
    (
        checks::CORS,
        "CORS misconfiguration: an arbitrary or null Origin is allowed together with credentials",
    ),
    (
        checks::HOST_HEADER,
        "Host header attack: a Host or X-Forwarded-Host of the scanner's choosing comes back in links or redirects",
    ),
    (
        checks::XXE,
        "XML external entities: an XML body (or a JSON or form body sent as XML) with an external entity, an XInclude or a parameter entity makes the parser return a system file or an entity-loading error (in band, no out-of-band channel)",
    ),
    (
        checks::FILE_UPLOAD,
        "Unrestricted file upload (destructive: uploads a file): a multipart upload named with a script extension is accepted and its name confirmed",
    ),
    (
        checks::JWT,
        "JWT attacks: a token signed with a weak secret, accepted with `alg: none`, accepted with a changed signature, accepted when its `kid` points at an empty key, an RS256 token forged as HS256 with the public key as secret (key confusion), or verified with a key from its own `jwk` header",
    ),
    (
        checks::DESERIALIZATION,
        "Deserialization indicators: serialized-object probes make the application answer a Java, PHP, .NET or Python deserialization error",
    ),
    (
        checks::PROTOTYPE_POLLUTION,
        "Server-side prototype pollution (opt-in, off by default: the inert property it sets stays until the server restarts): a JSON `__proto__` property shows up in later answers of the same request",
    ),
    (
        checks::GRAPHQL,
        "GraphQL issues: introspection enabled, field suggestions in errors, query batching, unlimited aliases and directives, no query depth limit (30 nested selections answered), no cost limit (500 fields answered), queries over GET or as a form (CSRF), and stack traces in errors",
    ),
    (
        checks::SESSION,
        "Session weaknesses: a session cookie without HttpOnly, Secure or SameSite, and a session id chosen by the client that the server adopts",
    ),
    (
        oast::SSRF_OAST,
        "Server-side request forgery, out of band (needs an OAST server): a host on the scan's OAST server is put in each insertion point, and the application fetches it or looks it up, possibly long after answering",
    ),
    (
        oast::CMDI_OAST,
        "OS command injection, out of band (needs an OAST server): shell commands that fetch or look up a host on the scan's OAST server are put in each insertion point, so a command whose output is never shown is still found",
    ),
    (
        oast::SQLI_OAST,
        "SQL injection, out of band (needs an OAST server): statements that make the database call out (SQL Server, Oracle, MySQL and PostgreSQL forms) are put in each insertion point",
    ),
    (
        oast::XXE_OAST,
        "XML external entity injection, out of band (needs an OAST server): an XML body gets an external entity (and a parameter entity) that points at the scan's OAST server",
    ),
    (
        oast::JWT_JKU_OAST,
        "JWT `jku`/`x5u` header injection, out of band (needs an OAST server): each token the request carries is sent again with its `jku` and `x5u` headers pointing at the scan's OAST server; a server that fetches the key set a token names calls out before it checks the signature",
    ),
    (
        oast::DNS_REBINDING_OAST,
        "DNS rebinding exposure (needs an OAST server; GET requests only, three per target): the page is requested again with the `Host` of two fresh names on the scan's OAST server, to the same address; a server that gives the same answer for any name has no Host check and can be reached from a rebinding domain. A call from the server to such a name is reported too (routing by Host header)",
    ),
    (
        oast::XSS_BLIND,
        "Blind cross-site scripting (needs an OAST server; saves data, so only when named): markup that loads a script from the scan's OAST server is stored, and a callback proves something rendered it, possibly long after",
    ),
    (
        cache::CACHE_POISONING,
        "Web cache poisoning: a value sent in an unkeyed header (`X-Forwarded-Host`, `X-Host`, `X-Forwarded-Server`, `X-HTTP-Host-Override`, `X-Original-Host`, `Forwarded`; only the first at low strength) comes back in the page, and a later request for the same URL without the header gets the poisoned page from a cache. Probed under a cache-busting parameter, so no real visitor is served the probe",
    ),
    (
        cache::CACHE_DECEPTION,
        "Web cache deception: a signed-in page is also served under a made-up path ending in `.css` (after a `/`; above low strength also after `;`, `%2f`, `%0a` or an encoded dot-segment), and a stranger asking for that path gets the signed-in user's page from a cache. The path is one only this probe uses, so no real visitor is served it",
    ),
    (
        smuggle::REQUEST_SMUGGLING,
        "HTTP request smuggling (CL.TE, and TE.CL at high strength; on https targets that negotiate h2, H2.TE, and H2.CL at high strength): a request whose framing headers disagree with its body makes the server wait for bytes that never come, twice, while a plain request is answered at once. At medium strength and up a CL.TE hang is confirmed with a request the back end reads as two (a request for a missing path, then the page, on one connection); off unless named",
    ),
    (
        oauth::OAUTH_REDIRECT_URI,
        "OAuth redirect_uri: a request with a `redirect_uri` parameter is redirected to a host the scanner made up (and, at medium strength, to the registered host followed by a name of the scanner's), so authorization codes can be sent to anyone",
    ),
    (
        oauth::OAUTH_AUTHORIZATION,
        "OAuth authorization request (a GET with `response_type` and `client_id` that the endpoint answers with a redirect carrying a code or token): no `state`, no PKCE (or a `code_challenge` that can be left out), and at medium strength the implicit flow (`response_type=token`) offered to a client that asks for `code`",
    ),
    (
        oauth::OIDC_CONFIG,
        "OpenID Connect provider document (`/.well-known/openid-configuration`, read once per host): unsigned ID tokens (`none`), the implicit flow, and PKCE without S256",
    ),
    (
        race::RACE_CONDITION,
        "Race conditions: a POST, PUT, PATCH or DELETE sent several times at once succeeds more than once, and the same request afterwards is refused (a single-use action that is not atomic). Changes state, so it runs only when named",
    ),
    (
        DOM_XSS,
        "DOM-based cross-site scripting (needs a browser; opt in): each GET target is loaded in the browser with a canary in each query parameter, the fragment and `window.name`, and the page's sinks (`innerHTML`, `document.write`, `eval`, ...) are watched. A canary that reaches a sink is tentative; a payload that runs in the page is certain. Loads the target's own scripts in the sandboxed browser",
    ),
    (
        CLIENT_SIDE_DESYNC,
        "Client-side desync (needs a browser; opt in): from a blank page the browser sends the target a POST whose body is a cut-off second request, then asks for the target again. If the server answered the POST without reading its body, the second request gets the answer to the smuggled one, on the same connection. One probe per origin, five requests; nothing is read by a script",
    ),
    (
        checks::TLS,
        "TLS configuration: TLS 1.1 or older, RC4, 3DES, NULL or export suites accepted, an expired or self-signed certificate",
    ),
];

/// Checks that change state in the application (they save data, or try passwords and can lock accounts), off unless
/// named in [`Options::checks`] or the scan is of a test system.
pub const DESTRUCTIVE: &[&str] = &[
    checks::XSS_STORED,
    checks::FILE_UPLOAD,
    oast::XSS_BLIND,
    race::RACE_CONDITION,
    login_checks::DEFAULT_CREDENTIALS,
    login_checks::USER_ENUMERATION,
    login_checks::NO_LOCKOUT,
    markup::MASS_ASSIGNMENT,
];

pub fn is_destructive(id: &str) -> bool {
    DESTRUCTIVE.contains(&id)
}

/// Intrusive checks: opt-in checks that need more than a switch. They also need each target confirmed in
/// [`Options::fingerprint_confirmed`] (WP-83); a target that is not confirmed is never probed by them.
pub const INTRUSIVE: &[&str] = &[fingerprint::SQLI_FINGERPRINT];

pub fn is_intrusive(id: &str) -> bool {
    INTRUSIVE.contains(&id)
}

/// Checks that are not destructive but still leave something behind in the target, so they too run only when named.
/// Prototype pollution sets a property on every object of a running server; it is inert and random-named but stays
/// until the server restarts, and a bad merge can break other requests. Decision (WP-55): off by default.
/// Request smuggling sends requests whose framing is broken on purpose; a shared back-end connection left waiting
/// can eat the start of someone else's request, so it runs only when named.
/// DOM XSS starts a browser and runs the target's scripts in it, so it too runs only when named.
/// Client-side desync is request smuggling aimed at the visitor's own connection, so it too runs only when named.
pub const OPT_IN: &[&str] = &[
    checks::PROTOTYPE_POLLUTION,
    smuggle::REQUEST_SMUGGLING,
    DOM_XSS,
    CLIENT_SIDE_DESYNC,
    fingerprint::SQLI_FINGERPRINT,
    CUSTOM_YAML,
];

/// The project's YAML checks that have a `requests:` section (WP-54), supplied in [`Options::custom`]. Opt-in: a
/// check is text a person wrote, and its requests can be any method with any body, so it runs only when named:
/// either this id (every enabled YAML check) or a check's own id.
pub use code::{CODE_INJECTION, NOSQL_INJECTION, RFI};
pub use forgery::CSRF;
pub use login_checks::{DEFAULT_CREDENTIALS, NO_LOCKOUT, USER_ENUMERATION, login_fields};
pub use timing::TIMING_HINT;
pub const CUSTOM_YAML: &str = "active-custom-yaml";

/// Access control. Like [`DOM_XSS`] the engine here sends nothing for them: they compare identities, which the
/// API's scan does from the crawls it was given.
pub const MISSING_AUTH: &str = "active-missing-auth";
/// Reported by a scan that runs discovery, not by the engine.
pub const EXPOSED_FILE: &str = "active-exposed-file";
pub const BROKEN_ACCESS: &str = "active-broken-access";

/// Client-side desync, found through the browser like [`DOM_XSS`].
pub const CLIENT_SIDE_DESYNC: &str = "active-client-side-desync";

/// DOM-based XSS. The engine here sends no request for it: the API's scan runs it through the browser after the
/// other checks, and only when a browser is available.
pub const DOM_XSS: &str = "active-dom-xss";

/// Checks that need a browser, which this crate does not have.
pub fn is_browser_check(id: &str) -> bool {
    id == DOM_XSS || id == CLIENT_SIDE_DESYNC
}

pub fn is_opt_in(id: &str) -> bool {
    OPT_IN.contains(&id)
}

const RATE_WAIT: Duration = Duration::from_secs(60);

/// Lost-session answers in a row after which a scan with no login to renew the session stops.
const LOST_RUN_STOP: u64 = 25;

#[derive(Debug, thiserror::Error)]
pub enum ScanError {
    #[error("{0}")]
    BadOption(String),
    #[error("not a usable target: {0}")]
    BadTarget(String),
}

/// How hard a scan tries: more strength sends more requests and tests more insertion points.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum Strength {
    /// Query, form and JSON values; one probe per check.
    Low,
    /// Adds cookies and the last path segment; more probes.
    #[default]
    Medium,
    /// Adds the `User-Agent` and `Referer` headers.
    High,
}

#[derive(Debug, Clone)]
pub struct Options {
    /// Ids from [`CHECKS`]; empty runs all of them except the [`DESTRUCTIVE`] and [`OPT_IN`] ones, which run only when
    /// named (or, for the destructive ones, with [`Options::test_system`]).
    pub checks: Vec<String>,
    pub strength: Strength,
    /// Units of work in flight at once (1 to 32).
    pub concurrency: u32,
    /// The least time between two request starts in one unit, milliseconds.
    pub delay_ms: u64,
    /// Wait for a slot before each request and slow down when the site pushes back. The wait comes before a
    /// request's clock starts, so response-time checks are not skewed by it.
    pub pace: Option<bosun_http::Pace>,
    /// The most requests the scan may send; 0 (the default) sets no limit. A limit is a safety choice of the caller:
    /// the scan reports `truncated` when it ends with work left because of it.
    pub max_requests: u64,
    /// Extra headers for every request, merged under the target's own.
    pub headers: Vec<(String, String)>,
    pub verify_tls: bool,
    pub timeout_secs: u64,
    pub max_body: usize,
    /// The OAST session for the out-of-band checks; without one they do not run (and naming one is an error).
    pub oast: Option<OastOptions>,
    /// The `host:port` of the targets the user confirmed for the SQL injection fingerprint check (WP-83). The check
    /// refuses any other target, and naming it with none confirmed is an error.
    pub fingerprint_confirmed: Vec<String>,
    /// The most requests the SQL injection fingerprint sends to one insertion point before it proves the injection
    /// (1 to 1000); after that it records an inconclusive outcome. Defaults to 40.
    pub fingerprint_budget: usize,
    /// A DBMS to try first per target, `(host:port, name)` with the name one of `mysql`, `postgres`, `mssql`,
    /// `sqlite`, `oracle`. The caller derives it from the technology fingerprint (WP-82), which lives in a crate this
    /// one does not use. It only changes the order of the fingerprint check's probes; none is skipped.
    pub dbms_hints: Vec<(String, String)>,
    /// Active checks written in the YAML check language (WP-54), already compiled. They run against each target
    /// when `checks` is empty or names their id; one that uses `{{interactsh-url}}` or an interactsh matcher part
    /// needs [`Options::oast`] and does not run without it.
    pub custom: Vec<Arc<bosun_checks::Compiled>>,
    /// Leave out the points of a target that has answered everything alike (all `404`, all `403`) or that rejects
    /// the probes while serving the plain request (an input filter), keeping a spot check. Each skip is reported.
    /// On by default.
    pub prune: bool,
    /// What an answer looks like when the session has ended, for a scan that carries its own credentials and has no
    /// login to renew them (a session login brings its own [`bosun_auth::Expiry`]). Such an answer is never judged:
    /// the unit is marked unverified and run again at the end, and the scan stops, saying why, when the session
    /// stays gone. `None` (the default) judges nothing, since a plain `401` is a normal answer to a probe.
    pub logged_out: Option<bosun_auth::Expiry>,
    /// Check that the session is alive by asking this page now and then (ZAP's "poll the specified URL"). Needs a
    /// session login or [`Options::logged_out`] to judge the page's answer.
    pub session_poll: Option<SessionPoll>,
    /// The target is a test system whose data may be changed: with no checks named, the [`DESTRUCTIVE`] ones run
    /// too. Off by default.
    pub test_system: bool,
    /// The second account's user name, which the lockout check may try wrong passwords for. Without it that check
    /// does not run.
    pub lockout_user: Option<String>,
    /// The user name the scan signs in with, which the login checks never try.
    pub own_user: Option<String>,
    /// Put a fresh anti-CSRF token into form posts that carry one. On by default.
    pub csrf: bool,
    /// Report only findings at least this sure (ZAP's alert threshold). `None` reports all; the ones left out are
    /// counted in [`Report::below_threshold`].
    pub min_confidence: Option<Confidence>,
    /// The most findings one check may report; 0 (the default) sets no limit. A check that fires this often is more
    /// likely wrong than right, and a long list hides the rest. What is left out is counted in [`Report::capped`].
    pub max_per_check: usize,
    /// Run a check that found something once more before the finding is reported, and drop the finding if the
    /// second run does not find it again. Findings a check already proved by a callback or a fingerprint are not
    /// run again. On by default.
    pub reverify: bool,
}

/// A page to ask for as a signed-in user to see whether the session is still alive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionPoll {
    pub url: String,
    /// The least time between two polls, seconds.
    pub every_secs: u64,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            checks: Vec::new(),
            strength: Strength::Medium,
            concurrency: 4,
            delay_ms: 0,
            pace: None,
            max_requests: 0,
            headers: Vec::new(),
            verify_tls: false,
            timeout_secs: 20,
            max_body: 2 << 20,
            oast: None,
            fingerprint_confirmed: Vec::new(),
            fingerprint_budget: fingerprint::POINT_BUDGET,
            dbms_hints: Vec::new(),
            custom: Vec::new(),
            prune: true,
            logged_out: None,
            session_poll: None,
            test_system: false,
            lockout_user: None,
            own_user: None,
            csrf: true,
            min_confidence: None,
            max_per_check: 0,
            reverify: true,
        }
    }
}

impl Options {
    pub fn validate(&self) -> Result<(), ScanError> {
        let bad = |m: &str| Err(ScanError::BadOption(m.to_string()));
        if !(1..=32).contains(&self.concurrency) {
            return bad("concurrency is 1 to 32");
        }
        if !(1..=1000).contains(&self.fingerprint_budget) {
            return bad("fingerprint_budget is 1 to 1000");
        }
        if !(1..=300).contains(&self.timeout_secs) {
            return bad("timeout_secs is 1 to 300");
        }
        if let Some(c) = self
            .checks
            .iter()
            .find(|c| !CHECKS.iter().any(|(id, _)| id == *c) && self.custom_check(c).is_none())
        {
            return Err(ScanError::BadOption(format!("no such check: {c}")));
        }
        if self.oast.is_none()
            && self
                .checks
                .iter()
                .any(|c| oast::is_oast_check(c) || self.custom_check(c).is_some_and(|k| k.uses_oast()))
        {
            return bad("the out-of-band checks need an OAST server");
        }
        if let Some(c) = self.custom.iter().find(|c| c.is_passive()) {
            return Err(ScanError::BadOption(format!(
                "`{}` is a passive check; only checks with `requests` run here",
                c.check.id
            )));
        }
        if self.checks.iter().any(|c| c == CUSTOM_YAML) && !self.custom.iter().any(|c| !c.is_passive()) {
            return bad("the custom YAML checks need an enabled check with `requests`");
        }
        if self.checks.iter().any(|c| c == fingerprint::SQLI_FINGERPRINT)
            && !self
                .fingerprint_confirmed
                .iter()
                .any(|t| fingerprint::valid_target(t))
        {
            return bad("the SQL injection fingerprint check needs each target confirmed (`host:port`)");
        }
        if self.headers.iter().any(|(k, v)| !points::clean_header(k, v)) {
            return bad("headers must be `Name: value` on a single line");
        }
        Ok(())
    }

    fn custom_check(&self, id: &str) -> Option<&bosun_checks::Compiled> {
        self.custom.iter().map(AsRef::as_ref).find(|c| c.check.id == id)
    }

    /// Whether the YAML check `c` runs: [`CUSTOM_YAML`] or its own id is named (opt-in: never when nothing is named),
    /// and its OAST session, if it needs one, exists.
    fn custom_enabled(&self, c: &bosun_checks::Compiled) -> bool {
        if c.uses_oast() && self.oast.is_none() {
            return false;
        }
        self.checks.iter().any(|n| n == CUSTOM_YAML || *n == c.check.id)
    }

    fn enabled(&self, id: &str) -> bool {
        if oast::is_oast_check(id) && self.oast.is_none() {
            return false;
        }
        if self.checks.is_empty() {
            (self.test_system || !is_destructive(id)) && !is_opt_in(id)
        } else {
            self.checks.iter().any(|c| c == id)
        }
    }
}

/// A request to test, as the API takes it.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Target {
    #[serde(default)]
    pub method: Option<String>,
    pub url: String,
    #[serde(default)]
    pub headers: Vec<(String, String)>,
    #[serde(default)]
    pub body: Option<String>,
    /// `application/x-www-form-urlencoded` (the default with a body) or `application/json`; other bodies are sent
    /// but their values are not insertion points yet.
    #[serde(default)]
    pub content_type: Option<String>,
    /// What a form says each field is: its input type (`text`, `hidden`, `submit`, `checkbox`, `radio`), or `select`
    /// or `textarea`, by field name. Empty when the target did not come from a form. Decides which checks a field is
    /// worth (see `points::FieldClass`).
    #[serde(default)]
    pub fields: std::collections::BTreeMap<String, String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
}

/// How sure a check is. Ordered: `Tentative` < `Firm` < `Certain`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Confidence {
    Tentative,
    Firm,
    Certain,
}

/// One weakness a check proved.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub check: String,
    pub title: String,
    pub severity: Severity,
    pub confidence: Confidence,
    /// The tested URL, without the payload.
    pub url: String,
    /// Which insertion point, e.g. `query:q`.
    pub point: String,
    pub payload: String,
    pub detail: String,
    pub remediation: String,
    pub cwe: Vec<u32>,
    /// The flow that shows it (what [`Sink::exchange`] returned for the proving request).
    pub flow_id: i64,
}

/// Where a scan's exchanges, findings and progress go. All methods have empty defaults.
pub trait Sink: Send + Sync {
    /// Record an exchange (the API stores it as a flow with source `scanner`); returns the flow id.
    fn exchange(&self, _ex: &Exchange) -> i64 {
        0
    }
    fn finding(&self, _f: &Finding) {}
    /// Units finished so far, of `total`, and requests sent.
    fn progress(&self, _done: usize, _total: usize, _requests: u64) {}
}

impl Sink for () {}

#[derive(Debug, Default)]
struct Flags {
    stop: AtomicBool,
    pause: AtomicBool,
}

/// The pause and stop switches of one scan. Cheap to clone; clones share the switches.
#[derive(Debug, Clone, Default)]
pub struct Control(Arc<Flags>);

impl Control {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn stop(&self) {
        self.0.stop.store(true, Ordering::SeqCst);
    }
    pub fn is_stopped(&self) -> bool {
        self.0.stop.load(Ordering::SeqCst)
    }
    /// No request starts until [`Control::resume`]; requests in flight finish.
    pub fn pause(&self) {
        self.0.pause.store(true, Ordering::SeqCst);
    }
    pub fn resume(&self) {
        self.0.pause.store(false, Ordering::SeqCst);
    }
    pub fn is_paused(&self) -> bool {
        self.0.pause.load(Ordering::SeqCst)
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Report {
    pub findings: Vec<Finding>,
    pub requests: u64,
    /// Units (a target and one insertion point) planned and finished.
    pub units_total: usize,
    pub units_done: usize,
    /// Targets the gate refused (outside the scope): listed, never contacted.
    pub refused: Vec<String>,
    /// The request cap ended the scan with work left.
    pub truncated: bool,
    pub stopped: bool,
    /// Sign-ins the session handling did, and why it stopped signing in (when it did).
    pub sign_ins: u32,
    pub session_error: Option<String>,
    /// For a scan signed in with its own `Cookie` or `Authorization` header and no logged-out rule: the page that
    /// answered it signed in at the start and like a stranger at the end. What was tested after the session ended
    /// was tested signed out.
    #[serde(default)]
    pub session_ended: Option<String>,
    /// Why polling the OAST server failed, when it did (probes sent stay unproven).
    #[serde(default)]
    pub oast_error: Option<String>,
    /// `host:port` of targets an intrusive check skipped because the user had not confirmed them.
    #[serde(default)]
    pub unconfirmed: Vec<String>,
    /// How the target answered: responses by status code, so a run can show rate limiting or overload.
    #[serde(default)]
    pub answers: Answers,
    /// Units that ran into throttling or overload and were run again at the end, slowly.
    #[serde(default)]
    pub retried_units: usize,
    /// Units that still could not be verified after the second run: what they found (nothing, or something) rests
    /// on answers the host throttled. The first of them, `url [point]`.
    #[serde(default)]
    pub unverified_units: usize,
    #[serde(default)]
    pub unverified: Vec<String>,
    /// Targets whose points were left out because they could not answer, with the reason.
    #[serde(default)]
    pub skipped: Vec<Skipped>,
    /// Findings dropped because the check did not find them again on a second run: `check url [point]`.
    #[serde(default)]
    pub not_reproduced: Vec<String>,
    /// Findings left out because their check had already reported [`Options::max_per_check`], by check.
    #[serde(default)]
    pub capped: std::collections::BTreeMap<String, u64>,
    /// Findings left out because they were less sure than [`Options::min_confidence`].
    #[serde(default)]
    pub below_threshold: u64,
}

/// A tally of the responses of one scan.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Answers {
    /// Responses by status code.
    pub by_status: std::collections::BTreeMap<u16, u64>,
    /// Requests that got no response (connect failure, reset or timeout).
    pub no_answer: u64,
    /// Responses that carried a `Retry-After` header.
    pub retry_after: u64,
    /// Requests sent again because the host throttled the first try (the throttled answer never reached a check).
    #[serde(default)]
    pub retries: u64,
    /// Requests that were still throttled after every try and gave no answer.
    #[serde(default)]
    pub gave_up: u64,
    /// Times the scan cut the number of requests it keeps in flight to a host, and the lowest it went.
    #[serde(default)]
    pub backoffs: u64,
    #[serde(default)]
    pub lowest_concurrency: usize,
    /// Insertion points the differential checks left alone because no answer had ever depended on their value.
    #[serde(default)]
    pub inert_points: u64,
    /// Insertion points that had shown no reaction and got a shorter set of tests.
    #[serde(default)]
    pub quiet_points: u64,
    /// Fields that are a button's label or an anti-forgery token, per their form: no injection check was sent.
    #[serde(default)]
    pub fixed_points: u64,
    /// Fields that are one of a fixed set (checkbox, radio, select): the XPath and LDAP comparisons were left out.
    #[serde(default)]
    pub choice_points: u64,
    /// Answers that meant the session had ended (a login page, a `401`); none of them reached a check.
    #[serde(default)]
    pub session_lost: u64,
    /// Fresh anti-CSRF tokens put into form posts.
    #[serde(default)]
    pub csrf_refreshes: u64,
    /// Requests to the session poll page.
    #[serde(default)]
    pub session_polls: u64,
    /// Pages visited again after a sign-in to put the app back in the state a request expects.
    #[serde(default)]
    pub state_restores: u64,
    /// Requests sent by check (the check's id), so the checks that cost the most are known.
    #[serde(default)]
    pub by_check: std::collections::BTreeMap<String, u64>,
}

impl Answers {
    /// Responses of any status.
    pub fn total(&self) -> u64 {
        self.by_status.values().sum()
    }

    /// 429 (too many requests) and 503 (unavailable) responses: the signs of rate limiting or overload.
    pub fn throttled(&self) -> u64 {
        [429, 503].iter().filter_map(|c| self.by_status.get(c)).sum()
    }
}

/// State shared by the units of one scan.
pub(crate) struct Shared {
    /// Formulas saved by writes, looked for in the CSV downloads after the units (see `markup.rs`).
    pub(crate) formulas: Mutex<Vec<markup::SavedFormula>>,
    engine: Engine,
    opts: Options,
    sink: Arc<dyn Sink>,
    ctl: Control,
    requests: AtomicU64,
    marker: AtomicU64,
    capped: AtomicBool,
    refused: Mutex<HashSet<String>>,
    findings: Mutex<Vec<Finding>>,
    not_reproduced: Mutex<Vec<String>>,
    check_capped: Mutex<std::collections::BTreeMap<String, u64>>,
    below_threshold: AtomicU64,
    /// `host:port` of the https targets the TLS check has been run for.
    tls_done: Mutex<HashSet<String>>,
    /// `host:port` of the targets the fingerprint check refused for want of a confirmation.
    unconfirmed: Mutex<HashSet<String>>,
    /// `host:port` of the targets the DNS rebinding check has measured.
    rebind_done: Mutex<HashSet<String>>,
    /// `host:port` of the targets the request smuggling check has been run for.
    smuggle_done: Mutex<HashSet<String>>,
    /// Signs in and keeps the scan logged in, when the scan has a login macro.
    session: Option<Arc<bosun_auth::Session>>,
    session_error: Mutex<Option<String>>,
    /// What a lost session looks like: the login's, or the caller's.
    expiry: Option<bosun_auth::Expiry>,
    /// Lost-session answers in a row, for a scan with no login to renew it.
    lost_run: AtomicU64,
    /// Anti-CSRF token state by form and field.
    csrf: Mutex<HashMap<String, Arc<tokio::sync::Mutex<CsrfState>>>>,
    /// For each scanned page, the page it was reached from (its `Referer`), to walk the way back after a new sign-in.
    came_from: HashMap<String, String>,
    poll: Option<Poll>,
    /// Pages that lack the logged-in text although the session is fresh: an answer from one is only judged by the
    /// definite signs.
    soft_pages: Mutex<HashSet<String>>,
    /// Out-of-band probes sent, by tag, waiting for a callback.
    pending: Mutex<HashMap<String, oast::Pending>>,
    /// The responses so far, by status.
    answers: Mutex<Answers>,
    health: health::Health,
    prune: prune::Prune,
}

/// What is known about the anti-CSRF token of one form field.
#[derive(Default)]
struct CsrfState {
    checked: bool,
    /// Every read of the page gives a different token, so each post needs its own and posts must go one at a time.
    rotating: bool,
    /// The page has no token for this field.
    absent: bool,
    /// The latest token and the sign-in count it was read under.
    token: Option<(String, u32)>,
}

/// What reading a form page for its anti-CSRF token gave.
enum Fetched {
    Token(String),
    /// The page answered and has no such field.
    NoToken,
    /// No usable answer.
    Failed,
}

/// The session poll page and when it was last asked.
struct Poll {
    req: Req,
    every: Duration,
    state: tokio::sync::Mutex<PollState>,
}

#[derive(Default)]
struct PollState {
    at: Option<Instant>,
    lost: bool,
}

/// A response, parsed far enough for checks.
pub(crate) struct Answer {
    pub status: u16,
    /// Header names lowercased, values as text.
    pub headers: Vec<(String, String)>,
    pub elapsed: Duration,
    pub content_type: String,
    pub body: String,
    pub flow_id: i64,
    pub tls: Option<bosun_http::TlsInfo>,
    /// The response exactly as received (for the YAML checks, which match on the raw message).
    pub raw: Vec<u8>,
    /// The answer meant the session had ended (see [`Options::logged_out`]); only set on signed-in sends.
    pub session_lost: bool,
}

impl Shared {
    /// Whether `sent` requests (counting the one being started) pass the caller's limit. 0 is no limit.
    fn over_budget(&self, sent: u64) -> bool {
        self.opts.max_requests > 0 && sent > self.opts.max_requests
    }

    /// The requests counted so far.
    pub(crate) fn request_count(&self) -> u64 {
        self.requests.load(Ordering::SeqCst)
    }

    /// Whether check `id` has already reported something at this point.
    pub(crate) fn has_finding(&self, req: &Req, point: &Point, id: &str) -> bool {
        let (url, label) = (req.base_url(), req.label(point));
        self.findings
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .any(|f| f.check == id && f.url == url && f.point == label)
    }

    /// The strength in force: the scan's, or the strongest while the extra probes after a timing hint run.
    pub(crate) fn strength(&self) -> Strength {
        timing::strength(self.opts.strength)
    }

    /// A marker nobody else sends: `bsn` and 10 hex digits.
    pub(crate) fn marker(&self) -> String {
        let n = self.marker.fetch_add(1, Ordering::SeqCst);
        let t = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos() as u64);
        format!(
            "bsn{:010x}",
            (t ^ n.wrapping_mul(0x9E37_79B9_7F4A_7C15)) & 0xff_ffff_ffff
        )
    }

    /// A finding of a check. While a unit is running with re-verification on, it is held until the unit has run the
    /// check again (see [`checks::settle`]); otherwise it is published at once.
    pub(crate) fn report(&self, f: Finding) {
        let f = match checks::HELD.try_with(|h| {
            h.lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(f.clone());
        }) {
            Ok(()) => return,
            Err(_) => f,
        };
        self.publish(f);
    }

    /// Record and announce a finding, unless it is below the threshold or its check has reported enough.
    pub(crate) fn publish(&self, f: Finding) {
        if self.opts.min_confidence.is_some_and(|m| f.confidence < m) {
            self.below_threshold.fetch_add(1, Ordering::SeqCst);
            return;
        }
        let mut g = self
            .findings
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // A unit run a second time (the host had throttled it) must not report again what the first run found.
        if health::retrying()
            && g.iter()
                .any(|o| o.check == f.check && o.url == f.url && o.point == f.point && o.title == f.title)
        {
            return;
        }
        if self.opts.max_per_check > 0
            && g.iter().filter(|o| o.check == f.check).count() >= self.opts.max_per_check
        {
            *self
                .check_capped
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .entry(f.check.clone())
                .or_default() += 1;
            return;
        }
        self.sink.finding(&f);
        g.push(f);
    }

    /// Whether this scan has not yet looked at the TLS of `host:port`; remembers that it now has.
    pub(crate) fn first_tls(&self, req: &Req) -> bool {
        self.tls_done
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(format!("{}:{}", req.host, req.port))
    }

    /// Whether this scan has not yet measured the DNS rebinding exposure of `host:port`; remembers that it now has.
    pub(crate) fn first_rebind(&self, req: &Req) -> bool {
        self.rebind_done
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(format!("{}:{}", req.host, req.port))
    }

    /// Whether this scan has not yet probed request smuggling on `host:port`; remembers that it now has.
    pub(crate) fn first_smuggle(&self, req: &Req) -> bool {
        self.first_once("smuggle", req)
    }

    /// Whether the gate has refused this request's URL: a check that goes on to ask for another page on the same
    /// host leaves it alone, so the refused list names the targets and not pages the scanner made up.
    pub(crate) fn is_refused(&self, req: &Req) -> bool {
        self.refused
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains(&req.base_url())
    }

    /// Whether the check `what` has not yet run for `host:port` in this scan; remembers that it now has.
    pub(crate) fn first_once(&self, what: &str, req: &Req) -> bool {
        self.smuggle_done
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(format!("{what}|{}:{}", req.host, req.port))
    }

    /// Send raw bytes (a TLS hello) to the target's address and read one record of the answer (at most `max`
    /// bytes). Goes through the gate like [`Shared::send`] and counts as a request. `None` when it was refused,
    /// capped or did not answer.
    pub(crate) async fn probe(&self, req: &Req, hello: &[u8], max: usize) -> Option<Vec<u8>> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let started = Instant::now();
        let pinned = loop {
            while self.ctl.is_paused() && !self.ctl.is_stopped() {
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            if self.ctl.is_stopped() {
                return None;
            }
            if self.over_budget(self.requests.fetch_add(1, Ordering::SeqCst) + 1) {
                self.requests.fetch_sub(1, Ordering::SeqCst);
                self.capped.store(true, Ordering::SeqCst);
                return None;
            }
            let gate = self.engine.gate().clone();
            let (scheme, host, port) = (req.scheme, req.host.clone(), req.port);
            let checked = tokio::task::spawn_blocking(move || {
                gate.check(FlowSource::Scanner, scheme, &host, port, "/")
            })
            .await
            .ok()?;
            match checked {
                Ok(p) => break p,
                Err(ScopeError::RateLimited(..)) => {
                    self.requests.fetch_sub(1, Ordering::SeqCst);
                    if started.elapsed() > RATE_WAIT {
                        return None;
                    }
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
                Err(ScopeError::Stopped) => {
                    self.ctl.stop();
                    return None;
                }
                Err(_) => {
                    self.requests.fetch_sub(1, Ordering::SeqCst);
                    self.refused
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .insert(req.base_url());
                    return None;
                }
            }
        };
        let wait = Duration::from_secs(self.opts.timeout_secs.min(8));
        let mut s = tokio::time::timeout(wait, tokio::net::TcpStream::connect(pinned.addrs.first()?))
            .await
            .ok()?
            .ok()?;
        s.write_all(hello).await.ok()?;
        let mut got = Vec::new();
        let mut buf = [0u8; 2048];
        while got.len() < max {
            match tokio::time::timeout(wait, s.read(&mut buf)).await {
                Ok(Ok(n)) if n > 0 => got.extend_from_slice(&buf[..n]),
                _ => break,
            }
            if got.len() >= 5 && got.len() >= 5 + usize::from(u16::from_be_bytes([got[3], got[4]])) {
                break;
            }
        }
        Some(got)
    }

    /// Send one request. `None` when the scan must not go on with this request: stopped, over the request cap, or
    /// the gate refused it. Waits while paused.
    pub(crate) async fn send(&self, req: &Req, raw: Vec<u8>) -> Option<Answer> {
        self.send_with(req, raw, self.opts.verify_tls).await
    }

    /// [`Shared::send`] with the certificate check chosen by the caller (the TLS check must complete a handshake
    /// with a bad certificate to read it).
    pub(crate) async fn send_with(&self, req: &Req, raw: Vec<u8>, verify_tls: bool) -> Option<Answer> {
        let sent = raw.clone();
        // Boxed here, the one place every check's request passes through, so a check's future holds a pointer and
        // not the whole send path. Unboxed, the futures nest and a debug build needs most of a 2 MB stack.
        let a = Box::pin(self.send_signed_in(req, raw, verify_tls)).await?;
        inert::observe(&sent, &a);
        Some(a)
    }

    async fn send_signed_in(&self, req: &Req, raw: Vec<u8>, verify_tls: bool) -> Option<Answer> {
        // While a rotating token is in use no other post of the same form may fetch one.
        let (raw, _token_turn) = self.with_fresh_token(req, raw, verify_tls).await;
        self.send_session(req, raw, verify_tls).await
    }

    /// Send as the signed-in user: ask the poll page when it is due, sign in again when the answer (or the poll) says
    /// the session has ended, and repeat the request once.
    async fn send_session(&self, req: &Req, raw: Vec<u8>, verify_tls: bool) -> Option<Answer> {
        let Some(session) = &self.session else {
            if checks::boxed(|| self.poll_lost(None)).await {
                return self.lost_answer(true);
            }
            let a = self.send_once(req, raw, verify_tls, true).await?;
            if a.session_lost && !self.is_definite(&a) && self.page_is_as_it_is(req, None, verify_tls).await {
                return Some(Self::unlost(a));
            }
            return self.unless_lost(a);
        };
        let (mut headers, mut generation) = match session.headers().await {
            Ok(h) => h,
            Err(e) => return self.session_failed(e),
        };
        if checks::boxed(|| self.poll_lost(Some(&headers))).await {
            if let Err(e) = session.refresh(generation).await {
                return self.session_failed(e);
            }
            (headers, generation) = session.headers().await.ok()?;
            self.poll_reset().await;
            checks::boxed(|| self.restore_state(req, &headers, verify_tls)).await;
        }
        let a = self
            .send_once(req, bosun_auth::with_identity(&raw, &headers), verify_tls, true)
            .await?;
        if !a.session_lost {
            return Some(a);
        }
        if !self.is_definite(&a) {
            // Only the logged-in text is missing. Ask the unmodified request: a probe that changed the page is an
            // ordinary answer, and a page that never has the text is remembered.
            if self.page_is_as_it_is(req, Some(&headers), verify_tls).await {
                return Some(Self::unlost(a));
            }
            // The unmodified request lacks it too. Sign in again and ask it once more: with the text now, the
            // session had ended; without it, this page never has it.
            if let Err(e) = session.refresh(generation).await {
                return self.session_failed(e);
            }
            let (fresh, _) = session.headers().await.ok()?;
            self.poll_reset().await;
            checks::boxed(|| self.restore_state(req, &fresh, verify_tls)).await;
            let again = self
                .send_once(
                    req,
                    bosun_auth::with_identity(&req.bytes(None), &fresh),
                    verify_tls,
                    true,
                )
                .await?;
            if again.session_lost && !self.is_definite(&again) {
                self.remember_soft(req);
                return Some(Self::unlost(a));
            }
            self.count(|t| t.session_lost += 1);
            let a2 = self
                .send_once(req, bosun_auth::with_identity(&raw, &fresh), verify_tls, true)
                .await?;
            return self.unless_lost(a2);
        }
        // The session ended: sign in again (once, however many units noticed) and send this request once more.
        if let Err(e) = session.refresh(generation).await {
            return self.session_failed(e);
        }
        let (headers, _) = session.headers().await.ok()?;
        self.poll_reset().await;
        checks::boxed(|| self.restore_state(req, &headers, verify_tls)).await;
        let mut a = self
            .send_once(req, bosun_auth::with_identity(&raw, &headers), verify_tls, true)
            .await?;
        // A page that only lacks the logged-in text, twice, with a fresh session in between, is an ordinary page.
        if a.session_lost && !self.is_definite(&a) {
            a.session_lost = false;
            self.remember_soft(req);
        }
        self.unless_lost(a)
    }

    fn unlost(a: Answer) -> Answer {
        Answer {
            session_lost: false,
            ..a
        }
    }

    fn remember_soft(&self, req: &Req) {
        self.soft_pages
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(req.page_key());
    }

    /// Whether an answer that lacks the logged-in text is just what this request gets: the page is one that never has
    /// the text, or the unmodified request still has it (so the probe changed the page).
    async fn page_is_as_it_is(
        &self,
        req: &Req,
        headers: Option<&[(String, String)]>,
        verify_tls: bool,
    ) -> bool {
        if self
            .soft_pages
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains(&req.page_key())
        {
            return true;
        }
        let raw = req.bytes(None);
        let raw = headers.map_or(raw.clone(), |h| bosun_auth::with_identity(&raw, h));
        self.send_once(req, raw, verify_tls, true)
            .await
            .is_some_and(|p| !p.session_lost)
    }

    fn is_definite(&self, a: &Answer) -> bool {
        self.expiry
            .as_ref()
            .is_some_and(|e| e.definite(a.status, &a.headers, &a.body))
    }

    /// An answer that meant the session had ended is not evidence about the input: it gives no answer, and its unit
    /// is marked to be run again at the end. With no login to renew the session, a long run of them stops the scan,
    /// since every later request would say nothing.
    fn unless_lost(&self, a: Answer) -> Option<Answer> {
        if !a.session_lost {
            return Some(a);
        }
        // A definite sign was counted where it was judged; the weaker one is counted now.
        let counted = self.is_definite(&a);
        self.lost_answer(!counted)
    }

    /// Give no answer for a request the session could not carry. `count` adds it to the run of lost answers (an
    /// answer judged in `send_core` is already in it).
    fn lost_answer(&self, count: bool) -> Option<Answer> {
        health::mark_unit();
        if count {
            self.lost_run.fetch_add(1, Ordering::SeqCst);
            self.count(|t| t.session_lost += 1);
        }
        if self.session.is_none() && self.lost_run.load(Ordering::SeqCst) >= LOST_RUN_STOP {
            let mut e = self
                .session_error
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if e.is_none() {
                *e = Some(format!(
                    "the session ended ({LOST_RUN_STOP} answers in a row looked logged out) and the scan has no login to renew it"
                ));
            }
            drop(e);
            self.ctl.stop();
        }
        None
    }

    /// Whether the poll page says the session has ended. Asks it when the last answer is older than the poll's
    /// interval; one task asks at a time and the others take its answer.
    async fn poll_lost(&self, headers: Option<&[(String, String)]>) -> bool {
        let Some(p) = &self.poll else { return false };
        let mut st = p.state.lock().await;
        if st.at.is_some_and(|t| t.elapsed() < p.every) {
            return st.lost;
        }
        let raw = p.req.bytes(None);
        let raw = headers.map_or_else(|| raw.clone(), |h| bosun_auth::with_identity(&raw, h));
        self.count(|a| a.session_polls += 1);
        let lost = checks::step("session poll", || {
            self.send_once(&p.req, raw, self.opts.verify_tls, true)
        })
        .await
        .is_some_and(|a| a.session_lost);
        st.at = Some(Instant::now());
        st.lost = lost;
        lost
    }

    /// Ask the poll page again on the next request (the session was just renewed).
    async fn poll_reset(&self) {
        if let Some(p) = &self.poll {
            *p.state.lock().await = PollState::default();
        }
    }

    /// The page at `url`, when it is on the same server as `req`.
    fn page_on_server(&self, req: &Req, url: &str) -> Option<Req> {
        let t = Target {
            method: None,
            url: url.to_string(),
            headers: Vec::new(),
            body: None,
            content_type: None,
            fields: Default::default(),
        };
        let page = Req::from_target(&t, &self.opts.headers).ok()?;
        (page.host.eq_ignore_ascii_case(&req.host) && page.port == req.port).then_some(page)
    }

    /// The page a request came from, when it is on the same server.
    fn referer_page(&self, req: &Req) -> Option<Req> {
        self.page_on_server(req, req.referer()?)
    }

    /// The pages that lead to a request, oldest first, as far back as the scan's own targets say: the page it came
    /// from, the page that one came from (when it was scanned too), and so on, at most `STEPS` of them.
    fn path_to(&self, req: &Req) -> Vec<Req> {
        const STEPS: usize = 4;
        let mut path: Vec<Req> = Vec::new();
        let mut at = self.referer_page(req);
        while let Some(page) = at {
            if path.len() >= STEPS || path.iter().any(|p| p.base_url() == page.base_url()) {
                break;
            }
            at = self
                .came_from
                .get(&page.base_url())
                .and_then(|u| self.page_on_server(req, u));
            path.push(page);
        }
        path.reverse();
        path
    }

    /// After signing in again, visit the pages that lead to a post (the way the crawl came to it, as far as the
    /// scan's targets show it), so an app that keeps "you have seen the form" or a wizard step in the session finds
    /// it there. Reads only; the answers are dropped.
    async fn restore_state(&self, req: &Req, headers: &[(String, String)], verify_tls: bool) {
        if req.method().eq_ignore_ascii_case("GET") {
            return;
        }
        for page in self.path_to(req) {
            self.count(|a| a.state_restores += 1);
            let raw = bosun_auth::with_identity(&page.bytes(None), headers);
            let _ = checks::step("session restore", || {
                self.send_once(&page, raw, verify_tls, false)
            })
            .await;
        }
    }

    /// Read the anti-CSRF token field `name` of the form `req` posts: from the page it came from, else the page at
    /// its own address.
    /// With `twin`, the token is also a cookie: the page gives it in a `Set-Cookie` header, not in a field.
    async fn fetch_token(&self, req: &Req, name: &str, twin: Option<&str>, verify_tls: bool) -> Fetched {
        let get = self.referer_page(req).unwrap_or_else(|| req.as_page_get());
        let Some(a) = checks::step("csrf token refresh", || {
            Box::pin(self.send_session(&get, get.bytes(None), verify_tls))
        })
        .await
        else {
            return Fetched::Failed;
        };
        if let Some(t) = twin.and_then(|c| csrf::set_cookie_value(&a.headers, c)) {
            return Fetched::Token(t);
        }
        csrf::find_token(&a.body, name).map_or(Fetched::NoToken, Fetched::Token)
    }

    /// For a form post with an anti-CSRF token field, the request with a token the server will accept. A probe in
    /// the token field itself is left alone. A token that changes on every read is fetched for every post, and the
    /// returned guard keeps other posts of that form out until this one is sent.
    async fn with_fresh_token(
        &self,
        req: &Req,
        raw: Vec<u8>,
        verify_tls: bool,
    ) -> (Vec<u8>, Option<tokio::sync::OwnedMutexGuard<CsrfState>>) {
        if !self.opts.csrf {
            return (raw, None);
        }
        let recorded = req.bytes(None);
        let Some(slot) = csrf::find_slot(&recorded) else {
            return (raw, None);
        };
        if slot.value(&raw) != slot.value(&recorded) {
            return (raw, None);
        }
        let name = slot.name().to_string();
        let twin = slot
            .value(&recorded)
            .and_then(|v| csrf::cookie_twin(&recorded, &v));
        let key = format!("{} {}", req.page_key(), slot.key());
        let cell = self
            .csrf
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .entry(key)
            .or_default()
            .clone();
        let mut st = cell.lock_owned().await;
        if st.absent {
            return (raw, None);
        }
        let generation = self.session.as_ref().map_or(0, |s| s.sign_ins());
        if !st.checked {
            // Two reads tell a token that is the session's from one that is made for every page view.
            let (Fetched::Token(a), Fetched::Token(b)) = (
                Box::pin(self.fetch_token(req, &name, twin.as_deref(), verify_tls)).await,
                Box::pin(self.fetch_token(req, &name, twin.as_deref(), verify_tls)).await,
            ) else {
                // No answer now says nothing about the page; try again next time. A page with no token is final.
                if matches!(
                    Box::pin(self.fetch_token(req, &name, twin.as_deref(), verify_tls)).await,
                    Fetched::NoToken
                ) {
                    st.absent = true;
                }
                return (raw, None);
            };
            st.checked = true;
            st.rotating = a != b;
            st.token = Some((b, generation));
        } else if st.rotating || st.token.as_ref().is_none_or(|(_, g)| *g != generation) {
            match Box::pin(self.fetch_token(req, &name, twin.as_deref(), verify_tls)).await {
                Fetched::Token(t) => st.token = Some((t, generation)),
                _ => return (raw, None),
            }
        }
        let Some((token, _)) = st.token.clone() else {
            return (raw, None);
        };
        self.count(|a| a.csrf_refreshes += 1);
        let mut out = slot.with(&raw, &token);
        if let Some(c) = &twin {
            out = csrf::with_cookie(&out, c, &token);
        }
        let rotating = st.rotating;
        (out, rotating.then_some(st))
    }

    pub(crate) fn has_session(&self) -> bool {
        self.session.is_some()
    }

    /// [`Shared::send`] without the scan's login: the request goes out exactly as written (for the checks that
    /// compare what a signed-in user and a stranger are given).
    pub(crate) async fn send_anonymous(&self, req: &Req, raw: Vec<u8>) -> Option<Answer> {
        self.send_once(req, raw, self.opts.verify_tls, false).await
    }

    fn session_failed(&self, e: bosun_auth::SessionError) -> Option<Answer> {
        *self
            .session_error
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(e.to_string());
        self.ctl.stop();
        None
    }

    /// Boxed for the same reason as [`checks::step`]: callers hold a pointer, not the whole send path.
    fn send_once<'a>(
        &'a self,
        req: &'a Req,
        raw: Vec<u8>,
        verify_tls: bool,
        signed: bool,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Option<Answer>> + Send + 'a>> {
        // A request sent without the session gets a connection of its own: it must not ride on a signed-in one.
        Box::pin(async move { self.send_core(req, raw, verify_tls, None, signed, signed).await })
    }

    /// Send `raw` exactly as written (its lengths are not corrected) and give up after `wait`: the request
    /// smuggling check reads a server that waits for bytes that never come as the answer. No answer in time is
    /// `None`, like any other failure; the caller measures the time to tell them apart.
    pub(crate) async fn send_framed(&self, req: &Req, raw: Vec<u8>, wait: Duration) -> Option<Answer> {
        self.send_core(req, raw, self.opts.verify_tls, Some(wait), false, false)
            .await
    }

    /// [`Shared::send_framed`] over a connection that is kept for the next call: the request is sent as written, and
    /// when the answer leaves the connection clean the next `send_chained` to the same origin uses it. The
    /// confirming request of the smuggling check sends the request that leaves a prefix behind, then one that
    /// meets it.
    pub(crate) async fn send_chained(&self, req: &Req, raw: Vec<u8>, wait: Duration) -> Option<Answer> {
        self.send_core(req, raw, self.opts.verify_tls, Some(wait), false, true)
            .await
    }

    /// What a check reads from an exchange: the response parsed, chunking undone, and the flow recorded.
    /// Count a response in the tally by status.
    fn tally(&self, ex: &bosun_http::Exchange) {
        let mut t = self
            .answers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *t.by_status.entry(ex.status.unwrap_or(0)).or_default() += 1;
        if bosun_http::response_header(&ex.response, "retry-after").is_some() {
            t.retry_after += 1;
        }
    }

    fn count(&self, f: impl FnOnce(&mut Answers)) {
        f(&mut self
            .answers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner));
    }

    fn answer_of(&self, ex: &bosun_http::Exchange, sent_at: Instant) -> Option<Answer> {
        self.tally(ex);
        let flow_id = self.sink.exchange(ex);
        let r = RawResponse::parse(&ex.response).ok()?;
        let chunked = r
            .header("transfer-encoding")
            .is_some_and(|v| v.to_ascii_lowercase().windows(7).any(|w| w == b"chunked"));
        let bytes = if chunked {
            bosun_crawl::dechunk(&r.body).unwrap_or_default()
        } else {
            r.body.clone()
        };
        Some(Answer {
            status: ex.status.unwrap_or(0),
            headers: r
                .headers
                .iter()
                .map(|(k, v)| (k.to_ascii_lowercase(), String::from_utf8_lossy(v).into_owned()))
                .collect(),
            elapsed: sent_at.elapsed(),
            content_type: r
                .header("content-type")
                .map_or(String::new(), |v| String::from_utf8_lossy(v).to_ascii_lowercase()),
            body: String::from_utf8_lossy(&bytes).into_owned(),
            flow_id,
            tls: ex.tls.clone(),
            raw: ex.response.clone(),
            session_lost: false,
        })
    }

    /// `n` copies of `raw` sent together on one HTTP/2 connection (all written in one go, so they reach the server
    /// as close to the same moment as the network allows: the single-packet form of a race test). `None` when the
    /// target is not https, does not negotiate h2, the request cannot be written in HTTP/2, or the scan must stop
    /// or has no requests left for all `n`. Counts as `n` requests and goes through the gate.
    pub(crate) async fn send_h2_burst(&self, req: &Req, raw: Vec<u8>, n: usize) -> Option<Vec<Answer>> {
        let one = bosun_http::h2::H2Request::from_http1(&raw, "https").ok()?;
        self.send_h2_many(req, vec![one; n], None).await
    }

    /// One HTTP/2 request written exactly as given (its `content-length` or `transfer-encoding` may lie), given
    /// up on after `wait`. No answer in time is `None`; the caller measures the time to tell it from a refusal.
    pub(crate) async fn send_h2_framed(
        &self,
        req: &Req,
        one: bosun_http::h2::H2Request,
        wait: Duration,
    ) -> Option<Answer> {
        self.send_h2_many(req, vec![one], Some(wait)).await?.pop()
    }

    async fn send_h2_many(
        &self,
        req: &Req,
        reqs: Vec<bosun_http::h2::H2Request>,
        wait: Option<Duration>,
    ) -> Option<Vec<Answer>> {
        if req.scheme != bosun_model::Scheme::Https || self.ctl.is_stopped() {
            return None;
        }
        let n = reqs.len();
        let n64 = n as u64;
        if self.over_budget(self.requests.fetch_add(n64, Ordering::SeqCst) + n64) {
            self.requests.fetch_sub(n64, Ordering::SeqCst);
            self.capped.store(true, Ordering::SeqCst);
            return None;
        }
        let send = SendOptions {
            source: FlowSource::Scanner,
            update_content_length: false,
            verify_tls: self.opts.verify_tls,
            connect_timeout: Duration::from_secs(self.opts.timeout_secs.min(15)),
            idle_timeout: wait.unwrap_or(Duration::from_secs(self.opts.timeout_secs)),
            total_timeout: wait.unwrap_or(Duration::from_secs(self.opts.timeout_secs)),
            max_response: self.opts.max_body,
            reuse: false,
            legacy_tls: false,
            pace: None,
        };
        let target = Origin::new(req.scheme, &req.host, req.port);
        // A burst is the point of these checks (a race), so it takes one slot, not one per request.
        if let Some(p) = &self.opts.pace {
            p.wait(&req.host).await;
        }
        let Some(_permit) = self.health.enter(&req.host, &self.ctl).await else {
            self.requests.fetch_sub(n64, Ordering::SeqCst);
            return None;
        };
        let sent_at = Instant::now();
        match self.engine.send_h2_batch(&target, &reqs, &send).await {
            Ok(exs) => {
                for ex in &exs {
                    let ra = bosun_http::response_header(&ex.response, "retry-after");
                    let hold = ra.as_deref().and_then(health::parse_retry_after);
                    self.health.record(
                        &req.host,
                        health::classify(ex.status.unwrap_or(0), ra.is_some()),
                        hold,
                    );
                }
                exs.iter().map(|ex| self.answer_of(ex, sent_at)).collect()
            }
            Err(e) => {
                // Nothing (or not all) was sent: give the requests back.
                self.requests.fetch_sub(n64, Ordering::SeqCst);
                if let SendError::Refused(ScopeError::Stopped) = e {
                    self.ctl.stop();
                } else if let SendError::Refused(ScopeError::RateLimited(..)) = e {
                    // Waiting is the caller's business: it falls back to single requests, which wait.
                } else if let SendError::Refused(_) = e {
                    self.refused
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .insert(req.base_url());
                }
                None
            }
        }
    }

    async fn send_core(
        &self,
        req: &Req,
        raw: Vec<u8>,
        verify_tls: bool,
        framed: Option<Duration>,
        signed: bool,
        reuse: bool,
    ) -> Option<Answer> {
        let wait = framed.unwrap_or(Duration::from_secs(self.opts.timeout_secs));
        let send = SendOptions {
            source: FlowSource::Scanner,
            update_content_length: framed.is_none(),
            verify_tls,
            connect_timeout: Duration::from_secs(self.opts.timeout_secs.min(15)),
            idle_timeout: wait,
            total_timeout: wait,
            max_response: self.opts.max_body,
            reuse,
            legacy_tls: false,
            pace: None,
        };
        let target = Origin::new(req.scheme, &req.host, req.port);
        let started = Instant::now();
        let mut limited = false;
        let mut attempt = 0u32;
        loop {
            while self.ctl.is_paused() && !self.ctl.is_stopped() {
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            if self.ctl.is_stopped() {
                return None;
            }
            if self.over_budget(self.requests.fetch_add(1, Ordering::SeqCst) + 1) {
                self.requests.fetch_sub(1, Ordering::SeqCst);
                self.capped.store(true, Ordering::SeqCst);
                return None;
            }
            if self.opts.delay_ms > 0 {
                tokio::time::sleep(Duration::from_millis(self.opts.delay_ms)).await;
            }
            if let Some(p) = &self.opts.pace {
                p.wait(&req.host).await;
            }
            self.count(|a| *a.by_check.entry(checks::current_check().to_string()).or_default() += 1);
            let Some(permit) = self.health.enter(&req.host, &self.ctl).await else {
                self.requests.fetch_sub(1, Ordering::SeqCst);
                return None;
            };
            let sent_at = Instant::now();
            match self.engine.send(&target, &raw, &send).await {
                Ok(ex) => {
                    drop(permit);
                    if let (Some(p), Some(status)) = (&self.opts.pace, ex.status) {
                        p.observe(&req.host, status, &bosun_http::limit_headers(&ex.response));
                    }
                    let retry_after = bosun_http::response_header(&ex.response, "retry-after");
                    let hold = retry_after.as_deref().and_then(health::parse_retry_after);
                    let outcome = health::classify(ex.status.unwrap_or(0), retry_after.is_some());
                    self.health.record(&req.host, outcome, hold);
                    let throttled = outcome == health::Outcome::Throttled
                        || (outcome == health::Outcome::Gateway && self.health.overloaded(&req.host));
                    // A throttled answer says nothing about the input: it never reaches a check. The request is
                    // sent again after a wait, and when the host keeps refusing it gives no answer and its unit
                    // is marked, to be run again at the end.
                    if throttled && framed.is_none() {
                        self.tally(&ex);
                        attempt += 1;
                        limited = true;
                        if attempt > health::MAX_RETRIES {
                            self.count(|a| a.gave_up += 1);
                            health::mark_unit();
                            return None;
                        }
                        self.count(|a| a.retries += 1);
                        health::nap(&self.ctl, health::backoff(attempt, hold)).await;
                        continue;
                    }
                    let a = self.answer_of(&ex, sent_at);
                    // A signed-in answer that says the session has ended is judged by nobody: not the checks, and
                    // not the pruning, which would read a wall of login pages as a target that rejects everything.
                    let judged = a.as_ref().zip(self.expiry.as_ref()).filter(|_| signed);
                    let lost = judged.is_some_and(|(a, e)| e.expired(a.status, &a.headers, &a.body));
                    // Only a definite sign (a redirect, a status) is counted here. A page that merely lacks the
                    // logged-in text may be a probe that changed the page: `send_session` asks the unmodified
                    // request before it calls that a lost session, and counts it then.
                    let definite = judged.is_some_and(|(a, e)| e.definite(a.status, &a.headers, &a.body));
                    if signed && self.expiry.is_some() {
                        if definite {
                            self.lost_run.fetch_add(1, Ordering::SeqCst);
                            self.count(|t| t.session_lost += 1);
                        } else if !lost {
                            self.lost_run.store(0, Ordering::SeqCst);
                        }
                    }
                    if !definite && let Some(status) = ex.status {
                        self.prune.record(&req.prune_key(), status);
                    }
                    let mut a = a?;
                    a.session_lost = lost;
                    // A request that had to wait for the rate limit is not a clean measurement.
                    if !limited && framed.is_none() {
                        timing::record(&raw, a.elapsed);
                    }
                    return Some(a);
                }
                Err(SendError::Refused(ScopeError::RateLimited(..))) => {
                    limited = true;
                    self.requests.fetch_sub(1, Ordering::SeqCst);
                    if started.elapsed() > RATE_WAIT {
                        return None;
                    }
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
                Err(SendError::Refused(ScopeError::Stopped)) => {
                    self.ctl.stop();
                    return None;
                }
                Err(SendError::Refused(_)) => {
                    // Not counted: nothing was sent.
                    self.requests.fetch_sub(1, Ordering::SeqCst);
                    self.refused
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .insert(req.base_url());
                    return None;
                }
                // A connect or timeout failure counts as a request and gives no answer.
                Err(_) => {
                    drop(permit);
                    self.count(|a| a.no_answer += 1);
                    self.health.record(&req.host, health::Outcome::NoAnswer, None);
                    // Failing to answer while the host is struggling proves nothing about the input.
                    if self.health.overloaded(&req.host) {
                        health::mark_unit();
                    }
                    return None;
                }
            }
        }
    }
}

/// Run a scan. Targets are scanned in order; the report lists the findings, the counts and the refused targets.
pub async fn scan(
    engine: &Engine,
    opts: &Options,
    targets: &[Target],
    sink: Arc<dyn Sink>,
    ctl: &Control,
) -> Result<Report, ScanError> {
    scan_with_session(engine, opts, targets, sink, ctl, None).await
}

/// [`scan`] kept signed in: every request carries the session's headers, and an answer that means the session
/// ended makes the scan sign in again and repeat the request. If signing in fails, the scan stops and the report
/// says why.
pub async fn scan_with_session(
    engine: &Engine,
    opts: &Options,
    targets: &[Target],
    sink: Arc<dyn Sink>,
    ctl: &Control,
    session: Option<Arc<bosun_auth::Session>>,
) -> Result<Report, ScanError> {
    opts.validate()?;
    if targets.is_empty() {
        return Err(ScanError::BadOption("give at least one target".into()));
    }
    let mut reqs: Vec<Req> = Vec::new();
    for t in targets {
        reqs.push(Req::from_target(t, &opts.headers)?);
    }
    let poll = match &opts.session_poll {
        None => None,
        Some(p) => {
            if session.is_none() && opts.logged_out.is_none() {
                return Err(ScanError::BadOption(
                    "a session poll needs a session login or a logged-out rule to judge the page by".into(),
                ));
            }
            let t = Target {
                method: None,
                url: p.url.clone(),
                headers: Vec::new(),
                body: None,
                content_type: None,
                fields: Default::default(),
            };
            Some(Poll {
                req: Req::from_target(&t, &opts.headers)?,
                every: Duration::from_secs(p.every_secs.max(1)),
                state: tokio::sync::Mutex::default(),
            })
        }
    };
    let shared = Arc::new(Shared {
        engine: engine.clone(),
        opts: opts.clone(),
        sink: sink.clone(),
        ctl: ctl.clone(),
        requests: AtomicU64::new(0),
        marker: AtomicU64::new(0),
        capped: AtomicBool::new(false),
        refused: Mutex::default(),
        findings: Mutex::default(),
        not_reproduced: Mutex::default(),
        check_capped: Mutex::default(),
        below_threshold: AtomicU64::new(0),
        tls_done: Mutex::default(),
        rebind_done: Mutex::default(),
        smuggle_done: Mutex::default(),
        unconfirmed: Mutex::default(),
        expiry: session
            .as_ref()
            .map(|s| s.expiry.clone())
            .or_else(|| opts.logged_out.clone()),
        lost_run: AtomicU64::new(0),
        csrf: Mutex::default(),
        formulas: Mutex::default(),
        came_from: reqs
            .iter()
            .filter_map(|r| Some((r.base_url(), r.referer()?.to_string())))
            .collect(),
        poll,
        soft_pages: Mutex::default(),
        session,
        session_error: Mutex::default(),
        pending: Mutex::default(),
        answers: Mutex::default(),
        health: health::Health::new(opts.concurrency as usize),
        prune: prune::Prune::default(),
    });
    // Before anything a server hands out is added to the requests: only the caller's own credentials count.
    let canary = if shared.expiry.is_none() && shared.session.is_none() {
        canary::find(&shared, &reqs).await
    } else {
        None
    };
    let tests_points =
        opts.checks.is_empty() || opts.checks.iter().any(|c| POINT_CHECKS.contains(&c.as_str()));
    if opts.strength != Strength::Low && tests_points {
        learn_cookies(&shared, &mut reqs).await;
        learn_posted_cookies(&shared, &mut reqs).await;
    }
    let mut units: Vec<(Arc<Req>, Point)> = Vec::new();
    for req in reqs {
        let req = Arc::new(req);
        for p in req.points(opts.strength) {
            units.push((req.clone(), p));
        }
        units.push((req.clone(), Point::Whole));
    }
    let downloads: Vec<Arc<Req>> = units
        .iter()
        .filter(|(r, p)| *p == Point::Whole && markup::is_download(r))
        .map(|(r, _)| r.clone())
        .collect();
    let total = units.len();
    let mut queue = units.into_iter();
    let mut running: JoinSet<Option<(Arc<Req>, Point)>> = JoinSet::new();
    let mut again: Vec<(Arc<Req>, Point)> = Vec::new();
    let mut done = 0usize;
    loop {
        while running.len() < opts.concurrency as usize
            && !ctl.is_stopped()
            && !shared.capped.load(Ordering::SeqCst)
        {
            // Paused: start nothing new until resumed (units in flight wait inside `send`).
            if ctl.is_paused() {
                break;
            }
            let Some((req, point)) = queue.next() else { break };
            let sh = shared.clone();
            running.spawn(async move { run_unit(&sh, req, point, false).await });
        }
        if running.is_empty() {
            if ctl.is_paused() && !ctl.is_stopped() {
                tokio::time::sleep(Duration::from_millis(25)).await;
                continue;
            }
            break;
        }
        if let Some(r) = running.join_next().await {
            done += 1;
            if let Ok(Some(unit)) = r {
                again.push(unit);
            }
            sink.progress(done, total, shared.requests.load(Ordering::SeqCst));
        }
    }
    // Units whose requests the host throttled are run again, slowly, once it has had a rest.
    let retried_units = again.len();
    let mut unverified: Vec<String> = Vec::new();
    let mut unverified_units = 0usize;
    if !again.is_empty() && !ctl.is_stopped() && !shared.capped.load(Ordering::SeqCst) {
        health::nap(ctl, health::COOL_DOWN).await;
        let mut queue = again.into_iter();
        let width = (opts.concurrency as usize).min(2);
        let mut running: JoinSet<Option<(Arc<Req>, Point)>> = JoinSet::new();
        loop {
            while running.len() < width && !ctl.is_stopped() && !shared.capped.load(Ordering::SeqCst) {
                let Some((req, point)) = queue.next() else { break };
                let sh = shared.clone();
                running.spawn(async move { run_unit(&sh, req, point, true).await });
            }
            match running.join_next().await {
                Some(Ok(Some((req, point)))) => {
                    unverified_units += 1;
                    if unverified.len() < 100 {
                        unverified.push(format!("{} [{}]", req.base_url(), req.label(&point)));
                    }
                }
                Some(_) => {}
                None => break,
            }
        }
    }
    let session_ended = match &canary {
        Some(c) => c.ended(&shared).await,
        None => None,
    };
    markup::saved_formulas(&shared, &downloads).await;
    let oast_error = oast::collect(&shared).await;
    let mut refused: Vec<String> = shared
        .refused
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .iter()
        .cloned()
        .collect();
    refused.sort();
    let mut unconfirmed: Vec<String> = shared
        .unconfirmed
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .iter()
        .cloned()
        .collect();
    unconfirmed.sort();
    let findings = shared
        .findings
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    Ok(Report {
        findings,
        requests: shared.requests.load(Ordering::SeqCst),
        units_total: total,
        units_done: done,
        refused,
        unconfirmed,
        truncated: shared.capped.load(Ordering::SeqCst) && done < total,
        stopped: ctl.is_stopped(),
        oast_error,
        sign_ins: shared.session.as_ref().map_or(0, |s| s.sign_ins()),
        answers: {
            let mut a = shared
                .answers
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone();
            let h = shared.health.stats();
            a.backoffs = h.backoffs;
            a.lowest_concurrency = h.lowest_limit;
            a
        },
        retried_units,
        unverified_units,
        unverified,
        skipped: shared.prune.report(),
        not_reproduced: shared
            .not_reproduced
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone(),
        capped: shared
            .check_capped
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone(),
        below_threshold: shared.below_threshold.load(Ordering::SeqCst),
        session_ended,
        session_error: shared
            .session_error
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone(),
    })
}

/// One unit: the checks of one point. Hands the unit back when a request of it was throttled and gave up, so the
/// scan can run it again (`second` is set for that run, which does not report what the first run found again).
async fn run_unit(sh: &Shared, req: Arc<Req>, point: Point, second: bool) -> Option<(Arc<Req>, Point)> {
    if sh.opts.prune && point != Point::Whole && sh.prune.skip(&req.prune_key()).is_some() {
        return None;
    }
    let flag = Arc::new(AtomicBool::new(false));
    let hold = sh.opts.reverify && point != Point::Whole;
    let held: Arc<Mutex<Vec<Finding>>> = Arc::default();
    // Findings of the unit's checks wait in `held` until the unit has run them again (see `checks::settle`).
    let checks = async {
        if hold {
            checks::HELD
                .scope(held.clone(), Box::pin(timing::run(sh, &req, &point)))
                .await;
        } else {
            timing::run(sh, &req, &point).await;
        }
        let held = std::mem::take(&mut *held.lock().unwrap_or_else(std::sync::PoisonError::into_inner));
        checks::settle(sh, &req, &point, held).await;
    };
    let work = health::UNIT.scope(flag.clone(), inert::scope(req.bytes(None), Box::pin(checks)));
    if second {
        health::RETRYING.scope((), work).await;
    } else {
        work.await;
    }
    flag.load(Ordering::SeqCst).then_some((req, point))
}

/// The checks that send their probes in insertion points (a cookie among them), not once per request.
const POINT_CHECKS: &[&str] = &[
    markup::SSI,
    markup::EL_INJECTION,
    markup::XSLT,
    markup::PARAMETER_POLLUTION,
    markup::MAIL_INJECTION,
    markup::CSV_INJECTION,
    checks::SQLI_ERROR,
    checks::SQLI_BOOLEAN,
    checks::SQLI_TIME,
    fingerprint::SQLI_FINGERPRINT,
    checks::XSS_REFLECTED,
    checks::XSS_STORED,
    checks::SSTI,
    checks::CMD_INJECTION,
    checks::PATH_TRAVERSAL,
    code::NOSQL_INJECTION,
    code::CODE_INJECTION,
    code::RFI,
    forgery::CSRF,
    checks::OPEN_REDIRECT,
    checks::CRLF_INJECTION,
    injection::XPATH_INJECTION,
    injection::LDAP_INJECTION,
    oast::SSRF_OAST,
    oast::CMDI_OAST,
    oast::SQLI_OAST,
    oast::XSS_BLIND,
    checks::DESERIALIZATION,
];

/// Reads each distinct page once (a plain GET) and gives every target on it the cookies the server set, so a cookie
/// the application hands out and reads back is tested like a parameter. A page that cannot be read leaves its
/// targets as they were.
async fn learn_cookies(sh: &Arc<Shared>, reqs: &mut [Req]) {
    let mut pages: std::collections::HashMap<String, Vec<usize>> = std::collections::HashMap::new();
    for (i, r) in reqs.iter().enumerate() {
        pages.entry(r.page_key()).or_default().push(i);
    }
    let mut set: JoinSet<(Vec<usize>, Vec<String>)> = JoinSet::new();
    let mut found: Vec<(Vec<usize>, Vec<String>)> = Vec::new();
    for (_, idx) in pages {
        let get = reqs[idx[0]].as_page_get();
        let sh = sh.clone();
        while set.len() >= sh.opts.concurrency as usize {
            if let Some(Ok(x)) = set.join_next().await {
                found.push(x);
            }
        }
        if sh.ctl.is_stopped() {
            break;
        }
        set.spawn(async move {
            let cookies = match sh.send(&get, get.bytes(None)).await {
                Some(a) => a
                    .headers
                    .into_iter()
                    .filter(|(k, _)| k == "set-cookie")
                    .map(|(_, v)| v)
                    .collect(),
                None => Vec::new(),
            };
            (idx, cookies)
        });
    }
    while let Some(x) = set.join_next().await {
        if let Ok(x) = x {
            found.push(x);
        }
    }
    for (idx, cookies) in found {
        for i in idx {
            reqs[i].learn_cookies(cookies.iter().map(String::as_str));
        }
    }
}

/// Most form posts sent once to see what cookies they set.
const MAX_COOKIE_POSTS: usize = 20;

/// Sends each distinct form post once (empty fields filled in) and gives the cookies it makes the server set to every
/// target in the same folder. An application can hand out a cookie only to a form (a preferences or "set your id"
/// page) and read it back on the page next to it; no plain read of that page shows the cookie.
async fn learn_posted_cookies(sh: &Arc<Shared>, reqs: &mut [Req]) {
    let mut seen = std::collections::HashSet::new();
    let mut posts: Vec<(String, Req)> = Vec::new();
    for r in reqs.iter() {
        if let Some(p) = r.as_posted_form()
            && seen.insert(p.page_key())
            && posts.len() < MAX_COOKIE_POSTS
        {
            posts.push((p.dir_key(), p));
        }
    }
    let mut set: JoinSet<(String, Vec<String>)> = JoinSet::new();
    let mut found: Vec<(String, Vec<String>)> = Vec::new();
    for (dir, post) in posts {
        while set.len() >= sh.opts.concurrency as usize {
            if let Some(Ok(x)) = set.join_next().await {
                found.push(x);
            }
        }
        if sh.ctl.is_stopped() {
            break;
        }
        let sh = sh.clone();
        set.spawn(async move {
            let cookies = match sh.send(&post, post.bytes(None)).await {
                Some(a) => a
                    .headers
                    .into_iter()
                    .filter(|(k, _)| k == "set-cookie")
                    .map(|(_, v)| v)
                    .collect(),
                None => Vec::new(),
            };
            (dir, cookies)
        });
    }
    while let Some(x) = set.join_next().await {
        if let Ok(x) = x {
            found.push(x);
        }
    }
    for (dir, cookies) in found {
        for r in reqs.iter_mut().filter(|r| r.dir_key() == dir) {
            r.learn_cookies(cookies.iter().map(String::as_str));
        }
    }
}

/// For the `active_bodies` fuzz target: the XML probe documents (external entity, XInclude, parameter entity) built
/// from `text`, and the JWTs found in it. Whatever the text, none of this may panic.
#[doc(hidden)]
pub fn fuzz_probes(text: &str) -> usize {
    extra::probe_documents(text)
}
