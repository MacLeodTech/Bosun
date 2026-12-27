//! `bosun scan`: a headless scan for CI. It crawls a URL (or reads an API definition or a HAR file), runs the
//! active scanner over what it found, prints the findings, optionally writes a SARIF file, and sets the exit
//! code from a severity threshold.
//!
//! Without `--server` (or `$BOSUN_SERVER`) it runs an engine inside the process, in a throwaway data directory,
//! listening on loopback only; with one it drives that engine through the API and adds the target to its scope.
//! Either way the scope gate decides every request: the scope is the target's host (plus `--also-scope`).
//!
//! Exit codes: 0 nothing at or above the threshold, 1 error, 2 findings at or above the threshold, 4 the scan did
//! not finish (failed, stopped or timed out).

use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use bosun_client::{Client, Event};
use bosun_client::{Scheme, ScopeRule as RuleSpec, ScopeSpec};
use serde_json::{Value, json};

use crate::{Config, Engine};

#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum FailOn {
    /// Never fail on findings.
    None,
    Info,
    Low,
    Medium,
    High,
}

impl FailOn {
    /// The lowest severity (1 info .. 4 high) that fails the run; 5 never.
    fn rank(self) -> u8 {
        match self {
            FailOn::Info => 1,
            FailOn::Low => 2,
            FailOn::Medium => 3,
            FailOn::High => 4,
            FailOn::None => 5,
        }
    }
}

/// The worst severity among findings, as a rank. A response-time hint is a note about where to look, not a finding:
/// it never counts, so `--fail-on info` does not fail a run on one.
fn worst_rank(findings: &[Value]) -> u8 {
    findings
        .iter()
        .filter(|f| f["check"].as_str() != Some("active-timing-hint"))
        .map(|f| severity_rank(f["severity"].as_str().unwrap_or("info")))
        .max()
        .unwrap_or(0)
}

fn severity_rank(s: &str) -> u8 {
    match s {
        "high" => 4,
        "medium" => 3,
        "low" => 2,
        _ => 1,
    }
}

#[derive(clap::Args, Debug)]
pub struct ScanArgs {
    /// The site to scan (`http` or `https`). It is crawled, and its host becomes the scope. Optional with --import
    /// when --base-url is given.
    pub url: Option<String>,
    /// Scan the requests of this API definition or recording instead of crawling (`-` reads stdin). Only reads are
    /// sent unless --post-forms or --test-system says otherwise.
    #[arg(long)]
    pub import: Option<PathBuf>,
    /// Format of --import.
    #[arg(long, default_value = "openapi", value_parser = ["openapi", "graphql", "postman", "har", "urls", "burp"])]
    pub import_format: String,
    /// The server to use when the imported file has none or to override it; its host is the scope.
    #[arg(long)]
    pub base_url: Option<String>,
    /// Scan a running engine instead of one inside this process (else $BOSUN_SERVER, else a profile).
    #[arg(long)]
    pub server: Option<String>,
    /// The saved profile to use with --server.
    #[arg(long)]
    pub profile: Option<String>,
    /// Exit 2 when a finding is at or above this severity.
    #[arg(long, value_enum, default_value = "high")]
    pub fail_on: FailOn,
    /// Leave out what the passive scanner saw on the scanned sites (missing cookie flags and headers, secrets in
    /// pages). By default it is printed, reported and counted for `--fail-on`.
    #[arg(long)]
    pub no_passive: bool,
    /// Write the issues as a SARIF 2.1.0 file here.
    #[arg(long)]
    pub sarif: Option<PathBuf>,
    /// Write the scan result (findings and counts) as JSON here.
    #[arg(long)]
    pub json: Option<PathBuf>,
    /// Write what the crawl saw (pages, script calls, forms) and which targets were handed to the scan as JSON
    /// here, so a benchmark can say whether an endpoint was reached, only called by a script, or tested.
    #[arg(long)]
    pub trace: Option<PathBuf>,
    /// low, medium or high: more insertion points and probes.
    #[arg(long, value_parser = ["low", "medium", "high"], default_value = "medium")]
    pub strength: String,
    /// Run only these check ids (repeatable; `GET /scan/checks` lists them); default all.
    #[arg(long = "check")]
    pub checks: Vec<String>,
    /// An OAST (Lookout) server's API address: turns on the blind SSRF check. Needs `--oast-key`.
    #[arg(long, requires = "oast_key")]
    pub oast_url: Option<String>,
    /// The id of the vault entry (kind `oast_key`) holding the OAST server's API key.
    #[arg(long, requires = "oast_url")]
    pub oast_key: Option<i64>,
    /// Seconds to wait for callbacks after the last probe.
    #[arg(long, default_value_t = 20, requires = "oast_url")]
    pub oast_wait: u32,
    /// The most requests the scan may send: the whole scan of a crawled site, or each batch of 2000 targets of an
    /// `--import`. 0, the default, sets no limit.
    #[arg(long, default_value_t = 0)]
    pub max_requests: u64,
    /// Requests the tests keep in flight (1 to 32).
    #[arg(long, default_value_t = 4)]
    pub concurrency: u32,
    /// Pages the `--browser` crawl keeps open at once (1 to 8). Separate from `--concurrency`, which sets the
    /// requests of the attack phase, so the two can be tuned apart.
    #[arg(long, default_value_t = 2, value_parser = clap::value_parser!(u32).range(1..=8))]
    pub crawl_concurrency: u32,
    /// Crawl depth.
    #[arg(long, default_value_t = 3)]
    pub max_depth: u32,
    /// Most pages the crawl fetches.
    #[arg(long, default_value_t = 200)]
    pub max_pages: u32,
    /// Do not crawl: scan only the URL itself.
    #[arg(long)]
    pub no_crawl: bool,
    /// Crawl with a real browser (headless Chromium, started and sandboxed by Bosun), so links, forms and API calls that
    /// scripts build are found: single-page apps need it. Needs a browser (`bosun install-browser`, `browser.path`,
    /// `BOSUN_BROWSER` or on PATH). `--ignore-robots` does not apply to this crawl.
    #[arg(long)]
    pub browser: bool,
    /// Also scan POST forms found by the crawl (and let the crawl submit them), and send the `POST`, `PUT` and
    /// `PATCH` requests of `--import`. They can change data on the target.
    #[arg(long)]
    pub post_forms: bool,
    /// The target is a test system whose data may be changed: also run the checks that save data (stored XSS, file
    /// upload, blind XSS with --oast, race condition) and the ones that try passwords (default credentials, user
    /// enumeration, lockout), and send POST forms, as --post-forms does. It is also what lets `--import` send
    /// `DELETE`. With --check, only the named checks run.
    #[arg(long)]
    pub test_system: bool,
    /// Crawl pages that `robots.txt` disallows. A scan is of a site you are allowed to test, and a blanket
    /// `Disallow: /` (DVWA ships one) would otherwise leave nothing to scan.
    #[arg(long)]
    pub ignore_robots: bool,
    /// Do not crawl a URL whose path or query contains this text (repeatable): a `logout` link would end a signed-in
    /// scan's session.
    #[arg(long)]
    pub exclude: Vec<String>,
    /// Stay under the site's rate limit: `5/s`, `100/min`, `30/10s` (requests per host). Every request waits for its
    /// slot; a `429` or a rate-limit header slows the scan further. Applies to the crawl and the tests, but not to
    /// the pages a `--browser` crawl loads (the browser makes those requests).
    #[arg(long, value_name = "N/PERIOD")]
    pub rate: Option<String>,
    /// Pages of one shape (`/product/{id}`, the same parameters) tested per shape; the rest are left out and counted.
    /// A catalog of a million products is tested through a few of them.
    #[arg(long, default_value_t = 3)]
    pub samples_per_shape: usize,
    /// Test every page the crawl found, not a few of each shape.
    #[arg(long)]
    pub no_group: bool,
    /// Test every point of every target, even one that has answered everything alike (all 404, all 403) or that
    /// rejects the probes while serving the plain request (a WAF). Without this the scan skips such points, keeps a
    /// spot check, and lists what it skipped and why.
    #[arg(long)]
    pub no_prune: bool,
    /// For a scan that carries its own session (`--header 'Cookie: ...'`): an answer with this status means the
    /// session has ended (repeatable, for example `--logged-out-status 401`). Such answers are never judged, their
    /// units run again at the end, and the scan stops if they keep coming.
    #[arg(long = "logged-out-status", value_name = "STATUS")]
    pub logged_out_status: Vec<u16>,
    /// An answer that redirects to a `Location` containing this text means the session has ended (for example `/login`).
    #[arg(long = "logged-out-redirect", value_name = "TEXT")]
    pub logged_out_redirect: Option<String>,
    /// An answer whose body contains this text means the session has ended (for example `Please sign in`).
    #[arg(long = "logged-out-body", value_name = "TEXT")]
    pub logged_out_body: Option<String>,
    /// Text every page has while signed in (a logout link). A successful HTML page without it counts as logged out.
    /// Choose text that error pages have too, or they will be read as a lost session.
    #[arg(long = "logged-in-body", value_name = "TEXT")]
    pub logged_in_body: Option<String>,
    /// A page to ask now and then, with the scan's credentials, to see whether the session is alive. Its answer is
    /// judged by the `--logged-out-*` and `--logged-in-body` rules, so give at least one.
    #[arg(long = "session-poll-url", value_name = "URL")]
    pub session_poll_url: Option<String>,
    /// The least seconds between two session polls.
    #[arg(long = "session-poll-secs", value_name = "SECS", default_value_t = 15)]
    pub session_poll_secs: u64,
    /// Do not put a fresh anti-CSRF token into form posts that carry one.
    #[arg(long)]
    pub no_csrf_refresh: bool,
    /// Report only findings at least this sure: tentative (all, the default), firm or certain. The rest are counted.
    #[arg(long, value_name = "LEVEL", value_parser = ["tentative", "firm", "certain"])]
    pub min_confidence: Option<String>,
    /// The most findings one check may report (0, the default, is no limit). The rest are counted by check.
    #[arg(long, value_name = "N", default_value_t = 0)]
    pub max_per_check: usize,
    /// Report findings as the first run found them, without running their check a second time to confirm.
    #[arg(long)]
    pub no_reverify: bool,
    /// Extra header for every request, `Name: value` (repeatable), such as an Authorization header.
    #[arg(short = 'H', long = "header")]
    pub headers: Vec<String>,
    /// A second account's header, `Name: value` (repeatable), preferably one with fewer rights than `--header`'s. The
    /// scan then also reports what that account can reach of what only the first was shown.
    #[arg(long = "other-header", value_name = "HEADER")]
    pub other_headers: Vec<String>,
    /// Text that belongs to the `--header` account (its user name or e-mail address): an access finding whose answer
    /// holds it is `firm`, and an answer without it is not reported.
    #[arg(long, value_name = "TEXT")]
    pub owner_marker: Option<String>,
    /// Do not crawl as a visitor or compare access. With `--header` a crawled site is otherwise also tested for
    /// pages that need no login.
    #[arg(long)]
    pub no_access_checks: bool,
    /// Look for unlinked files and pages in the directories of the targets, test what is found, and report backups
    /// and secrets that are served. On by default with `--test-system`.
    #[arg(long, conflicts_with = "no_discover")]
    pub discover: bool,
    /// Do not look for unlinked files, even with `--test-system`.
    #[arg(long)]
    pub no_discover: bool,
    /// Let the scope reach loopback and private addresses (needed for a service on localhost or in a CI network).
    #[arg(long)]
    pub allow_private: bool,
    /// Another host to put in the scope, a glob such as `api.example.com` (repeatable).
    #[arg(long)]
    pub also_scope: Vec<String>,
    /// Verify TLS certificates of the target.
    #[arg(long)]
    pub verify_tls: bool,
    /// Stop the scan after this many seconds (exit 4 unless a finding already reaches the threshold).
    #[arg(long)]
    pub timeout: Option<u64>,
    /// No progress lines on stderr.
    #[arg(long)]
    pub quiet: bool,
}

/// The engine we talk to: ours (stopped at the end) or somebody else's.
struct Session {
    client: Client,
    engine: Option<Engine>,
    _dir: Option<tempfile::TempDir>,
}

async fn connect(a: &ScanArgs, mut cfg: Config, data_dir: Option<PathBuf>) -> Result<Session> {
    if a.server.is_some() || a.profile.is_some() || std::env::var_os("BOSUN_SERVER").is_some() {
        let (url, token) = crate::client_cmd::resolve(a.server.as_deref(), a.profile.as_deref())?;
        return Ok(Session {
            client: crate::client_cmd::client(&url, token)?,
            engine: None,
            _dir: None,
        });
    }
    let dir = match data_dir {
        Some(d) => {
            cfg.data_dir = Some(d);
            None
        }
        None => {
            let t = tempfile::tempdir().context("could not make a data directory")?;
            cfg.data_dir = Some(t.path().to_path_buf());
            Some(t)
        }
    };
    cfg.proxy.listen = ([127, 0, 0, 1], 0).into();
    cfg.api.listen = ([127, 0, 0, 1], 0).into();
    cfg.api.tls = false;
    cfg.metrics_listen = None;
    // Driven through the API only: the web UI is not served.
    cfg.api.no_web_ui = true;
    cfg.proxy.validate().map_err(anyhow::Error::msg)?;
    let engine = Engine::start_with(&cfg, true).await?;
    let client = Client::new(engine.api_url())?;
    let ticket = engine
        .login_ticket
        .clone()
        .context("the engine gave no login ticket")?;
    client.login_ticket(&ticket).await?;
    Ok(Session {
        client,
        engine: Some(engine),
        _dir: dir,
    })
}

fn rule_for(u: &url::Url, allow_private: bool) -> Result<RuleSpec> {
    let scheme = match u.scheme() {
        "http" => Some(Scheme::Http),
        "https" => Some(Scheme::Https),
        s => bail!("only http and https can be scanned, not {s}"),
    };
    Ok(RuleSpec {
        scheme,
        host: u
            .host_str()
            .context("the URL has no host")?
            .trim_matches(['[', ']'])
            .to_string(),
        port: u.port_or_known_default(),
        path: None,
        allow_private,
    })
}

/// A request as the engine takes a target.
fn target_json(method: &str, url: &str, headers: &[(String, String)], body: Option<String>) -> Value {
    serde_json::to_value(bosun_api::targets::from_request(method, url, headers, body, &[]))
        .unwrap_or_default()
}

/// What a crawl saw and what the scan was given, for `--trace`: the pages that loaded, the requests the pages'
/// scripts made, the forms' actions, and the targets after grouping. Addresses only (no bodies or headers).
fn crawl_trace(done: &Value, targets: &[Value]) -> Value {
    let list = |key: &str, mk: &dyn Fn(&Value) -> Option<Value>| -> Vec<Value> {
        done[key]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(mk)
            .collect()
    };
    json!({
        "pages": list("results", &|p| Some(json!({"url": p["url"].as_str()?, "status": p["status"]}))),
        "calls": list("calls", &|c| Some(json!({"method": c["method"].as_str()?, "url": c["url"].as_str()?}))),
        "forms": list("forms", &|f| Some(json!({
            "method": f["method"].as_str().unwrap_or("GET").to_ascii_uppercase(), "url": f["action"].as_str()?,
        }))),
        "targets": targets.iter().filter_map(|t| Some(json!({"method": t["method"].as_str()?, "url": t["url"].as_str()?}))).collect::<Vec<_>>(),
    })
}

/// The flag an imported request needs before it is sent, if the scan was not given it: a file or a recording names
/// writes that nobody has agreed to yet. Reads go as they are, writes need `--post-forms`, and everything else
/// (`DELETE` above all) needs `--test-system`. A GraphQL query is a read although it travels as a `POST`.
fn needs_flag(format: bosun_import::Format, method: &str, body: &[u8], a: &ScanArgs) -> Option<&'static str> {
    let graphql_query = || {
        format == bosun_import::Format::Graphql
            && serde_json::from_slice::<Value>(body)
                .is_ok_and(|b| b["query"].as_str().is_some_and(|q| q.starts_with("query ")))
    };
    match method.to_ascii_uppercase().as_str() {
        "GET" | "HEAD" | "OPTIONS" => None,
        _ if a.test_system => None,
        "POST" if graphql_query() => None,
        "POST" | "PUT" | "PATCH" => (!a.post_forms).then_some("--post-forms"),
        _ => Some("--test-system"),
    }
}

/// Held requests listed one by one, at most.
const HELD_LINES: usize = 20;

fn held_lines(held: &[String]) -> Vec<String> {
    let mut out: Vec<String> = held
        .iter()
        .take(HELD_LINES)
        .map(|h| format!("import: held back: {h}"))
        .collect();
    if held.len() > HELD_LINES {
        out.push(format!("import: held back: {} more", held.len() - HELD_LINES));
    }
    out
}

fn import_targets(a: &ScanArgs, path: &PathBuf) -> Result<(Vec<Value>, Vec<String>, Vec<String>)> {
    let raw = if path.as_os_str() == "-" {
        let mut b = Vec::new();
        std::io::Read::read_to_end(&mut std::io::stdin().lock(), &mut b)?;
        b
    } else {
        std::fs::read(path).with_context(|| format!("could not read {}", path.display()))?
    };
    let format: bosun_import::Format = a.import_format.parse().map_err(anyhow::Error::msg)?;
    let opts = bosun_import::Options {
        base_url: a.base_url.clone(),
    };
    let got = bosun_import::parse(format, &raw, &opts).context("could not import the file")?;
    let (mut targets, mut held) = (Vec::new(), Vec::new());
    for i in &got.items {
        if let Some(flag) = needs_flag(format, &i.method, &i.body, a) {
            // A GraphQL endpoint has one address for everything: the operation's name says which one this is.
            let what = if format == bosun_import::Format::Graphql {
                &i.name
            } else {
                &i.url
            };
            held.push(format!("{} {what} (needs {flag})", i.method.to_ascii_uppercase()));
            continue;
        }
        let body = (!i.body.is_empty()).then(|| String::from_utf8_lossy(&i.body).into_owned());
        targets.push(target_json(&i.method, &i.url, &i.headers, body));
    }
    Ok((targets, got.notes, held))
}

async fn wait_crawl(c: &Client, id: u64, limit: Option<Instant>) -> Result<Value> {
    loop {
        let d = c.crawl_get(id, 0).await?;
        if d["state"].as_str() != Some("running") {
            return Ok(d);
        }
        if limit.is_some_and(|t| Instant::now() > t) {
            let _ = c.crawl_stop(id).await;
            bail!("timed out while crawling");
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}

pub async fn run(a: ScanArgs, cfg: Config, data_dir: Option<PathBuf>) -> Result<ExitCode> {
    let base = match (&a.url, &a.base_url) {
        (Some(u), _) => u.clone(),
        (None, Some(b)) if a.import.is_some() => b.clone(),
        _ => bail!("give the URL to scan (or --import FILE with --base-url)"),
    };
    let base = url::Url::parse(&base).with_context(|| format!("not a URL: {base}"))?;
    let mut rules = vec![rule_for(&base, a.allow_private)?];
    for h in &a.also_scope {
        rules.push(RuleSpec {
            scheme: None,
            host: h.clone(),
            port: None,
            path: None,
            allow_private: a.allow_private,
        });
    }
    if !a.other_headers.is_empty() {
        if a.headers.is_empty() {
            bail!("--other-header needs --header: it is the second account");
        }
        if a.import.is_some() || a.no_crawl || a.no_access_checks {
            bail!("--other-header compares crawls: not with --import, --no-crawl or --no-access-checks");
        }
    }
    let imported = match &a.import {
        Some(p) => {
            let (t, notes, held) = import_targets(&a, p)?;
            for n in notes {
                eprintln!("import: skipped: {n}");
            }
            for line in held_lines(&held) {
                eprintln!("{line}");
            }
            if t.is_empty() && !held.is_empty() {
                bail!(
                    "nothing to scan: every imported request was held back (--post-forms sends writes, --test-system also DELETE)"
                );
            }
            Some(t)
        }
        None => None,
    };
    let limit = a.timeout.map(|s| Instant::now() + Duration::from_secs(s));

    let sess = connect(&a, cfg, data_dir).await?;
    let result = scan(&a, &sess.client, rules, &base, imported, limit).await;
    if let Some(e) = sess.engine {
        e.shutdown().await;
    }
    result
}

async fn scan(
    a: &ScanArgs,
    c: &Client,
    rules: Vec<RuleSpec>,
    base: &url::Url,
    imported: Option<Vec<Value>>,
    limit: Option<Instant>,
) -> Result<ExitCode> {
    // The scope: this host, added to whatever an engine we did not start already allows.
    let mut spec: ScopeSpec = c.scope().await?;
    for r in rules {
        if !spec.include.contains(&r) {
            spec.include.push(r);
        }
    }
    c.put_scope(&spec).await?;

    let mut crawl = None;
    let targets = match imported {
        Some(t) => t,
        None if a.no_crawl => vec![target_json("GET", base.as_str(), &[], None)],
        None => {
            if !a.quiet {
                eprintln!("crawling {base}");
            }
            let (id, done) = run_crawl(a, c, base, &a.headers, &a.exclude, limit).await?;
            crawl = Some((id, done));
            Vec::new()
        }
    };
    // What each scan is asked to test: the crawl by its id (the engine builds the targets), or the listed
    // targets in batches of at most MAX_TARGETS_PER_SCAN (`--max-requests` is then the limit of each batch).
    let sources: Vec<Value> = match &crawl {
        Some((id, _)) => vec![json!({
            "from_crawl": id, "post_forms": (a.post_forms || a.test_system), "group": !a.no_group,
            "samples_per_shape": a.samples_per_shape,
        })],
        None => batches(targets)
            .into_iter()
            .map(|b| json!({ "targets": b }))
            .collect(),
    };
    if sources.len() > 1 && !a.quiet {
        eprintln!(
            "{} batches of up to {MAX_TARGETS_PER_SCAN} targets",
            sources.len()
        );
    }
    // The other identities crawl now, before the scan's attacks have changed anything.
    let access = match &crawl {
        Some(_) if tests_access(a) => match compare_crawls(a, c, base, limit).await {
            Ok(access) => Some(access),
            // The scan itself still has its targets.
            Err(e) => {
                eprintln!("warning: access is not tested: {e:#}");
                None
            }
        },
        _ => None,
    };
    let mut details = Vec::new();
    let mut ids = Vec::new();
    let mut timed_out = false;
    for source in sources {
        let mut body = json!({
            "checks": a.checks, "strength": a.strength,
            "concurrency": a.concurrency, "max_requests": a.max_requests, "rate": a.rate,
            "headers": a.headers, "verify_tls": a.verify_tls, "prune": !a.no_prune, "test_system": a.test_system,
        });
        if let (Some(body), Some(source)) = (body.as_object_mut(), source.as_object()) {
            body.extend(source.clone());
        }
        if !a.logged_out_status.is_empty()
            || a.logged_out_redirect.is_some()
            || a.logged_out_body.is_some()
            || a.logged_in_body.is_some()
        {
            body["logged_out"] = json!({
                "statuses": a.logged_out_status,
                "redirect_contains": a.logged_out_redirect,
                "body_contains": a.logged_out_body,
                "logged_in_contains": a.logged_in_body,
            });
        }
        if let Some(url) = &a.session_poll_url {
            body["session_poll"] = json!({ "url": url, "every_secs": a.session_poll_secs });
        }
        if let Some(access) = &access {
            body["access"] = access.clone();
        }
        // Left out, the server decides by `test_system`. Once is enough for a scan in several batches.
        if !ids.is_empty() || a.no_discover {
            body["discover"] = json!(false);
        } else if a.discover {
            body["discover"] = json!(true);
        }
        body["csrf"] = json!(!a.no_csrf_refresh);
        body["min_confidence"] = json!(a.min_confidence);
        body["max_per_check"] = json!(a.max_per_check);
        body["reverify"] = json!(!a.no_reverify);
        if let (Some(url), Some(key)) = (&a.oast_url, a.oast_key) {
            body["oast"] = json!({ "api_url": url, "vault_key": key, "wait_secs": a.oast_wait });
        }
        let (id, d, t) = run_batch(a, c, &body, crawl.as_ref().map(|(_, d)| d), limit).await?;
        ids.push(id);
        timed_out = t;
        details.push(d);
        if timed_out {
            break;
        }
    }
    let detail = merge_details(details);
    finish(a, c, &ids, &detail, timed_out).await
}

/// One crawl of `base` with `headers`, to its end.
async fn run_crawl(
    a: &ScanArgs,
    c: &Client,
    base: &url::Url,
    headers: &[String],
    exclude: &[String],
    limit: Option<Instant>,
) -> Result<(u64, Value)> {
    let started = if a.browser {
        c.crawl_browser_start(&json!({
            "start": [base.as_str()], "max_depth": a.max_depth, "max_pages": a.max_pages,
            "concurrency": a.crawl_concurrency, "submit_get_forms": false,
            "submit_forms": (a.post_forms || a.test_system), "headers": headers, "exclude": exclude,
            "verify_tls": a.verify_tls,
        }))
        .await?
    } else {
        c.crawl_start(&json!({
            "start": [base.as_str()], "max_depth": a.max_depth, "max_pages": a.max_pages,
            "submit_post_forms": (a.post_forms || a.test_system), "respect_robots": !a.ignore_robots, "exclude": exclude, "headers": headers, "rate": a.rate,
            "verify_tls": a.verify_tls,
        }))
        .await?
    };
    let id = started["id"]
        .as_u64()
        .context("the engine did not return a crawl id")?;
    let done = wait_crawl(c, id, limit).await?;
    if done["state"].as_str() == Some("failed") {
        bail!(
            "the crawl failed: {}",
            done["error"].as_str().unwrap_or("unknown error")
        );
    }
    Ok((id, done))
}

/// The spellings of a sign-out link: the crawler's excludes are matched as written.
const SIGN_OUT: [&str; 14] = [
    "logout", "Logout", "LogOut", "log-out", "log_out", "logoff", "Logoff", "LogOff", "signout", "Signout",
    "SignOut", "sign-out", "sign_out", "sign_off",
];

/// The checks this scan would have run with an OAST server.
fn needing_oast(a: &ScanArgs) -> Vec<&'static str> {
    bosun_active::OAST_CHECKS
        .iter()
        .copied()
        .filter(|id| {
            if a.checks.is_empty() {
                !bosun_active::is_opt_in(id) && (a.test_system || !bosun_active::is_destructive(id))
            } else {
                a.checks.iter().any(|c| c == id)
            }
        })
        .collect()
}

/// Crawls as the other identities and says how the scan is to compare them.
async fn compare_crawls(a: &ScanArgs, c: &Client, base: &url::Url, limit: Option<Instant>) -> Result<Value> {
    if !a.quiet {
        eprintln!("crawling again as a visitor, to see what needs no login");
    }
    let (visitor, _) = run_crawl(a, c, base, &[], &a.exclude, limit).await?;
    let mut access = json!({ "visitor_crawl": visitor, "owner_marker": a.owner_marker });
    if !a.other_headers.is_empty() {
        if !a.quiet {
            eprintln!("crawling again as the second account");
        }
        // Following a sign-out link would end the session the comparison needs.
        let mut exclude = a.exclude.clone();
        exclude.extend(SIGN_OUT.map(String::from));
        let (other, _) = run_crawl(a, c, base, &a.other_headers, &exclude, limit).await?;
        access["other_crawl"] = json!(other);
        access["other_headers"] = json!(a.other_headers);
    }
    Ok(access)
}

/// Whether this scan also compares what other identities can reach.
fn tests_access(a: &ScanArgs) -> bool {
    !a.no_access_checks
        && !a.headers.is_empty()
        && (a.checks.is_empty()
            || a.checks
                .iter()
                .any(|c| c == "active-missing-auth" || c == "active-broken-access"))
}

/// Says what the engine built from the crawl, and writes `--trace`.
fn report_source(a: &ScanArgs, done: &Value, source: &Value) -> Result<()> {
    let targets = source["targets"].as_array().cloned().unwrap_or_default();
    if !a.quiet {
        eprintln!(
            "crawled {} pages, {} to scan",
            done["results"].as_array().map_or(0, Vec::len),
            targets.len()
        );
        let n = |key: &str| source["grouped"][key].as_u64().unwrap_or(0);
        if n("kept") < n("seen") {
            eprintln!(
                "{} targets in {} shapes; testing {} (up to {} each; --no-group tests all)",
                n("seen"),
                n("shapes"),
                n("kept"),
                a.samples_per_shape
            );
            for largest in source["grouped"]["largest"].as_array().into_iter().flatten() {
                eprintln!(
                    "  {:>6} x {}",
                    largest[1].as_u64().unwrap_or(0),
                    largest[0].as_str().unwrap_or("")
                );
            }
        }
        for t in targets.iter().take(200) {
            eprintln!(
                "  {} {}",
                t["method"].as_str().unwrap_or("GET"),
                t["url"].as_str().unwrap_or("")
            );
        }
    }
    if let Some(p) = &a.trace {
        std::fs::write(
            p,
            serde_json::to_string_pretty(&crawl_trace(done, &targets))? + "\n",
        )
        .with_context(|| format!("could not write {}", p.display()))?;
    }
    Ok(())
}

/// The most targets the engine takes in one scan.
const MAX_TARGETS_PER_SCAN: usize = 2000;

/// The targets in scans of at most [`MAX_TARGETS_PER_SCAN`], in order. At least one batch.
/// The responses by status class and the signs of throttling, as one line; `None` when nothing was answered.
fn status_line(d: &Value) -> Option<String> {
    let by = d["statuses"].as_object()?;
    let count = |f: &dyn Fn(u16) -> bool| -> u64 {
        by.iter()
            .filter(|(k, _)| k.parse::<u16>().is_ok_and(f))
            .map(|(_, n)| n.as_u64().unwrap_or(0))
            .sum()
    };
    let total = count(&|_| true);
    if total == 0 {
        return None;
    }
    let of = |c: u16| by.get(&c.to_string()).and_then(Value::as_u64).unwrap_or(0);
    let mut line = format!(
        "responses: {total} (2xx {}, 3xx {}, 4xx {}, 5xx {}); 429 {}, 503 {}, Retry-After {}, no answer {}",
        count(&|c| (200..300).contains(&c)),
        count(&|c| (300..400).contains(&c)),
        count(&|c| (400..500).contains(&c)),
        count(&|c| (500..600).contains(&c)),
        of(429),
        of(503),
        d["retry_after"].as_u64().unwrap_or(0),
        d["no_answer"].as_u64().unwrap_or(0),
    );
    if of(429) + of(503) > 0 {
        line.push_str(" (the target may be rate limiting or overloaded)");
    }
    Some(line)
}

/// What the scan learned about the host and about its own work, beyond the findings: the responses, throttling, the
/// units it could not verify, the targets it skipped and the checks that cost the most requests.
fn summary_lines(d: &Value) -> Vec<String> {
    let mut out: Vec<String> = status_line(d).into_iter().collect();
    let n = |k: &str| d[k].as_u64().unwrap_or(0);
    if d["discovery"].is_object() {
        out.push(format!(
            "discovery: {} unlinked file(s) or page(s) found in {} directory(ies), {} request(s)",
            d["discovery"]["found"].as_u64().unwrap_or(0),
            d["discovery"]["directories"].as_u64().unwrap_or(0),
            d["discovery"]["requests"].as_u64().unwrap_or(0),
        ));
        for w in d["discovery"]["warnings"].as_array().into_iter().flatten() {
            out.push(format!("  warning: {}", w.as_str().unwrap_or("?")));
        }
    }
    if d["access"].is_object() {
        out.push(format!(
            "access checks: {} request(s) replayed without a login, {} as a second account",
            d["access"]["without_login"].as_u64().unwrap_or(0),
            d["access"]["as_second_account"].as_u64().unwrap_or(0),
        ));
        for w in d["access"]["warnings"].as_array().into_iter().flatten() {
            out.push(format!("  warning: {}", w.as_str().unwrap_or("?")));
        }
    }
    if n("retries") + n("backoffs") + n("gave_up") > 0 {
        out.push(format!(
            "the host pushed back: {} request(s) sent again after a refusal, {} gave up, in-flight requests cut {}              time(s) (lowest {})",
            n("retries"),
            n("gave_up"),
            n("backoffs"),
            n("lowest_concurrency")
        ));
    }
    if n("retried_units") > 0 {
        out.push(format!(
            "{} unit(s) were throttled and run again at the end; {} could not be verified (what they found, or did              not find, rests on refused requests)",
            n("retried_units"),
            n("unverified_units")
        ));
        for u in d["unverified"].as_array().into_iter().flatten().take(5) {
            out.push(format!("  not verified: {}", u.as_str().unwrap_or("?")));
        }
    }
    if n("session_lost") > 0 {
        out.push(format!(
            "{} answer(s) looked like a logged-out session; none reached a check, and their units were run again at the end",
            n("session_lost")
        ));
    }
    if let Some(page) = d["session_ended"].as_str() {
        out.push(format!(
            "WARNING: the session ended during the scan ({page} now refuses it), so part of the scan ran signed out. Use a longer-lived token, or give a login or a --logged-out-* rule"
        ));
    }
    if n("csrf_refreshes") > 0 {
        out.push(format!(
            "{} form post(s) were sent with a fresh anti-CSRF token (--no-csrf-refresh turns this off)",
            n("csrf_refreshes")
        ));
    }
    for u in d["not_reproduced"].as_array().into_iter().flatten().take(5) {
        out.push(format!(
            "  dropped, not found again on a second run: {}",
            u.as_str().unwrap_or("?")
        ));
    }
    if let Some(k) = d["not_reproduced"].as_array().map(Vec::len).filter(|k| *k > 5) {
        out.push(format!("  ... and {} more dropped", k - 5));
    }
    for (check, k) in d["capped"].as_object().into_iter().flatten() {
        out.push(format!(
            "{} more finding(s) of {check} were left out: the check had reached --max-per-check",
            k.as_u64().unwrap_or(0)
        ));
    }
    if n("below_threshold") > 0 {
        out.push(format!(
            "{} finding(s) were less sure than --min-confidence and left out",
            n("below_threshold")
        ));
    }
    if n("state_restores") > 0 {
        out.push(format!(
            "after signing in again, {} page(s) were visited once more so posts found the app in the state they expect",
            n("state_restores")
        ));
    }
    if n("session_polls") > 0 {
        out.push(format!(
            "the session poll page was asked {} time(s)",
            n("session_polls")
        ));
    }
    if n("inert_points") > 0 {
        out.push(format!(
            "{} point(s) never changed the page, so the boolean SQL injection, XPath and LDAP checks left them out \
             (--no-prune tests them anyway)",
            n("inert_points")
        ));
    }
    if n("quiet_points") > 0 {
        out.push(format!(
            "{} point(s) showed no reaction and got a shorter set of tests (--no-prune tests them in full)",
            n("quiet_points")
        ));
    }
    if n("fixed_points") > 0 {
        out.push(format!(
            "{} point(s) were a button's label or an anti-forgery token, per their form, and got no injection check",
            n("fixed_points")
        ));
    }
    if n("choice_points") > 0 {
        out.push(format!(
            "{} point(s) were one of a fixed set (checkbox, radio, select), so the XPath and LDAP checks \
             left them out (--no-prune tests them anyway)",
            n("choice_points")
        ));
    }
    let skipped = d["skipped"].as_array().cloned().unwrap_or_default();
    if !skipped.is_empty() {
        let units: u64 = skipped.iter().map(|k| k["units"].as_u64().unwrap_or(0)).sum();
        out.push(format!(
            "{units} point(s) of {} target(s) were skipped because the target could not answer them (--no-prune tests              them anyway):",
            skipped.len()
        ));
        for k in skipped.iter().take(10) {
            out.push(format!(
                "  {} ({} points): {}",
                k["url"].as_str().unwrap_or("?"),
                k["units"],
                k["reason"].as_str().unwrap_or("?")
            ));
        }
    }
    if let Some(by) = d["by_check"].as_object() {
        let mut v: Vec<(&String, u64)> = by.iter().map(|(k, n)| (k, n.as_u64().unwrap_or(0))).collect();
        v.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(b.0)));
        let total: u64 = v.iter().map(|(_, n)| n).sum();
        if total > 0 {
            let top: Vec<String> = v
                .iter()
                .take(5)
                .map(|(k, n)| format!("{k} {}%", n * 100 / total))
                .collect();
            out.push(format!("requests by check: {}", top.join(", ")));
        }
    }
    out
}

fn batches(targets: Vec<Value>) -> Vec<Vec<Value>> {
    if targets.is_empty() {
        return vec![targets];
    }
    targets
        .chunks(MAX_TARGETS_PER_SCAN)
        .map(<[Value]>::to_vec)
        .collect()
}

/// One scan's details from those of its batches: findings joined, counts added, and the first state that is not
/// `done` (and its error) kept.
fn merge_details(mut details: Vec<Value>) -> Value {
    if details.len() == 1 {
        return details.remove(0);
    }
    let mut out = details.first().cloned().unwrap_or(Value::Null);
    let join = |key: &str| -> Vec<Value> {
        details
            .iter()
            .flat_map(|d| d[key].as_array().cloned().unwrap_or_default())
            .collect()
    };
    let sum = |key: &str| -> u64 { details.iter().map(|d| d[key].as_u64().unwrap_or(0)).sum() };
    out["results"] = Value::Array(join("results"));
    out["refused"] = Value::Array(join("refused"));
    for k in ["requests", "targets", "units_done", "units_total"] {
        out[k] = json!(sum(k));
    }
    for k in [
        "no_answer",
        "retry_after",
        "retries",
        "gave_up",
        "backoffs",
        "retried_units",
        "unverified_units",
        "inert_points",
        "quiet_points",
        "fixed_points",
        "choice_points",
        "session_lost",
        "csrf_refreshes",
        "session_polls",
        "state_restores",
        "below_threshold",
    ] {
        out[k] = json!(sum(k));
    }
    out["lowest_concurrency"] = json!(
        details
            .iter()
            .filter_map(|d| d["lowest_concurrency"].as_u64().filter(|n| *n > 0))
            .min()
            .unwrap_or(0)
    );
    for key in ["statuses", "by_check", "capped"] {
        let mut counts = serde_json::Map::new();
        for d in &details {
            for (name, n) in d[key].as_object().into_iter().flatten() {
                let total = counts.get(name).and_then(Value::as_u64).unwrap_or(0) + n.as_u64().unwrap_or(0);
                counts.insert(name.clone(), json!(total));
            }
        }
        out[key] = Value::Object(counts);
    }
    out["unverified"] = Value::Array(join("unverified"));
    out["not_reproduced"] = Value::Array(join("not_reproduced"));
    out["skipped"] = Value::Array(join("skipped"));
    out["truncated"] = json!(details.iter().any(|d| d["truncated"] == true));
    if let Some(bad) = details.iter().find(|d| d["state"].as_str() != Some("done")) {
        out["state"] = bad["state"].clone();
        out["error"] = bad["error"].clone();
    }
    out
}

/// One SARIF document from the reports of several batches: the results and rules of all of them.
/// A single report is returned as it is.
fn merge_sarif(reports: &[Vec<u8>]) -> Result<Vec<u8>> {
    if reports.len() == 1 {
        return Ok(reports[0].clone());
    }
    let mut docs = Vec::new();
    for r in reports {
        docs.push(serde_json::from_slice::<Value>(r).context("a batch's SARIF report is not JSON")?);
    }
    let Some(mut out) = docs.first().cloned() else {
        return Ok(Vec::new());
    };
    let mut results = Vec::new();
    let mut rules: Vec<Value> = Vec::new();
    for d in &docs {
        results.extend(d["runs"][0]["results"].as_array().cloned().unwrap_or_default());
        for r in d["runs"][0]["tool"]["driver"]["rules"]
            .as_array()
            .into_iter()
            .flatten()
        {
            if !rules.iter().any(|x| x["id"] == r["id"]) {
                rules.push(r.clone());
            }
        }
    }
    // One issue can be in two batches' reports (passive findings are per site): keep each once.
    let mut seen = std::collections::HashSet::new();
    results.retain(|r| r["properties"]["id"].as_i64().is_none_or(|id| seen.insert(id)));
    out["runs"][0]["results"] = Value::Array(results);
    if out["runs"][0]["tool"]["driver"]["rules"].is_array() {
        out["runs"][0]["tool"]["driver"]["rules"] = Value::Array(rules);
    }
    Ok(serde_json::to_vec_pretty(&out)?)
}

/// Starts one scan and waits for it. Returns its id, its details and whether the time limit stopped it.
async fn run_batch(
    a: &ScanArgs,
    c: &Client,
    body: &Value,
    crawl: Option<&Value>,
    limit: Option<Instant>,
) -> Result<(u64, Value, bool)> {
    let started = c.scan_start(body).await?;
    if let Some(done) = crawl {
        report_source(a, done, &started["source"])?;
    }
    let id = started["id"]
        .as_u64()
        .context("the engine did not return a scan id")?;
    // What the engine left out when it built the targets belongs in the report with what the gate refused.
    let left_out = started["source"]["refused"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    let mut events = c.events(None).await.ok();
    let mut last_print = Instant::now() - Duration::from_secs(10);
    let mut timed_out = false;
    let detail = loop {
        // Wake on the engine's events; the tick covers a lost stream and the timeout.
        let tick = Duration::from_millis(if events.is_some() { 1000 } else { 300 });
        let event = match events.as_mut() {
            Some(s) => tokio::select! {
                e = s.next() => Some(e),
                () = tokio::time::sleep(tick) => None,
            },
            None => {
                tokio::time::sleep(tick).await;
                None
            }
        };
        match event {
            Some(Some(Ok(e))) => match e.event {
                Event::ScanProgress {
                    id: eid,
                    units_done,
                    units_total,
                    requests,
                    findings,
                } if eid == id => {
                    if !a.quiet && last_print.elapsed() >= Duration::from_secs(2) {
                        eprintln!(
                            "scan {id}: running {units_done}/{units_total} units, {requests} requests, {findings} findings"
                        );
                        last_print = Instant::now();
                    }
                }
                Event::ScanDone { id: eid, .. } if eid == id => {}
                _ => {}
            },
            // The stream broke or closed: go on by polling.
            Some(_) => events = None,
            None => {}
        }
        if !timed_out && limit.is_some_and(|t| Instant::now() > t) {
            timed_out = true;
            eprintln!("error: the scan timed out; stopping it");
            let _ = c.scan_stop(id).await;
        }
        let d = c.scan_get(id).await?;
        let state = d["state"].as_str().unwrap_or("?").to_string();
        if !a.quiet && events.is_none() && last_print.elapsed() >= Duration::from_secs(2) {
            eprintln!(
                "scan {id}: {state} {}/{} units, {} requests, {} findings",
                d["units_done"], d["units_total"], d["requests"], d["findings"]
            );
            last_print = Instant::now();
        }
        if state != "running" && state != "paused" {
            if !a.quiet {
                eprintln!(
                    "scan {id}: {state} {}/{} units, {} requests, {} findings",
                    d["units_done"], d["units_total"], d["requests"], d["findings"]
                );
            }
            let mut d = d;
            if !left_out.is_empty() {
                let mut refused = left_out.clone();
                refused.extend(d["refused"].as_array().cloned().unwrap_or_default());
                d["refused"] = Value::Array(refused);
            }
            break d;
        }
    };
    if let Some(s) = events {
        s.close().await;
    }
    Ok((id, detail, timed_out))
}

/// The passive findings of these scans, each once, waiting up to a minute for the passive scanner to catch up.
async fn passive_findings(a: &ScanArgs, c: &Client, scan_ids: &[u64]) -> Vec<Value> {
    let mut out: Vec<Value> = Vec::new();
    if a.no_passive {
        return out;
    }
    for id in scan_ids {
        let started = Instant::now();
        let reply = loop {
            match c.scan_passive(*id, a.min_confidence.as_deref()).await {
                Ok(r) if r["pending"].as_i64().unwrap_or(0) == 0 => break r,
                Ok(r) if started.elapsed() > Duration::from_secs(60) => {
                    eprintln!(
                        "warning: the passive scanner had not finished; some of its findings are missing"
                    );
                    break r;
                }
                Ok(_) => tokio::time::sleep(Duration::from_millis(200)).await,
                // An older engine has no such route: the scan's own result still stands.
                Err(e) => {
                    eprintln!("warning: no passive findings: {e}");
                    return out;
                }
            }
        };
        for i in reply["issues"].as_array().into_iter().flatten() {
            if out.iter().any(|x| x["id"] == i["id"]) {
                continue;
            }
            // Only what names the finding: the detail can quote a secret, and reports redact it.
            let url = format!(
                "{}://{}:{}{}",
                i["scheme"].as_str().unwrap_or(""),
                i["host"].as_str().unwrap_or(""),
                i["port"].as_u64().unwrap_or(0),
                i["path"].as_str().unwrap_or("")
            );
            out.push(json!({
                "id": i["id"], "rule": i["rule"], "title": i["title"], "severity": i["severity"],
                "confidence": i["confidence"], "url": url,
            }));
        }
    }
    out
}

async fn finish(a: &ScanArgs, c: &Client, scan_ids: &[u64], d: &Value, timed_out: bool) -> Result<ExitCode> {
    let findings = d["results"].as_array().cloned().unwrap_or_default();
    for f in &findings {
        println!(
            "{:<6} {} {} [{}] {}",
            f["severity"].as_str().unwrap_or("?").to_ascii_uppercase(),
            f["check"].as_str().unwrap_or("?"),
            f["url"].as_str().unwrap_or("?"),
            f["point"].as_str().unwrap_or("?"),
            f["title"].as_str().unwrap_or("")
        );
    }
    let passive = passive_findings(a, c, scan_ids).await;
    for f in &passive {
        println!(
            "{:<6} {} {} {}",
            f["severity"].as_str().unwrap_or("?").to_ascii_uppercase(),
            f["rule"].as_str().unwrap_or("?"),
            f["url"].as_str().unwrap_or("?"),
            f["title"].as_str().unwrap_or("")
        );
    }
    let refused = d["refused"].as_array().map_or(0, Vec::len);
    if refused > 0 {
        eprintln!("{refused} target(s) outside the scope were not contacted");
    }
    for line in summary_lines(d) {
        eprintln!("{line}");
    }
    if a.oast_url.is_none() {
        let skipped = needing_oast(a);
        if !skipped.is_empty() {
            eprintln!(
                "not run without --oast-url (they need a callback server): {}",
                skipped.join(", ")
            );
        }
    }
    if d["truncated"] == true {
        eprintln!(
            "the request limit ended the scan with work left; raise --max-requests or use 0 for no limit"
        );
    }
    if let Some(p) = &a.json {
        let mut out = d.clone();
        out["passive"] = Value::Array(passive.clone());
        std::fs::write(p, serde_json::to_string_pretty(&out)? + "\n")
            .with_context(|| format!("could not write {}", p.display()))?;
    }
    if let Some(p) = &a.sarif {
        // One report per batch, joined: a report holds only the issues of the scan it is asked for.
        let mut reports = Vec::new();
        for id in scan_ids {
            reports.push(
                c.issues_report(
                    &bosun_client::IssueQuery {
                        scan: Some(*id),
                        passive: (!a.no_passive).then_some(1),
                        min_confidence: a.min_confidence.clone(),
                        ..Default::default()
                    },
                    "sarif",
                    true,
                )
                .await?,
            );
        }
        let reports: Vec<Vec<u8>> = reports.iter().map(|b| b.to_vec()).collect();
        let bytes = merge_sarif(&reports)?;
        std::fs::write(p, &bytes).with_context(|| format!("could not write {}", p.display()))?;
    }
    let worst = worst_rank(&findings).max(
        passive
            .iter()
            .map(|f| severity_rank(f["severity"].as_str().unwrap_or("info")))
            .max()
            .unwrap_or(0),
    );
    let state = d["state"].as_str().unwrap_or("?");
    eprintln!("{} findings, scan {state}", findings.len() + passive.len());
    // Findings that reach the threshold count even when the scan did not finish.
    if worst >= a.fail_on.rank() {
        return Ok(ExitCode::from(2));
    }
    if timed_out || state != "done" {
        if let Some(e) = d["error"].as_str() {
            eprintln!("error: {e}");
        }
        return Ok(ExitCode::from(4));
    }
    Ok(ExitCode::SUCCESS)
}

#[cfg(test)]
mod batch_tests {
    #[test]
    fn batch_sarif_reports_are_joined_not_dropped() {
        let one = |rule: &str, n: u32| {
            serde_json::to_vec(&json!({"runs":[{"tool":{"driver":{"rules":[{"id":rule}]}},
                "results":(0..n).map(|i| json!({"ruleId":rule,"i":i})).collect::<Vec<_>>()}]}))
            .unwrap()
        };
        let m = super::merge_sarif(&[one("a", 2), one("b", 3), one("a", 1)]).unwrap();
        let v: serde_json::Value = serde_json::from_slice(&m).unwrap();
        assert_eq!(v["runs"][0]["results"].as_array().unwrap().len(), 6);
        assert_eq!(
            v["runs"][0]["tool"]["driver"]["rules"].as_array().unwrap().len(),
            2
        );
    }

    #[test]
    fn an_issue_in_two_batches_reports_is_listed_once() {
        let one = serde_json::to_vec(&json!({"runs":[{"tool":{"driver":{"rules":[]}},
            "results":[{"ruleId":"cookie-no-secure","properties":{"id":7}}]}]}))
        .unwrap();
        let v: serde_json::Value =
            serde_json::from_slice(&super::merge_sarif(&[one.clone(), one]).unwrap()).unwrap();
        assert_eq!(v["runs"][0]["results"].as_array().unwrap().len(), 1);
    }

    use super::*;

    #[test]
    fn a_session_that_ended_is_a_warning_in_the_summary() {
        let lines = super::summary_lines(&json!({ "session_ended": "http://x/account" }));
        assert!(
            lines
                .iter()
                .any(|l| l.starts_with("WARNING") && l.contains("http://x/account")),
            "{lines:?}"
        );
        assert!(
            !super::summary_lines(&json!({}))
                .iter()
                .any(|l| l.starts_with("WARNING"))
        );
    }

    #[test]
    fn points_given_the_short_set_are_counted_across_batches_and_reported() {
        let d = super::merge_details(vec![json!({"quiet_points": 2}), json!({"quiet_points": 3})]);
        let lines = super::summary_lines(&d);
        assert!(
            lines
                .iter()
                .any(|l| l.starts_with("5 point(s) showed no reaction")),
            "{lines:?}"
        );
    }

    #[test]
    fn the_trace_separates_pages_script_calls_forms_and_scanned_targets() {
        let done = json!({
            "results": [{"url": "http://x/page", "status": 200}],
            "calls": [{"method": "GET", "url": "http://x/api/a", "status": 200}, {"method": "POST", "url": "http://x/api/b"}],
            "forms": [{"action": "http://x/f", "method": "post", "enctype": "", "fields": []}]});
        let targets = vec![
            json!({"method": "GET", "url": "http://x/page"}),
            json!({"method": "GET", "url": "http://x/api/a"}),
        ];
        let t = crawl_trace(&done, &targets);
        assert_eq!(t["pages"], json!([{"url": "http://x/page", "status": 200}]));
        assert_eq!(t["calls"].as_array().unwrap().len(), 2);
        assert_eq!(t["forms"], json!([{"method": "POST", "url": "http://x/f"}]));
        // What the engine did not make a target of is seen, not tested.
        let urls: Vec<_> = t["targets"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| x["url"].as_str().unwrap())
            .collect();
        assert_eq!(urls, ["http://x/page", "http://x/api/a"]);
    }

    #[test]
    fn batches_add_their_status_counts_and_the_summary_names_throttling() {
        let a = json!({"state": "done", "requests": 10, "statuses": {"200": 6, "429": 3}, "no_answer": 1, "retry_after": 2});
        let b = json!({"state": "done", "requests": 5, "statuses": {"200": 4, "500": 1}, "no_answer": 0, "retry_after": 0});
        let m = merge_details(vec![a, b]);
        assert_eq!(m["statuses"]["200"], 10);
        assert_eq!(m["statuses"]["429"], 3);
        assert_eq!(m["statuses"]["500"], 1);
        assert_eq!(
            (m["no_answer"].as_u64(), m["retry_after"].as_u64()),
            (Some(1), Some(2))
        );
        let line = status_line(&m).unwrap();
        assert!(
            line.contains("responses: 14 (2xx 10, 3xx 0, 4xx 3, 5xx 1)"),
            "{line}"
        );
        assert!(
            line.contains("429 3") && line.contains("Retry-After 2") && line.contains("rate limiting"),
            "{line}"
        );
        assert_eq!(status_line(&json!({"statuses": {}})), None);
        let calm = status_line(&json!({"statuses": {"200": 1}})).unwrap();
        assert!(!calm.contains("rate limiting"), "{calm}");
    }

    #[test]
    fn a_big_crawl_is_scanned_in_batches_and_loses_no_target() {
        let t: Vec<Value> = (0..4_500)
            .map(|i| json!({ "url": format!("http://x/{i}") }))
            .collect();
        let b = batches(t.clone());
        assert_eq!(b.iter().map(Vec::len).collect::<Vec<_>>(), [2000, 2000, 500]);
        assert_eq!(b.concat(), t);
        assert_eq!(batches(Vec::new()).len(), 1);
    }

    #[test]
    fn a_timing_hint_never_counts_toward_the_fail_threshold() {
        let hint = serde_json::json!({"check": "active-timing-hint", "severity": "info"});
        let low = serde_json::json!({"check": "active-cors", "severity": "low"});
        assert_eq!(super::worst_rank(std::slice::from_ref(&hint)), 0);
        assert_eq!(super::worst_rank(&[hint, low]), 2);
    }

    #[test]
    fn batch_details_add_up_and_keep_the_first_failure() {
        let a = json!({ "state": "done", "results": [{ "n": 1 }], "requests": 10, "targets": 2, "units_done": 3,
            "units_total": 3, "truncated": false, "refused": [], "error": null });
        let b = json!({ "state": "failed", "results": [{ "n": 2 }], "requests": 5, "targets": 1, "units_done": 1,
            "units_total": 2, "truncated": true, "refused": ["u"], "error": "boom" });
        let m = merge_details(vec![a, b]);
        assert_eq!(m["results"].as_array().unwrap().len(), 2);
        assert_eq!(m["requests"], 15);
        assert_eq!(m["units_total"], 5);
        assert_eq!(m["truncated"], true);
        assert_eq!(m["state"], "failed");
        assert_eq!(m["error"], "boom");
        assert_eq!(m["refused"].as_array().unwrap().len(), 1);
    }
}

#[cfg(test)]
mod import_tests {
    use super::*;
    use clap::Parser;

    #[derive(Parser)]
    struct Line {
        #[command(flatten)]
        a: ScanArgs,
    }

    #[test]
    fn an_imported_xml_request_keeps_its_content_type() {
        let har = json!({"log": {"version": "1.2", "creator": {"name": "t", "version": "1"}, "entries": [{
            "startedDateTime": "2026-12-22T00:00:00Z", "time": 1,
            "request": {"method": "POST", "url": "http://x.test/api", "httpVersion": "HTTP/1.1",
                "headers": [{"name": "Content-Type", "value": "application/xml"}], "queryString": [],
                "cookies": [], "headersSize": -1, "bodySize": 8,
                "postData": {"mimeType": "application/xml", "text": "<a>1</a>"}},
            "response": {"status": 200, "statusText": "OK", "httpVersion": "HTTP/1.1", "headers": [], "cookies": [],
                "content": {"size": 0, "mimeType": "text/plain"}, "redirectURL": "", "headersSize": -1, "bodySize": 0},
            "cache": {}, "timings": {"send": 0, "wait": 1, "receive": 0}}]}});
        let file = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(file.path(), har.to_string()).unwrap();
        let line = Line::parse_from([
            "scan",
            "--import",
            "x",
            "--import-format",
            "har",
            "--base-url",
            "http://x.test",
            "--post-forms",
        ]);
        let (t, _, _) = import_targets(&line.a, &file.path().to_path_buf()).unwrap();
        assert_eq!(t[0]["content_type"], "application/xml");
    }

    /// What an OpenAPI file with each method, imported with `flags`, hands to the scan and holds back.
    fn imported(flags: &[&str]) -> (Vec<String>, Vec<String>) {
        let ok = json!({"responses": {"200": {"description": "ok"}}});
        let spec = json!({"openapi": "3.0.0", "info": {"title": "t", "version": "1"}, "paths": {"/x": {
            "get": ok, "head": ok, "options": ok, "post": ok, "put": ok, "patch": ok, "delete": ok, "trace": ok}}});
        run_import("openapi", &spec.to_string(), flags)
    }

    fn run_import(format: &str, text: &str, flags: &[&str]) -> (Vec<String>, Vec<String>) {
        let file = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(file.path(), text).unwrap();
        let mut words = vec![
            "scan",
            "--import",
            "x",
            "--import-format",
            format,
            "--base-url",
            "http://x.test/g",
        ];
        words.extend(flags);
        let line = Line::parse_from(words);
        let (t, _, held) = import_targets(&line.a, &file.path().to_path_buf()).unwrap();
        let mut sent: Vec<String> = t
            .iter()
            .map(|t| t["method"].as_str().unwrap().to_string())
            .collect();
        sent.sort();
        (sent, held)
    }

    #[test]
    fn without_a_flag_an_import_only_reads() {
        let (sent, held) = imported(&[]);
        assert_eq!(sent, ["GET", "HEAD", "OPTIONS"]);
        assert_eq!(held.len(), 5, "{held:?}");
        let delete = held.iter().find(|h| h.starts_with("DELETE ")).unwrap();
        assert!(delete.ends_with("(needs --test-system)"), "{delete}");
        let post = held.iter().find(|h| h.starts_with("POST ")).unwrap();
        assert!(post.ends_with("(needs --post-forms)"), "{post}");
    }

    #[test]
    fn post_forms_adds_writes_but_not_delete() {
        let (sent, held) = imported(&["--post-forms"]);
        assert_eq!(sent, ["GET", "HEAD", "OPTIONS", "PATCH", "POST", "PUT"]);
        assert_eq!(held.len(), 2, "{held:?}");
    }

    #[test]
    fn a_test_system_gets_every_method() {
        let (sent, held) = imported(&["--test-system"]);
        assert_eq!(sent.len(), 8, "{sent:?}");
        assert!(held.is_empty(), "{held:?}");
    }

    #[test]
    fn a_graphql_query_is_a_read_and_a_mutation_is_not() {
        let field =
            |name: &str| json!({"name": name, "args": [], "type": {"kind": "SCALAR", "name": "String"}});
        let schema = json!({"data": {"__schema": {
        "queryType": {"name": "Query"}, "mutationType": {"name": "Mutation"},
        "types": [
            {"kind": "OBJECT", "name": "Query", "fields": [field("me")]},
            {"kind": "OBJECT", "name": "Mutation", "fields": [field("wipe")]},
        ]}}});
        let (sent, held) = run_import("graphql", &schema.to_string(), &[]);
        assert_eq!(sent, ["POST"], "the query");
        assert_eq!(held.len(), 1, "the mutation: {held:?}");
    }

    #[test]
    fn a_recording_follows_the_same_rule_whatever_the_case_of_its_method() {
        let entry = |method: &str, text: &str| {
            json!({
            "startedDateTime": "2026-12-22T00:00:00Z", "time": 1,
            "request": {"method": method, "url": "http://x.test/api", "httpVersion": "HTTP/1.1", "headers": [],
                "queryString": [], "cookies": [], "headersSize": -1, "bodySize": text.len(),
                "postData": {"mimeType": "application/json", "text": text}},
            "response": {"status": 200, "statusText": "OK", "httpVersion": "HTTP/1.1", "headers": [], "cookies": [],
                "content": {"size": 0, "mimeType": "text/plain"}, "redirectURL": "", "headersSize": -1,
                "bodySize": 0},
            "cache": {}, "timings": {"send": 0, "wait": 1, "receive": 0}})
        };
        // A POST that looks like a GraphQL query is not taken for one outside a GraphQL import.
        let har = json!({"log": {"version": "1.2", "creator": {"name": "t", "version": "1"}, "entries": [
            entry("delete", ""), entry("post", r#"{"query":"query Me { me }"}"#)]}});
        let (sent, held) = run_import("har", &har.to_string(), &[]);
        assert!(sent.is_empty(), "{sent:?}");
        assert_eq!(held.len(), 2, "{held:?}");
    }

    #[test]
    fn a_long_list_of_held_requests_is_cut_with_the_count_of_the_rest() {
        let held: Vec<String> = (0..25).map(|n| format!("POST /{n}")).collect();
        let lines = held_lines(&held);
        assert_eq!(lines.len(), HELD_LINES + 1);
        assert_eq!(lines[HELD_LINES], "import: held back: 5 more");
        assert_eq!(
            held_lines(&held[..2]),
            ["import: held back: POST /0", "import: held back: POST /1"]
        );
    }
}

#[cfg(test)]
mod tests {
    use super::SIGN_OUT;

    /// Review I3: the crawler's excludes are matched as written, so each spelling a site uses has to be listed.
    #[test]
    fn the_second_accounts_crawl_skips_every_spelling_of_sign_out() {
        for path in [
            "/logout",
            "/Logout",
            "/users/LogOut",
            "/Account/LogOff",
            "/log-out",
            "/sign_out",
            "/auth/SignOut",
        ] {
            assert!(
                SIGN_OUT.iter().any(|x| path.contains(x)),
                "{path} would be followed"
            );
        }
    }
}
