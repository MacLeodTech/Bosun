//! Discovery as a stage of a scan: look for unlinked files and pages in the directories of the scan's targets,
//! test what is found, and report backups and secrets that are served.

use std::sync::Mutex;
use std::time::Duration;

use bosun_active::{Confidence, Control, EXPOSED_FILE, Finding, Options, Severity, Sink, Target};
use bosun_crawl::Stop;
use bosun_discover::{Hit, Mode};
use bosun_http::Exchange;
use serde::Serialize;
use utoipa::ToSchema;

use crate::AppState;

/// Most requests for one host.
const PER_HOST: u64 = 2000;
/// Most directories looked in on one host, the shallowest first.
const DIRECTORIES: usize = 10;
/// Most pages added to the scan.
const ADDED: usize = 200;

/// What the discovery stage of a scan did.
#[derive(Debug, Clone, Default, Serialize, ToSchema)]
pub struct DiscoverySummary {
    /// Requests it sent; they are in the scan's total and count against its limit.
    pub requests: u64,
    /// Directories looked in.
    pub directories: usize,
    /// Files and pages found that were not among the targets.
    pub found: usize,
    pub warnings: Vec<String>,
}

#[derive(Default)]
pub(crate) struct Stage {
    pub targets: Vec<Target>,
    pub findings: Vec<Finding>,
    pub summary: DiscoverySummary,
}

/// The address without query and fragment.
fn bare(url: &str) -> &str {
    url.split(['?', '#']).next().unwrap_or("")
}

/// `(origin, directory)` of each target, shallowest first within an origin.
fn directories(targets: &[Target]) -> Vec<(String, Vec<String>)> {
    let mut hosts: Vec<(String, Vec<String>)> = Vec::new();
    for t in targets {
        let a = bare(&t.url);
        let Some((scheme, rest)) = a.split_once("://") else {
            continue;
        };
        let (authority, path) = rest.split_once('/').unwrap_or((rest, ""));
        let origin = format!("{scheme}://{authority}");
        let dir = match path.rsplit_once('/') {
            Some((head, _)) => format!("{origin}/{head}/"),
            None => format!("{origin}/"),
        };
        if ends_a_session(&dir) {
            continue;
        }
        let at = match hosts.iter().position(|h| h.0 == origin) {
            Some(i) => i,
            None => {
                hosts.push((origin, Vec::new()));
                hosts.len() - 1
            }
        };
        if !hosts[at].1.contains(&dir) {
            hosts[at].1.push(dir);
        }
    }
    for (_, dirs) in &mut hosts {
        dirs.sort_by_key(|d| (d.matches('/').count(), d.clone()));
        dirs.truncate(DIRECTORIES);
    }
    hosts
}

/// Asking for one of these signs the scan out.
fn ends_a_session(s: &str) -> bool {
    let s = s.to_ascii_lowercase().replace(['-', '_'], "");
    ["logout", "logoff", "signout", "signoff"]
        .iter()
        .any(|w| s.contains(w))
}

/// The built-in names first (backups and secrets among them), then the public list.
fn words() -> Vec<String> {
    let mut seen = std::collections::HashSet::new();
    bosun_discover::words::PATHS
        .iter()
        .copied()
        .chain(bosun_discover::words::COMMON.lines())
        .map(str::trim)
        // Discovery takes single tokens only.
        .filter(|w| !w.is_empty() && !w.contains([' ', '\t', '#', '?', '&', '=']))
        .filter(|w| !ends_a_session(w) && seen.insert(*w))
        .map(str::to_string)
        .collect()
}

/// A file that should not be served, and how bad it is that it is.
fn exposed(hit: &Hit) -> Option<Severity> {
    if hit.status != 200
        || hit
            .content_type
            .as_deref()
            .is_some_and(|c| c.to_ascii_lowercase().starts_with("text/html"))
    {
        return None;
    }
    let path = bare(&hit.url).to_ascii_lowercase();
    let name = path.rsplit('/').next().unwrap_or("");
    let secret = name.starts_with(".env") && !name.ends_with(".example")
        || matches!(name, ".htpasswd" | "id_rsa" | ".npmrc" | ".netrc")
        || path.ends_with("/.git/config")
        || [".sql", ".sql.gz", ".sqlite", ".db"]
            .iter()
            .any(|e| name.ends_with(e));
    if secret {
        return Some(Severity::High);
    }
    let left_behind = [
        ".bak", ".old", ".orig", ".save", ".swp", "~", ".zip", ".tar", ".tar.gz", ".tgz", ".7z", ".rar",
    ]
    .iter()
    .any(|e| name.ends_with(e))
        || path.ends_with("/.git/head")
        || path.ends_with("/.git/index");
    left_behind.then_some(Severity::Medium)
}

struct Collect<'a> {
    sink: &'a dyn Sink,
    hits: Mutex<Vec<(i64, Hit)>>,
}

impl bosun_discover::Sink for Collect<'_> {
    fn hit(&self, ex: &Exchange, hit: &Hit) {
        let flow = self.sink.exchange(ex);
        self.hits
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push((flow, hit.clone()));
    }
}

/// Looks in the directories of `targets`, signed in as the scan is.
pub(crate) async fn discover(
    st: &AppState,
    targets: &[Target],
    opts: &Options,
    session: Option<std::sync::Arc<bosun_auth::Session>>,
    ctl: &Control,
    sink: &dyn Sink,
) -> Stage {
    let mut out = Stage::default();
    let collect = Collect {
        sink,
        hits: Mutex::default(),
    };
    let mut left = if opts.max_requests == 0 {
        u64::MAX
    } else {
        opts.max_requests
    };
    let words = words();
    for (_, dirs) in directories(targets) {
        let mut host = PER_HOST.min(left);
        for (i, dir) in dirs.iter().enumerate() {
            while ctl.is_paused() && !ctl.is_stopped() {
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            // The top directory gets half; the rest share what remains.
            let share = if i == 0 && dirs.len() > 1 {
                host / 2
            } else {
                host / (dirs.len() - i) as u64
            };
            // Discovery refuses a smaller limit: there is nothing to learn from a handful of requests.
            if ctl.is_stopped() || share < 20 {
                break;
            }
            let o = bosun_discover::Options {
                base: dir.clone(),
                mode: Mode::Paths,
                words: words.clone(),
                max_depth: 1,
                max_requests: u32::try_from(share).unwrap_or(u32::MAX),
                headers: opts.headers.clone(),
                delay_ms: opts.delay_ms,
                verify_tls: opts.verify_tls,
                pace: opts.pace.clone(),
                ..bosun_discover::Options::default()
            };
            let stop = Stop::new();
            let run = bosun_discover::discover_with_session(
                &st.inner.repeater,
                &o,
                &collect,
                &stop,
                session.clone(),
            );
            tokio::pin!(run);
            let report = loop {
                tokio::select! {
                    r = &mut run => break r,
                    () = tokio::time::sleep(Duration::from_millis(100)) => {
                        if ctl.is_stopped() {
                            stop.stop();
                        }
                    }
                }
            };
            match report {
                Ok(r) => {
                    host = host.saturating_sub(r.requests);
                    left = left.saturating_sub(r.requests);
                    out.summary.requests += r.requests;
                    out.summary.directories += 1;
                    out.summary
                        .warnings
                        .extend(r.error.map(|e| format!("{dir}: {e}")));
                }
                Err(e) => out.summary.warnings.push(format!("{dir}: {e}")),
            }
        }
    }
    let hits = collect
        .hits
        .into_inner()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut known: std::collections::HashSet<String> =
        targets.iter().map(|t| bare(&t.url).to_string()).collect();
    let report = opts.checks.is_empty() || opts.checks.iter().any(|c| c == EXPOSED_FILE);
    for (flow, hit) in hits {
        if !(200..300).contains(&hit.status)
            || ends_a_session(&hit.url)
            || !known.insert(bare(&hit.url).into())
        {
            continue;
        }
        out.summary.found += 1;
        if let Some(severity) = exposed(&hit) {
            if report {
                let f = Finding {
                    check: EXPOSED_FILE.into(),
                    title: "File served that should not be".into(),
                    severity,
                    confidence: Confidence::Firm,
                    url: hit.url.clone(),
                    point: "path".into(),
                    payload: hit.word.clone(),
                    detail: "Nothing links to this file, and anyone who guesses its name can read it: a backup, a \
                             database dump, an environment file or repository data."
                        .into(),
                    remediation: "Remove it from the web root, or refuse to serve it; change any secret it held.".into(),
                    cwe: vec![538],
                    flow_id: flow,
                };
                sink.finding(&f);
                out.findings.push(f);
            }
        } else if out.targets.len() < ADDED {
            out.targets.push(Target {
                method: None,
                url: hit.url,
                headers: Vec::new(),
                body: None,
                content_type: None,
                fields: Default::default(),
            });
        }
    }
    out
}
