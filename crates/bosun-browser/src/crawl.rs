//! The browser crawler: the spider's job, but links and forms come from the DOM after scripts have run.
//!
//! It reports with the spider's types ([`bosun_crawl::Report`]), so everything downstream reads both alike.
//! Three layers keep it in scope: links outside the scope are listed and never queued; the browser's own
//! navigation is checked by the policy; and every request the page makes on its own is checked by the same
//! policy inside the browser ([`crate::engine::RequestPolicy`], the gate in production).

use std::collections::{HashMap, HashSet, VecDeque};
use std::hash::{Hash, Hasher};
use std::sync::Arc;

use bosun_crawl::{Call, CrawlError, FormFound, Page, Report, Stop, join, parse_url};
use bosun_scope::Gate;
use serde::{Deserialize, Serialize};
use tokio::task::JoinSet;

use crate::engine::{BrowserEngine, BrowserError, GatePolicy, PageSnapshot, RequestPolicy};
use crate::observe::Observed;
use crate::pool::Pool;

/// Most script requests kept from one crawl.
const MAX_CALLS: usize = 500;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Options {
    /// Where to begin: absolute `http` or `https` URLs.
    pub start: Vec<String>,
    /// Links followed from a start URL; 0 visits only the start URLs.
    pub max_depth: u32,
    /// Pages loaded, 1 to 100,000.
    pub max_pages: u32,
    /// Pages open at once, 1 to 8.
    pub concurrency: u32,
    /// Load `GET` forms with the values the page gives them. `POST` forms are listed, never sent.
    pub submit_get_forms: bool,
    /// Fill in and submit the forms that scripts handle (no `action` attribute) with made-up values, to learn the
    /// requests they make. These are real `POST`s: the target sees them. Off unless asked for.
    pub submit_forms: bool,
    /// Headers every page sends (a `Cookie` header becomes cookies for the page's host). Requests to hosts the
    /// scope refuses are still never made, so these go only where the crawl may go.
    pub headers: Vec<(String, String)>,
    /// Links whose path or query contain one of these strings are never followed (a `logout` link, say, which
    /// would end the session being crawled).
    pub exclude: Vec<String>,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            start: Vec::new(),
            max_depth: 5,
            max_pages: 500,
            concurrency: 2,
            submit_get_forms: false,
            submit_forms: false,
            headers: Vec::new(),
            exclude: Vec::new(),
        }
    }
}

impl Options {
    pub fn validate(&self) -> Result<(), CrawlError> {
        if self.start.is_empty() {
            return Err(CrawlError::BadOption("no start URL".into()));
        }
        if let Some(bad) = self.start.iter().find(|s| parse_url(s).is_none()) {
            return Err(CrawlError::BadStart(bad.clone()));
        }
        if !(1..=100_000).contains(&self.max_pages) {
            return Err(CrawlError::BadOption("max_pages must be 1 to 100000".into()));
        }
        if !(1..=8).contains(&self.concurrency) {
            return Err(CrawlError::BadOption("concurrency must be 1 to 8".into()));
        }
        if self.max_depth > 50 {
            return Err(CrawlError::BadOption("max_depth must be at most 50".into()));
        }
        Ok(())
    }
}

/// A page as loaded, with the requests its forms made when they were submitted.
type Loaded = Result<(PageSnapshot, Vec<Observed>), BrowserError>;

struct Task {
    url: String,
    depth: u32,
    found_on: Option<String>,
}

fn key(u: &bosun_http::redirect::Url) -> String {
    format!("{}://{}{}", u.scheme.as_str(), u.authority(), u.path)
}

/// The route in a link's fragment. `#/about` and `#!/about` name a page of a single-page app (the server sees
/// only `/`), so they are crawled as pages of their own, and so does a fragment with a path in it
/// (`#lesson/Intro.lesson`); `#top` is an anchor on the same page and is not.
fn route(link: &str) -> Option<String> {
    let (_, f) = link.split_once('#')?;
    (f.starts_with('/') || f.starts_with("!/") || f.trim_matches('/').contains('/'))
        .then(|| format!("#{}", f.chars().take(512).collect::<String>()))
}

/// The page a task or a link names: the URL without its fragment, plus the route if it has one.
fn page_key(u: &bosun_http::redirect::Url, link: &str) -> String {
    format!("{}{}", key(u), route(link).unwrap_or_default())
}

/// The exchange for the page itself among what the browser reported: the document loaded at `url`.
fn document<'a>(url: &str, seen: &'a [Observed]) -> Option<&'a Observed> {
    let bare = |u: &str| u.split('#').next().unwrap_or("").to_string();
    let at = bare(url);
    let docs = || {
        seen.iter()
            .filter(|o| o.resource == "Document" && o.status.is_some())
    };
    docs().rfind(|o| bare(&o.url) == at).or_else(|| docs().next())
}

fn form_query(fields: &[(&str, &str)]) -> String {
    fn enc(s: &str, out: &mut String) {
        for b in s.bytes() {
            match b {
                b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => out.push(b as char),
                b' ' => out.push('+'),
                _ => out.push_str(&format!("%{b:02X}")),
            }
        }
    }
    let mut out = String::new();
    for (i, (k, v)) in fields.iter().enumerate() {
        if i > 0 {
            out.push('&');
        }
        enc(k, &mut out);
        out.push('=');
        enc(v, &mut out);
    }
    out
}

/// A hash of what a page offers (links and forms), so a state reached by two URLs is expanded once.
fn fingerprint(s: &PageSnapshot) -> u64 {
    let mut links: Vec<&str> = s.links.iter().map(String::as_str).collect();
    links.sort_unstable();
    links.dedup();
    let mut h = std::collections::hash_map::DefaultHasher::new();
    links.hash(&mut h);
    for f in &s.forms {
        f.action.hash(&mut h);
        f.method.hash(&mut h);
        for x in &f.fields {
            x.name.hash(&mut h);
        }
    }
    h.finish()
}

/// Crawl with `pool`, staying inside `gate`'s scope. The policy is the gate as source `crawler`.
pub async fn crawl<E: BrowserEngine>(
    pool: &Pool<E>,
    gate: &Gate,
    opts: &Options,
    stop: &Stop,
) -> Result<Report, CrawlError> {
    crawl_with_policy(pool, gate, Arc::new(GatePolicy::new(gate.clone())), opts, stop).await
}

/// As [`crawl`], with the policy given (tests use this to watch it).
pub async fn crawl_with_policy<E: BrowserEngine>(
    pool: &Pool<E>,
    gate: &Gate,
    policy: Arc<dyn RequestPolicy>,
    opts: &Options,
    stop: &Stop,
) -> Result<Report, CrawlError> {
    crawl_observed(pool, gate, policy, opts, stop, &|_| {}).await
}

/// As [`crawl_with_policy`], telling `on_page` about each page as it is finished (the API shows progress).
pub async fn crawl_observed<E: BrowserEngine>(
    pool: &Pool<E>,
    gate: &Gate,
    policy: Arc<dyn RequestPolicy>,
    opts: &Options,
    stop: &Stop,
    on_page: &(dyn Fn(&Page) + Sync),
) -> Result<Report, CrawlError> {
    crawl_recorded(pool, gate, policy, opts, stop, on_page, &|_| {}).await
}

/// As [`crawl_observed`], also telling `on_request` about every request the browser made, with what came back,
/// so the caller can store them as flows.
pub async fn crawl_recorded<E: BrowserEngine>(
    pool: &Pool<E>,
    gate: &Gate,
    policy: Arc<dyn RequestPolicy>,
    opts: &Options,
    stop: &Stop,
    on_page: &(dyn Fn(&Page) + Sync),
    on_request: &(dyn Fn(&Observed) + Sync),
) -> Result<Report, CrawlError> {
    opts.validate()?;
    let mut report = Report::default();
    let mut queue: VecDeque<Task> = VecDeque::new();
    let mut seen: HashSet<String> = HashSet::new();
    let mut states: HashSet<u64> = HashSet::new();
    let mut form_keys: HashSet<String> = HashSet::new();
    let mut call_keys: HashSet<String> = HashSet::new();
    let mut out_of_scope: HashSet<String> = HashSet::new();
    let mut shapes: HashMap<String, u32> = HashMap::new();
    let mut started: u32 = 0;
    let mut tasks: JoinSet<(u64, Task, Loaded)> = JoinSet::new();
    // Pages are handled in the order they were started, not the order they finish, so the queue (and with it which
    // pages a capped crawl reaches) does not depend on timing.
    let mut next_seq: u64 = 0;
    let mut handled_seq: u64 = 0;
    let mut finished: std::collections::BTreeMap<u64, (Task, Loaded)> = std::collections::BTreeMap::new();

    let in_scope = |u: &bosun_http::redirect::Url| {
        let path = u.path.split('?').next().unwrap_or("/");
        gate.scope().contains(u.scheme, &u.host, u.port, path)
    };
    let excluded = |u: &bosun_http::redirect::Url| opts.exclude.iter().any(|x| u.path.contains(x.as_str()));
    for s in &opts.start {
        let Some(u) = parse_url(s) else { continue };
        let start_key = page_key(&u, s);
        if !seen.insert(start_key.clone()) {
            continue;
        }
        if in_scope(&u) {
            queue.push_back(Task {
                url: start_key,
                depth: 0,
                found_on: None,
            });
        } else if out_of_scope.insert(key(&u)) {
            report.out_of_scope.push(key(&u));
        }
    }

    loop {
        while tasks.len() < opts.concurrency as usize
            && started < opts.max_pages
            && !stop.is_stopped()
            && !gate.is_stopped()
        {
            let Some(task) = queue.pop_front() else { break };
            started += 1;
            let seq = next_seq;
            next_seq += 1;
            let pool = pool.clone();
            let policy = policy.clone();
            let submit = opts.submit_forms;
            let headers = opts.headers.clone();
            tasks.spawn(async move {
                let r = async {
                    let mut page = pool.page(policy).await?;
                    if !headers.is_empty() {
                        page.set_headers(&task.url, &headers).await?;
                    }
                    let snap = page.navigate(&task.url).await?;
                    // A failed submit costs the page nothing it already gave.
                    let sent = if submit {
                        page.submit_forms(&task.url).await.unwrap_or_default()
                    } else {
                        Vec::new()
                    };
                    Ok((snap, sent))
                }
                .await;
                (seq, task, r)
            });
        }
        let next = loop {
            if let Some(done) = finished.remove(&handled_seq) {
                handled_seq += 1;
                break Some(done);
            }
            match tasks.join_next().await {
                Some(Ok((seq, task, result))) => {
                    finished.insert(seq, (task, result));
                }
                Some(Err(_)) => {}
                None => {
                    // A task that panicked never reports its number: skip ahead to the next one that did.
                    let Some(&first) = finished.keys().next() else {
                        break None;
                    };
                    handled_seq = first;
                }
            }
        };
        let Some((task, result)) = next else { break };
        report.requests += 1;
        match result {
            Err(e) => {
                report.pages.push(Page {
                    url: task.url.clone(),
                    method: "GET".into(),
                    depth: task.depth,
                    status: None,
                    content_type: None,
                    bytes: 0,
                    title: None,
                    found_on: task.found_on.clone(),
                    location: None,
                    error: Some(e.to_string()),
                });
                if let Some(p) = report.pages.last() {
                    on_page(p);
                }
            }
            Ok((snap, sent)) => {
                report.requests += snap.requests;
                for o in snap.observed.iter().chain(&sent) {
                    on_request(o);
                }
                for o in snap
                    .observed
                    .iter()
                    .chain(&sent)
                    .filter(|o| matches!(o.resource.as_str(), "XHR" | "Fetch"))
                {
                    let Some(u) = parse_url(&o.url) else { continue };
                    let ctype = o
                        .request_headers
                        .iter()
                        .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
                        .map(|(_, v)| v.clone());
                    // One call per method, path and set of query names: the values change from load to load.
                    let (path, query) = u.path.split_once('?').unwrap_or((&u.path, ""));
                    let mut names: Vec<&str> = query
                        .split('&')
                        .map(|p| p.split('=').next().unwrap_or(""))
                        .collect();
                    names.sort_unstable();
                    let id = format!("{} {}{path}?{}", o.method, u.authority(), names.join("&"));
                    if report.calls.len() < MAX_CALLS && call_keys.insert(id) {
                        report.calls.push(Call {
                            page: snap.url.clone(),
                            method: o.method.to_ascii_uppercase(),
                            url: o.url.clone(),
                            content_type: ctype,
                            body: o.post_data.clone(),
                        });
                    }
                }
                // Addresses a script holds as strings (`./redirect?to=`) that no page links to: reported as GET calls so
                // that the scan tries their parameters. They stay inside the scope, and nothing is requested here.
                let page_at = parse_url(&snap.url).or_else(|| parse_url(&task.url));
                for lit in snap.observed.iter().flat_map(|o| &o.urls) {
                    let Some(u) = page_at.as_ref().and_then(|at| join(at, lit)) else {
                        continue;
                    };
                    if !in_scope(&u) {
                        continue;
                    }
                    let (path, query) = u.path.split_once('?').unwrap_or((&u.path, ""));
                    let mut names: Vec<&str> = query
                        .split('&')
                        .map(|p| p.split('=').next().unwrap_or(""))
                        .collect();
                    names.sort_unstable();
                    let id = format!("GET {}{path}?{}", u.authority(), names.join("&"));
                    if report.calls.len() < MAX_CALLS && call_keys.insert(id) {
                        report.calls.push(Call {
                            page: snap.url.clone(),
                            method: "GET".into(),
                            url: key(&u),
                            content_type: None,
                            body: None,
                        });
                    }
                }
                for b in &snap.blocked {
                    if out_of_scope.insert(b.clone()) {
                        report.out_of_scope.push(b.clone());
                    }
                }
                let at =
                    parse_url(&snap.url).unwrap_or_else(|| parse_url(&task.url).expect("queued URLs parse"));
                // A link that redirects is listed where it ended, so its own parameters are kept as a request: the
                // one that says where to redirect to is otherwise never tested.
                if let Some(asked) = parse_url(&task.url)
                    && asked.path.contains('?')
                    && key(&asked) != key(&at)
                {
                    let (path, query) = asked.path.split_once('?').unwrap_or((&asked.path, ""));
                    let mut names: Vec<&str> = query
                        .split('&')
                        .map(|p| p.split('=').next().unwrap_or(""))
                        .collect();
                    names.sort_unstable();
                    let id = format!("GET {}{path}?{}", asked.authority(), names.join("&"));
                    if report.calls.len() < MAX_CALLS && call_keys.insert(id) {
                        report.calls.push(Call {
                            page: task.found_on.clone().unwrap_or_else(|| task.url.clone()),
                            method: "GET".into(),
                            url: key(&asked),
                            content_type: None,
                            body: None,
                        });
                    }
                }
                // The page keeps the route it ended on (`#/about`), which the browser reports with the URL.
                let here = page_key(&at, &snap.url);
                seen.insert(here.clone());
                let doc = document(&snap.url, &snap.observed);
                report.pages.push(Page {
                    url: here.clone(),
                    method: "GET".into(),
                    depth: task.depth,
                    status: doc.and_then(|d| d.status),
                    content_type: doc.and_then(|d| {
                        d.response_headers
                            .iter()
                            .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
                            .map(|(_, v)| v.clone())
                            .or_else(|| (!d.mime.is_empty()).then(|| d.mime.clone()))
                    }),
                    bytes: doc.map_or(0, |d| usize::try_from(d.bytes).unwrap_or(usize::MAX)),
                    title: (!snap.title.is_empty()).then(|| snap.title.clone()),
                    found_on: task.found_on.clone(),
                    location: (here != task.url).then(|| here.clone()),
                    error: None,
                });
                if let Some(p) = report.pages.last() {
                    on_page(p);
                }
                for f in &snap.forms {
                    let action = join(&at, &f.action)
                        .map(|u| key(&u))
                        .unwrap_or_else(|| f.action.clone());
                    let names: Vec<&str> = f.fields.iter().map(|x| x.name.as_str()).collect();
                    if form_keys.insert(format!("{}|{action}|{}", f.method, names.join(","))) {
                        report.forms.push(FormFound {
                            page: here.clone(),
                            action: action.clone(),
                            method: f.method.clone(),
                            enctype: f.enctype.clone(),
                            fields: f.fields.clone(),
                            cookies: Vec::new(),
                        });
                    }
                }
                // A state already expanded through another URL adds nothing; so does the depth limit.
                if !states.insert(fingerprint(&snap)) || task.depth >= opts.max_depth {
                    continue;
                }
                // An app that routes by fragment lists its routes in its scripts; links to some exist only in menus
                // that are closed when the page is read, or in no page at all.
                let mut links = snap.links.clone();
                if snap.url.contains("#/") || snap.url.contains("#!/") {
                    let base = key(&at);
                    for r in snap.observed.iter().flat_map(|o| &o.routes) {
                        links.push(format!("{base}#/{r}"));
                    }
                }
                // Each target with the link it came from: the link carries the route that `join` drops.
                let mut next: Vec<(bosun_http::redirect::Url, String)> = links
                    .iter()
                    .filter_map(|l| join(&at, l).map(|u| (u, l.clone())))
                    .collect();
                if opts.submit_get_forms {
                    for f in snap
                        .forms
                        .iter()
                        .filter(|f| f.method.is_empty() || f.method == "get")
                    {
                        let Some(action) = join(&at, &f.action) else {
                            continue;
                        };
                        let mut filled = f.fields.clone();
                        bosun_crawl::keep_passwords_apart(&mut filled);
                        let pairs: Vec<(&str, &str)> = filled
                            .iter()
                            .filter(|x| x.submitted)
                            .map(|x| (x.name.as_str(), x.value.as_str()))
                            .collect();
                        let base = key(&action);
                        let base = base.split('?').next().unwrap_or(&base);
                        if let Some(u) = parse_url(&format!("{base}?{}", form_query(&pairs))) {
                            next.push((u, String::new()));
                        }
                    }
                }
                for (u, link) in next {
                    let k = page_key(&u, &link);
                    if !seen.insert(k.clone()) || excluded(&u) {
                        continue;
                    }
                    if bosun_crawl::shape::is_loop(&u.path) {
                        report.skipped_loops += 1;
                        continue;
                    }
                    if !in_scope(&u) {
                        if out_of_scope.insert(key(&u)) {
                            report.out_of_scope.push(key(&u));
                        }
                        continue;
                    }
                    let n = shapes.entry(bosun_crawl::shape::shape_key(&u)).or_insert(0u32);
                    if *n >= bosun_crawl::shape::MAX_PER_SHAPE {
                        report.skipped_same_shape += 1;
                        continue;
                    }
                    *n += 1;
                    queue.push_back(Task {
                        url: k,
                        depth: task.depth + 1,
                        found_on: Some(here.clone()),
                    });
                }
            }
        }
    }
    report.truncated = !queue.is_empty() && started >= opts.max_pages;
    report.stopped = stop.is_stopped() || gate.is_stopped();
    Ok(report)
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use bosun_scope::{Resolver, RuleSpec, Scope, ScopeSpec};

    use super::*;
    use crate::engine::FormSnapshot;
    use crate::mock::{MockEngine, MockPage};

    #[derive(Debug)]
    struct Fixed;
    impl Resolver for Fixed {
        fn resolve(&self, _: &str, _: u16) -> std::io::Result<Vec<std::net::IpAddr>> {
            Ok(vec!["203.0.113.5".parse().unwrap()])
        }
    }

    fn gate(hosts: &[&str]) -> Gate {
        Gate::with_resolver(
            Scope::compile(ScopeSpec {
                include: hosts
                    .iter()
                    .map(|h| RuleSpec {
                        host: (*h).into(),
                        ..Default::default()
                    })
                    .collect(),
                ..Default::default()
            })
            .unwrap(),
            Box::new(Fixed),
        )
    }

    fn page(links: &[&str]) -> MockPage {
        MockPage {
            title: "t".into(),
            links: links.iter().map(|s| s.to_string()).collect(),
            ..Default::default()
        }
    }

    fn opts(start: &str) -> Options {
        Options {
            start: vec![start.into()],
            ..Default::default()
        }
    }

    /// A policy that records what it was asked, over the real gate.
    struct Watch(GatePolicy, Mutex<Vec<String>>);
    impl RequestPolicy for Watch {
        fn check(&self, url: &str) -> Result<(), String> {
            self.1.lock().unwrap().push(url.to_string());
            self.0.check(url)
        }
    }

    #[tokio::test]
    async fn finds_script_links_dedupes_and_respects_scope() {
        let mut home = page(&[
            "http://a.test/js-1",
            "http://a.test/js-1#again",
            "http://a.test/js-2",
            "http://out.test/x",
            "mailto:x@a.test",
        ]);
        home.subresources = vec!["http://a.test/app.js".into(), "http://tracker.test/p.gif".into()];
        let engine = MockEngine::new([
            ("http://a.test/".to_string(), home),
            (
                "http://a.test/js-1".to_string(),
                page(&["http://a.test/", "http://a.test/deep"]),
            ),
            ("http://a.test/js-2".to_string(), page(&["http://a.test/deep"])),
            ("http://a.test/deep".to_string(), page(&[])),
        ]);
        let pool = Pool::new(engine.clone(), 2);
        let g = gate(&["a.test"]);
        let policy = Arc::new(Watch(GatePolicy::new(g.clone()), Mutex::default()));
        let r = crawl_with_policy(&pool, &g, policy.clone(), &opts("http://a.test/"), &Stop::new())
            .await
            .unwrap();

        let mut urls: Vec<_> = r.pages.iter().map(|p| p.url.as_str()).collect();
        urls.sort();
        assert_eq!(
            urls,
            [
                "http://a.test/",
                "http://a.test/deep",
                "http://a.test/js-1",
                "http://a.test/js-2"
            ]
        );
        // Each page is loaded once, and the out-of-scope link was never handed to the browser.
        let mut nav = engine.navigations();
        nav.sort();
        nav.dedup();
        assert_eq!(nav.len(), 4);
        assert!(!nav.iter().any(|u| u.contains("out.test")));
        assert!(r.out_of_scope.contains(&"http://out.test/x".to_string()));
        // The page's own request to a tracker was refused by the policy, the script request allowed.
        assert!(r.out_of_scope.contains(&"http://tracker.test/p.gif".to_string()));
        assert!(
            policy
                .1
                .lock()
                .unwrap()
                .iter()
                .any(|u| u.contains("tracker.test"))
        );
        assert!(!r.truncated && !r.stopped);
    }

    #[tokio::test]
    async fn routes_in_the_fragment_are_pages_and_plain_anchors_are_not() {
        let engine = MockEngine::new([
            (
                "http://a.test/".to_string(),
                page(&[
                    "http://a.test/#/about",
                    "http://a.test/#!/shop",
                    "http://a.test/#top",
                ]),
            ),
            (
                "http://a.test/#/about".to_string(),
                page(&["http://a.test/#/team"]),
            ),
            ("http://a.test/#!/shop".to_string(), page(&[])),
            ("http://a.test/#/team".to_string(), page(&[])),
        ]);
        let pool = Pool::new(engine.clone(), 2);
        let g = gate(&["a.test"]);
        let r = crawl(&pool, &g, &opts("http://a.test/"), &Stop::new())
            .await
            .unwrap();
        let mut urls: Vec<_> = r.pages.iter().map(|p| p.url.as_str()).collect();
        urls.sort();
        assert_eq!(
            urls,
            [
                "http://a.test/",
                "http://a.test/#!/shop",
                "http://a.test/#/about",
                "http://a.test/#/team"
            ]
        );
        let team = r.pages.iter().find(|p| p.url.ends_with("#/team")).unwrap();
        assert_eq!(team.found_on.as_deref(), Some("http://a.test/#/about"));
        assert_eq!(team.depth, 2);
        // The anchor on the same page was not loaded again, and a start URL may carry a route too.
        assert!(!engine.navigations().iter().any(|u| u.ends_with("#top")));
        let r = crawl(&pool, &g, &opts("http://a.test/#/team"), &Stop::new())
            .await
            .unwrap();
        assert_eq!(r.pages[0].url, "http://a.test/#/team");
    }

    #[tokio::test]
    async fn every_request_the_browser_made_is_reported_and_the_page_gets_its_status_and_size() {
        let seen = |url: &str, resource: &str, status: u16, bytes: u64| Observed {
            method: "GET".into(),
            url: url.into(),
            resource: resource.into(),
            status: Some(status),
            mime: "text/html".into(),
            response_headers: vec![("Content-Type".into(), "text/html; charset=utf-8".into())],
            bytes,
            ..Observed::default()
        };
        let mut home = page(&[]);
        home.exchanges = vec![
            seen("http://a.test/app.js", "Script", 200, 90),
            seen("http://a.test/", "Document", 200, 1234),
        ];
        let engine = MockEngine::new([("http://a.test/".to_string(), home)]);
        let pool = Pool::new(engine, 1);
        let g = gate(&["a.test"]);
        let told = Mutex::new(Vec::new());
        let r = crawl_recorded(
            &pool,
            &g,
            Arc::new(GatePolicy::new(g.clone())),
            &opts("http://a.test/"),
            &Stop::new(),
            &|_| {},
            &|o| told.lock().unwrap().push(o.url.clone()),
        )
        .await
        .unwrap();
        assert_eq!(*told.lock().unwrap(), ["http://a.test/app.js", "http://a.test/"]);
        let p = &r.pages[0];
        assert_eq!((p.status, p.bytes), (Some(200), 1234));
        assert_eq!(p.content_type.as_deref(), Some("text/html; charset=utf-8"));
    }

    #[tokio::test]
    async fn the_pages_a_capped_crawl_reaches_do_not_depend_on_which_load_finishes_first() {
        // The start page links /slow then /fast. /slow answers last, so a queue filled in finishing order would
        // take /fast's children first; started order must win. With one page left to start, that shows.
        let mut slow = page(&["http://a.test/from-slow"]);
        slow.delay_ms = 150;
        let site = vec![
            (
                "http://a.test/".to_string(),
                page(&["http://a.test/slow", "http://a.test/fast"]),
            ),
            ("http://a.test/slow".to_string(), slow),
            (
                "http://a.test/fast".to_string(),
                page(&["http://a.test/from-fast"]),
            ),
            ("http://a.test/from-slow".to_string(), page(&[])),
            ("http://a.test/from-fast".to_string(), page(&[])),
        ];
        let engine = MockEngine::new(site);
        let pool = Pool::new(engine.clone(), 2);
        let g = gate(&["a.test"]);
        let mut o = opts("http://a.test/");
        o.max_pages = 4;
        o.concurrency = 2;
        let r = crawl(&pool, &g, &o, &Stop::new()).await.unwrap();
        let urls: Vec<_> = r.pages.iter().map(|p| p.url.as_str()).collect();
        assert_eq!(
            urls,
            [
                "http://a.test/",
                "http://a.test/slow",
                "http://a.test/fast",
                "http://a.test/from-slow"
            ]
        );
    }

    #[tokio::test]
    async fn limits_depth_pages_and_concurrency() {
        let mut site = Vec::new();
        for i in 0..10 {
            site.push((
                format!("http://a.test/p{i}"),
                page(&[&format!("http://a.test/p{}", i + 1)]),
            ));
        }
        let engine = MockEngine::new(site);
        let pool = Pool::new(engine.clone(), 2);
        let g = gate(&["a.test"]);

        let mut o = opts("http://a.test/p0");
        o.max_depth = 2;
        let r = crawl(&pool, &g, &o, &Stop::new()).await.unwrap();
        assert_eq!(r.pages.len(), 3);

        let mut o = opts("http://a.test/p0");
        o.max_pages = 4;
        let r = crawl(&pool, &g, &o, &Stop::new()).await.unwrap();
        assert_eq!(r.pages.len(), 4);
        assert!(r.truncated);

        // A cycle ends.
        let engine = MockEngine::new([
            ("http://a.test/a".to_string(), page(&["http://a.test/b"])),
            ("http://a.test/b".to_string(), page(&["http://a.test/a"])),
        ]);
        let pool = Pool::new(engine.clone(), 1);
        let r = crawl(&pool, &g, &opts("http://a.test/a"), &Stop::new())
            .await
            .unwrap();
        assert_eq!(r.pages.len(), 2);
        assert!(engine.max_open_pages() <= 1);
    }

    #[tokio::test]
    async fn same_state_under_two_urls_is_expanded_once() {
        let shared = page(&["http://a.test/x", "http://a.test/y"]);
        let engine = MockEngine::new([
            (
                "http://a.test/".to_string(),
                page(&["http://a.test/s1", "http://a.test/s2"]),
            ),
            ("http://a.test/s1".to_string(), shared.clone()),
            ("http://a.test/s2".to_string(), shared),
            ("http://a.test/x".to_string(), page(&[])),
            ("http://a.test/y".to_string(), page(&[])),
        ]);
        let pool = Pool::new(engine, 1);
        let g = gate(&["a.test"]);
        let r = crawl(&pool, &g, &opts("http://a.test/"), &Stop::new())
            .await
            .unwrap();
        // /, s1, s2, then x and y once (found on s1, the first to be expanded).
        assert_eq!(r.pages.len(), 5);
        assert!(
            r.pages
                .iter()
                .filter(|p| p.url.ends_with("/x"))
                .all(|p| p.found_on.as_deref() == Some("http://a.test/s1"))
        );
    }

    #[tokio::test]
    async fn forms_are_listed_and_only_get_forms_are_loaded_on_request() {
        let form = |method: &str, action: &str| FormSnapshot {
            action: action.into(),
            method: method.into(),
            enctype: String::new(),
            fields: vec![
                bosun_crawl::Field {
                    name: "q".into(),
                    value: "a b".into(),
                    kind: "text".into(),
                    submitted: true,
                },
                bosun_crawl::Field {
                    name: "go".into(),
                    value: "1".into(),
                    kind: "submit".into(),
                    submitted: false,
                },
            ],
        };
        let mut home = page(&[]);
        home.forms = vec![
            form("get", "http://a.test/search"),
            form("post", "http://a.test/save"),
        ];
        let engine = MockEngine::new([
            ("http://a.test/".to_string(), home),
            ("http://a.test/search?q=a+b".to_string(), page(&[])),
        ]);
        let g = gate(&["a.test"]);

        let pool = Pool::new(engine.clone(), 1);
        let r = crawl(&pool, &g, &opts("http://a.test/"), &Stop::new())
            .await
            .unwrap();
        assert_eq!(r.forms.len(), 2);
        assert_eq!(r.pages.len(), 1);

        let mut o = opts("http://a.test/");
        o.submit_get_forms = true;
        let r = crawl(&pool, &g, &o, &Stop::new()).await.unwrap();
        assert_eq!(r.pages.len(), 2);
        let nav = engine.navigations();
        assert!(nav.iter().any(|u| u.ends_with("/search?q=a+b")));
        assert!(!nav.iter().any(|u| u.contains("/save")));
    }

    #[tokio::test]
    async fn the_routes_a_hash_routed_apps_script_lists_are_loaded_even_when_no_link_names_them() {
        let mut home = page(&[]);
        home.exchanges = vec![Observed {
            method: "GET".into(),
            url: "http://a.test/main.js".into(),
            resource: "Script".into(),
            routes: vec!["login".into(), "wallet".into()],
            ..Observed::default()
        }];
        let engine = MockEngine::new([
            ("http://a.test/#/".to_string(), home),
            ("http://a.test/#/login".to_string(), page(&[])),
            ("http://a.test/#/wallet".to_string(), page(&[])),
        ]);
        let pool = Pool::new(engine.clone(), 1);
        let r = crawl(&pool, &gate(&["a.test"]), &opts("http://a.test/#/"), &Stop::new())
            .await
            .unwrap();
        let mut urls: Vec<&str> = r.pages.iter().map(|p| p.url.as_str()).collect();
        urls.sort_unstable();
        assert_eq!(
            urls,
            [
                "http://a.test/#/",
                "http://a.test/#/login",
                "http://a.test/#/wallet"
            ]
        );
    }

    #[tokio::test]
    async fn a_change_password_form_is_not_loaded_with_matching_passwords() {
        let password = |name: &str| bosun_crawl::Field {
            name: name.into(),
            value: String::new(),
            kind: "password".into(),
            submitted: true,
        };
        let mut home = page(&[]);
        home.forms = vec![FormSnapshot {
            action: "http://a.test/change".into(),
            method: "get".into(),
            enctype: String::new(),
            fields: vec![password("new"), password("conf")],
        }];
        let engine = MockEngine::new([("http://a.test/".to_string(), home)]);
        let pool = Pool::new(engine.clone(), 1);
        let mut o = opts("http://a.test/");
        o.submit_get_forms = true;
        crawl(&pool, &gate(&["a.test"]), &o, &Stop::new()).await.unwrap();
        let nav = engine.navigations();
        assert!(
            nav.iter()
                .any(|u| u.ends_with("/change?new=bosun-1&conf=bosun-2")),
            "{nav:?}"
        );
    }

    #[tokio::test]
    async fn an_address_a_script_names_is_reported_as_a_call_when_in_scope_and_never_requested() {
        let mut home = page(&[]);
        home.exchanges = vec![Observed {
            method: "GET".into(),
            url: "http://a.test/main.js".into(),
            resource: "Script".into(),
            urls: vec![
                "./redirect?to=https://x.test/".into(),
                "http://other.test/r?to=1".into(),
            ],
            ..Observed::default()
        }];
        let engine = MockEngine::new([("http://a.test/".to_string(), home)]);
        let pool = Pool::new(engine.clone(), 1);
        let r = crawl(&pool, &gate(&["a.test"]), &opts("http://a.test/"), &Stop::new())
            .await
            .unwrap();
        assert_eq!(r.calls.len(), 1, "{:?}", r.calls);
        assert_eq!(r.calls[0].method, "GET");
        assert_eq!(r.calls[0].url, "http://a.test/redirect?to=https://x.test/");
        assert_eq!(r.pages.len(), 1, "no page was loaded for it");
    }

    #[tokio::test]
    async fn a_script_handled_form_is_submitted_only_on_request_and_its_call_is_reported() {
        let mut home = page(&[]);
        home.submitted = vec![Observed {
            method: "POST".into(),
            url: "http://a.test/rest/user/login".into(),
            resource: "XHR".into(),
            request_headers: vec![("Content-Type".into(), "application/json".into())],
            post_data: Some(r#"{"email":"bosun@example.com","password":"Bosun-Test-1"}"#.into()),
            status: Some(401),
            ..Observed::default()
        }];
        let engine = MockEngine::new([("http://a.test/".to_string(), home)]);
        let g = gate(&["a.test"]);
        let pool = Pool::new(engine, 1);

        let r = crawl(&pool, &g, &opts("http://a.test/"), &Stop::new())
            .await
            .unwrap();
        assert!(r.calls.is_empty(), "nothing is sent unless asked for");

        let mut o = opts("http://a.test/");
        o.submit_forms = true;
        let r = crawl(&pool, &g, &o, &Stop::new()).await.unwrap();
        assert_eq!(r.calls.len(), 1);
        let c = &r.calls[0];
        assert_eq!(
            (c.method.as_str(), c.url.as_str()),
            ("POST", "http://a.test/rest/user/login")
        );
        assert_eq!(c.content_type.as_deref(), Some("application/json"));
        assert!(c.body.as_deref().unwrap().contains("bosun@example.com"));
    }

    #[tokio::test]
    async fn the_headers_given_are_handed_to_every_page_and_only_then() {
        let engine = MockEngine::new([("http://a.test/".to_string(), page(&[]))]);
        let g = gate(&["a.test"]);
        let pool = Pool::new(engine.clone(), 1);

        crawl(&pool, &g, &opts("http://a.test/"), &Stop::new())
            .await
            .unwrap();
        assert!(engine.headers().is_empty(), "nothing is set unless given");

        let mut o = opts("http://a.test/");
        o.headers = vec![("Cookie".into(), "JSESSIONID=abc".into())];
        crawl(&pool, &g, &o, &Stop::new()).await.unwrap();
        assert_eq!(
            engine.headers(),
            vec![("Cookie".to_string(), "JSESSIONID=abc".to_string())]
        );
    }

    #[test]
    fn a_fragment_with_a_path_in_it_is_a_route_and_a_bare_anchor_is_not() {
        assert_eq!(
            route("http://a.test/s#lesson/Intro.lesson").as_deref(),
            Some("#lesson/Intro.lesson")
        );
        assert_eq!(route("http://a.test/#/about").as_deref(), Some("#/about"));
        assert_eq!(route("http://a.test/#top"), None);
        assert_eq!(route("http://a.test/#top/"), None);
    }

    #[tokio::test]
    async fn a_loop_and_a_flood_of_one_shape_are_left_alone_and_counted() {
        let mut links: Vec<String> = (1..=45).map(|n| format!("http://a.test/p/{n}")).collect();
        links.push("http://a.test/cal/next/cal/next/cal/next".into());
        links.push("http://a.test/other".into());
        let refs: Vec<&str> = links.iter().map(String::as_str).collect();
        let mut site: Vec<(String, _)> = vec![("http://a.test/".to_string(), page(&refs))];
        for l in &links {
            site.push((l.clone(), page(&[])));
        }
        let engine = MockEngine::new(site);
        let g = gate(&["a.test"]);
        let pool = Pool::new(engine.clone(), 2);
        let r = crawl(&pool, &g, &opts("http://a.test/"), &Stop::new())
            .await
            .unwrap();
        let nav = engine.navigations();
        let products = nav.iter().filter(|u| u.contains("/p/")).count();
        assert_eq!(products, bosun_crawl::shape::MAX_PER_SHAPE as usize, "{nav:?}");
        assert!(
            nav.iter().any(|u| u.ends_with("/other")),
            "another shape is still visited"
        );
        assert!(!nav.iter().any(|u| u.contains("/cal/next/cal")));
        assert_eq!((r.skipped_loops, r.skipped_same_shape), (1, 15));
    }

    #[tokio::test]
    async fn a_link_matching_an_exclusion_is_never_followed() {
        let engine = MockEngine::new([
            (
                "http://a.test/".to_string(),
                page(&[
                    "http://a.test/logout",
                    "http://a.test/x?next=/logout",
                    "http://a.test/ok",
                ]),
            ),
            ("http://a.test/ok".to_string(), page(&[])),
            ("http://a.test/logout".to_string(), page(&[])),
            ("http://a.test/x?next=/logout".to_string(), page(&[])),
        ]);
        let g = gate(&["a.test"]);
        let pool = Pool::new(engine.clone(), 1);
        let mut o = opts("http://a.test/");
        o.exclude = vec!["logout".into()];
        crawl(&pool, &g, &o, &Stop::new()).await.unwrap();
        let nav = engine.navigations();
        assert!(nav.iter().any(|u| u.ends_with("/ok")));
        assert!(!nav.iter().any(|u| u.ends_with("/logout")), "{nav:?}");
    }

    #[tokio::test]
    async fn a_link_that_redirects_keeps_its_parameters_for_the_scan() {
        let mut out = page(&[]);
        out.redirect_to = Some("http://a.test/landed".into());
        let mut plain = page(&[]);
        plain.redirect_to = Some("http://a.test/landed".into());
        let engine = MockEngine::new([
            (
                "http://a.test/".to_string(),
                page(&["http://a.test/go?to=landed", "http://a.test/old"]),
            ),
            ("http://a.test/go?to=landed".to_string(), out),
            ("http://a.test/old".to_string(), plain),
            ("http://a.test/landed".to_string(), page(&[])),
        ]);
        let pool = Pool::new(engine, 1);
        let g = gate(&["a.test"]);
        let r = crawl(&pool, &g, &opts("http://a.test/"), &Stop::new())
            .await
            .unwrap();
        // The page is listed where it ended; the address with the parameter is kept as a request to test. A redirect
        // without a parameter leaves nothing to test.
        let calls: Vec<(&str, &str)> = r
            .calls
            .iter()
            .map(|c| (c.method.as_str(), c.url.as_str()))
            .collect();
        assert_eq!(calls, [("GET", "http://a.test/go?to=landed")]);
    }

    #[tokio::test]
    async fn redirect_out_of_scope_is_refused_and_reported_as_error() {
        let mut r1 = page(&[]);
        r1.redirect_to = Some("http://out.test/landing".into());
        let engine = MockEngine::new([
            ("http://a.test/".to_string(), page(&["http://a.test/r"])),
            ("http://a.test/r".to_string(), r1),
            (
                "http://out.test/landing".to_string(),
                page(&["http://out.test/more"]),
            ),
        ]);
        let pool = Pool::new(engine.clone(), 1);
        let g = gate(&["a.test"]);
        let r = crawl(&pool, &g, &opts("http://a.test/"), &Stop::new())
            .await
            .unwrap();
        let bad = r.pages.iter().find(|p| p.url.ends_with("/r")).unwrap();
        assert!(bad.error.as_deref().unwrap().contains("out of scope"));
        assert!(!r.pages.iter().any(|p| p.url.contains("out.test")));
    }

    #[tokio::test]
    async fn stop_and_kill_switch_end_the_crawl() {
        let engine = MockEngine::new([("http://a.test/".to_string(), page(&[]))]);
        let pool = Pool::new(engine.clone(), 1);
        let g = gate(&["a.test"]);
        let stop = Stop::new();
        stop.stop();
        let r = crawl(&pool, &g, &opts("http://a.test/"), &stop).await.unwrap();
        assert!(r.stopped && r.pages.is_empty());

        g.set_stopped(true);
        let r = crawl(&pool, &g, &opts("http://a.test/"), &Stop::new())
            .await
            .unwrap();
        assert!(r.stopped && r.pages.is_empty());
        assert!(engine.navigations().is_empty());
    }

    #[tokio::test]
    async fn out_of_scope_start_is_never_loaded() {
        let engine = MockEngine::new([("http://out.test/".to_string(), page(&[]))]);
        let pool = Pool::new(engine.clone(), 1);
        let r = crawl(&pool, &gate(&["a.test"]), &opts("http://out.test/"), &Stop::new())
            .await
            .unwrap();
        assert!(r.pages.is_empty());
        assert_eq!(r.out_of_scope.len(), 1);
        assert_eq!(engine.launches(), 0);
    }

    #[test]
    fn bad_options() {
        let mut o = Options::default();
        assert!(o.validate().is_err());
        o.start = vec!["ftp://x/".into()];
        assert!(o.validate().is_err());
        o.start = vec!["http://x/".into()];
        assert!(o.validate().is_ok());
        o.concurrency = 9;
        assert!(o.validate().is_err());
    }
}
