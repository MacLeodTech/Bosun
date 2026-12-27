//! Access control in a scan (WP-97): which of the signed-in scan's requests the other identities were never shown,
//! and what happens when they send them anyway.

use std::collections::{HashMap, HashSet};

use axum::http::StatusCode;
use axum::response::Response;
use bosun_active::{BROKEN_ACCESS, Confidence, Finding, MISSING_AUTH, Options, Severity, Sink};
use bosun_auth::{ANONYMOUS, Identity, Probe, Verdict};
use bosun_crawl::Report;
use bosun_model::Target;
use rand::RngExt;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::AppState;
use crate::scan::{AccessSummary, ScanStartBody, ScanTarget};
use crate::security::reject;

/// The requests to replay, worked out when the scan starts (the crawls live only as long as this run of the server).
#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema)]
pub struct Candidates {
    /// The scan's login made these and the visitor's crawl never got them answered.
    pub no_login: Vec<ScanTarget>,
    /// Of those, the ones the second account was not shown either.
    pub other_user: Vec<ScanTarget>,
    /// What was left out, in words.
    pub skipped: Vec<String>,
    /// A page only the second account was shown: asked for before and after, it says whether its session held.
    pub other_canary: Option<ScanTarget>,
}

/// What an identity's crawl was shown.
#[derive(Debug, Default)]
pub(crate) struct Shown {
    /// Requests by [`key`].
    keys: HashSet<String>,
    /// Script requests by method, path and parameter names: a browser crawl keeps one of each such.
    by_name: HashSet<String>,
}

impl Shown {
    fn has(&self, t: &ScanTarget) -> bool {
        self.keys.contains(&key(t)) || self.by_name.contains(&names_key(t))
    }
}

/// `name=value` pairs in a stable order, without the values of anti-forgery tokens: they differ per session.
fn pairs(raw: &str) -> String {
    let mut out: Vec<String> = raw
        .split('&')
        .filter(|p| !p.is_empty())
        .map(|p| match p.split_once('=') {
            Some((n, v)) if bosun_active::is_token_name(n) || is_session(n, v) => format!("{n}="),
            _ => p.to_string(),
        })
        .collect();
    out.sort();
    out.join("&")
}

fn method(t: &ScanTarget) -> String {
    t.method.as_deref().unwrap_or("GET").to_ascii_uppercase()
}

/// A parameter that carries a session: a name sessions go by, with a value long enough to be one.
fn is_session(name: &str, value: &str) -> bool {
    let n = name.to_ascii_lowercase();
    value.len() >= 16
        && (n.starts_with("aspsessionid")
            || [
                "sid",
                "sessionid",
                "session_id",
                "session",
                "sess",
                "phpsessid",
                "jsessionid",
                "cfid",
                "cftoken",
                "auth",
                "auth_token",
                "authtoken",
                "token",
                "access_token",
                "api_key",
                "apikey",
            ]
            .contains(&n.as_str()))
}

/// The address without its fragment and without a `;jsessionid=` in its path, split at the query.
fn address(url: &str) -> (String, String) {
    let a = url.split('#').next().unwrap_or("");
    let (path, query) = a.split_once('?').unwrap_or((a, ""));
    let path = path.split_once(";jsessionid=").map_or(path, |(before, _)| before);
    (path.to_string(), query.to_string())
}

/// An address that carries its sender's session: replaying it would send one account's session as another.
fn carries_a_session(url: &str) -> bool {
    let a = url.split('#').next().unwrap_or("").to_ascii_lowercase();
    a.contains(";jsessionid=")
        || address(url)
            .1
            .split('&')
            .filter_map(|p| p.split_once('='))
            .any(|(n, v)| is_session(n, v))
}

fn names_key(t: &ScanTarget) -> String {
    let (path, query) = address(&t.url);
    let mut names: Vec<&str> = query.split('&').filter_map(|p| p.split('=').next()).collect();
    names.sort_unstable();
    format!("{} {path}?{}", method(t), names.join("&"))
}

/// What makes two requests the same one, whoever sent them.
fn key(t: &ScanTarget) -> String {
    let (path, query) = address(&t.url);
    let body = t.body.as_deref().map(pairs).unwrap_or_default();
    format!("{} {path}?{} {body}", method(t), pairs(&query))
}

/// A link that ends the session of whoever follows it.
fn ends_a_session(url: &str) -> bool {
    let u = url.to_ascii_lowercase();
    [
        "logout", "log-out", "log_out", "logoff", "signout", "sign-out", "sign_out",
    ]
    .iter()
    .any(|w| u.contains(w))
}

/// Which of `a`'s requests to replay: those not in `visitor`, and of those the ones not in `b`. `GET` and `HEAD`
/// only; `POST`, `PUT` and `PATCH` too on a test system; `DELETE` and anything else never.
pub(crate) fn candidates(
    a: &[ScanTarget],
    visitor: &Shown,
    b: Option<&Shown>,
    test_system: bool,
) -> Candidates {
    let mut out = Candidates::default();
    let mut done = HashSet::new();
    let (mut over, mut sessions) = (0, 0);
    for t in a {
        let safe = match method(t).as_str() {
            "GET" | "HEAD" => true,
            "POST" | "PUT" | "PATCH" => test_system,
            _ => false,
        };
        let path = t.url.split(['?', '#']).next().unwrap_or("");
        let k = key(t);
        if !safe
            || crate::targets::is_static_file(path)
            || ends_a_session(&t.url)
            || visitor.has(t)
            || !done.insert(k)
        {
            continue;
        }
        if carries_a_session(&t.url) {
            sessions += 1;
            continue;
        }
        if out.no_login.len() == bosun_auth::MAX_PROBES {
            over += 1;
            continue;
        }
        if b.is_some_and(|b| !b.has(t)) {
            out.other_user.push(t.clone());
        }
        out.no_login.push(t.clone());
    }
    if sessions > 0 {
        out.skipped.push(format!(
            "{sessions} request(s) carry a session in their address and were not replayed"
        ));
    }
    if over > 0 {
        out.skipped.push(format!(
            "{over} request(s) beyond the first {} were not tested for access control",
            bosun_auth::MAX_PROBES
        ));
    }
    out
}

/// The crawls of the other identities, checked and loaded before the scan's own targets are built.
pub(crate) struct Prepared {
    visitor: Report,
    other: Option<Report>,
    post_forms: bool,
    test_system: bool,
}

/// Checks `b.access` and loads its crawls. `None` for a scan that did not ask for access checks.
pub(crate) fn prepare(st: &AppState, b: &ScanStartBody) -> Result<Option<Prepared>, Response> {
    let bad = |m: &str| reject(StatusCode::BAD_REQUEST, m);
    let Some(a) = &b.access else { return Ok(None) };
    if b.from_crawl.is_none() {
        return Err(bad("access checks compare crawls: give from_crawl"));
    }
    if b.headers.is_empty() && b.session.is_none() && b.session_macro.is_none() {
        return Err(bad(
            "access checks need this scan's credentials: give headers, session or session_macro",
        ));
    }
    let second = !a.other_headers.is_empty() || a.other_session.is_some() || a.other_session_macro.is_some();
    if a.other_crawl.is_some() != second {
        return Err(bad(
            "a second account is its crawl (other_crawl) and its other_headers or other_session",
        ));
    }
    if a.other_headers
        .iter()
        .any(|h| !h.contains(':') || h.contains(['\r', '\n']))
    {
        return Err(bad("a header is `Name: value`"));
    }
    let report = |id| crate::crawl::finished_report(st, id).map(|(_, r, _)| r);
    Ok(Some(Prepared {
        visitor: report(a.visitor_crawl)?,
        other: a.other_crawl.map(report).transpose()?,
        post_forms: b.post_forms || b.test_system,
        test_system: b.test_system,
    }))
}

/// The answers that say a page was not for whoever asked. Anything else (a failure, a throttled or broken answer)
/// says nothing, and is not taken as "not shown".
fn refused(status: Option<u16>) -> bool {
    status.is_some_and(|s| (300..400).contains(&s) || matches!(s, 401 | 403 | 404))
}

/// What an identity was shown: every page, form and script request of its crawl and every link it left unfetched,
/// without the addresses that refused it. Each is kept: the targets of a scan are one per parameter set, so two
/// crawls can keep different values of the same pages.
fn reached(report: &Report, post_forms: bool) -> Shown {
    let of = |r: Report| crate::targets::from_crawl(&r, post_forms);
    let get = |url: &str| crate::targets::from_request("GET", url, &[], None, &[]);
    let mut all = Vec::new();
    let mut no = HashSet::new();
    for p in &report.pages {
        let t = crate::targets::from_request(&p.method, &p.url, &[], None, &[]);
        if refused(p.status) {
            no.insert(key(&t));
        } else {
            all.push(t);
            all.extend(of(Report {
                pages: vec![p.clone()],
                ..Report::default()
            }));
        }
    }
    for f in &report.forms {
        all.extend(of(Report {
            forms: vec![f.clone()],
            ..Report::default()
        }));
    }
    let mut by_name = HashSet::new();
    for c in &report.calls {
        let one = of(Report {
            calls: vec![c.clone()],
            ..Report::default()
        });
        by_name.extend(one.iter().map(names_key));
        all.extend(one);
    }
    all.extend(report.unfetched.iter().map(|u| get(u)));
    let mut keys: HashSet<String> = all.iter().map(key).collect();
    keys.retain(|k| !no.contains(k));
    Shown { keys, by_name }
}

/// Why what a crawl did not reach cannot be taken as not shown to it.
fn cut_short(r: &Report) -> Option<&'static str> {
    if r.truncated {
        Some("stopped at its page limit")
    } else if r.stopped {
        Some("was stopped")
    } else {
        None
    }
}

impl Prepared {
    pub(crate) fn plan(self, targets: &[ScanTarget]) -> Candidates {
        if let Some(why) = cut_short(&self.visitor) {
            return Candidates {
                skipped: vec![format!(
                    "no access checks: the visitor's crawl {why}, so pages anyone can see would be reported"
                )],
                ..Candidates::default()
            };
        }
        let visitor = reached(&self.visitor, self.post_forms);
        let mut warning = None;
        let mut canary = None;
        let other = self.other.as_ref().and_then(|r| {
            if let Some(why) = cut_short(r) {
                warning = Some(format!("the second account's crawl {why}: it was not compared"));
                return None;
            }
            // A page it was answered and a visitor was not: proof that its session works.
            canary = r
                .pages
                .iter()
                .filter(|p| p.method == "GET" && p.status.is_some_and(|s| (200..300).contains(&s)))
                .map(|p| crate::targets::from_request("GET", &p.url, &[], None, &[]))
                .find(|t| !visitor.has(t) && !ends_a_session(&t.url) && !carries_a_session(&t.url));
            if canary.is_none() {
                warning = Some(
                    "the second account was shown nothing a visitor is not (did its session work?): it was not compared"
                        .into(),
                );
                return None;
            }
            Some(reached(r, self.post_forms))
        });
        let mut c = candidates(targets, &visitor, other.as_ref(), self.test_system);
        c.other_canary = canary;
        c.skipped.extend(warning);
        c
    }
}

/// The accounts a replay is sent as.
pub(crate) struct Accounts {
    /// The scan's own credentials.
    pub own: Vec<(String, String)>,
    pub other: Option<Vec<(String, String)>>,
    pub marker: Option<String>,
}

const OWN: &str = "the scan's account";
const OTHER: &str = "the second account";

/// The request as it goes to the gate, with nothing of any account's in it.
fn request(t: &ScanTarget, accounts: &Accounts) -> Option<(Target, Vec<u8>)> {
    let mut plain = t.to_target().ok()?;
    let theirs = accounts.own.iter().chain(accounts.other.iter().flatten());
    let names: HashSet<String> = theirs.map(|(k, _)| k.to_ascii_lowercase()).collect();
    plain.headers.retain(|(k, _)| {
        let k = k.to_ascii_lowercase();
        // Conditional and compressed requests would answer 304 or bytes that cannot be compared.
        !names.contains(&k)
            && !matches!(
                k.as_str(),
                "cookie" | "authorization" | "accept-encoding" | "if-none-match" | "if-modified-since"
            )
    });
    let req = bosun_active::Req::from_target(&plain, &[]).ok()?;
    Some((
        Target::new(req.scheme, req.host.clone(), req.port),
        req.bytes(None),
    ))
}

/// `url` asking for something that is not there, each way it can: its parameter values replaced, and its last path
/// segment. A page is generic only when it answers the same for all of them: one that ignores a parameter does not.
fn made_up_all(url: &str) -> Vec<String> {
    let n: u32 = rand::rng().random_range(100_000_000..999_999_999);
    let swap = |old: &str| {
        if !old.is_empty() && old.bytes().all(|b| b.is_ascii_digit()) {
            n.to_string()
        } else {
            format!("bosun{n}")
        }
    };
    let address = url.split('#').next().unwrap_or("");
    let (path, query) = address
        .split_once('?')
        .map_or((address, None), |(p, q)| (p, Some(q)));
    let slash = if path.ends_with('/') { "/" } else { "" };
    let other_path = match path.trim_end_matches('/').rsplit_once('/') {
        Some((head, last)) if !head.ends_with('/') => format!("{head}/{}{slash}", swap(last)),
        _ => format!("{}/bosun{n}", path.trim_end_matches('/')),
    };
    let Some(query) = query else {
        return vec![other_path];
    };
    let values: Vec<String> = query
        .split('&')
        .map(|p| match p.split_once('=') {
            Some((k, v)) if !bosun_active::is_token_name(k) => format!("{k}={}", swap(v)),
            _ => p.to_string(),
        })
        .collect();
    vec![
        format!("{path}?{}", values.join("&")),
        format!("{other_path}?{query}"),
    ]
}

fn body_of(raw: &[u8]) -> &[u8] {
    raw.windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map_or(&[][..], |p| &raw[p + 4..])
}

/// A page that asks for a password is a way in, or what a lost session is shown: not something behind a login.
fn asks_for_a_password(body: &[u8]) -> bool {
    let b = String::from_utf8_lossy(body).to_ascii_lowercase();
    ["type=\"password\"", "type='password'", "type=password"]
        .iter()
        .any(|w| b.contains(w))
}

fn finding(check: &str, t: &ScanTarget, confidence: Confidence, flow: i64, own_flow: i64) -> Finding {
    let (title, who, cwe, remediation) = if check == MISSING_AUTH {
        (
            "Reachable without logging in",
            "a request with no credentials",
            306,
            "Require a signed-in session on the server for this address, not only in the pages that link to it.",
        )
    } else {
        (
            "Reachable by another user",
            "the second account",
            639,
            "Check on the server that the signed-in user may see or change this particular object.",
        )
    };
    Finding {
        check: check.into(),
        title: title.into(),
        severity: Severity::High,
        confidence,
        url: t.url.clone(),
        point: "access".into(),
        payload: who.into(),
        detail: format!(
            "The scan's account was given this (flow #{own_flow}) and {who} got the same answer (flow #{flow}), though it was never shown a link to it."
        ),
        remediation: remediation.into(),
        cwe: vec![cwe],
        flow_id: flow,
    }
}

/// Sends one request as `headers` and says whether it was answered 2xx, with its body.
async fn answer(
    st: &AppState,
    t: &ScanTarget,
    accounts: &Accounts,
    headers: &[(String, String)],
    send: &bosun_http::SendOptions,
    sink: &dyn Sink,
) -> Option<(bool, Vec<u8>)> {
    let (target, bytes) = request(t, accounts)?;
    let ex = st
        .inner
        .repeater
        .send(&target, &bosun_auth::with_identity(&bytes, headers), send)
        .await
        .ok()?;
    sink.exchange(&ex);
    let ok = ex.status.is_some_and(|s| (200..300).contains(&s));
    Some((ok, body_of(&ex.response).to_vec()))
}

/// Replays `plan` and reports what another identity was answered like the scan's own. Every exchange goes to
/// `sink` as it happens.
pub(crate) async fn check(
    st: &AppState,
    plan: &Candidates,
    accounts: &Accounts,
    opts: &Options,
    ctl: &bosun_active::Control,
    sink: &dyn Sink,
) -> (Vec<Finding>, AccessSummary) {
    let wanted = |id: &str| opts.checks.is_empty() || opts.checks.iter().any(|c| c == id);
    let (missing, broken) = (wanted(MISSING_AUTH), wanted(BROKEN_ACCESS));
    let mut out = Vec::new();
    let mut summary = AccessSummary {
        warnings: plan.skipped.clone(),
        ..AccessSummary::default()
    };
    if !missing && !broken {
        return (out, summary);
    }
    let second: HashSet<String> = plan.other_user.iter().map(key).collect();
    let options = bosun_auth::Options {
        verify_tls: opts.verify_tls,
        ..bosun_auth::Options::default()
    };
    let same = options.similarity_percent;
    let engine = &st.inner.repeater;
    let send = bosun_http::SendOptions {
        source: bosun_model::FlowSource::Scanner,
        update_content_length: true,
        verify_tls: opts.verify_tls,
        pace: opts.pace.clone(),
        ..bosun_http::SendOptions::default()
    };
    let limit = if opts.max_requests == 0 {
        u64::MAX
    } else {
        opts.max_requests
    };
    let marker = accounts.marker.as_deref().filter(|m| !m.is_empty());
    let holds = |b: &[u8]| marker.is_some_and(|m| String::from_utf8_lossy(b).contains(m));
    let canary = plan
        .other_canary
        .as_ref()
        .filter(|_| broken && !second.is_empty());
    let mut other_held = true;
    if let (Some(c), Some(headers)) = (canary, &accounts.other)
        && summary.requests < limit
    {
        summary.requests += 1;
        other_held = answer(st, c, accounts, headers, &send, sink)
            .await
            .is_some_and(|(ok, _)| ok);
    }
    // The first request the scan's account was answered, to ask again at the end.
    let mut own_canary: Option<&ScanTarget> = None;
    let mut unbuilt = 0;
    let mut cut = None;
    for t in &plan.no_login {
        while ctl.is_paused() && !ctl.is_stopped() {
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        if ctl.is_stopped() {
            cut = Some("they were stopped");
            break;
        }
        let as_other = broken && accounts.other.is_some() && second.contains(&key(t));
        if !missing && !as_other {
            continue;
        }
        // A replay is up to three requests: the scan's account, the second and nobody.
        if summary.requests.saturating_add(3) > limit {
            cut = Some("they reached the request limit");
            break;
        }
        let Some((target, bytes)) = request(t, accounts) else {
            unbuilt += 1;
            continue;
        };
        let mut identities = vec![Identity {
            name: OWN.into(),
            headers: accounts.own.clone(),
        }];
        if as_other {
            identities.extend(accounts.other.as_ref().map(|h| Identity {
                name: OTHER.into(),
                headers: h.clone(),
            }));
        }
        let probe = Probe {
            label: t.url.clone(),
            owner: OWN.into(),
            allowed: vec![],
            target,
            request: bytes,
        };
        tokio::time::sleep(std::time::Duration::from_millis(opts.delay_ms)).await;
        // Each identity's flow and body.
        let mut seen: HashMap<String, (i64, Vec<u8>)> = HashMap::new();
        let mut sent = 0;
        let rows = bosun_auth::run_observed(
            engine,
            &identities,
            &[probe],
            &options,
            opts.pace.as_ref(),
            &mut |who, ex| {
                sent += 1;
                seen.insert(
                    who.to_string(),
                    (sink.exchange(ex), body_of(&ex.response).to_vec()),
                );
            },
        )
        .await;
        summary.requests += sent;
        let Some(row) = rows.ok().and_then(|r| r.into_iter().next()) else {
            continue;
        };
        summary.without_login += usize::from(missing);
        summary.as_second_account += usize::from(as_other);
        let Some((own_flow, own)) = seen.get(OWN).map(|(f, b)| (*f, b.clone())) else {
            continue;
        };
        if row.skipped.is_some() {
            continue;
        }
        own_canary.get_or_insert(t);
        if asks_for_a_password(&own) {
            continue;
        }
        let alike = |name: &str| {
            row.cells
                .iter()
                .any(|c| c.identity == name && c.verdict == Verdict::Same)
        };
        // Open to anyone is the graver of the two, and says both.
        let (check, who) = if missing && alike(ANONYMOUS) {
            (MISSING_AUTH, ANONYMOUS)
        } else if as_other && alike(OTHER) {
            (BROKEN_ACCESS, OTHER)
        } else {
            continue;
        };
        let Some((flow, theirs)) = seen.get(who).map(|(f, b)| (*f, b.clone())) else {
            continue;
        };
        // A page that answers the same for something made up is generic: nothing of anyone's is in it. One that
        // hands over the owner's own text is not, whatever else it answers.
        if !holds(&theirs) {
            let headers = identities
                .iter()
                .find(|i| i.name == who)
                .map_or(&[][..], |i| &i.headers[..]);
            let mut generic = true;
            for url in made_up_all(&t.url) {
                let other_thing = ScanTarget { url, ..t.clone() };
                if summary.requests >= limit {
                    generic = false;
                    break;
                }
                summary.requests += 1;
                generic &= answer(st, &other_thing, accounts, headers, &send, sink)
                    .await
                    .is_some_and(|(ok, body)| ok && bosun_auth::similarity(&own, &body) >= same);
                if !generic {
                    break;
                }
            }
            if generic {
                summary.generic += 1;
                continue;
            }
        }
        let confidence = if holds(&theirs) {
            Confidence::Firm
        } else {
            Confidence::Tentative
        };
        if opts.min_confidence.is_some_and(|min| confidence < min)
            || (opts.max_per_check > 0
                && out.iter().filter(|f: &&Finding| f.check == check).count() >= opts.max_per_check)
        {
            continue;
        }
        let f = finding(check, t, confidence, flow, own_flow);
        sink.finding(&f);
        out.push(f);
    }
    if let (Some(c), Some(headers)) = (canary, &accounts.other)
        && summary.requests < limit
    {
        summary.requests += 1;
        other_held &= answer(st, c, accounts, headers, &send, sink)
            .await
            .is_some_and(|(ok, _)| ok);
    }
    if !other_held {
        summary.warnings.push(
            "the second account's session did not hold (a page it was shown now refuses it): what it was refused proves nothing"
                .into(),
        );
    }
    let own_held = match own_canary {
        Some(c) if summary.requests < limit => {
            summary.requests += 1;
            answer(st, c, accounts, &accounts.own, &send, sink)
                .await
                .is_some_and(|(ok, _)| ok)
        }
        Some(_) => true,
        None => summary.without_login + summary.as_second_account == 0,
    };
    if !own_held {
        summary.warnings.push(
            "the scan's account is not answered on private requests (has its session ended?): access was not fully tested"
                .into(),
        );
    }
    if let Some(why) = cut {
        summary
            .warnings
            .push(format!("not every request was tested for access: {why}"));
    }
    if unbuilt > 0 {
        summary.warnings.push(format!(
            "{unbuilt} request(s) could not be built again and were not tested"
        ));
    }
    (out, summary)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn t(method: &str, url: &str) -> ScanTarget {
        crate::targets::from_request(method, url, &[], None, &[])
    }

    fn shown(targets: &[ScanTarget]) -> Shown {
        Shown {
            keys: targets.iter().map(key).collect(),
            ..Shown::default()
        }
    }

    fn report(pages: &[(&str, Option<u16>)]) -> Report {
        Report {
            pages: pages
                .iter()
                .map(|(url, status)| bosun_crawl::Page {
                    url: (*url).into(),
                    method: "GET".into(),
                    status: *status,
                    content_type: Some("text/html".into()),
                    title: None,
                    error: None,
                    location: None,
                    depth: 0,
                    found_on: None,
                    bytes: 0,
                })
                .collect(),
            ..Report::default()
        }
    }

    /// Review C1: two values of one parameter are two pages; both crawls saw both.
    #[test]
    fn every_value_a_crawl_saw_counts_as_shown() {
        let v = reached(
            &report(&[
                ("http://h/item?id=1", Some(200)),
                ("http://h/item?id=5", Some(200)),
            ]),
            false,
        );
        let a = [
            t("GET", "http://h/item?id=5"),
            t("GET", "http://h/item?id=1"),
            t("GET", "http://h/item?id=9"),
        ];
        assert_eq!(
            urls(&candidates(&a, &v, None, false).no_login),
            ["http://h/item?id=9"]
        );
    }

    /// Review I1: only a refusal says a page was not shown. A failure or a link left unfetched says nothing.
    #[test]
    fn only_a_refusal_means_a_page_was_not_shown() {
        let mut r = report(&[
            ("http://h/slow", None),
            ("http://h/busy", Some(429)),
            ("http://h/broken", Some(500)),
            ("http://h/login-first", Some(302)),
            ("http://h/forbidden", Some(403)),
        ]);
        r.unfetched = vec!["http://h/deep".into()];
        let v = reached(&r, false);
        let a: Vec<ScanTarget> = ["slow", "busy", "broken", "login-first", "forbidden", "deep"]
            .iter()
            .map(|p| t("GET", &format!("http://h/{p}")))
            .collect();
        assert_eq!(
            urls(&candidates(&a, &v, None, false).no_login),
            ["http://h/login-first", "http://h/forbidden"]
        );
    }

    /// Review I4: a session in the address must not make every page look private, nor be replayed as someone else.
    #[test]
    fn a_session_in_the_address_is_ignored_and_never_replayed() {
        let v = shown(&[t("GET", "http://h/a?sid=vvvvvvvvvvvvvvvvvvvv")]);
        let a = [
            t("GET", "http://h/a?sid=aaaaaaaaaaaaaaaaaaaa"),
            t("GET", "http://h/b?PHPSESSID=aaaaaaaaaaaaaaaaaaaa"),
            t("GET", "http://h/c;jsessionid=AAAAAAAAAAAAAAAAAAAA"),
            t("GET", "http://h/d?sid=7"),
        ];
        let c = candidates(&a, &v, None, false);
        assert_eq!(urls(&c.no_login), ["http://h/d?sid=7"]);
        assert!(c.skipped.iter().any(|s| s.contains("2 ")), "{:?}", c.skipped);
    }

    /// Review I7: a parameter the page ignores must not make it look generic.
    #[test]
    fn a_made_up_path_is_asked_for_too_when_there_is_a_query() {
        let all = made_up_all("http://h/admin/users?sort=name");
        assert_eq!(all.len(), 2, "{all:?}");
        assert!(all[0].starts_with("http://h/admin/users?sort="), "{all:?}");
        assert!(
            all[1].starts_with("http://h/admin/bosun") && all[1].ends_with("?sort=name"),
            "{all:?}"
        );
        assert_eq!(made_up_all("http://h/app/orders/1").len(), 1);
    }

    fn urls(x: &[ScanTarget]) -> Vec<&str> {
        x.iter().map(|t| t.url.as_str()).collect()
    }

    #[test]
    fn a_page_with_a_password_field_is_a_way_in() {
        assert!(asks_for_a_password(b"<input TYPE=\"Password\" name=p>"));
        assert!(!asks_for_a_password(b"Forgot your password? Order 1 for alice"));
    }

    #[test]
    fn what_the_visitor_and_the_second_account_were_shown_is_subtracted() {
        let a = [
            t("GET", "http://h/public"),
            t("GET", "http://h/mine"),
            t("GET", "http://h/shared"),
        ];
        let v = [t("GET", "http://h/public")];
        let b = [t("GET", "http://h/shared")];
        let c = candidates(&a, &shown(&v), Some(&shown(&b)), false);
        assert_eq!(urls(&c.no_login), ["http://h/mine", "http://h/shared"]);
        assert_eq!(urls(&c.other_user), ["http://h/mine"]);
        assert!(candidates(&a, &shown(&v), None, false).other_user.is_empty());
    }

    #[test]
    fn a_token_in_the_query_or_a_fragment_does_not_make_a_request_new() {
        let a = [
            t("GET", "http://h/p?csrf_token=aaa&id=1#/x"),
            t("GET", "http://h/p?id=2"),
        ];
        let v = [t("GET", "http://h/p?id=1&csrf_token=bbb")];
        assert_eq!(
            urls(&candidates(&a, &shown(&v), None, false).no_login),
            ["http://h/p?id=2"]
        );
    }

    #[test]
    fn static_files_logout_and_unsafe_methods_are_left_alone() {
        let a = [
            t("GET", "http://h/app.js"),
            t("GET", "http://h/img/a.PNG"),
            t("GET", "http://h/user/logout"),
            t("GET", "http://h/go?action=signout"),
            t("DELETE", "http://h/item/1"),
            t("PURGE", "http://h/item/1"),
            t("POST", "http://h/item/1"),
            t("HEAD", "http://h/head"),
        ];
        assert_eq!(
            urls(&candidates(&a, &Shown::default(), None, false).no_login),
            ["http://h/head"]
        );
        let c = candidates(&a, &Shown::default(), None, true);
        assert_eq!(urls(&c.no_login), ["http://h/item/1", "http://h/head"]);
        assert_eq!(c.no_login[0].method.as_deref(), Some("POST"));
    }

    #[test]
    fn more_than_a_matrix_takes_is_cut_and_said() {
        let a: Vec<ScanTarget> = (0..bosun_auth::MAX_PROBES + 5)
            .map(|i| t("GET", &format!("http://h/p/{i}")))
            .collect();
        let c = candidates(&a, &Shown::default(), None, false);
        assert_eq!(c.no_login.len(), bosun_auth::MAX_PROBES);
        assert!(c.skipped.iter().any(|s| s.contains('5')), "{:?}", c.skipped);
    }
}
