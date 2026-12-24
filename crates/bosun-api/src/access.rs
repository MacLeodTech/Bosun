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
}

/// `name=value` pairs in a stable order, without the values of anti-forgery tokens: they differ per session.
fn pairs(raw: &str) -> String {
    let mut out: Vec<String> = raw
        .split('&')
        .filter(|p| !p.is_empty())
        .map(|p| match p.split_once('=') {
            Some((n, _)) if bosun_active::is_token_name(n) => format!("{n}="),
            _ => p.to_string(),
        })
        .collect();
    out.sort();
    out.join("&")
}

fn method(t: &ScanTarget) -> String {
    t.method.as_deref().unwrap_or("GET").to_ascii_uppercase()
}

/// What makes two requests the same one, whoever sent them.
fn key(t: &ScanTarget) -> String {
    let address = t.url.split('#').next().unwrap_or("");
    let (path, query) = address.split_once('?').unwrap_or((address, ""));
    let body = t.body.as_deref().map(pairs).unwrap_or_default();
    format!("{} {path}?{} {body}", method(t), pairs(query))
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
    visitor: &[ScanTarget],
    b: Option<&[ScanTarget]>,
    test_system: bool,
) -> Candidates {
    let seen: HashSet<String> = visitor.iter().map(key).collect();
    let seen_b: Option<HashSet<String>> = b.map(|b| b.iter().map(key).collect());
    let mut out = Candidates::default();
    let mut done = HashSet::new();
    let mut over = 0;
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
            || seen.contains(&k)
            || !done.insert(k.clone())
        {
            continue;
        }
        if out.no_login.len() == bosun_auth::MAX_PROBES {
            over += 1;
            continue;
        }
        if seen_b.as_ref().is_some_and(|b| !b.contains(&k)) {
            out.other_user.push(t.clone());
        }
        out.no_login.push(t.clone());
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

/// What an identity was shown: what its crawl would have a scan test, without the pages that refused it.
fn reached(report: &Report, post_forms: bool) -> Vec<ScanTarget> {
    let refused: HashSet<&str> = report
        .pages
        .iter()
        .filter(|p| !p.status.is_some_and(|s| (200..300).contains(&s)))
        .map(|p| p.url.as_str())
        .collect();
    let mut out = crate::targets::from_crawl(report, post_forms);
    out.retain(|t| !(method(t) == "GET" && refused.contains(t.url.as_str())));
    out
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
        let other = self.other.as_ref().and_then(|r| {
            if let Some(why) = cut_short(r) {
                warning = Some(format!("the second account's crawl {why}: it was not compared"));
                return None;
            }
            let b = reached(r, self.post_forms);
            let public: HashSet<String> = visitor.iter().map(key).collect();
            if b.iter().all(|t| public.contains(&key(t))) {
                warning = Some(
                    "the second account was shown nothing a visitor is not (did its session work?): it was not compared"
                        .into(),
                );
                return None;
            }
            Some(b)
        });
        let mut c = candidates(targets, &visitor, other.as_deref(), self.test_system);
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

/// `url` asking for something that is not there: its parameter values replaced, or else its last path segment.
fn made_up(url: &str) -> String {
    let n: u32 = rand::rng().random_range(100_000_000..999_999_999);
    let swap = |old: &str| {
        if !old.is_empty() && old.bytes().all(|b| b.is_ascii_digit()) {
            n.to_string()
        } else {
            format!("bosun{n}")
        }
    };
    let address = url.split('#').next().unwrap_or("");
    if let Some((path, query)) = address.split_once('?') {
        let query: Vec<String> = query
            .split('&')
            .map(|p| match p.split_once('=') {
                Some((k, v)) if !bosun_active::is_token_name(k) => format!("{k}={}", swap(v)),
                _ => p.to_string(),
            })
            .collect();
        return format!("{path}?{}", query.join("&"));
    }
    let slash = if address.ends_with('/') { "/" } else { "" };
    match address.trim_end_matches('/').rsplit_once('/') {
        Some((head, last)) if !head.ends_with('/') => format!("{head}/{}{slash}", swap(last)),
        _ => format!("{}/bosun{n}", address.trim_end_matches('/')),
    }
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
    let marker = accounts.marker.as_deref().filter(|m| !m.is_empty());
    let holds = |b: &[u8]| marker.is_some_and(|m| String::from_utf8_lossy(b).contains(m));
    let mut answered = 0;
    let mut unbuilt = 0;
    for t in &plan.no_login {
        while ctl.is_paused() && !ctl.is_stopped() {
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        if ctl.is_stopped() {
            break;
        }
        let as_other = broken && accounts.other.is_some() && second.contains(&key(t));
        if !missing && !as_other {
            continue;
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
        if let Some(p) = &opts.pace {
            p.wait(&probe.target.host).await;
        }
        tokio::time::sleep(std::time::Duration::from_millis(opts.delay_ms)).await;
        // Each identity's flow and body.
        let mut seen: HashMap<String, (i64, Vec<u8>)> = HashMap::new();
        let rows = bosun_auth::run_observed(engine, &identities, &[probe], &options, &mut |who, ex| {
            seen.insert(
                who.to_string(),
                (sink.exchange(ex), body_of(&ex.response).to_vec()),
            );
        })
        .await;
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
        answered += 1;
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
        if holds(&own) && !holds(&theirs) {
            continue;
        }
        // A page that answers the same for something made up is generic: nothing of anyone's is in it.
        let headers = identities
            .iter()
            .find(|i| i.name == who)
            .map_or(&[][..], |i| &i.headers[..]);
        let other_thing = ScanTarget {
            url: made_up(&t.url),
            ..t.clone()
        };
        if let Some((target, bytes)) = request(&other_thing, accounts) {
            let send = bosun_http::SendOptions {
                source: bosun_model::FlowSource::Scanner,
                update_content_length: true,
                verify_tls: opts.verify_tls,
                ..bosun_http::SendOptions::default()
            };
            if let Ok(ex) = engine
                .send(&target, &bosun_auth::with_identity(&bytes, headers), &send)
                .await
            {
                sink.exchange(&ex);
                if ex.status.is_some_and(|s| (200..300).contains(&s))
                    && bosun_auth::similarity(&own, body_of(&ex.response)) >= same
                {
                    continue;
                }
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
    if answered == 0 && summary.without_login + summary.as_second_account > 0 {
        summary.warnings.push(
            "the scan's account was not answered on any private request (has its session ended?): access was not tested"
                .into(),
        );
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

    fn urls(x: &[ScanTarget]) -> Vec<&str> {
        x.iter().map(|t| t.url.as_str()).collect()
    }

    #[test]
    fn a_made_up_address_keeps_the_shape_and_asks_for_nothing_real() {
        let u = made_up("http://h/app/orders/12");
        assert!(
            u.starts_with("http://h/app/orders/") && u != "http://h/app/orders/12",
            "{u}"
        );
        assert!(
            u.rsplit('/')
                .next()
                .is_some_and(|s| s.bytes().all(|b| b.is_ascii_digit()))
        );
        let u = made_up("http://h/v/sqli/?id=3&Submit=Go&user_token=abc#x");
        assert!(
            u.starts_with("http://h/v/sqli/?id=") && u.ends_with("&user_token=abc"),
            "{u}"
        );
        assert!(!u.contains("id=3&") && !u.contains("=Go"), "{u}");
        assert!(made_up("http://h/a/list/").ends_with('/'));
        assert!(made_up("http://h/").starts_with("http://h/bosun"));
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
        let c = candidates(&a, &v, Some(&b), false);
        assert_eq!(urls(&c.no_login), ["http://h/mine", "http://h/shared"]);
        assert_eq!(urls(&c.other_user), ["http://h/mine"]);
        assert!(candidates(&a, &v, None, false).other_user.is_empty());
    }

    #[test]
    fn a_token_in_the_query_or_a_fragment_does_not_make_a_request_new() {
        let a = [
            t("GET", "http://h/p?csrf_token=aaa&id=1#/x"),
            t("GET", "http://h/p?id=2"),
        ];
        let v = [t("GET", "http://h/p?id=1&csrf_token=bbb")];
        assert_eq!(
            urls(&candidates(&a, &v, None, false).no_login),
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
            urls(&candidates(&a, &[], None, false).no_login),
            ["http://h/head"]
        );
        let c = candidates(&a, &[], None, true);
        assert_eq!(urls(&c.no_login), ["http://h/item/1", "http://h/head"]);
        assert_eq!(c.no_login[0].method.as_deref(), Some("POST"));
    }

    #[test]
    fn more_than_a_matrix_takes_is_cut_and_said() {
        let a: Vec<ScanTarget> = (0..bosun_auth::MAX_PROBES + 5)
            .map(|i| t("GET", &format!("http://h/p/{i}")))
            .collect();
        let c = candidates(&a, &[], None, false);
        assert_eq!(c.no_login.len(), bosun_auth::MAX_PROBES);
        assert!(c.skipped.iter().any(|s| s.contains('5')), "{:?}", c.skipped);
    }
}
