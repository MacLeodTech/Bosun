//! Access control in a scan (WP-97): which of the signed-in scan's requests the other identities were never shown,
//! and what happens when they send them anyway.

use std::collections::HashSet;

use serde::{Deserialize, Serialize};

use crate::scan::ScanTarget;

/// The requests to replay, worked out when the scan starts (the crawls live only as long as this run of the server).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub(crate) struct Candidates {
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
    ["logout", "log-out", "log_out", "logoff", "signout", "sign-out", "sign_out"]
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
    fn what_the_visitor_and_the_second_account_were_shown_is_subtracted() {
        let a = [t("GET", "http://h/public"), t("GET", "http://h/mine"), t("GET", "http://h/shared")];
        let v = [t("GET", "http://h/public")];
        let b = [t("GET", "http://h/shared")];
        let c = candidates(&a, &v, Some(&b), false);
        assert_eq!(urls(&c.no_login), ["http://h/mine", "http://h/shared"]);
        assert_eq!(urls(&c.other_user), ["http://h/mine"]);
        assert!(candidates(&a, &v, None, false).other_user.is_empty());
    }

    #[test]
    fn a_token_in_the_query_or_a_fragment_does_not_make_a_request_new() {
        let a = [t("GET", "http://h/p?csrf_token=aaa&id=1#/x"), t("GET", "http://h/p?id=2")];
        let v = [t("GET", "http://h/p?id=1&csrf_token=bbb")];
        assert_eq!(urls(&candidates(&a, &v, None, false).no_login), ["http://h/p?id=2"]);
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
        assert_eq!(urls(&candidates(&a, &[], None, false).no_login), ["http://h/head"]);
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
