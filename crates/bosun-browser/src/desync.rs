//! Client-side desync through the browser (WP-63).
//!
//! A server that answers a `POST` without reading its body leaves the body on the connection, where the next
//! request on it reads it as the start of a request of its own. A browser can be made to send such a `POST`
//! cross-origin (a `no-cors` `fetch` with a text body needs no preflight), so no front end is needed to attack a visitor.
//!
//! The probe runs from a blank page, never from the target's own origin, and makes four requests one after the
//! other: the target, a path that does not exist, a `POST` to the target whose body is `GET <that path> ...`
//! cut off in a header, and the target again. If the last one is answered with the status of the missing path
//! (and not that of the target) on the connection the `POST` used, the server read the body as a request.
//! What the browser saw comes from the DevTools `Network` events, so the page's script never reads a response.

use std::sync::Arc;

use serde::{Deserialize, Serialize};

use crate::engine::{BrowserEngine, BrowserError, RequestPolicy};
use crate::observe::Observed;
use crate::pool::Pool;

/// A client-side desync finding for one URL.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Desync {
    pub url: String,
    /// The path the smuggled request asked for.
    pub smuggled_path: String,
    /// What the target answers when asked directly.
    pub baseline_status: u16,
    /// What the browser's next request got after the `POST`: the answer to the smuggled request.
    pub poisoned_status: u16,
    pub connection_id: u64,
}

/// The path the smuggled request asks for: one the target is not expected to have, and one that names the scanner
/// in the target's logs.
pub fn smuggled_path(canary: &str) -> String {
    format!("/bosun-csd-{canary}")
}

/// The URL of `path` on the origin of `url`.
pub fn path_url(url: &str, path: &str) -> Option<String> {
    let (scheme, rest) = url.split_once("://")?;
    let host = rest.split(['/', '?', '#']).next().filter(|h| !h.is_empty())?;
    Some(format!("{scheme}://{host}{path}"))
}

/// The script the blank page runs. `%TARGET%`, `%PATH%` and `%BODY%` become JSON strings.
const PROBE_JS: &str = r#"(async () => {
  const T = %TARGET%, P = %PATH%, B = %BODY%;
  const o = { cache: 'no-store', credentials: 'include' };
  const plain = (u) => fetch(u, { ...o, mode: 'no-cors' }).catch(() => {});
  await plain(T);
  await plain(P);
  await fetch(T, { ...o, method: 'POST', mode: 'no-cors', body: B }).catch(() => {});
  await plain(T);
  return 'done';
})()"#;

/// The script for `target` and the smuggled `path` (a path on the same origin).
pub fn probe_script(target: &str, path: &str) -> Option<String> {
    let path_url = path_url(target, path)?;
    let j = |s: &str| serde_json::to_string(s).unwrap_or_else(|_| "\"\"".into());
    // The request line and one header, left open: the next request's bytes complete the header.
    let body = format!("GET {path} HTTP/1.1\r\nX-Bosun: ");
    Some(
        PROBE_JS
            .replace("%TARGET%", &j(target))
            .replace("%PATH%", &j(&path_url))
            .replace("%BODY%", &j(&body)),
    )
}

/// Whether `seen` (the exchanges of one probe) shows the server reading the body of
/// the `POST` as a request.
///
/// All four requests must be there. The last `GET` of the target must have come on the connection the `POST`
/// used, and have been given the status the missing path got, which must differ from the target's own.
pub fn classify(seen: &[Observed], target: &str, path: &str) -> Option<Desync> {
    let purl = path_url(target, path)?;
    // The order they were started in, which is the order the script made them in.
    let mut ordered: Vec<&Observed> = seen.iter().collect();
    ordered.sort_by_key(|o| o.seq);
    let seen = ordered;
    let at = |method: &str, url: &str| seen.iter().position(|o| o.method == method && o.url == url);
    let base = at("GET", target)?;
    let miss = at("GET", &purl)?;
    let post = at("POST", target)?;
    let last = seen.iter().rposition(|o| o.method == "GET" && o.url == target)?;
    if last <= post || last == base {
        return None;
    }
    let (base, miss, post, last) = (seen[base], seen[miss], seen[post], seen[last]);
    let (b, m, p) = (base.status?, miss.status?, last.status?);
    if b == m || p != m || p == b {
        return None;
    }
    let conn = post.connection_id?;
    if last.connection_id != Some(conn) || !last.connection_reused {
        return None;
    }
    Some(Desync {
        url: target.to_string(),
        smuggled_path: path.to_string(),
        baseline_status: b,
        poisoned_status: p,
        connection_id: conn,
    })
}

/// Probe one URL. A load that fails (the page is gone, a timeout) is no finding. Sends five requests to the target
/// origin and nothing else; the policy is asked about each.
pub async fn scan_url<E: BrowserEngine>(
    pool: &Pool<E>,
    policy: Arc<dyn RequestPolicy>,
    url: &str,
    headers: &[(String, String)],
    seed: u64,
) -> Result<Option<Desync>, BrowserError> {
    let path = smuggled_path(&crate::domxss::canary(seed, 1));
    let Some(script) = probe_script(url, &path) else {
        return Ok(None);
    };
    let mut page = pool.page(policy).await?;
    if !headers.is_empty() {
        page.set_headers(url, headers).await?;
    }
    let seen = page.fetches(url, &script).await?;
    Ok(classify(&seen, url, &path))
}

#[cfg(test)]
mod tests {
    use super::*;

    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    const T: &str = "http://a.test/app";
    const P: &str = "/bosun-csd-x";

    fn ex(method: &str, url: &str, status: u16, conn: u64, reused: bool) -> Observed {
        Observed {
            method: method.into(),
            url: url.into(),
            status: Some(status),
            connection_id: Some(conn),
            connection_reused: reused,
            seq: SEQ.fetch_add(1, std::sync::atomic::Ordering::SeqCst),
            ..Observed::default()
        }
    }

    fn run(after: u16, conn: u64, reused: bool) -> Vec<Observed> {
        vec![
            ex("GET", T, 200, 1, false),
            ex("GET", "http://a.test/bosun-csd-x", 404, 1, true),
            ex("POST", T, 200, 1, true),
            ex("GET", T, after, conn, reused),
        ]
    }

    #[test]
    fn the_answer_to_the_smuggled_request_on_the_same_connection_is_a_desync() {
        let d = classify(&run(404, 1, true), T, P).unwrap();
        assert_eq!(
            (d.baseline_status, d.poisoned_status, d.connection_id),
            (200, 404, 1)
        );
        assert_eq!(d.smuggled_path, P);
    }

    #[test]
    fn a_normal_answer_another_connection_or_a_fresh_connection_is_not() {
        assert!(classify(&run(200, 1, true), T, P).is_none());
        assert!(classify(&run(404, 2, true), T, P).is_none());
        assert!(classify(&run(404, 1, false), T, P).is_none());
    }

    #[test]
    fn a_target_that_answers_the_missing_path_like_itself_proves_nothing() {
        let mut seen = run(404, 1, true);
        seen[0].status = Some(404);
        assert!(classify(&seen, T, P).is_none());
    }

    #[test]
    fn a_missing_request_or_status_is_not_a_finding() {
        let mut seen = run(404, 1, true);
        seen.remove(2);
        assert!(classify(&seen, T, P).is_none());
        let mut seen = run(404, 1, true);
        seen[3].status = None;
        assert!(classify(&seen, T, P).is_none());
        let mut seen = run(404, 1, true);
        seen[2].connection_id = None;
        assert!(classify(&seen, T, P).is_none());
        assert!(classify(&[], T, P).is_none());
    }

    #[test]
    fn the_script_carries_the_body_as_data_and_stays_on_the_origin() {
        let s = probe_script("http://a.test:8080/app?q=1", P).unwrap();
        assert!(s.contains(r#""http://a.test:8080/app?q=1""#));
        assert!(s.contains(r#""http://a.test:8080/bosun-csd-x""#));
        assert!(s.contains(r#""GET /bosun-csd-x HTTP/1.1\r\nX-Bosun: ""#), "{s}");
        assert!(probe_script("not a url", P).is_none());
    }

    use crate::mock::MockEngine;

    struct Open;
    impl RequestPolicy for Open {
        fn check(&self, _: &str) -> Result<(), String> {
            Ok(())
        }
    }

    /// A page that plays the four fetches: the server answers the follow-up with the missing path's status when
    /// `vulnerable`.
    fn engine(vulnerable: bool) -> MockEngine {
        MockEngine::default().with_fetcher(move |target, script| {
            let path = script
                .split("/bosun-csd-")
                .nth(1)
                .and_then(|r| r.split('"').next())
                .map(|c| format!("/bosun-csd-{c}"))
                .unwrap_or_default();
            vec![
                ex("GET", target, 200, 1, false),
                ex("GET", &path_url(target, &path).unwrap(), 404, 1, true),
                ex("POST", target, 200, 1, true),
                ex("GET", target, if vulnerable { 404 } else { 200 }, 1, true),
            ]
        })
    }

    fn scan(vulnerable: bool) -> Option<Desync> {
        let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
        rt.block_on(async {
            let pool = Pool::new(engine(vulnerable), 1);
            scan_url(&pool, Arc::new(Open), "http://a.test/app", &[], 5)
                .await
                .unwrap()
        })
    }

    #[test]
    fn scanning_a_url_reports_the_desync_and_not_the_safe_twin() {
        let d = scan(true).unwrap();
        assert!(d.smuggled_path.starts_with("/bosun-csd-bsn"), "{d:?}");
        assert!(scan(false).is_none());
    }

    #[test]
    fn a_refused_target_is_an_error_not_a_finding() {
        struct No;
        impl RequestPolicy for No {
            fn check(&self, _: &str) -> Result<(), String> {
                Err("out of scope".into())
            }
        }
        let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
        let r = rt.block_on(async {
            let pool = Pool::new(engine(true), 1);
            scan_url(&pool, Arc::new(No), "http://a.test/app", &[], 5).await
        });
        assert!(matches!(r, Err(BrowserError::Navigation(_))), "{r:?}");
    }
}
