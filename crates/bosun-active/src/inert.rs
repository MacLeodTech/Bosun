//! Points whose value does not change the answer.
//!
//! The boolean checks (blind SQL injection, XPath, LDAP) conclude from a page that changes when a true condition
//! becomes a false one. A point whose value never changes the page cannot show that: a session token, a tracking
//! parameter, a submit button, most headers. Testing it takes dozens of requests that can only come back empty.
//!
//! The unit already learns whether a point reacts without asking for it. It sends the unmodified request (twice),
//! then the probes of the first checks (a quote, a double quote, a marker with angle brackets). If every one of them
//! comes back as the same page as the unmodified request (same status, same body once the probe's own reflection
//! is taken out), the point is inert and the differential checks leave it alone. Any difference, a page that
//! differs between two plain requests (a clock, a token), or too few answers to say, and the point is tested in full.
//! No request is sent for the question.

use std::sync::Mutex;

use crate::Answer;
use crate::checks::{decode_entities, shape};

/// Probes that must have been answered like the unmodified request before a point counts as inert.
const MIN_PROBES: u32 = 3;

type Shape = (u16, String);

struct Log {
    base_raw: Vec<u8>,
    base: Option<Shape>,
    probes: u32,
    /// The point has been skipped once already (it is counted once).
    skipped: bool,
    /// A probe, or a second plain request, was answered differently: the point reacts, or the page is not steady.
    reacted: bool,
    /// Whether a marker sent in a probe has come back in an answer; `None` until a probe carried one.
    echoed: Option<bool>,
    /// The `Content-Type` of the unmodified request's answer.
    content_type: Option<String>,
}

tokio::task_local! {
    static LOG: Mutex<Log>;
}

/// Run `work` (one unit) with a log whose unmodified request is `base_raw`.
pub(crate) async fn scope<F: std::future::Future>(base_raw: Vec<u8>, work: F) -> F::Output {
    LOG.scope(
        Mutex::new(Log {
            base_raw,
            base: None,
            probes: 0,
            skipped: false,
            reacted: false,
            echoed: None,
            content_type: None,
        }),
        work,
    )
    .await
}

/// The text a request carries that the unmodified one does not, decoded: the probe, for taking its reflection out of
/// the page. Empty when the request is longer on neither side.
fn inserted(raw: &[u8], base: &[u8]) -> String {
    let p = raw.iter().zip(base).take_while(|(a, b)| a == b).count();
    let s = raw[p..]
        .iter()
        .rev()
        .zip(base[p..].iter().rev())
        .take_while(|(a, b)| a == b)
        .count();
    let mid = &raw[p..raw.len() - s];
    let mut out = Vec::with_capacity(mid.len());
    let mut i = 0;
    while i < mid.len() {
        match mid[i] {
            b'%' if i + 2 < mid.len() && mid[i + 1].is_ascii_hexdigit() && mid[i + 2].is_ascii_hexdigit() => {
                let h = std::str::from_utf8(&mid[i + 1..i + 3]).unwrap_or("00");
                out.push(u8::from_str_radix(h, 16).unwrap_or(b'%'));
                i += 3;
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Called with every request the unit sends (as the check wrote it) and its answer.
pub(crate) fn observe(raw: &[u8], a: &Answer) {
    let _ = LOG.try_with(|log| {
        let Ok(mut l) = log.lock() else { return };
        if raw == l.base_raw.as_slice() {
            l.content_type = Some(a.content_type.clone());
            let s = shape(a, "");
            match &l.base {
                None => l.base = Some(s),
                Some(b) if *b != s => l.reacted = true,
                Some(_) => {}
            }
            return;
        }
        let probe = inserted(raw, &l.base_raw);
        if let Some(marker) = marker_in(&probe) {
            l.echoed = Some(l.echoed.unwrap_or(false) || a.body.contains(marker));
        }
        let Some(base) = l.base.clone() else { return };
        // The page may show the value as it came or with its characters turned into entities.
        let got = shape(a, &probe);
        let got = (got.0, decode_entities(&got.1));
        if got == base {
            l.probes += 1;
        } else {
            l.reacted = true;
        }
    });
}

/// The first `bsn` marker in a probe (see `Shared::marker`).
fn marker_in(probe: &str) -> Option<&str> {
    let at = probe.find("bsn")?;
    let marker = probe.get(at..at + 13)?;
    marker[3..]
        .bytes()
        .all(|b| b.is_ascii_hexdigit())
        .then_some(marker)
}

/// Whether the value sent at this point comes back in the answer, as far as the unit's probes have shown.
pub(crate) fn echoed() -> Option<bool> {
    LOG.try_with(|log| log.lock().ok().and_then(|l| l.echoed))
        .ok()
        .flatten()
}

/// The `Content-Type` the unmodified request was answered with, once it has been seen.
pub(crate) fn content_type() -> Option<String> {
    LOG.try_with(|log| log.lock().ok().and_then(|l| l.content_type.clone()))
        .ok()
        .flatten()
}

/// Whether the point has shown that its value does not change the answer.
pub(crate) fn is_inert() -> bool {
    LOG.try_with(|log| {
        log.lock()
            .is_ok_and(|l| l.base.is_some() && !l.reacted && l.probes >= MIN_PROBES)
    })
    .unwrap_or(false)
}

/// True the first time it is asked of a unit.
pub(crate) fn first_skip() -> bool {
    LOG.try_with(|log| {
        log.lock()
            .is_ok_and(|mut l| !std::mem::replace(&mut l.skipped, true))
    })
    .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_a_request_adds_is_found_and_decoded() {
        let base = b"GET /s?q=boat&x=1 HTTP/1.1\r\n\r\n";
        let probe = b"GET /s?q=boat%27%22%3C+z&x=1 HTTP/1.1\r\n\r\n";
        assert_eq!(inserted(probe, base), "'\"< z");
        assert_eq!(inserted(base, base), "");
    }
}
