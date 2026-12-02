//! Web cache and related checks that need a second request to prove anything.

use crate::checks::{Hit, header, report};
use crate::{Answer, Confidence, Point, Req, Severity, Shared, Strength};

pub const CACHE_POISONING: &str = "active-cache-poisoning";

/// Headers that proxies and frameworks read but caches rarely include in the cache key.
const HEADERS: &[&str] = &["X-Forwarded-Host", "X-Host", "X-Forwarded-Server"];

/// The name of the parameter that gives every probe its own cache entry.
const BUSTER: &str = "bsncb";

fn reflects(a: &Answer, host: &str) -> bool {
    header(a, "location").is_some_and(|l| l.contains(host)) || a.body.contains(host)
}

/// A header value of the scanner's choosing comes back in the answer (request one), and the same URL asked for
/// again *without* the header still carries it (request two): the answer was cached with the value in it, so
/// anyone who asks for the URL gets what the attacker sent. Both requests use a cache-busting parameter that only
/// this probe uses, so no real visitor can be served the planted value.
pub(crate) async fn poisoning(sh: &Shared, req: &Req) {
    if req.method() != "GET" {
        return;
    }
    let n = if sh.opts.strength == Strength::Low {
        1
    } else {
        HEADERS.len()
    };
    for name in &HEADERS[..n] {
        let host = format!("{}.invalid", sh.marker());
        let keyed = req.with_param(BUSTER, &sh.marker());
        let Some(first) = sh.send(&keyed, keyed.bytes_with(None, &[(name, &host)])).await else {
            return;
        };
        if !reflects(&first, &host) {
            continue;
        }
        let Some(second) = sh.send(&keyed, keyed.bytes(None)).await else {
            return;
        };
        if reflects(&second, &host) {
            report(
                sh,
                req,
                &Point::Whole,
                second.flow_id,
                Hit {
                    check: CACHE_POISONING,
                    title: "Web cache poisoning",
                    severity: Severity::High,
                    confidence: Confidence::Certain,
                    payload: format!("{name}: {host}"),
                    detail: format!(
                        "The value of `{name}` came back in the answer, and a later request for the same URL \
                         without that header got the same value: a cache stored the poisoned answer and serves \
                         it to everyone. Proven under the cache-busting parameter `{BUSTER}`, so no visitor \
                         was served it."
                    ),
                    remediation: "Do not build content from headers the cache does not key on, or add them to the cache key (Vary) or strip them at the edge.",
                    cwe: 349,
                },
            );
            return;
        }
    }
}
