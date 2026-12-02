//! Web cache and related checks that need a second request to prove anything.

use crate::checks::{Hit, header, report};
use crate::{Answer, Confidence, Point, Req, Severity, Shared, Strength};

pub const CACHE_POISONING: &str = "active-cache-poisoning";
pub const CACHE_DECEPTION: &str = "active-cache-deception";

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

fn ok(a: &Answer) -> bool {
    (200..300).contains(&a.status)
}

/// Web cache deception. A cache that stores anything whose path *looks* static (ends in `.css`) while the server
/// ignores the extra path segment and shows the signed-in user's page will hand that page to the next person who
/// asks for the same path. Proven in four requests for a page the scan is signed in to:
///
/// 1. the page as the scan sees it, and 2. as a stranger sees it: if the two are alike the page is public and the
///    check stops;
/// 3. the page under `/<marker>.css`, signed in, which must be the very same page as (1);
/// 4. that same path as a stranger: if it is the signed-in page, a cache kept it.
///
/// The path in (3) and (4) is made up by the scanner, so no real visitor can be handed the page.
pub(crate) async fn deception(sh: &Shared, req: &Req) {
    if req.method() != "GET" || !(req.has_credentials() || sh.has_session()) {
        return;
    }
    let Some(own) = sh.send(req, req.bytes(None)).await else {
        return;
    };
    if !ok(&own) || own.body.trim().len() < 32 {
        return;
    }
    let anon = req.anonymous();
    let Some(public) = sh.send_anonymous(&anon, anon.bytes(None)).await else {
        return;
    };
    if ok(&public) && public.body == own.body {
        return;
    }
    let decoy = req.with_path_suffix(&format!("{}.css", sh.marker()));
    let Some(seen) = sh.send(&decoy, decoy.bytes(None)).await else {
        return;
    };
    if !ok(&seen) || seen.body != own.body {
        return;
    }
    let stranger = decoy.anonymous();
    let Some(got) = sh.send_anonymous(&stranger, stranger.bytes(None)).await else {
        return;
    };
    if ok(&got) && got.body == own.body {
        report(
            sh,
            req,
            &Point::Whole,
            got.flow_id,
            Hit {
                check: CACHE_DECEPTION,
                title: "Web cache deception",
                severity: Severity::High,
                confidence: Confidence::Certain,
                payload: format!("GET {}", decoy.base_url()),
                detail: format!(
                    "The signed-in page also answers under a path ending in `.css`, and a request for that path \
                     with no cookies or credentials got the signed-in page ({} bytes) back: a cache stored it \
                     because the path looks static. An attacker who gets a user to open such a link can then read \
                     that user's page. Proven on a path only this probe used.",
                    own.body.len()
                ),
                remediation: "Make the cache key and the storing rule depend on what the server answered (Cache-Control: private/no-store on personal pages, and honour it), and answer 404 for paths the page does not have instead of ignoring the extra segment.",
                cwe: 524,
            },
        );
    }
}
