//! Race conditions on single-use actions. The same state-changing request is sent several times at once; if more
//! than one of them succeeds and a request afterwards is refused, the action was meant to work once and worked
//! several times: the check and the update were not one step.
//!
//! On an https target that negotiates h2 the copies go out in one write on one connection (the single-packet
//! attack), so they reach the server together. Otherwise they go out on separate connections at the same moment and
//! overlap by as much as the server's own scheduling allows. The check changes state, so it runs only when named.

use std::future::Future;
use std::pin::Pin;
use std::task::Poll;

use crate::checks::{Hit, report};
use crate::{Answer, Confidence, Point, Req, Severity, Shared, Strength};

pub const RACE_CONDITION: &str = "active-race-condition";

/// Wait for all of `futs` together, in order.
async fn all<T>(futs: Vec<Pin<Box<dyn Future<Output = T> + Send + '_>>>) -> Vec<T> {
    let mut futs: Vec<_> = futs.into_iter().map(Some).collect();
    let mut out: Vec<Option<T>> = futs.iter().map(|_| None).collect();
    std::future::poll_fn(|cx| {
        let mut pending = false;
        for (f, o) in futs.iter_mut().zip(out.iter_mut()) {
            if let Some(fut) = f {
                match fut.as_mut().poll(cx) {
                    Poll::Ready(v) => {
                        *o = Some(v);
                        *f = None;
                    }
                    Poll::Pending => pending = true,
                }
            }
        }
        if pending { Poll::Pending } else { Poll::Ready(()) }
    })
    .await;
    out.into_iter().flatten().collect()
}

fn ok(a: &Answer) -> bool {
    (200..300).contains(&a.status)
}

/// Refused the way a used-up action is: a client error, but not a rate limit or a timeout.
fn refused(a: &Answer) -> bool {
    (400..500).contains(&a.status) && a.status != 429 && a.status != 408
}

/// The whole numbers in `s`, in order.
fn numbers(s: &str) -> Vec<u64> {
    s.split(|c: char| !c.is_ascii_digit())
        .filter(|p| !p.is_empty() && p.len() < 18)
        .filter_map(|p| p.parse().ok())
        .collect()
}

/// A request that is never refused may still count something (likes, stock, a balance). Two requests one after
/// the other are the baseline: a number in the answer that goes up by exactly one from the first to the second
/// is a counter. Several answers of the burst that show the same value of it then lost an update: each read the
/// counter before the others had written theirs. A request that does not count (no number changes, or it changes
/// by something else) is never reported.
async fn counter(sh: &Shared, req: &Req, burst: &[Answer], after: &Answer, copies: usize, how: &str) {
    let Some(next) = sh.send(req, req.bytes(None)).await else {
        return;
    };
    if !ok(after) || !ok(&next) {
        return;
    }
    let (a, b) = (numbers(&after.body), numbers(&next.body));
    if a.len() != b.len() {
        return;
    }
    let Some(k) = (0..a.len()).find(|&i| b[i] == a[i] + 1) else {
        return;
    };
    // The numbers that were already there must not move on their own: any other position that changed makes the
    // answer too lively to tell a counter from a clock or an id.
    if (0..a.len()).any(|i| i != k && a[i] != b[i]) {
        return;
    }
    let seen: Vec<u64> = burst
        .iter()
        .filter(|x| ok(x))
        .filter_map(|x| numbers(&x.body).get(k).copied())
        .collect();
    let mut distinct = seen.clone();
    distinct.sort_unstable();
    distinct.dedup();
    if seen.len() < 2 || distinct.len() == seen.len() {
        return;
    }
    report(
        sh,
        req,
        &Point::Whole,
        next.flow_id,
        Hit {
            check: RACE_CONDITION,
            title: "Race condition: updates of a counter were lost",
            severity: Severity::Medium,
            confidence: Confidence::Firm,
            payload: format!("{copies} copies of the request sent {how}"),
            detail: format!(
                "Two requests one after the other raised a number in the answer from {} to {} (a counter). Of {} \
                 identical requests sent at the same time ({how}) that succeeded, only {} distinct values of it \
                 came back: requests that overlap read the counter before the others had written theirs, so some \
                 of the updates were lost. An atomic counter gives every request its own value.",
                a[k],
                b[k],
                seen.len(),
                distinct.len()
            ),
            remediation: "Update the counter in one atomic step (`UPDATE ... SET n = n + 1`, an atomic increment, or a lock around the read and the write) instead of reading it and writing it back.",
            cwe: 362,
        },
    );
}

pub(crate) async fn race(sh: &Shared, req: &Req) {
    if !matches!(req.method(), "POST" | "PUT" | "PATCH" | "DELETE") {
        return;
    }
    let copies = if sh.opts.strength == Strength::Low { 6 } else { 12 };
    // One connection, one write, when the target speaks h2; otherwise separate connections at the same moment.
    let (burst, how) = match sh.send_h2_burst(req, req.bytes(None), copies).await {
        Some(b) => (b, "in a single HTTP/2 write"),
        None => {
            let b = all((0..copies)
                .map(|_| {
                    Box::pin(sh.send(req, req.bytes(None)))
                        as Pin<Box<dyn Future<Output = Option<Answer>> + Send + '_>>
                })
                .collect())
            .await;
            (
                b.into_iter().flatten().collect::<Vec<Answer>>(),
                "on separate connections",
            )
        }
    };
    let wins = burst.iter().filter(|a| ok(a)).count();
    if wins < 2 {
        return;
    }
    // Used up now? Only a request that is turned away afterwards shows the action was single-use.
    let Some(after) = sh.send(req, req.bytes(None)).await else {
        return;
    };
    if !refused(&after) {
        counter(sh, req, &burst, &after, copies, how).await;
        return;
    }
    report(
        sh,
        req,
        &Point::Whole,
        after.flow_id,
        Hit {
            check: RACE_CONDITION,
            title: "Race condition: a single-use action succeeded more than once",
            severity: Severity::High,
            confidence: Confidence::Firm,
            payload: format!("{copies} copies of the request sent {how}"),
            detail: format!(
                "{wins} of {} identical requests sent at the same time ({how}) succeeded ({}), and the same request sent \
                 afterwards was refused ({}): the action can be used once, but several requests that overlap each \
                 get through. The same request repeated by hand, one after another, would not show it.",
                burst.len(),
                burst.iter().find(|a| ok(a)).map_or(0, |a| a.status),
                after.status
            ),
            remediation: "Make the check and the update one atomic step: a unique constraint, a conditional update (`UPDATE ... WHERE used = false`) whose row count is checked, or a lock around both.",
            cwe: 362,
        },
    );
}
