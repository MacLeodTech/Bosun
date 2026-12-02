//! Race conditions on single-use actions. The same state-changing request is sent several times at once; if more
//! than one of them succeeds and a request afterwards is refused, the action was meant to work once and worked
//! several times: the check and the update were not one step.
//!
//! The copies go out together on separate connections, so they overlap by as much as the server's own scheduling
//! allows. (Sending them in a single packet over one HTTP/2 connection narrows the window further; that needs a
//! target that negotiates h2 and is not wired into scans yet.) The check changes state, so it runs only when named.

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

pub(crate) async fn race(sh: &Shared, req: &Req) {
    if !matches!(req.method(), "POST" | "PUT" | "PATCH" | "DELETE") {
        return;
    }
    let copies = if sh.opts.strength == Strength::Low { 6 } else { 12 };
    let burst = all((0..copies)
        .map(|_| {
            Box::pin(sh.send(req, req.bytes(None)))
                as Pin<Box<dyn Future<Output = Option<Answer>> + Send + '_>>
        })
        .collect())
    .await;
    let burst: Vec<Answer> = burst.into_iter().flatten().collect();
    let wins = burst.iter().filter(|a| ok(a)).count();
    if wins < 2 {
        return;
    }
    // Used up now? Only a request that is turned away afterwards shows the action was single-use.
    let Some(after) = sh.send(req, req.bytes(None)).await else {
        return;
    };
    if !refused(&after) {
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
            payload: format!("{copies} copies of the request sent at once"),
            detail: format!(
                "{wins} of {} identical requests sent at the same time succeeded ({}), and the same request sent \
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
