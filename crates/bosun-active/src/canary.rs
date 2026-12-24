//! Notices that a scan signed in by its own `Cookie` or `Authorization` header lost that session, when nobody said
//! what signed out looks like. A page that refuses a stranger and answers the signed-in scan is asked once before the
//! checks and once after them; a session that ended makes it answer like a stranger. A page that needs no sign-in is
//! never used, so nothing is reported that was not seen.

use std::collections::HashSet;

use crate::points::Req;
use crate::{Answer, Shared};

/// How many pages are tried before giving up: each costs two requests.
const TRIES: usize = 5;

pub(crate) struct Canary {
    signed: Req,
    /// What the page answers without credentials: the status and, for a redirect, where to.
    stranger: (u16, Option<String>),
}

fn outcome(a: &Answer) -> (u16, Option<String>) {
    (a.status, crate::checks::header(a, "location").map(str::to_string))
}

fn refusal(status: u16) -> bool {
    matches!(status, 301 | 302 | 303 | 307 | 308 | 401 | 403)
}

/// Asking for such a page can itself end the session.
fn signs_out(req: &Req) -> bool {
    let url = req.base_url().to_ascii_lowercase();
    [
        "logout", "log-out", "log_out", "logoff", "signout", "sign-out", "sign_out",
    ]
    .iter()
    .any(|w| url.contains(w))
}

async fn ask(sh: &Shared, req: &Req) -> Option<(u16, Option<String>)> {
    let a = sh
        .send_once(req, req.bytes(None), sh.opts.verify_tls, false)
        .await?;
    Some(outcome(&a))
}

pub(crate) async fn find(sh: &Shared, reqs: &[Req]) -> Option<Canary> {
    let mut seen = HashSet::new();
    let pages = reqs
        .iter()
        .filter(|r| r.is_get() && !signs_out(r))
        .filter_map(|r| Some((r.clone(), r.signed_out()?)))
        .filter(|(r, _)| seen.insert(r.page_key()))
        .take(TRIES);
    for (signed, anonymous) in pages {
        let Some(stranger) = ask(sh, &anonymous).await else {
            continue;
        };
        if refusal(stranger.0) && ask(sh, &signed).await.is_some_and(|s| s.0 == 200) {
            return Some(Canary { signed, stranger });
        }
    }
    None
}

impl Canary {
    /// The page, when it now answers the signed-in scan as it answers a stranger.
    pub(crate) async fn ended(&self, sh: &Shared) -> Option<String> {
        if sh.ctl.is_stopped() {
            return None;
        }
        (ask(sh, &self.signed).await? == self.stranger).then(|| self.signed.base_url())
    }
}
