//! Login weaknesses, tried on a login form: a well-known user name and password that works, answers that tell which
//! user names exist, and no lockout after many wrong passwords. They try passwords, so they run only on a test system
//! or when named, send few attempts per account, and the lockout check only ever tries the second account it is given.

use std::collections::BTreeSet;

use crate::checks::Hit;
use crate::csrf;
use crate::extra::report_at;
use crate::points::Req;
use crate::{Answer, Confidence, Severity, Shared};

pub const DEFAULT_CREDENTIALS: &str = "active-default-credentials";
pub const USER_ENUMERATION: &str = "active-user-enumeration";
pub const NO_LOCKOUT: &str = "active-no-lockout";

/// Never more than five.
const PAIRS: [(&str, &str); 5] = [
    ("admin", "admin"),
    ("admin", "password"),
    ("admin", "admin123"),
    ("root", "root"),
    ("test", "test"),
];

/// Wrong passwords before asking whether the account locked.
const LOCKOUT_TRIES: usize = 10;

struct Form<'a> {
    req: &'a Req,
    user: String,
    pass: String,
    /// The form's page with nothing sent: what it says by itself.
    page: Seen,
    /// The form is shown only to the signed-in user, so it is tried with the scan's login.
    signed: bool,
    /// The anti-forgery token field, when a visitor's attempts need a fresh token each.
    token: Option<csrf::Slot>,
}

/// What an answer says, to compare one attempt with another.
pub(crate) struct Seen {
    status: u16,
    location: String,
    lines: BTreeSet<String>,
    flow: i64,
}

impl Seen {
    pub(crate) fn new(a: &Answer) -> Self {
        Self {
            status: a.status,
            location: a
                .headers
                .iter()
                .find(|(k, _)| k == "location")
                .map(|(_, v)| v.clone())
                .unwrap_or_default(),
            lines: a
                .body
                .split(['\n', '>'])
                .map(str::trim)
                // A token changes with every page.
                .filter(|l| !l.is_empty() && !l.contains("type=\"hidden\"") && !l.contains("type='hidden'"))
                .map(str::to_string)
                .collect(),
            flow: a.flow_id,
        }
    }

    /// The lines here that `other` does not have, not counting an echo of what was typed (`typed` here reads as
    /// `theirs` there).
    fn new_lines(&self, other: &Seen, typed: &str, theirs: &str) -> Vec<&String> {
        self.lines
            .iter()
            .filter(|l| !other.lines.contains(*l) && !other.lines.contains(&l.replace(typed, theirs)))
            .collect()
    }

    /// Whether the two answers differ in more than the echo of `mine` and `theirs`.
    fn differs(&self, mine: &str, other: &Seen, theirs: &str) -> bool {
        self.status != other.status
            || self.location.replace(mine, theirs) != other.location
            || !self.new_lines(other, mine, theirs).is_empty()
            || !other.new_lines(self, theirs, mine).is_empty()
    }

    /// Whether the two answers are the same page, told apart from nothing but numbers (times, counters) and the
    /// lines `again`, a second answer to the same request, shows to vary by themselves.
    pub(crate) fn same_page(&self, again: &Seen, other: &Seen) -> bool {
        let flat = |s: &Seen| -> BTreeSet<String> {
            s.lines
                .iter()
                .map(|l| {
                    l.chars()
                        .map(|c| if c.is_ascii_digit() { '0' } else { c })
                        .collect()
                })
                .collect()
        };
        let (one, two, theirs) = (flat(self), flat(again), flat(other));
        self.status == other.status
            && self.location == other.location
            && theirs.iter().all(|l| one.contains(l) || two.contains(l))
            && one.intersection(&two).all(|l| theirs.contains(l))
    }

    /// The server is pushing back: an answer about too many attempts says nothing about the password. Words the
    /// form's own `page` has already (a menu entry, a help link) say nothing.
    fn pushed_back(&self, page: &Seen) -> bool {
        self.status == 429
            || self.lines.iter().filter(|l| !page.lines.contains(*l)).any(|l| {
                let l = l.to_ascii_lowercase();
                ["too many", "locked", "captcha", "try again later"]
                    .iter()
                    .any(|w| l.contains(w))
            })
    }
}

/// The names of the user and password fields among `params`, when they make a login: one password and one user name.
/// A button carries its own name (`Login=Login`): it is not where the user name goes.
pub fn login_fields(params: &[(String, String)]) -> Option<(String, String)> {
    let secret = |n: &str| {
        let n = n.to_ascii_lowercase();
        n.contains("pass") || n.contains("pwd")
    };
    let mut passwords = params.iter().filter(|(n, _)| secret(n));
    let pass = passwords.next()?.0.clone();
    if passwords.next().is_some() {
        return None;
    }
    let user = ["user", "email", "login", "account", "uid", "name"]
        .iter()
        .find_map(|w| {
            params.iter().find(|(n, v)| {
                let low = n.to_ascii_lowercase();
                !secret(n) && n != v && low.contains(w) && !low.contains("type") && !low.contains("role")
            })
        })?;
    Some((user.0.clone(), pass))
}

/// [`login_fields`] of a request that is a login form, and not a page that makes or changes accounts.
fn fields(req: &Req) -> Option<(String, String)> {
    let params = req.params();
    let url = req.base_url().to_ascii_lowercase();
    let after_host = url.split_once("://").map_or(url.as_str(), |x| x.1);
    let path = after_host.find('/').map_or("", |i| &after_host[i..]);
    let path = path.split('?').next().unwrap_or("");
    let makes_accounts = [
        "register", "signup", "sign-up", "join", "create", "reset", "forgot", "change",
    ]
    .iter()
    .any(|w| path.contains(w))
        || path.split('/').any(|s| matches!(s, "add" | "new" | "users"))
        || params
            .iter()
            .any(|(n, _)| n.to_ascii_lowercase().contains("role"));
    if makes_accounts {
        return None;
    }
    login_fields(&params)
}

fn wrong_password(sh: &Shared) -> String {
    format!("{}-Wrong", sh.marker())
}

/// A wrong password of the same length and kinds of character as `pass`: what a length or strength rule answers to
/// one it answers to the other.
fn like(pass: &str) -> String {
    pass.chars()
        .map(|c| match c {
            'a'..='z' => char::from((c as u8 - b'a' + 7) % 26 + b'a'),
            'A'..='Z' => char::from((c as u8 - b'A' + 7) % 26 + b'A'),
            '0'..='9' => char::from((c as u8 - b'0' + 3) % 10 + b'0'),
            other => other,
        })
        .collect()
}

fn has_password_box(a: &Answer) -> bool {
    let b = a.body.to_ascii_lowercase();
    ["type=password", "type=\"password\"", "type='password'"]
        .iter()
        .any(|t| b.contains(t))
}

/// The request as written, or with the scan's login: a form inside the application is asked for as its user.
async fn bytes_of(sh: &Shared, req: &Req, signed: bool) -> Vec<u8> {
    let raw = req.bytes(None);
    match &sh.session {
        Some(s) if signed => match s.headers().await {
            Ok((identity, _)) => bosun_auth::with_identity(&raw, &identity),
            Err(_) => raw,
        },
        _ => raw,
    }
}

/// The login page, as a visitor sees it when the form is there for one, else with the scan's login.
async fn open<'a>(sh: &Shared, req: &'a Req, user: String, pass: String) -> Option<Form<'a>> {
    let blank = req.as_page_get().without_query();
    let visitor = blank.without_session();
    let anon = sh.send_anonymous(&visitor, visitor.bytes(None)).await?;
    let (mut page, mut signed) = (anon, false);
    if !has_password_box(&page) {
        let own = sh
            .send_anonymous(&blank, bytes_of(sh, &blank, true).await)
            .await?;
        if has_password_box(&own) {
            (page, signed) = (own, true);
        }
    }
    let recorded = req.bytes(None);
    let token =
        csrf::find_slot(&recorded).filter(|s| !signed && csrf::find_token(&page.body, s.name()).is_some());
    Some(Form {
        req,
        user,
        pass,
        page: Seen::new(&page),
        signed,
        token,
    })
}

impl Form<'_> {
    async fn attempt(&self, sh: &Shared, user: &str, pass: &str) -> Option<Seen> {
        let mut req = self.req.set(&self.user, user).set(&self.pass, pass);
        let answer = if self.signed {
            let raw = bytes_of(sh, &req, true).await;
            // A form with a one-time token needs a fresh one for every attempt.
            let (raw, _turn) = Box::pin(sh.with_fresh_token(&req, raw, sh.opts.verify_tls)).await;
            sh.send_anonymous(&req, raw).await
        } else {
            // A visitor's attempt: never with the scan's session, which a sign-in would change.
            req = req.without_session();
            let mut token = None;
            if let Some(slot) = &self.token {
                let blank = req.as_page_get().without_query();
                let page = sh.send_anonymous(&blank, blank.bytes(None)).await?;
                let set = page.headers.iter().filter(|(k, _)| k == "set-cookie");
                req.learn_cookies(set.map(|(_, v)| v.as_str()));
                token = Some((slot, csrf::find_token(&page.body, slot.name())?));
            }
            let mut raw = req.bytes(None);
            if let Some((slot, t)) = token {
                raw = slot.with(&raw, &t);
            }
            sh.send_anonymous(&req, raw).await
        };
        answer.map(|a| Seen::new(&a))
    }

    /// Whether the answer says something about the password: not when the server pushes back, or turns the
    /// request away for its token or its address.
    fn heard(&self, a: &Seen) -> bool {
        !a.pushed_back(&self.page) && !matches!(a.status, 403 | 404 | 405 | 419 | 500..)
    }

    /// The answer to a wrong password for `user`, twice; `None` when the two differ by themselves, the server
    /// pushes back, or the form did nothing with what was sent.
    async fn refusal(&self, sh: &Shared, user: &str) -> Option<Seen> {
        let (a, b) = (wrong_password(sh), wrong_password(sh));
        let first = self.attempt(sh, user, &a).await?;
        let second = self.attempt(sh, user, &b).await?;
        (self.heard(&first)
            && self.heard(&second)
            && !first.differs(&a, &second, &b)
            && first.differs(&a, &self.page, ""))
        .then_some(first)
    }
}

fn found(sh: &Shared, req: &Req, flow: i64, check: &'static str, title: &'static str, payload: String) {
    let (severity, detail, remediation, cwe) = match check {
        DEFAULT_CREDENTIALS => (
            Severity::High,
            "A well-known user name and password signs in: anyone can guess them.",
            "Change the password, and refuse well-known passwords.",
            1392,
        ),
        USER_ENUMERATION => (
            Severity::Low,
            "A wrong password is answered differently for a user name that exists and one that does not, so user names \
             can be found.",
            "Answer every failed sign-in the same way.",
            204,
        ),
        _ => (
            Severity::Medium,
            "Ten wrong passwords for one account changed nothing: passwords can be guessed one after another.",
            "Slow down or lock an account after repeated failures.",
            307,
        ),
    };
    report_at(
        sh,
        req,
        "request".into(),
        flow,
        Hit {
            check,
            title,
            severity,
            confidence: Confidence::Firm,
            payload,
            detail: detail.into(),
            remediation,
            cwe,
        },
    );
}

pub(crate) async fn login_checks(sh: &Shared, req: &Req) {
    let o = &sh.opts;
    let wants = |id: &str| o.enabled(id);
    if !(wants(DEFAULT_CREDENTIALS) || wants(USER_ENUMERATION) || wants(NO_LOCKOUT)) {
        return;
    }
    let Some((user, pass)) = fields(req) else {
        return;
    };
    // Once per page and set of parameters: a form without its button is often ignored where with it it acts.
    if !sh.first_once(&format!("login {}", req.shape()), req) {
        return;
    }
    let Some(form) = open(sh, req, user, pass).await else {
        return;
    };
    // A made-up name: it shows whether the form acts on what is sent, and no account is touched.
    let nobody = format!("{}nobody", sh.marker());
    let Some(unknown) = form.refusal(sh, &nobody).await else {
        return;
    };
    // The attempt limits are for an account, so one form of a server is tried, not each that signs in to it.
    if !sh.first_once("login attempts", req) {
        return;
    }
    // The scan's own account is never tried. Signed in under a name nobody told us, no well-known name is.
    let ours = |user: &str| match &o.own_user {
        Some(own) => own.eq_ignore_ascii_case(user),
        None => sh.session.is_some(),
    };
    let mut admin = None;
    if wants(USER_ENUMERATION) && !ours("admin") {
        admin = form.refusal(sh, "admin").await;
        if let Some(known) = &admin
            && known.differs("admin", &unknown, &nobody)
            // Again, so that a page that changes by itself is not taken for an answer about the name.
            && let Some(later) = form.refusal(sh, &nobody).await
            && known.differs("admin", &later, &nobody)
        {
            found(
                sh,
                req,
                known.flow,
                USER_ENUMERATION,
                "User names can be told apart",
                format!("admin / {nobody}"),
            );
        }
    }
    if wants(DEFAULT_CREDENTIALS) {
        for (user, pass) in PAIRS {
            if ours(user) {
                continue;
            }
            // The refusal to compare with: the name's own when it is known, else the made-up name's.
            let (refused, name) = match &admin {
                Some(a) if user == "admin" => (a, user),
                _ => (&unknown, nobody.as_str()),
            };
            let Some(got) = form.attempt(sh, user, pass).await else {
                return;
            };
            if !form.heard(&got) {
                if got.pushed_back(&form.page) {
                    break;
                }
                continue;
            }
            let signed_in = got.status < 400
                && (got.status != refused.status
                    || got.location != refused.location
                    || !got.new_lines(refused, user, name).is_empty());
            if !signed_in {
                continue;
            }
            // A wrong password of the same shape is refused differently, and the right one twice the same.
            let wrong = like(pass);
            let (Some(control), Some(twice)) = (
                form.attempt(sh, user, &wrong).await,
                form.attempt(sh, user, pass).await,
            ) else {
                return;
            };
            if !form.heard(&twice) || twice.differs(pass, &got, pass) || !got.differs(pass, &control, &wrong)
            {
                continue;
            }
            found(
                sh,
                req,
                got.flow,
                DEFAULT_CREDENTIALS,
                "Default user name and password accepted",
                format!("{user} / {pass}"),
            );
            break;
        }
    }
    if wants(NO_LOCKOUT)
        && let Some(user) = &o.lockout_user
        && !ours_by_name(o, user)
    {
        let first_pass = wrong_password(sh);
        let Some(first) = form.attempt(sh, user, &first_pass).await else {
            return;
        };
        if !form.heard(&first) || !first.differs(&first_pass, &form.page, "") {
            return;
        }
        let mut last = None;
        let mut last_pass = String::new();
        for _ in 0..LOCKOUT_TRIES {
            last_pass = wrong_password(sh);
            match form.attempt(sh, user, &last_pass).await {
                Some(a) if form.heard(&a) => last = Some(a),
                _ => return,
            }
        }
        if let Some(last) = last
            && !last.differs(&last_pass, &first, &first_pass)
        {
            found(
                sh,
                req,
                last.flow,
                NO_LOCKOUT,
                "No lockout after wrong passwords",
                format!("{user}: {} wrong passwords", LOCKOUT_TRIES + 1),
            );
        }
    }
}

fn ours_by_name(o: &crate::Options, user: &str) -> bool {
    o.own_user
        .as_deref()
        .is_some_and(|own| own.eq_ignore_ascii_case(user))
}
