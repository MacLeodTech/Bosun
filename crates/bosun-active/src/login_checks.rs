//! Login weaknesses, tried on a login form: a well-known user name and password that works, answers that tell which
//! user names exist, and no lockout after many wrong passwords. They try passwords, so they run only on a test system
//! or when named, send few attempts per account, and the lockout check only ever tries the second account it is given.

use std::collections::BTreeSet;

use crate::checks::Hit;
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
}

/// What an answer says, to compare one attempt with another.
struct Seen {
    status: u16,
    location: String,
    lines: BTreeSet<String>,
    flow: i64,
}

impl Seen {
    fn new(a: &Answer) -> Self {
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

/// The names of the user and password fields, when the request is a login form: one password, one user name, and not a page that
/// makes or changes accounts.
fn fields(req: &Req) -> Option<(String, String)> {
    let params = req.params();
    let path = req.base_url().to_ascii_lowercase();
    if [
        "register", "signup", "sign-up", "join", "create", "reset", "forgot", "change",
    ]
    .iter()
    .any(|w| path.contains(w))
    {
        return None;
    }
    let mut passwords = params.iter().filter(|(n, _)| {
        let n = n.to_ascii_lowercase();
        n.contains("pass") || n.contains("pwd")
    });
    let pass = passwords.next()?.0.clone();
    if passwords.next().is_some() {
        return None;
    }
    // A button carries its own name (`Login=Login`): it is not where the user name goes.
    let user = ["user", "email", "login", "account", "uid", "name"]
        .iter()
        .find_map(|w| {
            params
                .iter()
                .find(|(n, v)| *n != pass && n != v && n.to_ascii_lowercase().contains(w))
        })?;
    Some((user.0.clone(), pass))
}

fn wrong_password(sh: &Shared) -> String {
    format!("{}-Wrong", sh.marker())
}

/// A login form inside the application is asked for as the signed-in user.
async fn signed(sh: &Shared, req: &Req) -> Vec<u8> {
    let raw = req.bytes(None);
    match &sh.session {
        Some(s) => match s.headers().await {
            Ok((identity, _)) => bosun_auth::with_identity(&raw, &identity),
            Err(_) => raw,
        },
        None => raw,
    }
}

impl Form<'_> {
    async fn attempt(&self, sh: &Shared, user: &str, pass: &str) -> Option<Seen> {
        let req = self.req.set(&self.user, user).set(&self.pass, pass);
        let raw = signed(sh, &req).await;
        // A form with a one-time token needs a fresh one for every attempt.
        let (raw, _turn) = Box::pin(sh.with_fresh_token(&req, raw, sh.opts.verify_tls)).await;
        sh.send_anonymous(&req, raw).await.map(|a| Seen::new(&a))
    }

    /// An attempt's answer, unless the server pushes back.
    fn heard(&self, a: &Seen) -> bool {
        !a.pushed_back(&self.page)
    }

    /// The answer to a wrong password for `user`, twice; `None` when the two differ by themselves or the server
    /// pushes back.
    async fn refusal(&self, sh: &Shared, user: &str) -> Option<Seen> {
        let (a, b) = (wrong_password(sh), wrong_password(sh));
        let first = self.attempt(sh, user, &a).await?;
        let second = self.attempt(sh, user, &b).await?;
        // An answer like the page itself means the form did nothing with what was sent.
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
    let blank = req.as_page_get().without_query();
    let Some(page) = sh.send_anonymous(&blank, signed(sh, &blank).await).await else {
        return;
    };
    let form = Form {
        req,
        user,
        pass,
        page: Seen::new(&page),
    };
    let mut refusals: Vec<(&str, Option<Seen>)> = Vec::new();
    if wants(USER_ENUMERATION) {
        let nobody = format!("{}nobody", sh.marker());
        let known = form.refusal(sh, "admin").await;
        let unknown = form.refusal(sh, &nobody).await;
        // Again, so that a page that changes by itself is not taken for an answer about the name.
        let again = form.refusal(sh, "admin").await;
        if let (Some(known), Some(unknown), Some(again)) = (&known, &unknown, &again)
            && known.differs("admin", unknown, &nobody)
            && !known.differs("admin", again, "admin")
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
        refusals.push(("admin", known));
    }
    if wants(DEFAULT_CREDENTIALS) {
        for (user, pass) in PAIRS {
            if !refusals.iter().any(|(u, _)| *u == user) {
                let r = form.refusal(sh, user).await;
                refusals.push((user, r));
            }
            let Some(Some(refused)) = refusals.iter().find(|(u, _)| *u == user).map(|(_, r)| r) else {
                continue;
            };
            let Some(got) = form.attempt(sh, user, pass).await else {
                return;
            };
            if !form.heard(&got) {
                break;
            }
            let signed_in = !matches!(got.status, 401 | 403 | 500..)
                && (got.status != refused.status
                    || got.location != refused.location
                    || !got.new_lines(refused, pass, "").is_empty());
            if !signed_in {
                continue;
            }
            // Twice the same, and a wrong password for the same name is still refused.
            let (Some(twice), Some(control)) =
                (form.attempt(sh, user, pass).await, form.refusal(sh, user).await)
            else {
                return;
            };
            if !form.heard(&twice) || twice.differs(pass, &got, pass) || control.differs("", refused, "") {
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
