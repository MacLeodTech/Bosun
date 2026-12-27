//! The passive checks: built-in YAML checks (`builtin/`) and the ones that need code (mixed content, vulnerable
//! JavaScript libraries, JWTs, caching, open-redirect hints). The header, cookie, CSP, CORS and directory-listing
//! rules live in `bosun-scan`. Each reads one recorded flow; none sends anything.

use std::sync::LazyLock;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bosun_model::FlowDetail;
use bosun_store::{Confidence, Evidence, EvidencePart, NewIssue, Severity};
use regex::bytes::Regex;

use crate::head::Head;
use crate::issue::{Spec, base_path, make};
use crate::lang::{Compiled, Message, parse};

const BODY_LIMIT: usize = 1 << 20;

static BUILTIN: LazyLock<Vec<Compiled>> = LazyLock::new(|| {
    [
        include_str!("builtin/stack-trace-disclosure.yaml"),
        include_str!("builtin/sql-error-disclosure.yaml"),
        include_str!("builtin/private-ip-disclosure.yaml"),
        include_str!("builtin/aws-access-key-id.yaml"),
        include_str!("builtin/debug-page.yaml"),
        include_str!("builtin/email-disclosure.yaml"),
        include_str!("builtin/suspicious-comments.yaml"),
        include_str!("builtin/sensitive-info-in-url.yaml"),
        include_str!("builtin/php-source-disclosure.yaml"),
        include_str!("builtin/x-aspnet-version-header.yaml"),
        include_str!("builtin/x-debug-token-header.yaml"),
        include_str!("builtin/backend-server-disclosure.yaml"),
        include_str!("builtin/java-serialized-object.yaml"),
        include_str!("builtin/application-error-disclosure.yaml"),
        include_str!("builtin/server-page-source-disclosure.yaml"),
        include_str!("builtin/git-metadata-disclosure.yaml"),
        include_str!("builtin/loosely-scoped-cookie.yaml"),
        include_str!("builtin/password-autocomplete.yaml"),
        include_str!("builtin/sri-missing.yaml"),
        include_str!("builtin/big-redirect.yaml"),
        include_str!("builtin/source-map-disclosure.yaml"),
        include_str!("builtin/package-file-disclosure.yaml"),
        include_str!("builtin/reverse-tabnabbing.yaml"),
        include_str!("builtin/token-in-browser-storage.yaml"),
        include_str!("builtin/subdomain-takeover.yaml"),
        include_str!("builtin/open-cloud-storage.yaml"),
    ]
    .iter()
    .filter_map(|t| parse(t).ok())
    .collect()
});

/// The built-in YAML checks.
pub fn builtin() -> &'static [Compiled] {
    &BUILTIN
}

/// Rule ids of the checks written in code.
pub const CODE_RULES: &[&str] = &[
    "mixed-content-active",
    "mixed-content-passive",
    "vulnerable-js-library",
    "jwt-alg-none",
    "jwt-no-expiry",
    "jwt-weak-secret",
    "jwt-sensitive-claim",
    "cacheable-sensitive-response",
    "open-redirect-hint",
    "cleartext-credentials",
];

/// The ids of every check in this crate, for filters and docs.
pub fn all_ids() -> Vec<String> {
    builtin()
        .iter()
        .map(|c| c.check.id.clone())
        .chain(CODE_RULES.iter().map(|s| (*s).to_string()))
        .collect()
}

struct Code {
    rule: &'static str,
    title: &'static str,
    severity: Severity,
    confidence: Confidence,
    remediation: &'static str,
    cwe: &'static [u32],
    owasp: &'static [&'static str],
}

const MIXED_ACTIVE: Code = Code {
    rule: "mixed-content-active",
    title: "HTTPS page loads a script, frame or stylesheet over HTTP",
    severity: Severity::Medium,
    confidence: Confidence::Firm,
    remediation: "Load every sub-resource over HTTPS (or with a scheme-relative URL), and consider `upgrade-insecure-requests`.",
    cwe: &[319],
    owasp: &["A02:2021 Cryptographic Failures"],
};
const MIXED_PASSIVE: Code = Code {
    rule: "mixed-content-passive",
    title: "HTTPS page loads an image over HTTP",
    severity: Severity::Info,
    confidence: Confidence::Firm,
    remediation: "Load images over HTTPS.",
    cwe: &[319],
    owasp: &["A02:2021 Cryptographic Failures"],
};
const VULN_JS: Code = Code {
    rule: "vulnerable-js-library",
    title: "JavaScript library with known vulnerabilities",
    severity: Severity::Medium,
    confidence: Confidence::Firm,
    remediation: "Upgrade the library to a release that is not listed as vulnerable.",
    cwe: &[1104],
    owasp: &["A06:2021 Vulnerable and Outdated Components"],
};
const JWT_NONE: Code = Code {
    rule: "jwt-alg-none",
    title: "JWT with the `none` algorithm (unsigned)",
    severity: Severity::High,
    confidence: Confidence::Firm,
    remediation: "Reject unsigned tokens: require a signature and fix the accepted algorithms on the server.",
    cwe: &[347],
    owasp: &[
        "A02:2021 Cryptographic Failures",
        "A07:2021 Identification and Authentication Failures",
    ],
};
const JWT_EXP: Code = Code {
    rule: "jwt-no-expiry",
    title: "JWT without an expiry (`exp`)",
    severity: Severity::Low,
    confidence: Confidence::Tentative,
    remediation: "Give tokens a short `exp` and refresh them.",
    cwe: &[613],
    owasp: &["A07:2021 Identification and Authentication Failures"],
};
const JWT_WEAK: Code = Code {
    rule: "jwt-weak-secret",
    title: "JWT signed with a guessable secret",
    severity: Severity::High,
    confidence: Confidence::Certain,
    remediation: "Sign tokens with a random secret of at least 256 bits (or an asymmetric key), rotate the secret that was guessed, and treat every token signed with it as forgeable.",
    cwe: &[521, 347],
    owasp: &[
        "A02:2021 Cryptographic Failures",
        "A07:2021 Identification and Authentication Failures",
    ],
};
const JWT_CLAIM: Code = Code {
    rule: "jwt-sensitive-claim",
    title: "JWT payload carries a secret-looking claim",
    severity: Severity::Medium,
    confidence: Confidence::Tentative,
    remediation: "A JWT payload is readable by anyone who holds it: keep passwords and secrets out of it.",
    cwe: &[200],
    owasp: &["A02:2021 Cryptographic Failures"],
};
const CACHEABLE: Code = Code {
    rule: "cacheable-sensitive-response",
    title: "Response to an authenticated request can be cached",
    severity: Severity::Low,
    confidence: Confidence::Tentative,
    remediation: "Send `Cache-Control: no-store` (or at least `private`) on responses that depend on a login.",
    cwe: &[525],
    owasp: &["A04:2021 Insecure Design"],
};
const CLEARTEXT: Code = Code {
    rule: "cleartext-credentials",
    title: "Credentials sent or asked for over plain HTTP",
    severity: Severity::Medium,
    confidence: Confidence::Firm,
    remediation: "Serve the whole site over HTTPS, redirect HTTP to it and send `Strict-Transport-Security`.",
    cwe: &[319],
    owasp: &["A02:2021 Cryptographic Failures"],
};
const OPEN_REDIRECT: Code = Code {
    rule: "open-redirect-hint",
    title: "Redirect target taken from a request parameter",
    severity: Severity::Low,
    confidence: Confidence::Tentative,
    remediation: "Redirect only to paths on this site or to a fixed list of hosts; never to a URL taken from the request.",
    cwe: &[601],
    owasp: &["A01:2021 Broken Access Control"],
};

struct Ctx<'a> {
    flow: &'a FlowDetail,
    resp: &'a [u8],
    rh: Head<'a>,
    qh: Head<'a>,
    now: i64,
    out: Vec<NewIssue>,
}

impl Ctx<'_> {
    fn emit(&mut self, c: &Code, key: &str, detail: String, evidence: Vec<Evidence>) {
        let owasp: Vec<String> = c.owasp.iter().map(|s| (*s).into()).collect();
        let spec = Spec {
            rule: c.rule,
            title: c.title,
            severity: c.severity,
            confidence: c.confidence,
            remediation: c.remediation,
            cwe: c.cwe,
            owasp: &owasp,
        };
        self.out
            .push(make(self.flow, &spec, key, detail, evidence, self.now));
    }

    fn content_type(&self) -> String {
        self.rh
            .get("content-type")
            .map_or(String::new(), |h| h.value.to_ascii_lowercase())
    }

    /// The body when it can be read as stored: not compressed, at most the limit. `(start, bytes)`.
    fn body(&self) -> Option<(usize, &[u8])> {
        if let Some(e) = self.rh.get("content-encoding")
            && !e.value.is_empty()
            && !e.value.eq_ignore_ascii_case("identity")
        {
            return None;
        }
        let b = self.resp.get(self.rh.body..)?;
        Some((self.rh.body, &b[..b.len().min(BODY_LIMIT)]))
    }
}

fn ev(part: EvidencePart, start: usize, end: usize) -> Evidence {
    Evidence {
        part,
        start: start as u64,
        end: end as u64,
    }
}

macro_rules! re {
    ($name:ident, $pat:expr) => {
        static $name: LazyLock<Regex> = LazyLock::new(|| Regex::new($pat).expect("a fixed pattern"));
    };
}

re!(
    MIXED_SCRIPT,
    r#"(?i)<(?:script|iframe)\b[^>]{0,500}?\bsrc\s*=\s*["']?(http://[^"'\s>]{1,300})"#
);
re!(
    MIXED_CSS,
    r#"(?i)<link\b[^>]{0,500}?rel\s*=\s*["']?stylesheet[^>]{0,500}?href\s*=\s*["']?(http://[^"'\s>]{1,300})"#
);
re!(
    MIXED_IMG,
    r#"(?i)<img\b[^>]{0,500}?\bsrc\s*=\s*["']?(http://[^"'\s>]{1,300})"#
);
re!(
    SCRIPT_SRC,
    r#"(?i)<script\b[^>]{0,500}?\bsrc\s*=\s*["']?([^"'\s>]{1,300})"#
);
re!(JWT, r"eyJ[A-Za-z0-9_-]{4,}\.eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]*");

/// `http://host/path?x` becomes `host`: the part that is safe to show.
fn url_host(u: &str) -> &str {
    let r = u
        .strip_prefix("http://")
        .or_else(|| u.strip_prefix("https://"))
        .or_else(|| u.strip_prefix("//"))
        .unwrap_or(u);
    r.split(['/', '?', '#', ':', '@']).next().unwrap_or("")
}

fn mixed_content(c: &mut Ctx<'_>, html: bool) {
    if !html || c.flow.summary.scheme.as_str() != "https" {
        return;
    }
    let Some((base, body)) = c.body() else { return };
    let mut found: Vec<(&Code, usize, usize, String)> = Vec::new();
    for (re, code) in [
        (&MIXED_SCRIPT, &MIXED_ACTIVE),
        (&MIXED_CSS, &MIXED_ACTIVE),
        (&MIXED_IMG, &MIXED_PASSIVE),
    ] {
        for cap in re.captures_iter(body).take(8) {
            let (Some(m), Some(u)) = (cap.get(0), cap.get(1)) else {
                continue;
            };
            let host = url_host(&String::from_utf8_lossy(u.as_bytes()))
                .chars()
                .take(100)
                .collect();
            found.push((code, m.start(), m.end(), host));
        }
    }
    let key = base_path(c.flow).to_string();
    for (code, s, e, host) in found {
        let e = e.min(s + 200);
        c.emit(
            code,
            &format!("{key}|{host}"),
            format!("The page loads a resource from `http://{host}`."),
            vec![ev(EvidencePart::Response, base + s, base + e)],
        );
    }
}

struct Lib {
    name: &'static str,
    /// A file name or path with the version in group 1.
    uri: &'static str,
    /// A header comment with the version in group 1.
    content: &'static str,
    /// Vulnerable ranges: from (included) up to (excluded).
    ranges: &'static [([u32; 3], [u32; 3])],
    issue: &'static str,
    severity: Severity,
}

/// A hand-kept table in the style of Retire.js (Apache-2.0 data model, our own entries): library, how to
/// recognise its version, the vulnerable range and the advisory. Grow it by adding rows.
const LIBS: &[Lib] = &[
    Lib {
        name: "jquery",
        uri: r"(?i)jquery[-.](\d+\.\d+\.\d+)(?:\.min)?\.js|/jquery/(\d+\.\d+\.\d+)/",
        content: r"jQuery (?:JavaScript Library )?v(\d+\.\d+\.\d+)",
        ranges: &[([0, 0, 0], [3, 5, 0])],
        issue: "XSS through htmlPrefilter (CVE-2020-11022, CVE-2020-11023); fixed in 3.5.0",
        severity: Severity::Medium,
    },
    Lib {
        name: "angularjs",
        uri: r"(?i)angular(?:js)?[-.](\d+\.\d+\.\d+)(?:\.min)?\.js|/angularjs/(\d+\.\d+\.\d+)/",
        content: r"AngularJS v(\d+\.\d+\.\d+)",
        ranges: &[([0, 0, 0], [1, 8, 0])],
        issue: "XSS and ReDoS issues (CVE-2020-7676 and others); AngularJS 1.x is end of life",
        severity: Severity::Medium,
    },
    Lib {
        name: "bootstrap",
        uri: r"(?i)bootstrap[-.](\d+\.\d+\.\d+)(?:\.min)?\.js|/bootstrap/(\d+\.\d+\.\d+)/",
        content: r"Bootstrap v(\d+\.\d+\.\d+)",
        ranges: &[([0, 0, 0], [3, 4, 1]), ([4, 0, 0], [4, 3, 1])],
        issue: "XSS in the tooltip and popover data attributes (CVE-2019-8331); fixed in 3.4.1 and 4.3.1",
        severity: Severity::Medium,
    },
    Lib {
        name: "lodash",
        uri: r"(?i)lodash[-.](\d+\.\d+\.\d+)(?:\.min)?\.js|/lodash\.js/(\d+\.\d+\.\d+)/",
        content: r"(?i)lodash (?:v)?(\d+\.\d+\.\d+)",
        ranges: &[([0, 0, 0], [4, 17, 21])],
        issue: "Prototype pollution and command injection (CVE-2020-8203, CVE-2021-23337); fixed in 4.17.21",
        severity: Severity::High,
    },
    Lib {
        name: "moment",
        uri: r"(?i)moment[-.](\d+\.\d+\.\d+)(?:\.min)?\.js|/moment\.js/(\d+\.\d+\.\d+)/",
        content: r"(?s)moment\.js.{0,60}?version\s*:\s*(\d+\.\d+\.\d+)",
        ranges: &[([0, 0, 0], [2, 29, 4])],
        issue: "ReDoS and path traversal (CVE-2022-24785, CVE-2022-31129); fixed in 2.29.4",
        severity: Severity::Medium,
    },
    Lib {
        name: "handlebars",
        uri: r"(?i)handlebars[-.](\d+\.\d+\.\d+)(?:\.min)?\.js|/handlebars\.js/(\d+\.\d+\.\d+)/",
        content: r"(?i)handlebars v(\d+\.\d+\.\d+)",
        ranges: &[([0, 0, 0], [4, 7, 7])],
        issue: "Remote code execution through templates (CVE-2021-23369, CVE-2021-23383); fixed in 4.7.7",
        severity: Severity::High,
    },
    Lib {
        name: "jquery-ui",
        uri: r"(?i)jquery-ui[-.](\d+\.\d+\.\d+)(?:\.min)?\.js|/jqueryui/(\d+\.\d+\.\d+)/",
        content: r"jQuery UI(?: -)? v(\d+\.\d+\.\d+)",
        ranges: &[([0, 0, 0], [1, 13, 2])],
        issue: "XSS in the checkboxradio widget (CVE-2022-31160); fixed in 1.13.2",
        severity: Severity::Medium,
    },
    Lib {
        name: "underscore",
        uri: r"(?i)underscore[-.](\d+\.\d+\.\d+)(?:\.min)?\.js|/underscore\.js/(\d+\.\d+\.\d+)/",
        content: r"Underscore\.js (\d+\.\d+\.\d+)",
        ranges: &[([1, 3, 2], [1, 12, 1])],
        issue: "Arbitrary code execution through the template function (CVE-2021-23358); fixed in 1.12.1 and 1.13.0",
        severity: Severity::High,
    },
    Lib {
        name: "dompurify",
        uri: r"(?i)(?:dompurify|purify)[-.](\d+\.\d+\.\d+)(?:\.min)?\.js|/dompurify/(\d+\.\d+\.\d+)/",
        content: r"DOMPurify (\d+\.\d+\.\d+)",
        ranges: &[([0, 0, 0], [2, 5, 4]), ([3, 0, 0], [3, 1, 3])],
        issue: "Sanitizer bypass and XSS (CVE-2024-45801, CVE-2024-47875); fixed in 2.5.4 and 3.1.3",
        severity: Severity::High,
    },
    Lib {
        name: "axios",
        uri: r"(?i)axios[-.](\d+\.\d+\.\d+)(?:\.min)?\.js|/axios/(\d+\.\d+\.\d+)/",
        content: r"Axios v(\d+\.\d+\.\d+)",
        ranges: &[([0, 0, 0], [0, 21, 1])],
        issue: "Server-side request forgery through redirects (CVE-2020-28168); fixed in 0.21.1",
        severity: Severity::Medium,
    },
    Lib {
        name: "vue",
        uri: r"(?i)vue[-.](\d+\.\d+\.\d+)(?:\.min|\.runtime(?:\.min)?)?\.js|/vue/(\d+\.\d+\.\d+)/",
        content: r"Vue\.js v(\d+\.\d+\.\d+)",
        ranges: &[([2, 0, 0], [3, 0, 0])],
        issue: "Vue 2 is end of life and has an unfixed ReDoS in its template parser (CVE-2024-9506); move to Vue 3",
        severity: Severity::Low,
    },
    Lib {
        name: "jquery-validation",
        uri: r"(?i)jquery[-.]validat(?:e|ion)[-.](\d+\.\d+\.\d+)(?:\.min)?\.js|/jquery-validate/(\d+\.\d+\.\d+)/",
        content: r"jQuery Validation Plugin - v(\d+\.\d+\.\d+)",
        ranges: &[([0, 0, 0], [1, 20, 0])],
        issue: "ReDoS in the url and url2 validators (CVE-2021-21252, CVE-2021-43306, CVE-2022-31147) and XSS through showLabel (CVE-2025-3573); fixed in 1.20.0",
        severity: Severity::High,
    },
    Lib {
        name: "knockout",
        uri: r"(?i)knockout[-.](?:min[-.])?(\d+\.\d+\.\d+)(?:\.debug|\.min)?\.js|/knockout/(\d+\.\d+\.\d+)/",
        content: r"Knockout JavaScript library v(\d+\.\d+\.\d+)",
        ranges: &[([0, 0, 0], [3, 5, 0])],
        issue: "XSS through the html binding and component templates (CVE-2019-14862); fixed in 3.5.0",
        severity: Severity::Medium,
    },
    Lib {
        name: "chartjs",
        uri: r"(?i)chart(?:\.js)?[-.](\d+\.\d+\.\d+)(?:\.min)?\.js|/chart\.js/(\d+\.\d+\.\d+)/",
        content: r"Chart\.js v(\d+\.\d+\.\d+)",
        ranges: &[([0, 0, 0], [2, 9, 4])],
        issue: "Prototype pollution in the merge helpers (CVE-2020-7746); fixed in 2.9.4",
        severity: Severity::High,
    },
    Lib {
        name: "marked",
        uri: r"(?i)marked[-.](\d+\.\d+\.\d+)(?:\.min)?\.js|/marked/(\d+\.\d+\.\d+)/",
        content: r"marked v(\d+\.\d+\.\d+)",
        ranges: &[([0, 0, 0], [4, 0, 10])],
        issue: "ReDoS in the inline and block rules (CVE-2022-21680, CVE-2022-21681); fixed in 4.0.10",
        severity: Severity::High,
    },
    Lib {
        name: "datatables",
        uri: r"(?i)(?:jquery\.)?datatables[-.](\d+\.\d+\.\d+)(?:\.min)?\.js|/datatables/(\d+\.\d+\.\d+)/",
        content: r"DataTables (\d+\.\d+\.\d+)",
        ranges: &[([0, 0, 0], [1, 11, 3])],
        issue: "Prototype pollution through the extend helper (CVE-2020-28458) and XSS in the table options (CVE-2021-23445); fixed in 1.11.3",
        severity: Severity::High,
    },
    Lib {
        name: "mathjax",
        uri: r"(?i)mathjax[-.](\d+\.\d+\.\d+)(?:\.min)?\.js|/mathjax/(\d+\.\d+\.\d+)/",
        content: r"MathJax v(\d+\.\d+\.\d+)",
        ranges: &[([0, 0, 0], [2, 7, 10])],
        issue: "Cross-site scripting through the \\unicode macro (CVE-2018-1999024) and ReDoS (CVE-2023-39663); fixed in 2.7.10",
        severity: Severity::High,
    },
    Lib {
        name: "prism",
        uri: r"(?i)prism[-.](\d+\.\d+\.\d+)(?:\.min)?\.js|/prism/(\d+\.\d+\.\d+)/",
        content: r"PrismJS (\d+\.\d+\.\d+)",
        ranges: &[([0, 0, 0], [1, 25, 0])],
        issue: "ReDoS in the command-line plugin (CVE-2021-3801); fixed in 1.25.0",
        severity: Severity::Low,
    },
];

static LIB_RES: LazyLock<Vec<(Regex, Regex)>> = LazyLock::new(|| {
    LIBS.iter()
        .map(|l| {
            (
                Regex::new(l.uri).expect("a fixed pattern"),
                Regex::new(l.content).expect("a fixed pattern"),
            )
        })
        .collect()
});

fn version(s: &[u8]) -> Option<[u32; 3]> {
    let s = std::str::from_utf8(s).ok()?;
    let mut it = s.split('.').map(|p| p.parse::<u32>().ok());
    Some([it.next()??, it.next()??, it.next()??])
}

/// The version in whichever capture group matched.
fn captured(re: &Regex, hay: &[u8]) -> Option<([u32; 3], usize, usize)> {
    let c = re.captures(hay)?;
    let g = (1..c.len()).find_map(|i| c.get(i))?;
    Some((version(g.as_bytes())?, g.start(), g.end()))
}

fn vulnerable_js(c: &mut Ctx<'_>, html: bool) {
    let mut found: Vec<(usize, [u32; 3], Evidence)> = Vec::new();
    let Some((base, body)) = c.body() else { return };
    if html {
        for cap in SCRIPT_SRC.captures_iter(body).take(64) {
            let Some(src) = cap.get(1) else { continue };
            for (i, (uri, _)) in LIB_RES.iter().enumerate() {
                let s = src.as_bytes();
                let path = &s[..s.iter().position(|b| matches!(b, b'?' | b'#')).unwrap_or(s.len())];
                if let Some((v, _, _)) = captured(uri, path) {
                    found.push((
                        i,
                        v,
                        ev(EvidencePart::Response, base + src.start(), base + src.end()),
                    ));
                }
            }
        }
    } else {
        let ct = c.content_type();
        let p = base_path(c.flow).to_ascii_lowercase();
        if !(ct.contains("javascript") || p.ends_with(".js")) {
            return;
        }
        let head = &body[..body.len().min(4096)];
        for (i, (uri, content)) in LIB_RES.iter().enumerate() {
            if let Some((v, s, e)) = captured(content, head) {
                found.push((i, v, ev(EvidencePart::Response, base + s, base + e)));
            } else if let Some((v, _, _)) = captured(uri, p.as_bytes()) {
                found.push((i, v, ev(EvidencePart::Response, base, base)));
            }
        }
    }
    for (i, v, e) in found {
        let lib = &LIBS[i];
        if !lib.ranges.iter().any(|(lo, hi)| v >= *lo && v < *hi) {
            continue;
        }
        let ver = format!("{}.{}.{}", v[0], v[1], v[2]);
        let evidence = if e.start == e.end { vec![] } else { vec![e] };
        let mut code = VULN_JS;
        code.severity = lib.severity;
        c.emit(
            &code,
            &format!("{}|{ver}", lib.name),
            format!("{} {ver}: {}.", lib.name, lib.issue),
            evidence,
        );
    }
}

/// Secrets common enough to try before the public list, some of which it lacks.
const COMMON_SECRETS: &[&str] = &[
    "",
    "secret",
    "Secret",
    "secretkey",
    "secret-key",
    "secret_key",
    "mysecret",
    "my-secret",
    "my_secret",
    "mysecretkey",
    "jwtsecret",
    "jwt-secret",
    "jwt_secret",
    "jwt",
    "key",
    "password",
    "passw0rd",
    "123456",
    "12345678",
    "changeme",
    "admin",
    "test",
    "testing",
    "default",
    "supersecret",
    "super-secret",
    "your-256-bit-secret",
    "your-secret",
    "your_secret_key",
    "s3cr3t",
    "shhhhh",
    "HS256-secret",
    "jwtSecret",
    "qwerty",
    "letmein",
    "token",
];

/// The secrets a token's HMAC signature is tried against: the common ones, then a public list
/// (`builtin/jwt-secrets.LICENSE`). A weak key is found offline, nothing is sent.
pub fn jwt_secrets() -> &'static [&'static str] {
    static ALL: std::sync::LazyLock<Vec<&'static str>> = std::sync::LazyLock::new(|| {
        COMMON_SECRETS
            .iter()
            .copied()
            .chain(include_str!("builtin/jwt-secrets.txt").lines())
            .collect()
    });
    &ALL
}

/// The most tokens whose verdict is remembered; the memory is emptied when it is full.
const REMEMBERED_TOKENS: usize = 1024;

/// A signing input longer than this is tried against the short list only. The target chooses the length, and every
/// secret costs a pass over all of it.
const LONG_TOKEN: usize = 8 * 1024;

/// The secret of [`jwt_secrets`] that `sig` is the HMAC of `signing_input` with, for an `HS256`, `HS384` or `HS512`
/// algorithm name. A session's token comes with every request and trying the whole list takes milliseconds, so the
/// answer for a token is remembered.
pub fn weak_jwt_secret(alg: &str, signing_input: &str, sig: &[u8]) -> Option<&'static str> {
    use sha2::{Digest, Sha256};
    type Verdicts = std::collections::HashMap<[u8; 32], Option<&'static str>>;
    static SEEN: std::sync::LazyLock<std::sync::Mutex<Verdicts>> = std::sync::LazyLock::new(Default::default);
    let mut id = Sha256::new();
    // Neither an algorithm name nor a token holds a NUL, so the three parts cannot run into each other.
    for part in [alg.as_bytes(), signing_input.as_bytes(), sig] {
        id.update(part);
        id.update([0]);
    }
    let id: [u8; 32] = id.finalize().into();
    let seen = || SEEN.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(known) = seen().get(&id) {
        return *known;
    }
    let found = search_secrets(alg, signing_input, sig);
    let mut seen = seen();
    if seen.len() >= REMEMBERED_TOKENS {
        seen.clear();
    }
    seen.insert(id, found);
    found
}

fn search_secrets(alg: &str, signing_input: &str, sig: &[u8]) -> Option<&'static str> {
    use hmac::{Hmac, KeyInit, Mac};
    use sha2::{Sha256, Sha384, Sha512};
    let secrets = if signing_input.len() > LONG_TOKEN {
        COMMON_SECRETS
    } else {
        jwt_secrets()
    };
    macro_rules! find {
        ($h:ty) => {
            secrets.iter().copied().find(|s| {
                <Hmac<$h> as KeyInit>::new_from_slice(s.as_bytes()).is_ok_and(|mut m| {
                    m.update(signing_input.as_bytes());
                    m.verify_slice(sig).is_ok()
                })
            })
        };
    }
    // A signature of the wrong length verifies with no secret.
    match (alg, sig.len()) {
        ("HS256", 32) => find!(Sha256),
        ("HS384", 48) => find!(Sha384),
        ("HS512", 64) => find!(Sha512),
        _ => None,
    }
}

fn jwt(c: &mut Ctx<'_>) {
    let mut found: Vec<(EvidencePart, usize, usize)> = Vec::new();
    let qbody = c.qh.body.min(c.flow.request.len());
    for m in JWT.find_iter(&c.flow.request[..qbody]).take(4) {
        found.push((EvidencePart::Request, m.start(), m.end()));
    }
    if let Some((base, body)) = c.body() {
        let head = &c.resp[..c.rh.body.min(c.resp.len())];
        for m in JWT.find_iter(head).take(4) {
            found.push((EvidencePart::Response, m.start(), m.end()));
        }
        for m in JWT.find_iter(body).take(4) {
            found.push((EvidencePart::Response, base + m.start(), base + m.end()));
        }
    }
    let key = base_path(c.flow).to_string();
    for (part, s, e) in found.into_iter().take(8) {
        let raw = if part == EvidencePart::Request {
            &c.flow.request[s..e]
        } else {
            &c.resp[s..e]
        };
        let text = String::from_utf8_lossy(raw).into_owned();
        let mut it = text.split('.');
        let decode = |p: Option<&str>| -> Option<serde_json::Value> {
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(p?).ok()?).ok()
        };
        let (Some(h), Some(p)) = (decode(it.next()), decode(it.next())) else {
            continue;
        };
        let evidence = vec![ev(part, s, e)];
        let alg = h.get("alg").and_then(|a| a.as_str()).unwrap_or("");
        if let Some((signing, sig)) = text.rsplit_once('.')
            && let Ok(sig) = URL_SAFE_NO_PAD.decode(sig)
            && !sig.is_empty()
            && weak_jwt_secret(alg, signing, &sig).is_some()
        {
            c.emit(
                &JWT_WEAK,
                &key,
                format!("A `{alg}` token in the message is signed with a secret from a list of common ones."),
                evidence.clone(),
            );
        }
        if alg.eq_ignore_ascii_case("none") {
            c.emit(
                &JWT_NONE,
                &key,
                "A token in the message declares `alg: none`.".into(),
                evidence.clone(),
            );
        }
        if let Some(obj) = p.as_object() {
            if !obj.contains_key("exp") {
                c.emit(
                    &JWT_EXP,
                    &key,
                    "A token in the message has no `exp` claim.".into(),
                    evidence.clone(),
                );
            }
            let bad: Vec<&str> = obj
                .keys()
                .map(String::as_str)
                .filter(|k| {
                    let k = k.to_ascii_lowercase();
                    [
                        "password",
                        "passwd",
                        "pwd",
                        "secret",
                        "api_key",
                        "apikey",
                        "private_key",
                    ]
                    .iter()
                    .any(|w| k.contains(w))
                })
                .take(3)
                .collect();
            if !bad.is_empty() {
                let names: Vec<String> = bad.iter().map(|k| k.chars().take(40).collect()).collect();
                c.emit(
                    &JWT_CLAIM,
                    &key,
                    format!("The payload has the claim(s) `{}`.", names.join("`, `")),
                    evidence,
                );
            }
        }
    }
}

fn cache_tokens(c: &Ctx<'_>) -> Vec<String> {
    c.rh.all("cache-control")
        .flat_map(|h| h.value.split(','))
        .map(|t| t.trim().to_ascii_lowercase())
        .collect()
}

fn cacheable(c: &mut Ctx<'_>) {
    let s = &c.flow.summary;
    if s.method != "GET" || s.status != Some(200) {
        return;
    }
    let ct = c.content_type();
    let is_static = ["image/", "font/", "text/css", "javascript", "audio/", "video/"]
        .iter()
        .any(|p| ct.contains(p));
    let authed = c.qh.get("authorization").is_some();
    let cookie_set = c.rh.get("set-cookie").is_some() && !is_static;
    if !(authed || cookie_set) {
        return;
    }
    let tokens = cache_tokens(c);
    if tokens.iter().any(|t| t == "no-store" || t == "private") {
        return;
    }
    let explicit = tokens.iter().any(|t| {
        t == "public"
            || ["max-age=", "s-maxage="].iter().any(|p| {
                t.strip_prefix(p)
                    .and_then(|n| n.parse::<u64>().ok())
                    .is_some_and(|n| n > 0)
            })
    });
    let mut code = CACHEABLE;
    if explicit {
        code.confidence = Confidence::Firm;
    }
    let evidence =
        c.rh.get("cache-control")
            .map(|h| vec![ev(EvidencePart::Response, h.start, h.end)])
            .unwrap_or_default();
    let why = if authed {
        "the request carried an Authorization header"
    } else {
        "the response sets a cookie"
    };
    let key = base_path(c.flow).to_string();
    c.emit(
        &code,
        &key,
        format!("Neither `no-store` nor `private` is sent, and {why}."),
        evidence,
    );
}

re!(
    PASSWORD_INPUT,
    r#"(?i)<input\b[^>]{0,500}?\btype\s*=\s*["']?password\b"#
);
re!(
    PASSWORD_PARAM,
    r#"(?i)(?:^|[&?])[a-z0-9_.\[\]-]{0,30}?(?:password|passwd|pwd)[a-z0-9_.\[\]-]{0,30}=[^&]|"[a-z_]{0,30}(?:password|passwd|pwd)"\s*:\s*"[^"]"#
);

/// A password or an `Authorization` header crossing the network unencrypted, or a page asking for a password that
/// would. This machine's own names are left alone: browsers treat them as secure, and nothing leaves the host.
fn cleartext(c: &mut Ctx<'_>, html: bool) {
    let s = &c.flow.summary;
    let host = s.host.trim_matches(['[', ']']).to_ascii_lowercase();
    let loopback = host == "localhost"
        || host.ends_with(".localhost")
        || host.parse::<std::net::IpAddr>().is_ok_and(|ip| ip.is_loopback());
    if s.scheme.as_str() != "http" || loopback {
        return;
    }
    let request_body = c.flow.request.get(c.qh.body..).unwrap_or_default();
    let query = s.path.split_once('?').map_or("", |x| x.1);
    let why = if c.qh.get("authorization").is_some() {
        "The request carried an `Authorization` header."
    } else if PASSWORD_PARAM.is_match(request_body) || PASSWORD_PARAM.is_match(query.as_bytes()) {
        "The request carried a password."
    } else if html && c.body().is_some_and(|(_, b)| PASSWORD_INPUT.is_match(b)) {
        "The page asks for a password."
    } else {
        return;
    };
    // Keyed by the reason, not the address: the fix is site-wide, and a scan visits many addresses.
    c.emit(&CLEARTEXT, why, why.to_string(), Vec::new());
}

fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'+' => out.push(b' '),
            b'%' if i + 2 < b.len() && b[i + 1].is_ascii_hexdigit() && b[i + 2].is_ascii_hexdigit() => {
                let h = std::str::from_utf8(&b[i + 1..i + 3]).unwrap_or("00");
                out.push(u8::from_str_radix(h, 16).unwrap_or(b'?'));
                i += 2;
            }
            x => out.push(x),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn open_redirect(c: &mut Ctx<'_>) {
    let s = &c.flow.summary;
    let Some(status) = s.status else { return };
    if !(300..400).contains(&status) {
        return;
    }
    let Some(loc) = c.rh.get("location") else { return };
    let value = loc.value;
    if !(value.starts_with("http://") || value.starts_with("https://") || value.starts_with("//")) {
        return;
    }
    let lhost = url_host(value).to_ascii_lowercase();
    if lhost.is_empty() || lhost == s.host.to_ascii_lowercase() {
        return;
    }
    let Some((_, query)) = s.path.split_once('?') else {
        return;
    };
    let query = query.split('#').next().unwrap_or("");
    let ev = vec![ev(EvidencePart::Response, loc.start, loc.end)];
    let key = base_path(c.flow).to_string();
    for pair in query.split('&').take(64) {
        let (name, raw) = pair.split_once('=').unwrap_or((pair, ""));
        let v = percent_decode(raw);
        let vhost = url_host(v.trim()).to_ascii_lowercase();
        if vhost.contains('.') && vhost == lhost {
            let shown: String = percent_decode(name).chars().take(40).collect();
            c.emit(
                &OPEN_REDIRECT,
                &format!("{key}|{shown}"),
                format!("The `{shown}` parameter names `{lhost}`, and the response redirects there."),
                ev.clone(),
            );
            return;
        }
    }
}

/// Run every check in this crate on one flow. Flows without a response give nothing.
pub fn scan_flow(flow: &FlowDetail, now_ms: i64) -> Vec<NewIssue> {
    scan_flow_with(flow, now_ms, &[])
}

/// [`scan_flow`], and the project's own (custom) passive checks too.
pub fn scan_flow_with(flow: &FlowDetail, now_ms: i64, custom: &[Compiled]) -> Vec<NewIssue> {
    let Some(resp) = flow.response.as_deref() else {
        return Vec::new();
    };
    let mut c = Ctx {
        flow,
        resp,
        rh: Head::parse(resp),
        qh: Head::parse(&flow.request),
        now: now_ms,
        out: Vec::new(),
    };
    let ct = c.content_type();
    let html = ct.contains("text/html") || ct.contains("application/xhtml");
    mixed_content(&mut c, html);
    vulnerable_js(&mut c, html);
    jwt(&mut c);
    cacheable(&mut c);
    open_redirect(&mut c);
    cleartext(&mut c, html);

    let status = flow.summary.status.unwrap_or(0);
    let msg = Message {
        request: &flow.request,
        response: resp,
        status,
        interaction: None,
    };
    for check in builtin().iter().chain(custom) {
        let Some(hit) = check.eval_passive(&msg) else {
            continue;
        };
        let i = &check.check.info;
        let mut detail = i.description.clone();
        if !hit.extracted.is_empty() {
            let vals: Vec<String> = hit.extracted.iter().map(|(n, v)| format!("{n}={v}")).collect();
            detail = format!("{detail} Extracted: {}.", vals.join(", "));
        }
        let spec = Spec {
            rule: &check.check.id,
            title: &i.name,
            severity: i.severity.to_store(),
            confidence: i.confidence.to_store(),
            remediation: &i.remediation,
            cwe: &i.cwe,
            owasp: &i.owasp,
        };
        let key = base_path(flow).to_string();
        c.out.push(make(flow, &spec, &key, detail, hit.evidence, now_ms));
    }
    c.out
}

#[cfg(test)]
mod tests {
    use super::*;
    use bosun_model::{FlowSource, FlowSummary, Scheme};

    fn flow(status: u16, req_extra: &str, path: &str, resp_head: &str, body: &str) -> FlowDetail {
        let resp = format!(
            "HTTP/1.1 {status} X\r\n{resp_head}Content-Length: {}\r\n\r\n{body}",
            body.len()
        );
        FlowDetail {
            summary: FlowSummary {
                id: 1,
                source: FlowSource::Proxy,
                started_ms: 1,
                duration_ms: Some(1),
                ttfb_ms: None,
                scheme: Scheme::Https,
                host: "shop.test".into(),
                port: 443,
                method: "GET".into(),
                path: path.into(),
                http_version: "HTTP/1.1".into(),
                status: Some(status),
                request_len: 10,
                response_len: Some(resp.len() as i64),
                mime: None,
                in_scope: true,
                edited: false,
                error: None,
                tags: vec![],
                note: None,
            },
            request: format!("GET {path} HTTP/1.1\r\nHost: shop.test\r\n{req_extra}\r\n").into_bytes(),
            original_request: None,
            response: Some(resp.into_bytes()),
            original_response: None,
            response_truncated: false,
        }
    }

    fn html(body: &str) -> FlowDetail {
        flow(200, "", "/p", "Content-Type: text/html\r\n", body)
    }

    #[test]
    fn a_served_source_map_is_reported_and_other_json_is_not() {
        let served = |body: &str| {
            ids(&flow(
                200,
                "",
                "/app.js.map",
                "Content-Type: application/json\r\n",
                body,
            ))
        };
        let map = r#"{"version":3,"file":"app.js","sources":["src/app.ts"],"mappings":"AAAA"}"#;
        assert_eq!(served(map), ["source-map-disclosure"]);
        assert!(served(r#"{"version":3,"name":"a"}"#).is_empty());
        assert!(served(r#"{"version":"3.1","sources":["a"]}"#).is_empty());
    }

    #[test]
    fn a_served_package_file_is_reported_and_an_api_answer_is_not() {
        let served = |body: &str| {
            ids(&flow(
                200,
                "",
                "/package.json",
                "Content-Type: application/json\r\n",
                body,
            ))
        };
        for body in [
            r#"{"name":"shop","devDependencies":{"vite":"^5"}}"#,
            r#"{"name":"shop","lockfileVersion":3,"packages":{}}"#,
            r#"{"require":{"php":">=8"},"require-dev":{"phpunit/phpunit":"^10"}}"#,
            r#"{"_readme":["This file locks the dependencies of your project to a known state"]}"#,
        ] {
            assert_eq!(served(body), ["package-file-disclosure"], "{body}");
        }
        assert!(served(r#"{"name":"shop","dependencies":["db","cache"]}"#).is_empty());
        let docs = html("<pre>{\"devDependencies\": {}}</pre>");
        assert!(ids(&docs).is_empty());
    }

    #[test]
    fn a_new_tab_link_is_reported_only_when_it_hands_over_the_window() {
        for body in [
            r#"<a href="https://other.test/" target="_blank" rel="opener">x</a>"#,
            r#"<a rel='external opener' target=_blank href=https://other.test/>x</a>"#,
        ] {
            assert_eq!(ids(&html(body)), ["reverse-tabnabbing"], "{body}");
        }
        for body in [
            // Browsers give a `_blank` link no opener unless it asks for one.
            r#"<a href="https://other.test/" target="_blank">x</a>"#,
            r#"<a href="https://other.test/" target="_blank" rel="noopener noreferrer">x</a>"#,
            r#"<a href="https://other.test/" rel="opener">x</a>"#,
            r#"<a href="/here" target="_blank" rel="opener">x</a>"#,
        ] {
            assert!(ids(&html(body)).is_empty(), "{body}");
        }
    }

    #[test]
    fn a_token_put_in_browser_storage_is_reported_and_a_preference_is_not() {
        let script = |body: &str| {
            ids(&flow(
                200,
                "",
                "/app.js",
                "Content-Type: application/javascript\r\n",
                body,
            ))
        };
        for body in [
            r#"localStorage.setItem("access_token", t)"#,
            r#"window.sessionStorage.setItem('authJwt',r.data)"#,
            r#"localStorage.refreshToken = body.refresh;"#,
            r#"localStorage["api_key"]=k"#,
        ] {
            assert_eq!(script(body), ["token-in-browser-storage"], "{body}");
        }
        for body in [
            r#"localStorage.setItem("theme", "dark")"#,
            r#"localStorage.getItem("access_token")"#,
            r#"localStorage.removeItem("access_token")"#,
            r#"if (localStorage.token === x) {}"#,
            r#"localStorage.setItem("csrfToken", t)"#,
        ] {
            assert!(script(body).is_empty(), "{body}");
        }
    }

    #[test]
    fn a_name_left_pointing_at_a_removed_service_is_reported_and_an_ordinary_404_is_not() {
        for body in [
            "<p><strong>There isn't a GitHub Pages site here.</strong></p>",
            "<Error><Code>NoSuchBucket</Code><BucketName>shop-assets</BucketName></Error>",
            r#"<iframe src="//www.herokucdn.com/error-pages/no-such-app.html"></iframe>"#,
            "Fastly error: unknown domain: shop.test.",
        ] {
            let f = flow(404, "", "/", "", body);
            assert_eq!(ids(&f), ["subdomain-takeover"], "{body}");
        }
        for f in [
            flow(404, "", "/", "", "<h1>Page not found</h1>"),
            flow(
                200,
                "",
                "/help",
                "",
                "The error reads: There isn't a GitHub Pages site here.",
            ),
        ] {
            assert!(ids(&f).is_empty());
        }
    }

    #[test]
    fn a_storage_listing_is_reported_and_a_refused_one_is_not() {
        for body in [
            r#"<?xml version="1.0"?><ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Name>shop</Name>"#,
            r#"<?xml version="1.0"?><EnumerationResults ContainerName="x"><Blobs><Blob><Name>a</Name>"#,
        ] {
            assert_eq!(
                ids(&flow(200, "", "/", "", body)),
                ["open-cloud-storage"],
                "{body}"
            );
        }
        assert!(
            ids(&flow(
                403,
                "",
                "/",
                "",
                "<Error><Code>AccessDenied</Code></Error>"
            ))
            .is_empty()
        );
        assert!(ids(&html("<p>ListBucketResult is the XML an S3 listing uses</p>")).is_empty());
    }

    #[test]
    fn secrets_sent_over_plain_http_are_reported_except_on_this_machine() {
        let plain = |mut f: FlowDetail, host: &str| {
            f.summary.scheme = Scheme::Http;
            f.summary.host = host.into();
            f
        };
        let login =
            r#"<form method="post"><input type="password" name="p" autocomplete="new-password"></form>"#;
        let basic = || flow(200, "Authorization: Basic YTpi\r\n", "/p", "", "x");
        let posted = |body: &str| {
            let mut f = flow(200, "", "/login", "", "x");
            f.summary.method = "POST".into();
            f.request = format!(
                "POST /login HTTP/1.1\r\nHost: shop.test\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\n{body}"
            )
            .into_bytes();
            f
        };
        for f in [html(login), basic(), posted("user=a&password=hunter2")] {
            assert!(ids(&plain(f, "shop.test")).contains(&"cleartext-credentials".to_string()));
        }
        for f in [html("<p>Welcome</p>"), posted("q=password&page=2")] {
            assert!(ids(&plain(f, "shop.test")).is_empty());
        }
        for host in ["localhost", "127.0.0.1", "::1"] {
            assert!(
                !ids(&plain(basic(), host)).contains(&"cleartext-credentials".to_string()),
                "{host}"
            );
        }
        assert!(
            !ids(&basic()).contains(&"cleartext-credentials".to_string()),
            "https"
        );
    }

    /// A scan visits many addresses, some of its own making; the site has one problem, not one per address.
    #[test]
    fn cleartext_credentials_is_one_issue_per_site_and_reason() {
        let found = |req_extra: &str, path: &str, port: u16, body: &str| {
            let mut f = flow(200, req_extra, path, "Content-Type: text/html\r\n", body);
            f.summary.scheme = Scheme::Http;
            f.summary.port = port;
            let mut all = scan_flow(&f, 1);
            all.retain(|i| i.rule == "cleartext-credentials");
            assert_eq!(all.len(), 1, "{path}");
            all.remove(0).fingerprint
        };
        let form = r#"<input type="password" name="p">"#;
        let auth = "Authorization: Basic YTpi\r\n";
        let page = found("", "/login", 80, form);
        assert_eq!(page, found("", "/login.bak", 80, form));
        assert_eq!(found(auth, "/a", 80, "x"), found(auth, "/b", 80, "x"));
        assert_ne!(page, found(auth, "/login", 80, "x"), "another reason");
        assert_ne!(page, found("", "/login", 8080, form), "another site");
    }

    fn ids(f: &FlowDetail) -> Vec<String> {
        let mut v: Vec<String> = scan_flow(f, 1).into_iter().map(|i| i.rule).collect();
        v.sort_unstable();
        v
    }

    fn jwt_of(h: &str, p: &str) -> String {
        format!("{}.{}.sig", URL_SAFE_NO_PAD.encode(h), URL_SAFE_NO_PAD.encode(p))
    }

    /// A token with a real HS256 signature made with `secret`.
    fn signed_jwt(secret: &str, p: &str) -> String {
        use hmac::{Hmac, KeyInit, Mac};
        let input = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(r#"{"alg":"HS256"}"#),
            URL_SAFE_NO_PAD.encode(p)
        );
        let mut m = <Hmac<sha2::Sha256> as KeyInit>::new_from_slice(secret.as_bytes()).unwrap();
        m.update(input.as_bytes());
        format!("{input}.{}", URL_SAFE_NO_PAD.encode(m.finalize().into_bytes()))
    }

    #[test]
    fn a_secret_from_the_public_list_is_reported_and_a_random_key_is_not() {
        let weak = |alg: &str, secret: &str| {
            let token = signed_jwt(secret, r#"{"sub":"a","exp":9999999999}"#);
            let (input, sig) = token.rsplit_once('.').unwrap();
            weak_jwt_secret(alg, input, &URL_SAFE_NO_PAD.decode(sig).unwrap())
        };
        // Asked twice: the second answer is the remembered one.
        for _ in 0..2 {
            // VAmPI's documented key, and one of the short list's own that the public list may lack.
            assert_eq!(weak("HS256", "random"), Some("random"));
            assert_eq!(weak("HS256", "HS256-secret"), Some("HS256-secret"));
            assert_eq!(weak("HS256", "q8Zr2vLw0xN5mT1hYb7uKc4sPd9eJg3A"), None);
            // What was remembered for one algorithm is not the answer for another.
            assert_eq!(weak("HS384", "random"), None);
        }
    }

    #[test]
    fn an_oversized_token_is_tried_against_the_short_list_only() {
        let weak = |secret: &str| {
            let claims = format!(r#"{{"pad":"{}"}}"#, "a".repeat(9 * 1024));
            let token = signed_jwt(secret, &claims);
            let (input, sig) = token.rsplit_once('.').unwrap();
            weak_jwt_secret("HS256", input, &URL_SAFE_NO_PAD.decode(sig).unwrap())
        };
        // A target chooses how long its token is, and every secret costs a pass over all of it.
        assert_eq!(weak("secret"), Some("secret"));
        assert_eq!(weak("random"), None);
    }

    /// One positive and one negative fixture for every check. `positive` must give at least the id; `negative`
    /// must not give it.
    fn fixtures() -> Vec<(&'static str, FlowDetail, FlowDetail)> {
        let tok_none = jwt_of(r#"{"alg":"none"}"#, r#"{"sub":"a","exp":9999999999}"#);
        let tok_exp = jwt_of(r#"{"alg":"HS256"}"#, r#"{"sub":"a"}"#);
        let tok_claim = jwt_of(r#"{"alg":"HS256"}"#, r#"{"exp":9999999999,"password":"hunter2"}"#);
        let tok_ok = jwt_of(r#"{"alg":"HS256"}"#, r#"{"sub":"a","exp":9999999999}"#);
        let auth = |t: &str| format!("Authorization: Bearer {t}\r\n");
        vec![
            (
                "stack-trace-disclosure",
                html("Traceback (most recent call last):\n  File \"a.py\""),
                html("<p>Welcome</p>"),
            ),
            (
                "sql-error-disclosure",
                html("You have an error in your SQL syntax near"),
                html("<p>no results</p>"),
            ),
            (
                "private-ip-disclosure",
                flow(200, "", "/p", "X-Backend: 10.1.2.3\r\n", "x"),
                flow(200, "", "/p", "X-Backend: 110.1.2.3\r\n", "version 1.10.1.2.3x"),
            ),
            (
                "aws-access-key-id",
                html("key AKIAIOSFODNN7EXAMPLE here"),
                html("key AKIA short"),
            ),
            (
                "debug-page",
                html("<title>phpinfo()</title>"),
                html("<title>Info</title>"),
            ),
            (
                "email-disclosure",
                html("<p>Mail jane.doe@shop.com now</p>"),
                html("<p>user@localhost and @mention</p>"),
            ),
            (
                "suspicious-comments",
                html("<!-- TODO remove the admin password -->"),
                html("<p>todo list</p><!-- layout -->"),
            ),
            (
                "sensitive-info-in-url",
                flow(200, "", "/login?user=a&password=hunter2", "", "x"),
                flow(200, "", "/login?user=a&page=2", "", "x"),
            ),
            (
                "php-source-disclosure",
                html("<?php $db = mysqli_connect('h'); ?>"),
                html("<p>PHP is a language, <b>not</b> shown</p>"),
            ),
            (
                "x-aspnet-version-header",
                flow(200, "", "/p", "X-AspNet-Version: 4.0.30319\r\n", "x"),
                flow(
                    200,
                    "",
                    "/p",
                    "X-Frame-Options: DENY\r\n",
                    "X-AspNet-Version: in the body",
                ),
            ),
            (
                "x-debug-token-header",
                flow(200, "", "/p", "X-Debug-Token-Link: /_profiler/ab12cd\r\n", "x"),
                flow(200, "", "/p", "X-Request-Id: ab12cd\r\n", "x"),
            ),
            (
                "backend-server-disclosure",
                flow(200, "", "/p", "X-Backend-Server: app-07.internal\r\n", "x"),
                flow(200, "", "/p", "Server: nginx\r\n", "x"),
            ),
            (
                "java-serialized-object",
                flow(200, "", "/p", "", "state=rO0ABXNyABFqYXZhLnV0aWwuSGFzaE1hcAUH"),
                html("<p>rO0AB is short</p>"),
            ),
            (
                "application-error-disclosure",
                html(
                    "<b>Warning</b>:  Undefined variable $x in <b>/var/www/a.php</b> on line <b>12</b><br />",
                ),
                html("<p>Warning: the form is incomplete</p>"),
            ),
            (
                "server-page-source-disclosure",
                html("<%@ Page Language=\"C#\" %>\n<% Response.Write(1) %>"),
                html("<p>Use 100% of the page</p>"),
            ),
            (
                "git-metadata-disclosure",
                flow(
                    200,
                    "",
                    "/.git/config",
                    "",
                    "[core]\n\trepositoryformatversion = 0\n",
                ),
                flow(200, "", "/.git/config", "", "Not found"),
            ),
            (
                "loosely-scoped-cookie",
                flow(
                    200,
                    "",
                    "/p",
                    "Set-Cookie: sid=1; Domain=shop.test; Secure\r\n",
                    "x",
                ),
                flow(200, "", "/p", "Set-Cookie: sid=1; Path=/; Secure\r\n", "x"),
            ),
            (
                "password-autocomplete",
                html(r#"<form><input type="password" name="p"></form>"#),
                html(
                    r#"<form><input name="p" type="password" autocomplete="new-password"><input type="text"></form>"#,
                ),
            ),
            (
                "sri-missing",
                html(r#"<script src="https://cdn.test/a.js"></script>"#),
                html(
                    r#"<script src="/a.js"></script><script src="https://cdn.test/a.js" integrity="sha384-x" crossorigin="anonymous"></script><link rel="icon" href="//cdn.test/i.png">"#,
                ),
            ),
            (
                "big-redirect",
                flow(302, "", "/go", "Location: /home\r\n", &"x".repeat(1500)),
                flow(302, "", "/go", "Location: /home\r\n", "Moved"),
            ),
            (
                "source-map-disclosure",
                flow(
                    200,
                    "",
                    "/app.js.map",
                    "",
                    r#"{"version":3,"sources":["a.ts"],"mappings":"A"}"#,
                ),
                flow(200, "", "/app.js.map", "", "Not found"),
            ),
            (
                "package-file-disclosure",
                flow(
                    200,
                    "",
                    "/package.json",
                    "",
                    r#"{"devDependencies":{"vite":"^5"}}"#,
                ),
                flow(200, "", "/manifest.json", "", r#"{"name":"Shop","icons":[]}"#),
            ),
            (
                "reverse-tabnabbing",
                html(r#"<a href="https://x.test/" target="_blank" rel="opener">l</a>"#),
                html(r#"<a href="https://x.test/" target="_blank">l</a>"#),
            ),
            (
                "token-in-browser-storage",
                html(r#"<script>localStorage.setItem("token", t)</script>"#),
                html(r#"<script>localStorage.setItem("lang", "en")</script>"#),
            ),
            (
                "subdomain-takeover",
                flow(404, "", "/", "", "There isn't a GitHub Pages site here."),
                flow(404, "", "/", "", "Not found"),
            ),
            (
                "open-cloud-storage",
                flow(
                    200,
                    "",
                    "/",
                    "",
                    "<?xml version=\"1.0\"?><ListBucketResult><Name>a</Name>",
                ),
                flow(200, "", "/", "", "<p>Files</p>"),
            ),
            (
                "cleartext-credentials",
                {
                    let mut f = flow(200, "Authorization: Basic YTpi\r\n", "/p", "", "x");
                    f.summary.scheme = Scheme::Http;
                    f
                },
                flow(200, "Authorization: Basic YTpi\r\n", "/p", "", "x"),
            ),
            (
                "mixed-content-active",
                html(r#"<script src="http://cdn.test/a.js"></script>"#),
                html(r#"<script src="https://cdn.test/a.js"></script>"#),
            ),
            (
                "mixed-content-passive",
                html(r#"<img src='http://img.test/a.png'>"#),
                html(r#"<img src="//img.test/a.png"><a href="http://x.test/">l</a>"#),
            ),
            (
                "vulnerable-js-library",
                html(r#"<script src="/js/jquery-3.4.1.min.js"></script>"#),
                html(r#"<script src="/js/jquery-3.7.1.min.js"></script>"#),
            ),
            (
                "jwt-alg-none",
                flow(200, &auth(&tok_none), "/api", "", "x"),
                flow(200, &auth(&tok_ok), "/api", "", "x"),
            ),
            (
                "jwt-no-expiry",
                flow(200, "", "/api", "", &format!("{{\"token\":\"{tok_exp}\"}}")),
                flow(200, "", "/api", "", &format!("{{\"token\":\"{tok_ok}\"}}")),
            ),
            (
                "jwt-weak-secret",
                flow(
                    200,
                    &auth(&signed_jwt("secret", r#"{"sub":"a","exp":9999999999}"#)),
                    "/api",
                    "",
                    "x",
                ),
                flow(
                    200,
                    &auth(&signed_jwt(
                        "q8Zr2vLw0xN5mT1hYb7uKc4sPd9eJg3A",
                        r#"{"sub":"a","exp":9999999999}"#,
                    )),
                    "/api",
                    "",
                    "x",
                ),
            ),
            (
                "jwt-sensitive-claim",
                flow(200, &auth(&tok_claim), "/api", "", "x"),
                flow(200, &auth(&tok_ok), "/api", "", "x"),
            ),
            (
                "cacheable-sensitive-response",
                flow(
                    200,
                    "Authorization: Bearer a\r\n",
                    "/me",
                    "Cache-Control: public, max-age=600\r\n",
                    "x",
                ),
                flow(
                    200,
                    "Authorization: Bearer a\r\n",
                    "/me",
                    "Cache-Control: no-store\r\n",
                    "x",
                ),
            ),
            (
                "open-redirect-hint",
                flow(
                    302,
                    "",
                    "/go?next=https%3A%2F%2Fevil.test%2Fx",
                    "Location: https://evil.test/x\r\n",
                    "",
                ),
                flow(302, "", "/go?next=%2Fhome", "Location: /home\r\n", ""),
            ),
        ]
    }

    #[test]
    fn every_check_has_a_positive_and_a_negative_fixture() {
        let fx = fixtures();
        let mut want = all_ids();
        want.sort_unstable();
        let mut have: Vec<String> = fx.iter().map(|(id, _, _)| (*id).to_string()).collect();
        have.sort_unstable();
        assert_eq!(want, have, "a check without fixtures (or a fixture for no check)");
        for (id, pos, neg) in &fx {
            assert!(
                scan_flow(pos, 1).iter().any(|i| i.rule == *id),
                "{id}: positive fixture not found"
            );
            assert!(
                !scan_flow(neg, 1).iter().any(|i| i.rule == *id),
                "{id}: negative fixture found"
            );
        }
    }

    #[test]
    fn every_builtin_check_parses_and_is_passive() {
        assert_eq!(builtin().len(), 26);
        assert!(builtin().iter().all(Compiled::is_passive));
    }

    #[test]
    fn evidence_points_at_the_match() {
        let f = html(r#"<script src="http://cdn.test/a.js"></script>"#);
        let i = &scan_flow(&f, 1)[0];
        let r = f.response.as_ref().unwrap();
        let e = i.evidence[0];
        assert!(r[e.start as usize..e.end as usize].starts_with(b"<script src=\"http://cdn.test"));
        assert!(i.detail.contains("cdn.test") && !i.detail.contains("a.js"));
        // A library found by its header comment, outside a page.
        let f = flow(
            200,
            "",
            "/static/app.js",
            "Content-Type: application/javascript\r\n",
            "/*! jQuery v1.12.4 | (c) */",
        );
        let i = &scan_flow(&f, 1)[0];
        let e = i.evidence[0];
        assert_eq!(
            &f.response.as_ref().unwrap()[e.start as usize..e.end as usize],
            b"1.12.4"
        );
        assert_eq!(
            i.fingerprint,
            "vulnerable-js-library|https://shop.test:443|jquery|1.12.4"
        );
    }

    #[test]
    fn javascript_version_ranges() {
        for (src, vulnerable) in [
            ("bootstrap-4.2.1.min.js", true),
            ("bootstrap-4.3.1.min.js", false),
            ("bootstrap-3.3.7.js", true),
            ("lodash-4.17.21.min.js", false),
            ("angular.min.js", false),
            ("moment-2.29.1.js", true),
            ("jquery-ui-1.12.1.min.js", true),
            ("jquery-ui-1.13.2.min.js", false),
            ("underscore-1.8.3.js", true),
            ("underscore-1.13.6.js", false),
            ("dompurify-2.4.0.min.js", true),
            ("dompurify-3.0.5.min.js", true),
            ("dompurify-3.1.3.min.js", false),
            ("axios-0.19.0.js", true),
            ("axios-1.6.0.js", false),
            ("vue-2.6.14.min.js", true),
            ("vue-3.4.0.min.js", false),
            ("jquery.validate-1.19.0.min.js", true),
            ("jquery-validation-1.19.4.min.js", true),
            ("jquery-validation-1.20.0.min.js", false),
            ("knockout-3.4.2.js", true),
            ("knockout-3.5.1.js", false),
            ("chart.js/2.9.3/Chart.min.js", true),
            ("chart.js/2.9.4/Chart.min.js", false),
            ("marked-4.0.9.min.js", true),
            ("marked-4.0.10.min.js", false),
            ("datatables/1.10.19/js/jquery.dataTables.min.js", true),
            ("datatables/1.10.22/js/jquery.dataTables.min.js", true),
            ("datatables/1.11.3/js/jquery.dataTables.min.js", false),
            ("mathjax/2.7.1/MathJax.js", true),
            ("mathjax/2.7.4/MathJax.js", true),
            ("mathjax/2.7.10/MathJax.js", false),
            ("prism/1.24.1/prism.min.js", true),
            ("prism/1.25.0/prism.min.js", false),
        ] {
            let f = html(&format!(r#"<script src="/{src}?v=1"></script>"#));
            assert_eq!(ids(&f) == ["vulnerable-js-library"], vulnerable, "{src}");
        }
    }

    #[test]
    fn cacheable_needs_a_reason_and_skips_static_files() {
        // A cookie on a page with no Cache-Control: tentative; a static image is left alone.
        let f = flow(200, "", "/p", "Set-Cookie: s=1\r\n", "x");
        let got = scan_flow(&f, 1);
        assert_eq!(
            got.iter()
                .filter(|i| i.rule == "cacheable-sensitive-response")
                .count(),
            1
        );
        let f = flow(
            200,
            "",
            "/i.png",
            "Set-Cookie: s=1\r\nContent-Type: image/png\r\n",
            "x",
        );
        assert!(ids(&f).is_empty());
        let f = flow(200, "", "/p", "", "x");
        assert!(ids(&f).is_empty());
    }

    #[test]
    fn open_redirect_ignores_same_host_and_unrelated_targets() {
        assert!(
            ids(&flow(
                302,
                "",
                "/go?next=https://shop.test/a",
                "Location: https://shop.test/a\r\n",
                ""
            ))
            .is_empty()
        );
        assert!(ids(&flow(302, "", "/go?x=1", "Location: https://other.test/\r\n", "")).is_empty());
        assert_eq!(
            ids(&flow(
                302,
                "",
                "/go?u=//evil.test",
                "Location: //evil.test\r\n",
                ""
            )),
            ["open-redirect-hint"]
        );
    }

    #[test]
    fn hostile_input_does_not_panic() {
        let junk = "eyJ.eyJ.\u{0}%zz%".repeat(200);
        let f = flow(
            302,
            &format!("Authorization: {junk}\r\n"),
            &format!("/g?a=%&b=%4{junk}"),
            "Location: //\r\n",
            &junk,
        );
        let _ = scan_flow(&f, 1);
        let mut f = html("x");
        f.response = Some(b"HTTP/1.1 200 OK\r\n".to_vec());
        let _ = scan_flow(&f, 1);
    }
}
