//! XPath and LDAP injection. Each check proves it twice over: by an error that a lone quote or bracket causes and a
//! balanced one does not, or by answers that follow a true and a false condition. Pages that only echo the input
//! never pass, because the proof needs equal answers to inputs that differ.

use crate::checks::{Hit, report};
use crate::{Answer, Confidence, Point, Req, Severity, Shared};

pub const XPATH_INJECTION: &str = "active-xpath-injection";
pub const LDAP_INJECTION: &str = "active-ldap-injection";

/// Error text of XPath engines.
const XPATH_ERRORS: &[&str] = &[
    "xpathexpressionexception",
    "javax.xml.xpath",
    "error parsing xpath",
    "xpath syntax error",
    "xpath error",
    "invalid xpath",
    "invalid predicate",
    "invalid expression",
    "unterminated string literal",
    "xmlxpatheval",
    "simplexmlelement::xpath",
    "domxpath",
    "unknown xpath",
    "xpath evaluation",
    "lxml.etree.xpath",
    "system.xml.xpath",
];

/// Error text of LDAP clients.
const LDAP_ERRORS: &[&str] = &[
    "javax.naming",
    "invalidsearchfilterexception",
    "namingexception",
    "ldap_search",
    "ldap_bind",
    "ldap error",
    "ldapexception",
    "bad search filter",
    "invalid search filter",
    "invalid dn syntax",
    "unbalanced parenthes",
    "malformed filter",
    "ldap_err",
    "supplied argument is not a valid ldap",
];

fn error_in(body: &str, list: &[&'static str]) -> Option<&'static str> {
    let low = body.to_ascii_lowercase();
    list.iter().copied().find(|e| low.contains(e))
}

fn same(a: &Answer, b: &Answer) -> bool {
    a.status == b.status && a.body == b.body
}

/// `compare` also sends the true/false conditions, which find an injection that prints no error.
pub(crate) async fn xpath(sh: &Shared, req: &Req, point: &Point, compare: bool) {
    let orig = req.value(point);
    // A lone quote breaks the expression; a balanced injected condition does not.
    for (broken, balanced) in [("'", "' or 'a'='a"), ("\"", "\" or \"a\"=\"a")] {
        let probe = format!("{orig}{broken}");
        let Some(a) = sh.send(req, req.bytes(Some((point, &probe)))).await else {
            return;
        };
        let Some(err) = error_in(&a.body, XPATH_ERRORS) else {
            continue;
        };
        let control = format!("{orig}{balanced}");
        let Some(c) = sh.send(req, req.bytes(Some((point, &control)))).await else {
            return;
        };
        if error_in(&c.body, XPATH_ERRORS).is_some() {
            continue;
        }
        report(
            sh,
            req,
            point,
            a.flow_id,
            Hit {
                check: XPATH_INJECTION,
                title: "XPath injection (error based)",
                severity: Severity::High,
                confidence: Confidence::Certain,
                detail: format!(
                    "A lone {broken} in {} made the application answer an XPath error (\"{err}\"), and a balanced \
                     condition did not.",
                    req.label(point)
                ),
                payload: probe,
                remediation: XPATH_FIX,
                cwe: 643,
            },
        );
        return;
    }
    if !compare {
        return;
    }
    // Answers that follow the condition: true conditions with different constants answer alike, false ones answer
    // alike, and the two differ.
    // The conditions use `count(/*)`, which only XPath understands: on a SQL injection they are a syntax error.
    let variants: &[[&str; 4]] = &[
        [
            "' or count(/*)>0 or 'a'='b",
            "' and count(/*)<0 and 'a'='a",
            "' or count(/*)>=1 or 'a'='b",
            "' and count(/*)<-1 and 'a'='a",
        ],
        [
            "\" or count(/*)>0 or \"a\"=\"b",
            "\" and count(/*)<0 and \"a\"=\"a",
            "\" or count(/*)>=1 or \"a\"=\"b",
            "\" and count(/*)<-1 and \"a\"=\"a",
        ],
        [
            " or count(/*)>0",
            " and count(/*)<0",
            " or count(/*)>=1",
            " and count(/*)<-1",
        ],
    ];
    if let Some((v, t, f)) = boolean(sh, req, point, &orig, variants).await {
        report(
            sh,
            req,
            point,
            f.flow_id,
            Hit {
                check: XPATH_INJECTION,
                title: "XPath injection (boolean)",
                severity: Severity::High,
                confidence: Confidence::Firm,
                detail: format!(
                    "In {} the conditions `{}` and `{}` gave one answer (status {}) and `{}` and `{}` another \
                     (status {}), twice with different constants.",
                    req.label(point),
                    v[0].trim(),
                    v[2].trim(),
                    t.status,
                    v[1].trim(),
                    v[3].trim(),
                    f.status
                ),
                payload: format!("{orig}{}", v[0]),
                remediation: XPATH_FIX,
                cwe: 643,
            },
        );
    }
}

/// `compare` also sends the true/false conditions, which find an injection that prints no error.
pub(crate) async fn ldap(sh: &Shared, req: &Req, point: &Point, compare: bool) {
    let orig = req.value(point);
    // A lone bracket unbalances the filter; a balanced pair does not.
    for (broken, balanced) in [(")", "*)(cn=*"), ("(", "*)(|(cn=*")] {
        let probe = format!("{orig}{broken}");
        let Some(a) = sh.send(req, req.bytes(Some((point, &probe)))).await else {
            return;
        };
        let Some(err) = error_in(&a.body, LDAP_ERRORS) else {
            continue;
        };
        let control = format!("{orig}{balanced}");
        let Some(c) = sh.send(req, req.bytes(Some((point, &control)))).await else {
            return;
        };
        if error_in(&c.body, LDAP_ERRORS).is_some() {
            continue;
        }
        report(
            sh,
            req,
            point,
            a.flow_id,
            Hit {
                check: LDAP_INJECTION,
                title: "LDAP injection (error based)",
                severity: Severity::High,
                confidence: Confidence::Certain,
                detail: format!(
                    "A lone `{broken}` in {} made the application answer an LDAP error (\"{err}\"), and a \
                     balanced filter did not.",
                    req.label(point)
                ),
                payload: probe,
                remediation: LDAP_FIX,
                cwe: 90,
            },
        );
        return;
    }
    if !compare {
        return;
    }
    // A wildcard matches entries a random value does not, and an injected true filter matches them too.
    let miss = format!("{}{}", sh.marker(), sh.marker());
    let miss2 = format!("{}{}", sh.marker(), sh.marker());
    let variants: &[[&str; 4]] = &[
        ["*", "{miss}", "*)(cn=*", "{miss2}"],
        ["*)(|(cn=*", "{miss}", "*)(objectclass=*", "{miss2}"],
    ];
    let variants: Vec<[String; 4]> = variants
        .iter()
        .map(|v| v.map(|s| s.replace("{miss2}", &miss2).replace("{miss}", &miss)))
        .collect();
    let refs: Vec<[&str; 4]> = variants
        .iter()
        .map(|v| [v[0].as_str(), v[1].as_str(), v[2].as_str(), v[3].as_str()])
        .collect();
    // For LDAP the condition replaces the value, so it is sent alone.
    if let Some((v, t, f)) = boolean_replacing(sh, req, point, &refs).await {
        // The same characters without the wildcard (`~` for `*`). A field that only checks its format (a session id
        // that must be letters and digits) answers `*` and `~` alike and a random value differently; a filter
        // matches on the `*` alone.
        for wildcard in [v[0], v[2]] {
            let twin = wildcard.replace('*', "~");
            let Some(a) = sh.send(req, req.bytes(Some((point, &twin)))).await else {
                return;
            };
            if same(&a, &t) {
                return;
            }
        }
        report(
            sh,
            req,
            point,
            f.flow_id,
            Hit {
                check: LDAP_INJECTION,
                title: "LDAP injection (wildcard filter)",
                severity: Severity::High,
                confidence: Confidence::Firm,
                detail: format!(
                    "In {} the values `{}` and `{}` (filter wildcards) gave one answer (status {}), and two random \
                     values gave another (status {}).",
                    req.label(point),
                    v[0],
                    v[2],
                    t.status,
                    f.status
                ),
                payload: v[0].to_string(),
                remediation: LDAP_FIX,
                cwe: 90,
            },
        );
    }
}

/// The first variant whose true conditions (appended to `orig`) answer alike, whose false ones answer alike, and
/// whose true and false answers differ. Returns the variant and the true and false answers.
async fn boolean<'a>(
    sh: &Shared,
    req: &Req,
    point: &Point,
    orig: &str,
    variants: &'a [[&'a str; 4]],
) -> Option<(&'a [&'a str; 4], Answer, Answer)> {
    for v in variants {
        let [t, f, t2, f2] = v.map(|c| format!("{orig}{c}"));
        let at = sh.send(req, req.bytes(Some((point, &t)))).await?;
        let af = sh.send(req, req.bytes(Some((point, &f)))).await?;
        if same(&at, &af) {
            continue;
        }
        let at2 = sh.send(req, req.bytes(Some((point, &t2)))).await?;
        let af2 = sh.send(req, req.bytes(Some((point, &f2)))).await?;
        if same(&at, &at2) && same(&af, &af2) {
            return Some((v, at, af));
        }
    }
    None
}

/// [`boolean`] with the four values sent as they are, not appended to the original.
async fn boolean_replacing<'a>(
    sh: &Shared,
    req: &Req,
    point: &Point,
    variants: &'a [[&'a str; 4]],
) -> Option<(&'a [&'a str; 4], Answer, Answer)> {
    boolean(sh, req, point, "", variants).await
}

const XPATH_FIX: &str = "Use parameterised XPath (variables bound through a resolver), or validate the value against an allow list.";
const LDAP_FIX: &str =
    "Escape filter values (RFC 4515) or use a library that binds them, and validate against an allow list.";
