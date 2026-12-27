//! Input that a server takes as more than a value: an operator of a document store, a piece of its own language, or
//! the address of code to include.

use base64::Engine as _;

use crate::checks::{Hit, report, shape, sum};
use crate::points::Point;
use crate::{Confidence, Req, Severity, Shared, Strength};

pub const NOSQL_INJECTION: &str = "active-nosqli";
pub const CODE_INJECTION: &str = "active-code-injection";
pub const RFI: &str = "active-rfi";

/// What the MongoDB drivers print.
const NOSQL_ERRORS: &[&str] = &["MongoServerError", "MongoError", "unknown operator: $"];

/// The answer's status and what it says apart from the value and the operator sent.
async fn ask(sh: &Shared, req: &Req, bytes: Vec<u8>, value: &str) -> Option<(u16, String, i64)> {
    let a = sh.send(req, bytes).await?;
    let (status, body) = shape(&a, value);
    Some((status, body.replace("$eq", "").replace("$ne", ""), a.flow_id))
}

/// `name[$ne]=<random>` asks a document store for everything but a value nothing has, `name[$eq]=<random>` for that
/// value: where the first answers unlike a plain random value and the second exactly like it, twice, the application
/// reads operators out of the request.
pub(crate) async fn nosql(sh: &Shared, req: &Req, point: &Point) {
    if !matches!(point, Point::Query(_) | Point::Form(_) | Point::Json(_)) {
        return;
    }
    let mut proof = None;
    for round in 0..2 {
        let value = format!("{}{round}", sh.marker());
        let Some(ne) = req.bytes_operator(point, "$ne", &value) else {
            return;
        };
        let Some(eq) = req.bytes_operator(point, "$eq", &value) else {
            return;
        };
        let Some(plain) = ask(sh, req, req.bytes(Some((point, &value))), &value).await else {
            return;
        };
        let Some(ne) = ask(sh, req, ne, &value).await else {
            return;
        };
        // An answer that matched everything is a page or a redirect, never a refusal or an error.
        if ne.0 >= 400 || (ne.0, &ne.1) == (plain.0, &plain.1) {
            break;
        }
        let Some(eq) = ask(sh, req, eq, &value).await else {
            return;
        };
        if (eq.0, &eq.1) != (plain.0, &plain.1) || !(ne.0 != plain.0 || ne.1.len() > plain.1.len()) {
            break;
        }
        if round == 1 {
            proof = Some((ne.2, format!("[$ne]={value}")));
        }
    }
    if proof.is_none() {
        // An operator the store does not know: it says so.
        let value = sh.marker();
        let Some(bytes) = req.bytes_operator(point, &format!("${value}"), "1") else {
            return;
        };
        let Some(a) = sh.send(req, bytes).await else {
            return;
        };
        if NOSQL_ERRORS.iter().any(|e| a.body.contains(e)) && a.body.contains(&value) {
            proof = Some((a.flow_id, format!("[${value}]=1")));
        }
    }
    let Some((flow, payload)) = proof else { return };
    report(
        sh,
        req,
        point,
        flow,
        Hit {
            check: NOSQL_INJECTION,
            title: "NoSQL injection",
            severity: Severity::High,
            confidence: Confidence::Firm,
            detail: format!(
                "{} was sent as an operator ({payload}) and the database acted on it: a query condition can be \
                 rewritten by whoever sends the request.",
                req.label(point)
            ),
            payload,
            remediation: "Take each value as the type you expect (a string, not an object) before it reaches a query.",
            cwe: 943,
        },
    );
}

/// Each: the language, and the value with `F` where the function that must run goes and `A`, `B` for the numbers.
const CODE: &[(&str, &str, &str)] = &[
    ("PHP", "print", "{orig};F(A*B);//"),
    ("PHP", "print", "';F(A*B);//"),
    ("Python", "str", "'+F(A*B)+'"),
    ("JavaScript", "String", "'+F(A*B)+'"),
    ("PHP", "print", "F(A*B)"),
    ("Python", "str", "F(A*B)"),
    ("JavaScript", "String", "F(A*B)"),
    // Medium strength and up.
    ("PHP", "print", "\";F(A*B);//"),
    ("PHP", "print", "{${F(A*B)}}"),
    ("Python", "str", "\"+F(A*B)+\""),
    ("JavaScript", "String", "\"+F(A*B)+\""),
    // High strength.
    ("PHP", "print", "'.F(A*B).'"),
    ("PHP", "print", "\".F(A*B).\""),
];

/// An expression only a language runtime evaluates: two products it must print, and a made-up function that must
/// print nothing (a calculator takes the numbers whatever surrounds them).
pub(crate) async fn code_injection(sh: &Shared, req: &Req, point: &Point) {
    let orig = req.value(point);
    let (a, b, product) = sum(sh);
    let count = match sh.strength() {
        Strength::Low => 7,
        Strength::Medium => 11,
        Strength::High => CODE.len(),
    };
    let fill = |t: &str, f: &str, a: u64, b: u64| {
        t.replace("{orig}", &orig)
            .replace("F(A*B)", &format!("{f}({a}*{b})"))
    };
    // The short set: each language once inside quotes and once bare.
    let set = if crate::checks::short(sh) {
        &CODE[1..7]
    } else {
        &CODE[..count]
    };
    for (language, function, template) in set {
        let payload = fill(template, function, a, b);
        let Some(r) = sh.send(req, req.bytes(Some((point, &payload)))).await else {
            return;
        };
        if !r.body.contains(&product.to_string()) {
            continue;
        }
        let control = fill(template, "zzqxjv", a, b);
        let Some(c) = sh.send(req, req.bytes(Some((point, &control)))).await else {
            return;
        };
        if c.body.contains(&product.to_string()) {
            continue;
        }
        let (a2, b2) = (a + 7, b + 11);
        let again = fill(template, function, a2, b2);
        let Some(r2) = sh.send(req, req.bytes(Some((point, &again)))).await else {
            return;
        };
        if !r2.body.contains(&(a2 * b2).to_string()) {
            continue;
        }
        report(
            sh,
            req,
            point,
            r.flow_id,
            Hit {
                check: CODE_INJECTION,
                title: "Code injection",
                severity: Severity::High,
                confidence: Confidence::Certain,
                detail: format!(
                    "In {} the {language} expression `{payload}` printed {product}, and a second one printed its own \
                     product: the value is run as code.",
                    req.label(point)
                ),
                payload,
                remediation: "Never pass request data to eval or its relatives; parse the value into the type you need.",
                cwe: 94,
            },
        );
        return;
    }
}

/// A `data:` address holding code: where the number it computes comes back, the file named by the value was included
/// and run.
pub(crate) async fn rfi(sh: &Shared, req: &Req, point: &Point) {
    let (a, b, product) = sum(sh);
    let code = base64::engine::general_purpose::STANDARD.encode(format!("<?php print({a}*{b});?>"));
    let payload = format!("data://text/plain;base64,{code}");
    let Some(r) = sh.send(req, req.bytes(Some((point, &payload)))).await else {
        return;
    };
    if r.body.contains(&product.to_string()) {
        report(
            sh,
            req,
            point,
            r.flow_id,
            Hit {
                check: RFI,
                title: "Remote file inclusion",
                severity: Severity::High,
                confidence: Confidence::Certain,
                detail: format!(
                    "{} took a data: address as a file to include and ran the code in it (it printed {product}).",
                    req.label(point)
                ),
                payload,
                remediation: "Include only files chosen from a fixed list; switch off allow_url_include.",
                cwe: 98,
            },
        );
    }
}
