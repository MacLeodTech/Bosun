//! Values the server writes into something that is read again: a page with server-side includes, an expression
//! language, a stylesheet, a link, a mail conversation, a spreadsheet, a stored record.
//!
//! Each check first asks whether it could work at all: whether the value comes back, what the input is called, what
//! kind of page answers. That is learned from requests the unit sends anyway where it can be (see [`crate::inert`]),
//! so an input the flaw cannot reach costs nothing or one request.

use serde_json::Value;

use crate::checks::{Hit, report, sum};
use crate::extra::report_at;
use crate::{Confidence, Point, Req, Severity, Shared, Strength, inert};

pub const SSI: &str = "active-ssi";
pub const EL_INJECTION: &str = "active-el-injection";
pub const XSLT: &str = "active-xslt";
pub const PARAMETER_POLLUTION: &str = "active-parameter-pollution";
pub const MAIL_INJECTION: &str = "active-mail-injection";
pub const CSV_INJECTION: &str = "active-csv-injection";
pub const MASS_ASSIGNMENT: &str = "active-mass-assignment";

/// The checks here that probe one insertion point, in the order a unit runs them.
pub(crate) const POINT: &[&str] = &[
    SSI,
    EL_INJECTION,
    XSLT,
    PARAMETER_POLLUTION,
    MAIL_INJECTION,
    CSV_INJECTION,
];

pub(crate) async fn run(sh: &Shared, req: &Req, point: &Point, id: &str) {
    match id {
        SSI => ssi(sh, req, point).await,
        EL_INJECTION => el(sh, req, point).await,
        XSLT => xslt(sh, req, point).await,
        PARAMETER_POLLUTION => parameter_pollution(sh, req, point).await,
        MAIL_INJECTION => mail(sh, req, point).await,
        CSV_INJECTION => csv(sh, req, point).await,
        _ => {}
    }
}

/// Whether the value comes back. Asked of what the unit has already seen; one marker is sent when nothing has.
async fn comes_back(sh: &Shared, req: &Req, point: &Point) -> bool {
    if let Some(known) = inert::echoed() {
        return known;
    }
    let marker = sh.marker();
    let Some(a) = sh.send(req, req.bytes(Some((point, &marker)))).await else {
        return false;
    };
    a.body.contains(&marker)
}

/// What the input is called, without the kind of point it is.
fn name_of(req: &Req, point: &Point) -> String {
    let label = req.label(point);
    let name = label.split_once(':').map_or(label.as_str(), |x| x.1);
    name.rsplit('/').next().unwrap_or(name).to_ascii_lowercase()
}

pub(crate) async fn ssi(sh: &Shared, req: &Req, point: &Point) {
    if !comes_back(sh, req, point).await {
        return;
    }
    let (a, _, _) = sum(sh);
    let (open, close) = (sh.marker(), sh.marker());
    let payload = format!("{open}<!--#set var=\"v\" value=\"{a}\" --><!--#echo var=\"v\" -->{close}");
    let Some(r) = sh.send(req, req.bytes(Some((point, &payload)))).await else {
        return;
    };
    // A filter that only drops comments leaves the two markers side by side.
    if !r.body.contains(&format!("{open}{a}{close}")) {
        return;
    }
    report(
        sh,
        req,
        point,
        r.flow_id,
        Hit {
            check: SSI,
            title: "Server-side include injection",
            severity: Severity::High,
            confidence: Confidence::Certain,
            detail: format!(
                "Include directives sent in {} were run by the server: a variable was set and printed.",
                req.label(point)
            ),
            payload,
            remediation: "Turn server-side includes off, or escape `<` in anything written into an included page.",
            cwe: 97,
        },
    );
}

/// The expression syntaxes the template check does not send: selection (`*{}`), OGNL (`%{}`), preprocessing.
pub(crate) async fn el(sh: &Shared, req: &Req, point: &Point) {
    if crate::checks::already_found(sh, req, point, crate::checks::SSTI) || !comes_back(sh, req, point).await
    {
        return;
    }
    let (a, b, product) = sum(sh);
    let mut payloads = vec![format!("*{{{a}*{b}}}"), format!("%{{{a}*{b}}}")];
    if sh.strength() != Strength::Low {
        payloads.push(format!("__${{{a}*{b}}}__::.x"));
    }
    for payload in payloads {
        let Some(r) = sh.send(req, req.bytes(Some((point, &payload)))).await else {
            return;
        };
        if !r.body.contains(&product.to_string()) {
            continue;
        }
        report(
            sh,
            req,
            point,
            r.flow_id,
            Hit {
                check: EL_INJECTION,
                title: "Expression language injection",
                severity: Severity::High,
                confidence: Confidence::Firm,
                detail: format!(
                    "`{payload}` sent in {} came back as {product}: the value is evaluated as an expression.",
                    req.label(point)
                ),
                payload,
                remediation: "Never evaluate request data as an expression; pass it to the view as a value.",
                cwe: 917,
            },
        );
        return;
    }
}

/// Names under which an application takes a stylesheet or a template.
fn takes_stylesheet(req: &Req, point: &Point) -> bool {
    let name = name_of(req, point);
    matches!(point, Point::Xml(_))
        || ["xsl", "stylesheet", "transform", "template", "style"]
            .iter()
            .any(|k| name.contains(k))
        || req.value(point).trim_start().starts_with('<')
}

pub(crate) async fn xslt(sh: &Shared, req: &Req, point: &Point) {
    if !takes_stylesheet(req, point) {
        return;
    }
    let (a, b, product) = sum(sh);
    const NS: &str = "http://www.w3.org/1999/XSL/Transform";
    let element = format!("<xsl:value-of xmlns:xsl=\"{NS}\" select=\"{a}*{b}\"/>");
    let sheet = format!(
        "<xsl:stylesheet version=\"1.0\" xmlns:xsl=\"{NS}\"><xsl:template match=\"/\"><xsl:value-of select=\"{a}*{b}\"/></xsl:template></xsl:stylesheet>"
    );
    for payload in [element, sheet] {
        let Some(r) = sh.send(req, req.bytes(Some((point, &payload)))).await else {
            return;
        };
        if !r.body.contains(&product.to_string()) {
            continue;
        }
        report(
            sh,
            req,
            point,
            r.flow_id,
            Hit {
                check: XSLT,
                title: "XSLT injection",
                severity: Severity::High,
                confidence: Confidence::Firm,
                detail: format!(
                    "A stylesheet element sent in {} was run: it printed {product}, which the request does not hold.",
                    req.label(point)
                ),
                payload,
                remediation: "Do not build stylesheets from request data, and turn off extension functions.",
                cwe: 91,
            },
        );
        return;
    }
}

/// Whether `text` sits in the value of a `href`, `src` or `action` attribute of `page`.
fn in_an_address(page: &str, text: &str) -> bool {
    page.match_indices(text).any(|(at, _)| {
        let before = &page[..at];
        let Some(quote) = before.rfind(['"', '\'']) else {
            return false;
        };
        let lead = before[..quote]
            .trim_end()
            .trim_end_matches('=')
            .trim_end()
            .to_ascii_lowercase();
        ["href", "src", "action"].iter().any(|a| lead.ends_with(a))
    })
}

/// Client-side parameter pollution: a value written into a link without encoding can add parameters to it.
pub(crate) async fn parameter_pollution(sh: &Shared, req: &Req, point: &Point) {
    if !matches!(point, Point::Query(_) | Point::Form(_)) || !comes_back(sh, req, point).await {
        return;
    }
    let marker = sh.marker();
    let payload = format!("{marker}&hpp{marker}=1");
    let Some(r) = sh.send(req, req.bytes(Some((point, &payload)))).await else {
        return;
    };
    let added = format!("{marker}&hpp{marker}=1");
    let as_entity = format!("{marker}&amp;hpp{marker}=1");
    if !in_an_address(&r.body, &added) && !in_an_address(&r.body, &as_entity) {
        return;
    }
    report(
        sh,
        req,
        point,
        r.flow_id,
        Hit {
            check: PARAMETER_POLLUTION,
            title: "Parameter pollution in a link",
            severity: Severity::Medium,
            confidence: Confidence::Firm,
            detail: format!(
                "A value sent in {} is written into a link without being encoded, so it can add parameters to the \
                 address a visitor follows.",
                req.label(point)
            ),
            payload,
            remediation: "Percent-encode a value before writing it into an address.",
            cwe: 235,
        },
    );
}

fn mail_name(name: &str) -> bool {
    ["mail", "subject", "recipient", "bcc", "msg", "message"]
        .iter()
        .any(|k| name.contains(k))
        || matches!(name, "to" | "from" | "cc" | "folder")
}

/// What a mail server, or the library talking to it, says to a command it was not expecting.
const MAIL_ERRORS: &[&str] = &[
    "500 5.5.1",
    "500 5.5.2",
    "502 5.5.1",
    "502 5.5.2",
    "503 5.5.1",
    "Syntax error, command unrecognized",
    "Bad sequence of commands",
    "BAD Command",
    "BAD Could not parse",
    "SMTPRecipientsRefused",
    "SMTPDataError",
];

pub(crate) async fn mail(sh: &Shared, req: &Req, point: &Point) {
    if !mail_name(&name_of(req, point)) {
        return;
    }
    let orig = req.value(point);
    // Where there is a callback server, an added recipient there proves it whatever the page says.
    if let Some(o) = &sh.opts.oast {
        let probe = o.client.payload(&sh.marker());
        let payload = format!("{orig}\r\nBcc: bsn@{}", probe.host);
        let raw = req.bytes(Some((point, &payload)));
        let shown = payload.escape_default().to_string();
        crate::oast::fire(sh, req, MAIL_INJECTION, probe.tag, req.label(point), shown, raw).await;
    }
    let marker = sh.marker();
    // The same value with and without the line break: only the break may draw the error.
    let control = format!("{orig} {marker}");
    let payload = format!("{orig}\r\n{marker}");
    let Some(r) = sh.send(req, req.bytes(Some((point, &payload)))).await else {
        return;
    };
    let Some(error) = MAIL_ERRORS.iter().find(|e| r.body.contains(*e)) else {
        return;
    };
    let Some(c) = sh.send(req, req.bytes(Some((point, &control)))).await else {
        return;
    };
    if c.body.contains(error) {
        return;
    }
    report(
        sh,
        req,
        point,
        r.flow_id,
        Hit {
            check: MAIL_INJECTION,
            title: "Mail command injection",
            severity: Severity::High,
            confidence: Confidence::Tentative,
            detail: format!(
                "A line break sent in {} drew a mail server's error (`{error}`); the same value without it did \
                 not. The value reaches the mail conversation as commands.",
                req.label(point)
            ),
            payload: payload.escape_default().to_string(),
            remediation: "Refuse line breaks in addresses and subjects, and use a mail library that does.",
            cwe: 93,
        },
    );
}

/// Whether a CSV download holds a cell that starts with `formula`.
fn starts_a_cell(csv: &str, formula: &str) -> bool {
    csv.match_indices(formula).any(|(at, _)| {
        let before = csv[..at].strip_suffix('"').unwrap_or(&csv[..at]);
        before.is_empty() || before.ends_with([',', ';', '\t', '\n'])
    })
}

fn is_csv(content_type: &str) -> bool {
    content_type.to_ascii_lowercase().contains("csv")
}

/// A formula saved by a write, to be looked for in the downloads once every input has been tried.
pub(crate) struct SavedFormula {
    url: String,
    point: String,
    payload: String,
}

pub(crate) async fn csv(sh: &Shared, req: &Req, point: &Point) {
    let kind = match inert::content_type() {
        Some(k) => k,
        None => match sh.send(req, req.bytes(None)).await {
            Some(a) => a.content_type,
            None => return,
        },
    };
    if !is_csv(&kind) {
        save_formula(sh, req, point).await;
        return;
    }
    let (a, _, _) = sum(sh);
    let payload = format!("=1+{a}");
    let Some(r) = sh.send(req, req.bytes(Some((point, &payload)))).await else {
        return;
    };
    if !is_csv(&r.content_type) || !starts_a_cell(&r.body, &payload) {
        return;
    }
    report(
        sh,
        req,
        point,
        r.flow_id,
        Hit {
            check: CSV_INJECTION,
            title: "CSV formula injection",
            severity: Severity::Medium,
            confidence: Confidence::Firm,
            detail: format!(
                "A value sent in {} starts a cell of the CSV download as written: a spreadsheet runs it as a formula.",
                req.label(point)
            ),
            payload,
            remediation: "Put an apostrophe before a cell that starts with `=`, `+`, `-`, `@`, a tab or a return.",
            cwe: 1236,
        },
    );
}

/// On a test system, leaves a formula in each form or JSON field a write takes: it changes data.
async fn save_formula(sh: &Shared, req: &Req, point: &Point) {
    if !sh.opts.test_system
        || !matches!(req.method(), "POST" | "PUT" | "PATCH")
        || !matches!(point, Point::Form(_) | Point::Json(_))
    {
        return;
    }
    let (a, _, _) = sum(sh);
    let payload = format!("=1+{a}");
    if sh.send(req, req.bytes(Some((point, &payload)))).await.is_none() {
        return;
    }
    sh.formulas
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .push(SavedFormula {
            url: req.base_url(),
            point: req.label(point),
            payload,
        });
}

/// The most downloads read for saved formulas.
const MAX_DOWNLOADS: usize = 20;

/// Whether a target looks like it hands out a file of records.
pub(crate) fn is_download(req: &Req) -> bool {
    let url = req.base_url().to_ascii_lowercase();
    let path = url.split('?').next().unwrap_or("");
    req.method() == "GET"
        && ["csv", "export", "download", "report"]
            .iter()
            .any(|w| path.contains(w))
}

/// Reads each download once, after the writes, and reports the formulas that start a cell in one.
pub(crate) async fn saved_formulas(sh: &Shared, downloads: &[std::sync::Arc<Req>]) {
    let saved = std::mem::take(
        &mut *sh
            .formulas
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner),
    );
    if saved.is_empty() {
        return;
    }
    let mut left: Vec<&SavedFormula> = saved.iter().collect();
    for req in downloads.iter().take(MAX_DOWNLOADS) {
        let Some(a) = sh.send(req, req.bytes(None)).await else {
            continue;
        };
        if !is_csv(&a.content_type) {
            continue;
        }
        left.retain(|f| {
            if !starts_a_cell(&a.body, &f.payload) {
                return true;
            }
            sh.report(crate::Finding {
                check: CSV_INJECTION.into(),
                title: "CSV formula injection (saved, then downloaded)".into(),
                severity: Severity::Medium,
                confidence: Confidence::Firm,
                url: f.url.clone(),
                point: f.point.clone(),
                payload: f.payload.clone(),
                detail: format!(
                    "A value saved through {} starts a cell of the CSV download at {} as written: a spreadsheet \
                     runs it as a formula.",
                    f.point,
                    req.base_url()
                ),
                remediation: "Put an apostrophe before a cell that starts with `=`, `+`, `-`, `@`, a tab or a return."
                    .into(),
                cwe: vec![1236],
                flow_id: a.flow_id,
            });
            false
        });
    }
}

/// Fields that decide what an account may do, and the value that would give it more.
const GRANTS: &[(&str, &str)] = &[
    ("isAdmin", "true"),
    ("is_admin", "true"),
    ("admin", "true"),
    ("isStaff", "true"),
    ("is_staff", "true"),
    ("isVerified", "true"),
    ("verified", "true"),
    ("role", "\"admin\""),
];

/// The value of the first `name` anywhere in `v`.
fn field<'a>(v: &'a Value, name: &str, depth: u8) -> Option<&'a Value> {
    let o = v.as_object()?;
    o.get(name).or_else(|| {
        (depth < 3)
            .then(|| o.values().find_map(|x| field(x, name, depth + 1)))
            .flatten()
    })
}

/// The request with `name` added: a JSON member, or another pair of a form.
fn with_field(req: &Req, name: &str, grant: &str) -> Option<(Req, String)> {
    let text = req.body_text()?;
    let kind = req.content_type().to_ascii_lowercase();
    if let Ok(Value::Object(mut body)) = serde_json::from_str(&text) {
        if body.contains_key(name) {
            return None;
        }
        body.insert(name.to_string(), serde_json::from_str(grant).ok()?);
        let text = Value::Object(body).to_string();
        return Some((req.with_body(req.method(), "application/json", &text), text));
    }
    if !kind.contains("x-www-form-urlencoded") || req.params().iter().any(|(k, _)| k == name) {
        return None;
    }
    let text = format!("{text}&{name}={}", grant.trim_matches('"'));
    let changed = req.with_body(req.method(), "application/x-www-form-urlencoded", &text);
    Some((changed, text))
}

async fn json_of(sh: &Shared, req: &Req) -> Option<(Value, i64)> {
    let a = sh.send(req, req.bytes(None)).await?;
    Some((serde_json::from_str(&a.body).unwrap_or(Value::Null), a.flow_id))
}

/// Mass assignment on a write: where the record (the answer, or the same address read with `GET`) names a field
/// that grants rights, the field is sent too, and reported when the record then shows the sent value. Nothing is
/// tried on a record that names none.
pub(crate) async fn mass_assignment(sh: &Shared, req: &Req) {
    if !matches!(req.method(), "POST" | "PUT" | "PATCH") || with_field(req, "bsn_probe", "true").is_none() {
        return;
    }
    let record = req.page(None);
    let Some((read_before, _)) = json_of(sh, &record).await else {
        return;
    };
    let Some((answer_before, _)) = json_of(sh, req).await else {
        return;
    };
    for (name, grant) in GRANTS {
        let Ok(wanted) = serde_json::from_str::<Value>(grant) else {
            continue;
        };
        let now = field(&answer_before, name, 0).or_else(|| field(&read_before, name, 0));
        if now.is_none_or(|now| *now == wanted) {
            continue;
        }
        let Some((changed, sent)) = with_field(req, name, grant) else {
            continue;
        };
        let Some((mut after, flow_id)) = json_of(sh, &changed).await else {
            return;
        };
        if field(&after, name, 0).is_none() {
            let Some((read, _)) = json_of(sh, &record).await else {
                return;
            };
            after = read;
        }
        if field(&after, name, 0) != Some(&wanted) {
            continue;
        }
        report_at(
            sh,
            req,
            format!("field:{name}"),
            flow_id,
            Hit {
                check: MASS_ASSIGNMENT,
                title: "Mass assignment of a field that grants rights",
                severity: Severity::High,
                confidence: Confidence::Firm,
                detail: format!(
                    "The record named `{name}`; sending `{name}` with the request set it to {wanted}. The \
                     application takes fields it does not offer."
                ),
                payload: sent,
                remediation: "Copy only the fields the request is meant to set, by name.",
                cwe: 915,
            },
        );
    }
}
