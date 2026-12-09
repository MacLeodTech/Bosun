//! OAuth 2.0 and OpenID Connect misconfiguration: an authorization endpoint that sends the code to a `redirect_uri`
//! it was never given, and a provider document that offers weak options.

use serde_json::Value;

use crate::checks::{Hit, header, redirect_host, report};
use crate::extra::report_at;
use crate::{Answer, Confidence, Point, Req, Severity, Shared, Strength};

pub const OAUTH_REDIRECT_URI: &str = "active-oauth-redirect-uri";
pub const OIDC_CONFIG: &str = "active-oidc-config";
pub const OAUTH_AUTHORIZATION: &str = "active-oauth-authorization";

/// What an authorization endpoint's answer hands out: `"code"` for an authorization code in the redirect,
/// `"token"` for a token (the implicit flow), `None` if it is not a redirect that carries either.
fn grant(a: &Answer) -> Option<&'static str> {
    if !(300..400).contains(&a.status) {
        return None;
    }
    let l = header(a, "location")?;
    if l.contains("access_token=") || l.contains("id_token=") {
        Some("token")
    } else if l.contains("code=") {
        Some("code")
    } else {
        None
    }
}

/// One finding of [`authorization`].
struct Issue {
    point: &'static str,
    flow_id: i64,
    title: &'static str,
    severity: Severity,
    payload: String,
    detail: String,
    remediation: &'static str,
    cwe: u32,
}

fn issue(sh: &Shared, req: &Req, i: Issue) {
    report_at(
        sh,
        req,
        i.point.to_string(),
        i.flow_id,
        Hit {
            check: OAUTH_AUTHORIZATION,
            title: i.title,
            severity: i.severity,
            confidence: Confidence::Certain,
            payload: i.payload,
            detail: i.detail,
            remediation: i.remediation,
            cwe: i.cwe,
        },
    );
}

/// The authorization request itself: a GET with `response_type` and `client_id` that the endpoint answers with a
/// redirect carrying a code or token. Reported: a request with no `state` that is accepted (nothing ties the answer
/// to the browser that asked: login CSRF); a code request with no PKCE challenge that is accepted, or one whose
/// `code_challenge` can be left out (PKCE is not enforced); and (medium strength and up) a client that asks for
/// `code` being handed a token when the request says `response_type=token` (the implicit flow is on).
pub(crate) async fn authorization(sh: &Shared, req: &Req) {
    if req.method() != "GET" {
        return;
    }
    let (Some(rt_i), Some(_)) = (req.query_index("response_type"), req.query_index("client_id")) else {
        return;
    };
    let rt = req.value(&Point::Query(rt_i));
    let Some(own) = sh.send(req, req.bytes(None)).await else {
        return;
    };
    let Some(own_grant) = grant(&own) else {
        return;
    };
    let filled = req
        .query_index("state")
        .is_some_and(|i| !req.value(&Point::Query(i)).is_empty());
    if !filled {
        issue(
            sh,
            req,
            Issue {
                point: "state",
                flow_id: own.flow_id,
                title: "OAuth authorization request without state is accepted",
                severity: Severity::Medium,
                payload: String::new(),
                detail: format!(
                    "The authorization request has no `state` and the endpoint answered {} with a redirect that \
                     carries a {own_grant}. Nothing ties the answer to the browser that asked, so an attacker can \
                     have a victim's browser finish a login the attacker started (login CSRF).",
                    own.status
                ),
                remediation: "Send a fresh unguessable `state` with every authorization request, keep it in the session, compare it on return, and have the server refuse requests without one.",
                cwe: 352,
            },
        );
    }
    if rt.split(' ').any(|t| t == "code") && own_grant == "code" {
        if req.query_index("code_challenge").is_some() {
            let bare = req
                .without_param("code_challenge")
                .without_param("code_challenge_method");
            if let Some(a) = sh.send(&bare, bare.bytes(None)).await
                && grant(&a) == Some("code")
            {
                issue(
                    sh,
                    req,
                    Issue {
                        point: "code_challenge",
                        flow_id: a.flow_id,
                        title: "OAuth server does not enforce PKCE",
                        severity: Severity::Medium,
                        payload: "code_challenge and code_challenge_method left out".into(),
                        detail: format!(
                            "The request names a `code_challenge`, but the same request without it (and without \
                             `code_challenge_method`) was answered {} with a redirect carrying a code: a stolen \
                             authorization code can be redeemed without the verifier.",
                            a.status
                        ),
                        remediation: "Require a `code_challenge` (method S256) on every authorization code request from a public client, and check the verifier at the token endpoint.",
                        cwe: 345,
                    },
                );
            }
        } else {
            issue(
                sh,
                req,
                Issue {
                    point: "code_challenge",
                    flow_id: own.flow_id,
                    title: "OAuth authorization code request without PKCE is accepted",
                    severity: Severity::Low,
                    payload: String::new(),
                    detail: format!(
                        "The authorization code request has no `code_challenge` and the endpoint answered {} with \
                         a redirect carrying a code: the code is not bound to the client that asked for it.",
                        own.status
                    ),
                    remediation: "Use PKCE (S256) for every authorization code request and require it at the authorization endpoint.",
                    cwe: 345,
                },
            );
        }
    }
    if sh.opts.strength != Strength::Low && rt == "code" {
        let tok = req.bytes(Some((&Point::Query(rt_i), "token")));
        if let Some(a) = sh.send(req, tok).await
            && grant(&a) == Some("token")
        {
            issue(
                sh,
                req,
                Issue {
                    point: "response_type",
                    flow_id: a.flow_id,
                    title: "OAuth endpoint hands out tokens in the redirect (implicit flow)",
                    severity: Severity::Low,
                    payload: "response_type=token".into(),
                    detail: format!(
                        "The request asked for `response_type=code`; the same request with `response_type=token` \
                         was answered {} with a redirect that carries an access token. The token travels in the \
                         URL through the browser and its history, and cannot be bound to the client with PKCE.",
                        a.status
                    ),
                    remediation: "Turn the implicit flow off for the client and allow only response_type=code.",
                    cwe: 757,
                },
            );
        }
    }
}

/// A request for a page that carries a `redirect_uri` is sent again with one the scanner made up: a host nobody
/// registered, and (when the original names a host) that host with a name of ours after it, which gets past a
/// check that only looks at how the value starts. If the answer redirects to the made-up host, the server hands
/// authorization codes or tokens to whoever sets the value.
pub(crate) async fn redirect_uri(sh: &Shared, req: &Req) {
    if req.method() != "GET" {
        return;
    }
    let Some(i) = req.query_index("redirect_uri") else {
        return;
    };
    let point = Point::Query(i);
    let own = format!("{}.invalid", sh.marker());
    let mut tries = vec![(
        format!("https://{own}/cb"),
        own.clone(),
        "a host that was never registered",
    )];
    if sh.opts.strength != Strength::Low
        && let Some(h) = redirect_host(&req.value(&point))
    {
        let host = format!("{h}.{own}");
        tries.push((
            format!("https://{host}/cb"),
            host,
            "the registered host followed by a name of the scanner's (a check that compares only the start of the value accepts it)",
        ));
    }
    for (value, host, what) in tries {
        let Some(a) = sh.send(req, req.bytes(Some((&point, &value)))).await else {
            return;
        };
        if (300..400).contains(&a.status)
            && header(&a, "location").and_then(redirect_host).as_deref() == Some(host.as_str())
        {
            report(
                sh,
                req,
                &point,
                a.flow_id,
                Hit {
                    check: OAUTH_REDIRECT_URI,
                    title: "OAuth redirect_uri is not checked against the registered one",
                    severity: Severity::High,
                    confidence: Confidence::Certain,
                    payload: value,
                    detail: format!(
                        "The authorization endpoint answered {} with a Location on {host}, {what}. Whoever can \
                         get a user to open such a link receives that user's authorization code or token.",
                        a.status
                    ),
                    remediation: "Compare redirect_uri with the registered values for the client by exact string match, before any redirect, and refuse anything else.",
                    cwe: 601,
                },
            );
            return;
        }
    }
}

/// What is weak in an OpenID Connect provider document: `(field, title, severity, detail)`.
pub(crate) fn oidc_issues(doc: &Value) -> Vec<(&'static str, &'static str, Severity, String)> {
    let list = |k: &str| -> Option<Vec<String>> {
        doc.get(k).and_then(Value::as_array).map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .map(str::to_ascii_lowercase)
                .collect()
        })
    };
    let mut out = Vec::new();
    if list("id_token_signing_alg_values_supported").is_some_and(|a| a.iter().any(|x| x == "none")) {
        out.push((
            "id_token_signing_alg_values_supported",
            "OpenID provider allows unsigned ID tokens",
            Severity::High,
            "The provider lists `none` among the algorithms it signs ID tokens with: a client that accepts what the \
             provider offers will accept a token anyone can write."
                .to_string(),
        ));
    }
    if list("response_types_supported").is_some_and(|a| a.iter().any(|t| t.split(' ').any(|p| p == "token")))
    {
        out.push((
            "response_types_supported",
            "OpenID provider offers the implicit flow",
            Severity::Low,
            "Response types that return an access token in the redirect (`token`) are offered: the token travels in \
             the URL fragment, through the browser and its history, and cannot be bound to the client with PKCE."
                .to_string(),
        ));
    }
    // Only judged when the provider says anything about PKCE at all.
    if let Some(m) = list("code_challenge_methods_supported")
        && !m.iter().any(|x| x == "s256")
    {
        out.push((
            "code_challenge_methods_supported",
            "OpenID provider does not offer PKCE with S256",
            Severity::Low,
            "The provider lists PKCE methods but not `S256`: a client can only use `plain`, which gives no protection \
             against a stolen authorization code."
                .to_string(),
        ));
    }
    out
}

/// The provider document at `/.well-known/openid-configuration`, read once per host.
pub(crate) async fn config(sh: &Shared, req: &Req) {
    if sh.is_refused(req) || !sh.first_once("oidc", req) {
        return;
    }
    let page = req.page(Some("/.well-known/openid-configuration"));
    let Some(a) = sh.send(&page, page.bytes(None)).await else {
        return;
    };
    if a.status != 200 {
        return;
    }
    let Ok(doc) = serde_json::from_str::<Value>(&a.body) else {
        return;
    };
    // A real provider document names its issuer.
    if doc.get("issuer").and_then(Value::as_str).is_none() {
        return;
    }
    for (field, title, severity, detail) in oidc_issues(&doc) {
        report_at(
            sh,
            &page,
            field.to_string(),
            a.flow_id,
            Hit {
                check: OIDC_CONFIG,
                title,
                severity,
                confidence: Confidence::Certain,
                payload: String::new(),
                detail,
                remediation: "Offer only the authorization code flow with PKCE (S256) and signed ID tokens (RS256, ES256 or similar).",
                cwe: 757,
            },
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_strong_provider_has_nothing_to_report() {
        let d = json!({
            "issuer": "https://id.example",
            "id_token_signing_alg_values_supported": ["RS256", "ES256"],
            "response_types_supported": ["code", "code id_token"],
            "code_challenge_methods_supported": ["S256", "plain"]
        });
        assert!(oidc_issues(&d).is_empty());
        assert!(oidc_issues(&json!({ "issuer": "https://id.example" })).is_empty());
    }

    #[test]
    fn weak_options_are_named_by_field() {
        let d = json!({
            "issuer": "https://id.example",
            "id_token_signing_alg_values_supported": ["RS256", "None"],
            "response_types_supported": ["code", "id_token token"],
            "code_challenge_methods_supported": ["plain"]
        });
        let f: Vec<_> = oidc_issues(&d).into_iter().map(|x| x.0).collect();
        assert_eq!(
            f,
            [
                "id_token_signing_alg_values_supported",
                "response_types_supported",
                "code_challenge_methods_supported"
            ]
        );
    }
}
