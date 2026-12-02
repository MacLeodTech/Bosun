//! OAuth 2.0 and OpenID Connect misconfiguration: an authorization endpoint that sends the code to a `redirect_uri`
//! it was never given, and a provider document that offers weak options.

use serde_json::Value;

use crate::checks::{Hit, header, redirect_host, report};
use crate::extra::report_at;
use crate::{Confidence, Point, Req, Severity, Shared, Strength};

pub const OAUTH_REDIRECT_URI: &str = "active-oauth-redirect-uri";
pub const OIDC_CONFIG: &str = "active-oidc-config";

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
