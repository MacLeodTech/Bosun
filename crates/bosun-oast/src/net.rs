//! The one way an OAST client talks to its server: through the scope gate, to the address the gate pinned.

use std::time::Duration;

use bosun_model::{FlowSource, Scheme};
use bosun_scope::Gate;

use crate::OastError;

/// The most one API answer may be, bytes.
pub(crate) const MAX_ANSWER: usize = 4 << 20;

/// How the request proves who sends it.
#[derive(Clone, Copy)]
pub(crate) enum Auth<'a> {
    /// `Authorization: Bearer <key>`.
    Bearer(&'a str),
    /// `Authorization: <value>` as it is (interactsh sends its token bare).
    Raw(&'a str),
    None,
}

pub(crate) struct Call<'a> {
    pub api_url: &'a str,
    pub timeout: Duration,
    pub method: reqwest::Method,
    pub path: &'a str,
    pub auth: Auth<'a>,
    /// A JSON body.
    pub body: Option<Vec<u8>>,
}

/// Send one API request through the gate. Returns status and body.
pub(crate) async fn call(gate: &Gate, c: Call<'_>) -> Result<(u16, Vec<u8>), OastError> {
    let url = reqwest::Url::parse(c.api_url).map_err(|e| OastError::BadUrl(e.to_string()))?;
    let scheme = match url.scheme() {
        "http" => Scheme::Http,
        "https" => Scheme::Https,
        _ => return Err(OastError::BadUrl("use http:// or https://".into())),
    };
    let host = url
        .host_str()
        .ok_or_else(|| OastError::BadUrl("no host".into()))?
        .to_string();
    let port = url
        .port_or_known_default()
        .ok_or_else(|| OastError::BadUrl("no port".into()))?;
    let (g, h) = (gate.clone(), host.clone());
    let pinned = tokio::task::spawn_blocking(move || g.check(FlowSource::Scanner, scheme, &h, port, "/"))
        .await
        .map_err(|e| OastError::Network(e.to_string()))??;
    let addr = *pinned
        .addrs
        .first()
        .ok_or_else(|| OastError::Network("no address".into()))?;
    // The client connects to the pinned address only; it takes no proxy, follows no redirect (so the key cannot be
    // sent anywhere else) and keeps nothing between calls.
    let client = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .resolve(&host, addr)
        .timeout(c.timeout)
        .pool_max_idle_per_host(0)
        .build()
        .map_err(|e| OastError::Network(e.to_string()))?;
    let target = format!("{}{}", c.api_url.trim_end_matches('/'), c.path);
    let mut req = client.request(c.method, target);
    req = match c.auth {
        Auth::Bearer(k) => req.bearer_auth(k),
        Auth::Raw(v) => req.header(reqwest::header::AUTHORIZATION, v),
        Auth::None => req,
    };
    if let Some(b) = c.body {
        req = req
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(b);
    }
    let mut r = req
        .send()
        .await
        .map_err(|e| OastError::Network(e.without_url().to_string()))?;
    let status = r.status().as_u16();
    let mut body = Vec::new();
    while let Some(chunk) = r
        .chunk()
        .await
        .map_err(|e| OastError::Network(e.without_url().to_string()))?
    {
        if body.len() + chunk.len() > MAX_ANSWER {
            return Err(OastError::Answer("answer too large".into()));
        }
        body.extend_from_slice(&chunk);
    }
    Ok((status, body))
}
