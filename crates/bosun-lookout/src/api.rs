//! The polling API a client (the Bosun scanner, or anything that sends `Authorization: Bearer <key>`) uses.
//!
//! * `GET  /healthz`                              liveness, no authentication
//! * `POST /v1/sessions`                          register: returns a token and the host name to put in payloads
//! * `GET  /v1/sessions/{token}/interactions`     `?after=<seq>&limit=<n>`: what was recorded since `after`
//! * `DELETE /v1/sessions/{token}`                forget a session and its interactions
//!
//! Every route but `/healthz` authenticates first (the equivalent of `caller.require` in the engine's API).
//! A session belongs to the client that registered it; any other client gets 404 for it. Failed
//! authentications are rate limited per source, and each client's requests are rate limited.

use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::extract::{ConnectInfo, DefaultBodyLimit, Path, Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use tokio::net::TcpStream;
use tower::ServiceExt;

use crate::server::Shared;
use crate::store::RegisterError;
use crate::token::{key_digest, looks_like_token};

/// Most interactions one poll returns.
pub const MAX_POLL: usize = 500;

#[derive(Serialize)]
struct ErrorBody {
    error: &'static str,
}

fn err(status: StatusCode, msg: &'static str) -> Response {
    (status, Json(ErrorBody { error: msg })).into_response()
}

#[derive(Serialize)]
struct Registered {
    token: String,
    /// Use `<anything>.<host>` or `<host>` itself in payloads.
    host: String,
    domain: String,
    expires_at_ms: u64,
}

#[derive(Deserialize)]
struct PollQuery {
    after: Option<u64>,
    limit: Option<usize>,
}

pub fn router(shared: Arc<Shared>) -> Router {
    Router::new()
        .route("/healthz", get(|| async { "ok\n" }))
        .route("/v1/sessions", axum::routing::post(register))
        .route("/v1/sessions/{token}/interactions", get(poll))
        .route("/v1/sessions/{token}", axum::routing::delete(delete))
        .layer(DefaultBodyLimit::max(1024))
        .with_state(shared)
}

/// The client behind the request's key, or the response that refuses it.
fn authenticate(
    shared: &Shared,
    headers: &HeaderMap,
    peer: SocketAddr,
) -> Result<String, (StatusCode, &'static str)> {
    let src = peer.ip().into();
    if !shared.auth_failures.would_allow(&src) {
        return Err((StatusCode::TOO_MANY_REQUESTS, "too many failed attempts"));
    }
    let key = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| {
            let (scheme, rest) = v.split_once(' ')?;
            scheme.eq_ignore_ascii_case("bearer").then(|| rest.trim())
        });
    let found = key.and_then(|k| {
        let d = key_digest(k);
        // Compare against every client, so the time does not say which one matched.
        let mut found = None;
        for c in &shared.clients {
            if bool::from(c.digest.ct_eq(&d)) {
                found = Some(c.name.clone());
            }
        }
        found
    });
    let Some(name) = found else {
        shared.auth_failures.check(&src);
        return Err((StatusCode::UNAUTHORIZED, "a valid API key is required"));
    };
    if !shared.api_limit.check(&name) {
        return Err((StatusCode::TOO_MANY_REQUESTS, "rate limit exceeded"));
    }
    Ok(name)
}

async fn register(
    State(shared): State<Arc<Shared>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response {
    let client = match authenticate(&shared, &headers, peer) {
        Ok(c) => c,
        Err((s, m)) => return err(s, m),
    };
    match shared.store.register(&client) {
        Ok(s) => (
            StatusCode::CREATED,
            Json(Registered {
                host: format!("{}.{}", s.token, shared.domain),
                token: s.token,
                domain: shared.domain.clone(),
                expires_at_ms: s.expires_at_ms,
            }),
        )
            .into_response(),
        Err(RegisterError::TooManySessions) => err(StatusCode::SERVICE_UNAVAILABLE, "the server is full"),
        Err(RegisterError::TooManyForClient) => err(StatusCode::TOO_MANY_REQUESTS, "too many open sessions"),
    }
}

async fn poll(
    State(shared): State<Arc<Shared>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(token): Path<String>,
    Query(q): Query<PollQuery>,
) -> Response {
    let client = match authenticate(&shared, &headers, peer) {
        Ok(c) => c,
        Err((s, m)) => return err(s, m),
    };
    let limit = q.limit.unwrap_or(MAX_POLL).clamp(1, MAX_POLL);
    if !looks_like_token(&token) {
        return err(StatusCode::NOT_FOUND, "no such session");
    }
    match shared.store.poll(&token, &client, q.after.unwrap_or(0), limit) {
        Some(p) => Json(p).into_response(),
        None => err(StatusCode::NOT_FOUND, "no such session"),
    }
}

async fn delete(
    State(shared): State<Arc<Shared>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(token): Path<String>,
) -> Response {
    let client = match authenticate(&shared, &headers, peer) {
        Ok(c) => c,
        Err((s, m)) => return err(s, m),
    };
    if shared.store.delete(&token, &client) {
        tracing::info!(client = %client, "session deleted");
        StatusCode::NO_CONTENT.into_response()
    } else {
        err(StatusCode::NOT_FOUND, "no such session")
    }
}

/// Serve one API connection (HTTP/1.1, with a header timeout).
pub async fn serve_conn(app: Router, stream: TcpStream, peer: SocketAddr) {
    let svc = hyper::service::service_fn(move |mut req: hyper::Request<hyper::body::Incoming>| {
        let app = app.clone();
        req.extensions_mut().insert(ConnectInfo(peer));
        async move {
            Ok::<_, Infallible>(
                app.oneshot(req.map(axum::body::Body::new))
                    .await
                    .unwrap_or_else(|e| match e {}),
            )
        }
    });
    let mut b = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new());
    b.http1()
        .timer(TokioTimer::new())
        .header_read_timeout(Duration::from_secs(10));
    let _ = b.serve_connection(TokioIo::new(stream), svc).await;
}
