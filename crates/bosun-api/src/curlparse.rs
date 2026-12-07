//! Paste a curl command: `POST /tools/curl/parse` turns pasted shell text into request drafts. It only parses.
//! Nothing is sent, no file is read (a command that would read one is refused) and no proxy or TLS option from the
//! text is honoured; see `bosun_import::parse_curl` for the flag policy. A draft is sent later, from the Repeater
//! or the CLI, through the scope gate like any other tool request. Parsing is pure computation, so the viewer role
//! is enough, and nothing is audited.

use axum::Json;
use axum::extract::DefaultBodyLimit;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use bosun_import::{CurlError, Draft, MAX_COMMAND, Note, Rejected, parse_curl};
use bosun_store::Role;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::auth::Caller;
use crate::security::reject;

type R = Result<Response, Response>;

/// The request body limit of the route: the command text plus the JSON around it.
pub fn body_limit() -> DefaultBodyLimit {
    DefaultBodyLimit::max(MAX_COMMAND * 2 + 1024)
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct CurlParseBody {
    /// The pasted shell text: one or more `curl` commands (at most 256 KiB).
    pub command: String,
}

/// One request read from a `curl` command.
#[derive(Debug, Serialize, ToSchema)]
pub struct CurlRequest {
    /// Which `curl` command of the paste it came from, from 1.
    pub command: u32,
    pub method: String,
    /// An absolute `http` or `https` URL.
    pub url: String,
    /// Header name and value pairs, in the order given.
    pub headers: Vec<[String; 2]>,
    /// The body as base64 (empty when there is none).
    pub body_base64: String,
    /// The body as text when it is valid UTF-8, otherwise null.
    pub body_text: Option<String>,
    /// What was left out and why.
    pub notes: Vec<Note>,
}

/// A `curl` command that yielded no request.
#[derive(Debug, Serialize, ToSchema)]
pub struct CurlRejected {
    pub command: u32,
    pub notes: Vec<Note>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct CurlParseReply {
    pub requests: Vec<CurlRequest>,
    /// Commands (or URLs) refused, for example because they would read a file.
    pub rejected: Vec<CurlRejected>,
}

fn request(d: Draft) -> CurlRequest {
    CurlRequest {
        command: u32::try_from(d.command).unwrap_or(u32::MAX),
        method: d.method,
        url: d.url,
        headers: d.headers.into_iter().map(|(k, v)| [k, v]).collect(),
        body_base64: B64.encode(&d.body),
        body_text: String::from_utf8(d.body).ok(),
        notes: d.notes,
    }
}

fn rejected(r: Rejected) -> CurlRejected {
    CurlRejected {
        command: u32::try_from(r.command).unwrap_or(u32::MAX),
        notes: r.notes,
    }
}

pub async fn parse(caller: Caller, Json(b): Json<CurlParseBody>) -> R {
    caller.require(Role::Viewer)?;
    let parsed = parse_curl(&b.command).map_err(|e| match e {
        CurlError::TooLarge => reject(StatusCode::PAYLOAD_TOO_LARGE, &e.to_string()),
        e => reject(StatusCode::UNPROCESSABLE_ENTITY, &e.to_string()),
    })?;
    Ok(Json(CurlParseReply {
        requests: parsed.requests.into_iter().map(request).collect(),
        rejected: parsed.rejected.into_iter().map(rejected).collect(),
    })
    .into_response())
}
