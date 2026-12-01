//! CDP messages. Everything read from the browser is untrusted: the page's scripts can influence what an event
//! carries, and a compromised renderer can send anything. Parsing never panics and is size-capped.

use serde_json::{Value, json};

/// The largest message read from the browser.
pub const MAX_MESSAGE: usize = 16 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, thiserror::Error)]
pub enum CdpError {
    #[error("message of {0} bytes is over the limit")]
    TooLarge(usize),
    #[error("not JSON: {0}")]
    Json(String),
    #[error("not a CDP message")]
    Shape,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Incoming {
    Response {
        id: u64,
        session: Option<String>,
        result: Result<Value, RemoteError>,
    },
    Event {
        method: String,
        session: Option<String>,
        params: Value,
    },
}

#[derive(Debug, Clone, PartialEq, thiserror::Error)]
#[error("browser error {code}: {message}")]
pub struct RemoteError {
    pub code: i64,
    pub message: String,
}

pub fn parse_message(text: &str) -> Result<Incoming, CdpError> {
    if text.len() > MAX_MESSAGE {
        return Err(CdpError::TooLarge(text.len()));
    }
    let v: Value = serde_json::from_str(text).map_err(|e| CdpError::Json(e.to_string()))?;
    let obj = v.as_object().ok_or(CdpError::Shape)?;
    let session = obj.get("sessionId").and_then(Value::as_str).map(str::to_string);
    if let Some(id) = obj.get("id") {
        let id = id.as_u64().ok_or(CdpError::Shape)?;
        let result = match obj.get("error") {
            Some(e) => Err(RemoteError {
                code: e.get("code").and_then(Value::as_i64).unwrap_or(0),
                message: e
                    .get("message")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .chars()
                    .take(500)
                    .collect(),
            }),
            None => Ok(obj.get("result").cloned().unwrap_or(Value::Null)),
        };
        return Ok(Incoming::Response { id, session, result });
    }
    let method = obj.get("method").and_then(Value::as_str).ok_or(CdpError::Shape)?;
    Ok(Incoming::Event {
        method: method.to_string(),
        session,
        params: obj.get("params").cloned().unwrap_or(Value::Null),
    })
}

pub fn encode_request(id: u64, method: &str, params: Value, session: Option<&str>) -> String {
    let mut v = json!({"id": id, "method": method, "params": params});
    if let Some(s) = session {
        v["sessionId"] = json!(s);
    }
    v.to_string()
}

/// A `Fetch.requestPaused` event: the request id and URL the browser is holding until it is told what to do.
pub fn paused_request(params: &Value) -> Option<(String, String)> {
    let id = params.get("requestId")?.as_str()?;
    let url = params.get("request")?.get("url")?.as_str()?;
    Some((id.to_string(), url.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn parses_responses_and_events() {
        assert_eq!(
            parse_message(r#"{"id":3,"result":{"a":1},"sessionId":"S"}"#),
            Ok(Incoming::Response {
                id: 3,
                session: Some("S".into()),
                result: Ok(json!({"a":1}))
            })
        );
        assert_eq!(
            parse_message(r#"{"id":4,"error":{"code":-32000,"message":"nope"}}"#),
            Ok(Incoming::Response {
                id: 4,
                session: None,
                result: Err(RemoteError {
                    code: -32000,
                    message: "nope".into()
                })
            })
        );
        assert_eq!(
            parse_message(r#"{"method":"Page.loadEventFired","params":{"timestamp":1}}"#),
            Ok(Incoming::Event {
                method: "Page.loadEventFired".into(),
                session: None,
                params: json!({"timestamp":1})
            })
        );
    }

    #[test]
    fn rejects_junk() {
        for bad in [
            "",
            "[]",
            "1",
            "{}",
            r#"{"id":"x"}"#,
            r#"{"id":-1}"#,
            r#"{"method":5}"#,
            "{",
        ] {
            assert!(parse_message(bad).is_err(), "{bad}");
        }
        assert_eq!(
            parse_message(&" ".repeat(MAX_MESSAGE + 1)),
            Err(CdpError::TooLarge(MAX_MESSAGE + 1))
        );
    }

    #[test]
    fn encodes_requests() {
        let t = encode_request(7, "Page.enable", json!({}), Some("S"));
        let v: Value = serde_json::from_str(&t).unwrap();
        assert_eq!(
            v,
            json!({"id":7,"method":"Page.enable","params":{},"sessionId":"S"})
        );
    }

    #[test]
    fn paused_request_fields() {
        let p = json!({"requestId":"r1","request":{"url":"http://a.test/"}});
        assert_eq!(paused_request(&p), Some(("r1".into(), "http://a.test/".into())));
        assert_eq!(paused_request(&json!({"requestId":1})), None);
    }

    proptest! {
        #[test]
        fn never_panics(s in ".{0,300}") {
            let _ = parse_message(&s);
        }
    }
}
