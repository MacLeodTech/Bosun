//! Parsing raw HTTP/1.x-style messages.
//!
//! History stores every message (HTTP/2 included) in HTTP/1.1 text form, because that is what people read and
//! edit. These parsers turn an edited message back into its parts. They are deliberately lenient about what they
//! accept from the user (bare `\n` line endings, which editors produce) and strict about limits.

use thiserror::Error;

/// Upper bound on the number of headers in a message we parse.
pub const MAX_HEADERS: usize = 256;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ParseError {
    #[error("the message is incomplete: the header block must end with an empty line")]
    Incomplete,
    #[error("invalid HTTP message: {0}")]
    Invalid(String),
}

/// A parsed request. Header names and values are kept as bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawRequest {
    pub method: String,
    /// The request target exactly as written: origin form (`/path?q`) or absolute form.
    pub target: String,
    /// `HTTP/1.0` or `HTTP/1.1` (HTTP/2 messages are written as `HTTP/2`).
    pub version: String,
    pub headers: Vec<(String, Vec<u8>)>,
    pub body: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawResponse {
    pub version: String,
    pub status: u16,
    pub reason: String,
    pub headers: Vec<(String, Vec<u8>)>,
    pub body: Vec<u8>,
}

/// Normalise bare `\n` line endings in the header block to `\r\n`, leaving the body untouched.
fn normalise_head(input: &[u8]) -> Vec<u8> {
    let head_end = find_head_end(input);
    let (head, body) = match head_end {
        Some((end, _)) => input.split_at(end),
        None => (input, &[][..]),
    };
    let mut out = Vec::with_capacity(input.len() + 32);
    let mut prev = 0u8;
    for &b in head {
        if b == b'\n' && prev != b'\r' {
            out.push(b'\r');
        }
        out.push(b);
        prev = b;
    }
    // The separator itself (`\n\n`, `\r\n\r\n` or a mix) has been rewritten as part of `head` above when it
    // was included; make sure it ends with exactly one blank line.
    while out.ends_with(b"\r\n") {
        out.truncate(out.len() - 2);
    }
    out.extend_from_slice(b"\r\n\r\n");
    out.extend_from_slice(body);
    out
}

/// Find the end of the header block. Returns (index just past the blank line, separator length).
fn find_head_end(input: &[u8]) -> Option<(usize, usize)> {
    let mut i = 0;
    while i < input.len() {
        if input[i] == b'\n' {
            if input.get(i + 1) == Some(&b'\n') {
                return Some((i + 2, 2));
            }
            if input.get(i + 1) == Some(&b'\r') && input.get(i + 2) == Some(&b'\n') {
                return Some((i + 3, 3));
            }
        }
        i += 1;
    }
    None
}

fn version_str(v: Option<u8>) -> String {
    match v {
        Some(0) => "HTTP/1.0".into(),
        _ => "HTTP/1.1".into(),
    }
}

/// HTTP/2 and HTTP/3 messages are shown as `HTTP/2` and `HTTP/3`; httparse only knows 1.x, so rewrite the version
/// for parsing. Returns the rewritten message and the token that was there (`HTTP/2` or `HTTP/3`; `HTTP/2.0` and
/// `HTTP/3.0` count as them), if any.
fn swap_h2_version(input: &[u8], in_start_line_prefix: bool) -> (Vec<u8>, Option<&'static str>) {
    const TOKENS: [(&[u8], &str); 4] = [
        (b"HTTP/2.0", "HTTP/2"),
        (b"HTTP/3.0", "HTTP/3"),
        (b"HTTP/2", "HTTP/2"),
        (b"HTTP/3", "HTTP/3"),
    ];
    let line_end = input.iter().position(|&b| b == b'\n').unwrap_or(input.len());
    let line = &input[..line_end];
    // The token is the first word of a status line, or the last word of a request line. Only that position
    // counts: a target such as `/HTTP/2/x` must not be rewritten, because the rewrite would change the target and
    // mark the message as HTTP/2.
    let (start, word_end) = if in_start_line_prefix {
        let end = line.iter().position(|&b| b == b' ').unwrap_or(line.len());
        (0, end)
    } else {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        match line.iter().rposition(|&b| b == b' ') {
            Some(sp) => (sp + 1, line.len()),
            None => return (input.to_vec(), None),
        }
    };
    let word = &line[start..word_end];
    match TOKENS.iter().find(|(t, _)| *t == word) {
        Some((t, shown)) => {
            let mut out = Vec::with_capacity(input.len() + 2);
            out.extend_from_slice(&input[..start]);
            out.extend_from_slice(b"HTTP/1.1");
            out.extend_from_slice(&input[start + t.len()..]);
            (out, Some(shown))
        }
        None => (input.to_vec(), None),
    }
}

impl RawRequest {
    pub fn parse(input: &[u8]) -> Result<Self, ParseError> {
        let (swapped, shown) = swap_h2_version(input, false);
        let data = normalise_head(&swapped);
        let mut headers = [httparse::EMPTY_HEADER; MAX_HEADERS];
        let mut req = httparse::Request::new(&mut headers);
        let status = req.parse(&data).map_err(|e| ParseError::Invalid(e.to_string()))?;
        let httparse::Status::Complete(head_len) = status else {
            return Err(ParseError::Incomplete);
        };
        let method = req.method.ok_or(ParseError::Incomplete)?.to_string();
        let target = req.path.ok_or(ParseError::Incomplete)?.to_string();
        let version = shown.map_or_else(|| version_str(req.version), str::to_string);
        let headers = req
            .headers
            .iter()
            .map(|h| (h.name.to_string(), h.value.to_vec()))
            .collect();
        Ok(Self {
            method,
            target,
            version,
            headers,
            body: data[head_len..].to_vec(),
        })
    }

    pub fn header(&self, name: &str) -> Option<&[u8]> {
        self.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_slice())
    }

    pub fn header_str(&self, name: &str) -> Option<&str> {
        self.header(name).and_then(|v| std::str::from_utf8(v).ok())
    }

    /// Serialise as HTTP/1.1 text.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.body.len() + 256);
        out.extend_from_slice(format!("{} {} {}\r\n", self.method, self.target, self.version).as_bytes());
        write_headers(&mut out, &self.headers);
        out.extend_from_slice(&self.body);
        out
    }
}

impl RawResponse {
    pub fn parse(input: &[u8]) -> Result<Self, ParseError> {
        let (swapped, shown) = swap_h2_version(input, true);
        let data = normalise_head(&swapped);
        let mut headers = [httparse::EMPTY_HEADER; MAX_HEADERS];
        let mut resp = httparse::Response::new(&mut headers);
        let status = resp
            .parse(&data)
            .map_err(|e| ParseError::Invalid(e.to_string()))?;
        let httparse::Status::Complete(head_len) = status else {
            return Err(ParseError::Incomplete);
        };
        let version = shown.map_or_else(|| version_str(resp.version), str::to_string);
        Ok(Self {
            version,
            status: resp.code.ok_or(ParseError::Incomplete)?,
            reason: resp.reason.unwrap_or("").to_string(),
            headers: resp
                .headers
                .iter()
                .map(|h| (h.name.to_string(), h.value.to_vec()))
                .collect(),
            body: data[head_len..].to_vec(),
        })
    }

    pub fn header(&self, name: &str) -> Option<&[u8]> {
        self.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_slice())
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.body.len() + 256);
        let reason = if self.reason.is_empty() {
            String::new()
        } else {
            format!(" {}", self.reason)
        };
        out.extend_from_slice(format!("{} {:03}{}\r\n", self.version, self.status, reason).as_bytes());
        write_headers(&mut out, &self.headers);
        out.extend_from_slice(&self.body);
        out
    }
}

fn write_headers(out: &mut Vec<u8>, headers: &[(String, Vec<u8>)]) {
    for (name, value) in headers {
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(b": ");
        out.extend_from_slice(value);
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"\r\n");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_request_with_bare_newlines_and_keeps_body_bytes() {
        let raw = b"POST /a?b=1 HTTP/1.1\nHost: x\nContent-Length: 4\n\n\x00\r\n\xff";
        let req = RawRequest::parse(raw).unwrap();
        assert_eq!(req.method, "POST");
        assert_eq!(req.target, "/a?b=1");
        assert_eq!(req.header_str("host"), Some("x"));
        assert_eq!(req.body, b"\x00\r\n\xff");
    }

    #[test]
    fn round_trips_request() {
        let raw = b"GET / HTTP/1.1\r\nHost: a\r\nX: y\r\n\r\n";
        let req = RawRequest::parse(raw).unwrap();
        assert_eq!(req.to_bytes(), raw);
    }

    #[test]
    fn handles_http2_version_text() {
        let req = RawRequest::parse(b"GET / HTTP/2\r\nhost: a\r\n\r\n").unwrap();
        assert_eq!(req.version, "HTTP/2");
        let resp = RawResponse::parse(b"HTTP/2 204\r\nx: y\r\n\r\n").unwrap();
        assert_eq!(resp.status, 204);
        assert_eq!(resp.version, "HTTP/2");
    }

    #[test]
    fn handles_http3_version_text() {
        let req = RawRequest::parse(b"GET / HTTP/3\r\nhost: a\r\n\r\n").unwrap();
        assert_eq!(req.version, "HTTP/3");
        assert_eq!(req.to_bytes(), b"GET / HTTP/3\r\nhost: a\r\n\r\n");
        let resp = RawResponse::parse(b"HTTP/3 204\r\nx: y\r\n\r\n").unwrap();
        assert_eq!((resp.status, resp.version.as_str()), (204, "HTTP/3"));
        // As with HTTP/2, the token only counts in the version position.
        let req = RawRequest::parse(b"GET /HTTP/3 HTTP/1.1\r\nh: a\r\n\r\n").unwrap();
        assert_eq!(
            (req.target.as_str(), req.version.as_str()),
            ("/HTTP/3", "HTTP/1.1")
        );
        let req = RawRequest::parse(b"GET /HTTP/3 HTTP/3.0\nh: a\n\n").unwrap();
        assert_eq!((req.target.as_str(), req.version.as_str()), ("/HTTP/3", "HTTP/3"));
    }

    #[test]
    fn http2_text_inside_the_target_is_not_the_version() {
        // Found by the http_messages fuzz target: the version swap used to match "HTTP/2" anywhere in the line, so
        // a message with that text in its target did not survive a parse, serialise, parse round trip.
        let raw = b"HTT TOHTTP/2/P HTTP/1.0\naa: a\n\n";
        let req = RawRequest::parse(raw).unwrap();
        assert_eq!(
            (req.target.as_str(), req.version.as_str()),
            ("TOHTTP/2/P", "HTTP/1.0")
        );
        assert_eq!(RawRequest::parse(&req.to_bytes()).as_ref(), Ok(&req));
        // The real version token still works, with and without a carriage return, and as `HTTP/2.0`.
        for raw in [
            &b"GET /HTTP/2 HTTP/2\r\nh: a\r\n\r\n"[..],
            b"GET /HTTP/2 HTTP/2.0\nh: a\n\n",
        ] {
            let req = RawRequest::parse(raw).unwrap();
            assert_eq!((req.target.as_str(), req.version.as_str()), ("/HTTP/2", "HTTP/2"));
            assert_eq!(RawRequest::parse(&req.to_bytes()).as_ref(), Ok(&req));
        }
    }

    #[test]
    fn missing_blank_line_is_completed_for_bodyless_messages() {
        // Users often delete the trailing blank line while editing; a message without a body still parses.
        let req = RawRequest::parse(b"GET / HTTP/1.1\r\nHost: a").unwrap();
        assert_eq!(req.header_str("Host"), Some("a"));
        assert!(req.body.is_empty());
    }

    #[test]
    fn rejects_garbage() {
        assert!(RawRequest::parse(b"\x00\x01 nope").is_err());
        assert!(RawResponse::parse(b"HTTP/1.1 abc\r\n\r\n").is_err());
    }

    #[test]
    fn a_status_below_100_is_written_with_three_digits() {
        // Found by the http_messages fuzz target: "024" parsed as 24 and was written back as "24", which no
        // longer parsed.
        let resp = RawResponse::parse(b"HTTP/2 024").unwrap();
        assert_eq!(resp.status, 24);
        assert_eq!(RawResponse::parse(&resp.to_bytes()).unwrap(), resp);
    }

    #[test]
    fn response_round_trip() {
        let raw = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi";
        let resp = RawResponse::parse(raw).unwrap();
        assert_eq!(resp.status, 200);
        assert_eq!(resp.to_bytes(), raw);
    }

    mod properties {
        use super::*;
        use proptest::prelude::*;

        fn token() -> impl Strategy<Value = String> {
            "[A-Za-z][A-Za-z0-9-]{0,11}"
        }

        fn header() -> impl Strategy<Value = (String, Vec<u8>)> {
            // Values may hold any visible byte; leading and trailing spaces are trimmed by parsers, so avoid them.
            (token(), "[!-~]([ -~]{0,30}[!-~])?").prop_map(|(n, v)| (n, v.into_bytes()))
        }

        fn request() -> impl Strategy<Value = RawRequest> {
            (
                "[A-Z]{3,7}",
                "/[a-zA-Z0-9/_.?=&%-]{0,40}",
                prop_oneof![Just("HTTP/1.0"), Just("HTTP/1.1")],
                proptest::collection::vec(header(), 0..8),
                proptest::collection::vec(any::<u8>(), 0..200),
            )
                .prop_map(|(method, target, version, headers, body)| RawRequest {
                    method,
                    target,
                    version: version.into(),
                    headers,
                    body,
                })
        }

        fn response() -> impl Strategy<Value = RawResponse> {
            (
                prop_oneof![Just("HTTP/1.0"), Just("HTTP/1.1")],
                100u16..600,
                "[A-Za-z]{0,12}",
                proptest::collection::vec(header(), 0..8),
                proptest::collection::vec(any::<u8>(), 0..200),
            )
                .prop_map(|(version, status, reason, headers, body)| RawResponse {
                    version: version.into(),
                    status,
                    reason,
                    headers,
                    body,
                })
        }

        proptest! {
            /// Serialising a message and parsing it back gives the same message, body bytes included.
            #[test]
            fn requests_round_trip(req in request()) {
                prop_assert_eq!(RawRequest::parse(&req.to_bytes()).unwrap(), req);
            }

            #[test]
            fn responses_round_trip(resp in response()) {
                prop_assert_eq!(RawResponse::parse(&resp.to_bytes()).unwrap(), resp);
            }

            /// Editors write bare LF; the parsed message is the same as with CRLF.
            #[test]
            fn bare_newlines_in_the_head_are_equivalent(req in request()) {
                let crlf = req.to_bytes();
                let head_end = crlf.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
                let mut lf = crlf[..head_end].to_vec();
                lf = String::from_utf8(lf).unwrap().replace("\r\n", "\n").into_bytes();
                lf.extend_from_slice(&crlf[head_end..]);
                prop_assert_eq!(RawRequest::parse(&lf).unwrap(), req);
            }

            /// Hostile or garbled bytes give an error or a message, never a panic, and a parsed message is stable:
            /// writing it out and parsing again changes nothing.
            #[test]
            fn arbitrary_bytes_never_panic_and_reparse_stably(data in proptest::collection::vec(any::<u8>(), 0..400)) {
                if let Ok(req) = RawRequest::parse(&data) {
                    prop_assert_eq!(RawRequest::parse(&req.to_bytes()).unwrap(), req);
                }
                if let Ok(resp) = RawResponse::parse(&data) {
                    prop_assert_eq!(RawResponse::parse(&resp.to_bytes()).unwrap(), resp);
                }
            }
        }
    }
}
