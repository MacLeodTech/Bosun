//! An interactsh-compatible client (WP-59), an alternative to Lookout.
//!
//! The wire protocol is built here: register (`POST /register`), poll (`GET /poll`), deregister
//! (`POST /deregister`), the payload host layout (`<correlation id: 20><nonce: 13>.<domain>`) and reading the
//! interactions back. What is not built here is the cryptography the protocol needs: the client registers an RSA
//! public key, and the server answers a poll with an AES-256 key sealed to it (RSA-OAEP with SHA-256) and with
//! interactions encrypted by that key (AES-256-CFB, a 16-byte IV in front). That sits behind [`Crypto`]. This
//! program does not yet ship an implementation ([`builtin_crypto`] says so), because RSA and AES crates are
//! not dependencies of Bosun; the tests use a stand-in that sends the interactions in the clear.
//!
//! Like the rest of the OAST client, every request goes through the scope gate.

use std::sync::Mutex;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use bosun_scope::Gate;
use serde::Deserialize;

use crate::net::{Auth, Call, call};
use crate::{BoxFuture, Hit, OastError, Payload, Protocol, Session, clean_tag};

/// Length of the correlation id the server routes by, and of the nonce after it.
pub const CORRELATION_LEN: usize = 20;
pub const NONCE_LEN: usize = 13;

/// Most interactions kept from one poll, and the most text kept from one of their fields.
const MAX_ITEMS: usize = 500;
const MAX_SEALED: usize = 1 << 20;
const MAX_TEXT: usize = 255;

/// What the protocol needs that is not plain encoding.
pub trait Crypto: Send + Sync {
    /// The public key to register, as PEM (`-----BEGIN PUBLIC KEY-----`, PKIX).
    fn public_key_pem(&self) -> String;
    /// Open one entry of a poll answer. `key` is the `aes_key` of the answer (RSA-OAEP-SHA256 sealed to the public
    /// key), `item` is an entry of `data` after base64 decoding (IV, then AES-256-CFB ciphertext). Returns the
    /// interaction's JSON. Any failure is an error; nothing about a bad entry is trusted.
    fn open(&self, key: &[u8], item: &[u8]) -> Result<Vec<u8>, OastError>;
}

/// The cryptography built into this program: none yet. A build that has RSA and AES returns it here.
pub fn builtin_crypto() -> Result<Box<dyn Crypto>, OastError> {
    Err(OastError::Unavailable(
        "interactsh needs RSA and AES, which this build does not include".into(),
    ))
}

/// Where the server is and who the client is.
#[derive(Clone)]
pub struct InteractshConfig {
    /// `http(s)://host[:port]` of the interactsh server's API.
    pub server_url: String,
    /// The domain payload hosts end in, when it is not the server's host name.
    pub domain: Option<String>,
    /// The server's access token, if it has one.
    pub token: Option<String>,
    /// 20 lower-case letters and digits that name this client to the server.
    pub correlation_id: String,
    /// A secret only this client knows (the server asks for it on every poll).
    pub secret_key: String,
    pub timeout: Duration,
}

impl std::fmt::Debug for InteractshConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InteractshConfig")
            .field("server_url", &self.server_url)
            .field("correlation_id", &self.correlation_id)
            .finish_non_exhaustive()
    }
}

impl InteractshConfig {
    pub fn new(server_url: impl Into<String>, correlation_id: String, secret_key: String) -> Self {
        Self {
            server_url: server_url.into(),
            domain: None,
            token: None,
            correlation_id,
            secret_key,
            timeout: Duration::from_secs(15),
        }
    }

    fn check(&self) -> Result<(), OastError> {
        let ok_id = self.correlation_id.len() == CORRELATION_LEN
            && self
                .correlation_id
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit());
        if !ok_id {
            return Err(OastError::BadUrl(
                "the correlation id is 20 lower-case letters and digits".into(),
            ));
        }
        if self.secret_key.is_empty() || self.secret_key.len() > 128 {
            return Err(OastError::BadUrl("the secret key is 1 to 128 characters".into()));
        }
        Ok(())
    }
}

/// A registered interactsh client.
pub struct Interactsh {
    cfg: InteractshConfig,
    domain: String,
    crypto: Box<dyn Crypto>,
    /// Numbers interactions, which the protocol does not.
    seq: Mutex<u64>,
}

impl std::fmt::Debug for Interactsh {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Interactsh")
            .field("server_url", &self.cfg.server_url)
            .field("domain", &self.domain)
            .finish_non_exhaustive()
    }
}

#[derive(Deserialize)]
struct PollAnswer {
    #[serde(default)]
    data: Vec<String>,
    #[serde(default)]
    aes_key: String,
}

#[derive(Deserialize)]
struct Interaction {
    #[serde(default)]
    protocol: String,
    #[serde(default, rename = "full-id")]
    full_id: String,
    #[serde(default, rename = "q-type")]
    q_type: String,
    #[serde(default, rename = "raw-request")]
    raw_request: String,
    #[serde(default, rename = "remote-address")]
    remote: String,
}

fn cut(s: &str, n: usize) -> String {
    s.chars().take(n).collect()
}

/// Read a poll answer. Whatever the server sends is capped and checked; an entry that cannot be opened or read is
/// left out. `next_seq` numbers the hits. This is the function the fuzz target drives.
pub fn parse_poll(
    body: &[u8],
    cid: &str,
    domain: &str,
    crypto: &dyn Crypto,
    next_seq: &mut u64,
) -> Result<Vec<Hit>, OastError> {
    let a: PollAnswer = serde_json::from_slice(body).map_err(|e| OastError::Answer(e.to_string()))?;
    if a.data.is_empty() {
        return Ok(Vec::new());
    }
    let key = B64
        .decode(a.aes_key.as_bytes())
        .map_err(|_| OastError::Answer("the answer's key is not base64".into()))?;
    let mut out = Vec::new();
    for item in a.data.iter().take(MAX_ITEMS) {
        if item.len() > MAX_SEALED * 2 {
            continue;
        }
        let Ok(sealed) = B64.decode(item.as_bytes()) else {
            continue;
        };
        if sealed.len() > MAX_SEALED {
            continue;
        }
        let Ok(plain) = crypto.open(&key, &sealed) else {
            continue;
        };
        let Ok(i) = serde_json::from_slice::<Interaction>(&plain) else {
            continue;
        };
        let full = cut(&i.full_id, MAX_TEXT).to_ascii_lowercase();
        // Only names under this client's correlation id are ours, whatever the server says.
        if !full.starts_with(cid) {
            continue;
        }
        let (protocol, summary) = match i.protocol.to_ascii_lowercase().as_str() {
            "dns" => (Protocol::Dns, format!("DNS {}", cut(&i.q_type, 8))),
            "smtp" => (Protocol::Smtp, "SMTP".to_string()),
            _ => (
                Protocol::Http,
                cut(i.raw_request.lines().next().unwrap_or("HTTP"), 120),
            ),
        };
        // `<cid><nonce>` is the first label; a subdomain may follow.
        let label = full.split('.').next().unwrap_or_default();
        let tag = (label.len() >= CORRELATION_LEN + NONCE_LEN
            && label.is_char_boundary(CORRELATION_LEN + NONCE_LEN))
        .then(|| label[CORRELATION_LEN..CORRELATION_LEN + NONCE_LEN].to_string());
        *next_seq += 1;
        out.push(Hit {
            seq: *next_seq,
            protocol,
            tag,
            name: format!("{full}.{domain}").trim_end_matches('.').to_string(),
            remote: cut(&i.remote, 64),
            summary,
        });
    }
    Ok(out)
}

impl Interactsh {
    /// Register with the server.
    pub async fn connect(
        gate: &Gate,
        cfg: InteractshConfig,
        crypto: Box<dyn Crypto>,
    ) -> Result<Self, OastError> {
        cfg.check()?;
        let url = reqwest::Url::parse(&cfg.server_url).map_err(|e| OastError::BadUrl(e.to_string()))?;
        let domain = match &cfg.domain {
            Some(d) => d.clone(),
            None => url
                .host_str()
                .ok_or_else(|| OastError::BadUrl("no host".into()))?
                .to_string(),
        }
        .to_ascii_lowercase();
        if domain.is_empty()
            || !domain
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
        {
            return Err(OastError::BadUrl("the payload domain is not a host name".into()));
        }
        let body = serde_json::json!({
            "public-key": B64.encode(crypto.public_key_pem()),
            "secret-key": cfg.secret_key,
            "correlation-id": cfg.correlation_id,
        });
        let c = Self {
            cfg,
            domain,
            crypto,
            seq: Mutex::new(0),
        };
        let (status, _) = call(
            gate,
            c.call(reqwest::Method::POST, "/register", Some(body.to_string())),
        )
        .await?;
        if status != 200 {
            return Err(OastError::Status(status));
        }
        Ok(c)
    }

    fn call<'a>(&'a self, method: reqwest::Method, path: &'a str, body: Option<String>) -> Call<'a> {
        Call {
            api_url: &self.cfg.server_url,
            timeout: self.cfg.timeout,
            method,
            path,
            auth: self.cfg.token.as_deref().map_or(Auth::None, Auth::Raw),
            body: body.map(String::into_bytes),
        }
    }

    pub fn domain(&self) -> &str {
        &self.domain
    }

    async fn poll_once(&self, gate: &Gate) -> Result<Vec<Hit>, OastError> {
        let path = format!(
            "/poll?id={}&secret={}",
            self.cfg.correlation_id,
            urlencode(&self.cfg.secret_key)
        );
        let (status, body) = call(gate, self.call(reqwest::Method::GET, &path, None)).await?;
        if status != 200 {
            return Err(OastError::Status(status));
        }
        let mut seq = self.seq.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        parse_poll(
            &body,
            &self.cfg.correlation_id,
            &self.domain,
            self.crypto.as_ref(),
            &mut seq,
        )
    }
}

fn urlencode(s: &str) -> String {
    use std::fmt::Write;
    s.bytes().fold(String::new(), |mut o, b| {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
            o.push(char::from(b));
        } else {
            let _ = write!(o, "%{b:02X}");
        }
        o
    })
}

impl Session for Interactsh {
    fn backend(&self) -> &'static str {
        "interactsh"
    }
    fn tag_len(&self) -> usize {
        NONCE_LEN
    }
    fn host_parts(&self) -> (String, String) {
        (self.cfg.correlation_id.clone(), format!(".{}", self.domain))
    }
    fn payload(&self, tag: &str) -> Payload {
        // The server takes a label of exactly 20 + 13 characters, so a short tag is padded in front (a tag that is
        // already 13 characters, as every Bosun probe tag is, is unchanged).
        let t = clean_tag(tag, NONCE_LEN);
        let tag = format!("{t:0>NONCE_LEN$}");
        let host = format!("{}{tag}.{}", self.cfg.correlation_id, self.domain);
        Payload { tag, host }
    }
    fn poll<'a>(&'a self, gate: &'a Gate) -> BoxFuture<'a, Result<Vec<Hit>, OastError>> {
        Box::pin(self.poll_once(gate))
    }
    fn close<'a>(&'a self, gate: &'a Gate) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            let body = serde_json::json!({
                "correlation-id": self.cfg.correlation_id,
                "secret-key": self.cfg.secret_key,
            });
            let _ = call(
                gate,
                self.call(reqwest::Method::POST, "/deregister", Some(body.to_string())),
            )
            .await;
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Interactions in the clear, standing in for the real encryption.
    struct Plain;
    impl Crypto for Plain {
        fn public_key_pem(&self) -> String {
            "pem".into()
        }
        fn open(&self, _key: &[u8], item: &[u8]) -> Result<Vec<u8>, OastError> {
            Ok(item.to_vec())
        }
    }

    const CID: &str = "c1234567890abcdefghi";

    fn answer(items: &[&str]) -> Vec<u8> {
        let data: Vec<String> = items.iter().map(|i| B64.encode(i)).collect();
        serde_json::json!({ "data": data, "aes_key": B64.encode("k") })
            .to_string()
            .into_bytes()
    }

    #[test]
    fn interactions_are_read_with_their_tag() {
        let tag = "abcdefghijklm";
        let body = answer(&[
            &format!(
                r#"{{"protocol":"dns","full-id":"{CID}{tag}","q-type":"A","remote-address":"1.2.3.4","raw-request":"x"}}"#
            ),
            &format!(
                r#"{{"protocol":"http","full-id":"{CID}{tag}.sub","raw-request":"GET /x HTTP/1.1\r\nHost: h","remote-address":"5.6.7.8"}}"#
            ),
            // Not ours: another client's id, and rubbish.
            r#"{"protocol":"dns","full-id":"zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz"}"#,
            "not json",
        ]);
        let mut n = 0;
        let hits = parse_poll(&body, CID, "oast.test", &Plain, &mut n).unwrap();
        assert_eq!(hits.len(), 2);
        assert_eq!(hits[0].protocol, Protocol::Dns);
        assert_eq!(hits[0].tag.as_deref(), Some(tag));
        assert_eq!(hits[0].summary, "DNS A");
        assert_eq!(hits[1].protocol, Protocol::Http);
        assert_eq!(hits[1].summary, "GET /x HTTP/1.1");
        assert_eq!(hits[1].name, format!("{CID}{tag}.sub.oast.test"));
        assert_eq!((hits[0].seq, hits[1].seq), (1, 2));
    }

    #[test]
    fn a_short_name_has_no_tag_and_garbage_is_an_error_or_empty() {
        let body = answer(&[&format!(r#"{{"protocol":"dns","full-id":"{CID}ab"}}"#)]);
        let mut n = 0;
        let hits = parse_poll(&body, CID, "d", &Plain, &mut n).unwrap();
        assert_eq!(hits[0].tag, None);
        assert!(parse_poll(b"{", CID, "d", &Plain, &mut n).is_err());
        assert!(parse_poll(b"{}", CID, "d", &Plain, &mut n).unwrap().is_empty());
        assert!(parse_poll(br#"{"data":["!!"],"aes_key":"!"}"#, CID, "d", &Plain, &mut n).is_err());
    }

    #[test]
    fn at_most_500_interactions_are_kept() {
        let one = format!(r#"{{"protocol":"dns","full-id":"{CID}abcdefghijklm"}}"#);
        let items: Vec<&str> = (0..600).map(|_| one.as_str()).collect();
        let mut n = 0;
        let hits = parse_poll(&answer(&items), CID, "d", &Plain, &mut n).unwrap();
        assert_eq!(hits.len(), 500);
    }

    #[test]
    fn payload_hosts_have_the_layout_the_server_routes_by() {
        let c = Interactsh {
            cfg: InteractshConfig::new("http://x", CID.into(), "s".into()),
            domain: "oast.test".into(),
            crypto: Box::new(Plain),
            seq: Mutex::new(0),
        };
        let p = c.payload("ABC-def");
        assert_eq!(p.tag, "0000000abcdef");
        assert_eq!(p.host, format!("{CID}{}.oast.test", p.tag));
        assert_eq!(p.tag.len(), NONCE_LEN);
        assert_eq!(c.payload("abcdefghijklm").tag, "abcdefghijklm");
        assert_eq!(c.host_parts(), (CID.to_string(), ".oast.test".to_string()));
    }

    #[test]
    fn the_secret_is_not_in_debug_output_and_a_bad_id_is_refused() {
        let cfg = InteractshConfig::new("http://x", CID.into(), "very-secret".into());
        assert!(!format!("{cfg:?}").contains("very-secret"));
        assert!(cfg.check().is_ok());
        assert!(
            InteractshConfig::new("http://x", "SHORT".into(), "s".into())
                .check()
                .is_err()
        );
        assert!(builtin_crypto().is_err());
    }
}
