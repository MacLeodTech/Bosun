//! The OAST client (WP-59): talks to a Lookout server (`bosun-lookout`).
//!
//! A scanner [`Oast::connect`]s once per scan, builds a payload host per probe with [`Oast::payload`] (the probe's
//! `tag` is a label in front of the session token, so a callback says which probe caused it), sends the payloads,
//! then [`Oast::poll`]s for [`Hit`]s.
//!
//! Safety rules, from the platform contracts:
//! * Every request to the Lookout API goes through [`Gate::check`] and connects to the address the gate pinned, so
//!   the server has to be in scope (a rule with `allow_private` for a local one) and the stop switch and rate limit
//!   apply. The API key is sent only to that address.
//! * What a poll returns is whatever the internet sent to the server: it is parsed leniently, capped, and never
//!   trusted for more than "something looked up or fetched this name".

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use bosun_model::{FlowSource, Scheme};
use bosun_scope::{Gate, ScopeError};
use serde::Deserialize;

/// Most interactions kept from one poll, and the most text kept from one name.
const MAX_HITS: usize = 500;
const MAX_NAME: usize = 255;
/// The most one API answer may be, bytes.
const MAX_ANSWER: usize = 4 << 20;

#[derive(Debug, thiserror::Error)]
pub enum OastError {
    #[error("bad OAST server address: {0}")]
    BadUrl(String),
    #[error("the OAST server is not allowed: {0}")]
    Refused(#[from] ScopeError),
    #[error("could not reach the OAST server: {0}")]
    Network(String),
    #[error("the OAST server said {0}")]
    Status(u16),
    #[error("the OAST server's answer was not understood: {0}")]
    Answer(String),
}

/// Where Lookout is, and the key to use.
#[derive(Clone)]
pub struct OastConfig {
    /// `http://host:port` or `https://host:port` of the Lookout API.
    pub api_url: String,
    pub key: String,
    pub timeout: Duration,
}

impl OastConfig {
    pub fn new(api_url: impl Into<String>, key: impl Into<String>) -> Self {
        Self {
            api_url: api_url.into(),
            key: key.into(),
            timeout: Duration::from_secs(10),
        }
    }
}

impl fmt::Debug for OastConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OastConfig")
            .field("api_url", &self.api_url)
            .field("key", &"<redacted>")
            .finish_non_exhaustive()
    }
}

/// A host name to put in a payload, and ways to write it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Payload {
    pub tag: String,
    /// `<tag>.<token>.<domain>`
    pub host: String,
}

impl Payload {
    pub fn http_url(&self) -> String {
        format!("http://{}/", self.host)
    }
    pub fn https_url(&self) -> String {
        format!("https://{}/", self.host)
    }
    /// An address a mail server would deliver to.
    pub fn email(&self) -> String {
        format!("bosun@{}", self.host)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Protocol {
    Dns,
    Http,
    Smtp,
}

/// One thing a target (or a resolver on its behalf) did with a payload host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hit {
    pub seq: u64,
    pub protocol: Protocol,
    /// The probe tag, when the name carried one.
    pub tag: Option<String>,
    /// The name that was looked up, fetched or mailed to (lowercase).
    pub name: String,
    pub remote: String,
    /// A short description, e.g. `GET /`.
    pub summary: String,
}

#[derive(Deserialize)]
struct Registered {
    token: String,
    domain: String,
}

#[derive(Deserialize)]
struct PollAnswer {
    #[serde(default)]
    interactions: Vec<Raw>,
    #[serde(default)]
    next: u64,
}

#[derive(Deserialize)]
struct Raw {
    seq: u64,
    #[serde(default)]
    remote: String,
    #[serde(flatten)]
    detail: Detail,
}

#[derive(Deserialize)]
#[serde(tag = "protocol", rename_all = "lowercase")]
enum Detail {
    Dns {
        #[serde(default)]
        name: String,
        #[serde(default)]
        qtype: String,
    },
    Http {
        #[serde(default)]
        method: String,
        #[serde(default)]
        target: String,
        #[serde(default)]
        host: String,
    },
    Smtp {
        #[serde(default)]
        rcpt_to: Vec<String>,
    },
}

struct Inner {
    cfg: OastConfig,
    token: String,
    domain: String,
    cursor: tokio::sync::Mutex<u64>,
}

/// A registered session. Cheap to clone.
#[derive(Clone)]
pub struct Oast(Arc<Inner>);

impl fmt::Debug for Oast {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Oast")
            .field("api_url", &self.0.cfg.api_url)
            .field("domain", &self.0.domain)
            .finish_non_exhaustive()
    }
}

/// Send one API request through the gate. Returns status and body.
async fn call(
    gate: &Gate,
    cfg: &OastConfig,
    method: reqwest::Method,
    path: &str,
) -> Result<(u16, Vec<u8>), OastError> {
    let url = reqwest::Url::parse(&cfg.api_url).map_err(|e| OastError::BadUrl(e.to_string()))?;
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
        .timeout(cfg.timeout)
        .pool_max_idle_per_host(0)
        .build()
        .map_err(|e| OastError::Network(e.to_string()))?;
    let target = format!("{}{path}", cfg.api_url.trim_end_matches('/'));
    let mut r = client
        .request(method, target)
        .bearer_auth(&cfg.key)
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

impl Oast {
    /// Register a session with the server.
    pub async fn connect(gate: &Gate, cfg: OastConfig) -> Result<Self, OastError> {
        let (status, body) = call(gate, &cfg, reqwest::Method::POST, "/v1/sessions").await?;
        if status != 201 {
            return Err(OastError::Status(status));
        }
        let r: Registered = serde_json::from_slice(&body).map_err(|e| OastError::Answer(e.to_string()))?;
        if r.token.is_empty() || r.domain.is_empty() || !r.token.bytes().all(|b| b.is_ascii_alphanumeric()) {
            return Err(OastError::Answer("unusable session".into()));
        }
        Ok(Self(Arc::new(Inner {
            cfg,
            token: r.token,
            domain: r.domain.to_ascii_lowercase(),
            cursor: tokio::sync::Mutex::new(0),
        })))
    }

    /// A payload host for the probe `tag` (letters and digits, at most 20; anything else is dropped).
    pub fn payload(&self, tag: &str) -> Payload {
        let tag: String = tag
            .bytes()
            .filter(u8::is_ascii_alphanumeric)
            .take(20)
            .map(|b| char::from(b.to_ascii_lowercase()))
            .collect();
        let host = if tag.is_empty() {
            format!("{}.{}", self.0.token, self.0.domain)
        } else {
            format!("{tag}.{}.{}", self.0.token, self.0.domain)
        };
        Payload { tag, host }
    }

    /// New interactions since the last poll (the session keeps its own cursor).
    pub async fn poll(&self, gate: &Gate) -> Result<Vec<Hit>, OastError> {
        let mut cursor = self.0.cursor.lock().await;
        let path = format!(
            "/v1/sessions/{}/interactions?after={}&limit={MAX_HITS}",
            self.0.token, *cursor
        );
        let (status, body) = call(gate, &self.0.cfg, reqwest::Method::GET, &path).await?;
        if status != 200 {
            return Err(OastError::Status(status));
        }
        let a: PollAnswer = serde_json::from_slice(&body).map_err(|e| OastError::Answer(e.to_string()))?;
        *cursor = (*cursor).max(a.next);
        Ok(a.interactions
            .into_iter()
            .take(MAX_HITS)
            .map(|r| self.hit(r))
            .collect())
    }

    /// Forget the session on the server. Best effort.
    pub async fn close(&self, gate: &Gate) {
        let _ = call(
            gate,
            &self.0.cfg,
            reqwest::Method::DELETE,
            &format!("/v1/sessions/{}", self.0.token),
        )
        .await;
    }

    fn hit(&self, r: Raw) -> Hit {
        let (protocol, name, summary) = match r.detail {
            Detail::Dns { name, qtype } => (Protocol::Dns, name, format!("DNS {qtype}")),
            Detail::Http { method, target, host } => {
                let h = host
                    .rsplit_once(':')
                    .filter(|(_, p)| p.bytes().all(|b| b.is_ascii_digit()))
                    .map_or(host.as_str(), |(h, _)| h);
                (Protocol::Http, h.to_string(), format!("{method} {target}"))
            }
            Detail::Smtp { rcpt_to } => {
                let rcpt = rcpt_to.into_iter().next().unwrap_or_default();
                let host = rcpt
                    .rsplit_once('@')
                    .map_or(rcpt.as_str(), |(_, h)| h)
                    .trim_end_matches('>')
                    .to_string();
                (Protocol::Smtp, host, "SMTP".to_string())
            }
        };
        let name: String = name
            .chars()
            .take(MAX_NAME)
            .collect::<String>()
            .to_ascii_lowercase();
        let name = name.trim_end_matches('.').to_string();
        Hit {
            seq: r.seq,
            protocol,
            tag: self.tag_of(&name),
            name,
            remote: r.remote.chars().take(64).collect(),
            summary: summary.chars().take(120).collect(),
        }
    }

    /// The label in front of the session token, if the name has one.
    fn tag_of(&self, name: &str) -> Option<String> {
        let labels: Vec<&str> = name.split('.').collect();
        let i = labels.iter().position(|l| *l == self.0.token)?;
        let t = labels.get(i.checked_sub(1)?)?;
        (!t.is_empty()).then(|| (*t).to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn oast() -> Oast {
        Oast(Arc::new(Inner {
            cfg: OastConfig::new("http://127.0.0.1:1", "k"),
            token: "tok".into(),
            domain: "oast.test".into(),
            cursor: tokio::sync::Mutex::new(0),
        }))
    }

    #[test]
    fn payload_hosts_carry_a_clean_tag() {
        let o = oast();
        assert_eq!(o.payload("Bsn12AB").host, "bsn12ab.tok.oast.test");
        assert_eq!(o.payload("a.b/c d").host, "abcd.tok.oast.test");
        assert_eq!(o.payload("").host, "tok.oast.test");
        assert_eq!(o.payload(&"x".repeat(50)).tag.len(), 20);
        assert_eq!(o.payload("p").http_url(), "http://p.tok.oast.test/");
    }

    #[test]
    fn tags_are_read_back_from_names() {
        let o = oast();
        assert_eq!(o.tag_of("p1.tok.oast.test").as_deref(), Some("p1"));
        assert_eq!(o.tag_of("tok.oast.test"), None);
        assert_eq!(o.tag_of("p1.other.oast.test"), None);
    }

    #[test]
    fn the_key_is_not_in_debug_output() {
        assert!(!format!("{:?}", OastConfig::new("http://x", "secret-key")).contains("secret-key"));
    }

    #[test]
    fn interactions_parse_leniently() {
        let o = oast();
        let a: PollAnswer = serde_json::from_str(
            r#"{"interactions":[
              {"seq":1,"at_ms":5,"remote":"1.2.3.4:5","protocol":"dns","name":"P1.tok.oast.test.","qtype":"A"},
              {"seq":2,"at_ms":6,"remote":"1.2.3.4:6","protocol":"http","tls":false,"method":"GET","target":"/x","host":"p2.tok.oast.test:8080","headers":[],"body":"","body_truncated":false,"future":1},
              {"seq":3,"at_ms":7,"remote":"x","protocol":"smtp","helo":"h","mail_from":"a@b","rcpt_to":["x@p3.tok.oast.test>"],"data":"","data_truncated":false}],"next":3}"#,
        )
        .unwrap();
        let hits: Vec<Hit> = a.interactions.into_iter().map(|r| o.hit(r)).collect();
        assert_eq!(hits[0].tag.as_deref(), Some("p1"));
        assert_eq!(hits[0].protocol, Protocol::Dns);
        assert_eq!(hits[1].tag.as_deref(), Some("p2"));
        assert_eq!(hits[1].name, "p2.tok.oast.test");
        assert_eq!(hits[2].tag.as_deref(), Some("p3"));
    }
}
