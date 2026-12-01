//! Lookout's configuration (TOML). Everything has a safe default except the domain and the client keys.

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;

use serde::Deserialize;

use crate::token::parse_digest;

/// One API client. Only the SHA-256 of its key is stored (`bosun-lookout keygen` prints both).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClientCfg {
    pub name: String,
    pub key_sha256: String,
}

/// Size caps, expiry and rate limits.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Limits {
    /// How long a session (its token) is valid after registration.
    pub session_ttl_secs: u64,
    /// How long a recorded interaction is kept.
    pub interaction_ttl_secs: u64,
    pub max_sessions: usize,
    pub max_sessions_per_client: usize,
    pub max_interactions_per_session: usize,
    /// Bytes of recorded interactions held in memory, all sessions together. Further ones are dropped (counted).
    pub max_stored_bytes: usize,
    /// Of an HTTP request body, at most this much is read and recorded.
    pub max_http_body_bytes: usize,
    /// Of an HTTP header value or a request target, at most this much is recorded.
    pub max_http_field_bytes: usize,
    /// An SMTP message larger than this is refused (552); of an accepted one at most `max_recorded_message_bytes`
    /// is recorded.
    pub max_smtp_message_bytes: usize,
    pub max_recorded_message_bytes: usize,
    /// Per source address, callbacks (any protocol) per second and burst.
    pub callback_rate_per_sec: f64,
    pub callback_burst: u32,
    /// Per source address, failed API authentications per second and burst.
    pub auth_failure_rate_per_sec: f64,
    pub auth_failure_burst: u32,
    /// Per client, API requests per second and burst.
    pub api_rate_per_sec: f64,
    pub api_burst: u32,
    /// Source addresses tracked per limiter.
    pub max_tracked_addresses: usize,
    /// Simultaneous TCP connections per listener (HTTP, HTTPS, SMTP, DNS over TCP).
    pub max_connections: usize,
    /// A connection is closed after this long, whatever it is doing.
    pub connection_timeout_secs: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            session_ttl_secs: 24 * 3600,
            interaction_ttl_secs: 3600,
            max_sessions: 10_000,
            max_sessions_per_client: 500,
            max_interactions_per_session: 1000,
            max_stored_bytes: 64 << 20,
            max_http_body_bytes: 16 << 10,
            max_http_field_bytes: 2 << 10,
            max_smtp_message_bytes: 256 << 10,
            max_recorded_message_bytes: 16 << 10,
            callback_rate_per_sec: 20.0,
            callback_burst: 100,
            auth_failure_rate_per_sec: 0.2,
            auth_failure_burst: 10,
            api_rate_per_sec: 20.0,
            api_burst: 60,
            max_tracked_addresses: 50_000,
            max_connections: 512,
            connection_timeout_secs: 30,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Config {
    /// The zone Lookout is authoritative for, for example `oast.example.com`. Payload hosts are
    /// `<token>.<domain>`.
    pub domain: String,
    /// What names in the zone resolve to (this server's public address).
    pub public_ipv4: Option<Ipv4Addr>,
    pub public_ipv6: Option<Ipv6Addr>,
    /// DNS over UDP and TCP on the same address. `None` turns the listener off.
    pub dns_listen: Option<SocketAddr>,
    pub http_listen: Option<SocketAddr>,
    /// HTTPS needs `tls_cert` and `tls_key` (PEM, for example from an ACME client run next to Lookout; the files
    /// are read at start-up). ACME inside Lookout is not built yet.
    pub https_listen: Option<SocketAddr>,
    pub tls_cert: Option<PathBuf>,
    pub tls_key: Option<PathBuf>,
    pub smtp_listen: Option<SocketAddr>,
    /// The polling API. Not a callback listener; put a TLS reverse proxy in front of it or keep it on loopback.
    pub api_listen: SocketAddr,
    #[serde(rename = "client")]
    pub clients: Vec<ClientCfg>,
    pub limits: Limits,
}

impl Default for Config {
    fn default() -> Self {
        let any = |port| SocketAddr::from((Ipv4Addr::UNSPECIFIED, port));
        Self {
            domain: String::new(),
            public_ipv4: None,
            public_ipv6: None,
            dns_listen: Some(any(5353)),
            http_listen: Some(any(8080)),
            https_listen: None,
            tls_cert: None,
            tls_key: None,
            smtp_listen: Some(any(2525)),
            api_listen: SocketAddr::from((Ipv4Addr::LOCALHOST, 8090)),
            clients: Vec::new(),
            limits: Limits::default(),
        }
    }
}

/// Whether `d` is a plausible zone name: dot-separated LDH labels, at most 253 bytes, no trailing dot.
pub fn valid_domain(d: &str) -> bool {
    !d.is_empty()
        && d.len() <= 253 - 1 - crate::token::TOKEN_LEN
        && d.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
        })
}

impl Config {
    pub fn parse(text: &str) -> Result<Self, String> {
        let mut c: Self = toml::from_str(text).map_err(|e| e.to_string())?;
        c.validate()?;
        Ok(c)
    }

    /// Normalises the domain (lowercase, no trailing dot) and refuses what cannot work or would be unsafe.
    pub fn validate(&mut self) -> Result<(), String> {
        self.domain = self.domain.trim().trim_end_matches('.').to_ascii_lowercase();
        if !valid_domain(&self.domain) {
            return Err("`domain` must be a DNS name such as oast.example.com".into());
        }
        if self.clients.is_empty() {
            return Err(
                "at least one [[client]] is needed (create one with `bosun-lookout keygen NAME`)".into(),
            );
        }
        let mut seen = std::collections::HashSet::new();
        for c in &self.clients {
            if c.name.is_empty() || c.name.len() > 64 || !c.name.chars().all(|ch| ch.is_ascii_graphic()) {
                return Err(format!(
                    "client name {:?} must be 1 to 64 printable characters",
                    c.name
                ));
            }
            if !seen.insert(c.name.clone()) {
                return Err(format!("client {:?} is listed twice", c.name));
            }
            if parse_digest(&c.key_sha256).is_none() {
                return Err(format!(
                    "client {:?}: `key_sha256` must be 64 hex characters",
                    c.name
                ));
            }
        }
        if self.https_listen.is_some() && (self.tls_cert.is_none() || self.tls_key.is_none()) {
            return Err("`https_listen` needs `tls_cert` and `tls_key`".into());
        }
        let l = &self.limits;
        if l.session_ttl_secs == 0
            || l.interaction_ttl_secs == 0
            || l.max_sessions == 0
            || l.max_sessions_per_client == 0
            || l.max_interactions_per_session == 0
            || l.max_stored_bytes == 0
            || l.max_connections == 0
            || l.connection_timeout_secs == 0
            || l.max_tracked_addresses == 0
        {
            return Err("limits must be greater than zero".into());
        }
        if l.callback_rate_per_sec <= 0.0 || l.api_rate_per_sec <= 0.0 || l.auth_failure_rate_per_sec <= 0.0 {
            return Err("rate limits must be greater than zero".into());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn good() -> String {
        format!(
            "domain = \"Oast.Example.com.\"\n[[client]]\nname = \"a\"\nkey_sha256 = \"{}\"\n",
            "ab".repeat(32)
        )
    }

    #[test]
    fn a_minimal_config_loads_and_normalises() {
        let c = Config::parse(&good()).unwrap();
        assert_eq!(c.domain, "oast.example.com");
        assert_eq!(c.limits.max_connections, 512);
    }

    #[test]
    fn bad_configs_are_refused() {
        assert!(Config::parse("").is_err());
        assert!(Config::parse("domain = \"a b\"\n").is_err());
        assert!(Config::parse("domain = \"x.test\"\n").is_err(), "no clients");
        // Top-level keys go before the first table header.
        let no_cert = format!("https_listen = \"0.0.0.0:443\"\n{}", good());
        assert!(Config::parse(&no_cert).is_err());
        assert!(Config::parse(&good().replace(&"ab".repeat(32), "xyz")).is_err());
        assert!(Config::parse(&format!("{}\nbogus = 1", good())).is_err());
        let dup = format!(
            "{}[[client]]\nname = \"a\"\nkey_sha256 = \"{}\"\n",
            good(),
            "cd".repeat(32)
        );
        assert!(Config::parse(&dup).is_err());
    }

    #[test]
    fn domain_rules() {
        assert!(valid_domain("oast.example.com"));
        assert!(!valid_domain(""));
        assert!(!valid_domain("a..b"));
        assert!(!valid_domain("-a.b"));
        assert!(!valid_domain("UPPER.test"));
        assert!(!valid_domain(&format!("{}.test", "a".repeat(64))));
        // Leaves room for a 24-character token label.
        assert!(!valid_domain(&vec!["a".repeat(60); 4].join(".")));
    }
}
