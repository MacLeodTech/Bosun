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

/// Certificates from an ACME CA for the HTTPS listener (see [`crate::acme`]). The certificate is the wildcard
/// `*.<domain>`, validated with DNS-01 that Lookout answers itself, so the zone must be delegated to this server.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct AcmeCfg {
    /// The CA's directory URL, for example `https://acme-v02.api.letsencrypt.org/directory`. Must be `https` (plain
    /// `http` only to a loopback address). There is deliberately no default: pick staging or production yourself.
    pub directory: String,
    /// Where the account key, the certificate and its key, and the audit log live. Created `0700`; give the
    /// container a writable volume here.
    pub state_dir: PathBuf,
    /// You accept the CA's terms of service. Required: Lookout will not agree on your behalf.
    pub terms_agreed: bool,
    /// A contact for the account, `mailto:you@example.com`. Optional.
    pub contact: Option<String>,
    /// Extra root certificate(s), PEM, to trust for the directory (a private CA). The Mozilla roots are always
    /// trusted.
    pub ca_pem: Option<PathBuf>,
    /// Renew when this many seconds of validity are left (default 30 days).
    pub renew_before_secs: u64,
    /// After a failure, wait this long, doubling each time up to six hours; also the least time between two
    /// attempts (default 5 minutes).
    pub retry_base_secs: u64,
    /// How long to wait between polls of the CA when it names no `Retry-After` (default 1000).
    pub poll_wait_ms: u64,
}

impl Default for AcmeCfg {
    fn default() -> Self {
        Self {
            directory: String::new(),
            state_dir: PathBuf::new(),
            terms_agreed: false,
            contact: None,
            ca_pem: None,
            renew_before_secs: 30 * 24 * 3600,
            retry_base_secs: 300,
            poll_wait_ms: 1000,
        }
    }
}

impl AcmeCfg {
    fn validate(&self) -> Result<(), String> {
        if self.directory.is_empty() {
            return Err("`[acme]` needs a `directory` URL".into());
        }
        crate::acme::http::check_url(&self.directory).map_err(|e| format!("`acme.directory`: {e:#}"))?;
        if self.state_dir.as_os_str().is_empty() {
            return Err("`[acme]` needs a `state_dir`".into());
        }
        if !self.terms_agreed {
            return Err("set `acme.terms_agreed = true` once you have read the CA's terms of service".into());
        }
        if let Some(c) = &self.contact
            && (!c.starts_with("mailto:") || c.len() > 254 || !c.chars().all(|ch| ch.is_ascii_graphic()))
        {
            return Err("`acme.contact` must look like mailto:you@example.com".into());
        }
        if self.renew_before_secs == 0 || self.retry_base_secs == 0 || self.poll_wait_ms == 0 {
            return Err("`acme` times must be greater than zero".into());
        }
        Ok(())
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
    /// HTTPS needs a certificate: either `tls_cert` and `tls_key` (PEM files, read at start-up) or `[acme]`.
    pub https_listen: Option<SocketAddr>,
    pub tls_cert: Option<PathBuf>,
    pub tls_key: Option<PathBuf>,
    /// Get the HTTPS certificate from an ACME CA instead of files.
    pub acme: Option<AcmeCfg>,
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
            acme: None,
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
        match &self.acme {
            Some(a) => {
                a.validate()?;
                if self.tls_cert.is_some() || self.tls_key.is_some() {
                    return Err("use either `[acme]` or `tls_cert` and `tls_key`, not both".into());
                }
                if self.https_listen.is_none() {
                    return Err("`[acme]` needs `https_listen`: the certificate is for that listener".into());
                }
                if self.dns_listen.is_none() {
                    return Err(
                        "`[acme]` needs `dns_listen`: DNS-01 is answered by Lookout's own DNS server".into(),
                    );
                }
            }
            None => {
                if self.https_listen.is_some() && (self.tls_cert.is_none() || self.tls_key.is_none()) {
                    return Err("`https_listen` needs `tls_cert` and `tls_key`, or `[acme]`".into());
                }
            }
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

    fn with_acme(extra: &str) -> String {
        // Top-level keys first, then the tables.
        format!(
            "https_listen = \"0.0.0.0:8443\"\n{}\n[acme]\ndirectory = \"https://ca.example/dir\"\nstate_dir = \"/var/lib/lookout\"\nterms_agreed = true\n{extra}",
            good()
        )
    }

    #[test]
    fn acme_config_loads_with_defaults() {
        let c = Config::parse(&with_acme("")).unwrap();
        let a = c.acme.unwrap();
        assert_eq!(a.renew_before_secs, 30 * 24 * 3600);
        assert_eq!(a.retry_base_secs, 300);
        assert!(a.contact.is_none());
    }

    #[test]
    fn acme_config_mistakes_are_refused() {
        // Replacing a line of the valid config, one at a time.
        let ok = with_acme("");
        for (from, to) in [
            ("terms_agreed = true", "terms_agreed = false"),
            ("https://ca.example/dir", "http://ca.example/dir"),
            ("https://ca.example/dir", ""),
            ("state_dir = \"/var/lib/lookout\"", "state_dir = \"\""),
            ("https_listen = \"0.0.0.0:8443\"\n", ""),
        ] {
            assert!(Config::parse(&ok.replace(from, to)).is_err(), "{from} -> {to}");
        }
        assert!(Config::parse(&with_acme("contact = \"me@example.com\"")).is_err());
        assert!(Config::parse(&with_acme("renew_before_secs = 0")).is_err());
        assert!(Config::parse(&with_acme("surprise = 1")).is_err());
        assert!(Config::parse(&with_acme("contact = \"mailto:me@example.com\"")).is_ok());
        // A loopback CA may use plain http (a CA next to Lookout).
        assert!(Config::parse(&ok.replace("https://ca.example/dir", "http://127.0.0.1:14000/dir")).is_ok());
        // Not both a certificate file and ACME; and not ACME without the DNS server that answers DNS-01.
        let both = ok.replace(
            "https_listen",
            "tls_cert = \"/c\"\ntls_key = \"/k\"\nhttps_listen",
        );
        assert!(Config::parse(&both).is_err());
        let mut no_dns = Config::parse(&ok).unwrap();
        no_dns.dns_listen = None;
        assert!(no_dns.validate().is_err());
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
