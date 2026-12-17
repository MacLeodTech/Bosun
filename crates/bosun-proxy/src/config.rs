use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use bosun_model::Scheme;
use ipnet::IpNet;
use serde::{Deserialize, Serialize};

/// Reverse-proxy mode: the listener sits in front of one upstream server. Every request it receives goes to that
/// upstream, whatever the request line or `Host` header says, and (by default) the `Host` header is rewritten to the
/// upstream's own. The scope gate must allow the upstream, exactly as for a Map Remote target.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ReverseSpec {
    /// The one upstream, as `http://host[:port]` or `https://host[:port]` (no path, query or credentials).
    pub upstream: String,
    /// Send the upstream's own host (and port, when not the default) as `Host`. Turn it off to pass the client's
    /// `Host` header through unchanged.
    #[serde(default = "yes")]
    pub rewrite_host: bool,
}

fn yes() -> bool {
    true
}

/// A [`ReverseSpec`] after parsing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReverseTarget {
    pub scheme: Scheme,
    /// Lower-case, without IPv6 brackets.
    pub host: String,
    pub port: u16,
    pub rewrite_host: bool,
}

impl ReverseSpec {
    pub fn target(&self) -> Result<ReverseTarget, String> {
        let bad = |why: &str| format!("reverse.upstream \"{}\": {why}", self.upstream);
        let uri: http::Uri = self.upstream.parse().map_err(|_| bad("not a URL"))?;
        let scheme = uri
            .scheme_str()
            .and_then(Scheme::parse)
            .ok_or_else(|| bad("the scheme must be http or https"))?;
        let auth = uri.authority().ok_or_else(|| bad("no host"))?;
        if auth.as_str().contains('@') {
            return Err(bad("credentials are not allowed"));
        }
        if !matches!(uri.path(), "" | "/") || uri.query().is_some() || self.upstream.contains(['?', '#']) {
            return Err(bad("give only the scheme, host and port (no path or query)"));
        }
        // `http::Uri` lets a malformed port through as "no port"; a typo must not silently become port 80.
        let s = auth.as_str();
        let after_host = if s.starts_with('[') {
            s.split_once(']').map_or("", |x| x.1)
        } else {
            s.find(':').map_or("", |i| &s[i..])
        };
        if !after_host.is_empty() && auth.port_u16().is_none() {
            return Err(bad("the port is not a number"));
        }
        let host = auth
            .host()
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_ascii_lowercase();
        if host.is_empty() {
            return Err(bad("no host"));
        }
        Ok(ReverseTarget {
            scheme,
            host,
            port: auth.port_u16().unwrap_or(scheme.default_port()),
            rewrite_host: self.rewrite_host,
        })
    }
}

/// Upstream proxy to chain through (corporate proxy, Tor, another tool).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum UpstreamProxy {
    /// An HTTP proxy, used with CONNECT for every target.
    Http {
        addr: String,
        #[serde(default)]
        username: Option<String>,
        #[serde(default, skip_serializing)]
        password: Option<String>,
        /// File holding the password (container secrets); read at start-up, and instead of `password`.
        #[serde(default)]
        password_file: Option<PathBuf>,
    },
    Socks5 {
        addr: String,
        #[serde(default)]
        username: Option<String>,
        #[serde(default, skip_serializing)]
        password: Option<String>,
        /// File holding the password (container secrets); read at start-up, and instead of `password`.
        #[serde(default)]
        password_file: Option<PathBuf>,
        /// Resolve names locally instead of at the SOCKS server.
        #[serde(default)]
        local_dns: bool,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ProxyConfig {
    /// Listener address. Loopback by default; anything else requires `auth` or `allow_clients`.
    pub listen: SocketAddr,
    /// Basic credentials clients must send as `Proxy-Authorization`.
    pub auth: Option<ProxyAuth>,
    /// Only these client networks may use the proxy (empty: anyone who can reach the listener).
    pub allow_clients: Vec<IpNet>,
    pub upstream: Option<UpstreamProxy>,
    /// Verify target certificates. Off by default, like other interception tools: test targets often use
    /// self-signed certificates, and the tool must reach them. Turn it on when the network between you and
    /// the target is not trusted.
    pub verify_upstream_tls: bool,
    /// Host name to send as the TLS server name (SNI) to that target instead of its own name, keyed by target
    /// host (exact, case-insensitive). With `verify_upstream_tls` the certificate is checked against the
    /// override. The `Host` header is not changed.
    pub upstream_sni: std::collections::BTreeMap<String, String>,
    /// Target hosts (exact, case-insensitive) that the raw engine (Repeater, Intruder, Sequencer, the scanner)
    /// reaches with OpenSSL instead of rustls, for servers that only speak SSLv3, TLS 1.0/1.1 or weak ciphers.
    /// Needs a build with the `legacy-tls` feature; the proxy's own upstream connections never use it.
    pub legacy_tls_hosts: Vec<String>,
    /// Remove `Alt-Svc` from responses before the client sees them (the recorded response keeps it), so a browser
    /// is never told about an HTTP/3 endpoint it could then reach around the proxy. On by default; turn it off
    /// only when you want clients to try QUIC themselves. Needs a restart.
    pub strip_alt_svc: bool,
    /// Target hosts (exact, case-insensitive) the proxy reaches over HTTP/3 (QUIC, UDP) instead of TCP, for https
    /// targets only. If the QUIC handshake fails (UDP blocked, no HTTP/3 on that port) the request goes over TCP
    /// as usual, and HTTP/3 is not tried again for that host for a minute. Not used with an upstream HTTP or SOCKS5
    /// proxy, which cannot carry UDP. Needs a restart.
    pub http3_hosts: Vec<String>,
    /// Also accept HTTP/3 (QUIC) on UDP at `listen`'s address, for a reverse or transparent listener (see
    /// [`ListenerSpec::http3`]). Needs a restart.
    pub http3: bool,
    /// Offer HTTP/2 to clients (browsers) over ALPN.
    pub http2: bool,
    /// Requests whose body is larger than this are refused with 413.
    pub max_request_body: usize,
    /// Responses are streamed to the client; only this much of each body is recorded.
    pub record_body_limit: usize,
    /// When a response must be buffered (response intercept, body rules), bodies larger than this fail.
    pub max_buffered_response: usize,
    /// Hosts whose TLS is tunnelled untouched (certificate-pinned apps, banking, OS update services).
    /// Same pattern syntax as scope host rules.
    pub tls_passthrough: Vec<String>,
    /// Accept origin-form requests (`GET /path` with a Host header) as if they were proxied: for clients
    /// that cannot be configured to use a proxy and are redirected to the listener instead.
    pub invisible: bool,
    /// Record traffic to hosts that are out of scope.
    pub record_out_of_scope: bool,
    /// Seconds to wait for an upstream response head.
    pub upstream_timeout_secs: u64,
    /// Most client connections at once (each tunnelled request also holds an upstream socket, so keep this
    /// well under half the process's open-file limit). Further connections are closed immediately.
    pub max_connections: usize,
    /// Bytes all buffered traffic may use at once (bodies being read, responses held for editing, history
    /// waiting to be written). Default: half the container's memory limit when there is one, else 1 GiB.
    /// Past it, requests get 503 and recorded bodies are dropped.
    pub memory_budget_mib: Option<usize>,
    /// Most messages held in the intercept queue; further ones are refused with 503.
    pub max_intercept_items: usize,
    /// Most bytes held in the intercept queue.
    pub max_intercept_bytes: usize,
    /// Seconds a client may take to send a request's headers (also bounds idle keep-alive connections).
    pub header_timeout_secs: u64,
    /// Reverse-proxy mode for the configured listener: send everything to one upstream (see [`ReverseSpec`]).
    pub reverse: Option<ReverseSpec>,
    /// Write the TLS secrets of every TLS connection the proxy handles (the client side and the target side) to
    /// this file in `SSLKEYLOGFILE` format, so Wireshark can decrypt a capture. Off by default. WARNING: anyone who
    /// can read the file and a capture can decrypt that traffic, passwords and tokens included; keep it private
    /// and delete it when done. The file is created with mode 0600 (on Unix) and appended to. Needs a restart.
    pub tls_key_log_file: Option<PathBuf>,
    /// Also write the TLS secrets of the tools' connections (Repeater, Intruder, the scanners, the crawler) to
    /// `tls_key_log_file`, which must be set. Off by default. The same warning applies: the file then decrypts the
    /// requests the tools send as well. Needs a restart.
    pub tls_key_log_tools: bool,
    /// Our own API listener(s), refused as proxy targets.
    #[serde(skip)]
    pub self_addrs: Vec<SocketAddr>,
}

#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct ProxyAuth {
    pub username: String,
    #[serde(default, skip_serializing)]
    pub password: String,
    /// File holding the password (container secrets); read at start-up, and instead of `password`.
    #[serde(default)]
    #[schema(value_type = Option<String>)]
    pub password_file: Option<PathBuf>,
}

/// Read a secret from a file: the contents without the trailing newline.
pub fn read_secret_file(path: &Path) -> Result<String, String> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| format!("cannot read the secret file {}: {e}", path.display()))?;
    Ok(text.trim_end_matches(['\r', '\n']).to_string())
}

impl Default for ProxyConfig {
    fn default() -> Self {
        Self {
            listen: SocketAddr::from(([127, 0, 0, 1], 8080)),
            auth: None,
            allow_clients: Vec::new(),
            upstream: None,
            verify_upstream_tls: false,
            upstream_sni: std::collections::BTreeMap::new(),
            legacy_tls_hosts: Vec::new(),
            strip_alt_svc: true,
            http3_hosts: Vec::new(),
            http3: false,
            http2: true,
            max_request_body: 64 * 1024 * 1024,
            record_body_limit: 16 * 1024 * 1024,
            max_buffered_response: 64 * 1024 * 1024,
            tls_passthrough: Vec::new(),
            invisible: false,
            record_out_of_scope: true,
            upstream_timeout_secs: 120,
            max_connections: 1024,
            header_timeout_secs: 30,
            memory_budget_mib: None,
            max_intercept_items: 256,
            max_intercept_bytes: 128 * 1024 * 1024,
            reverse: None,
            tls_key_log_file: None,
            tls_key_log_tools: false,
            self_addrs: Vec::new(),
        }
    }
}

impl ProxyConfig {
    /// Load every `password_file` into its `password`. Setting both a password and its file is an error.
    pub fn resolve_secrets(&mut self) -> Result<(), String> {
        if let Some(a) = &mut self.auth
            && let Some(f) = &a.password_file
        {
            if !a.password.is_empty() {
                return Err("proxy.auth: set password or password_file, not both".into());
            }
            a.password = read_secret_file(f)?;
        }
        match &mut self.upstream {
            Some(
                UpstreamProxy::Http {
                    password,
                    password_file,
                    ..
                }
                | UpstreamProxy::Socks5 {
                    password,
                    password_file,
                    ..
                },
            ) => {
                if let Some(f) = password_file {
                    if password.is_some() {
                        return Err("proxy.upstream: set password or password_file, not both".into());
                    }
                    *password = Some(read_secret_file(f)?);
                }
            }
            None => {}
        }
        Ok(())
    }

    /// Refuse configurations that would make an open proxy.
    pub fn validate(&self) -> Result<(), String> {
        if !self.listen.ip().is_loopback() && self.auth.is_none() && self.allow_clients.is_empty() {
            return Err(format!(
                "the proxy listener {} is not on loopback: set proxy credentials (proxy.auth) or a client \
                 allowlist (proxy.allow_clients) so it cannot be used as an open proxy",
                self.listen
            ));
        }
        if let Some(a) = &self.auth
            && (a.username.is_empty() || a.password.len() < 8)
        {
            return Err("proxy.auth needs a username and a password of at least 8 characters".into());
        }
        for (host, sni) in &self.upstream_sni {
            if host.is_empty() || rustls::pki_types::ServerName::try_from(sni.as_str()).is_err() {
                return Err(format!(
                    "proxy.upstream_sni: \"{host}\" -> \"{sni}\" is not a host name to send as the server name"
                ));
            }
        }
        if self
            .legacy_tls_hosts
            .iter()
            .any(|h| h.trim().is_empty() || h.contains(['/', ' ']))
        {
            return Err("proxy.legacy_tls_hosts: each entry is a bare host name or address".into());
        }
        if self
            .http3_hosts
            .iter()
            .any(|h| h.trim().is_empty() || h.contains(['/', ' ']))
        {
            return Err("proxy.http3_hosts: each entry is a bare host name or address".into());
        }
        if self.http3 && self.reverse.is_none() && !self.invisible {
            return Err("proxy.http3 needs a reverse or a transparent (invisible) listener".into());
        }
        if !self.http3_hosts.is_empty() && self.upstream.is_some() {
            return Err(
                "proxy.http3_hosts cannot be combined with an upstream proxy: HTTP and SOCKS5 proxies do not carry UDP"
                    .into(),
            );
        }
        if let Some(r) = &self.reverse {
            r.target()?;
            if self.invisible {
                return Err("proxy: reverse and invisible cannot be combined".into());
            }
            if self.auth.is_some() {
                return Err(
                    "proxy: a reverse listener cannot use proxy.auth (clients of a reverse proxy do not \
                            send Proxy-Authorization); use allow_clients"
                        .into(),
                );
            }
        }
        if let Some(f) = &self.tls_key_log_file
            && f.as_os_str().is_empty()
        {
            return Err("proxy.tls_key_log_file is empty".into());
        }
        if self.tls_key_log_tools && self.tls_key_log_file.is_none() {
            return Err("proxy.tls_key_log_tools needs proxy.tls_key_log_file".into());
        }
        Ok(())
    }
}

/// One proxy listener and the options that belong to it. The first listener comes from the `proxy` section of the
/// config file; others are added while running. Everything here changes live (a new address means a new bind).
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ListenerSpec {
    /// Address to listen on, for example `127.0.0.1:8081`. Loopback unless `auth` or `allow_clients` is set.
    #[schema(value_type = String)]
    pub addr: SocketAddr,
    /// Accept origin-form requests (`GET /path` with a Host header) as if they were proxied.
    #[serde(default)]
    pub invisible: bool,
    /// Hosts whose TLS this listener tunnels untouched (scope host pattern syntax).
    #[serde(default)]
    pub tls_passthrough: Vec<String>,
    /// Basic credentials clients must send as `Proxy-Authorization`. The password is never returned.
    #[serde(default)]
    pub auth: Option<ProxyAuth>,
    /// Only these client networks may use this listener (empty: anyone who can reach it).
    #[serde(default)]
    #[schema(value_type = Vec<String>)]
    pub allow_clients: Vec<IpNet>,
    /// At most this many connections open on this listener at once; more are closed at accept (existing ones keep
    /// running). Unset: only the proxy-wide connection limit applies.
    #[serde(default)]
    pub max_connections: Option<usize>,
    /// Reverse-proxy mode: this listener sits in front of one upstream and rewrites `Host` (see [`ReverseSpec`]).
    /// Clients talk to it as to the upstream itself, not as to a proxy. Cannot be combined with `invisible` or `auth`.
    #[serde(default)]
    pub reverse: Option<ReverseSpec>,
    /// Also accept HTTP/3 (QUIC) on UDP at the same address and port. Only for a reverse or a transparent
    /// (`invisible`) listener: an explicit-proxy browser cannot send QUIC through a proxy. Clients must trust the
    /// Bosun CA, as for HTTPS.
    #[serde(default)]
    pub http3: bool,
}

impl ListenerSpec {
    pub fn validate(&self) -> Result<(), String> {
        if !self.addr.ip().is_loopback() && self.auth.is_none() && self.allow_clients.is_empty() {
            return Err(format!(
                "the proxy listener {} is not on loopback: set credentials (auth) or a client allowlist \
                 (allow_clients) so it cannot be used as an open proxy",
                self.addr
            ));
        }
        if let Some(a) = &self.auth
            && (a.username.is_empty() || a.password.len() < 8)
        {
            return Err("auth needs a username and a password of at least 8 characters".into());
        }
        if self.max_connections == Some(0) {
            return Err("max_connections must be at least 1 (leave it unset for no per-listener cap)".into());
        }
        if let Some(r) = &self.reverse {
            r.target()?;
            if self.invisible {
                return Err("reverse and invisible cannot be combined".into());
            }
            if self.auth.is_some() {
                return Err(
                    "a reverse listener cannot use auth (clients of a reverse proxy do not send \
                            Proxy-Authorization); use allow_clients"
                        .into(),
                );
            }
        }
        if self.http3 && self.reverse.is_none() && !self.invisible {
            return Err(
                "http3 needs a reverse or a transparent (invisible) listener: browsers cannot send QUIC through an \
                 explicit proxy"
                    .into(),
            );
        }
        if self.tls_passthrough.len() > 1000 || self.allow_clients.len() > 1000 {
            return Err("too many pass-through hosts or client networks".into());
        }
        Ok(())
    }
}

impl ProxyConfig {
    /// The listener the `proxy` section describes.
    pub fn listener_spec(&self) -> ListenerSpec {
        ListenerSpec {
            addr: self.listen,
            invisible: self.invisible,
            tls_passthrough: self.tls_passthrough.clone(),
            auth: self.auth.clone(),
            allow_clients: self.allow_clients.clone(),
            max_connections: None,
            reverse: self.reverse.clone(),
            http3: self.http3,
        }
    }
}

/// Settings that change while running, without a restart. Everything else in the `proxy` section needs one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct LiveSettings {
    /// Requests whose body is larger than this are refused with 413.
    pub max_request_body: usize,
    /// Only this much of each body is recorded.
    pub record_body_limit: usize,
    /// Buffered responses (response intercept, body rules) larger than this fail.
    pub max_buffered_response: usize,
    /// Record traffic to hosts that are out of scope.
    pub record_out_of_scope: bool,
    /// Seconds to wait for an upstream response head.
    pub upstream_timeout_secs: u64,
    /// Seconds a client may take to send a request's headers (applies to new connections).
    pub header_timeout_secs: u64,
    /// Offer HTTP/2 to clients over ALPN (applies to new connections).
    pub http2: bool,
    /// Most client connections at once, summed over all listeners.
    pub max_connections: usize,
}

impl LiveSettings {
    pub fn from_config(c: &ProxyConfig) -> Self {
        Self {
            max_request_body: c.max_request_body,
            record_body_limit: c.record_body_limit,
            max_buffered_response: c.max_buffered_response,
            record_out_of_scope: c.record_out_of_scope,
            upstream_timeout_secs: c.upstream_timeout_secs,
            header_timeout_secs: c.header_timeout_secs,
            http2: c.http2,
            max_connections: c.max_connections,
        }
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.max_connections == 0 || self.max_connections > 1_000_000 {
            return Err("max_connections must be between 1 and 1000000".into());
        }
        if self.upstream_timeout_secs == 0 || self.header_timeout_secs == 0 {
            return Err("timeouts must be at least 1 second".into());
        }
        if self.record_body_limit == 0 || self.max_request_body == 0 || self.max_buffered_response == 0 {
            return Err("body limits must be above zero".into());
        }
        Ok(())
    }
}

/// `proxy` settings that cannot change while running. A change to one of these needs a restart.
pub const RESTART_ONLY: &[&str] = &[
    "upstream",
    "verify_upstream_tls",
    "upstream_sni",
    "legacy_tls_hosts",
    "strip_alt_svc",
    "http3_hosts",
    "http3",
    "memory_budget_mib",
    "max_intercept_items",
    "max_intercept_bytes",
    "listen",
    "reverse",
    "tls_key_log_file",
    "tls_key_log_tools",
];

#[cfg(test)]
mod tests {
    use super::*;

    fn spec(u: &str) -> ReverseSpec {
        ReverseSpec {
            upstream: u.into(),
            rewrite_host: true,
        }
    }

    /// The proxy password minimum is 8 characters.
    #[test]
    fn the_proxy_password_minimum_is_eight_characters() {
        let with = |pw: &str| {
            ProxyConfig {
                auth: Some(ProxyAuth {
                    username: "u".into(),
                    password: pw.into(),
                    password_file: None,
                }),
                ..ProxyConfig::default()
            }
            .validate()
        };
        assert!(with("12345678").is_ok());
        assert!(with("1234567").is_err());
    }

    #[test]
    fn reverse_upstream_parses_scheme_host_and_port() {
        let t = spec("https://Api.Example.com").target().unwrap();
        assert_eq!(
            (t.scheme, t.host.as_str(), t.port),
            (Scheme::Https, "api.example.com", 443)
        );
        let t = spec("http://10.0.0.5:8081/").target().unwrap();
        assert_eq!(
            (t.scheme, t.host.as_str(), t.port),
            (Scheme::Http, "10.0.0.5", 8081)
        );
        let t = spec("http://[::1]:9000").target().unwrap();
        assert_eq!((t.host.as_str(), t.port), ("::1", 9000));
    }

    #[test]
    fn reverse_upstream_refuses_anything_but_an_origin() {
        for bad in [
            "",
            "example.com",
            "ftp://example.com",
            "http://",
            "http://example.com/app",
            "http://example.com/?x=1",
            "http://example.com#frag",
            "http://user:pw@example.com",
            "http://example.com:notaport",
        ] {
            assert!(spec(bad).target().is_err(), "{bad:?}");
        }
    }

    #[test]
    fn reverse_cannot_combine_with_invisible_or_auth() {
        let ok = ProxyConfig {
            reverse: Some(spec("http://example.com")),
            ..Default::default()
        };
        assert!(ok.validate().is_ok());
        assert!(
            ProxyConfig {
                invisible: true,
                ..ok.clone()
            }
            .validate()
            .is_err()
        );
        assert!(
            ProxyConfig {
                auth: Some(ProxyAuth {
                    username: "u".into(),
                    password: "a long enough password".into(),
                    password_file: None,
                }),
                ..ok
            }
            .validate()
            .is_err()
        );
    }

    #[test]
    fn a_non_loopback_reverse_listener_still_needs_an_allowlist() {
        let l = ListenerSpec {
            addr: "0.0.0.0:8443".parse().unwrap(),
            invisible: false,
            tls_passthrough: vec![],
            auth: None,
            allow_clients: vec![],
            max_connections: None,
            reverse: Some(spec("http://example.com")),
            http3: false,
        };
        assert!(l.validate().is_err());
        let l = ListenerSpec {
            allow_clients: vec!["10.0.0.0/8".parse().unwrap()],
            ..l
        };
        assert!(l.validate().is_ok());
    }

    #[test]
    fn tool_key_logging_is_off_by_default_restart_only_and_needs_the_file() {
        let d = ProxyConfig::default();
        assert!(!d.tls_key_log_tools);
        assert!(RESTART_ONLY.contains(&"tls_key_log_tools"));
        let tools_only = ProxyConfig {
            tls_key_log_tools: true,
            ..Default::default()
        };
        assert!(tools_only.validate().unwrap_err().contains("tls_key_log_file"));
        let both = ProxyConfig {
            tls_key_log_file: Some("/tmp/k.log".into()),
            ..tools_only
        };
        assert!(both.validate().is_ok());
    }

    #[test]
    fn config_file_keys_and_defaults() {
        let c: ProxyConfig = serde_json::from_str(
            r#"{"tls_key_log_file": "/tmp/k.log", "reverse": {"upstream": "https://x.example"}}"#,
        )
        .unwrap();
        assert_eq!(c.tls_key_log_file.as_deref(), Some(Path::new("/tmp/k.log")));
        assert_eq!(
            c.reverse,
            Some(spec("https://x.example")),
            "rewrite_host defaults to on"
        );
        let d = ProxyConfig::default();
        assert!(
            d.reverse.is_none() && d.tls_key_log_file.is_none(),
            "both are off by default"
        );
        assert!(RESTART_ONLY.contains(&"tls_key_log_file") && RESTART_ONLY.contains(&"reverse"));
    }
}
