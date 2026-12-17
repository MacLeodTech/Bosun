//! The listeners: DNS (UDP and TCP), HTTP, HTTPS, SMTP and the polling API.
//!
//! Every callback listener does the same three things: apply the per-source rate limit, look for a live session
//! token in the name the peer used, and record what it sent (capped). Nothing a peer sends is ever acted on, and
//! nothing here reads a file or opens a connection other than accepting.

use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::{TokioIo, TokioTimer};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::Semaphore;
use tokio::task::JoinHandle;

use crate::api;
use crate::config::Config;
use crate::dns::{self, MAX_MESSAGE, Zone};
use crate::ratelimit::RateLimiter;
use crate::smtp;
use crate::store::{Detail, Recorded, Store, system_clock};
use crate::token::parse_digest;

/// A source address for rate limiting: IPv6 sources count by their /64.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SourceKey {
    V4(u32),
    V6(u64),
}

impl From<IpAddr> for SourceKey {
    fn from(ip: IpAddr) -> Self {
        match ip {
            IpAddr::V4(v) => Self::V4(u32::from(v)),
            IpAddr::V6(v) => Self::V6((u128::from(v) >> 64) as u64),
        }
    }
}

/// An API client: its name and the SHA-256 of its key.
pub struct Client {
    pub name: String,
    pub digest: [u8; 32],
}

/// State shared by every listener.
pub struct Shared {
    pub domain: String,
    pub zone: Zone,
    pub store: Store,
    pub clients: Vec<Client>,
    pub limits: crate::config::Limits,
    pub callback_limit: RateLimiter<SourceKey>,
    pub auth_failures: RateLimiter<SourceKey>,
    pub api_limit: RateLimiter<String>,
}

impl Shared {
    pub fn new(cfg: &Config) -> Self {
        Self::with_clock(cfg, system_clock())
    }

    pub fn with_clock(cfg: &Config, clock: crate::store::Clock) -> Self {
        let l = &cfg.limits;
        Self {
            domain: cfg.domain.clone(),
            zone: Zone {
                domain: cfg.domain.clone(),
                ipv4: cfg.public_ipv4,
                ipv6: cfg.public_ipv6,
                acme: crate::dns::ChallengeSlot::default(),
            },
            store: Store::new(l.clone(), clock),
            clients: cfg
                .clients
                .iter()
                .filter_map(|c| {
                    Some(Client {
                        name: c.name.clone(),
                        digest: parse_digest(&c.key_sha256)?,
                    })
                })
                .collect(),
            limits: l.clone(),
            callback_limit: RateLimiter::new(
                l.callback_rate_per_sec,
                l.callback_burst,
                l.max_tracked_addresses,
            ),
            auth_failures: RateLimiter::new(
                l.auth_failure_rate_per_sec,
                l.auth_failure_burst,
                l.max_tracked_addresses,
            ),
            api_limit: RateLimiter::new(l.api_rate_per_sec, l.api_burst, l.max_tracked_addresses),
        }
    }

    /// Record `detail` under the session whose token appears in `name`. False when nothing was recorded.
    pub fn record_name(&self, name: &str, remote: IpAddr, detail: Detail) -> bool {
        let Some(token) = self.store.token_in(name, &self.domain) else {
            return false;
        };
        self.store.record(&token, remote.to_string(), detail) == Recorded::Stored
    }

    fn record_mail(&self, remote: IpAddr, mail: &smtp::Mail) {
        let cap = self.limits.max_recorded_message_bytes;
        let mut done = Vec::new();
        for rcpt in &mail.rcpt_to {
            let host = rcpt.rsplit_once('@').map_or("", |(_, h)| h).to_ascii_lowercase();
            let Some(token) = self.store.token_in(&host, &self.domain) else {
                continue;
            };
            if done.contains(&token) {
                continue;
            }
            let shown = &mail.data[..mail.data.len().min(cap)];
            self.store.record(
                &token,
                remote.to_string(),
                Detail::Smtp {
                    helo: mail.helo.clone(),
                    mail_from: mail.mail_from.clone(),
                    rcpt_to: mail.rcpt_to.clone(),
                    data: String::from_utf8_lossy(shown).into_owned(),
                    data_truncated: mail.data.len() > cap,
                },
            );
            done.push(token);
        }
    }

    fn allow_callback(&self, ip: IpAddr) -> bool {
        self.callback_limit.check(&ip.into())
    }
}

/// Where the listeners ended up (useful with port 0).
#[derive(Debug, Default, Clone)]
pub struct Addrs {
    pub dns_udp: Option<SocketAddr>,
    pub dns_tcp: Option<SocketAddr>,
    pub http: Option<SocketAddr>,
    pub https: Option<SocketAddr>,
    pub smtp: Option<SocketAddr>,
    pub api: Option<SocketAddr>,
}

/// A running server. Dropping it stops the listeners.
pub struct Lookout {
    pub addrs: Addrs,
    pub shared: Arc<Shared>,
    tasks: Vec<JoinHandle<()>>,
}

impl Drop for Lookout {
    fn drop(&mut self) {
        for t in &self.tasks {
            t.abort();
        }
    }
}

impl Lookout {
    /// Resolves when the listener tasks have ended (they only end on a bug or when aborted).
    pub async fn wait(&mut self) {
        for t in std::mem::take(&mut self.tasks) {
            let _ = t.await;
        }
    }
}

fn tls_config(cert: &std::path::Path, key: &std::path::Path) -> Result<Arc<rustls::ServerConfig>> {
    let chain = CertificateDer::pem_file_iter(cert)
        .with_context(|| format!("reading {}", cert.display()))?
        .collect::<Result<Vec<_>, _>>()
        .with_context(|| format!("parsing {}", cert.display()))?;
    let key = PrivateKeyDer::from_pem_file(key).with_context(|| format!("reading {}", key.display()))?;
    let mut cfg =
        rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()?
            .with_no_client_auth()
            .with_single_cert(chain, key)?;
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(cfg))
}

fn tls_config_resolving(
    resolver: Arc<dyn rustls::server::ResolvesServerCert>,
) -> Result<Arc<rustls::ServerConfig>> {
    let mut cfg =
        rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()?
            .with_no_client_auth()
            .with_cert_resolver(resolver);
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(cfg))
}

/// Bind everything the configuration asks for and start serving.
pub async fn start(cfg: &Config) -> Result<Lookout> {
    let shared = Arc::new(Shared::new(cfg));
    start_with(cfg, shared).await
}

/// How often DNS binding is tried when the port is left to the system (port 0).
const DNS_BIND_ATTEMPTS: u32 = 16;

/// Runs `f` again while it fails with "address in use", up to `attempts` tries in all; any other result is returned.
async fn retry_in_use<T, F, Fut>(attempts: u32, mut f: F) -> std::io::Result<T>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = std::io::Result<T>>,
{
    let mut tried = 1;
    loop {
        match f().await {
            Err(e) if e.kind() == std::io::ErrorKind::AddrInUse && tried < attempts => tried += 1,
            r => return r,
        }
    }
}

/// DNS answers on UDP and TCP at the same port. With port 0 the system picks the UDP port, and the TCP port of the
/// same number can already belong to another process: pick again. A fixed port is tried once and its error reported.
async fn bind_dns(a: SocketAddr) -> Result<(UdpSocket, TcpListener)> {
    let attempts = if a.port() == 0 { DNS_BIND_ATTEMPTS } else { 1 };
    retry_in_use(attempts, || async {
        let udp = UdpSocket::bind(a).await?;
        let tcp = TcpListener::bind(udp.local_addr()?).await?;
        Ok((udp, tcp))
    })
    .await
    .with_context(|| format!("binding DNS (UDP and TCP) on {a}"))
}

pub async fn start_with(cfg: &Config, shared: Arc<Shared>) -> Result<Lookout> {
    let mut addrs = Addrs::default();
    let mut tasks = Vec::new();
    let max_conn = cfg.limits.max_connections;
    let timeout = Duration::from_secs(cfg.limits.connection_timeout_secs);

    if let Some(a) = cfg.dns_listen {
        let (udp, tcp) = bind_dns(a).await?;
        let local = udp.local_addr()?;
        addrs.dns_udp = Some(local);
        addrs.dns_tcp = Some(tcp.local_addr()?);
        tasks.push(tokio::spawn(dns_udp(udp, shared.clone())));
        let s = shared.clone();
        tasks.push(tokio::spawn(accept_loop(tcp, max_conn, timeout, move |c, p| {
            dns_tcp_conn(s.clone(), c, p)
        })));
    }
    if let Some(a) = cfg.http_listen {
        let l = TcpListener::bind(a)
            .await
            .with_context(|| format!("binding HTTP on {a}"))?;
        addrs.http = Some(l.local_addr()?);
        let s = shared.clone();
        tasks.push(tokio::spawn(accept_loop(l, max_conn, timeout, move |c, p| {
            http_conn(s.clone(), None, c, p)
        })));
    }
    let tls_acceptor = match (&cfg.acme, &cfg.tls_cert, &cfg.tls_key) {
        (Some(_), ..) => {
            // The certificate comes from the ACME CA; the listener serves it as soon as there is one and picks up
            // every renewal without a restart. Until then a TLS handshake fails.
            let manager = Arc::new(crate::acme::Manager::new(cfg, shared.zone.acme.clone())?);
            let acceptor = tokio_rustls::TlsAcceptor::from(tls_config_resolving(manager.store())?);
            tasks.push(tokio::spawn(manager.run()));
            Some(acceptor)
        }
        (None, Some(cert), Some(key)) => Some(tokio_rustls::TlsAcceptor::from(tls_config(cert, key)?)),
        _ => None,
    };
    if let (Some(a), Some(tls)) = (cfg.https_listen, tls_acceptor) {
        let l = TcpListener::bind(a)
            .await
            .with_context(|| format!("binding HTTPS on {a}"))?;
        addrs.https = Some(l.local_addr()?);
        let s = shared.clone();
        tasks.push(tokio::spawn(accept_loop(l, max_conn, timeout, move |c, p| {
            http_conn(s.clone(), Some(tls.clone()), c, p)
        })));
    }
    if let Some(a) = cfg.smtp_listen {
        let l = TcpListener::bind(a)
            .await
            .with_context(|| format!("binding SMTP on {a}"))?;
        addrs.smtp = Some(l.local_addr()?);
        let s = shared.clone();
        tasks.push(tokio::spawn(accept_loop(l, max_conn, timeout, move |c, p| {
            smtp_conn(s.clone(), c, p)
        })));
    }
    {
        let a = cfg.api_listen;
        let l = TcpListener::bind(a)
            .await
            .with_context(|| format!("binding the API on {a}"))?;
        addrs.api = Some(l.local_addr()?);
        let app = api::router(shared.clone());
        tasks.push(tokio::spawn(accept_loop(l, max_conn, timeout, move |c, p| {
            api::serve_conn(app.clone(), c, p)
        })));
    }
    let s = shared.clone();
    tasks.push(tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(30));
        loop {
            tick.tick().await;
            let removed = s.store.purge();
            let now = Instant::now();
            s.callback_limit.purge(now);
            s.auth_failures.purge(now);
            s.api_limit.purge(now);
            if removed > 0 {
                tracing::debug!(removed, "expired sessions");
            }
        }
    }));
    Ok(Lookout { addrs, shared, tasks })
}

/// Accept connections, at most `max` at a time, each closed after `timeout` whatever it is doing.
pub async fn accept_loop<F, Fut>(listener: TcpListener, max: usize, timeout: Duration, handler: F)
where
    F: Fn(TcpStream, SocketAddr) -> Fut + Send + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    let slots = Arc::new(Semaphore::new(max));
    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(x) => x,
            Err(e) => {
                tracing::warn!(error = %e, "accept failed");
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
        };
        let Ok(permit) = slots.clone().try_acquire_owned() else {
            drop(stream);
            continue;
        };
        let _ = stream.set_nodelay(true);
        let fut = handler(stream, peer);
        tokio::spawn(async move {
            let _permit = permit;
            let _ = tokio::time::timeout(timeout, fut).await;
        });
    }
}

// ---- DNS ----

async fn dns_udp(sock: UdpSocket, shared: Arc<Shared>) {
    let mut buf = vec![0u8; MAX_MESSAGE + 1];
    loop {
        let (n, peer) = match sock.recv_from(&mut buf).await {
            Ok(x) => x,
            Err(_) => {
                tokio::time::sleep(Duration::from_millis(10)).await;
                continue;
            }
        };
        if let Some(reply) = dns_message(&shared, &buf[..n], peer.ip()) {
            let _ = sock.send_to(&reply, peer).await;
        }
    }
}

/// One DNS message from `ip`: the reply to send, if any. Rate-limited sources get silence.
pub fn dns_message(shared: &Shared, msg: &[u8], ip: IpAddr) -> Option<Vec<u8>> {
    if !shared.allow_callback(ip) {
        return None;
    }
    let h = dns::handle(msg, &shared.zone);
    if let Some((name, qtype)) = h.observed {
        shared.record_name(
            &name,
            ip,
            Detail::Dns {
                name: name.clone(),
                qtype: dns::type_name(qtype),
            },
        );
    }
    h.reply
}

async fn dns_tcp_conn(shared: Arc<Shared>, mut c: TcpStream, peer: SocketAddr) {
    for _ in 0..16 {
        let mut len = [0u8; 2];
        if c.read_exact(&mut len).await.is_err() {
            return;
        }
        let len = usize::from(u16::from_be_bytes(len));
        if len == 0 || len > MAX_MESSAGE {
            return;
        }
        let mut msg = vec![0u8; len];
        if c.read_exact(&mut msg).await.is_err() {
            return;
        }
        let Some(reply) = dns_message(&shared, &msg, peer.ip()) else {
            return;
        };
        let mut out = u16::try_from(reply.len()).unwrap_or(0).to_be_bytes().to_vec();
        out.extend_from_slice(&reply);
        if c.write_all(&out).await.is_err() {
            return;
        }
    }
}

// ---- HTTP and HTTPS ----

async fn http_conn(
    shared: Arc<Shared>,
    tls: Option<tokio_rustls::TlsAcceptor>,
    c: TcpStream,
    peer: SocketAddr,
) {
    let svc_shared = shared.clone();
    let is_tls = tls.is_some();
    let svc = service_fn(move |req: Request<Incoming>| {
        let shared = svc_shared.clone();
        async move { Ok::<_, std::convert::Infallible>(http_request(&shared, peer.ip(), is_tls, req).await) }
    });
    let mut b = hyper::server::conn::http1::Builder::new();
    b.timer(TokioTimer::new())
        .header_read_timeout(Duration::from_secs(10))
        .max_buf_size(32 << 10)
        .keep_alive(false);
    match tls {
        Some(acceptor) => {
            let Ok(s) = acceptor.accept(c).await else { return };
            let _ = b.serve_connection(TokioIo::new(s), svc).await;
        }
        None => {
            let _ = b.serve_connection(TokioIo::new(c), svc).await;
        }
    }
}

fn plain(status: StatusCode, body: &'static str) -> Response<Full<Bytes>> {
    let mut r = Response::new(Full::new(Bytes::from_static(body.as_bytes())));
    *r.status_mut() = status;
    r.headers_mut().insert(
        hyper::header::CONTENT_TYPE,
        hyper::header::HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    r
}

fn cap_str(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_string();
    }
    let mut end = max;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_string()
}

/// The host of a `Host` header value: no port, lowercase, no trailing dot.
pub fn host_only(v: &str) -> String {
    let v = v.trim();
    let h = if let Some(rest) = v.strip_prefix('[') {
        rest.split_once(']').map_or(rest, |(h, _)| h)
    } else {
        v.rsplit_once(':').map_or(v, |(h, _)| h)
    };
    h.trim_end_matches('.').to_ascii_lowercase()
}

pub async fn http_request(
    shared: &Shared,
    ip: IpAddr,
    tls: bool,
    req: Request<Incoming>,
) -> Response<Full<Bytes>> {
    let (parts, mut body) = req.into_parts();
    let host = parts
        .headers
        .get(hyper::header::HOST)
        .and_then(|v| v.to_str().ok())
        .map(host_only)
        .or_else(|| parts.uri.host().map(host_only))
        .unwrap_or_default();
    let Some(token) = shared.store.token_in(&host, &shared.domain) else {
        // Not one of ours: say nothing useful and record nothing.
        return plain(StatusCode::NOT_FOUND, "");
    };
    if !shared.allow_callback(ip) {
        return plain(StatusCode::TOO_MANY_REQUESTS, "slow down\n");
    }
    let l = &shared.limits;
    let mut got = Vec::new();
    let mut truncated = false;
    while let Some(Ok(frame)) = body.frame().await {
        if let Ok(data) = frame.into_data() {
            let room = l.max_http_body_bytes.saturating_sub(got.len());
            if data.len() > room {
                got.extend_from_slice(&data[..room]);
                truncated = true;
                break;
            }
            got.extend_from_slice(&data);
        }
    }
    let headers = parts
        .headers
        .iter()
        .take(64)
        .map(|(k, v)| {
            (
                k.as_str().to_string(),
                cap_str(&String::from_utf8_lossy(v.as_bytes()), l.max_http_field_bytes),
            )
        })
        .collect();
    let target = parts
        .uri
        .path_and_query()
        .map_or_else(|| parts.uri.path().to_string(), |p| p.as_str().to_string());
    shared.store.record(
        &token,
        ip.to_string(),
        Detail::Http {
            tls,
            method: cap_str(parts.method.as_str(), 32),
            target: cap_str(&target, l.max_http_field_bytes),
            host: cap_str(&host, 253),
            headers,
            body: String::from_utf8_lossy(&got).into_owned(),
            body_truncated: truncated,
        },
    );
    plain(StatusCode::OK, "ok\n")
}

// ---- SMTP ----

async fn smtp_conn(shared: Arc<Shared>, mut c: TcpStream, peer: SocketAddr) {
    let mut s = smtp::Session::new(&shared.domain, shared.limits.max_smtp_message_bytes);
    if c.write_all(&s.greeting()).await.is_err() {
        return;
    }
    let mut buf = [0u8; 4096];
    loop {
        let Ok(n) = c.read(&mut buf).await else { return };
        if n == 0 {
            return;
        }
        let f = s.feed(&buf[..n]);
        if !f.mails.is_empty() && shared.allow_callback(peer.ip()) {
            for m in &f.mails {
                shared.record_mail(peer.ip(), m);
            }
        }
        if c.write_all(&f.reply).await.is_err() || f.close {
            let _ = c.shutdown().await;
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn in_use() -> std::io::Error {
        std::io::Error::from(std::io::ErrorKind::AddrInUse)
    }

    #[tokio::test]
    async fn a_taken_port_is_tried_again_until_one_is_free() {
        let mut calls = 0;
        let r = retry_in_use(5, || {
            calls += 1;
            let n = calls;
            async move { if n < 3 { Err(in_use()) } else { Ok(n) } }
        })
        .await;
        assert_eq!(r.unwrap(), 3);
    }

    #[tokio::test]
    async fn retrying_stops_after_the_last_attempt_and_for_other_errors() {
        let mut calls = 0;
        let r: std::io::Result<()> = retry_in_use(3, || {
            calls += 1;
            async { Err(in_use()) }
        })
        .await;
        assert_eq!(r.unwrap_err().kind(), std::io::ErrorKind::AddrInUse);
        assert_eq!(calls, 3);

        let mut calls = 0;
        let r: std::io::Result<()> = retry_in_use(3, || {
            calls += 1;
            async { Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied)) }
        })
        .await;
        assert_eq!(r.unwrap_err().kind(), std::io::ErrorKind::PermissionDenied);
        assert_eq!(calls, 1);
    }

    #[tokio::test]
    async fn a_fixed_dns_port_that_is_taken_is_an_error_not_a_retry() {
        let held = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = held.local_addr().unwrap().port();
        // The UDP port of that number may or may not be free; the TCP one is not, so the pair cannot be bound.
        let r = bind_dns(SocketAddr::from(([127, 0, 0, 1], port))).await;
        assert!(r.is_err());
    }

    #[test]
    fn host_header_parsing() {
        assert_eq!(host_only("Tok.Oast.Test:8080"), "tok.oast.test");
        assert_eq!(host_only("tok.oast.test."), "tok.oast.test");
        assert_eq!(host_only("[::1]:80"), "::1");
        assert_eq!(host_only("plain"), "plain");
    }

    #[test]
    fn ipv6_sources_share_a_slash_64() {
        let a: IpAddr = "2001:db8::1".parse().unwrap();
        let b: IpAddr = "2001:db8::ffff".parse().unwrap();
        let c: IpAddr = "2001:db8:0:1::1".parse().unwrap();
        assert_eq!(SourceKey::from(a), SourceKey::from(b));
        assert_ne!(SourceKey::from(a), SourceKey::from(c));
        assert_ne!(
            SourceKey::from("1.2.3.4".parse::<IpAddr>().unwrap()),
            SourceKey::from(a)
        );
    }

    #[test]
    fn capping_respects_characters() {
        assert_eq!(cap_str("héllo", 2), "h");
        assert_eq!(cap_str("abc", 10), "abc");
    }
}
