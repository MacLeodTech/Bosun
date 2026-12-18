//! Connections to targets: direct, or through an upstream HTTP/SOCKS5 proxy, with TLS.
//!
//! Every outbound connection's local address is registered with the [`LoopGuard`] while it is open. When a
//! connection arrives at our own listeners from one of those addresses, it is our own traffic coming back (the
//! user pointed a request at the proxy or the API through the proxy), and it is refused. This catches loops on
//! every interface, which comparing host names to our listen address cannot.

use std::collections::HashSet;
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use hyper::Uri;
use hyper::rt::{Read, ReadBufCursor, Write};
use hyper_util::client::legacy::connect::proxy::{SocksV5, Tunnel};
use hyper_util::client::legacy::connect::{Connected, Connection, HttpConnector};
use hyper_util::rt::TokioIo;
use rustls::ClientConfig;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

use crate::config::UpstreamProxy;

pub type BoxError = Box<dyn std::error::Error + Send + Sync>;

/// Our open outbound connections, as (local address, remote address) pairs. The remote matters: the OS may
/// give an unrelated client the same source port for a different destination.
#[derive(Debug, Clone, Default)]
pub struct LoopGuard {
    inner: Arc<Mutex<HashSet<(SocketAddr, SocketAddr)>>>,
    /// Our own listeners (the proxy's and the API's): never valid targets. Shared by every connector.
    selfs: Arc<Mutex<Vec<SocketAddr>>>,
}

impl LoopGuard {
    /// Register our own listener addresses.
    pub fn add_self(&self, addrs: impl IntoIterator<Item = SocketAddr>) {
        let mut v = self.selfs.lock().unwrap_or_else(|e| e.into_inner());
        for a in addrs {
            if !v.contains(&a) {
                v.push(a);
            }
        }
    }

    /// Is `a` one of our own registered listener addresses?
    pub fn is_self(&self, a: &SocketAddr) -> bool {
        self.selfs.lock().unwrap_or_else(|e| e.into_inner()).contains(a)
    }

    pub fn remove_self(&self, a: &SocketAddr) {
        self.selfs
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|x| x != a);
    }

    fn add(&self, pair: (SocketAddr, SocketAddr)) {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(canon_pair(pair));
    }

    fn remove(&self, pair: &(SocketAddr, SocketAddr)) {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&canon_pair(*pair));
    }

    /// The same for a UDP datagram flow (QUIC). The outbound socket is usually bound to a wildcard address, so the
    /// registered local address may be unspecified: then the port alone identifies it, and a wildcard `local` (our
    /// listener bound to every address) matches any destination address with that port.
    pub fn is_own_udp(&self, peer: &SocketAddr, local: &SocketAddr) -> bool {
        let (peer, local) = (canon(*peer), canon(*local));
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .any(|(l, r)| {
                l.port() == peer.port()
                    && (l.ip().is_unspecified() || l.ip() == peer.ip())
                    && r.port() == local.port()
                    && (local.ip().is_unspecified() || r.ip() == local.ip())
            })
    }

    /// Is the incoming connection from `peer` to our listener at `local` one of our own outbound connections?
    /// With `local` unknown, any destination matches.
    pub fn is_own(&self, peer: &SocketAddr, local: Option<&SocketAddr>) -> bool {
        let peer = canon(*peer);
        let set = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        match local {
            Some(l) => set.contains(&(peer, canon(*l))),
            None => set.iter().any(|(l, _)| *l == peer),
        }
    }
}

/// A v4 connection may be reported as a v4-mapped v6 address on dual-stack listeners.
fn canon(a: SocketAddr) -> SocketAddr {
    SocketAddr::new(a.ip().to_canonical(), a.port())
}

fn canon_pair((l, r): (SocketAddr, SocketAddr)) -> (SocketAddr, SocketAddr) {
    (canon(l), canon(r))
}

/// An outbound connection: plain or TLS. Unregisters itself from the loop guard when dropped.
pub struct Conn {
    io: ConnIo,
    h2: bool,
    reg: Registration,
}

/// Keeps a local address registered with the loop guard for as long as it lives.
pub struct Registration {
    pair: Option<(SocketAddr, SocketAddr)>,
    guard: LoopGuard,
}

impl Drop for Registration {
    fn drop(&mut self) {
        if let Some(a) = self.pair {
            self.guard.remove(&a);
        }
    }
}

enum ConnIo {
    Plain(TokioIo<TcpStream>),
    Tls(Box<TokioIo<tokio_rustls::client::TlsStream<TcpStream>>>),
}

impl std::fmt::Debug for Conn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Conn")
            .field("h2", &self.h2)
            .field("local", &self.reg.pair.map(|p| p.0))
            .finish_non_exhaustive()
    }
}

impl Connection for Conn {
    fn connected(&self) -> Connected {
        let c = Connected::new();
        if self.h2 { c.negotiated_h2() } else { c }
    }
}

impl Read for Conn {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: ReadBufCursor<'_>,
    ) -> Poll<std::io::Result<()>> {
        match &mut self.get_mut().io {
            ConnIo::Plain(s) => Pin::new(s).poll_read(cx, buf),
            ConnIo::Tls(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
        }
    }
}

impl Write for Conn {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<std::io::Result<usize>> {
        match &mut self.get_mut().io {
            ConnIo::Plain(s) => Pin::new(s).poll_write(cx, buf),
            ConnIo::Tls(s) => Pin::new(s.as_mut()).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match &mut self.get_mut().io {
            ConnIo::Plain(s) => Pin::new(s).poll_flush(cx),
            ConnIo::Tls(s) => Pin::new(s.as_mut()).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match &mut self.get_mut().io {
            ConnIo::Plain(s) => Pin::new(s).poll_shutdown(cx),
            ConnIo::Tls(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
        }
    }
}

#[derive(Clone)]
enum Route {
    Direct(HttpConnector),
    Http(Tunnel<HttpConnector>),
    Socks(SocksV5<HttpConnector>),
}

/// Which `host:port` origins answered the TLS handshake with HTTP/2. The proxy needs this before it sends a request:
/// over HTTP/2 the host travels in `:authority`, and a `Host` header on top of it is refused by some servers.
#[derive(Clone, Default)]
pub struct UpstreamVersions(Arc<Mutex<std::collections::HashMap<(String, u16), bool>>>);

impl UpstreamVersions {
    fn key(host: &str, port: u16) -> (String, u16) {
        (
            host.trim_start_matches('[')
                .trim_end_matches(']')
                .to_ascii_lowercase(),
            port,
        )
    }

    /// Whether the last TLS handshake with this origin ended in HTTP/2. `false` when none has happened yet.
    pub fn is_h2(&self, host: &str, port: u16) -> bool {
        self.0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&Self::key(host, port))
            .copied()
            .unwrap_or(false)
    }

    fn set(&self, host: &str, port: u16, h2: bool) {
        let mut m = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if m.len() >= 4096 {
            m.clear(); // a long scan of many hosts must not grow this without bound
        }
        m.insert(Self::key(host, port), h2);
    }
}

/// The hyper connector used by the proxy's upstream client.
#[derive(Clone)]
pub struct Connector {
    route: Route,
    cfg: Arc<ClientConfig>,
    /// The TLS setup for QUIC (HTTP/3): TLS 1.3 only, ALPN `h3`, no early data.
    quic: Arc<ClientConfig>,
    certs: crate::clientcert::ClientCerts,
    guard: LoopGuard,
    /// Lower-cased target host -> server name to send instead.
    sni: Arc<std::collections::BTreeMap<String, String>>,
    /// Lower-cased hosts the raw engine reaches with the OpenSSL `legacy-tls` stack.
    legacy: Arc<std::collections::BTreeSet<String>>,
    /// Where to note which origins ended in HTTP/2 (only when this connector offers it).
    versions: Option<UpstreamVersions>,
}

impl std::fmt::Debug for Connector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Connector").finish_non_exhaustive()
    }
}

impl Connector {
    pub fn new(
        upstream: Option<&UpstreamProxy>,
        verify_tls: bool,
        alpn_h2: bool,
        guard: LoopGuard,
        self_addrs: Vec<SocketAddr>,
    ) -> Result<Self, String> {
        let mut http = HttpConnector::new();
        http.enforce_http(false);
        http.set_nodelay(true);
        http.set_connect_timeout(Some(Duration::from_secs(15)));
        let route = match upstream {
            None => Route::Direct(http),
            Some(UpstreamProxy::Http {
                addr,
                username,
                password,
                ..
            }) => {
                let uri: Uri = format!("http://{addr}")
                    .parse()
                    .map_err(|e| format!("upstream proxy: {e}"))?;
                let mut t = Tunnel::new(uri, http);
                if let Some(u) = username {
                    use base64::Engine;
                    let token = base64::engine::general_purpose::STANDARD
                        .encode(format!("{u}:{}", password.as_deref().unwrap_or("")));
                    let v =
                        http::HeaderValue::from_str(&format!("Basic {token}")).map_err(|e| e.to_string())?;
                    t = t.with_auth(v);
                }
                Route::Http(t)
            }
            Some(UpstreamProxy::Socks5 {
                addr,
                username,
                password,
                local_dns,
                ..
            }) => {
                let uri: Uri = format!("socks5://{addr}")
                    .parse()
                    .map_err(|e| format!("upstream proxy: {e}"))?;
                let mut s = SocksV5::new(uri, http).local_dns(*local_dns);
                if let Some(u) = username {
                    s = s.with_auth(u.clone(), password.clone().unwrap_or_default());
                }
                Route::Socks(s)
            }
        };
        guard.add_self(self_addrs);
        Ok(Self {
            route,
            cfg: Arc::new(client_tls(verify_tls, alpn_h2)),
            quic: Arc::new(quic_tls(verify_tls)),
            certs: crate::clientcert::ClientCerts::default(),
            guard,
            sni: Arc::default(),
            legacy: Arc::default(),
            versions: None,
        })
    }

    /// Note, for every TLS connection this connector opens, whether it ended in HTTP/2.
    #[must_use]
    pub fn with_versions(mut self, versions: UpstreamVersions) -> Self {
        self.versions = Some(versions);
        self
    }

    /// Log the TLS secrets of every connection this connector opens (the TLS handshakes with targets) to `log`.
    #[must_use]
    pub fn with_key_log(mut self, log: Arc<dyn rustls::KeyLog>) -> Self {
        let mut cfg = (*self.cfg).clone();
        cfg.key_log = log.clone();
        self.cfg = Arc::new(cfg);
        let mut quic = (*self.quic).clone();
        quic.key_log = log;
        self.quic = Arc::new(quic);
        self
    }

    /// The TLS configuration for QUIC connections to targets (same certificate checking as the TCP one).
    pub fn quic_config(&self) -> Arc<ClientConfig> {
        self.quic.clone()
    }

    /// Present client certificates from this shared registry to the hosts they are configured for.
    #[must_use]
    pub fn with_client_certs(mut self, certs: crate::clientcert::ClientCerts) -> Self {
        self.certs = certs;
        self
    }

    pub fn client_certs(&self) -> &crate::clientcert::ClientCerts {
        &self.certs
    }

    /// Send a different TLS server name (SNI) to some targets: `host -> name`, hosts matched exactly and
    /// case-insensitively. The certificate is verified against the name sent, when verification is on.
    #[must_use]
    pub fn with_sni_overrides(mut self, map: &std::collections::BTreeMap<String, String>) -> Self {
        self.sni = Arc::new(
            map.iter()
                .map(|(h, n)| (h.to_ascii_lowercase(), n.clone()))
                .collect(),
        );
        self
    }

    /// Hosts (exact, case-insensitive) the raw engine should reach with the `legacy-tls` OpenSSL stack instead of
    /// rustls, because they only speak SSLv3, TLS 1.0/1.1 or weak ciphers. The proxy's own upstream client is not
    /// affected.
    #[must_use]
    pub fn with_legacy_tls_hosts(mut self, hosts: &[String]) -> Self {
        self.legacy = Arc::new(hosts.iter().map(|h| h.to_ascii_lowercase()).collect());
        self
    }

    /// Whether the raw engine uses legacy TLS for `host`.
    pub fn legacy_tls_for(&self, host: &str) -> bool {
        let bare = host.trim_start_matches('[').trim_end_matches(']');
        self.legacy.contains(&bare.to_ascii_lowercase())
    }

    /// The TLS server name to send for `host`: the override if one is set, else the host itself.
    pub fn sni_for(&self, host: &str) -> String {
        let bare = host.trim_start_matches('[').trim_end_matches(']');
        self.sni
            .get(&bare.to_ascii_lowercase())
            .cloned()
            .unwrap_or_else(|| bare.to_string())
    }

    /// Open a TCP connection to `host:port` the way every outbound connection is opened: the self-target check,
    /// then the configured upstream (direct, HTTP CONNECT or SOCKS5), with the local address registered with the
    /// loop guard for as long as the returned [`Registration`] lives. No TLS.
    pub async fn connect_tcp(&self, host: &str, port: u16) -> Result<(TcpStream, Registration), BoxError> {
        if self.targets_self(host, port) {
            return Err(Box::new(SelfTarget(format!("{host}:{port}"))) as BoxError);
        }
        // The tunnel and SOCKS connectors expect the target scheme; HttpConnector needs http(s) only for the
        // default port, which we have already resolved.
        let tcp_uri: Uri = format!("http://{}:{port}", bracket(host)).parse()?;
        let io = match self.route.clone() {
            Route::Direct(mut c) => tower_service::Service::call(&mut c, tcp_uri).await?,
            Route::Http(mut c) => tower_service::Service::call(&mut c, tcp_uri).await?,
            Route::Socks(mut c) => tower_service::Service::call(&mut c, tcp_uri).await?,
        };
        let tcp = io.into_inner();
        let pair = tcp.local_addr().ok().zip(tcp.peer_addr().ok());
        if let Some(p) = pair {
            self.guard.add(p);
        }
        Ok((
            tcp,
            Registration {
                pair,
                guard: self.guard.clone(),
            },
        ))
    }

    /// Is every connection made directly, with no upstream HTTP or SOCKS5 proxy in between? UDP cannot go through
    /// those, so QUIC (HTTP/3) is only attempted when this is true.
    pub fn is_direct(&self) -> bool {
        matches!(self.route, Route::Direct(_))
    }

    /// Would a connection to `host:port` reach one of our own listeners (the proxy's or the API's)? Applies to UDP
    /// as much as TCP: our own listeners are registered by address, whatever the transport.
    pub fn is_self_target(&self, host: &str, port: u16) -> bool {
        self.targets_self(host, port)
    }

    /// Register an outbound UDP flow (`local` to `remote`) with the loop guard for as long as the returned value
    /// lives, so a datagram that comes back to one of our own listeners from `local` is recognised as our own.
    pub fn register_udp(&self, local: SocketAddr, remote: SocketAddr) -> Registration {
        self.guard.add((local, remote));
        Registration {
            pair: Some((local, remote)),
            guard: self.guard.clone(),
        }
    }

    /// Cheap pre-check for obvious loops: a loopback/unspecified target on one of our own ports.
    fn targets_self(&self, host: &str, port: u16) -> bool {
        let selfs = self.guard.selfs.lock().unwrap_or_else(|e| e.into_inner()).clone();
        let host = host.trim_start_matches('[').trim_end_matches(']');
        let local_name =
            host.eq_ignore_ascii_case("localhost") || host.to_ascii_lowercase().ends_with(".localhost");
        let local_ip = host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback() || ip.is_unspecified());
        (local_name || local_ip)
            && selfs
                .iter()
                .any(|a| a.port() == port && (a.ip().is_loopback() || a.ip().is_unspecified()))
            || host
                .parse::<std::net::IpAddr>()
                .is_ok_and(|ip| selfs.iter().any(|a| a.ip() == ip && a.port() == port))
    }
}

/// Our own listeners and the proxy itself are not valid targets.
#[derive(Debug, thiserror::Error)]
#[error("refusing to connect to Bosun's own listener {0}")]
pub struct SelfTarget(pub String);

impl tower_service::Service<Uri> for Connector {
    type Response = Conn;
    type Error = BoxError;
    type Future = Pin<Box<dyn Future<Output = Result<Conn, BoxError>> + Send>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), BoxError>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, dst: Uri) -> Self::Future {
        let this = self.clone();
        Box::pin(async move {
            let https = dst.scheme_str() == Some("https");
            let host = dst.host().ok_or("missing host")?.to_string();
            let port = dst.port_u16().unwrap_or(if https { 443 } else { 80 });
            let (tcp, reg) = this.connect_tcp(&host, port).await?;
            let conn = if https {
                let bare = host.trim_start_matches('[').trim_end_matches(']').to_string();
                let sni = this
                    .sni
                    .get(&bare.to_ascii_lowercase())
                    .cloned()
                    .unwrap_or_else(|| bare.clone());
                let name = ServerName::try_from(sni)?;
                let cfg = this.certs.apply(&bare, this.cfg.clone());
                let tls = TlsConnector::from(cfg).connect(name, tcp).await?;
                let h2 = tls.get_ref().1.alpn_protocol() == Some(b"h2");
                if let Some(v) = &this.versions {
                    v.set(&host, port, h2);
                }
                Conn {
                    io: ConnIo::Tls(Box::new(TokioIo::new(tls))),
                    h2,
                    reg,
                }
            } else {
                Conn {
                    io: ConnIo::Plain(TokioIo::new(tcp)),
                    h2: false,
                    reg,
                }
            };
            Ok(conn)
        })
    }
}

fn bracket(host: &str) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_string()
    }
}

/// QUIC runs TLS 1.3 and nothing else, with ALPN `h3`. Early data (0-RTT) stays off: a replayed request is not
/// something an intercepting proxy should risk.
fn quic_tls(verify: bool) -> ClientConfig {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap_or_else(|e| panic!("rustls defaults: {e}"));
    let mut cfg = if verify {
        let roots = rustls::RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        };
        builder.with_root_certificates(roots).with_no_client_auth()
    } else {
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptAny(provider)))
            .with_no_client_auth()
    };
    cfg.alpn_protocols = vec![b"h3".to_vec()];
    cfg.enable_early_data = false;
    cfg
}

fn client_tls(verify: bool, alpn_h2: bool) -> ClientConfig {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .unwrap_or_else(|e| panic!("rustls defaults: {e}"));
    let mut cfg = if verify {
        let roots = rustls::RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        };
        builder.with_root_certificates(roots).with_no_client_auth()
    } else {
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptAny(provider)))
            .with_no_client_auth()
    };
    cfg.alpn_protocols = if alpn_h2 {
        vec![b"h2".to_vec(), b"http/1.1".to_vec()]
    } else {
        vec![b"http/1.1".to_vec()]
    };
    cfg
}

/// Accepts any certificate chain, but still checks the handshake signature with the presented key, so the
/// connection is at least bound to the certificate the server showed.
#[derive(Debug)]
struct AcceptAny(Arc<rustls::crypto::CryptoProvider>);

impl ServerCertVerifier for AcceptAny {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.0.signature_verification_algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.0.signature_verification_algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_udp_flow_from_a_wildcard_socket_is_recognised_by_its_port() {
        let g = LoopGuard::default();
        let wild: SocketAddr = "0.0.0.0:50000".parse().unwrap();
        let listener: SocketAddr = "127.0.0.1:8443".parse().unwrap();
        g.add((wild, listener));
        // The datagram arrives from the socket's real source address.
        assert!(g.is_own_udp(&"127.0.0.1:50000".parse().unwrap(), &listener));
        assert!(g.is_own_udp(
            &"127.0.0.1:50000".parse().unwrap(),
            &"0.0.0.0:8443".parse().unwrap()
        ));
        // Another source port, or another listener port, is somebody else's.
        assert!(!g.is_own_udp(&"127.0.0.1:50001".parse().unwrap(), &listener));
        assert!(!g.is_own_udp(
            &"127.0.0.1:50000".parse().unwrap(),
            &"127.0.0.1:9443".parse().unwrap()
        ));
    }

    #[test]
    fn an_unrelated_client_with_the_same_source_port_is_not_one_of_ours() {
        let g = LoopGuard::default();
        let ours: SocketAddr = "127.0.0.1:40000".parse().unwrap();
        let target: SocketAddr = "127.0.0.1:8080".parse().unwrap();
        let api: SocketAddr = "127.0.0.1:8090".parse().unwrap();
        g.add((ours, target));
        // The OS may hand the same source port to a client of the API while our connection to the target is open.
        assert!(!g.is_own(&ours, Some(&api)));
        // Our own connection to ourselves is still caught, including as a v4-mapped v6 address.
        g.add((ours, api));
        assert!(g.is_own(&ours, Some(&api)));
        let mapped: SocketAddr = "[::ffff:127.0.0.1]:40000".parse().unwrap();
        assert!(g.is_own(&mapped, Some(&api)));
        g.remove(&(ours, api));
        assert!(!g.is_own(&ours, Some(&api)));
    }
}
