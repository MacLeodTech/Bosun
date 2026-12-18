//! Upstream HTTP/3 for the proxy: hosts listed in `proxy.http3_hosts` are reached over QUIC (UDP) instead of TCP.
//!
//! One QUIC connection per origin is kept and shared by the requests that follow it, until it closes or idles out
//! (30 seconds). The TLS rules are the TCP ones: certificate checking only with `verify_upstream_tls`, the SNI
//! override, client certificates, the key log. 0-RTT is never used. A request that cannot start (no address answers
//! over UDP, the handshake fails) is reported as [`H3Error::Unreachable`] so the caller can use TCP instead, and
//! the host is then left alone for a minute. A failure after the connection is up is [`H3Error::Failed`]: the
//! request may have been seen by the server, so it is not repeated on another path.
//!
//! What is sent is what a client library would send: the `h3` crate writes the frames. UDP does not pass through
//! HTTP or SOCKS5 proxies, so this is never used when an upstream proxy is configured (the configuration refuses
//! the combination).

use std::collections::{BTreeSet, HashMap};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use bytes::{Buf, Bytes};
use http_body::{Body, Frame, SizeHint};
use hyper::body::Incoming;
use quinn::crypto::rustls::QuicClientConfig;
use tokio::sync::mpsc;

use crate::upstream::Connector;

type BoxError = Box<dyn std::error::Error + Send + Sync>;
type Sender = h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>;

/// The most a response's header section may be, in bytes.
const MAX_FIELD_SECTION: u64 = 256 * 1024;
/// How long a host stays on TCP after its QUIC handshake failed.
const COOLDOWN: Duration = Duration::from_secs(60);
/// Idle time after which an origin's connection is closed.
const IDLE: Duration = Duration::from_secs(30);
/// Most origins with a kept connection (more are used once and left to idle out).
const POOL_MAX: usize = 64;
/// Frames of a response body buffered between the QUIC stream and the client. QUIC's own flow control does the
/// rest: the stream is not read faster than the client takes it.
const BODY_QUEUE: usize = 4;

/// Why a request over HTTP/3 did not produce a response.
#[derive(Debug)]
pub enum H3Error {
    /// No QUIC connection could be made. Nothing was sent: the caller may use TCP.
    Unreachable(String),
    /// The connection was up and the exchange failed. The server may have seen the request.
    Failed(String),
}

struct Entry {
    send: Sender,
    conn: quinn::Connection,
}

struct Inner {
    hosts: BTreeSet<String>,
    connector: Connector,
    pool: Mutex<HashMap<(String, u16), Entry>>,
    down: Mutex<HashMap<(String, u16), Instant>>,
}

/// The proxy's HTTP/3 upstream client. Cheap to clone.
#[derive(Clone)]
pub struct H3Upstream(Arc<Inner>);

impl std::fmt::Debug for H3Upstream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("H3Upstream").finish_non_exhaustive()
    }
}

impl H3Upstream {
    /// `hosts` are matched exactly, ignoring case. Returns `None` for an empty list or when an upstream proxy is
    /// in the way (UDP cannot use one), so the proxy has nothing to check per request.
    pub fn new(hosts: &[String], connector: Connector) -> Option<Self> {
        if hosts.is_empty() || !connector.is_direct() {
            return None;
        }
        Some(Self(Arc::new(Inner {
            hosts: hosts.iter().map(|h| h.trim().to_ascii_lowercase()).collect(),
            connector,
            pool: Mutex::default(),
            down: Mutex::default(),
        })))
    }

    /// Should a request to this origin try HTTP/3?
    pub fn wants(&self, host: &str, port: u16) -> bool {
        let bare = host
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_ascii_lowercase();
        if !self.0.hosts.contains(&bare) {
            return false;
        }
        let mut down = self.0.down.lock().unwrap_or_else(|e| e.into_inner());
        match down.get(&(bare.clone(), port)) {
            Some(t) if t.elapsed() < COOLDOWN => false,
            Some(_) => {
                down.remove(&(bare, port));
                true
            }
            None => true,
        }
    }

    /// Send `req` (an absolute `https` URI, no body) with `body` to `host:port` over HTTP/3.
    pub async fn request(
        &self,
        host: &str,
        port: u16,
        req: http::Request<()>,
        body: Bytes,
        connect_timeout: Duration,
    ) -> Result<http::Response<H3Body>, H3Error> {
        let bare = host
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_ascii_lowercase();
        let key = (bare, port);
        // A kept connection may have died since it was last used; then one new connection is made.
        if let Some(entry) = self.kept(&key) {
            match exchange(entry.send, req.clone(), body.clone()).await {
                Ok(resp) => return Ok(resp),
                Err(Retry::Stale) => self.forget(&key, &entry.conn),
                Err(Retry::Failed(e)) => return Err(H3Error::Failed(e)),
            }
        }
        let entry = match self.connect(&key, host, port, connect_timeout).await {
            Ok(e) => e,
            Err(e) => {
                self.0
                    .down
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .insert(key, Instant::now());
                return Err(H3Error::Unreachable(e));
            }
        };
        match exchange(entry.send, req, body).await {
            Ok(resp) => Ok(resp),
            Err(Retry::Stale) => Err(H3Error::Failed("the HTTP/3 connection closed".into())),
            Err(Retry::Failed(e)) => Err(H3Error::Failed(e)),
        }
    }

    fn kept(&self, key: &(String, u16)) -> Option<Entry> {
        let mut pool = self.0.pool.lock().unwrap_or_else(|e| e.into_inner());
        match pool.get(key) {
            Some(e) if e.conn.close_reason().is_none() => Some(Entry {
                send: e.send.clone(),
                conn: e.conn.clone(),
            }),
            Some(_) => {
                pool.remove(key);
                None
            }
            None => None,
        }
    }

    fn forget(&self, key: &(String, u16), conn: &quinn::Connection) {
        let mut pool = self.0.pool.lock().unwrap_or_else(|e| e.into_inner());
        if pool
            .get(key)
            .is_some_and(|e| e.conn.stable_id() == conn.stable_id())
        {
            pool.remove(key);
        }
    }

    async fn connect(
        &self,
        key: &(String, u16),
        host: &str,
        port: u16,
        connect_timeout: Duration,
    ) -> Result<Entry, String> {
        let inner = &self.0;
        let bare = host.trim_start_matches('[').trim_end_matches(']');
        let sni = inner.connector.sni_for(bare);
        let name = rustls::pki_types::ServerName::try_from(sni.clone())
            .map_err(|e| format!("not a valid server name ({sni}): {e}"))?;
        let cfg = inner
            .connector
            .client_certs()
            .apply(bare, inner.connector.quic_config());
        let quic =
            QuicClientConfig::try_from(cfg).map_err(|e| format!("QUIC cannot use this TLS setup: {e}"))?;
        let mut client = quinn::ClientConfig::new(Arc::new(quic));
        let mut transport = quinn::TransportConfig::default();
        transport.max_idle_timeout(quinn::IdleTimeout::try_from(IDLE).ok());
        client.transport_config(Arc::new(transport));

        let addrs: Vec<SocketAddr> = tokio::net::lookup_host((bare, port))
            .await
            .map_err(|e| format!("cannot resolve {bare}: {e}"))?
            .collect();
        let mut last = format!("{bare} has no address");
        // One budget for all the addresses of the name: with a timeout per address, a name with several
        // addresses that all swallow UDP would outlast the caller's own limit and the TCP fallback never ran.
        let deadline = Instant::now() + connect_timeout;
        for addr in addrs {
            if inner
                .connector
                .is_self_target(&addr.ip().to_string(), addr.port())
            {
                last = format!("{addr}: that is one of our own listeners");
                continue;
            }
            let bind: SocketAddr = if addr.is_ipv6() { "[::]:0" } else { "0.0.0.0:0" }
                .parse()
                .map_err(|_| "bad bind address".to_string())?;
            let mut endpoint = match quinn::Endpoint::client(bind) {
                Ok(e) => e,
                Err(e) => {
                    last = format!("{addr}: {e}");
                    continue;
                }
            };
            endpoint.set_default_client_config(client.clone());
            let connecting = match endpoint.connect(addr, name.to_str().as_ref()) {
                Ok(c) => c,
                Err(e) => {
                    last = format!("{addr}: {e}");
                    continue;
                }
            };
            let conn = match tokio::time::timeout_at(deadline.into(), connecting).await {
                Ok(Ok(c)) => c,
                Ok(Err(e)) => {
                    last = format!("{addr}: {e}");
                    continue;
                }
                Err(_) => {
                    last = format!("{addr}: timed out");
                    continue;
                }
            };
            let (mut driver, send) = h3::client::builder()
                .max_field_section_size(MAX_FIELD_SECTION)
                .build::<_, _, Bytes>(h3_quinn::Connection::new(conn.clone()))
                .await
                .map_err(|e| format!("{addr}: HTTP/3 setup failed: {e}"))?;
            // The task owns the driver, the socket and the loop-guard registration for as long as the
            // connection lives, and takes the connection out of the pool when it ends.
            let reg = endpoint
                .local_addr()
                .ok()
                .map(|local| inner.connector.register_udp(local, addr));
            let (me, k, c) = (self.clone(), key.clone(), conn.clone());
            tokio::spawn(async move {
                let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
                me.forget(&k, &c);
                drop((reg, endpoint));
            });
            let entry = Entry { send, conn };
            let mut pool = inner.pool.lock().unwrap_or_else(|e| e.into_inner());
            if pool.len() < POOL_MAX {
                pool.insert(
                    key.clone(),
                    Entry {
                        send: entry.send.clone(),
                        conn: entry.conn.clone(),
                    },
                );
            }
            return Ok(entry);
        }
        Err(last)
    }
}

enum Retry {
    /// The kept connection was already closed when the request was written: nothing reached the server.
    Stale,
    Failed(String),
}

/// Write the request, read the response head, and hand back the rest of the body as a stream.
async fn exchange(
    mut send: Sender,
    req: http::Request<()>,
    body: Bytes,
) -> Result<http::Response<H3Body>, Retry> {
    let mut stream = send.send_request(req).await.map_err(|e| {
        let s = e.to_string();
        if s.contains("closed") || s.contains("Closed") || s.contains("ApplicationClose") {
            Retry::Stale
        } else {
            Retry::Failed(format!("could not write the request: {e}"))
        }
    })?;
    if !body.is_empty() {
        stream
            .send_data(body)
            .await
            .map_err(|e| Retry::Failed(format!("could not write the request body: {e}")))?;
    }
    stream
        .finish()
        .await
        .map_err(|e| Retry::Failed(format!("could not finish the request: {e}")))?;
    let resp = stream
        .recv_response()
        .await
        .map_err(|e| Retry::Failed(format!("no response: {e}")))?;
    let len = resp
        .headers()
        .get(http::header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.trim().parse::<u64>().ok());
    let (tx, rx) = mpsc::channel(BODY_QUEUE);
    tokio::spawn(async move {
        loop {
            let chunk = tokio::select! {
                r = stream.recv_data() => r,
                () = tx.closed() => return,
            };
            match chunk {
                Ok(Some(mut c)) => {
                    let n = c.remaining();
                    if tx.send(Ok(Frame::data(c.copy_to_bytes(n)))).await.is_err() {
                        return;
                    }
                }
                Ok(None) => break,
                Err(e) => {
                    let _ = tx.send(Err(Box::new(e) as BoxError)).await;
                    return;
                }
            }
        }
        if let Ok(Some(t)) = stream.recv_trailers().await {
            let _ = tx.send(Ok(Frame::trailers(t))).await;
        }
    });
    let (mut parts, ()) = resp.into_parts();
    parts.version = http::Version::HTTP_3;
    Ok(http::Response::from_parts(parts, H3Body::new(rx, len)))
}

/// A response body read from a QUIC stream.
#[derive(Debug)]
pub struct H3Body {
    rx: mpsc::Receiver<Result<Frame<Bytes>, BoxError>>,
    len: Option<u64>,
    empty: bool,
}

impl H3Body {
    pub(crate) fn new(rx: mpsc::Receiver<Result<Frame<Bytes>, BoxError>>, len: Option<u64>) -> Self {
        Self {
            rx,
            len,
            empty: false,
        }
    }

    /// A body with nothing in it.
    pub(crate) fn empty() -> Self {
        let (_tx, rx) = mpsc::channel(1);
        Self {
            rx,
            len: Some(0),
            empty: true,
        }
    }
}

impl Body for H3Body {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        self.rx.poll_recv(cx)
    }

    fn is_end_stream(&self) -> bool {
        self.empty
    }

    fn size_hint(&self) -> SizeHint {
        self.len.map_or_else(SizeHint::new, SizeHint::with_exact)
    }
}

/// A response body from either upstream path, so the code after the request does not care which it was.
pub enum UpstreamBody {
    Hyper(Incoming),
    H3(H3Body),
}

impl Body for UpstreamBody {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        match self.get_mut() {
            Self::Hyper(b) => Pin::new(b).poll_frame(cx).map_err(|e| Box::new(e) as BoxError),
            Self::H3(b) => Pin::new(b).poll_frame(cx),
        }
    }

    fn is_end_stream(&self) -> bool {
        match self {
            Self::Hyper(b) => b.is_end_stream(),
            Self::H3(_) => false,
        }
    }

    fn size_hint(&self) -> SizeHint {
        match self {
            Self::Hyper(b) => b.size_hint(),
            Self::H3(b) => b.size_hint(),
        }
    }
}
