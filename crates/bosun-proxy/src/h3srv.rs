//! The client side of HTTP/3: a UDP listener (QUIC, ALPN `h3`) for reverse and transparent listeners (WP-74).
//!
//! Explicit-proxy browsers never reach this: `CONNECT` carries TCP only, so they stay on HTTP/2. QUIC arrives here
//! when a client is pointed at a reverse listener, or when UDP is redirected to a transparent one. The handshake is
//! terminated with a certificate from the Bosun CA for the name the client asked for (the SNI; in reverse mode the
//! upstream's own name when the client sent none), and every request is handed to the same handler as HTTP/1.1 and
//! HTTP/2 (scope, rules, intercept, recording), so an HTTP/3 flow is recorded and held like any other.
//!
//! Limits, because UDP sources can be forged: an address that has not been validated gets a QUIC retry before any
//! state is kept; handshakes in flight, connections per client address, connections per listener and streams per
//! connection are capped; connection migration is off; idle connections close after 30 seconds. 0-RTT is off.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::{Buf, Bytes};
use http_body::{Body, Frame, SizeHint};
use http_body_util::BodyExt;
use hyper::body::Incoming;
use quinn::crypto::rustls::QuicServerConfig;
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use tokio::sync::mpsc;

use crate::h3up::H3Body;
use crate::server::{ConnCtx, ListenerRt, Shared, Tunnel};
use bosun_model::Scheme;

type BoxError = Box<dyn std::error::Error + Send + Sync>;

/// Handshakes that may be in flight at once, per listener.
const MAX_INCOMING: usize = 1024;
/// Open connections from one client address, per listener.
const MAX_PER_SOURCE: usize = 32;
/// Requests in flight on one connection.
const MAX_STREAMS: u32 = 100;
const IDLE: Duration = Duration::from_secs(30);
const HANDSHAKE: Duration = Duration::from_secs(10);
/// The most a request's header section may be, in bytes.
const MAX_FIELD_SECTION: u64 = 64 * 1024;

/// A request body from a client: from hyper (HTTP/1.1, HTTP/2) or from a QUIC stream.
pub(crate) enum ReqBody {
    Hyper(Incoming),
    H3(H3Body),
}

impl Body for ReqBody {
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
            Self::H3(b) => b.is_end_stream(),
        }
    }

    fn size_hint(&self) -> SizeHint {
        match self {
            Self::Hyper(b) => b.size_hint(),
            Self::H3(b) => b.size_hint(),
        }
    }
}

/// Picks the certificate by the name the client asked for, issuing it from the CA on first use.
struct SniResolver {
    ca: Arc<bosun_ca::CertificateAuthority>,
    /// Read at each handshake: a reverse listener's upstream name is used when the client sent none.
    listener: Arc<ListenerRt>,
}

impl std::fmt::Debug for SniResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SniResolver").finish_non_exhaustive()
    }
}

impl ResolvesServerCert for SniResolver {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let name = hello
            .server_name()
            .map(str::to_string)
            .or_else(|| self.listener.opts().reverse.as_ref().map(|r| r.host.clone()))?;
        // The CA caches one configuration per name; its resolver holds the issued key.
        self.ca
            .server_config(&name, false)
            .ok()?
            .cert_resolver
            .resolve(hello)
    }
}

fn server_config(shared: &Shared, listener: &Arc<ListenerRt>) -> Result<quinn::ServerConfig, String> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut tls = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| e.to_string())?
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(SniResolver {
            ca: shared.ca.clone(),
            listener: listener.clone(),
        }));
    tls.alpn_protocols = vec![b"h3".to_vec()];
    if let Some(l) = &shared.key_log {
        tls.key_log = l.clone();
    }
    let quic = QuicServerConfig::try_from(Arc::new(tls))
        .map_err(|e| format!("QUIC cannot use this TLS setup: {e}"))?;
    let mut cfg = quinn::ServerConfig::with_crypto(Arc::new(quic));
    let mut transport = quinn::TransportConfig::default();
    transport
        .max_concurrent_bidi_streams(MAX_STREAMS.into())
        .max_concurrent_uni_streams(16u8.into())
        .max_idle_timeout(quinn::IdleTimeout::try_from(IDLE).ok());
    cfg.transport_config(Arc::new(transport))
        .max_incoming(MAX_INCOMING)
        .incoming_buffer_size_total(8 * 1024 * 1024)
        .migration(false);
    Ok(cfg)
}

/// Bind the UDP side of a listener at `addr`. The port is the TCP listener's, so a client that learns of QUIC
/// finds it where the TCP side is.
pub(crate) fn bind(shared: &Shared, rt: &Arc<ListenerRt>) -> Result<quinn::Endpoint, String> {
    let (cfg, addr) = (server_config(shared, rt)?, rt.addr());
    quinn::Endpoint::server(cfg, addr).map_err(|e| format!("cannot listen for HTTP/3 on udp {addr}: {e}"))
}

/// Open connections per client address.
#[derive(Default)]
struct Sources(Mutex<HashMap<IpAddr, usize>>);

struct SourceSlot(Arc<Sources>, IpAddr);

impl Drop for SourceSlot {
    fn drop(&mut self) {
        let mut m = self.0.0.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(n) = m.get_mut(&self.1) {
            *n -= 1;
            if *n == 0 {
                m.remove(&self.1);
            }
        }
    }
}

impl Sources {
    fn take(self: &Arc<Self>, ip: IpAddr) -> Option<SourceSlot> {
        let mut m = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let n = m.entry(ip).or_insert(0);
        if *n >= MAX_PER_SOURCE {
            return None;
        }
        *n += 1;
        Some(SourceSlot(self.clone(), ip))
    }
}

/// Stops taking new connections when the listener's task ends.
struct Closer(quinn::Endpoint);

impl Drop for Closer {
    fn drop(&mut self) {
        self.0.set_server_config(None);
    }
}

/// Accept QUIC connections until the task is aborted.
pub(crate) async fn serve(shared: Arc<Shared>, rt: Arc<ListenerRt>, endpoint: quinn::Endpoint) {
    let local = endpoint.local_addr().unwrap_or(rt.addr());
    let sources = Arc::new(Sources::default());
    let _closer = Closer(endpoint.clone());
    while let Some(incoming) = endpoint.accept().await {
        let peer = incoming.remote_address();
        let ip = peer.ip().to_canonical();
        let allow = &rt.opts().spec.allow_clients;
        if !(allow.is_empty() || allow.iter().any(|n| n.contains(&ip))) {
            tracing::warn!(%peer, "HTTP/3 client not in allow_clients; refused");
            incoming.refuse();
            continue;
        }
        if shared.guard.is_own_udp(&peer, &local) {
            tracing::warn!(%peer, "refused a QUIC connection from the proxy's own outbound traffic (loop)");
            incoming.refuse();
            continue;
        }
        // Make the client prove it can receive at its address before any state is kept for it.
        if !incoming.remote_address_validated() {
            if incoming.may_retry() {
                let _ = incoming.retry();
            } else {
                incoming.refuse();
            }
            continue;
        }
        let Some(permit) = shared.limit.try_acquire() else {
            incoming.refuse();
            continue;
        };
        let Some(slot) = rt.try_open() else {
            tracing::debug!(%peer, "listener connection cap reached; refusing HTTP/3");
            incoming.refuse();
            continue;
        };
        let Some(source) = sources.take(ip) else {
            tracing::debug!(%peer, "too many HTTP/3 connections from one address; refusing");
            incoming.refuse();
            continue;
        };
        rt.count_accept();
        let (shared, rt) = (shared.clone(), rt.clone());
        tokio::spawn(async move {
            let _held = (permit, slot, source);
            connection(shared, rt, incoming, peer, local).await;
        });
    }
}

async fn connection(
    shared: Arc<Shared>,
    rt: Arc<ListenerRt>,
    incoming: quinn::Incoming,
    peer: SocketAddr,
    local: SocketAddr,
) {
    let conn = match tokio::time::timeout(HANDSHAKE, incoming).await {
        Ok(Ok(c)) => c,
        Ok(Err(e)) => {
            shared.note_client_tls_failure();
            tracing::info!(error = %e, %peer, "QUIC handshake with the client failed (is the Bosun CA trusted?)");
            return;
        }
        Err(_) => return,
    };
    let sni = conn
        .handshake_data()
        .and_then(|d| d.downcast::<quinn::crypto::rustls::HandshakeData>().ok())
        .and_then(|h| h.server_name.clone())
        .map(|n| n.to_ascii_lowercase());
    // Reverse: everything goes to the one upstream. Transparent: the SNI is the only name the client gave, and
    // UDP has no original destination to ask for, so the port is the https default.
    let (host, port) = match rt.opts().reverse.clone() {
        Some(r) => (r.host, local.port()),
        None => match sni {
            Some(n) => (n, 443),
            None => {
                tracing::info!(%peer, "HTTP/3 connection without an SNI on a transparent listener; closing");
                return;
            }
        },
    };
    let ctx = ConnCtx {
        peer,
        local: Some(local),
        listener: rt,
        tunnel: Some(Tunnel {
            scheme: Scheme::Https,
            host,
            port,
        }),
        orig_dst: None,
    };
    let mut h3 = match h3::server::builder()
        .max_field_section_size(MAX_FIELD_SECTION)
        .build(h3_quinn::Connection::new(conn))
        .await
    {
        Ok(c) => c,
        Err(e) => {
            tracing::debug!(error = %e, %peer, "HTTP/3 setup with the client failed");
            return;
        }
    };
    loop {
        match h3.accept().await {
            Ok(Some(resolver)) => {
                let (shared, ctx) = (shared.clone(), ctx.clone());
                tokio::spawn(async move {
                    if let Err(e) = request(shared, ctx, resolver).await {
                        tracing::debug!(error = %e, "HTTP/3 request ended with an error");
                    }
                });
            }
            Ok(None) => break,
            Err(e) => {
                tracing::debug!(error = %e, %peer, "HTTP/3 connection ended with an error");
                break;
            }
        }
    }
}

async fn request(
    shared: Arc<Shared>,
    ctx: ConnCtx,
    resolver: h3::server::RequestResolver<h3_quinn::Connection, Bytes>,
) -> Result<(), BoxError> {
    let (req, stream) = resolver.resolve_request().await?;
    let (mut send, mut recv) = stream.split();
    let (mut parts, ()) = req.into_parts();
    parts.version = http::Version::HTTP_3;
    let len = parts
        .headers
        .get(http::header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.trim().parse::<u64>().ok());
    // Without a declared length, only methods that carry no body by convention are taken as empty.
    let no_body = len == Some(0)
        || (len.is_none()
            && !parts.headers.contains_key(http::header::TRANSFER_ENCODING)
            && matches!(
                parts.method,
                http::Method::GET | http::Method::HEAD | http::Method::DELETE | http::Method::OPTIONS
            ));
    let body = if no_body {
        H3Body::empty()
    } else {
        let (tx, rx) = mpsc::channel(4);
        tokio::spawn(async move {
            loop {
                let chunk = tokio::select! {
                    r = recv.recv_data() => r,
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
            if let Ok(Some(t)) = recv.recv_trailers().await {
                let _ = tx.send(Ok(Frame::trailers(t))).await;
            }
        });
        H3Body::new(rx, len)
    };
    let resp = shared
        .entry(ctx, http::Request::from_parts(parts, ReqBody::H3(body)))
        .await;
    let (rparts, mut rbody) = resp.into_parts();
    let mut head = http::Response::new(());
    *head.status_mut() = rparts.status;
    *head.headers_mut() = rparts.headers;
    send.send_response(head).await?;
    while let Some(frame) = rbody.frame().await {
        match frame {
            Ok(f) => match f.into_data() {
                Ok(d) => {
                    if !d.is_empty() {
                        send.send_data(d).await?;
                    }
                }
                Err(f) => {
                    if let Ok(t) = f.into_trailers() {
                        send.send_trailers(t).await?;
                        return Ok(send.finish().await?);
                    }
                }
            },
            Err(e) => {
                // The response broke off: reset the stream so the client does not take it for a whole one.
                send.stop_stream(h3::error::Code::H3_INTERNAL_ERROR);
                return Err(e);
            }
        }
    }
    send.finish().await?;
    Ok(())
}
