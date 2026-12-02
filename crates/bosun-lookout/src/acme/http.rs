//! A small HTTPS client for talking to the ACME directory: one request per connection, no redirects, a body cap
//! and a deadline. Connections go only to URLs the operator's directory names; plain HTTP is accepted only to a
//! loopback address (a CA running next to Lookout, or a test server).

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use hyper::{HeaderMap, Method, Request, Uri};
use hyper_util::rt::TokioIo;
use rustls::pki_types::{CertificateDer, ServerName};
use tokio::net::TcpStream;

/// Largest response body read. Certificate chains are a few KiB.
pub const MAX_BODY: usize = 256 << 10;
const DEADLINE: Duration = Duration::from_secs(30);

pub struct Response {
    pub status: u16,
    pub headers: HeaderMap,
    pub body: Vec<u8>,
}

impl Response {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name).and_then(|v| v.to_str().ok())
    }
}

#[derive(Clone)]
pub struct HttpClient {
    tls: tokio_rustls::TlsConnector,
}

/// Whether `host` names this machine only (so a clear-text request cannot cross a network).
pub fn is_loopback_host(host: &str) -> bool {
    let h = host.trim_start_matches('[').trim_end_matches(']');
    h.eq_ignore_ascii_case("localhost") || h.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

/// Checks a URL the client may use: `https`, or `http` to loopback.
pub fn check_url(url: &str) -> Result<Uri> {
    let uri: Uri = url.parse().context("not a URL")?;
    let host = uri.host().context("the URL has no host")?;
    match uri.scheme_str() {
        Some("https") => {}
        Some("http") if is_loopback_host(host) => {}
        _ => bail!("only https URLs are used (http only to a loopback address)"),
    }
    if uri.authority().is_some_and(|a| a.as_str().contains('@')) {
        bail!("the URL has user information");
    }
    Ok(uri)
}

fn bare(host: &str) -> &str {
    host.trim_start_matches('[').trim_end_matches(']')
}

impl HttpClient {
    /// Trusts the Mozilla root list, plus `extra_roots` (a private CA).
    pub fn new(extra_roots: &[CertificateDer<'static>]) -> Result<Self> {
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        for r in extra_roots {
            roots.add(r.clone()).context("adding the CA certificate")?;
        }
        let mut cfg =
            rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
                .with_safe_default_protocol_versions()?
                .with_root_certificates(roots)
                .with_no_client_auth();
        cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok(Self {
            tls: tokio_rustls::TlsConnector::from(Arc::new(cfg)),
        })
    }

    pub async fn request(
        &self,
        method: Method,
        url: &str,
        content_type: Option<&str>,
        accept: Option<&str>,
        body: Option<Vec<u8>>,
    ) -> Result<Response> {
        tokio::time::timeout(
            DEADLINE,
            self.request_inner(method, url, content_type, accept, body),
        )
        .await
        .map_err(|_| anyhow::anyhow!("the request timed out"))?
    }

    async fn request_inner(
        &self,
        method: Method,
        url: &str,
        content_type: Option<&str>,
        accept: Option<&str>,
        body: Option<Vec<u8>>,
    ) -> Result<Response> {
        let uri = check_url(url)?;
        let host = uri.host().context("no host")?.to_owned();
        let https = uri.scheme_str() == Some("https");
        let port = uri.port_u16().unwrap_or(if https { 443 } else { 80 });
        let tcp = TcpStream::connect((bare(&host), port))
            .await
            .with_context(|| format!("connecting to {host}:{port}"))?;
        let mut req = Request::builder()
            .method(method)
            .uri(uri.path_and_query().map_or("/", |p| p.as_str()))
            .header("host", uri.authority().map_or(host.as_str(), |a| a.as_str()))
            .header("user-agent", "bosun-lookout")
            .header("connection", "close");
        if let Some(c) = content_type {
            req = req.header("content-type", c);
        }
        if let Some(a) = accept {
            req = req.header("accept", a);
        }
        let req = req.body(Full::new(Bytes::from(body.unwrap_or_default())))?;
        if https {
            let name =
                ServerName::try_from(bare(&host).to_owned()).context("the host is not a valid TLS name")?;
            let stream = self.tls.connect(name, tcp).await.context("TLS handshake")?;
            send(TokioIo::new(stream), req).await
        } else {
            send(TokioIo::new(tcp), req).await
        }
    }
}

async fn send<I>(io: I, req: Request<Full<Bytes>>) -> Result<Response>
where
    I: hyper::rt::Read + hyper::rt::Write + Unpin + Send + 'static,
{
    let (mut sender, conn) = hyper::client::conn::http1::handshake(io).await?;
    let task = tokio::spawn(async move {
        let _ = conn.await;
    });
    let resp = sender.send_request(req).await?;
    let (parts, body) = resp.into_parts();
    let body = Limited::new(body, MAX_BODY)
        .collect()
        .await
        .map_err(|e| anyhow::anyhow!("reading the response: {e}"))?
        .to_bytes()
        .to_vec();
    task.abort();
    Ok(Response {
        status: parts.status.as_u16(),
        headers: parts.headers,
        body,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_https_or_loopback_http_is_allowed() {
        assert!(check_url("https://acme.example/dir").is_ok());
        assert!(check_url("http://127.0.0.1:14000/dir").is_ok());
        assert!(check_url("http://localhost/dir").is_ok());
        assert!(check_url("http://[::1]:8/dir").is_ok());
        for bad in [
            "http://acme.example/dir",
            "http://10.0.0.1/dir",
            "ftp://acme.example/",
            "https://user:pw@acme.example/",
            "/relative",
            "https://",
        ] {
            assert!(check_url(bad).is_err(), "{bad}");
        }
    }
}
