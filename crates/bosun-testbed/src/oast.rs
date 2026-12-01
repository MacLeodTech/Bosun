//! A blind server-side request forgery for the out-of-band checks (WP-59): `GET /fetch?url=` fetches the URL it is
//! given in the background and answers the same page whatever happens, so only the callback proves it. `/fetch-safe`
//! takes the same parameter and never fetches.
//!
//! The testbed has no DNS, so a fetch connects to the address given to [`super::start_with_fetch`] whatever the host
//! name is (the `Host` header carries the name, as a real fetch would).

use std::net::SocketAddr;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// Fetch `url` (only `http://`) with every name resolving to `to`. Errors are ignored: nobody sees them.
pub(crate) async fn fetch(url: String, to: SocketAddr) {
    let Some(rest) = url.strip_prefix("http://") else {
        return;
    };
    let (authority, path) = rest.split_once('/').map_or((rest, ""), |(a, p)| (a, p));
    let host = authority.rsplit_once(':').map_or(authority, |(h, _)| h);
    if host.is_empty() || host.bytes().any(|b| b <= b' ') {
        return;
    }
    let work = async {
        let mut s = tokio::net::TcpStream::connect(to).await.ok()?;
        let req = format!(
            "GET /{path} HTTP/1.1\r\nHost: {authority}\r\nUser-Agent: testbed-fetch\r\nConnection: close\r\n\r\n"
        );
        s.write_all(req.as_bytes()).await.ok()?;
        let mut sink = Vec::new();
        let _ = (&mut s).take(4096).read_to_end(&mut sink).await;
        Some(())
    };
    let _ = tokio::time::timeout(Duration::from_secs(5), work).await;
}
