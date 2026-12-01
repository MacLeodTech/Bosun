//! What a CDP session sends and receives text over.

use std::future::Future;

use crate::engine::BrowserError;

/// A bidirectional stream of text messages (CDP is JSON text).
pub trait Transport: Send {
    fn send(&mut self, text: String) -> impl Future<Output = Result<(), BrowserError>> + Send;
    /// The next message, or `None` once the peer has closed.
    fn recv(&mut self) -> impl Future<Output = Result<Option<String>, BrowserError>> + Send;
}

/// Opens transports to a browser's DevTools endpoint.
pub trait Connector: Send + Sync + 'static {
    type Transport: Transport + 'static;
    fn connect(&self, url: &str) -> impl Future<Output = Result<Self::Transport, BrowserError>> + Send;
}

/// Is this DevTools URL a `ws://` one to this machine? The browser's debugging port gives full control of it,
/// so it is never reached over the network.
pub fn is_loopback_ws(url: &str) -> bool {
    let Some(rest) = url.strip_prefix("ws://") else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.contains('@') {
        return false;
    }
    let host = if let Some(v6) = authority.strip_prefix('[') {
        v6.split(']').next().unwrap_or("")
    } else {
        authority.rsplit_once(':').map_or(authority, |(h, _)| h)
    };
    host.eq_ignore_ascii_case("localhost") || matches!(host, "127.0.0.1" | "::1")
}

/// CDP over a WebSocket. Refuses anything but loopback and caps the message size.
#[derive(Debug, Default, Clone, Copy)]
pub struct WsConnector;

pub struct WsTransport {
    inner: tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>,
}

impl Connector for WsConnector {
    type Transport = WsTransport;
    async fn connect(&self, url: &str) -> Result<WsTransport, BrowserError> {
        if !is_loopback_ws(url) {
            return Err(BrowserError::Transport(format!(
                "refusing DevTools endpoint {url}: only ws:// to localhost is allowed"
            )));
        }
        let cfg = tokio_tungstenite::tungstenite::protocol::WebSocketConfig::default()
            .max_message_size(Some(crate::cdp::MAX_MESSAGE))
            .max_frame_size(Some(crate::cdp::MAX_MESSAGE));
        let (inner, _) = tokio_tungstenite::connect_async_with_config(url, Some(cfg), false)
            .await
            .map_err(|e| BrowserError::Transport(e.to_string()))?;
        Ok(WsTransport { inner })
    }
}

impl Transport for WsTransport {
    async fn send(&mut self, text: String) -> Result<(), BrowserError> {
        use futures_util::SinkExt;
        use tokio_tungstenite::tungstenite::Message;
        self.inner
            .send(Message::text(text))
            .await
            .map_err(|e| BrowserError::Transport(e.to_string()))
    }

    async fn recv(&mut self) -> Result<Option<String>, BrowserError> {
        use futures_util::StreamExt;
        use tokio_tungstenite::tungstenite::Message;
        loop {
            match self.inner.next().await {
                None | Some(Ok(Message::Close(_))) => return Ok(None),
                Some(Ok(Message::Text(t))) => return Ok(Some(t.as_str().to_string())),
                Some(Ok(_)) => {}
                Some(Err(e)) => return Err(BrowserError::Transport(e.to_string())),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_loopback_ws() {
        for ok in [
            "ws://127.0.0.1:9222/devtools/browser/x",
            "ws://localhost/x",
            "ws://[::1]:1/x",
        ] {
            assert!(is_loopback_ws(ok), "{ok}");
        }
        for no in [
            "wss://127.0.0.1/x",
            "ws://example.com/x",
            "ws://127.0.0.1@evil.test/x",
            "ws://localhost.evil.test/x",
            "http://127.0.0.1/x",
            "ws://10.0.0.1:9222/",
            "",
        ] {
            assert!(!is_loopback_ws(no), "{no}");
        }
    }

    #[tokio::test]
    async fn ws_roundtrip_and_refusal() {
        use futures_util::{SinkExt, StreamExt};
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (s, _) = l.accept().await.unwrap();
            let mut ws = tokio_tungstenite::accept_async(s).await.unwrap();
            while let Some(Ok(m)) = ws.next().await {
                if m.is_text() {
                    ws.send(m).await.unwrap();
                }
            }
        });
        let mut t = WsConnector
            .connect(&format!("ws://127.0.0.1:{port}/x"))
            .await
            .unwrap();
        t.send("{\"id\":1}".into()).await.unwrap();
        assert_eq!(t.recv().await.unwrap().as_deref(), Some("{\"id\":1}"));
        assert!(WsConnector.connect("ws://example.com:9222/x").await.is_err());
    }
}
