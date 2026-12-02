//! Servers that read the body of a request in different ways, for the request smuggling check. Each stands for a
//! front end and back end in a row (or a single server) and is told which way they disagree.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// How the server decides where a request body ends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Framing {
    /// The front end uses `Content-Length` and the back end `Transfer-Encoding`.
    ClTe,
    /// The front end uses `Transfer-Encoding` and the back end `Content-Length`.
    TeCl,
    /// One reading, as the RFC says: `Transfer-Encoding` wins and a bad chunk is a `400`.
    Strict,
}

/// Start one on a free port. Every request line it reads is in `hits`.
pub async fn start_framing(mode: Framing) -> std::io::Result<crate::Testbed> {
    let l = TcpListener::bind("127.0.0.1:0").await?;
    let addr = l.local_addr()?;
    let hits: Arc<Mutex<Vec<String>>> = Arc::default();
    let log = hits.clone();
    tokio::spawn(async move {
        loop {
            let Ok((s, _)) = l.accept().await else { return };
            tokio::spawn(serve(s, mode, log.clone()));
        }
    });
    Ok(crate::Testbed::from_parts(addr, hits))
}

fn find(h: &[u8], n: &[u8]) -> Option<usize> {
    h.windows(n.len()).position(|w| w == n)
}

fn header<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    head.lines().skip(1).find_map(|l| {
        let (k, v) = l.split_once(':')?;
        k.trim().eq_ignore_ascii_case(name).then_some(v.trim())
    })
}

/// Where the chunked body in `b` ends: the offset after the last chunk, `None` if it is incomplete, `Err` if a
/// chunk size is not hex.
pub(crate) fn chunked_end(b: &[u8]) -> Result<Option<usize>, ()> {
    let mut at = 0;
    loop {
        let Some(nl) = find(&b[at..], b"\r\n") else {
            return Ok(None);
        };
        let size = std::str::from_utf8(&b[at..at + nl]).map_err(|_| ())?;
        let size = usize::from_str_radix(size.split(';').next().unwrap_or("").trim(), 16).map_err(|_| ())?;
        at += nl + 2;
        if size == 0 {
            return Ok(find(&b[at..], b"\r\n").map(|e| at + e + 2));
        }
        if b.len() < at + size + 2 {
            return Ok(None);
        }
        at += size + 2;
    }
}

async fn reply(s: &mut TcpStream, status: &str) {
    let body = "ok";
    let _ = s
        .write_all(
            format!(
                "HTTP/1.1 {status}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
            .as_bytes(),
        )
        .await;
}

async fn serve(mut s: TcpStream, mode: Framing, hits: Arc<Mutex<Vec<String>>>) {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 2048];
    let head_end = loop {
        if let Some(i) = find(&buf, b"\r\n\r\n") {
            break i + 4;
        }
        match s.read(&mut tmp).await {
            Ok(n) if n > 0 => buf.extend_from_slice(&tmp[..n]),
            _ => return,
        }
    };
    let head = String::from_utf8_lossy(&buf[..head_end]).into_owned();
    hits.lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .push(head.lines().next().unwrap_or("").replacen(" HTTP/1.1", "", 1));
    let cl: Option<usize> = header(&head, "content-length").and_then(|v| v.parse().ok());
    let te = header(&head, "transfer-encoding").is_some_and(|v| v.eq_ignore_ascii_case("chunked"));
    // Read until the framing this server uses says the body is complete; a body that never completes is a wait
    // for more bytes, which is what the check looks for.
    loop {
        match complete(mode, te, cl, &buf[head_end..]) {
            Ok(true) => return reply(&mut s, "200 OK").await,
            Ok(false) => {}
            Err(()) => return reply(&mut s, "400 Bad Request").await,
        }
        match s.read(&mut tmp).await {
            Ok(n) if n > 0 => buf.extend_from_slice(&tmp[..n]),
            _ => return,
        }
    }
}

/// Whether the server has the whole body in `body`, by the way it reads it.
fn complete(mode: Framing, te: bool, cl: Option<usize>, body: &[u8]) -> Result<bool, ()> {
    match (mode, te, cl) {
        (Framing::ClTe, true, Some(n)) => {
            // The front end counts `n` bytes and passes them on; the back end reads chunks from them.
            if body.len() < n {
                return Ok(false);
            }
            chunked_end(&body[..n]).map(|e| e.is_some())
        }
        (Framing::TeCl, true, Some(n)) => {
            // The front end reads the chunks and passes them on; the back end wants `n` bytes of them.
            Ok(chunked_end(body)?.is_some_and(|end| end >= n))
        }
        (_, true, _) => Ok(chunked_end(body)?.is_some()),
        (_, false, Some(n)) => Ok(body.len() >= n),
        _ => Ok(true),
    }
}

/// The address of a server, for tests that need only that.
pub async fn framing_addr(mode: Framing) -> std::io::Result<SocketAddr> {
    Ok(start_framing(mode).await?.addr)
}
