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
    /// A strict front end in front of a lenient back end: a plain `Transfer-Encoding: chunked` is read as
    /// [`Framing::Strict`], while an obfuscated one (`xchunked`, a space before the colon, a tab, a second
    /// header) is missed by the front end (which frames by `Content-Length`) and read by the back end.
    ClTeObfuscated,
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

async fn reply(s: &mut TcpStream, status: &str, keep: bool) {
    let body = "ok";
    let _ = s
        .write_all(
            format!(
                "HTTP/1.1 {status}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n{}\r\n{body}",
                body.len(),
                if keep { "" } else { "Connection: close\r\n" }
            )
            .as_bytes(),
        )
        .await;
}

async fn serve(mut s: TcpStream, mode: Framing, hits: Arc<Mutex<Vec<String>>>) {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 2048];
    // One request at a time. A request that does not ask for the connection to be closed, on a server that reads
    // `Transfer-Encoding` behind a front end that reads `Content-Length`, leaves what the front end passed and the
    // back end did not read at the front of the next request: the smuggled request of the confirming probe.
    loop {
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
        let line = head.lines().next().unwrap_or("").replacen(" HTTP/1.1", "", 1);
        hits.lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(line.clone());
        let route = line.split(' ').nth(1).unwrap_or("");
        let cl: Option<usize> = header(&head, "content-length").and_then(|v| v.parse().ok());
        let mut te = header(&head, "transfer-encoding").is_some_and(|v| v.eq_ignore_ascii_case("chunked"));
        let close = header(&head, "connection").is_some_and(|v| v.eq_ignore_ascii_case("close"));
        let mut mode = mode;
        if mode == Framing::ClTeObfuscated {
            let te_lines: Vec<&str> = head
                .lines()
                .skip(1)
                .filter(|l| {
                    l.split_once(':')
                        .is_some_and(|(k, _)| k.trim().eq_ignore_ascii_case("transfer-encoding"))
                })
                .collect();
            let exact = te_lines.len() == 1 && te_lines[0].eq_ignore_ascii_case("Transfer-Encoding: chunked");
            let lenient = te_lines
                .iter()
                .any(|l| l.to_ascii_lowercase().contains("chunked"));
            te = exact || lenient;
            mode = if exact { Framing::Strict } else { Framing::ClTe };
        }
        // Read until the framing this server uses says the body is complete; a body that never completes is a wait
        // for more bytes, which is what the check looks for.
        loop {
            match complete(mode, te, cl, &buf[head_end..]) {
                Ok(true) => break,
                Ok(false) => {}
                Err(()) => return reply(&mut s, "400 Bad Request", false).await,
            }
            match s.read(&mut tmp).await {
                Ok(n) if n > 0 => buf.extend_from_slice(&tmp[..n]),
                _ => return,
            }
        }
        let body = &buf[head_end..];
        // What follows this request on the connection. Only the front end that frames by length (`ClTe`) hands the
        // back end more than it reads.
        let rest: Option<Vec<u8>> = match (mode, te, cl) {
            (Framing::ClTe, true, Some(n)) => {
                let end = chunked_end(&body[..n]).ok().flatten().unwrap_or(n);
                let mut r = body[end..n].to_vec();
                r.extend_from_slice(&body[n..]);
                Some(r)
            }
            _ => None,
        };
        let keep = !close && rest.is_some();
        let status = if route.starts_with("/bosun-smuggle-") {
            "404 Not Found"
        } else {
            "200 OK"
        };
        reply(&mut s, status, keep).await;
        match rest {
            Some(r) if keep => buf = r,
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

/// A keep-alive server for the client-side desync check. `/` and `/app` answer `200`, anything else `404`.
/// `vulnerable` answers a `POST` without reading its body, so the body is read as the next request on the
/// connection; the safe twin reads `Content-Length` bytes first.
pub async fn start_desync(vulnerable: bool) -> std::io::Result<crate::Testbed> {
    let l = TcpListener::bind("127.0.0.1:0").await?;
    let addr = l.local_addr()?;
    let hits: Arc<Mutex<Vec<String>>> = Arc::default();
    let log = hits.clone();
    tokio::spawn(async move {
        loop {
            let Ok((s, _)) = l.accept().await else { return };
            tokio::spawn(serve_keep_alive(s, vulnerable, log.clone()));
        }
    });
    Ok(crate::Testbed::from_parts(addr, hits))
}

async fn serve_keep_alive(mut s: TcpStream, vulnerable: bool, hits: Arc<Mutex<Vec<String>>>) {
    let mut buf: Vec<u8> = Vec::new();
    let mut tmp = [0u8; 2048];
    loop {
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
        buf.drain(..head_end);
        let line = head.lines().next().unwrap_or("").replacen(" HTTP/1.1", "", 1);
        hits.lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(line.clone());
        let mut parts = line.split(' ');
        let (method, path) = (parts.next().unwrap_or(""), parts.next().unwrap_or(""));
        if method == "POST" && !vulnerable {
            let n: usize = header(&head, "content-length")
                .and_then(|v| v.parse().ok())
                .unwrap_or(0);
            while buf.len() < n {
                match s.read(&mut tmp).await {
                    Ok(k) if k > 0 => buf.extend_from_slice(&tmp[..k]),
                    _ => return,
                }
            }
            buf.drain(..n);
        }
        let route = path.split('?').next().unwrap_or("");
        let (status, body) = if method == "POST" || route == "/" || route == "/app" {
            ("200 OK", "home")
        } else {
            ("404 Not Found", "missing")
        };
        let out = format!(
            "HTTP/1.1 {status}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        if s.write_all(out.as_bytes()).await.is_err() {
            return;
        }
    }
}

#[cfg(test)]
mod desync_tests {
    use super::*;

    /// What a browser would see: a `POST` whose body is a cut-off request, then a `GET /app` on the same
    /// connection. The statuses of the two answers, in order.
    async fn statuses(vulnerable: bool) -> Vec<String> {
        let bed = start_desync(vulnerable).await.unwrap();
        let mut s = TcpStream::connect(bed.addr).await.unwrap();
        let body = "GET /nope HTTP/1.1\r\nX-Bosun: ";
        let post = format!(
            "POST /app HTTP/1.1\r\nHost: x\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        s.write_all(post.as_bytes()).await.unwrap();
        s.write_all(b"GET /app HTTP/1.1\r\nHost: x\r\n\r\n")
            .await
            .unwrap();
        let mut got = Vec::new();
        let mut tmp = [0u8; 4096];
        while got.windows(4).filter(|w| *w == b"HTTP").count() < 2 {
            let n = tokio::time::timeout(std::time::Duration::from_secs(3), s.read(&mut tmp))
                .await
                .unwrap()
                .unwrap();
            assert!(n > 0, "closed early: {}", String::from_utf8_lossy(&got));
            got.extend_from_slice(&tmp[..n]);
        }
        String::from_utf8_lossy(&got)
            .split("HTTP/1.1 ")
            .skip(1)
            .map(|r| r.chars().take(3).collect())
            .collect()
    }

    #[tokio::test]
    async fn the_vulnerable_server_answers_the_smuggled_request_to_the_next_one() {
        assert_eq!(statuses(true).await, ["200", "404"]);
    }

    #[tokio::test]
    async fn the_safe_twin_reads_the_body_first() {
        assert_eq!(statuses(false).await, ["200", "200"]);
    }
}
