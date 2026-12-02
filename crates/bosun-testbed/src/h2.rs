//! The testbed over TLS, speaking HTTP/2 to a client that asks for it (ALPN `h2`) and HTTP/1.1 to one that does not.
//! The certificate is self-signed for `127.0.0.1`, so a scan of it turns certificate checking off.
//!
//! The HTTP/2 side is as small as it can be and still answer a client that sends requests together on one
//! connection: it acknowledges settings and pings, reads every request stream, and answers each as its own task,
//! so a slow answer does not hold up the others. It reads only the header encoding the scanner's own client writes
//! (literals without indexing). Everything it serves is what [`crate::start`] serves.

use std::sync::{Arc, Mutex};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use crate::{Rq, State, Testbed, route};

const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
const DATA: u8 = 0;
const HEADERS: u8 = 1;
const SETTINGS: u8 = 4;
const PING: u8 = 6;
const CONTINUATION: u8 = 9;
const END_STREAM: u8 = 1;
const END_HEADERS: u8 = 4;
const PADDED: u8 = 8;
const PRIORITY: u8 = 0x20;

struct Frame {
    ty: u8,
    flags: u8,
    stream: u32,
    payload: Vec<u8>,
}

fn frame(ty: u8, flags: u8, stream: u32, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(9 + payload.len());
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes()[1..]);
    out.push(ty);
    out.push(flags);
    out.extend_from_slice(&(stream & 0x7fff_ffff).to_be_bytes());
    out.extend_from_slice(payload);
    out
}

fn take(buf: &mut Vec<u8>) -> Option<Frame> {
    if buf.len() < 9 {
        return None;
    }
    let len = u32::from_be_bytes([0, buf[0], buf[1], buf[2]]) as usize;
    if buf.len() < 9 + len {
        return None;
    }
    let f = Frame {
        ty: buf[3],
        flags: buf[4],
        stream: u32::from_be_bytes([buf[5], buf[6], buf[7], buf[8]]) & 0x7fff_ffff,
        payload: buf[9..9 + len].to_vec(),
    };
    buf.drain(..9 + len);
    Some(f)
}

fn int(b: &[u8], prefix: u8) -> Option<(usize, usize)> {
    let max = (1usize << prefix) - 1;
    let mut v = usize::from(*b.first()?) & max;
    if v < max {
        return Some((v, 1));
    }
    let mut shift = 0;
    for (i, x) in b.iter().enumerate().skip(1) {
        v += usize::from(x & 0x7f) << shift;
        shift += 7;
        if x & 0x80 == 0 {
            return Some((v, i + 1));
        }
        if shift > 28 {
            return None;
        }
    }
    None
}

/// A header block of literals without indexing and without Huffman coding, as the scanner's client writes it.
fn decode(mut b: &[u8]) -> Option<Vec<(String, String)>> {
    let mut out = Vec::new();
    while !b.is_empty() {
        // Only "literal without indexing, new name" (0x00) and "never indexed" (0x10).
        if b[0] != 0x00 && b[0] != 0x10 {
            return None;
        }
        b = &b[1..];
        let mut parts = Vec::new();
        for _ in 0..2 {
            if b.first()? & 0x80 != 0 {
                return None;
            }
            let (n, used) = int(b, 7)?;
            parts.push(String::from_utf8_lossy(b.get(used..used + n)?).into_owned());
            b = &b[used + n..];
        }
        let v = parts.pop()?;
        out.push((parts.pop()?, v));
    }
    Some(out)
}

/// What a front end that downgrades HTTP/2 to HTTP/1.1 lets through to a back end that reads the framing headers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Downgrade {
    /// Nothing: requests are answered as they are (HTTP/2 framing only).
    None,
    /// `transfer-encoding: chunked` is passed to the back end, which reads the body as chunks: a body that is not
    /// a whole chunked message is waited for. A bad chunk size is a `400`.
    Te,
    /// A `content-length` is passed to the back end, which waits for that many bytes.
    Cl,
}

enum Verdict {
    Answer,
    Hang,
    Bad,
}

fn verdict(mode: Downgrade, headers: &[(String, String)], body: &[u8]) -> Verdict {
    let get = |n: &str| headers.iter().find(|(k, _)| k == n).map(|(_, v)| v.as_str());
    match mode {
        Downgrade::Te if get("transfer-encoding").is_some_and(|v| v.eq_ignore_ascii_case("chunked")) => {
            match crate::smuggle::chunked_end(body) {
                Ok(Some(_)) => Verdict::Answer,
                Ok(None) => Verdict::Hang,
                Err(()) => Verdict::Bad,
            }
        }
        Downgrade::Cl => match get("content-length").and_then(|v| v.parse::<usize>().ok()) {
            Some(n) if body.len() < n => Verdict::Hang,
            _ => Verdict::Answer,
        },
        _ => Verdict::Answer,
    }
}

/// Start the secure testbed on a free loopback port.
pub async fn start_secure() -> std::io::Result<Testbed> {
    start_secure_with(Downgrade::None).await
}

/// [`start_secure`], with the HTTP/2 side behaving like a front end that downgrades requests to a back end of the
/// given kind. HTTP/1.1 requests are not affected.
pub async fn start_secure_with(mode: Downgrade) -> std::io::Result<Testbed> {
    let l = TcpListener::bind("127.0.0.1:0").await?;
    let addr = l.local_addr()?;
    let mut cfg = crate::extra::server_config(crate::extra::TlsKind::SelfSigned)?;
    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(cfg));
    let hits: Arc<Mutex<Vec<String>>> = Arc::default();
    let log = hits.clone();
    let state = Arc::new(State::default());
    tokio::spawn(async move {
        loop {
            let Ok((s, _)) = l.accept().await else { return };
            let (a, log, st) = (acceptor.clone(), log.clone(), state.clone());
            tokio::spawn(async move {
                let Ok(t) = a.accept(s).await else { return };
                if t.get_ref().1.alpn_protocol() == Some(b"h2") {
                    serve(t, log, st, mode).await;
                } else {
                    crate::conn(t, log, None, st).await;
                }
            });
        }
    });
    Ok(Testbed::from_parts(addr, hits))
}

#[derive(Default)]
struct Stream {
    block: Vec<u8>,
    headers: Option<Vec<(String, String)>>,
    body: Vec<u8>,
    ended: bool,
    answered: bool,
}

async fn serve<S>(io: S, log: Arc<Mutex<Vec<String>>>, st: Arc<State>, mode: Downgrade)
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let (mut rd, wr) = tokio::io::split(io);
    let wr = Arc::new(tokio::sync::Mutex::new(wr));
    let mut buf = Vec::new();
    let mut chunk = [0u8; 16 * 1024];
    let mut streams: std::collections::HashMap<u32, Stream> = std::collections::HashMap::new();
    let mut preface = false;
    let _ = wr.lock().await.write_all(&frame(SETTINGS, 0, 0, &[])).await;
    loop {
        let n = rd.read(&mut chunk).await.unwrap_or(0);
        if n == 0 {
            return;
        }
        buf.extend_from_slice(&chunk[..n]);
        if !preface {
            if buf.len() < PREFACE.len() {
                continue;
            }
            if &buf[..PREFACE.len()] != PREFACE {
                return;
            }
            buf.drain(..PREFACE.len());
            preface = true;
        }
        while let Some(f) = take(&mut buf) {
            match f.ty {
                SETTINGS if f.flags & 1 == 0 => {
                    let _ = wr.lock().await.write_all(&frame(SETTINGS, 1, 0, &[])).await;
                }
                PING if f.flags & 1 == 0 => {
                    let _ = wr.lock().await.write_all(&frame(PING, 1, 0, &f.payload)).await;
                }
                HEADERS | CONTINUATION => {
                    let s = streams.entry(f.stream).or_default();
                    let mut p = f.payload.as_slice();
                    if f.ty == HEADERS {
                        if f.flags & PADDED != 0 {
                            let pad = usize::from(p.first().copied().unwrap_or(0));
                            p = p.get(1..p.len().saturating_sub(pad)).unwrap_or(&[]);
                        }
                        if f.flags & PRIORITY != 0 {
                            p = p.get(5..).unwrap_or(&[]);
                        }
                        if f.flags & END_STREAM != 0 {
                            s.ended = true;
                        }
                    }
                    s.block.extend_from_slice(p);
                    if f.flags & END_HEADERS != 0 {
                        s.headers = decode(&s.block);
                    }
                }
                DATA => {
                    let s = streams.entry(f.stream).or_default();
                    let mut p = f.payload.as_slice();
                    if f.flags & PADDED != 0 {
                        let pad = usize::from(p.first().copied().unwrap_or(0));
                        p = p.get(1..p.len().saturating_sub(pad)).unwrap_or(&[]);
                    }
                    s.body.extend_from_slice(p);
                    if f.flags & END_STREAM != 0 {
                        s.ended = true;
                    }
                }
                _ => {}
            }
            if let Some(s) = streams.get_mut(&f.stream)
                && s.ended
                && !s.answered
                && let Some(h) = s.headers.take()
            {
                s.answered = true;
                let body = std::mem::take(&mut s.body);
                match verdict(mode, &h, &body) {
                    // The back end is waiting for bytes that will not come: the stream is never answered.
                    Verdict::Hang => {}
                    v => {
                        let bad = matches!(v, Verdict::Bad);
                        tokio::spawn(answer(
                            wr.clone(),
                            f.stream,
                            h,
                            body,
                            log.clone(),
                            st.clone(),
                            bad,
                        ));
                    }
                }
            }
        }
    }
}

async fn answer<W: tokio::io::AsyncWrite + Unpin>(
    wr: Arc<tokio::sync::Mutex<W>>,
    stream: u32,
    h: Vec<(String, String)>,
    body: Vec<u8>,
    log: Arc<Mutex<Vec<String>>>,
    st: Arc<State>,
    bad: bool,
) {
    let get = |n: &str| {
        h.iter()
            .find(|(k, _)| k == n)
            .map(|(_, v)| v.clone())
            .unwrap_or_default()
    };
    let (method, target) = (get(":method"), get(":path"));
    let headers: Vec<(String, String)> = h.iter().filter(|(k, _)| !k.starts_with(':')).cloned().collect();
    log.lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .push(format!("{method} {target}"));
    let text = String::from_utf8_lossy(&body).into_owned();
    let rq = Rq {
        method: &method,
        target: &target,
        headers: &headers,
        body: &text,
    };
    let r = if bad {
        crate::Reply::new(400, "text/plain", "bad chunk")
    } else {
        route(&rq, &st, None)
    };
    if !r.delay.is_zero() {
        tokio::time::sleep(r.delay).await;
    }
    let mut block = Vec::new();
    let mut add = |n: &str, v: &str| {
        block.push(0x00);
        for s in [n, v] {
            // Lengths here are far below 127.
            block.push(s.len().min(126) as u8);
            block.extend_from_slice(&s.as_bytes()[..s.len().min(126)]);
        }
    };
    add(":status", &r.status.to_string());
    add("content-type", r.ct);
    for line in &r.headers {
        if let Some((k, v)) = line.split_once(':') {
            add(&k.to_ascii_lowercase(), v.trim());
        }
    }
    let mut w = wr.lock().await;
    let _ = w.write_all(&frame(HEADERS, END_HEADERS, stream, &block)).await;
    for c in r.body.as_bytes().chunks(16 * 1024) {
        let _ = w.write_all(&frame(DATA, 0, stream, c)).await;
    }
    let _ = w.write_all(&frame(DATA, END_STREAM, stream, &[])).await;
    let _ = w.flush().await;
}
