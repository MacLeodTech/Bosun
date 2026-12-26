//! A blind server-side request forgery for the out-of-band checks (WP-59): `GET /fetch?url=` fetches the URL it is
//! given in the background and answers the same page whatever happens, so only the callback proves it. `/fetch-safe`
//! takes the same parameter and never fetches.
//!
//! The other blind targets reach their callback the same way: `GET /blind-cmd?addr=` runs `curl` or `nslookup` on
//! what it is given, `GET /blind-sql?id=` runs a query that can call out (`xp_dirtree`, `UTL_HTTP.REQUEST`),
//! `POST /blind-xml` resolves an external entity, and `POST /blind-note` stores a note that a reviewer's browser
//! renders later (it loads the `src` of a script). Each has a `-safe` twin that does nothing. All of them answer the
//! same page whatever happens.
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

/// Hand a message with these headers to the mail server at `to`, addressed to everyone named in them. Errors are
/// ignored: nobody sees them.
pub(crate) async fn send_mail(headers: String, to: SocketAddr) {
    let rcpts: Vec<&str> = headers
        .lines()
        .filter_map(|l| l.split_once(": "))
        .filter(|(h, _)| ["To", "Cc", "Bcc"].contains(h))
        .map(|(_, a)| a.trim())
        .filter(|a| a.contains('@') && !a.contains(['<', '>', ' ']))
        .collect();
    if rcpts.is_empty() {
        return;
    }
    let mut talk = vec![
        "EHLO testbed".to_string(),
        "MAIL FROM:<shop@testbed.example>".to_string(),
    ];
    talk.extend(rcpts.iter().map(|r| format!("RCPT TO:<{r}>")));
    talk.extend([
        "DATA".to_string(),
        "Subject: hello\r\n\r\nHello\r\n.".to_string(),
        "QUIT".to_string(),
    ]);
    let work = async {
        let mut s = tokio::net::TcpStream::connect(to).await.ok()?;
        let mut buf = [0u8; 512];
        let _ = s.read(&mut buf).await.ok()?;
        for line in talk {
            s.write_all(format!("{line}\r\n").as_bytes()).await.ok()?;
            let _ = s.read(&mut buf).await.ok()?;
        }
        Some(())
    };
    let _ = tokio::time::timeout(Duration::from_secs(5), work).await;
}

/// The host names that follow `needle` in `text` (letters, digits, dots and dashes).
pub(crate) fn hosts_after(text: &str, needles: &[&str]) -> Vec<String> {
    let mut out = Vec::new();
    for n in needles {
        let mut rest = text;
        while let Some(i) = rest.find(n) {
            rest = &rest[i + n.len()..];
            let h: String = rest
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '.' || *c == '-')
                .collect();
            if !h.is_empty() {
                out.push(h);
            }
        }
    }
    out
}

/// What each blind target calls out to, found in the text it was given.
pub(crate) fn callbacks(kind: Kind, text: &str) -> Vec<String> {
    let needles: &[&str] = match kind {
        Kind::Command => &["curl http://", "nslookup "],
        Kind::Sql => &["xp_dirtree '//", "REQUEST('http://", "load_file('\\\\"],
        Kind::Xml => &[
            "<!ENTITY xxe SYSTEM \"http://",
            "<!ENTITY % bsnp SYSTEM \"http://",
        ],
        Kind::XmlInclude => {
            &["<xi:include xmlns:xi=\"http://www.w3.org/2001/XInclude\" parse=\"text\" href=\"http://"]
        }
        Kind::XmlDtd => &["<!DOCTYPE bsn SYSTEM \"http://"],
        Kind::Note => &["src=//", "src=\"http://"],
    };
    hosts_after(text, needles)
        .into_iter()
        .map(|h| format!("http://{h}/"))
        .collect()
}

#[derive(Clone, Copy)]
pub(crate) enum Kind {
    Command,
    Sql,
    Xml,
    XmlInclude,
    XmlDtd,
    Note,
}
