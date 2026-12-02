//! Servers that complete real handshakes with old protocols and weak ciphers, through the system OpenSSL
//! (feature `legacy-tls`), for the raw engine's legacy TLS stack. `Modern` is the safe twin: TLS 1.2 and 1.3 with
//! strong suites only, which both stacks can talk to. Every server answers any request with `200 ok`, and the body
//! names the protocol and cipher the connection negotiated.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};

use openssl::asn1::Asn1Time;
use openssl::bn::{BigNum, MsbOption};
use openssl::hash::MessageDigest;
use openssl::pkey::{PKey, Private};
use openssl::rsa::Rsa;
use openssl::ssl::{Ssl, SslContext, SslMethod, SslVersion};
use openssl::x509::{X509, X509NameBuilder};

/// What the server will speak.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LegacyKind {
    /// TLS 1.0 only (`AES128-SHA`): rustls refuses to talk to it.
    Tls10,
    /// TLS 1.1 only.
    Tls11,
    /// TLS 1.2 with the NULL cipher (`NULL-SHA256`: no encryption at all) as the only suite.
    NullCipher,
    /// SSLv3 only (`AES128-SHA`). Needs the vendored OpenSSL.
    #[cfg(feature = "legacy-tls-vendored")]
    Ssl3,
    /// TLS 1.0 with RC4 (`RC4-SHA`) as the only suite. Needs the vendored OpenSSL.
    #[cfg(feature = "legacy-tls-vendored")]
    Rc4,
    /// TLS 1.0 with 3DES (`DES-CBC3-SHA`) as the only suite. Needs the vendored OpenSSL.
    #[cfg(feature = "legacy-tls-vendored")]
    Des3,
    /// The safe twin: TLS 1.2 and 1.3, strong suites only.
    Modern,
}

fn cert() -> Result<(X509, PKey<Private>), openssl::error::ErrorStack> {
    let key = PKey::from_rsa(Rsa::generate(2048)?)?;
    let mut name = X509NameBuilder::new()?;
    name.append_entry_by_text("CN", "127.0.0.1")?;
    let name = name.build();
    let mut b = X509::builder()?;
    b.set_version(2)?;
    let mut serial = BigNum::new()?;
    serial.rand(64, MsbOption::MAYBE_ZERO, false)?;
    b.set_serial_number(serial.to_asn1_integer()?.as_ref())?;
    b.set_subject_name(&name)?;
    b.set_issuer_name(&name)?;
    b.set_pubkey(&key)?;
    b.set_not_before(Asn1Time::days_from_now(0)?.as_ref())?;
    b.set_not_after(Asn1Time::days_from_now(30)?.as_ref())?;
    b.sign(&key, MessageDigest::sha256())?;
    Ok((b.build(), key))
}

/// RC4 is in OpenSSL 3's legacy provider (built in statically by the vendored build); loading a provider by name
/// turns the implicit default one off, so both are loaded, once, for the process.
#[cfg(feature = "legacy-tls-vendored")]
fn load_providers() {
    use std::sync::OnceLock;
    static LOADED: OnceLock<Vec<openssl::provider::Provider>> = OnceLock::new();
    LOADED.get_or_init(|| {
        ["default", "legacy"]
            .into_iter()
            .filter_map(|n| openssl::provider::Provider::load(None, n).ok())
            .collect()
    });
}

fn context(kind: LegacyKind) -> Result<SslContext, openssl::error::ErrorStack> {
    #[cfg(feature = "legacy-tls-vendored")]
    load_providers();
    let (cert, key) = cert()?;
    let mut b = SslContext::builder(SslMethod::tls_server())?;
    b.set_certificate(&cert)?;
    #[cfg(feature = "legacy-tls-vendored")]
    b.clear_options(openssl::ssl::SslOptions::NO_SSLV3);
    b.set_private_key(&key)?;
    match kind {
        LegacyKind::Tls10 => {
            b.set_min_proto_version(Some(SslVersion::TLS1))?;
            b.set_max_proto_version(Some(SslVersion::TLS1))?;
            b.set_cipher_list("AES128-SHA:@SECLEVEL=0")?;
        }
        LegacyKind::Tls11 => {
            b.set_min_proto_version(Some(SslVersion::TLS1_1))?;
            b.set_max_proto_version(Some(SslVersion::TLS1_1))?;
            b.set_cipher_list("AES128-SHA:@SECLEVEL=0")?;
        }
        LegacyKind::NullCipher => {
            b.set_min_proto_version(Some(SslVersion::TLS1_2))?;
            b.set_max_proto_version(Some(SslVersion::TLS1_2))?;
            b.set_cipher_list("NULL-SHA256:@SECLEVEL=0")?;
        }
        #[cfg(feature = "legacy-tls-vendored")]
        LegacyKind::Ssl3 => {
            b.set_min_proto_version(Some(SslVersion::SSL3))?;
            b.set_max_proto_version(Some(SslVersion::SSL3))?;
            b.set_cipher_list("AES128-SHA:@SECLEVEL=0")?;
        }
        #[cfg(feature = "legacy-tls-vendored")]
        LegacyKind::Rc4 => {
            b.set_min_proto_version(Some(SslVersion::TLS1))?;
            b.set_max_proto_version(Some(SslVersion::TLS1))?;
            b.set_cipher_list("RC4-SHA:@SECLEVEL=0")?;
        }
        #[cfg(feature = "legacy-tls-vendored")]
        LegacyKind::Des3 => {
            b.set_min_proto_version(Some(SslVersion::TLS1))?;
            b.set_max_proto_version(Some(SslVersion::TLS1))?;
            b.set_cipher_list("DES-CBC3-SHA:@SECLEVEL=0")?;
        }
        LegacyKind::Modern => {
            b.set_min_proto_version(Some(SslVersion::TLS1_2))?;
            b.set_cipher_list("ECDHE-RSA-AES256-GCM-SHA384:ECDHE-RSA-AES128-GCM-SHA256")?;
        }
    }
    Ok(b.build())
}

/// Start a server of `kind` on a free loopback port. Each connection gets a thread of its own.
pub fn start_legacy_tls(kind: LegacyKind) -> std::io::Result<SocketAddr> {
    let ctx = context(kind).map_err(std::io::Error::other)?;
    let l = TcpListener::bind("127.0.0.1:0")?;
    let addr = l.local_addr()?;
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(s) = s else { return };
            let Ok(ssl) = Ssl::new(&ctx) else { continue };
            std::thread::spawn(move || {
                let Ok(mut t) = ssl.accept(s) else { return };
                let mut head = Vec::new();
                let mut buf = [0u8; 1024];
                // Read the head, then as much body as it announces.
                loop {
                    if let Some(at) = head.windows(4).position(|w| w == b"\r\n\r\n") {
                        let text = String::from_utf8_lossy(&head[..at]).to_ascii_lowercase();
                        let want = text
                            .lines()
                            .find_map(|l| l.strip_prefix("content-length:"))
                            .and_then(|v| v.trim().parse::<usize>().ok())
                            .unwrap_or(0);
                        if head.len() >= at + 4 + want {
                            break;
                        }
                    }
                    match t.read(&mut buf) {
                        Ok(0) | Err(_) => return,
                        Ok(n) => head.extend_from_slice(&buf[..n]),
                    }
                }
                let ssl = t.ssl();
                let body = format!(
                    "ok {} {}",
                    ssl.version_str(),
                    ssl.current_cipher().map(|c| c.name()).unwrap_or("")
                );
                let _ = t.write_all(
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    )
                    .as_bytes(),
                );
                let _ = t.shutdown();
            });
        }
    });
    Ok(addr)
}
