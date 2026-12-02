//! Client TLS through the system OpenSSL, for targets too old for rustls (SSLv3, TLS 1.0 and 1.1, RC4, 3DES,
//! export and NULL suites, no extended master secret, unsafe renegotiation).
//!
//! This is opt-in twice: the crate feature `legacy-tls` has to be built in, and the send has to ask for it
//! ([`crate::SendOptions::legacy_tls`] or the connector's `legacy_tls_hosts`). It is for the engine's upstream
//! connections only, always HTTP/1.1, and the connection is still made by the engine to the gate's pinned address
//! after `Gate::check`; this module only wraps a stream it is given. Without the feature the same entry point
//! exists and says so.

#[cfg(not(feature = "legacy-tls"))]
use crate::{Io, TlsInfo};

/// Complete a client handshake on `tcp` with OpenSSL, with every old protocol and cipher the library still has.
#[cfg(not(feature = "legacy-tls"))]
pub(crate) async fn connect(
    _tcp: tokio::net::TcpStream,
    _server_name: &str,
    _verify: bool,
) -> Result<(Box<dyn Io>, TlsInfo), String> {
    Err("legacy TLS was asked for, but this build has no `legacy-tls` feature (rebuild with --features legacy-tls)"
        .into())
}

#[cfg(feature = "legacy-tls")]
pub(crate) use imp::connect;

#[cfg(feature = "legacy-tls")]
mod imp {
    use std::collections::VecDeque;
    use std::io::{self, Read, Write};
    use std::pin::Pin;
    use std::task::{Context, Poll, ready};

    use openssl::ssl::{ErrorCode, Ssl, SslConnector, SslMethod, SslOptions, SslStream, SslVerifyMode};
    use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
    use tokio::net::TcpStream;

    use crate::{Io, TlsInfo};

    /// The two byte queues OpenSSL reads and writes; the async side moves them to and from the socket.
    #[derive(Default)]
    struct Mem {
        input: VecDeque<u8>,
        output: Vec<u8>,
        eof: bool,
    }

    impl Read for Mem {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if self.input.is_empty() {
                return if self.eof {
                    Ok(0)
                } else {
                    Err(io::ErrorKind::WouldBlock.into())
                };
            }
            let n = buf.len().min(self.input.len());
            for (slot, b) in buf.iter_mut().zip(self.input.drain(..n)) {
                *slot = b;
            }
            Ok(n)
        }
    }

    impl Write for Mem {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.output.extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    struct Legacy {
        ssl: SslStream<Mem>,
        tcp: TcpStream,
    }

    fn other(e: impl std::fmt::Display) -> io::Error {
        io::Error::other(e.to_string())
    }

    impl Legacy {
        /// Write what OpenSSL has produced to the socket.
        fn pump_out(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            while !self.ssl.get_ref().output.is_empty() {
                let n = ready!(Pin::new(&mut self.tcp).poll_write(cx, &self.ssl.get_ref().output))?;
                if n == 0 {
                    return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
                }
                self.ssl.get_mut().output.drain(..n);
            }
            Poll::Ready(Ok(()))
        }

        /// Read some bytes from the socket for OpenSSL (end of stream is noted, not an error).
        fn pump_in(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            let mut raw = [0u8; 16 * 1024];
            let mut buf = ReadBuf::new(&mut raw);
            ready!(Pin::new(&mut self.tcp).poll_read(cx, &mut buf))?;
            let got = buf.filled();
            let mem = self.ssl.get_mut();
            if got.is_empty() {
                mem.eof = true;
            } else {
                mem.input.extend(got);
            }
            Poll::Ready(Ok(()))
        }

        /// After OpenSSL asked for I/O: flush what it wrote, then, if it wants to read, read.
        fn wait(&mut self, cx: &mut Context<'_>, code: ErrorCode) -> Poll<io::Result<()>> {
            ready!(self.pump_out(cx))?;
            if code == ErrorCode::WANT_READ {
                ready!(self.pump_in(cx))?;
            }
            Poll::Ready(Ok(()))
        }

        fn poll_handshake(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            loop {
                match self.ssl.connect() {
                    Ok(()) => return self.pump_out(cx),
                    Err(e) => match e.code() {
                        c @ (ErrorCode::WANT_READ | ErrorCode::WANT_WRITE) => {
                            // The peer closing mid-handshake shows up as a read of nothing.
                            if self.ssl.get_ref().eof {
                                return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
                            }
                            ready!(self.wait(cx, c))?;
                        }
                        _ => return Poll::Ready(Err(other(e))),
                    },
                }
            }
        }
    }

    impl AsyncRead for Legacy {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let this = &mut *self;
            loop {
                match this.ssl.ssl_read(buf.initialize_unfilled()) {
                    Ok(n) => {
                        buf.advance(n);
                        return Poll::Ready(Ok(()));
                    }
                    Err(e) => match e.code() {
                        ErrorCode::ZERO_RETURN => return Poll::Ready(Ok(())),
                        c @ (ErrorCode::WANT_READ | ErrorCode::WANT_WRITE) => {
                            if this.ssl.get_ref().eof {
                                return Poll::Ready(Ok(()));
                            }
                            ready!(this.wait(cx, c))?;
                        }
                        // The socket ended without a close_notify, which old servers often do.
                        _ if this.ssl.get_ref().eof => return Poll::Ready(Ok(())),
                        _ => return Poll::Ready(Err(other(e))),
                    },
                }
            }
        }
    }

    impl AsyncWrite for Legacy {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            data: &[u8],
        ) -> Poll<io::Result<usize>> {
            let this = &mut *self;
            if this.ssl.get_ref().output.len() > 64 * 1024 {
                ready!(this.pump_out(cx))?;
            }
            loop {
                match this.ssl.ssl_write(data) {
                    Ok(n) => {
                        // Start sending now; poll_flush finishes it.
                        let _ = this.pump_out(cx);
                        return Poll::Ready(Ok(n));
                    }
                    Err(e) => match e.code() {
                        c @ (ErrorCode::WANT_READ | ErrorCode::WANT_WRITE) => {
                            ready!(this.wait(cx, c))?;
                        }
                        _ => return Poll::Ready(Err(other(e))),
                    },
                }
            }
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            let this = &mut *self;
            ready!(this.pump_out(cx))?;
            Pin::new(&mut this.tcp).poll_flush(cx)
        }

        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            let this = &mut *self;
            let _ = this.ssl.shutdown();
            ready!(this.pump_out(cx))?;
            Pin::new(&mut this.tcp).poll_shutdown(cx)
        }
    }

    /// With the vendored build, OpenSSL 3 keeps RC4 in its legacy provider (compiled in statically). Loading any
    /// provider by name turns off the implicit default one, so both are loaded, once, and kept for the process.
    #[cfg(feature = "legacy-tls-vendored")]
    fn load_providers() -> Result<(), String> {
        use std::sync::OnceLock;
        static LOADED: OnceLock<Result<Vec<openssl::provider::Provider>, String>> = OnceLock::new();
        LOADED
            .get_or_init(|| {
                ["default", "legacy"]
                    .into_iter()
                    .map(|n| {
                        openssl::provider::Provider::load(None, n).map_err(|e| format!("{n} provider: {e}"))
                    })
                    .collect()
            })
            .as_ref()
            .map(|_| ())
            .map_err(Clone::clone)
    }

    /// A client session that accepts every protocol and cipher OpenSSL can still be made to speak.
    fn ssl_for(server_name: &str, verify: bool) -> Result<Ssl, String> {
        #[cfg(feature = "legacy-tls-vendored")]
        load_providers()?;
        let mut b = SslConnector::builder(SslMethod::tls_client()).map_err(|e| e.to_string())?;
        // No floor: TLS 1.0/1.1 are allowed when the library was built with them. SSLv3 has to be asked for by
        // name, and only the vendored build has it (the system library would refuse the call).
        #[cfg(feature = "legacy-tls-vendored")]
        b.set_min_proto_version(Some(openssl::ssl::SslVersion::SSL3))
            .map_err(|e| e.to_string())?;
        #[cfg(not(feature = "legacy-tls-vendored"))]
        b.set_min_proto_version(None).map_err(|e| e.to_string())?;
        b.set_max_proto_version(None).map_err(|e| e.to_string())?;
        // Security level 0 puts back the short keys, SHA-1 signatures and weak suites that are off by default;
        // ALL plus COMPLEMENTOFALL adds the suites ALL leaves out (RC4, 3DES, export, NULL), where compiled in.
        b.set_cipher_list("ALL:COMPLEMENTOFALL:@SECLEVEL=0")
            .map_err(|e| e.to_string())?;
        b.set_options(SslOptions::ALLOW_UNSAFE_LEGACY_RENEGOTIATION);
        #[cfg(feature = "legacy-tls-vendored")]
        b.clear_options(SslOptions::NO_SSLV3);
        if verify {
            b.set_default_verify_paths().map_err(|e| e.to_string())?;
            b.set_verify(SslVerifyMode::PEER);
        } else {
            b.set_verify(SslVerifyMode::NONE);
        }
        let mut cfg = b.build().configure().map_err(|e| e.to_string())?;
        cfg.set_verify_hostname(verify);
        cfg.into_ssl(server_name).map_err(|e| e.to_string())
    }

    /// Run a client handshake on `tcp` and hand back the encrypted stream and what was negotiated.
    pub(crate) async fn connect(
        tcp: TcpStream,
        server_name: &str,
        verify: bool,
    ) -> Result<(Box<dyn Io>, TlsInfo), String> {
        let ssl = ssl_for(server_name, verify)?;
        let stream = SslStream::new(ssl, Mem::default()).map_err(|e| e.to_string())?;
        let mut s = Legacy { ssl: stream, tcp };
        std::future::poll_fn(|cx| s.poll_handshake(cx))
            .await
            .map_err(|e| e.to_string())?;
        let r = s.ssl.ssl();
        let info = TlsInfo {
            version: r.version_str().to_string(),
            cipher: r
                .current_cipher()
                .map(|c| c.name().to_string())
                .unwrap_or_default(),
            alpn: None,
            leaf_der: r.peer_certificate().and_then(|c| c.to_der().ok()),
        };
        Ok((Box::new(s), info))
    }
}
