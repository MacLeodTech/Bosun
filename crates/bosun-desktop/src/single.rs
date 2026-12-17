//! One running desktop app per data directory. The first instance holds an advisory lock on `desktop.lock` (released
//! by the OS if it crashes, so there is no stale state to clean up) and listens on a loopback socket whose port it
//! writes to `desktop.port`. A second instance connects there, says `focus`, and exits; the first brings its window
//! to the front. The same socket takes one more request, `install` (the Updates section's "Install and restart",
//! sent by the engine, WP-22); it only ever installs the signed update the shell itself found. No dependency:
//! `File::try_lock` and a plain TCP socket.

use std::fs::{File, OpenOptions, TryLockError};
use std::io::{Read, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::path::Path;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};

const LOCK: &str = "desktop.lock";
const PORT: &str = "desktop.port";

pub enum Instance {
    /// We are the first. Keep this alive for the life of the process.
    First(Guard),
    /// Another instance runs; it has been asked to focus its window.
    Running,
}

/// What a client of the socket can ask for.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum Request {
    Focus,
    Install,
}

/// The one line a client sends. Anything else is ignored.
pub fn parse_request(line: &[u8]) -> Option<Request> {
    match line {
        b"focus\n" => Some(Request::Focus),
        b"install\n" => Some(Request::Install),
        _ => None,
    }
}

pub struct Guard {
    _lock: File,
    listener: TcpListener,
}

impl Guard {
    /// Call `on_request` (on a background thread) for each request on the socket. The thread owns the lock, so it
    /// is held until the process ends.
    pub fn serve_requests(self, on_request: impl Fn(Request) + Send + 'static) {
        let Guard { _lock, listener } = self;
        std::thread::spawn(move || {
            let _held = _lock;
            for conn in listener.incoming().flatten() {
                let _ = conn.set_read_timeout(Some(Duration::from_secs(1)));
                let mut buf = [0u8; 16];
                let n = (&conn).read(&mut buf).unwrap_or(0);
                if let Some(r) = parse_request(&buf[..n]) {
                    on_request(r);
                }
            }
        });
    }
}

/// Take the lock, or ask the instance that has it to focus. Waits up to a few seconds for a starting instance to
/// publish its port.
pub fn acquire(data_dir: &Path) -> Result<Instance> {
    std::fs::create_dir_all(data_dir).with_context(|| format!("cannot create {}", data_dir.display()))?;
    let lock = OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(data_dir.join(LOCK))
        .context("cannot open the lock file")?;
    match lock.try_lock() {
        Ok(()) => {
            let listener =
                TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).context("cannot open the focus socket")?;
            let port = listener.local_addr()?.port();
            std::fs::write(data_dir.join(PORT), port.to_string()).context("cannot write the focus port")?;
            Ok(Instance::First(Guard {
                _lock: lock,
                listener,
            }))
        }
        Err(TryLockError::WouldBlock) => {
            let end = Instant::now() + Duration::from_secs(5);
            loop {
                if ask_to_focus(data_dir).is_ok() {
                    return Ok(Instance::Running);
                }
                if Instant::now() > end {
                    anyhow::bail!("Bosun is already running but did not answer; close it first");
                }
                std::thread::sleep(Duration::from_millis(200));
            }
        }
        Err(TryLockError::Error(e)) => Err(e).context("cannot lock the lock file"),
    }
}

fn ask_to_focus(data_dir: &Path) -> Result<()> {
    let port: u16 = std::fs::read_to_string(data_dir.join(PORT))?.trim().parse()?;
    let mut s = TcpStream::connect_timeout(&(Ipv4Addr::LOCALHOST, port).into(), Duration::from_secs(1))?;
    s.write_all(b"focus\n")?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;

    fn tmp(name: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("bosun-single-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        d
    }

    #[test]
    fn a_second_instance_asks_the_first_to_focus() {
        let dir = tmp("a");
        let Instance::First(guard) = acquire(&dir).unwrap() else {
            panic!("the first one must win");
        };
        let (tx, rx) = mpsc::channel();
        guard.serve_requests(move |r| {
            let _ = tx.send(r);
        });
        assert!(matches!(acquire(&dir).unwrap(), Instance::Running));
        assert_eq!(
            rx.recv_timeout(Duration::from_secs(5))
                .expect("the first instance was asked to focus"),
            Request::Focus
        );
        // Stray bytes on the socket do not focus anything.
        let port: u16 = std::fs::read_to_string(dir.join(PORT))
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        TcpStream::connect((Ipv4Addr::LOCALHOST, port))
            .unwrap()
            .write_all(b"hello\n")
            .unwrap();
        assert!(rx.recv_timeout(Duration::from_millis(500)).is_err());
        // The install request arrives as its own kind.
        TcpStream::connect((Ipv4Addr::LOCALHOST, port))
            .unwrap()
            .write_all(b"install\n")
            .unwrap();
        assert_eq!(rx.recv_timeout(Duration::from_secs(5)).unwrap(), Request::Install);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn only_the_two_known_lines_are_requests() {
        assert_eq!(parse_request(b"focus\n"), Some(Request::Focus));
        assert_eq!(parse_request(b"install\n"), Some(Request::Install));
        for bad in [
            &b"install"[..],
            b"install 9.9.9\n",
            b"INSTALL\n",
            b"",
            b"focus\ninstall\n",
        ] {
            assert_eq!(parse_request(bad), None, "{bad:?}");
        }
    }
}
