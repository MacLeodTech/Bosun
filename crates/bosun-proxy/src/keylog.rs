//! TLS key log file in `SSLKEYLOGFILE` (NSS key log) format, so Wireshark can decrypt a capture of the proxy's
//! connections.
//!
//! WARNING: the file holds the secrets of every TLS session the proxy handled while it was on. Anyone who has the
//! file and a packet capture can read those sessions, passwords and tokens included. It is off by default, the
//! file is created readable by its owner only (Unix), and it is never read back or served by Bosun.

use std::fmt::Write as _;
use std::fs::File;
use std::io::Write as _;
use std::path::Path;
use std::sync::{Arc, Mutex};

use rustls::KeyLog;

/// Appends one `LABEL <client_random hex> <secret hex>` line per secret.
pub struct FileKeyLog {
    file: Mutex<File>,
}

impl std::fmt::Debug for FileKeyLog {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FileKeyLog").finish_non_exhaustive()
    }
}

impl FileKeyLog {
    /// Open (creating it, mode 0600 on Unix) and append to `path`.
    pub fn open(path: &Path) -> Result<Arc<Self>, String> {
        let mut o = std::fs::OpenOptions::new();
        o.create(true).append(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            o.mode(0o600);
        }
        let file = o
            .open(path)
            .map_err(|e| format!("cannot open the TLS key log file {}: {e}", path.display()))?;
        Ok(Arc::new(Self {
            file: Mutex::new(file),
        }))
    }

    /// The warning shown at start-up, in the CLI and in the log.
    pub const WARNING: &'static str = "TLS key logging is ON: the key log file holds the secrets of every TLS session \
         the proxy handles. Anyone who has it and a capture can decrypt that traffic (passwords and tokens included). \
         Keep it private and delete it when you are done.";
}

fn hex(out: &mut String, bytes: &[u8]) {
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
}

/// One key log line, without the newline.
pub fn format_line(label: &str, client_random: &[u8], secret: &[u8]) -> String {
    let mut line = String::with_capacity(label.len() + 2 + 2 * (client_random.len() + secret.len()) + 1);
    line.push_str(label);
    line.push(' ');
    hex(&mut line, client_random);
    line.push(' ');
    hex(&mut line, secret);
    line
}

impl KeyLog for FileKeyLog {
    fn log(&self, label: &str, client_random: &[u8], secret: &[u8]) {
        let mut line = format_line(label, client_random, secret);
        line.push('\n');
        // One write per line, so lines from concurrent handshakes never interleave. A failed write is dropped:
        // key logging must never break the traffic it observes.
        let mut f = self.file.lock().unwrap_or_else(|e| e.into_inner());
        let _ = f.write_all(line.as_bytes());
        let _ = f.flush();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn line_format_is_nss() {
        assert_eq!(
            format_line("CLIENT_RANDOM", &[0x01, 0xab], &[0xff, 0x00, 0x10]),
            "CLIENT_RANDOM 01ab ff0010"
        );
    }

    #[test]
    fn appends_lines_and_is_private() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("keys.log");
        let log = FileKeyLog::open(&path).unwrap();
        log.log("SERVER_TRAFFIC_SECRET_0", &[1; 32], &[2; 32]);
        drop(log);
        // Opening again appends instead of truncating.
        let log = FileKeyLog::open(&path).unwrap();
        log.log("CLIENT_TRAFFIC_SECRET_0", &[1; 32], &[3; 32]);
        let text = std::fs::read_to_string(&path).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 2);
        assert!(lines[0].starts_with("SERVER_TRAFFIC_SECRET_0 0101"));
        assert!(lines[1].starts_with("CLIENT_TRAFFIC_SECRET_0 "));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o077, 0, "the key log must not be readable by others");
        }
    }

    #[test]
    fn unwritable_path_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let err = FileKeyLog::open(&dir.path().join("no/such/dir/keys.log")).unwrap_err();
        assert!(err.contains("key log"), "{err}");
    }
}
