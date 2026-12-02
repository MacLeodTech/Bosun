//! The audit trail of certificate and account changes: one JSON object per line, appended to
//! `<state_dir>/audit.log` (mode 0600) and also logged under the `audit` target. Entries carry names, serial
//! numbers, dates and error text; never a key, a token, a signature or a request body.

use std::io::Write;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use serde_json::{Value, json};

pub struct Audit {
    path: PathBuf,
}

impl Audit {
    pub fn new(path: PathBuf) -> Self {
        Self { path }
    }

    /// Appends one entry. The caller treats a failure as a failure of the change being recorded.
    pub fn record(&self, action: &str, detail: Value) -> Result<()> {
        let at = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let line = json!({"time": at, "action": action, "detail": detail}).to_string();
        let mut opts = std::fs::OpenOptions::new();
        opts.create(true).append(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts
            .open(&self.path)
            .with_context(|| format!("opening {}", self.path.display()))?;
        writeln!(f, "{line}").context("writing the audit entry")?;
        f.sync_data().ok();
        tracing::info!(target: "audit", action, %line, "audit");
        Ok(())
    }
}

/// An error or CA message made safe for the log: printable ASCII only, at most 300 characters.
pub fn clean(text: &str) -> String {
    text.chars()
        .map(|c| if c.is_ascii_graphic() || c == ' ' { c } else { '?' })
        .take(300)
        .collect()
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn entries_are_appended_as_json_lines() {
        let d = tempfile::tempdir().unwrap();
        let path = d.path().join("audit.log");
        let a = Audit::new(path.clone());
        a.record("one", json!({"n": 1})).unwrap();
        a.record("two", json!({})).unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        let lines: Vec<Value> = text.lines().map(|l| serde_json::from_str(l).unwrap()).collect();
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0]["action"], "one");
        assert_eq!(lines[0]["detail"]["n"], 1);
        assert!(lines[1]["time"].as_u64().unwrap() > 1_600_000_000);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
    }

    #[test]
    fn a_failing_write_is_an_error() {
        let a = Audit::new("/nonexistent-dir-for-lookout-test/audit.log".into());
        assert!(a.record("x", json!({})).is_err());
    }

    #[test]
    fn hostile_text_is_made_printable_and_short() {
        assert_eq!(clean("a\nb\u{1b}[31mc"), "a?b?[31mc");
        assert_eq!(clean(&"x".repeat(1000)).len(), 300);
    }
}
