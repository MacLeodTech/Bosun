//! The engine as a child process: find the `bosun` binary, start `bosun serve --embedded`, read its handshake line,
//! and stop it again by closing its stdin.
//!
//! Nothing here depends on Tauri, so it is tested against the real binary (`cargo build -p bosun` first).

use std::io::{BufRead, BufReader, Read};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};

/// The one line `bosun serve --embedded` prints on stdout.
#[derive(Debug, Clone)]
pub struct Handshake {
    pub api_url: String,
    pub proxy_addr: String,
    pub login_ticket: String,
    pub version: String,
}

impl Handshake {
    fn parse(line: &str) -> Result<Self> {
        let v: serde_json::Value = serde_json::from_str(line)
            .with_context(|| format!("the engine's handshake is not JSON: {line:?}"))?;
        let get = |k: &str| -> Result<String> {
            v.get(k)
                .and_then(|x| x.as_str())
                .map(str::to_string)
                .with_context(|| format!("the engine's handshake has no {k:?}"))
        };
        Ok(Self {
            api_url: get("api_url")?,
            proxy_addr: get("proxy_addr")?,
            login_ticket: get("login_ticket")?,
            version: get("version")?,
        })
    }
}

/// Where the data directory is, the same way the engine decides (`BOSUN_DATA_DIR`, else the platform default). The
/// shell passes the result to the engine as `--data-dir`, so the single-instance lock and the engine always use one
/// directory even if this function and `crates/bosun/src/config.rs` ever drift apart.
pub fn data_dir() -> PathBuf {
    if let Some(d) = std::env::var_os("BOSUN_DATA_DIR") {
        return PathBuf::from(d);
    }
    let home = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from);
    if cfg!(target_os = "macos") {
        if let Some(h) = home {
            return h.join("Library/Application Support/Bosun");
        }
    } else if cfg!(windows) {
        if let Some(a) = std::env::var_os("APPDATA") {
            return PathBuf::from(a).join("Bosun");
        }
    } else {
        if let Some(x) = std::env::var_os("XDG_DATA_HOME") {
            return PathBuf::from(x).join("bosun");
        }
        if let Some(h) = home {
            return h.join(".local/share/bosun");
        }
    }
    PathBuf::from("bosun-data")
}

fn engine_name() -> &'static str {
    if cfg!(windows) { "bosun.exe" } else { "bosun" }
}

/// The engine binary: `BOSUN_BIN`, else `bosun` in the directory of this executable (where the installers put the
/// sidecar, and where `cargo build` puts it for a dev run), else the one in `PATH`.
pub fn find_engine() -> PathBuf {
    if let Some(p) = std::env::var_os("BOSUN_BIN") {
        return PathBuf::from(p);
    }
    if let Some(dir) = std::env::current_exe()
        .ok()
        .and_then(|e| e.parent().map(Path::to_path_buf))
    {
        let p = dir.join(engine_name());
        if p.is_file() {
            return p;
        }
    }
    PathBuf::from(engine_name())
}

/// A running engine. Dropping it stops it.
pub struct Engine {
    child: Child,
    stdin: Option<ChildStdin>,
    pub handshake: Handshake,
}

impl Engine {
    /// Start `bin` on `data_dir` and wait (up to `timeout`) for its handshake. `extra_env` is for tests and the
    /// smoke run; the desktop app always sets `BOSUN_KEYCHAIN_DEFAULT` (a new install keeps its key in the keychain).
    pub fn start(bin: &Path, data_dir: &Path, extra_env: &[(&str, &str)], timeout: Duration) -> Result<Self> {
        let mut cmd = Command::new(bin);
        cmd.arg("--data-dir")
            .arg(data_dir)
            .args(["serve", "--embedded"])
            .env("BOSUN_KEYCHAIN_DEFAULT", "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        for (k, v) in extra_env {
            cmd.env(k, v);
        }
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW: no console flashes up
        }
        let mut child = cmd.spawn().with_context(|| {
            format!(
                "cannot start the engine ({}); set BOSUN_BIN to the bosun binary",
                bin.display()
            )
        })?;
        let stdin = child.stdin.take();
        let stdout = child.stdout.take().context("no stdout")?;
        let stderr = child.stderr.take().context("no stderr")?;

        // The engine's own log goes to ours; the last lines are kept to explain a failed start.
        let tail = Arc::new(Mutex::new(Vec::<String>::new()));
        let keep = tail.clone();
        std::thread::spawn(move || {
            for line in BufReader::new(stderr).lines().map_while(Result::ok) {
                tracing::info!(target: "engine", "{line}");
                if let Ok(mut t) = keep.lock() {
                    t.push(line);
                    let extra = t.len().saturating_sub(10);
                    t.drain(..extra);
                }
            }
        });
        // The handshake is one line; keep draining afterwards so the pipe can never fill up.
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let mut r = BufReader::new(stdout);
            let mut first = String::new();
            let _ = tx.send(r.read_line(&mut first).map(|_| first));
            let mut sink = Vec::new();
            let _ = r.read_to_end(&mut sink);
        });

        let mut engine = Self {
            child,
            stdin,
            handshake: Handshake {
                api_url: String::new(),
                proxy_addr: String::new(),
                login_ticket: String::new(),
                version: String::new(),
            },
        };
        let line = match rx.recv_timeout(timeout) {
            Ok(Ok(l)) if !l.trim().is_empty() => l,
            Ok(_) => {
                // Give the log thread a moment to read the last words.
                std::thread::sleep(Duration::from_millis(200));
                let why = tail.lock().map(|t| t.join("\n")).unwrap_or_default();
                bail!("the engine exited before it was ready:\n{why}")
            }
            Err(_) => bail!("the engine was not ready after {} seconds", timeout.as_secs()),
        };
        engine.handshake = Handshake::parse(line.trim())?;
        Ok(engine)
    }

    /// `Some(status)` once the engine has exited.
    pub fn exited(&mut self) -> Option<std::process::ExitStatus> {
        self.child.try_wait().ok().flatten()
    }

    /// Close the engine's stdin (its signal to shut down cleanly), wait up to `grace`, then kill it.
    pub fn shutdown(&mut self, grace: Duration) {
        drop(self.stdin.take());
        let end = Instant::now() + grace;
        while Instant::now() < end {
            if matches!(self.child.try_wait(), Ok(Some(_))) {
                return;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        tracing::warn!("the engine did not stop in time; killing it");
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Drop for Engine {
    fn drop(&mut self) {
        self.shutdown(Duration::from_secs(10));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_handshake_needs_every_field() {
        let ok = r#"{"api_url":"http://127.0.0.1:1","proxy_addr":"127.0.0.1:2","ca_spki":"x","login_ticket":"t","version":"1"}"#;
        assert_eq!(Handshake::parse(ok).unwrap().login_ticket, "t");
        assert!(Handshake::parse(r#"{"api_url":"http://127.0.0.1:1"}"#).is_err());
        assert!(Handshake::parse("not json").is_err());
    }

    /// The real binary, built with `cargo build -p bosun` into the same target directory as this test.
    fn bosun() -> PathBuf {
        if let Some(p) = std::env::var_os("BOSUN_BIN") {
            return PathBuf::from(p);
        }
        // Cargo puts test executables in `deps/` (or deeper, with the new build layout) below `debug/`.
        let exe = std::env::current_exe().unwrap();
        exe.ancestors()
            .skip(1)
            .map(|d| d.join(engine_name()))
            .find(|c| c.is_file())
            .unwrap_or_else(|| panic!("build the engine first (`cargo build -p bosun`) or set BOSUN_BIN"))
    }

    #[test]
    fn it_starts_the_engine_and_stops_it_by_closing_stdin() {
        let dir = std::env::temp_dir().join(format!("bosun-desktop-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        // No OS keychain in a test run (or CI): keep the data key in a file.
        let mut e = Engine::start(
            &bosun(),
            &dir,
            &[("BOSUN_DATA_KEY_STORE", "file")],
            Duration::from_secs(60),
        )
        .unwrap();
        let hs = e.handshake.clone();
        assert!(hs.api_url.starts_with("http://127.0.0.1:"), "{hs:?}");
        assert!(hs.login_ticket.starts_with("bosun_ticket_"), "{hs:?}");
        assert!(e.exited().is_none());
        e.shutdown(Duration::from_secs(15));
        assert!(e.exited().is_some(), "the engine ends when its stdin closes");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_missing_engine_binary_says_how_to_fix_it() {
        let e = Engine::start(
            Path::new("/nonexistent/bosun"),
            Path::new("/tmp"),
            &[],
            Duration::from_secs(1),
        )
        .err()
        .unwrap()
        .to_string();
        assert!(e.contains("BOSUN_BIN"), "{e}");
    }
}
