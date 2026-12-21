//! `bosun doctor`: checks an install for common mistakes, without changing anything.

use std::path::Path;

use crate::{Config, Paths};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Level {
    Ok,
    Warn,
    Fail,
}

#[derive(Debug)]
pub struct Finding {
    pub level: Level,
    pub what: String,
}

fn push(out: &mut Vec<Finding>, level: Level, what: impl Into<String>) {
    out.push(Finding {
        level,
        what: what.into(),
    });
}

#[cfg(unix)]
fn mode(p: &Path) -> Option<u32> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(p).ok().map(|m| m.permissions().mode() & 0o777)
}

#[cfg(not(unix))]
fn mode(_: &Path) -> Option<u32> {
    None
}

/// A file-keyed data directory with no key and no sealed CA: nothing has run here yet.
fn fresh_file_install(cfg: &Config, paths: &Paths) -> bool {
    crate::keychain::resolve_source(cfg, paths) == crate::keychain::Resolved::File
        && !paths.key().exists()
        && !paths.ca().join("ca.key.sealed").exists()
}

pub fn run(cfg: &Config) -> Vec<Finding> {
    let mut out = Vec::new();
    let (data, source) = cfg.data_dir_source();
    let paths = Paths::new(data);
    push(
        &mut out,
        Level::Ok,
        format!("data directory: {} ({})", paths.data.display(), source.describe()),
    );
    if let Some(m) = mode(&paths.data)
        && m & 0o077 != 0
    {
        push(
            &mut out,
            Level::Warn,
            format!("data directory is accessible by other users (mode {m:o}); run chmod 700"),
        );
    }
    let key_source = crate::keychain::describe(cfg, &paths);
    if fresh_file_install(cfg, &paths) {
        // `doctor` only looks: loading would create the key.
        push(
            &mut out,
            Level::Ok,
            "no data key yet (one is created on first `serve`)",
        );
    } else {
        match crate::load_key(cfg, &paths) {
            Ok(_) => push(&mut out, Level::Ok, format!("data key loaded from {key_source}")),
            Err(e) => push(&mut out, Level::Fail, format!("data key: {e:#}")),
        }
    }
    if paths.ca().join("ca.key.sealed").exists() {
        match crate::load_ca(cfg, &paths) {
            Ok(ca) => {
                push(
                    &mut out,
                    Level::Ok,
                    format!("CA fingerprint (SHA-256): {}", ca.fingerprint()),
                );
                if ca.days_left() < 0 {
                    push(
                        &mut out,
                        Level::Fail,
                        format!(
                            "the CA expired on {}; run `bosun ca rotate`",
                            ca.not_after().date()
                        ),
                    );
                } else if ca.days_left() <= bosun_ca::EXPIRY_WARN_DAYS {
                    push(
                        &mut out,
                        Level::Warn,
                        format!(
                            "the CA expires in {} days ({}); run `bosun ca rotate` and replace it wherever it is installed",
                            ca.days_left(),
                            ca.not_after().date()
                        ),
                    );
                }
                if in_system_store(ca.cert_pem()) {
                    push(
                        &mut out,
                        Level::Warn,
                        "this install's CA is trusted by the system store; anyone holding the data key can \
                         impersonate any site to this machine. Prefer the launched browser, which pins the CA \
                         without installing it",
                    );
                }
            }
            Err(e) => push(&mut out, Level::Fail, format!("CA: {e:#}")),
        }
    } else {
        push(&mut out, Level::Ok, "no CA yet (one is created on first `serve`)");
    }
    if let Err(e) = cfg.proxy.validate() {
        push(&mut out, Level::Fail, format!("proxy configuration: {e}"));
    } else if !cfg.proxy.listen.ip().is_loopback() {
        push(
            &mut out,
            Level::Warn,
            format!("proxy listens on {} (not loopback)", cfg.proxy.listen),
        );
    }
    if !cfg.api.listen.ip().is_loopback() {
        push(
            &mut out,
            Level::Warn,
            format!("UI/API listens on {} (not loopback)", cfg.api.listen),
        );
        if !cfg.api.tls && cfg.api.secure_cookies != Some(true) {
            push(
                &mut out,
                Level::Warn,
                "the UI is reachable from the network over plain HTTP; enable api.tls or put it behind a TLS \
                 reverse proxy and set api.secure_cookies = true",
            );
        }
    }
    if cfg.api.tls {
        match (&cfg.api.tls_cert, &cfg.api.tls_key) {
            (Some(c), Some(k)) => {
                for p in [c, k] {
                    if std::fs::metadata(p).is_err() {
                        push(
                            &mut out,
                            Level::Fail,
                            format!("UI certificate file {} cannot be read", p.display()),
                        );
                    }
                }
            }
            (None, None) => push(
                &mut out,
                Level::Ok,
                "the UI uses its own self-signed certificate (not the interception CA's); browsers will warn once",
            ),
            _ => push(
                &mut out,
                Level::Fail,
                "api.tls_cert and api.tls_key must be set together",
            ),
        }
    }
    if cfg.proxy.verify_upstream_tls {
        push(&mut out, Level::Ok, "upstream TLS certificates are verified");
    }
    let launcher = bosun_api::BrowserLauncher {
        explicit: cfg.browser.path.clone(),
        bundled_dir: std::env::current_exe()
            .ok()
            .and_then(|e| e.parent().map(|p| p.join("browser"))),
        provisioned_dir: Some(paths.data.join("browser")),
        profile_dir: paths.browser_profile(),
        no_sandbox: cfg.browser.no_sandbox,
        installer: None,
    };
    match launcher.find_with_source() {
        Some((src, b)) => push(&mut out, Level::Ok, format!("browser: {} ({src:?})", b.display())),
        None => push(
            &mut out,
            Level::Warn,
            "no Chromium-based browser found; \"Open browser\" and the browser crawler won't work (run `bosun install-browser` to download one)",
        ),
    }
    out
}

/// Best effort: look for our certificate in the usual system bundle files.
fn in_system_store(pem: &str) -> bool {
    let body: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
    if body.len() < 64 {
        return false;
    }
    let needle = &body[body.len() - 64..];
    [
        "/etc/ssl/certs/ca-certificates.crt",
        "/etc/pki/tls/certs/ca-bundle.crt",
        "/etc/ssl/cert.pem",
        "/etc/ssl/ca-bundle.pem",
    ]
    .iter()
    .filter_map(|p| std::fs::read_to_string(p).ok())
    .any(|s| s.lines().collect::<String>().contains(needle))
}

#[cfg(test)]
mod tests {
    use super::*;
    use bosun_ca::DataKey;

    fn cfg_for(dir: &Path) -> Config {
        Config {
            data_dir: Some(dir.to_path_buf()),
            ..Config::default()
        }
    }

    /// Regression: `doctor` on a directory nothing has run in reported a failure about the missing key, and a
    /// `doctor` on a directory whose key had moved to the keychain wrote a new key file.
    #[test]
    fn doctor_does_not_fail_a_fresh_directory_or_write_a_key() {
        let d = tempfile::tempdir().unwrap();
        let findings = run(&cfg_for(d.path()));
        assert!(findings.iter().all(|f| f.level != Level::Fail), "{findings:?}");
        assert!(!Paths::new(d.path().to_path_buf()).key().exists());
    }

    #[test]
    fn doctor_reports_a_sealed_ca_without_its_key_and_writes_nothing() {
        let d = tempfile::tempdir().unwrap();
        let paths = Paths::new(d.path().to_path_buf());
        std::fs::create_dir_all(paths.ca()).unwrap();
        bosun_ca::CertificateAuthority::load_or_create(&paths.ca(), &DataKey::generate()).unwrap();
        let findings = run(&cfg_for(d.path()));
        assert!(
            findings
                .iter()
                .any(|f| f.level == Level::Fail && f.what.contains("data key")),
            "{findings:?}"
        );
        assert!(!paths.key().exists(), "doctor must not create a key");
    }
}
