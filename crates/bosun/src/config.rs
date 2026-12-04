//! The configuration file (`bosun.toml`). Every setting has a safe default; an empty file is valid.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use bosun_api::ApiConfig;
use bosun_proxy::ProxyConfig;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    /// Where keys, the CA, accounts and projects live. Default: `BOSUN_DATA_DIR`, else the platform data dir.
    pub data_dir: Option<PathBuf>,
    /// File holding the base64 data key (for containers with mounted secrets); also `BOSUN_DATA_KEY_FILE`.
    /// `BOSUN_DATA_KEY` (the key itself) wins over both.
    pub data_key_file: Option<PathBuf>,
    /// Where the data key lives when neither `BOSUN_DATA_KEY` nor a key file is given: `file` (the default for
    /// servers) or `keychain` (the OS keychain; the desktop apps' default for new installs). Also
    /// `BOSUN_DATA_KEY_STORE`. Move an existing key with `bosun key migrate`.
    pub data_key_store: Option<crate::keychain::KeySource>,
    /// Set by the desktop shell (it passes `BOSUN_KEYCHAIN_DEFAULT=1` to its engine child): use the keychain for a
    /// new install. Not a file setting.
    #[serde(skip)]
    pub keychain_default: bool,
    /// Set by `--portable`: keep all state in a folder beside the program (see [`crate::portable`]). Not a file
    /// setting.
    #[serde(skip)]
    pub portable: bool,
    /// Project name (under `<data_dir>/projects/`) or a path to a `.bosun` file.
    pub project: String,
    /// Serve Prometheus `/metrics` on this address, on its own listener without authentication (off by default;
    /// bind it to an internal interface).
    pub metrics_listen: Option<std::net::SocketAddr>,
    pub proxy: ProxyConfig,
    pub api: ApiConfig,
    pub browser: BrowserConfig,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct BrowserConfig {
    /// Browser binary for "Open browser". Default: bundled, then a system Chromium/Chrome/Edge/Brave.
    pub path: Option<PathBuf>,
    /// Start the browser the crawler uses without Chromium's own sandbox. Off by default; for containers where
    /// the sandbox cannot start (use the seccomp profile in `deploy/seccomp` and a non-root user instead).
    pub no_sandbox: bool,
}

impl Config {
    pub fn load(path: Option<&Path>) -> Result<Self> {
        let path = path
            .map(PathBuf::from)
            .or_else(|| std::env::var_os("BOSUN_CONFIG").map(PathBuf::from));
        let mut cfg: Config = match &path {
            Some(p) => {
                let text =
                    std::fs::read_to_string(p).with_context(|| format!("cannot read {}", p.display()))?;
                toml::from_str(&text).with_context(|| format!("invalid configuration in {}", p.display()))?
            }
            None => Config::default(),
        };
        if cfg.project.is_empty() {
            cfg.project = "default".into();
        }
        if cfg.data_key_file.is_none() {
            cfg.data_key_file = std::env::var_os("BOSUN_DATA_KEY_FILE").map(PathBuf::from);
        }
        if cfg.data_key_store.is_none() {
            cfg.data_key_store =
                match std::env::var("BOSUN_DATA_KEY_STORE") {
                    Ok(v) => Some(crate::keychain::KeySource::parse(&v).with_context(|| {
                        format!("BOSUN_DATA_KEY_STORE must be file or keychain, not {v:?}")
                    })?),
                    Err(_) => None,
                };
        }
        cfg.keychain_default = env_flag(std::env::var("BOSUN_KEYCHAIN_DEFAULT").ok().as_deref());
        cfg.proxy.resolve_secrets().map_err(anyhow::Error::msg)?;
        Ok(cfg)
    }

    pub fn data_dir(&self) -> PathBuf {
        self.data_dir_source().0
    }

    /// The data directory and why it is that one (portable mode, an explicit choice, or the platform default).
    pub fn data_dir_source(&self) -> (PathBuf, crate::portable::Source) {
        crate::portable::resolve(
            self.data_dir.as_deref(),
            self.portable,
            std::env::var_os("BOSUN_DATA_DIR"),
            crate::portable::exe_dir().as_deref(),
            default_data_dir,
        )
    }

    /// State is kept beside the program, so nothing may go to the user's profile or keychain.
    pub fn is_portable(&self) -> bool {
        self.data_dir_source().1.is_portable()
    }
}

/// `BOSUN_KEYCHAIN_DEFAULT`: on for `1`, `true` or `yes`; anything else (or unset) is off.
fn env_flag(v: Option<&str>) -> bool {
    matches!(
        v.map(|s| s.trim().to_ascii_lowercase()).as_deref(),
        Some("1" | "true" | "yes")
    )
}

fn default_data_dir() -> PathBuf {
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

#[cfg(test)]
mod secret_tests {
    use super::*;

    #[test]
    fn password_files_are_read_and_not_combined_with_inline_passwords() {
        let dir = tempfile::tempdir().unwrap();
        let f = dir.path().join("pw");
        std::fs::write(&f, "twelve chars pw\n").unwrap();
        let toml = format!(
            "[proxy.auth]\nusername = \"u\"\npassword_file = {f:?}\n[proxy.upstream]\nkind = \"http\"\naddr = \"x:1\"\npassword_file = {f:?}\n"
        );
        let mut c: Config = toml::from_str(&toml).unwrap();
        c.proxy.resolve_secrets().unwrap();
        assert_eq!(c.proxy.auth.as_ref().unwrap().password, "twelve chars pw");
        c.proxy.validate().unwrap();
        let mut c: Config = toml::from_str(&format!(
            "[proxy.auth]\nusername = \"u\"\npassword = \"x\"\npassword_file = {f:?}\n"
        ))
        .unwrap();
        assert!(c.proxy.resolve_secrets().is_err());
        let mut c: Config =
            toml::from_str("[proxy.auth]\nusername = \"u\"\npassword_file = \"/nonexistent\"\n").unwrap();
        assert!(c.proxy.resolve_secrets().is_err());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_and_example_configs_parse() {
        let c: Config = toml::from_str("").unwrap();
        assert!(c.proxy.listen.ip().is_loopback());
        let c: Config = toml::from_str(include_str!("../../../bosun.toml.example")).unwrap();
        assert_eq!(c.proxy.listen.port(), 8080);
        assert!(
            toml::from_str::<Config>("unknown = 1").is_err(),
            "typos are errors, not silently ignored"
        );
    }

    #[test]
    fn reverse_and_key_log_settings_parse_and_are_off_by_default() {
        let c: Config = toml::from_str("").unwrap();
        assert!(c.proxy.reverse.is_none() && c.proxy.tls_key_log_file.is_none());
        let c: Config = toml::from_str(
            "[proxy]\ntls_key_log_file = \"/tmp/keys.log\"\n[proxy.reverse]\nupstream = \"https://app.example\"\nrewrite_host = false\n",
        )
        .unwrap();
        c.proxy.validate().unwrap();
        let r = c.proxy.reverse.unwrap();
        assert_eq!(
            (r.upstream.as_str(), r.rewrite_host),
            ("https://app.example", false)
        );
        assert!(
            toml::from_str::<Config>("[proxy.reverse]\nupstream = \"http://x\"\nbogus = 1\n").is_err(),
            "unknown reverse keys are errors"
        );
    }

    #[test]
    fn the_keychain_default_flag_is_only_on_for_an_explicit_yes() {
        for on in ["1", "true", "TRUE", " yes "] {
            assert!(env_flag(Some(on)), "{on:?}");
        }
        for off in ["", "0", "false", "no", "keychain"] {
            assert!(!env_flag(Some(off)), "{off:?}");
        }
        assert!(!env_flag(None));
    }
}
