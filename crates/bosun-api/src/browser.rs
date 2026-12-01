//! Launching a Chromium-family browser that is already set up to use the proxy.
//!
//! The browser gets its own profile directory (separate from the user's everyday profile), the proxy for every
//! scheme including loopback, and `--ignore-certificate-errors-spki-list` with our CA's key hash, so it accepts
//! our certificates without the CA being installed anywhere on the system. Background Google services are
//! switched off so they don't fill history with noise.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::Stdio;

use crate::child::clean_command;

#[derive(Debug, Clone)]
pub struct BrowserLauncher {
    /// Explicit browser binary (config or `BOSUN_BROWSER`); otherwise a bundled or system browser is searched.
    pub explicit: Option<PathBuf>,
    /// Where the bundled browser lives (`<install>/browser`).
    pub bundled_dir: Option<PathBuf>,
    /// Where a browser Bosun downloaded itself lives (`<data dir>/browser`).
    pub provisioned_dir: Option<PathBuf>,
    pub profile_dir: PathBuf,
    /// Start the crawler's browser without its own sandbox (`browser.no_sandbox`): only for containers where the
    /// sandbox cannot start and the container's seccomp profile and user confine the browser instead.
    pub no_sandbox: bool,
}

/// Browsers installed for one user only (no administrator rights needed): Chrome's and Edge's default on Windows
/// is `%LOCALAPPDATA%`, and on macOS `~/Applications`.
fn per_user_candidates() -> Vec<PathBuf> {
    let mut out = Vec::new();
    if cfg!(windows) {
        if let Some(base) = std::env::var_os("LOCALAPPDATA").map(PathBuf::from) {
            for rel in [
                r"Google\Chrome\Application\chrome.exe",
                r"Microsoft\Edge\Application\msedge.exe",
                r"BraveSoftware\Brave-Browser\Application\brave.exe",
                r"Chromium\Application\chrome.exe",
            ] {
                out.push(base.join(rel));
            }
        }
    } else if cfg!(target_os = "macos")
        && let Some(home) = std::env::var_os("HOME").map(PathBuf::from)
    {
        for rel in [
            "Applications/Chromium.app/Contents/MacOS/Chromium",
            "Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
            "Applications/Brave Browser.app/Contents/MacOS/Brave Browser",
        ] {
            out.push(home.join(rel));
        }
    }
    out
}

/// Where a browser was found, in the order they are tried.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BrowserSource {
    /// `browser.path` or `BOSUN_BROWSER`. When set, nothing else is tried.
    Configured,
    /// Shipped next to the program.
    Bundled,
    /// Downloaded by Bosun into the data directory.
    Provisioned,
    /// Installed system-wide (Program Files, /Applications).
    System,
    /// Installed for one user (`%LOCALAPPDATA%`, `~/Applications`).
    PerUser,
    /// A snap or flatpak package (Linux).
    Packaged,
    /// Found on `PATH`.
    Path,
}

/// The executable inside an unpacked Chrome for Testing directory.
fn in_unpacked(dir: &Path) -> impl Iterator<Item = PathBuf> + '_ {
    [
        "chrome",
        "chrome.exe",
        "chrome-linux64/chrome",
        "chrome-win64/chrome.exe",
        "chrome-mac-arm64/Google Chrome for Testing.app/Contents/MacOS/Google Chrome for Testing",
        "chrome-mac-x64/Google Chrome for Testing.app/Contents/MacOS/Google Chrome for Testing",
        "Google Chrome for Testing.app/Contents/MacOS/Google Chrome for Testing",
    ]
    .into_iter()
    .map(|rel| dir.join(rel))
}

/// Snap and flatpak Chromium on Linux. Their launchers sit in fixed directories that are often missing from `PATH`.
fn packaged_candidates() -> Vec<PathBuf> {
    if !cfg!(target_os = "linux") {
        return Vec::new();
    }
    let mut out: Vec<PathBuf> = [
        "/snap/bin/chromium",
        "/snap/bin/brave",
        "/var/lib/flatpak/exports/bin/org.chromium.Chromium",
        "/var/lib/flatpak/exports/bin/com.google.Chrome",
        "/var/lib/flatpak/exports/bin/com.brave.Browser",
        "/var/lib/flatpak/exports/bin/com.microsoft.Edge",
    ]
    .iter()
    .map(PathBuf::from)
    .collect();
    if let Some(home) = std::env::var_os("HOME").map(PathBuf::from) {
        for n in [
            "org.chromium.Chromium",
            "com.google.Chrome",
            "com.brave.Browser",
            "com.microsoft.Edge",
        ] {
            out.push(home.join(".local/share/flatpak/exports/bin").join(n));
        }
    }
    out
}

fn path_candidates() -> Vec<PathBuf> {
    let names = [
        "chromium",
        "chromium-browser",
        "google-chrome",
        "google-chrome-stable",
        "brave-browser",
        "microsoft-edge",
    ];
    let Some(path) = std::env::var_os("PATH") else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for dir in std::env::split_paths(&path) {
        for n in names {
            out.push(dir.join(n));
            if cfg!(windows) {
                out.push(dir.join(format!("{n}.exe")));
            }
        }
    }
    out
}

fn system_candidates() -> Vec<PathBuf> {
    let fixed: &[&str] = if cfg!(target_os = "macos") {
        &[
            "/Applications/Chromium.app/Contents/MacOS/Chromium",
            "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
            "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
            "/Applications/Brave Browser.app/Contents/MacOS/Brave Browser",
        ]
    } else if cfg!(windows) {
        &[
            r"C:\Program Files\Google\Chrome\Application\chrome.exe",
            r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
            r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
            r"C:\Program Files\Chromium\Application\chrome.exe",
            r"C:\Program Files\BraveSoftware\Brave-Browser\Application\brave.exe",
        ]
    } else {
        &[]
    };
    fixed.iter().map(PathBuf::from).collect()
}

impl BrowserLauncher {
    /// Every place a browser is looked for, in the order tried. An explicit setting is the only entry when set.
    pub fn candidates(&self) -> Vec<(BrowserSource, PathBuf)> {
        if let Some(p) = self
            .explicit
            .clone()
            .or_else(|| std::env::var_os("BOSUN_BROWSER").map(PathBuf::from))
        {
            return vec![(BrowserSource::Configured, p)];
        }
        let mut out = Vec::new();
        for (src, dir) in [
            (BrowserSource::Bundled, &self.bundled_dir),
            (BrowserSource::Provisioned, &self.provisioned_dir),
        ] {
            if let Some(d) = dir {
                out.extend(in_unpacked(d).map(|p| (src, p)));
            }
        }
        out.extend(
            system_candidates()
                .into_iter()
                .map(|p| (BrowserSource::System, p)),
        );
        out.extend(
            per_user_candidates()
                .into_iter()
                .map(|p| (BrowserSource::PerUser, p)),
        );
        out.extend(
            packaged_candidates()
                .into_iter()
                .map(|p| (BrowserSource::Packaged, p)),
        );
        out.extend(path_candidates().into_iter().map(|p| (BrowserSource::Path, p)));
        out
    }

    /// The first candidate that exists, and where it came from (the settings page and `doctor` show this).
    pub fn find_with_source(&self) -> Option<(BrowserSource, PathBuf)> {
        self.candidates().into_iter().find(|(src, p)| {
            if *src == BrowserSource::Path {
                p.is_file()
            } else {
                p.exists()
            }
        })
    }

    pub fn find(&self) -> Option<PathBuf> {
        self.find_with_source().map(|(_, p)| p)
    }

    pub fn args(&self, proxy: SocketAddr, spki: &str) -> Vec<String> {
        let host = if proxy.ip().is_unspecified() {
            "127.0.0.1".to_string()
        } else {
            proxy.ip().to_string()
        };
        let host = if host.contains(':') {
            format!("[{host}]")
        } else {
            host
        };
        vec![
            format!("--user-data-dir={}", self.profile_dir.display()),
            format!("--proxy-server=http://{host}:{}", proxy.port()),
            // Send loopback through the proxy too (Chromium bypasses it by default).
            "--proxy-bypass-list=<-loopback>".into(),
            format!("--ignore-certificate-errors-spki-list={spki}"),
            "--no-first-run".into(),
            "--no-default-browser-check".into(),
            "--disable-background-networking".into(),
            "--disable-component-update".into(),
            "--disable-sync".into(),
            "--disable-domain-reliability".into(),
            "--metrics-recording-only".into(),
            "--disable-features=OptimizationHints,MediaRouter,Translate,AutofillServerCommunication".into(),
            "about:blank".into(),
        ]
    }

    /// Start the browser detached. Returns a short description for the audit log.
    pub fn launch(&self, proxy: SocketAddr, spki: &str) -> Result<String, String> {
        let bin = self.find().ok_or(
            "no Chromium-based browser found: install Chromium or Chrome, set browser.path in the config, \
             or set BOSUN_BROWSER",
        )?;
        std::fs::create_dir_all(&self.profile_dir)
            .map_err(|e| format!("cannot create the browser profile: {e}"))?;
        // Clean environment: the browser loads hostile pages and must not hold BOSUN_DATA_KEY.
        clean_command(&bin)
            .args(self.args(proxy, spki))
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| format!("cannot start {}: {e}", bin.display()))?;
        Ok(bin.display().to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn args_pin_the_ca_and_proxy_loopback() {
        let b = BrowserLauncher {
            explicit: None,
            bundled_dir: None,
            provisioned_dir: None,
            profile_dir: "/tmp/p".into(),
            no_sandbox: false,
        };
        let a = b.args("0.0.0.0:8080".parse().unwrap(), "abc=");
        assert!(a.contains(&"--proxy-server=http://127.0.0.1:8080".to_string()));
        assert!(a.contains(&"--ignore-certificate-errors-spki-list=abc=".to_string()));
        assert!(a.iter().any(|x| x == "--proxy-bypass-list=<-loopback>"));
        assert!(
            a.iter().any(|x| x.starts_with("--user-data-dir=")),
            "the SPKI flag only works with a separate profile"
        );
    }

    fn launcher(
        explicit: Option<PathBuf>,
        bundled: Option<PathBuf>,
        prov: Option<PathBuf>,
    ) -> BrowserLauncher {
        BrowserLauncher {
            explicit,
            bundled_dir: bundled,
            provisioned_dir: prov,
            profile_dir: "/tmp/p".into(),
            no_sandbox: false,
        }
    }

    fn touch(dir: &Path, rel: &str) -> PathBuf {
        let p = dir.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(&p, b"").unwrap();
        p
    }

    #[test]
    fn an_explicit_browser_is_the_only_one_tried() {
        let d = tempfile::tempdir().unwrap();
        let bundled = touch(d.path(), "b/chrome");
        let l = launcher(Some("/nonexistent/chrome".into()), Some(d.path().join("b")), None);
        // Set but missing: no fallback to another browser (a typo must not silently launch something else).
        assert_eq!(l.candidates().len(), 1);
        assert_eq!(l.find(), None);
        assert!(bundled.exists());
    }

    #[test]
    fn bundled_comes_before_downloaded_and_both_before_the_system() {
        let d = tempfile::tempdir().unwrap();
        let bundled = touch(d.path(), "bundled/chrome-linux64/chrome");
        let prov = touch(d.path(), "prov/chrome-linux64/chrome");
        let l = launcher(None, Some(d.path().join("bundled")), Some(d.path().join("prov")));
        if std::env::var_os("BOSUN_BROWSER").is_none() {
            assert_eq!(l.find_with_source(), Some((BrowserSource::Bundled, bundled)));
            let l = launcher(None, None, Some(d.path().join("prov")));
            assert_eq!(l.find_with_source(), Some((BrowserSource::Provisioned, prov)));
            let order: Vec<_> = launcher(None, Some("/b".into()), Some("/p".into()))
                .candidates()
                .into_iter()
                .map(|(s, _)| s)
                .collect();
            let first = |s| order.iter().position(|x| *x == s);
            assert!(first(BrowserSource::Bundled) < first(BrowserSource::Provisioned));
            assert!(
                first(BrowserSource::Provisioned)
                    < first(BrowserSource::System)
                        .or(first(BrowserSource::PerUser))
                        .or(first(BrowserSource::Packaged))
                        .or(first(BrowserSource::Path))
            );
        }
    }

    #[test]
    fn snap_and_flatpak_chromium_are_searched_on_linux() {
        let l = launcher(None, None, None);
        let c = l.candidates();
        if cfg!(target_os = "linux") && std::env::var_os("BOSUN_BROWSER").is_none() {
            assert!(c.contains(&(BrowserSource::Packaged, "/snap/bin/chromium".into())));
            assert!(
                c.iter().any(|(s, p)| *s == BrowserSource::Packaged
                    && p.ends_with("exports/bin/org.chromium.Chromium"))
            );
        }
    }
}
