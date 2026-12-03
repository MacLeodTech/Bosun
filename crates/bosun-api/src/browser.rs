//! Launching a Chromium-family browser that is already set up to use the proxy.
//!
//! The browser gets its own profile directory (separate from the user's everyday profile), the proxy for every
//! scheme including loopback, and `--ignore-certificate-errors-spki-list` with our CA's key hash, so it accepts
//! our certificates without the CA being installed anywhere on the system. Background Google services are
//! switched off so they don't fill history with noise. The address bar's search suggestions (a request to the search
//! engine for every keystroke, which also tells it what was typed) are turned off in the profile's own preferences.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;

use serde::Serialize;
use utoipa::ToSchema;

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
    /// Downloads the pinned Chrome for Testing into `provisioned_dir` (the `bosun` crate provides it; none in tests
    /// and in the library on its own).
    pub installer: Option<Arc<dyn BrowserInstaller>>,
}

/// The Chrome for Testing build this Bosun version knows how to download.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PinnedBrowser {
    pub version: String,
    pub platform: String,
    pub size: u64,
}

/// Where an install is: running, or how the last one ended.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct InstallState {
    pub running: bool,
    pub error: Option<String>,
}

/// What `bosun-api` needs from the code that downloads a browser, which lives in the `bosun` crate.
pub trait BrowserInstaller: std::fmt::Debug + Send + Sync {
    /// The pinned build for this machine; none when Chrome for Testing has no build for it.
    fn pinned(&self) -> Option<PinnedBrowser>;
    /// Start the download in the background. Fails at once when one is already running or this platform has no build.
    fn start_install(&self) -> Result<(), String>;
    fn state(&self) -> InstallState;
}

/// What `GET /browser` returns: which browser would be used, and whether a newer one can be downloaded.
#[derive(Debug, Clone, Default, Serialize, ToSchema)]
pub struct BrowserInfo {
    /// Where the browser was found: `configured`, `bundled`, `downloaded`, `system`, `per_user`, `packaged` or `path`.
    /// None when no browser was found.
    pub source: Option<String>,
    pub path: Option<String>,
    /// The version, known only for a browser Bosun downloaded.
    pub version: Option<String>,
    /// The Chrome for Testing version this Bosun can download (none when there is no build for this platform).
    pub pinned_version: Option<String>,
    /// The pinned version is newer than the downloaded browser (an unknown version counts as older).
    pub pinned_newer: bool,
    /// The download is available (a build exists and the server can install it).
    pub can_install: bool,
    /// Size of the download in bytes.
    pub download_bytes: Option<u64>,
    pub installing: bool,
    /// Why the last download failed.
    pub install_error: Option<String>,
}

/// True when dotted version `a` is newer than `b`, comparing numeric parts left to right. A part that is not a
/// number counts as 0.
pub fn version_newer(a: &str, b: &str) -> bool {
    let parts = |v: &str| -> Vec<u64> { v.trim().split('.').map(|p| p.parse().unwrap_or(0)).collect() };
    let (a, b) = (parts(a), parts(b));
    for i in 0..a.len().max(b.len()) {
        let (x, y) = (a.get(i).copied().unwrap_or(0), b.get(i).copied().unwrap_or(0));
        if x != y {
            return x > y;
        }
    }
    false
}

impl BrowserSource {
    pub fn as_str(self) -> &'static str {
        match self {
            BrowserSource::Configured => "configured",
            BrowserSource::Bundled => "bundled",
            BrowserSource::Provisioned => "downloaded",
            BrowserSource::System => "system",
            BrowserSource::PerUser => "per_user",
            BrowserSource::Packaged => "packaged",
            BrowserSource::Path => "path",
        }
    }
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

/// The preferences a new browser profile starts with (see [`BrowserLauncher::seed_preferences`]).
const SEED_PREFERENCES: &str = r#"{
  "search": { "suggest_enabled": false },
  "alternate_error_pages": { "enabled": false },
  "net": { "network_prediction_options": 2 }
}
"#;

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

    /// What the settings page shows (see [`BrowserInfo`]).
    pub fn info(&self) -> BrowserInfo {
        let found = self.find_with_source();
        let version = match (&found, &self.provisioned_dir) {
            (Some((BrowserSource::Provisioned, _)), Some(d)) => std::fs::read_to_string(d.join("VERSION"))
                .ok()
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty()),
            _ => None,
        };
        let pinned = self.installer.as_ref().and_then(|i| i.pinned());
        let state = self.installer.as_ref().map(|i| i.state()).unwrap_or_default();
        // Only a browser Bosun downloaded is replaced by a newer pin; a system or configured one is the user's.
        let pinned_newer = match (&found, &pinned) {
            (Some((BrowserSource::Provisioned, _)), Some(p)) => match &version {
                Some(v) => version_newer(&p.version, v),
                None => true,
            },
            _ => false,
        };
        BrowserInfo {
            source: found.as_ref().map(|(s, _)| s.as_str().to_string()),
            path: found.as_ref().map(|(_, p)| p.display().to_string()),
            version,
            pinned_version: pinned.as_ref().map(|p| p.version.clone()),
            pinned_newer,
            can_install: pinned.is_some() && self.provisioned_dir.is_some(),
            download_bytes: pinned.as_ref().map(|p| p.size),
            installing: state.running,
            install_error: state.error,
        }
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

    /// Write the profile's first preferences: the address bar does not ask the search engine for suggestions as the
    /// user types (each keystroke is a request, and a leak of what was typed), no "navigation error" helper pages
    /// are fetched, and pages are not prefetched. Only a profile that has none yet is touched, so a change the
    /// user makes in the browser's own settings stays. Everything stays inside the profile directory.
    pub fn seed_preferences(&self) -> std::io::Result<()> {
        let dir = self.profile_dir.join("Default");
        let file = dir.join("Preferences");
        if file.exists() {
            return Ok(());
        }
        std::fs::create_dir_all(&dir)?;
        std::fs::write(&file, SEED_PREFERENCES)
    }

    /// Start the browser detached. Returns a short description for the audit log.
    pub fn launch(&self, proxy: SocketAddr, spki: &str) -> Result<String, String> {
        let bin = self.find().ok_or(
            "no Chromium-based browser found: install Chromium or Chrome, set browser.path in the config, \
             or set BOSUN_BROWSER",
        )?;
        std::fs::create_dir_all(&self.profile_dir)
            .map_err(|e| format!("cannot create the browser profile: {e}"))?;
        // Not fatal: without it the browser still works, it only sends suggestion requests.
        let _ = self.seed_preferences();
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
            installer: None,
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

    #[test]
    fn a_new_profile_starts_with_search_suggestions_off_and_an_existing_one_is_left_alone() {
        let dir = tempfile::tempdir().unwrap();
        let b = BrowserLauncher {
            explicit: None,
            bundled_dir: None,
            provisioned_dir: None,
            profile_dir: dir.path().join("profile"),
            no_sandbox: false,
            installer: None,
        };
        b.seed_preferences().unwrap();
        let file = dir.path().join("profile/Default/Preferences");
        let v: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&file).unwrap()).unwrap();
        assert_eq!(v["search"]["suggest_enabled"], false);
        assert_eq!(v["alternate_error_pages"]["enabled"], false);
        // The user turns suggestions back on in the browser; the next launch must not undo it.
        std::fs::write(&file, r#"{"search":{"suggest_enabled":true}}"#).unwrap();
        b.seed_preferences().unwrap();
        assert!(std::fs::read_to_string(&file).unwrap().contains("true"));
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
            installer: None,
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

    #[derive(Debug)]
    struct Fake(Option<PinnedBrowser>, InstallState);
    impl BrowserInstaller for Fake {
        fn pinned(&self) -> Option<PinnedBrowser> {
            self.0.clone()
        }
        fn start_install(&self) -> Result<(), String> {
            Ok(())
        }
        fn state(&self) -> InstallState {
            self.1.clone()
        }
    }

    fn pin(v: &str) -> Option<PinnedBrowser> {
        Some(PinnedBrowser {
            version: v.into(),
            platform: "linux64".into(),
            size: 7,
        })
    }

    #[test]
    fn versions_compare_by_number_not_by_text() {
        assert!(version_newer("158.0.8127.88", "158.0.8127.9"));
        assert!(version_newer("159.0.0.0", "158.9.9.9"));
        assert!(!version_newer("158.0.8127.88", "158.0.8127.88"));
        assert!(!version_newer("158.0", "158.0.0.1"));
        assert!(version_newer("158.1", "158.0.9"));
    }

    #[test]
    fn info_says_a_newer_pin_is_available_only_for_a_downloaded_browser() {
        if std::env::var_os("BOSUN_BROWSER").is_some() {
            return;
        }
        let d = tempfile::tempdir().unwrap();
        touch(d.path(), "prov/chrome-linux64/chrome");
        let mut l = launcher(None, None, Some(d.path().join("prov")));
        l.installer = Some(Arc::new(Fake(pin("158.0.8127.88"), InstallState::default())));
        // No VERSION file: the download predates version files, so the pin counts as newer.
        let i = l.info();
        assert_eq!(i.source.as_deref(), Some("downloaded"));
        assert!(i.version.is_none() && i.pinned_newer && i.can_install);
        assert_eq!(i.pinned_version.as_deref(), Some("158.0.8127.88"));
        std::fs::write(d.path().join("prov/VERSION"), "157.0.1.1\n").unwrap();
        let i = l.info();
        assert_eq!(i.version.as_deref(), Some("157.0.1.1"));
        assert!(i.pinned_newer);
        std::fs::write(d.path().join("prov/VERSION"), "158.0.8127.88\n").unwrap();
        assert!(!l.info().pinned_newer);
        std::fs::write(d.path().join("prov/VERSION"), "159.0.0.1\n").unwrap();
        assert!(!l.info().pinned_newer, "never offers a downgrade");
    }

    #[test]
    fn info_without_a_download_or_an_installer() {
        if std::env::var_os("BOSUN_BROWSER").is_some() {
            return;
        }
        let d = tempfile::tempdir().unwrap();
        let mut l = launcher(None, None, Some(d.path().join("prov")));
        l.installer = Some(Arc::new(Fake(
            pin("158.0.8127.88"),
            InstallState {
                running: true,
                error: Some("boom".into()),
            },
        )));
        let i = l.info();
        if i.source.is_none() {
            assert!(
                !i.pinned_newer,
                "nothing downloaded: offer it, don't call it an update"
            );
        }
        assert!(i.can_install && i.installing);
        assert_eq!(i.install_error.as_deref(), Some("boom"));
        l.installer = None;
        let i = l.info();
        assert!(!i.can_install && i.pinned_version.is_none() && !i.installing);
    }

    #[test]
    fn a_configured_browser_is_reported_and_never_called_outdated() {
        let d = tempfile::tempdir().unwrap();
        let p = touch(d.path(), "mine/chrome");
        let mut l = launcher(Some(p.clone()), None, None);
        l.installer = Some(Arc::new(Fake(pin("999.0.0.0"), InstallState::default())));
        let i = l.info();
        assert_eq!(i.source.as_deref(), Some("configured"));
        assert_eq!(i.path.as_deref(), Some(p.to_str().unwrap()));
        assert!(!i.pinned_newer && i.version.is_none());
    }
}
