//! Desktop update rules (WP-22, `docs/desktop-updates.md`): who owns the install, whether updates are allowed, and
//! whether a feed entry may be offered.
//!
//! Nothing here touches the network, the webview or Tauri, so every rule is unit tested. The signature check and the
//! download belong to the updater plugin; this module decides whether it is allowed to run at all, and refuses
//! offers that the design forbids (a downgrade, a platform with no entry, a file URL outside the release host).

#![allow(dead_code)] // wired in by the updater slice that follows (WP-22)

use std::cmp::Ordering;
use std::path::Path;

use serde::Deserialize;

/// The one place the feed and its files may come from. A feed entry whose URL does not start with one of these is
/// refused, whatever its signature says.
pub const ALLOWED_URL_PREFIXES: &[&str] = &["https://github.com/MacLeodTech/Bosun/releases/"];

/// The stable feed URL, compiled in.
pub const FEED_URL: &str =
    "https://github.com/MacLeodTech/Bosun/releases/latest/download/bosun-desktop-update.json";

/// Who updates the files of this install.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InstallKind {
    /// A deb or rpm: the package manager owns the files, so the app never updates itself.
    Package,
    /// A Linux AppImage: the updater replaces the one file.
    AppImage,
    /// Windows setup, macOS app, or anything else the app can replace.
    SelfManaged,
}

/// Decide the install kind from the executable's path and whether `APPIMAGE` is set.
pub fn install_kind(exe: &Path, appimage_env: bool) -> InstallKind {
    if appimage_env {
        return InstallKind::AppImage;
    }
    if cfg!(target_os = "linux") && (exe.starts_with("/usr/bin") || exe.starts_with("/usr/lib")) {
        return InstallKind::Package;
    }
    InstallKind::SelfManaged
}

/// What the machine says about updates, before the user's own setting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Machine {
    /// A policy value is set: `true` allows updates, `false` forbids them. The user cannot change it.
    Policy(bool),
    /// No policy value, but the machine looks managed (domain-joined, MDM-enrolled, or a policy file exists).
    Managed,
    /// Nothing says the machine is managed.
    SelfManaged,
}

/// The verdict, with the reason the settings page shows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decision {
    pub enabled: bool,
    /// The user cannot change it (machine policy).
    pub locked: bool,
    pub reason: &'static str,
}

/// Precedence from the design: package installs never update; then machine policy; then managed-environment
/// detection (off); then the user's setting, which defaults to on for a self-managed install.
pub fn decide(kind: InstallKind, machine: Machine, user: Option<bool>) -> Decision {
    if kind == InstallKind::Package {
        return Decision {
            enabled: false,
            locked: true,
            reason: "installed from a package: update with your package manager",
        };
    }
    match machine {
        Machine::Policy(on) => Decision {
            enabled: on,
            locked: true,
            reason: if on {
                "allowed by machine policy"
            } else {
                "turned off by machine policy"
            },
        },
        Machine::Managed => Decision {
            enabled: user == Some(true),
            locked: false,
            reason: "this machine looks managed, so updates are off unless you turn them on",
        },
        Machine::SelfManaged => Decision {
            enabled: user.unwrap_or(true),
            locked: false,
            reason: if user.is_some() {
                "your setting"
            } else {
                "default for a self-managed install"
            },
        },
    }
}

/// Linux `/etc/bosun/policy.toml`: `auto_update = false`. The file existing at all means a managed machine; a file
/// that cannot be read as TOML or has no `auto_update` is still a managed machine, with no value.
pub fn parse_policy_file(text: &str) -> Machine {
    #[derive(Deserialize)]
    struct P {
        auto_update: Option<bool>,
    }
    match toml::from_str::<P>(text) {
        Ok(P { auto_update: Some(b) }) => Machine::Policy(b),
        _ => Machine::Managed,
    }
}

/// The text of `reg query HKLM\Software\Policies\Bosun /v AutoUpdate`: `AutoUpdate    REG_DWORD    0x0`.
pub fn parse_reg_query(out: &str) -> Option<bool> {
    let line = out.lines().find(|l| l.trim_start().starts_with("AutoUpdate"))?;
    let v = line.split_whitespace().last()?;
    let n = match v.strip_prefix("0x") {
        Some(h) => u32::from_str_radix(h, 16).ok()?,
        None => v.parse().ok()?,
    };
    Some(n != 0)
}

/// The text of `defaults read "/Library/Managed Preferences/dev.bosun.desktop" AutoUpdate`: `0` or `1`.
pub fn parse_defaults_read(out: &str) -> Option<bool> {
    match out.trim() {
        "0" | "false" | "NO" => Some(false),
        "1" | "true" | "YES" => Some(true),
        _ => None,
    }
}

/// Read the machine's policy. Each platform asks its own store; anything that cannot be read counts as no value.
pub fn read_machine() -> Machine {
    #[cfg(target_os = "linux")]
    {
        match std::fs::read_to_string("/etc/bosun/policy.toml") {
            Ok(t) => return parse_policy_file(&t),
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Machine::Managed,
            Err(_) => {}
        }
    }
    #[cfg(windows)]
    {
        let out = std::process::Command::new("reg")
            .args(["query", r"HKLM\Software\Policies\Bosun", "/v", "AutoUpdate"])
            .output();
        if let Some(b) = out
            .ok()
            .and_then(|o| parse_reg_query(&String::from_utf8_lossy(&o.stdout)))
        {
            return Machine::Policy(b);
        }
        // A domain-joined machine names a domain that is not its own name.
        let (dom, host) = (
            std::env::var("USERDOMAIN").unwrap_or_default(),
            std::env::var("COMPUTERNAME").unwrap_or_default(),
        );
        if !dom.is_empty() && !dom.eq_ignore_ascii_case(&host) {
            return Machine::Managed;
        }
    }
    #[cfg(target_os = "macos")]
    {
        let out = std::process::Command::new("defaults")
            .args([
                "read",
                "/Library/Managed Preferences/dev.bosun.desktop",
                "AutoUpdate",
            ])
            .output();
        if let Some(b) = out
            .ok()
            .and_then(|o| parse_defaults_read(&String::from_utf8_lossy(&o.stdout)))
        {
            return Machine::Policy(b);
        }
        if Path::new("/Library/Managed Preferences")
            .join("dev.bosun.desktop.plist")
            .exists()
        {
            return Machine::Managed;
        }
    }
    Machine::SelfManaged
}

/// The platform key the feed uses, such as `linux-x86_64`.
pub fn platform_key() -> String {
    let os = if cfg!(target_os = "macos") {
        "darwin"
    } else if cfg!(windows) {
        "windows"
    } else {
        "linux"
    };
    format!("{os}-{}", std::env::consts::ARCH)
}

/// A dotted version compared by number, with a `-suffix` (a pre-release) sorting below the plain release.
pub fn compare_versions(a: &str, b: &str) -> Option<Ordering> {
    fn split(v: &str) -> Option<(Vec<u64>, bool)> {
        let v = v.trim().trim_start_matches('v');
        let (core, pre) = match v.split_once('-') {
            Some((c, _)) => (c, true),
            None => (v, false),
        };
        let nums = core
            .split('.')
            .map(|p| p.parse().ok())
            .collect::<Option<Vec<u64>>>()?;
        (!nums.is_empty()).then_some((nums, pre))
    }
    let (an, ap) = split(a)?;
    let (bn, bp) = split(b)?;
    let n = an.len().max(bn.len());
    for i in 0..n {
        let (x, y) = (an.get(i).copied().unwrap_or(0), bn.get(i).copied().unwrap_or(0));
        if x != y {
            return Some(x.cmp(&y));
        }
    }
    // Equal numbers: a pre-release is lower than the release.
    Some(bp.cmp(&ap))
}

#[derive(Debug, Deserialize)]
pub struct Feed {
    pub version: String,
    #[serde(default)]
    pub notes: String,
    #[serde(default)]
    pub platforms: std::collections::BTreeMap<String, FeedFile>,
}

#[derive(Debug, Deserialize)]
pub struct FeedFile {
    pub url: String,
    pub signature: String,
}

/// An update worth showing.
#[derive(Debug, PartialEq, Eq)]
pub struct Offer {
    pub version: String,
    pub notes: String,
    pub url: String,
}

/// Why a feed gave no offer. `Current` is not an error; the others are logged and audited.
#[derive(Debug, PartialEq, Eq)]
pub enum Refusal {
    /// The feed's version is the app's own or older: nothing to do, and a downgrade is never offered.
    Current,
    BadFeed(String),
    NoPlatform(String),
    ForeignUrl(String),
    NoSignature,
}

/// Judge a feed against the running version and platform. The signature itself is verified later by the plugin;
/// here it must at least be present.
pub fn offer(feed_json: &str, current: &str, platform: &str) -> Result<Offer, Refusal> {
    let feed: Feed = serde_json::from_str(feed_json).map_err(|e| Refusal::BadFeed(e.to_string()))?;
    match compare_versions(&feed.version, current) {
        None => {
            return Err(Refusal::BadFeed(format!(
                "version {:?} is not a version",
                feed.version
            )));
        }
        Some(Ordering::Less | Ordering::Equal) => return Err(Refusal::Current),
        Some(Ordering::Greater) => {}
    }
    let file = feed
        .platforms
        .get(platform)
        .ok_or_else(|| Refusal::NoPlatform(platform.to_string()))?;
    if !ALLOWED_URL_PREFIXES.iter().any(|p| file.url.starts_with(p)) {
        return Err(Refusal::ForeignUrl(file.url.clone()));
    }
    if file.signature.trim().is_empty() {
        return Err(Refusal::NoSignature);
    }
    Ok(Offer {
        version: feed.version,
        notes: feed.notes,
        url: file.url.clone(),
    })
}

/// The same refusals as `offer`, for an update the plugin has already fetched and matched to this platform: the
/// version must be newer than the app's and the file must come from the release host.
pub fn vet(current: &str, version: &str, url: &str) -> Result<(), Refusal> {
    match compare_versions(version, current) {
        None => return Err(Refusal::BadFeed(format!("version {version:?} is not a version"))),
        Some(Ordering::Less | Ordering::Equal) => return Err(Refusal::Current),
        Some(Ordering::Greater) => {}
    }
    if !ALLOWED_URL_PREFIXES.iter().any(|p| url.starts_with(p)) {
        return Err(Refusal::ForeignUrl(url.to_string()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const URL: &str = "https://github.com/MacLeodTech/Bosun/releases/download/v0.5.0/bosun.AppImage";

    fn feed(version: &str, url: &str, sig: &str) -> String {
        serde_json::json!({ "version": version, "notes": "n",
            "platforms": { "linux-x86_64": { "url": url, "signature": sig } } })
        .to_string()
    }

    #[test]
    fn a_newer_version_for_this_platform_is_offered() {
        let o = offer(&feed("0.5.0", URL, "sig"), "0.4.0", "linux-x86_64").unwrap();
        assert_eq!((o.version.as_str(), o.url.as_str()), ("0.5.0", URL));
    }

    #[test]
    fn the_same_or_an_older_version_is_never_offered() {
        for v in ["0.4.0", "0.3.9", "0.4"] {
            assert_eq!(
                offer(&feed(v, URL, "sig"), "0.4.0", "linux-x86_64"),
                Err(Refusal::Current),
                "{v}"
            );
        }
    }

    #[test]
    fn a_pre_release_is_below_its_release() {
        assert_eq!(compare_versions("0.5.0-rc1", "0.5.0"), Some(Ordering::Less));
        assert_eq!(compare_versions("0.10.0", "0.9.9"), Some(Ordering::Greater));
        assert_eq!(compare_versions("v1.0", "1.0.0"), Some(Ordering::Equal));
        assert_eq!(compare_versions("x", "1.0.0"), None);
    }

    #[test]
    fn a_platform_without_an_entry_is_refused() {
        assert_eq!(
            offer(&feed("0.5.0", URL, "sig"), "0.4.0", "windows-x86_64"),
            Err(Refusal::NoPlatform("windows-x86_64".into()))
        );
    }

    #[test]
    fn a_file_outside_the_release_host_is_refused_whatever_it_says() {
        for u in [
            "http://github.com/MacLeodTech/Bosun/releases/download/v0.5.0/x",
            "https://evil.example/MacLeodTech/Bosun/releases/x",
            "https://github.com/MacLeodTech/Bosun/releases.evil.example/x",
            "https://github.com/Other/Bosun/releases/download/v0.5.0/x",
        ] {
            assert!(
                matches!(
                    offer(&feed("0.5.0", u, "sig"), "0.4.0", "linux-x86_64"),
                    Err(Refusal::ForeignUrl(_))
                ),
                "{u}"
            );
        }
    }

    #[test]
    fn an_entry_with_no_signature_or_a_broken_feed_is_refused() {
        assert_eq!(
            offer(&feed("0.5.0", URL, "  "), "0.4.0", "linux-x86_64"),
            Err(Refusal::NoSignature)
        );
        assert!(matches!(
            offer("{", "0.4.0", "linux-x86_64"),
            Err(Refusal::BadFeed(_))
        ));
        assert!(matches!(
            offer(&feed("soon", URL, "s"), "0.4.0", "linux-x86_64"),
            Err(Refusal::BadFeed(_))
        ));
    }

    #[test]
    fn a_fetched_update_is_vetted_like_a_feed_entry() {
        assert_eq!(vet("0.4.0", "0.5.0", URL), Ok(()));
        assert_eq!(vet("0.5.0", "0.5.0", URL), Err(Refusal::Current));
        assert_eq!(vet("0.5.0", "0.4.0", URL), Err(Refusal::Current));
        assert!(matches!(
            vet("0.4.0", "0.5.0", "https://evil.example/x"),
            Err(Refusal::ForeignUrl(_))
        ));
    }

    #[test]
    fn a_package_install_never_updates_itself_whatever_else_is_set() {
        let d = decide(InstallKind::Package, Machine::Policy(true), Some(true));
        assert!(!d.enabled && d.locked);
    }

    #[test]
    fn machine_policy_beats_the_user_and_cannot_be_changed() {
        let off = decide(InstallKind::SelfManaged, Machine::Policy(false), Some(true));
        assert!(!off.enabled && off.locked);
        let on = decide(InstallKind::AppImage, Machine::Policy(true), Some(false));
        assert!(on.enabled && on.locked);
    }

    #[test]
    fn a_managed_machine_is_off_until_the_user_turns_it_on() {
        assert!(!decide(InstallKind::SelfManaged, Machine::Managed, None).enabled);
        assert!(!decide(InstallKind::SelfManaged, Machine::Managed, Some(false)).enabled);
        let d = decide(InstallKind::SelfManaged, Machine::Managed, Some(true));
        assert!(d.enabled && !d.locked);
    }

    #[test]
    fn a_self_managed_install_defaults_on_and_follows_the_user() {
        assert!(decide(InstallKind::SelfManaged, Machine::SelfManaged, None).enabled);
        assert!(!decide(InstallKind::SelfManaged, Machine::SelfManaged, Some(false)).enabled);
    }

    #[test]
    fn the_install_kind_comes_from_the_path_and_appimage() {
        assert_eq!(
            install_kind(Path::new("/tmp/.mount_x/AppRun"), true),
            InstallKind::AppImage
        );
        assert_eq!(
            install_kind(Path::new("/home/a/Bosun/bosun-desktop"), false),
            InstallKind::SelfManaged
        );
        if cfg!(target_os = "linux") {
            assert_eq!(
                install_kind(Path::new("/usr/bin/bosun-desktop"), false),
                InstallKind::Package
            );
        }
    }

    #[test]
    fn policy_text_from_each_platform_is_read() {
        assert_eq!(parse_policy_file("auto_update = false\n"), Machine::Policy(false));
        assert_eq!(parse_policy_file("auto_update = true"), Machine::Policy(true));
        // The file exists, so the machine is managed, even when it says nothing about updates or is broken.
        assert_eq!(parse_policy_file("other = 1"), Machine::Managed);
        assert_eq!(parse_policy_file("auto_update = ["), Machine::Managed);
        assert_eq!(
            parse_reg_query(
                "\nHKEY_LOCAL_MACHINE\\Software\\Policies\\Bosun\n    AutoUpdate    REG_DWORD    0x0\n"
            ),
            Some(false)
        );
        assert_eq!(parse_reg_query("    AutoUpdate    REG_DWORD    0x1"), Some(true));
        assert_eq!(
            parse_reg_query("ERROR: The system was unable to find the specified registry key"),
            None
        );
        assert_eq!(parse_defaults_read("0\n"), Some(false));
        assert_eq!(parse_defaults_read("1\n"), Some(true));
        assert_eq!(
            parse_defaults_read("The domain/default pair does not exist"),
            None
        );
    }
}
