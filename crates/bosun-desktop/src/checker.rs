//! The update check (WP-22): runs in the shell's own process, never in the webview, and only reports.
//!
//! It writes two files to the data directory:
//! - `desktop-update.json`: the latest verdict, which the engine serves read-only at `GET /api/v1/desktop/update`;
//! - `desktop-update-events.jsonl`: one line per check or refusal, which the engine copies into its audit log.
//!
//! With updates off the app makes no request at all. The policy and the refusal rules are in `update`; the signature
//! of a file is verified by the updater plugin, which refuses to install a file that does not match the compiled-in
//! public key. Installing (`install`) is started only by a request on the focus socket, after a click in the UI.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::{Value, json};
use tauri::AppHandle;
use tauri_plugin_updater::UpdaterExt;

use crate::update::{self, Decision, FEED_URL, Refusal};

pub const STATUS_FILE: &str = "desktop-update.json";
pub const EVENTS_FILE: &str = "desktop-update-events.jsonl";
pub const SETTINGS_FILE: &str = "desktop-settings.json";

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// The user's own switch, from `desktop-settings.json` (`{"check_updates": false}`); `None` when never set.
pub fn user_setting(data: &Path) -> Option<bool> {
    let text = std::fs::read_to_string(data.join(SETTINGS_FILE)).ok()?;
    serde_json::from_str::<Value>(&text)
        .ok()?
        .get("check_updates")?
        .as_bool()
}

/// Write a file the engine reads: to a temporary name first, so a reader never sees half of it.
fn write_atomic(path: &Path, body: &str) {
    let tmp = path.with_extension("tmp");
    if std::fs::write(&tmp, body).is_ok() {
        let _ = std::fs::rename(&tmp, path);
    }
}

fn event(data: &Path, action: &str, detail: &str) {
    tracing::info!(action, detail, "desktop update");
    let line = json!({ "at": now(), "action": action, "detail": detail }).to_string();
    if let Ok(mut f) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(data.join(EVENTS_FILE))
    {
        let _ = writeln!(f, "{line}");
    }
}

fn status(data: &Path, d: &Decision, current: &str, available: Option<(&str, &str)>, error: Option<&str>) {
    let v = json!({
        "enabled": d.enabled,
        "locked": d.locked,
        "reason": d.reason,
        "current": current,
        "checked_at": now(),
        "available": available.map(|(v, n)| json!({ "version": v, "notes": n })),
        "error": error,
    });
    write_atomic(&data.join(STATUS_FILE), &v.to_string());
}

/// Decide, record the decision, and (if allowed) check once in the background and then about every day.
pub fn start(app: &AppHandle, data: PathBuf) {
    let current = app.package_info().version.to_string();
    let exe = std::env::current_exe().unwrap_or_default();
    let kind = update::install_kind(&exe, std::env::var_os("APPIMAGE").is_some());
    let decision = update::decide(kind, update::read_machine(), user_setting(&data));
    if !decision.enabled {
        status(&data, &decision, &current, None, None);
        return;
    }
    let app = app.clone();
    tauri::async_runtime::spawn(async move {
        loop {
            // The setting is read again each round, so turning it off takes effect without a restart.
            let d = update::decide(kind, update::read_machine(), user_setting(&data));
            if d.enabled {
                check_once(&app, &data, &d, &current).await;
            } else {
                status(&data, &d, &current, None, None);
            }
            tokio_sleep(Duration::from_secs(24 * 3600)).await;
        }
    });
}

async fn tokio_sleep(d: Duration) {
    tauri::async_runtime::spawn_blocking(move || std::thread::sleep(d))
        .await
        .ok();
}

/// Ask the feed whether there is a newer release for this platform. The plugin matches the platform and compares
/// versions; `update::vet` then applies our own refusals.
async fn fetch(app: &AppHandle) -> Result<Option<tauri_plugin_updater::Update>, String> {
    fetch_from(app, FEED_URL.parse().map_err(|e| format!("bad feed URL: {e}"))?).await
}

async fn fetch_from<R: tauri::Runtime>(
    app: &AppHandle<R>,
    endpoint: tauri::Url,
) -> Result<Option<tauri_plugin_updater::Update>, String> {
    let updater = app
        .updater_builder()
        .endpoints(vec![endpoint])
        .map_err(|e| e.to_string())?
        .timeout(Duration::from_secs(20))
        .build()
        .map_err(|e| e.to_string())?;
    updater.check().await.map_err(|e| e.to_string())
}

static INSTALLING: AtomicBool = AtomicBool::new(false);

/// Download, verify and install the newest release, then restart. Runs only when asked (the click in the UI), never
/// from the daily check. Every step, and every refusal, is an event for the audit log. The plugin checks the file's
/// signature against the compiled-in public key before it touches the installed app, so a bad or truncated file
/// ends here with an event and nothing changed.
pub async fn install(app: &AppHandle, data: &Path) {
    if INSTALLING.swap(true, Ordering::SeqCst) {
        event(data, "update.install_failed", "an install is already running");
        return;
    }
    let current = app.package_info().version.to_string();
    let exe = std::env::current_exe().unwrap_or_default();
    let kind = update::install_kind(&exe, std::env::var_os("APPIMAGE").is_some());
    let d = update::decide(kind, update::read_machine(), user_setting(data));
    let outcome = async {
        if !d.enabled {
            return Err(format!("updates are off: {}", d.reason));
        }
        let u = fetch(app)
            .await?
            .ok_or_else(|| "there is no newer release".to_string())?;
        update::may_install(&d, &current, &u.version, u.download_url.as_str())?;
        event(data, "update.install_started", &u.version);
        u.download_and_install(|_, _| {}, || {})
            .await
            .map_err(|e| format!("{}: {e}", u.version))?;
        Ok(u.version.clone())
    }
    .await;
    match outcome {
        Ok(v) => {
            event(data, "update.installed", &v);
            // Does not return: the new version starts in its place.
            app.restart();
        }
        Err(e) => {
            event(data, "update.install_failed", &e);
            INSTALLING.store(false, Ordering::SeqCst);
        }
    }
}

async fn check_once(app: &AppHandle, data: &Path, d: &Decision, current: &str) {
    let result = fetch(app).await;
    match result {
        Err(e) => {
            event(data, "update.check_failed", &e);
            status(data, d, current, None, Some(&e));
        }
        Ok(None) => {
            event(data, "update.check", "up to date");
            status(data, d, current, None, None);
        }
        Ok(Some(u)) => match update::vet(current, &u.version, u.download_url.as_str()) {
            Ok(()) => {
                event(data, "update.available", &u.version);
                status(
                    data,
                    d,
                    current,
                    Some((&u.version, u.body.as_deref().unwrap_or(""))),
                    None,
                );
            }
            Err(Refusal::Current) => {
                event(data, "update.check", "up to date");
                status(data, d, current, None, None);
            }
            Err(r) => {
                let why = format!("refused {}: {r:?}", u.version);
                event(data, "update.refused", &why);
                status(data, d, current, None, Some(&why));
            }
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_user_setting_is_read_from_the_data_directory() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(user_setting(dir.path()), None);
        std::fs::write(dir.path().join(SETTINGS_FILE), r#"{"check_updates": false}"#).unwrap();
        assert_eq!(user_setting(dir.path()), Some(false));
        std::fs::write(dir.path().join(SETTINGS_FILE), "not json").unwrap();
        assert_eq!(user_setting(dir.path()), None);
    }

    #[test]
    fn a_status_is_written_whole_and_events_are_appended() {
        let dir = tempfile::tempdir().unwrap();
        let d = update::decide(update::InstallKind::Package, update::Machine::SelfManaged, None);
        status(dir.path(), &d, "0.4.0", None, None);
        let v: Value =
            serde_json::from_str(&std::fs::read_to_string(dir.path().join(STATUS_FILE)).unwrap()).unwrap();
        assert_eq!(
            (
                v["enabled"].as_bool(),
                v["locked"].as_bool(),
                v["current"].as_str()
            ),
            (Some(false), Some(true), Some("0.4.0"))
        );
        event(dir.path(), "update.check", "a");
        event(dir.path(), "update.refused", "b");
        let lines = std::fs::read_to_string(dir.path().join(EVENTS_FILE)).unwrap();
        assert_eq!(lines.lines().count(), 2);
    }

    // The plugin does the signature check; these tests run it for real against a local server, with a throwaway
    // key (`tests-fixtures/`, public half only) and the same settings as `tauri.conf.json`. The first test is the
    // control: a good update goes through, so the refusals after it are refusals for their own reason.
    mod plugin {
        use super::*;
        use std::io::{Read, Write};
        use std::net::TcpListener;

        const PUB: &str = include_str!("../tests-fixtures/test-key.pub");
        const NEW: &[u8] = include_bytes!("../tests-fixtures/new.bin");
        const NEW_SIG: &str = include_str!("../tests-fixtures/new.bin.sig");
        const UNVERSIONED: &[u8] = include_bytes!("../tests-fixtures/unversioned.bin");
        const UNVERSIONED_SIG: &str = include_str!("../tests-fixtures/unversioned.bin.sig");
        const OLD: &[u8] = include_bytes!("../tests-fixtures/old.bin");
        const OLD_SIG: &str = include_str!("../tests-fixtures/old.bin.sig");
        const TARGET: &str = "testos-x86_64";

        /// How the server answers a request for the file.
        #[derive(Clone, Copy)]
        enum Serve {
            Whole,
            /// The first half, with a Content-Length that says so: a file that was cut before it was signed.
            CutShort,
            /// A Content-Length for the whole file, then the connection ends half way.
            Dropped,
        }

        fn feed(port: u16, version: &str, platform: &str, signature: &str) -> String {
            json!({ "version": version, "notes": "n", "platforms": { platform: {
                "url": format!("http://127.0.0.1:{port}/file"), "signature": signature } } })
            .to_string()
        }

        fn app(version: &str) -> tauri::App<tauri::test::MockRuntime> {
            let mut ctx = tauri::test::mock_context(tauri::test::noop_assets());
            ctx.config_mut().plugins.0.insert(
                "updater".into(),
                json!({ "pubkey": PUB.trim(), "endpoints": [], "dangerousInsecureTransportProtocol": true,
                        "requireSignedVersion": true }),
            );
            ctx.package_info_mut().version = version.parse().unwrap();
            tauri::test::mock_builder()
                .plugin(tauri_plugin_updater::Builder::new().target(TARGET).build())
                .build(ctx)
                .unwrap()
        }

        /// Check against a server, then download: what the install does after its own vetting.
        fn run_on(port: u16) -> Result<Vec<u8>, String> {
            run_as("0.5.0", port)
        }

        fn run_as(running: &str, port: u16) -> Result<Vec<u8>, String> {
            let app = app(running);
            let url: tauri::Url = format!("http://127.0.0.1:{port}/feed.json").parse().unwrap();
            tauri::async_runtime::block_on(async {
                let u = fetch_from(app.handle(), url)
                    .await?
                    .ok_or_else(|| "no update".to_string())?;
                u.download(|_, _| {}, || {}).await.map_err(|e| e.to_string())
            })
        }

        /// Start a server whose feed names its own port, and return the port.
        fn start(version: &str, platform: &str, sig: &str, file: &[u8], how: Serve) -> u16 {
            let l = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
            let port = l.local_addr().unwrap().port();
            let (feed, file) = (feed(port, version, platform, sig), file.to_vec());
            std::thread::spawn(move || {
                for mut c in l.incoming().flatten() {
                    let mut buf = [0u8; 2048];
                    let n = c.read(&mut buf).unwrap_or(0);
                    let first = String::from_utf8_lossy(&buf[..n]);
                    let is_feed = first
                        .split_whitespace()
                        .nth(1)
                        .is_some_and(|p| p.starts_with("/feed.json"));
                    let half = file.len() / 2;
                    let (ctype, body, claimed) = if is_feed {
                        ("application/json", feed.clone().into_bytes(), feed.len())
                    } else {
                        match how {
                            Serve::Whole => ("application/octet-stream", file.clone(), file.len()),
                            Serve::CutShort => ("application/octet-stream", file[..half].to_vec(), half),
                            Serve::Dropped => ("application/octet-stream", file[..half].to_vec(), file.len()),
                        }
                    };
                    let head = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: {ctype}\r\nContent-Length: {claimed}\r\nConnection: close\r\n\r\n"
                    );
                    let _ = c.write_all(head.as_bytes());
                    let _ = c.write_all(&body);
                }
            });
            port
        }

        #[test]
        fn a_correctly_signed_newer_update_downloads_and_verifies() {
            let port = start("9.9.9", TARGET, NEW_SIG.trim(), NEW, Serve::Whole);
            assert_eq!(run_on(port).unwrap(), NEW);
        }

        #[test]
        fn a_file_that_does_not_match_its_signature_is_refused() {
            let mut bad = NEW.to_vec();
            bad[3] ^= 1;
            let port = start("9.9.9", TARGET, NEW_SIG.trim(), &bad, Serve::Whole);
            assert!(run_on(port).is_err());
        }

        #[test]
        fn a_truncated_file_is_refused_whether_cut_short_or_dropped() {
            for how in [Serve::CutShort, Serve::Dropped] {
                let port = start("9.9.9", TARGET, NEW_SIG.trim(), NEW, how);
                assert!(run_on(port).is_err());
            }
        }

        #[test]
        fn an_older_signed_release_cannot_be_passed_off_as_a_new_one() {
            // A feed that announces 9.9.9 but points at the genuinely signed 0.9.0 file and its signature.
            let port = start("9.9.9", TARGET, OLD_SIG.trim(), OLD, Serve::Whole);
            assert!(run_on(port).is_err());
        }

        #[test]
        fn a_signature_that_names_no_version_is_refused() {
            // Signed by the right key, but with no version bound to it: the feed's version could be anything.
            let port = start("9.9.9", TARGET, UNVERSIONED_SIG.trim(), UNVERSIONED, Serve::Whole);
            assert!(run_on(port).is_err());
        }

        #[test]
        fn the_same_or_a_lower_version_is_no_update_even_when_genuinely_signed() {
            // Running 9.9.9: the feed offers 9.9.9 (the same) and 0.9.0 (an older release, signed for 0.9.0).
            let same = start("9.9.9", TARGET, NEW_SIG.trim(), NEW, Serve::Whole);
            assert_eq!(run_as("9.9.9", same), Err("no update".to_string()));
            let older = start("0.9.0", TARGET, OLD_SIG.trim(), OLD, Serve::Whole);
            assert_eq!(run_as("9.9.9", older), Err("no update".to_string()));
        }

        #[test]
        fn a_feed_with_no_entry_for_this_platform_gives_no_download() {
            let port = start("9.9.9", "otheros-arm", NEW_SIG.trim(), NEW, Serve::Whole);
            assert!(run_on(port).is_err());
        }
    }
}
