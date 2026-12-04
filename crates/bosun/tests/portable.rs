//! Portable mode: with the marker file beside the program (or `--portable`), every file Bosun writes is in the
//! folder beside the program, and none in the user's profile. An explicit `--data-dir` still wins.

#![allow(clippy::unwrap_used)]

use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// Copying a program and starting processes must not overlap in one test binary: a process forked while another
/// thread still has the copy open for writing holds that file open, and running the copy then fails with "Text file
/// busy".
static FORK_AND_COPY: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn lock() -> std::sync::MutexGuard<'static, ()> {
    FORK_AND_COPY
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// A copy of the program in a folder of its own (a hard link when the file system allows it).
fn program_folder(marker: bool) -> (tempfile::TempDir, PathBuf) {
    let _guard = lock();
    let dir = tempfile::tempdir().unwrap();
    let exe = dir.path().join(if cfg!(windows) { "bosun.exe" } else { "bosun" });
    let src = env!("CARGO_BIN_EXE_bosun");
    if std::fs::hard_link(src, &exe).is_err() {
        std::fs::copy(src, &exe).unwrap();
    }
    if marker {
        std::fs::write(dir.path().join(bosun::portable::MARKER), "").unwrap();
    }
    (dir, exe)
}

/// A command whose "user profile" is the empty folder `home`, so anything written there shows.
fn command(exe: &Path, home: &Path) -> Command {
    let mut c = Command::new(exe);
    c.env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", home)
        .env("USERPROFILE", home)
        .env("APPDATA", home.join("AppData"))
        .env("LOCALAPPDATA", home.join("LocalAppData"))
        .env("XDG_DATA_HOME", home.join("xdg-data"))
        .env("XDG_CONFIG_HOME", home.join("xdg-config"))
        .env("XDG_CACHE_HOME", home.join("xdg-cache"))
        .env("BOSUN_KEYCHAIN", "off");
    c
}

fn empty(dir: &Path) -> bool {
    std::fs::read_dir(dir).unwrap().next().is_none()
}

fn wait_exit(child: &mut std::process::Child, within: Duration) -> Option<std::process::ExitStatus> {
    let end = Instant::now() + within;
    while Instant::now() < end {
        if let Some(s) = child.try_wait().unwrap() {
            return Some(s);
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    None
}

/// Start the engine as a child process, wait for its handshake, then end it by closing its stdin.
fn run_engine(mut c: Command) {
    let mut child = {
        let _guard = lock();
        c.args(["serve", "--embedded"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap()
    };
    let mut line = String::new();
    BufReader::new(child.stdout.as_mut().unwrap())
        .read_line(&mut line)
        .unwrap();
    assert!(line.contains("api_url"), "no handshake: {line:?}");
    drop(child.stdin.take());
    assert!(
        wait_exit(&mut child, Duration::from_secs(20)).is_some(),
        "the engine did not stop"
    );
}

#[test]
fn with_the_marker_all_state_is_beside_the_program_and_nothing_is_in_the_profile() {
    let (prog, exe) = program_folder(true);
    let home = tempfile::tempdir().unwrap();
    run_engine(command(&exe, home.path()));

    let data = prog.path().join(bosun::portable::DIR);
    assert!(data.join("ca").is_dir(), "the CA is beside the program");
    assert!(data.join("projects").is_dir());
    assert!(
        data.join("data.key").is_file(),
        "the key stays in the folder, not the keychain"
    );
    assert!(empty(home.path()), "files were written to the user's profile");
}

#[test]
fn the_flag_does_the_same_without_a_marker() {
    let (prog, exe) = program_folder(false);
    let home = tempfile::tempdir().unwrap();
    let mut c = command(&exe, home.path());
    c.arg("--portable");
    run_engine(c);
    assert!(prog.path().join(bosun::portable::DIR).join("ca").is_dir());
    assert!(empty(home.path()));
}

#[test]
fn an_explicit_data_dir_wins_over_the_marker() {
    let (prog, exe) = program_folder(true);
    let home = tempfile::tempdir().unwrap();
    let other = tempfile::tempdir().unwrap();
    let mut c = command(&exe, home.path());
    c.args(["--data-dir", other.path().to_str().unwrap()]);
    run_engine(c);
    assert!(other.path().join("ca").is_dir());
    assert!(
        !prog.path().join(bosun::portable::DIR).exists(),
        "portable mode must not create its folder when --data-dir is given"
    );
}

#[test]
fn doctor_says_which_mode_is_active_and_where_state_lives() {
    let (prog, exe) = program_folder(true);
    let home = tempfile::tempdir().unwrap();
    let out = {
        let _guard = lock();
        command(&exe, home.path()).arg("doctor").output().unwrap()
    };
    let text = String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr);
    let data = prog.path().join(bosun::portable::DIR);
    assert!(text.contains("portable mode"), "{text}");
    assert!(text.contains(&data.display().to_string()), "{text}");

    let out = {
        let _guard = lock();
        command(&exe, home.path())
            .args(["--data-dir", home.path().to_str().unwrap(), "doctor"])
            .output()
            .unwrap()
    };
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    assert!(!text.contains("portable mode"), "{text}");
}

#[cfg(unix)]
#[test]
fn a_program_folder_that_cannot_be_written_gives_an_error_that_names_the_way_out() {
    use std::os::unix::fs::PermissionsExt;
    let (prog, exe) = program_folder(true);
    std::fs::set_permissions(prog.path(), std::fs::Permissions::from_mode(0o555)).unwrap();
    let writable = std::fs::write(prog.path().join("probe"), "").is_ok();
    let home = tempfile::tempdir().unwrap();
    let out = {
        let _guard = lock();
        command(&exe, home.path())
            .args(["serve", "--embedded"])
            .stdin(Stdio::null())
            .output()
            .unwrap()
    };
    std::fs::set_permissions(prog.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
    if writable {
        return; // running as root: the permission does not stop it, so there is nothing to check
    }
    assert!(!out.status.success());
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("--data-dir"), "{err}");
    assert!(err.contains("portable mode"), "{err}");
    assert!(empty(home.path()));
}
