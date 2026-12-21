//! `bosun run -- <command>`: the child sees the proxy and the CA, its exit code passes through, and nothing outside
//! the data directory is written.

#![allow(clippy::unwrap_used)]
#![cfg(unix)]

use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::Path;
use std::process::{Command, Output};

fn bosun(data: &Path, home: &Path) -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_bosun"));
    c.env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", home)
        .env("XDG_DATA_HOME", home.join("xdg-data"))
        .env("XDG_CONFIG_HOME", home.join("xdg-config"))
        .env("BOSUN_KEYCHAIN", "off")
        .arg("--data-dir")
        .arg(data);
    c
}

fn run(data: &Path, home: &Path, extra: &[&str], cmd: &[&str]) -> Output {
    let mut c = bosun(data, home);
    c.arg("run").args(extra).arg("--").args(cmd);
    c.output().unwrap()
}

/// A one-shot HTTP server on loopback: records the first request's head and answers with `body`.
fn one_shot(body: &'static str) -> (std::net::SocketAddr, std::thread::JoinHandle<String>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let t = std::thread::spawn(move || {
        // `bosun run` first connects once, without sending anything, to see that something listens.
        loop {
            let (mut s, _) = l.accept().unwrap();
            let mut head = Vec::new();
            let mut b = [0u8; 1024];
            while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                let n = s.read(&mut b).unwrap_or(0);
                if n == 0 {
                    break;
                }
                head.extend_from_slice(&b[..n]);
            }
            if head.is_empty() {
                continue;
            }
            write!(
                s,
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
            .unwrap();
            return String::from_utf8_lossy(&head).into_owned();
        }
    });
    (addr, t)
}

fn have_curl() -> bool {
    Command::new("curl").arg("--version").output().is_ok()
}

#[test]
fn the_child_sees_the_proxy_and_the_ca_and_its_exit_code_passes_through() {
    let (data, home) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    // A listener stands in for the proxy: `--proxy` attaches to it and no engine is started.
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let out = run(
        data.path(),
        home.path(),
        &["--proxy", &addr.to_string()],
        &[
            "sh",
            "-c",
            "echo $HTTP_PROXY $https_proxy $ALL_PROXY; echo [$NO_PROXY]; echo $SSL_CERT_FILE; echo $NODE_EXTRA_CA_CERTS; exit 7",
        ],
    );
    assert_eq!(
        out.status.code(),
        Some(7),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = String::from_utf8(out.stdout).unwrap();
    let lines: Vec<&str> = text.lines().collect();
    let url = format!("http://{addr}");
    assert_eq!(lines[0], format!("{url} {url} {url}"));
    assert_eq!(lines[1], "[]", "localhost must not skip the proxy by default");
    assert_eq!(lines[2], lines[3]);
    let ca = std::fs::read_to_string(lines[2]).unwrap();
    assert!(ca.starts_with("-----BEGIN CERTIFICATE-----"), "{ca}");
    assert!(
        Path::new(lines[2]).starts_with(data.path()),
        "the CA file belongs in the data directory"
    );
    // Nothing else was written outside the data directory.
    assert!(
        std::fs::read_dir(home.path()).unwrap().next().is_none(),
        "the profile folder was written to"
    );
}

#[test]
fn an_inherited_no_proxy_does_not_bypass_bosun_and_the_flag_sets_it() {
    let (data, home) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap().to_string();
    let mut c = bosun(data.path(), home.path());
    c.env("NO_PROXY", "*")
        .env("no_proxy", "*")
        .env("HTTPS_PROXY", "http://elsewhere:1");
    c.args([
        "run",
        "--proxy",
        &addr,
        "--no-proxy",
        "internal.test",
        "--",
        "sh",
        "-c",
    ])
    .arg("echo $NO_PROXY $no_proxy $HTTPS_PROXY");
    let out = c.output().unwrap();
    let text = String::from_utf8(out.stdout).unwrap();
    assert_eq!(text.trim(), format!("internal.test internal.test http://{addr}"));
}

#[test]
fn a_request_from_the_child_goes_to_the_proxy_not_the_target() {
    if !have_curl() {
        return;
    }
    let (data, home) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (proxy, seen) = one_shot("via-proxy");
    let out = run(
        data.path(),
        home.path(),
        &["--proxy", &proxy.to_string()],
        &["curl", "-sS", "-m", "10", "http://no-such-host.invalid/path"],
    );
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        "via-proxy",
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let head = seen.join().unwrap();
    assert!(
        head.starts_with("GET http://no-such-host.invalid/path HTTP/1.1"),
        "{head}"
    );
}

#[test]
fn without_a_proxy_a_record_only_engine_is_started_for_the_run_and_stopped_after() {
    if !have_curl() {
        return;
    }
    let (data, home) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (origin, seen) = one_shot("from-origin");
    let out = run(
        data.path(),
        home.path(),
        &[],
        &["curl", "-sS", "-m", "20", &format!("http://{origin}/x")],
    );
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("record-only engine"), "{err}");
    assert_eq!(String::from_utf8_lossy(&out.stdout), "from-origin", "{err}");
    // The origin saw a request that came through the engine (which sends origin-form requests upstream).
    assert!(seen.join().unwrap().starts_with("GET /x HTTP/1.1"));
    // The engine is gone: its project is no longer locked.
    let opened = bosun_store::Project::open(&data.path().join("projects").join("default.bosun"));
    assert!(opened.is_ok() || !format!("{:?}", opened.err()).contains("another Bosun process"));
    assert!(std::fs::read_dir(home.path()).unwrap().next().is_none());
}

#[test]
fn a_command_that_cannot_start_is_an_error_naming_it() {
    let (data, home) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let out = run(
        data.path(),
        home.path(),
        &["--proxy", &l.local_addr().unwrap().to_string()],
        &["definitely-not-a-program-bosun"],
    );
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("definitely-not-a-program-bosun"));
}

#[test]
fn a_proxy_nobody_listens_on_is_refused() {
    let (data, home) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    // Port 1 is reserved and cannot be bound without privileges, so nothing listens there and no parallel test can
    // take it. (A port that was free a moment ago can be taken by another test before this one connects.)
    let nobody = "127.0.0.1:1";
    let out = run(data.path(), home.path(), &["--proxy", nobody], &["true"]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("nothing is listening"));
}
