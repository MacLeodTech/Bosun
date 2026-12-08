//! `bosun plugin list|trust|reload|approve` against an engine started in the test.

#![allow(clippy::unwrap_used)]

use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};

fn bosun(data: &std::path::Path, client_dir: &std::path::Path) -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_bosun"));
    c.args(["--data-dir", data.to_str().unwrap()])
        .env("BOSUN_CLIENT_DIR", client_dir)
        .env("BOSUN_KEYCHAIN", "off")
        .env_remove("BOSUN_SERVER")
        .env_remove("BOSUN_TOKEN");
    c
}

fn run_with_stdin(mut c: Command, input: &str) -> std::process::Output {
    let mut child = c
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(input.as_bytes()).unwrap();
    child.wait_with_output().unwrap()
}

#[test]
fn plugin_commands_list_trust_reload_and_approve_against_a_running_engine() {
    let data = tempfile::tempdir().unwrap();
    let cdir = tempfile::tempdir().unwrap();
    let mut add = bosun(data.path(), cdir.path());
    add.args(["user", "add", "alice", "--role", "admin"]);
    assert!(
        run_with_stdin(add, "correct horse battery staple\n")
            .status
            .success()
    );
    // A package the engine finds at start: a manifest that asks for `log`, and a module that is not a real one.
    let pkg = data.path().join("plugins/demo");
    std::fs::create_dir_all(&pkg).unwrap();
    std::fs::write(
        pkg.join("manifest.json"),
        r#"{"name":"demo","version":"1.2.3","abi":1,"capabilities":["log"],"hooks":["passive_check"]}"#,
    )
    .unwrap();
    std::fs::write(pkg.join("plugin.wasm"), b"not wasm").unwrap();

    let mut engine = bosun(data.path(), cdir.path())
        .args(["serve", "--embedded"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut line = String::new();
    BufReader::new(engine.stdout.as_mut().unwrap())
        .read_line(&mut line)
        .unwrap();
    let hs: serde_json::Value = serde_json::from_str(&line).unwrap();
    let api = hs["api_url"].as_str().unwrap().to_string();
    let mut login = bosun(data.path(), cdir.path());
    login.args(["login", "--server", &api, "--username", "alice"]);
    assert!(
        run_with_stdin(login, "correct horse battery staple\n")
            .status
            .success()
    );
    let ok = |args: &[&str]| {
        let o = bosun(data.path(), cdir.path()).args(args).output().unwrap();
        assert!(
            o.status.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&o.stderr)
        );
        String::from_utf8_lossy(&o.stdout).into_owned()
    };
    let json = |args: &[&str]| serde_json::from_str::<serde_json::Value>(&ok(args)).unwrap();

    // The list shows the package, what it asks for, and that nothing is approved or loaded.
    let table = ok(&["plugin", "list"]);
    assert!(table.starts_with("NAME"), "{table}");
    let row = table.lines().find(|l| l.starts_with("demo")).unwrap();
    assert!(
        row.contains("1.2.3") && row.contains("unsigned") && row.contains("not loaded"),
        "{table}"
    );
    let list = json(&["plugin", "list", "--json"]);
    assert_eq!(list["require_signature"], true);
    let sha = list["plugins"][0]["sha256"].as_str().unwrap().to_string();
    assert_eq!(list["plugins"][0]["approved"], serde_json::json!([]));
    assert!(!ok(&["plugin", "list", "-q"]).starts_with("NAME"));

    // Trust: unsigned plugins are allowed (so the package gets as far as its approval), and the setting shows.
    let t = json(&["plugin", "trust", "--allow-unsigned", "--json"]);
    assert_eq!(t["require_signature"], false);
    assert!(
        t["plugins"][0]["error"]
            .as_str()
            .unwrap()
            .contains("not been approved")
    );
    // A key that is not an Ed25519 key is refused with a non-zero exit.
    let bad = bosun(data.path(), cdir.path())
        .args(["plugin", "trust", "--key", "not-a-key"])
        .output()
        .unwrap();
    assert!(!bad.status.success());

    // Approve: the hash has to be the one on disk; a stale one is refused and nothing changes.
    let stale = bosun(data.path(), cdir.path())
        .args([
            "plugin",
            "approve",
            "demo",
            "--sha256",
            &"0".repeat(64),
            "--capability",
            "log",
        ])
        .output()
        .unwrap();
    assert!(!stale.status.success());
    assert_eq!(
        json(&["plugin", "list", "--json"])["plugins"][0]["approved"],
        serde_json::json!([])
    );
    let a = json(&[
        "plugin",
        "approve",
        "demo",
        "--sha256",
        &sha,
        "--capability",
        "log",
        "--json",
    ]);
    assert_eq!(a["plugins"][0]["approved"], serde_json::json!(["log"]));
    // With the capability approved the module is read, and it is not WebAssembly.
    let r = json(&["plugin", "reload", "--json"]);
    assert!(r["plugins"][0]["error"].as_str().unwrap().contains("WebAssembly"));
    // Withdrawing is the same command with no capability.
    let w = json(&["plugin", "approve", "demo", "--sha256", &sha, "--json"]);
    assert_eq!(w["plugins"][0]["approved"], serde_json::json!([]));
    assert_eq!(ok(&["plugin", "list", "--ndjson"]).lines().count(), 1);

    drop(engine.stdin.take());
    let _ = engine.wait();
}
