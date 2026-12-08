//! Plugins: packages in the plugin directory load only when their signature is trusted and an admin approved what
//! they ask for, the approval is bound to the exact files, and every change is role-checked and audited.

#![allow(clippy::unwrap_used)]
mod common;

use std::path::Path;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use common::{Stack, stack_with};
use reqwest::StatusCode;
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair};
use serde_json::{Value, json};

const ECHO: &str = r#"(module
  (memory (export "memory") 1)
  (global $bump (mut i32) (i32.const 4096))
  (func (export "bosun_alloc") (param $n i32) (result i32) (local $p i32)
    (local.set $p (global.get $bump)) (global.set $bump (i32.add (global.get $bump) (local.get $n))) (local.get $p))
  (func (export "bosun_call") (param $p i32) (param $n i32) (result i64)
    (i64.or (i64.shl (i64.extend_i32_u (local.get $p)) (i64.const 32)) (i64.extend_i32_u (local.get $n)))))"#;

const LOGGER: &str = r#"(module
  (import "bosun" "log" (func $log (param i32 i32)))
  (memory (export "memory") 1)
  (global $bump (mut i32) (i32.const 4096))
  (func (export "bosun_alloc") (param $n i32) (result i32) (local $p i32)
    (local.set $p (global.get $bump)) (global.set $bump (i32.add (global.get $bump) (local.get $n))) (local.get $p))
  (func (export "bosun_call") (param $p i32) (param $n i32) (result i64)
    (i64.or (i64.shl (i64.extend_i32_u (local.get $p)) (i64.const 32)) (i64.extend_i32_u (local.get $n)))))"#;

fn keypair() -> (Ed25519KeyPair, String) {
    let k = Ed25519KeyPair::from_pkcs8(
        Ed25519KeyPair::generate_pkcs8(&SystemRandom::new())
            .unwrap()
            .as_ref(),
    )
    .unwrap();
    let public = B64.encode(k.public_key().as_ref());
    (k, public)
}

/// Write a package; sign it when `key` is given.
fn package(dir: &Path, name: &str, caps: &[&str], wat: &str, key: Option<&Ed25519KeyPair>) {
    let p = dir.join(name);
    std::fs::create_dir_all(&p).unwrap();
    let caps = caps
        .iter()
        .map(|c| format!("\"{c}\""))
        .collect::<Vec<_>>()
        .join(",");
    let manifest = format!(
        r#"{{"name":"{name}","version":"1.0.0","abi":1,"capabilities":[{caps}],"hooks":["passive"]}}"#
    );
    let wasm = wat::parse_str(wat).unwrap();
    std::fs::write(p.join("manifest.json"), &manifest).unwrap();
    std::fs::write(p.join("plugin.wasm"), &wasm).unwrap();
    let sig = p.join("plugin.sig");
    match key {
        Some(k) => {
            let payload = bosun_plugin::signed_payload(manifest.as_bytes(), &wasm);
            std::fs::write(sig, B64.encode(k.sign(&payload).as_ref())).unwrap();
        }
        None => {
            let _ = std::fs::remove_file(sig);
        }
    }
}

async fn send(
    s: &Stack,
    c: &reqwest::Client,
    csrf: &str,
    method: &str,
    path: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut r = c
        .request(method.parse().unwrap(), s.url(path))
        .header("x-csrf-token", csrf);
    if let Some(b) = body {
        r = r.json(&b);
    }
    let r = r.send().await.unwrap();
    let status = r.status();
    (status, r.json().await.unwrap_or(Value::Null))
}

fn find<'a>(list: &'a Value, name: &str) -> &'a Value {
    list["plugins"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["name"] == name)
        .unwrap()
}

#[tokio::test]
async fn a_plugin_loads_only_after_its_key_is_trusted_and_its_capabilities_approved() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().to_path_buf();
    let s = stack_with(true, move |c| c.plugin_dir = Some(path)).await;
    let (c, csrf) = s.admin().await;
    let (k, public) = keypair();
    package(dir.path(), "plain", &[], ECHO, Some(&k));
    package(dir.path(), "chatty", &["log"], LOGGER, Some(&k));
    package(dir.path(), "unsigned", &[], ECHO, None);

    // Nothing is trusted yet: signatures are required, so nothing loads.
    let (st, list) = send(&s, &c, &csrf, "GET", "/plugins", None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(list["require_signature"], true);
    for n in ["plain", "chatty", "unsigned"] {
        assert_eq!(find(&list, n)["loaded"], false, "{n}");
    }
    assert!(s.state.inner.plugins.names().is_empty());

    // Trusting the key loads the signed plugin that asks for nothing; the unsigned one still does not, and the one
    // that wants to log waits for approval.
    let (st, list) = send(
        &s,
        &c,
        &csrf,
        "PUT",
        "/plugins/trust",
        Some(json!({"keys": [public], "require_signature": true})),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{list}");
    assert_eq!(find(&list, "plain")["loaded"], true);
    assert_eq!(find(&list, "unsigned")["loaded"], false);
    assert!(
        find(&list, "unsigned")["error"]
            .as_str()
            .unwrap()
            .contains("not signed")
    );
    let chatty = find(&list, "chatty");
    assert_eq!(chatty["loaded"], false);
    assert_eq!(chatty["requested"], json!(["log"]));
    assert!(chatty["error"].as_str().unwrap().contains("approved"));
    assert_eq!(s.state.inner.plugins.names(), vec!["plain".to_string()]);

    // Approval: the wrong hash, a capability it did not ask for and an unknown one are refused.
    let sha = chatty["sha256"].as_str().unwrap().to_string();
    let approve = |body: Value| {
        let (s, c, csrf) = (&s, &c, csrf.clone());
        async move { send(s, c, &csrf, "PUT", "/plugins/chatty/approval", Some(body)).await }
    };
    assert_eq!(
        approve(json!({"sha256": "00", "capabilities": ["log"]})).await.0,
        StatusCode::CONFLICT
    );
    assert_eq!(
        approve(json!({"sha256": sha, "capabilities": ["http"]})).await.0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        approve(json!({"sha256": sha, "capabilities": ["root"]})).await.0,
        StatusCode::BAD_REQUEST
    );
    let (st, list) = approve(json!({"sha256": sha, "capabilities": ["log"]})).await;
    assert_eq!(st, StatusCode::OK, "{list}");
    assert_eq!(find(&list, "chatty")["loaded"], true);
    assert_eq!(find(&list, "chatty")["approved"], json!(["log"]));
    assert_eq!(
        s.state.inner.plugins.names(),
        vec!["chatty".to_string(), "plain".to_string()]
    );

    // Replacing the module with another signed one makes it unapproved until it is approved again.
    package(
        dir.path(),
        "chatty",
        &["log"],
        &LOGGER.replace("4096", "8192"),
        Some(&k),
    );
    let (_, list) = send(&s, &c, &csrf, "POST", "/plugins/reload", None).await;
    let chatty = find(&list, "chatty");
    assert_eq!(chatty["loaded"], false);
    assert_eq!(chatty["approved"], json!([]));
    assert_ne!(chatty["sha256"].as_str().unwrap(), sha);

    // Withdrawing an approval unloads the plugin.
    let sha2 = chatty["sha256"].as_str().unwrap().to_string();
    approve(json!({"sha256": sha2, "capabilities": ["log"]})).await;
    let (_, list) = approve(json!({"sha256": sha2, "capabilities": []})).await;
    assert_eq!(find(&list, "chatty")["loaded"], false);

    // Every change is in the audit log.
    let (_, audit) = send(&s, &c, &csrf, "GET", "/audit", None).await;
    let text = audit.to_string();
    for a in ["plugins.trust", "plugins.approve", "plugins.reload"] {
        assert!(text.contains(a), "no audit entry {a}");
    }
}

#[tokio::test]
async fn turning_signatures_off_is_explicit_and_a_wrong_signature_is_never_accepted() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().to_path_buf();
    let s = stack_with(true, move |c| c.plugin_dir = Some(path)).await;
    let (c, csrf) = s.admin().await;
    let (k, _public) = keypair();
    let (other, other_public) = keypair();
    package(dir.path(), "unsigned", &[], ECHO, None);
    package(dir.path(), "forged", &[], ECHO, Some(&other));

    let (_, list) = send(
        &s,
        &c,
        &csrf,
        "PUT",
        "/plugins/trust",
        Some(json!({"keys": [], "require_signature": false})),
    )
    .await;
    assert_eq!(find(&list, "unsigned")["loaded"], true);
    // A signature that is present must verify under a trusted key, even when none is required.
    assert_eq!(find(&list, "forged")["loaded"], false);
    let _ = (k, other_public);
}

#[tokio::test]
async fn only_an_admin_changes_plugins_and_bad_input_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().to_path_buf();
    let s = stack_with(true, move |c| c.plugin_dir = Some(path)).await;
    let (c, csrf) = s.admin().await;
    // A viewer account.
    let (st, _) = send(
        &s,
        &c,
        &csrf,
        "POST",
        "/users",
        Some(json!({"username": "viewer", "password": "another long password", "role": "viewer"})),
    )
    .await;
    assert!(st.is_success(), "{st}");
    let v = common::client();
    let r = v
        .post(s.url("/auth/login"))
        .json(&json!({"username": "viewer", "password": "another long password"}))
        .send()
        .await
        .unwrap();
    assert!(r.status().is_success(), "{}", r.status());
    let vcsrf = r.json::<Value>().await.unwrap()["csrf"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(
        send(&s, &v, &vcsrf, "GET", "/plugins", None).await.0,
        StatusCode::OK
    );
    for (m, p, b) in [
        (
            "PUT",
            "/plugins/trust",
            Some(json!({"keys": [], "require_signature": false})),
        ),
        ("POST", "/plugins/reload", None),
        (
            "PUT",
            "/plugins/x/approval",
            Some(json!({"sha256": "", "capabilities": []})),
        ),
    ] {
        assert_eq!(
            send(&s, &v, &vcsrf, m, p, b).await.0,
            StatusCode::FORBIDDEN,
            "{m} {p}"
        );
    }
    // Bad keys, too many keys, and an approval for something that is not there.
    assert_eq!(
        send(
            &s,
            &c,
            &csrf,
            "PUT",
            "/plugins/trust",
            Some(json!({"keys": ["AAAA"], "require_signature": true}))
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );
    let six: Vec<String> = (0..6).map(|_| keypair().1).collect();
    assert_eq!(
        send(
            &s,
            &c,
            &csrf,
            "PUT",
            "/plugins/trust",
            Some(json!({"keys": six, "require_signature": true}))
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        send(
            &s,
            &c,
            &csrf,
            "PUT",
            "/plugins/..%2F..%2Fetc/approval",
            Some(json!({"sha256": "", "capabilities": []}))
        )
        .await
        .0,
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn without_a_plugin_directory_plugins_are_off() {
    let s = stack_with(true, |_| {}).await;
    let (c, csrf) = s.admin().await;
    let (_, list) = send(&s, &c, &csrf, "GET", "/plugins", None).await;
    assert_eq!(list["enabled"], false);
    assert_eq!(list["plugins"], json!([]));
}

struct NoNet;
impl bosun_plugin::Net for NoNet {
    fn send(
        &self,
        _: &bosun_scope::Pinned,
        _: &bosun_plugin::HttpRequest,
        _: &[u8],
    ) -> Result<bosun_plugin::NetReply, String> {
        Err("no network in this test".into())
    }
}

#[tokio::test]
async fn a_loaded_plugin_reports_its_memory_limit_and_its_calls_count_against_the_memory_budget() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().to_path_buf();
    let s = stack_with(true, move |c| c.plugin_dir = Some(path)).await;
    let (c, csrf) = s.admin().await;
    let (k, public) = keypair();
    package(dir.path(), "plain", &[], ECHO, Some(&k));
    let (_, list) = send(
        &s,
        &c,
        &csrf,
        "PUT",
        "/plugins/trust",
        Some(json!({"keys": [public], "require_signature": true})),
    )
    .await;
    // The limit in force is reported (the host's 16 MiB ceiling), once the plugin is loaded.
    assert_eq!(find(&list, "plain")["memory_limit_bytes"], 16 * 1024 * 1024);

    let plugin = s.state.inner.plugins.get("plain").unwrap();
    let gate = bosun_scope::Gate::default();
    let host = bosun_plugin::Host {
        gate: &gate,
        net: &NoNet,
    };
    let run = || plugin.call("passive", &json!({"n": 1}), &host);
    assert!(run().is_ok());

    // With the budget spent, the call is refused instead of taking memory the proxy needs; once the budget has
    // room again, it runs. (Without the account the plugin ran either way.)
    let budget = s.state.inner.proxy.budget();
    let hog = budget.reserve(budget.cap() - budget.used()).unwrap();
    assert!(matches!(run(), Err(bosun_plugin::PluginError::OverBudget)));
    assert!(budget.refused() >= 1);
    drop(hog);
    assert!(run().is_ok());
    // And the call gave back what it held.
    assert!(budget.used() < 64 * 1024);
}
