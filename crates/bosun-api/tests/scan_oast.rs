#![allow(clippy::unwrap_used)]
//! WP-59: a scan asked to use an OAST server finds the testbed's blind SSRF; the key comes from the vault.
mod common;

use std::net::SocketAddr;
use std::time::Duration;

use bosun_lookout::config::{ClientCfg, Config};
use bosun_lookout::token::{hash_key, new_client_key};
use common::stack;
use reqwest::StatusCode;
use serde_json::{Value, json};

#[tokio::test]
async fn a_scan_with_an_oast_server_finds_the_blind_ssrf_and_the_key_stays_in_the_vault() {
    let s = stack(true).await;
    let (c, csrf) = s.admin().await;
    let key = new_client_key();
    let lo: SocketAddr = "127.0.0.1:0".parse().unwrap();
    let mut cfg = Config {
        domain: "oast.test".into(),
        public_ipv4: Some("192.0.2.7".parse().unwrap()),
        dns_listen: None,
        smtp_listen: None,
        http_listen: Some(lo),
        api_listen: lo,
        clients: vec![ClientCfg {
            name: "scanner".into(),
            key_sha256: hash_key(&key),
        }],
        ..Config::default()
    };
    cfg.validate().unwrap();
    let lookout = bosun_lookout::start(&cfg).await.unwrap();
    let tb = bosun_testbed::start_with_fetch("127.0.0.1:0", None, lookout.addrs.http)
        .await
        .unwrap();
    let post = |path: &str, body: Value| {
        let (c, csrf, url) = (c.clone(), csrf.clone(), s.url(path));
        async move {
            let r = c
                .post(url)
                .header("x-csrf-token", csrf)
                .json(&body)
                .send()
                .await
                .unwrap();
            (r.status(), r.json::<Value>().await.unwrap_or_default())
        }
    };
    let r = c
        .put(s.url("/scope"))
        .header("x-csrf-token", &csrf)
        .json(&json!({ "include": [{ "host": "127.0.0.1", "allow_private": true }] }))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let (st, v) = post(
        "/vault",
        json!({ "name": "lookout", "kind": "oast_key", "secret": key }),
    )
    .await;
    assert!(st.is_success(), "{v}");
    let vault_id = v["id"].as_i64().unwrap();
    let base = format!("http://127.0.0.1:{}", tb.addr.port());
    let body = json!({
        "targets": [
            { "url": format!("{base}/fetch?url=http://example.com/") },
            { "url": format!("{base}/fetch-safe?url=http://example.com/") },
        ],
        "strength": "low",
        "oast": { "api_url": format!("http://{}", lookout.addrs.api.unwrap()), "vault_key": vault_id, "wait_secs": 5 },
    });
    let (st, v) = post("/scan/scans", body).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    let id = v["id"].as_u64().unwrap();
    let mut d = Value::Null;
    for _ in 0..200 {
        tokio::time::sleep(Duration::from_millis(100)).await;
        d = c
            .get(s.url(&format!("/scan/scans/{id}")))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        if d["state"] == "done" || d["state"] == "failed" {
            break;
        }
    }
    assert_eq!(d["state"], "done", "{d}");
    let found: Vec<String> = d["results"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| format!("{} {}", f["check"].as_str().unwrap(), f["url"].as_str().unwrap()))
        .collect();
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(
        found[0].starts_with("active-ssrf-oast ") && found[0].ends_with("/fetch"),
        "{found:?}"
    );
    // The key is never echoed, and the start is audited with the server.
    assert!(!d.to_string().contains(&key));
    let audit: Value = c.get(s.url("/audit")).send().await.unwrap().json().await.unwrap();
    assert!(
        audit.to_string().contains("out-of-band checks through"),
        "{audit}"
    );
    assert!(!audit.to_string().contains(&key));
}

#[tokio::test]
async fn naming_the_oast_check_without_a_server_or_with_a_missing_key_is_refused() {
    let s = stack(true).await;
    let (c, csrf) = s.admin().await;
    let go = |body: Value| {
        let (c, csrf, url) = (c.clone(), csrf.clone(), s.url("/scan/scans"));
        async move {
            let r = c
                .post(url)
                .header("x-csrf-token", csrf)
                .json(&body)
                .send()
                .await
                .unwrap();
            r.status()
        }
    };
    let t = json!([{ "url": "http://127.0.0.1:9/x?a=1" }]);
    assert_eq!(
        go(json!({ "targets": t, "checks": ["active-ssrf-oast"] })).await,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        go(json!({ "targets": t, "oast": { "api_url": "ftp://x", "vault_key": 1 } })).await,
        StatusCode::BAD_REQUEST
    );
    // A vault entry that does not exist is refused when the project's server is set, and nothing is stored.
    let r = c
        .post(s.url("/scan/scans"))
        .header("x-csrf-token", &csrf)
        .json(&json!({ "targets": t, "oast": { "api_url": "http://127.0.0.1:9", "vault_key": 999 } }))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::BAD_REQUEST);
    let e: Value = r.json().await.unwrap();
    assert!(e["error"].as_str().unwrap().contains("vault"), "{e}");
    let st: Value = c.get(s.url("/oast")).send().await.unwrap().json().await.unwrap();
    assert!(st["settings"].is_null(), "{st}");
}

const YAML_BLIND: &str = r#"
version: 1
id: yaml-blind-fetch
info:
  name: Blind fetch of an injected host (YAML)
  severity: high
  confidence: certain
  cwe: [918]
requests:
  - method: GET
    path: ["{{BaseURL}}/fetch?url=http://{{interactsh-url}}/"]
    matchers:
      - type: word
        part: interactsh_protocol
        words: ["http"]
"#;

/// WP-54: an active YAML check that uses `{{interactsh-url}}` is stored (it used to be refused), and a scan with an
/// OAST server runs it and reports the callback; the same check is not run without a server.
#[tokio::test]
async fn a_stored_yaml_check_with_an_interactsh_url_runs_in_a_scan_and_is_proven_by_the_callback() {
    let s = stack(true).await;
    let (c, csrf) = s.admin().await;
    let key = new_client_key();
    let lo: SocketAddr = "127.0.0.1:0".parse().unwrap();
    let mut cfg = Config {
        domain: "oast.test".into(),
        public_ipv4: Some("192.0.2.7".parse().unwrap()),
        dns_listen: None,
        smtp_listen: None,
        http_listen: Some(lo),
        api_listen: lo,
        clients: vec![ClientCfg {
            name: "scanner".into(),
            key_sha256: hash_key(&key),
        }],
        ..Config::default()
    };
    cfg.validate().unwrap();
    let lookout = bosun_lookout::start(&cfg).await.unwrap();
    let tb = bosun_testbed::start_with_fetch("127.0.0.1:0", None, lookout.addrs.http)
        .await
        .unwrap();
    let post = |path: &str, body: Value| {
        let (c, csrf, url) = (c.clone(), csrf.clone(), s.url(path));
        async move {
            let r = c
                .post(url)
                .header("x-csrf-token", csrf)
                .json(&body)
                .send()
                .await
                .unwrap();
            (r.status(), r.json::<Value>().await.unwrap_or_default())
        }
    };
    let r = c
        .put(s.url("/scope"))
        .header("x-csrf-token", &csrf)
        .json(&json!({ "include": [{ "host": "127.0.0.1", "allow_private": true }] }))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let (st, v) = post("/checks", json!({ "yaml": YAML_BLIND })).await;
    assert_eq!(st, StatusCode::CREATED, "{v}");
    let (st, v) = post(
        "/vault",
        json!({ "name": "lookout", "kind": "oast_key", "secret": key }),
    )
    .await;
    assert!(st.is_success(), "{v}");
    let vault_id = v["id"].as_i64().unwrap();
    let base = format!("http://127.0.0.1:{}", tb.addr.port());
    let run = |body: Value| {
        let (c, url) = (c.clone(), s.url("/scan/scans"));
        let (st, csrf) = (s.url(""), csrf.clone());
        async move {
            let r = c
                .post(&url)
                .header("x-csrf-token", &csrf)
                .json(&body)
                .send()
                .await
                .unwrap();
            let v: Value = r.json().await.unwrap();
            let id = v["id"].as_u64().unwrap();
            let mut d = Value::Null;
            for _ in 0..200 {
                tokio::time::sleep(Duration::from_millis(100)).await;
                d = c
                    .get(format!("{st}/scan/scans/{id}"))
                    .send()
                    .await
                    .unwrap()
                    .json()
                    .await
                    .unwrap();
                if d["state"] == "done" || d["state"] == "failed" {
                    break;
                }
            }
            d
        }
    };
    let found = |d: &Value| -> Vec<String> {
        d["results"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| f["check"].as_str().unwrap().to_string())
            .collect()
    };
    let oast = json!({ "api_url": format!("http://{}", lookout.addrs.api.unwrap()), "vault_key": vault_id, "wait_secs": 5 });
    let d = run(json!({
        "targets": [{ "url": format!("{base}/about") }],
        "strength": "low",
        "checks": ["yaml-blind-fetch"],
        "oast": oast,
    }))
    .await;
    assert_eq!(d["state"], "done", "{d}");
    assert_eq!(found(&d), vec!["yaml-blind-fetch".to_string()], "{d}");
    // Without an OAST server the check needs a callback it cannot get: it does not run, and says nothing.
    let d = run(json!({ "targets": [{ "url": format!("{base}/about") }], "strength": "low" })).await;
    assert_eq!(d["state"], "done", "{d}");
    assert!(!found(&d).contains(&"yaml-blind-fetch".to_string()), "{d}");
}
