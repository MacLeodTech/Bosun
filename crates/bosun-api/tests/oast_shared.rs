#![allow(clippy::unwrap_used)]
//! WP-59: one OAST session per project, shared by Repeater, Intruder and scans. Each payload carries a tag of its
//! own; a callback is matched to its flow by the tag, shown on the flow, listed, and raised as an issue. Driven by
//! the testbed's blind SSRF (`/fetch`) with its `-safe` twin.
mod common;

use std::net::SocketAddr;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use bosun_lookout::config::{ClientCfg, Config};
use bosun_lookout::token::{hash_key, new_client_key};
use common::{Stack, stack};
use reqwest::StatusCode;
use serde_json::{Value, json};

struct Env {
    s: Stack,
    c: reqwest::Client,
    csrf: String,
    lookout: bosun_lookout::Lookout,
    testbed_port: u16,
    key: String,
    vault_id: i64,
    _tb: bosun_testbed::Testbed,
}

impl Env {
    async fn post(&self, path: &str, body: Value) -> (StatusCode, Value) {
        let r = self
            .c
            .post(self.s.url(path))
            .header("x-csrf-token", &self.csrf)
            .json(&body)
            .send()
            .await
            .unwrap();
        (r.status(), r.json().await.unwrap_or_default())
    }
    async fn put(&self, path: &str, body: Value) -> (StatusCode, Value) {
        let r = self
            .c
            .put(self.s.url(path))
            .header("x-csrf-token", &self.csrf)
            .json(&body)
            .send()
            .await
            .unwrap();
        (r.status(), r.json().await.unwrap_or_default())
    }
    async fn get(&self, path: &str) -> Value {
        self.c
            .get(self.s.url(path))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap()
    }
    fn settings(&self) -> Value {
        json!({ "api_url": format!("http://{}", self.lookout.addrs.api.unwrap()), "vault_key": self.vault_id, "wait_secs": 5 })
    }
    /// The issues raised for callbacks, once there are `n` (or a few seconds pass).
    async fn issues(&self, n: usize) -> Vec<Value> {
        let mut v = Vec::new();
        for _ in 0..50 {
            v = self.get("/issues?rule=oast-callback").await["issues"]
                .as_array()
                .unwrap()
                .clone();
            if v.len() >= n {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        v
    }
    /// Poll the server until `n` callbacks are listed (or a few seconds pass); returns them.
    async fn callbacks(&self, query: &str, n: usize) -> Vec<Value> {
        let mut last = Vec::new();
        for _ in 0..60 {
            self.post("/oast/poll", json!({})).await;
            let v = self.get(&format!("/oast/callbacks?{query}")).await;
            last = v["callbacks"].as_array().unwrap().clone();
            if last.len() >= n {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        last
    }
}

async fn env() -> Env {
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
    let r = c
        .put(s.url("/scope"))
        .header("x-csrf-token", &csrf)
        .json(&json!({ "include": [{ "host": "127.0.0.1", "allow_private": true }] }))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let mut e = Env {
        testbed_port: tb.addr.port(),
        s,
        c,
        csrf,
        lookout,
        key,
        vault_id: 0,
        _tb: tb,
    };
    let (st, v) = e
        .post(
            "/vault",
            json!({ "name": "lookout", "kind": "oast_key", "secret": e.key }),
        )
        .await;
    assert!(st.is_success(), "{v}");
    e.vault_id = v["id"].as_i64().unwrap();
    e
}

fn request(path: &str) -> String {
    B64.encode(format!("GET {path} HTTP/1.1\r\nHost: testbed\r\n\r\n"))
}

#[tokio::test]
async fn repeater_payloads_are_matched_to_their_flow_tagged_and_raised_as_issues() {
    let e = env().await;
    let send = |path: &'static str, count: u32| {
        json!({ "scheme": "http", "host": "127.0.0.1", "port": e.testbed_port,
                "request": request(path), "count": count })
    };

    // No server set: a payload cannot be made.
    let (st, v) = e
        .post("/repeater/send", send("/fetch?url={{oast:http}}", 1))
        .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{v}");
    assert!(v["error"].as_str().unwrap().contains("OAST"), "{v}");
    let status = e.get("/oast").await;
    assert_eq!(
        (status["running"].as_bool(), status["settings"].is_null()),
        (Some(false), true)
    );

    let (st, v) = e.put("/oast", e.settings()).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert_eq!(v["running"], false, "the session starts on first use");
    assert!(!v.to_string().contains(&e.key));

    // The planted target fetches what it is given; the twin does not.
    let (st, v) = e
        .post("/repeater/send", send("/fetch?url={{oast:http}}", 2))
        .await;
    assert_eq!(st, StatusCode::OK, "{v}");
    let planted: Vec<(i64, String)> = v["results"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| {
            let tags = r["oast_tags"].as_array().unwrap();
            assert_eq!(tags.len(), 1);
            // What was sent is what is recorded: the host is in the request.
            let sent = String::from_utf8(B64.decode(r["request"].as_str().unwrap()).unwrap()).unwrap();
            assert!(!sent.contains("{{oast"), "{sent}");
            assert!(sent.contains(tags[0].as_str().unwrap()), "{sent}");
            (
                r["flow_id"].as_i64().unwrap(),
                tags[0].as_str().unwrap().to_string(),
            )
        })
        .collect();
    assert_ne!(planted[0].1, planted[1].1, "a tag for every send");
    let (st, v) = e
        .post("/repeater/send", send("/fetch-safe?url={{oast:http}}", 1))
        .await;
    assert_eq!(st, StatusCode::OK, "{v}");
    let safe_flow = v["results"][0]["flow_id"].as_i64().unwrap();

    let cbs = e.callbacks("", 2).await;
    assert_eq!(cbs.len(), 2, "{cbs:?}");
    for (flow, tag) in &planted {
        let cb = cbs.iter().find(|c| c["tag"] == tag.as_str()).unwrap();
        assert_eq!(cb["flow_id"], *flow, "the callback finds its flow by the tag");
        assert_eq!(cb["source"], "repeater");
        assert_eq!(cb["protocol"], "http");
        // Shown on the flow and in its tags.
        let by_flow = e.get(&format!("/oast/callbacks?flow_id={flow}")).await;
        assert_eq!(by_flow["callbacks"].as_array().unwrap().len(), 1);
        let mut tags = Value::Null;
        for _ in 0..50 {
            tags = e.get(&format!("/flows/{flow}")).await["tags"].clone();
            if tags.to_string().contains("oast-callback") {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert!(tags.to_string().contains("oast-callback"), "{tags}");
    }
    // Raised as an issue, once per payload.
    let issues = e.issues(2).await;
    assert_eq!(issues.len(), 2, "{issues:?}");
    assert!(issues.iter().all(|i| i["confidence"] == "certain"));
    // The twin: nothing came back, nothing is listed, tagged or raised.
    let none = e.get(&format!("/oast/callbacks?flow_id={safe_flow}")).await;
    assert!(none["callbacks"].as_array().unwrap().is_empty());
    let d = e.get(&format!("/flows/{safe_flow}")).await;
    assert!(!d["tags"].to_string().contains("oast-callback"));

    let status = e.get("/oast").await;
    assert_eq!(status["running"], true);
    assert_eq!(status["probes"], 3);
    // The setting is audited, without the key.
    let audit = e.get("/audit").await.to_string();
    assert!(audit.contains("oast.set") && !audit.contains(&e.key));
}

#[tokio::test]
async fn intruder_and_scans_share_the_one_session_and_each_payload_has_its_own_tag() {
    let e = env().await;
    assert_eq!(e.put("/oast", e.settings()).await.0, StatusCode::OK);
    let attack = |path: &str| {
        json!({
            "scheme": "http", "host": "127.0.0.1", "port": e.testbed_port,
            "request": B64.encode(format!("GET {path}§x§ HTTP/1.1\r\nHost: testbed\r\n\r\n")),
            "attack_type": "sniper",
            "payload_sets": [{ "source": { "type": "oast", "count": 3, "form": "http_url" } }],
        })
    };
    // A preview does not start the session.
    let (st, plan) = e.post("/intruder/plan", attack("/fetch?url=")).await;
    assert_eq!(st, StatusCode::OK, "{plan}");
    assert_eq!(plan["total"], 3);
    assert_eq!(e.get("/oast").await["running"], false);

    let run = |body: Value| {
        let e = &e;
        async move {
            let (st, v) = e.post("/intruder/attacks", body).await;
            assert_eq!(st, StatusCode::OK, "{v}");
            let id = v["id"].as_i64().unwrap();
            for _ in 0..200 {
                let a = e.get(&format!("/intruder/attacks/{id}")).await;
                if a["state"] != "running" {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            e.get(&format!("/intruder/attacks/{id}/results?limit=10")).await
        }
    };
    let safe = run(attack("/fetch-safe?url=")).await;
    let safe_flows: Vec<i64> = safe["rows"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["flow_id"].as_i64().unwrap())
        .collect();
    let planted = run(attack("/fetch?url=")).await;
    let rows = planted["rows"].as_array().unwrap();
    assert_eq!(rows.len(), 3);
    let payloads: Vec<&str> = rows.iter().map(|r| r["payloads"][0].as_str().unwrap()).collect();
    assert!(payloads.iter().all(|p| p.starts_with("http://")));
    let mut distinct = payloads.clone();
    distinct.dedup();
    assert_eq!(distinct.len(), 3, "a host of its own in every request");

    let cbs = e.callbacks("", 3).await;
    assert_eq!(cbs.len(), 3, "{cbs:?}");
    for r in rows {
        let flow = r["flow_id"].as_i64().unwrap();
        let mine: Vec<&Value> = cbs.iter().filter(|c| c["flow_id"] == flow).collect();
        assert_eq!(mine.len(), 1, "flow {flow}: {cbs:?}");
        assert_eq!(mine[0]["source"], "intruder");
        assert!(mine[0]["label"].as_str().unwrap().starts_with("attack"));
    }
    for f in safe_flows {
        let q = e.get(&format!("/oast/callbacks?flow_id={f}")).await;
        assert!(q["callbacks"].as_array().unwrap().is_empty());
    }
    assert_eq!(e.issues(3).await.len(), 3);

    // The same session serves a scan: no server in the request, and no second session.
    let zone = e.get("/oast").await["zone"].clone();
    assert!(zone.is_string());
    let base = format!("http://127.0.0.1:{}", e.testbed_port);
    let (st, v) = e
        .post(
            "/scan/scans",
            json!({ "targets": [{ "url": format!("{base}/fetch?url=http://example.com/") }],
                    "strength": "low", "checks": ["active-ssrf-oast"], "oast": { "wait_secs": 5 } }),
        )
        .await;
    assert_eq!(st, StatusCode::OK, "{v}");
    let id = v["id"].as_u64().unwrap();
    let mut d = Value::Null;
    for _ in 0..200 {
        tokio::time::sleep(Duration::from_millis(100)).await;
        d = e.get(&format!("/scan/scans/{id}")).await;
        if d["state"] == "done" || d["state"] == "failed" {
            break;
        }
    }
    assert_eq!(d["state"], "done", "{d}");
    assert_eq!(d["results"].as_array().unwrap().len(), 1, "{d}");
    assert_eq!(e.get("/oast").await["zone"], zone);
    let all = e.get("/oast/callbacks?limit=50").await;
    assert!(
        all["callbacks"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c["source"] == "scan"),
        "a scan's callbacks are listed too"
    );
    // The scan reports its own finding; the hub does not raise a second issue for its probes.
    assert_eq!(e.issues(3).await.len(), 3);

    // Clearing the setting closes the session.
    let r =
        e.c.delete(e.s.url("/oast"))
            .header("x-csrf-token", &e.csrf)
            .send()
            .await
            .unwrap();
    let v: Value = r.json().await.unwrap();
    assert_eq!(
        (v["running"].as_bool(), v["settings"].is_null()),
        (Some(false), true)
    );
}
