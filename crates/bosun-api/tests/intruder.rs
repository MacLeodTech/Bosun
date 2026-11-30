#![allow(clippy::unwrap_used)]
mod common;

use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use bosun_client::Event;
use common::{Stack, client, stack};
use reqwest::StatusCode;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

/// A server that answers `200 <target>` to everything, after `delay_ms`.
async fn origin(delay_ms: u64) -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = l.accept().await else { return };
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                let mut got = Vec::new();
                while !got.windows(4).any(|w| w == b"\r\n\r\n") {
                    let n = s.read(&mut buf).await.unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    got.extend_from_slice(&buf[..n]);
                }
                let target = String::from_utf8_lossy(&got)
                    .split(' ')
                    .nth(1)
                    .unwrap_or("")
                    .to_string();
                tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                let body = format!("hello {target}");
                let _ = s
                    .write_all(
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        )
                        .as_bytes(),
                    )
                    .await;
            });
        }
    });
    port
}

fn attack(port: u16, request: &str, kind: &str, sets: Value) -> Value {
    json!({
        "scheme": "http", "host": "127.0.0.1", "port": port,
        "request": B64.encode(request),
        "attack_type": kind,
        "payload_sets": sets,
        "greps": { "matches": [{ "pattern": "hello" }], "extracts": [{ "pattern": "hello /(\\w+)" }] },
    })
}

fn list(items: &[&str]) -> Value {
    json!({ "source": { "type": "list", "items": items } })
}

async fn in_scope(s: &Stack, c: &reqwest::Client, csrf: &str) {
    let r = c
        .put(s.url("/scope"))
        .header("x-csrf-token", csrf)
        .json(&json!({ "include": [{ "host": "127.0.0.1", "allow_private": true }] }))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
}

async fn signed_in(s: &Stack) -> bosun_client::Client {
    let cl = bosun_client::Client::new(format!("http://127.0.0.1:{}", s.api.port())).unwrap();
    cl.login("admin", "a long enough password").await.unwrap();
    cl
}

/// Wait until the attack is over.
async fn finished(cl: &bosun_client::Client, id: i64) -> Value {
    for _ in 0..200 {
        let a = cl.intruder_attack(id).await.unwrap();
        if a["state"] != "running" {
            return a;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("the attack did not finish");
}

#[tokio::test]
async fn an_attack_runs_stores_its_results_and_streams_them() {
    let s = stack(true).await;
    let (c, csrf) = s.admin().await;
    in_scope(&s, &c, &csrf).await;
    let port = origin(0).await;
    let cl = signed_in(&s).await;
    let mut events = cl.events(None).await.unwrap();

    let body = attack(
        port,
        "GET /§a§/§b§ HTTP/1.1\r\nHost: x\r\n\r\n",
        "cluster_bomb",
        json!([list(&["one", "two"]), list(&["x", "y", "z"])]),
    );
    let plan = cl.intruder_plan(&body).await.unwrap();
    assert_eq!(
        (plan["total"].as_u64(), plan["positions"].as_u64()),
        (Some(6), Some(2))
    );
    assert_eq!(plan["preview"][1]["payloads"], json!(["one", "y"]));
    assert_eq!(plan["preview"].as_array().unwrap().len(), 6);
    let two = cl.intruder_plan_limit(&body, 2).await.unwrap();
    assert_eq!(two["preview"].as_array().unwrap().len(), 2);
    assert_eq!(two["total"], 6);

    let started = cl.intruder_start(&body).await.unwrap();
    let id = started["id"].as_i64().unwrap();
    assert_eq!(started["total"], 6);
    let done = finished(&cl, id).await;
    assert_eq!(
        (done["state"].as_str(), done["done"].as_u64()),
        (Some("completed"), Some(6))
    );
    assert_eq!(done["config"]["attack_type"], "cluster_bomb");

    // The results are stored, in order, with grep applied and a flow for each request.
    let r = cl.intruder_results(id, 0, 100).await.unwrap();
    let rows = r["rows"].as_array().unwrap();
    assert_eq!(rows.len(), 6);
    assert_eq!(rows[4]["payloads"], json!(["two", "y"]));
    assert_eq!(rows[4]["status"], 200);
    assert_eq!(rows[4]["matches"], json!([true]));
    assert_eq!(rows[4]["extracts"], json!(["two"]));
    assert!(rows[4]["flow_id"].as_i64().is_some());
    assert_eq!(
        cl.intruder_results(id, 4, 100).await.unwrap()["rows"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    s.state.inner.proxy.flush();
    let f: Value = c.get(s.url("/flows")).send().await.unwrap().json().await.unwrap();
    assert!(f.to_string().contains("intruder"), "{f}");
    assert_eq!(s.project.flow_count().unwrap(), 6);

    // ... and they were sent on the event stream while it ran.
    let mut seen = 0;
    let mut ended = false;
    while !ended {
        let e = tokio::time::timeout(Duration::from_secs(5), events.next())
            .await
            .expect("an event")
            .unwrap()
            .unwrap();
        match e.event {
            Event::IntruderResult {
                attack_id, status, ..
            } if attack_id == id => {
                assert_eq!(status, Some(200));
                seen += 1;
            }
            Event::IntruderState { attack_id, state, .. } if attack_id == id && state == "completed" => {
                ended = true;
            }
            _ => {}
        }
    }
    assert_eq!(seen, 6);

    // The list shows it; starting and deleting are audited.
    assert_eq!(cl.intruder_attacks().await.unwrap()["attacks"][0]["id"], id);
    cl.intruder_delete(id).await.unwrap();
    assert!(cl.intruder_attack(id).await.is_err());
    assert!(
        cl.intruder_attacks().await.unwrap()["attacks"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    let audit: Value = c.get(s.url("/audit")).send().await.unwrap().json().await.unwrap();
    let audit = audit.to_string();
    assert!(
        audit.contains("intruder.start") && audit.contains("intruder.delete"),
        "{audit}"
    );
}

#[tokio::test]
async fn an_attack_out_of_scope_fails_and_sends_nothing() {
    let s = stack(true).await;
    let (_c, _csrf) = s.admin().await;
    let port = origin(0).await;
    let cl = signed_in(&s).await;
    let id = cl
        .intruder_start(&attack(
            port,
            "GET /§a§ HTTP/1.1\r\n\r\n",
            "sniper",
            json!([list(&["1", "2"])]),
        ))
        .await
        .unwrap()["id"]
        .as_i64()
        .unwrap();
    let done = finished(&cl, id).await;
    assert_eq!(done["state"], "failed");
    assert!(done["error"].as_str().unwrap().contains("out of scope"), "{done}");
    s.state.inner.proxy.flush();
    assert_eq!(s.project.flow_count().unwrap(), 0);
}

#[tokio::test]
async fn the_stop_switch_ends_a_running_attack() {
    let s = stack(true).await;
    let (c, csrf) = s.admin().await;
    in_scope(&s, &c, &csrf).await;
    let port = origin(1500).await;
    let cl = signed_in(&s).await;
    let mut b = attack(
        port,
        "GET /§a§ HTTP/1.1\r\n\r\n",
        "battering_ram",
        json!([{ "source": { "type": "null", "count": 50 } }]),
    );
    b["options"] = json!({ "concurrency": 2 });
    let id = cl.intruder_start(&b).await.unwrap()["id"].as_i64().unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    // A running attack cannot be deleted.
    assert!(cl.intruder_delete(id).await.is_err());
    assert!(cl.intruder_stop(id).await.unwrap());
    let done = tokio::time::timeout(Duration::from_secs(2), finished(&cl, id))
        .await
        .unwrap();
    assert_eq!(done["state"], "stopped");
    assert!(done["done"].as_u64().unwrap() < 50);
    // Stopping again is harmless.
    assert!(!cl.intruder_stop(id).await.unwrap());
    let audit: Value = c.get(s.url("/audit")).send().await.unwrap().json().await.unwrap();
    assert!(audit.to_string().contains("intruder.stop"));
}

#[tokio::test]
async fn bad_attacks_are_rejected_and_viewers_cannot_start() {
    let s = stack(true).await;
    let (c, csrf) = s.admin().await;
    in_scope(&s, &c, &csrf).await;
    let cl = signed_in(&s).await;
    let ok = attack(1, "GET /§a§ HTTP/1.1\r\n\r\n", "sniper", json!([list(&["1"])]));
    let with = |k: &str, v: Value| {
        let mut b = ok.clone();
        b[k] = v;
        b
    };
    let rejected = |b: Value| {
        let cl = cl.clone();
        async move { cl.intruder_start(&b).await.unwrap_err().status() }
    };
    assert_eq!(
        rejected(with("request", json!(B64.encode("GET / HTTP/1.1\r\n\r\n")))).await,
        Some(400),
        "no positions"
    );
    assert_eq!(
        rejected(with("request", json!(B64.encode("GET /§a HTTP/1.1\r\n\r\n")))).await,
        Some(400),
        "unpaired"
    );
    assert_eq!(rejected(with("request", json!("not base64!"))).await, Some(400));
    assert_eq!(rejected(with("payload_sets", json!([]))).await, Some(400));
    let mut two = with("attack_type", json!("pitchfork"));
    two["request"] = json!(B64.encode("GET /§a§/§b§ HTTP/1.1\r\n\r\n"));
    assert_eq!(rejected(two).await, Some(400), "needs a set per position");
    assert_eq!(rejected(with("port", json!(0))).await, Some(400));
    assert_eq!(
        rejected(with("options", json!({ "concurrency": 0 }))).await,
        Some(400)
    );
    assert_eq!(
        rejected(with(
            "greps",
            json!({ "matches": [{ "pattern": "(", "regex": true }] })
        ))
        .await,
        Some(400)
    );
    assert_eq!(
        rejected(with(
            "payload_sets",
            json!([{ "source": { "type": "list", "items": ["a"] }, "processing": [{ "type": "replace_regex", "pattern": "(", "replacement": "" }] }])
        ))
        .await,
        Some(400)
    );
    assert_eq!(
        rejected(with("payload_sets", json!([{ "source": { "type": "brute_force", "charset": "abcdefghij", "min_len": 1, "max_len": 12 } }]))).await,
        Some(400),
        "too many requests"
    );
    assert_eq!(
        rejected(with("payload_sets", json!([list(&[])]))).await,
        Some(400),
        "no requests"
    );

    // A viewer may read attacks and not start, plan or stop them.
    c.post(s.url("/users"))
        .header("x-csrf-token", &csrf)
        .json(&json!({ "username": "watcher", "password": "another long password", "role": "viewer" }))
        .send()
        .await
        .unwrap();
    let viewer = client();
    let v: Value = viewer
        .post(s.url("/auth/login"))
        .json(&json!({ "username": "watcher", "password": "another long password" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let vcsrf = v["csrf"].as_str().unwrap();
    for (path, method) in [
        ("/intruder/plan", "post"),
        ("/intruder/attacks", "post"),
        ("/intruder/attacks/1/stop", "post"),
    ] {
        let rb = if method == "post" {
            viewer.post(s.url(path))
        } else {
            viewer.get(s.url(path))
        };
        let r = rb.header("x-csrf-token", vcsrf).json(&ok).send().await.unwrap();
        assert_eq!(r.status(), StatusCode::FORBIDDEN, "{path}");
    }
    assert_eq!(
        viewer
            .get(s.url("/intruder/attacks"))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        viewer
            .delete(s.url("/intruder/attacks/1"))
            .header("x-csrf-token", vcsrf)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
}

#[tokio::test]
async fn a_payload_set_can_draw_on_the_results_of_an_earlier_attack() {
    let s = stack(true).await;
    let (c, csrf) = s.admin().await;
    in_scope(&s, &c, &csrf).await;
    let port = origin(0).await;
    let cl = signed_in(&s).await;

    // The first attack's grep extract pulls the path back out of each response.
    let first = cl
        .intruder_start(&attack(
            port,
            "GET /§a§ HTTP/1.1\r\nHost: x\r\n\r\n",
            "sniper",
            json!([list(&["one", "two", "one"])]),
        ))
        .await
        .unwrap()["id"]
        .as_i64()
        .unwrap();
    assert_eq!(finished(&cl, first).await["state"], "completed");

    let from_extracts = json!({ "source": {
        "type": "previous_attack", "attack_id": first, "field": { "type": "extract", "index": 0 }
    }});
    let body = attack(
        port,
        "GET /next/§a§ HTTP/1.1\r\nHost: x\r\n\r\n",
        "sniper",
        json!([from_extracts]),
    );
    // Each value once, in the order it first appeared.
    let plan = cl.intruder_plan(&body).await.unwrap();
    assert_eq!(plan["total"], 2);
    assert_eq!(plan["preview"][0]["payloads"], json!(["one"]));
    assert_eq!(plan["preview"][1]["payloads"], json!(["two"]));

    let second = cl.intruder_start(&body).await.unwrap()["id"].as_i64().unwrap();
    let done = finished(&cl, second).await;
    assert_eq!(done["state"], "completed");
    // The attack is stored as it was asked for, so it can be opened and run again.
    assert_eq!(
        done["config"]["payload_sets"][0]["source"]["type"],
        "previous_attack"
    );

    // A status that no row had leaves nothing to send.
    let none = attack(
        port,
        "GET /§a§ HTTP/1.1\r\n\r\n",
        "sniper",
        json!([{ "source": {
            "type": "previous_attack", "attack_id": first, "status": 404
        }}]),
    );
    assert_eq!(cl.intruder_plan(&none).await.unwrap()["total"], 0);

    // An attack that does not exist is a bad request, not an empty list.
    let missing = attack(
        port,
        "GET /§a§ HTTP/1.1\r\n\r\n",
        "sniper",
        json!([{ "source": { "type": "previous_attack", "attack_id": 9999 } }]),
    );
    assert_eq!(cl.intruder_plan(&missing).await.unwrap_err().status(), Some(400));
}

#[tokio::test]
async fn a_recursive_grep_set_needs_a_grep_extract_rule_to_follow() {
    let s = stack(true).await;
    let (c, csrf) = s.admin().await;
    in_scope(&s, &c, &csrf).await;
    let port = origin(0).await;
    let cl = signed_in(&s).await;
    let chain = json!([{ "source": {
        "type": "recursive_grep", "initial": "a", "extract": 1, "count": 3
    }}]);
    // The helper's greps hold one extract rule: rule 1 does not exist.
    let body = attack(port, "GET /§a§ HTTP/1.1\r\n\r\n", "battering_ram", chain.clone());
    assert_eq!(cl.intruder_plan(&body).await.unwrap_err().status(), Some(400));
    let mut ok = body.clone();
    ok["payload_sets"][0]["source"]["extract"] = json!(0);
    assert_eq!(cl.intruder_plan(&ok).await.unwrap()["total"], 3);
    let sniper = attack(port, "GET /§a§ HTTP/1.1\r\n\r\n", "sniper", chain);
    assert_eq!(cl.intruder_plan(&sniper).await.unwrap_err().status(), Some(400));
}

#[tokio::test]
async fn a_payload_set_can_read_a_wordlist_from_the_servers_wordlist_directory() {
    let lists = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(lists.path().join("Discovery")).unwrap();
    std::fs::write(
        lists.path().join("Discovery/common.txt"),
        "admin\nlogin\n\nbackup\n",
    )
    .unwrap();
    let path = lists.path().to_path_buf();
    let s = common::stack_with(true, move |c| c.wordlist_dir = Some(path)).await;
    let (c, _csrf) = s.admin().await;
    let cl = signed_in(&s).await;

    let listing: Value = c
        .get(s.url("/intruder/wordlists"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(listing["enabled"], true);
    assert_eq!(listing["wordlists"][0]["name"], "Discovery/common.txt");

    let set = |name: &str, limit: Value| json!([{ "source": { "type": "wordlist", "name": name, "limit": limit } }]);
    let req = "GET /§a§ HTTP/1.1\r\n\r\n";
    let plan = cl
        .intruder_plan(&attack(
            80,
            req,
            "sniper",
            set("Discovery/common.txt", Value::Null),
        ))
        .await
        .unwrap();
    assert_eq!(plan["total"], 3);
    assert_eq!(plan["preview"][2]["payloads"], json!(["backup"]));
    let two = cl
        .intruder_plan(&attack(80, req, "sniper", set("Discovery/common.txt", json!(2))))
        .await
        .unwrap();
    assert_eq!(two["total"], 2);

    // Names that leave the directory, or that do not exist, are a 400 and read nothing.
    for bad in ["../outside", "/etc/passwd", "Discovery", "nope.txt"] {
        let r = cl
            .intruder_plan(&attack(80, req, "sniper", set(bad, Value::Null)))
            .await
            .unwrap_err();
        assert_eq!(r.status(), Some(400), "{bad}");
    }
}

#[tokio::test]
async fn without_a_wordlist_directory_the_wordlist_source_is_refused() {
    let s = stack(true).await;
    let (c, _csrf) = s.admin().await;
    let cl = signed_in(&s).await;
    let listing: Value = c
        .get(s.url("/intruder/wordlists"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(listing["enabled"], false);
    let body = attack(
        80,
        "GET /§a§ HTTP/1.1\r\n\r\n",
        "sniper",
        json!([{ "source": { "type": "wordlist", "name": "x.txt" } }]),
    );
    assert_eq!(cl.intruder_plan(&body).await.unwrap_err().status(), Some(400));
}

#[tokio::test]
async fn results_can_be_filtered_with_a_history_query_and_exported() {
    let s = stack(true).await;
    let (c, csrf) = s.admin().await;
    in_scope(&s, &c, &csrf).await;
    let port = origin(0).await;
    let cl = signed_in(&s).await;
    let body = attack(
        port,
        "GET /§a§/§b§ HTTP/1.1\r\nHost: x\r\n\r\n",
        "cluster_bomb",
        json!([list(&["one", "two", "=cmd"]), list(&["x", "y"])]),
    );
    let id = cl.intruder_start(&body).await.unwrap()["id"].as_i64().unwrap();
    assert_eq!(finished(&cl, id).await["state"], "completed");
    s.state.inner.proxy.flush();

    // The query runs on the flow recorded for each result.
    let two = cl.intruder_results_query(id, 0, 100, "path:/two/").await.unwrap();
    let rows = two["rows"].as_array().unwrap();
    assert_eq!(rows.len(), 2);
    assert!(rows.iter().all(|r| r["payloads"][0] == "two"));
    let ors = cl
        .intruder_results_query(id, 0, 100, "path:/one/x or path:/two/y")
        .await
        .unwrap();
    assert_eq!(ors["rows"].as_array().unwrap().len(), 2);
    let not = cl
        .intruder_results_query(id, 0, 100, "source:intruder -path:/two/")
        .await
        .unwrap();
    assert_eq!(not["rows"].as_array().unwrap().len(), 4);
    // Words from the response body are found too; nothing matches a status the server never sent.
    let text = cl
        .intruder_results_query(id, 0, 100, "\"hello /one/y\"")
        .await
        .unwrap();
    assert_eq!(text["rows"].as_array().unwrap().len(), 1);
    let none = cl.intruder_results_query(id, 0, 100, "status:5xx").await.unwrap();
    assert!(none["rows"].as_array().unwrap().is_empty());
    // Paging applies after the filter.
    let page = cl.intruder_results_query(id, 1, 100, "status:200").await.unwrap();
    assert_eq!(page["rows"].as_array().unwrap().len(), 5);
    // `payload:` and `length:` read the result itself and mix with the history keys.
    let both = cl
        .intruder_results_query(id, 0, 100, "payload:TWO status:200")
        .await
        .unwrap();
    assert_eq!(both["rows"].as_array().unwrap().len(), 2);
    let cmd = cl
        .intruder_results_query(id, 0, 100, "payload:=cmd")
        .await
        .unwrap();
    assert_eq!(cmd["rows"].as_array().unwrap().len(), 2);
    let long = cl.intruder_results_query(id, 0, 100, "length:>=1").await.unwrap();
    assert_eq!(long["rows"].as_array().unwrap().len(), 6);
    let huge = cl.intruder_results_query(id, 0, 100, "length:>1m").await.unwrap();
    assert!(huge["rows"].as_array().unwrap().is_empty());
    let err = cl
        .intruder_results_query(id, 0, 100, "length:big")
        .await
        .unwrap_err();
    assert_eq!(err.status(), Some(400));
    // A mistake in the query is a 400 that says what.
    let err = cl
        .intruder_results_query(id, 0, 100, "status:abc")
        .await
        .unwrap_err();
    assert_eq!(err.status(), Some(400));
    assert!(err.to_string().contains("status"), "{err}");

    // Export: CSV by default, in request order, with a formula defused.
    let (csv, cut) = cl.intruder_export(id, "csv", None).await.unwrap();
    assert!(!cut);
    let csv = String::from_utf8(csv).unwrap();
    let lines: Vec<_> = csv.lines().collect();
    assert_eq!(lines.len(), 7, "{csv}");
    assert!(lines[0].starts_with(
        "index,position,payloads,status,length,time_ms,attempts,flow_id,error,matches,extracts"
    ));
    assert!(lines[1].starts_with("0,,one|x,200,"), "{csv}");
    assert!(lines.iter().any(|l| l.contains("'=cmd|x")), "{csv}");
    // JSON and NDJSON, filtered.
    let (json_file, _) = cl.intruder_export(id, "json", Some("path:/two/")).await.unwrap();
    let rows: Value = serde_json::from_slice(&json_file).unwrap();
    assert_eq!(rows.as_array().unwrap().len(), 2);
    let (nd, _) = cl
        .intruder_export(id, "ndjson", Some("path:/two/x"))
        .await
        .unwrap();
    let nd = String::from_utf8(nd).unwrap();
    assert_eq!(nd.lines().count(), 1);
    assert_eq!(
        serde_json::from_str::<Value>(nd.lines().next().unwrap()).unwrap()["payloads"],
        json!(["two", "x"])
    );
    // Headers say it is a download.
    let r = c
        .get(s.url(&format!("/intruder/attacks/{id}/export?format=csv")))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    assert_eq!(r.headers()["content-type"], "text/csv; charset=utf-8");
    assert!(
        r.headers()["content-disposition"]
            .to_str()
            .unwrap()
            .contains(&format!("intruder-{id}.csv"))
    );
    // Bad format, bad query, unknown attack.
    assert_eq!(
        cl.intruder_export(id, "xml", None).await.unwrap_err().status(),
        Some(400)
    );
    assert_eq!(
        cl.intruder_export(id, "csv", Some("status:abc"))
            .await
            .unwrap_err()
            .status(),
        Some(400)
    );
    assert_eq!(
        cl.intruder_export(id + 99, "csv", None)
            .await
            .unwrap_err()
            .status(),
        Some(404)
    );
}

#[tokio::test]
async fn an_unauthenticated_caller_cannot_export() {
    let s = stack(true).await;
    let r = client()
        .get(s.url("/intruder/attacks/1/export"))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
    let r = client()
        .get(s.url("/intruder/attacks/1/results?q=status:200"))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
}
