#![allow(clippy::unwrap_used)]
//! WP-84: notifications to configured destinations when a scheduled scan ends, and cron-style schedules. Destinations
//! are mock webhooks on loopback; nothing leaves the machine.
mod common;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::{Stack, client, stack};
use reqwest::StatusCode;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

/// A webhook that records each request (head and body as text) and answers 200.
struct Hook {
    port: u16,
    seen: Arc<Mutex<Vec<String>>>,
}

impl Hook {
    fn count(&self) -> usize {
        self.seen.lock().unwrap().len()
    }

    fn body(&self, i: usize) -> Value {
        let all = self.seen.lock().unwrap()[i].clone();
        serde_json::from_str(all.split_once("\r\n\r\n").unwrap().1).unwrap()
    }

    fn head(&self, i: usize) -> String {
        self.seen.lock().unwrap()[i].clone()
    }

    async fn wait_for(&self, n: usize) {
        for _ in 0..400 {
            if self.count() >= n {
                return;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        panic!("expected {n} requests, saw {}", self.count());
    }
}

async fn hook() -> Hook {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = seen.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = l.accept().await else {
                return;
            };
            let log = log.clone();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                loop {
                    let n = sock.read(&mut chunk).await.unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                    let text = String::from_utf8_lossy(&buf).to_string();
                    if let Some((head, rest)) = text.split_once("\r\n\r\n") {
                        let want = head
                            .lines()
                            .find_map(|l| {
                                l.to_ascii_lowercase()
                                    .strip_prefix("content-length:")
                                    .map(str::to_string)
                            })
                            .and_then(|v| v.trim().parse::<usize>().ok())
                            .unwrap_or(0);
                        if rest.len() >= want {
                            break;
                        }
                    }
                }
                log.lock()
                    .unwrap()
                    .push(String::from_utf8_lossy(&buf).to_string());
                let _ = sock
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                    .await;
            });
        }
    });
    Hook { port, seen }
}

async fn call(
    s: &Stack,
    c: &reqwest::Client,
    csrf: &str,
    m: reqwest::Method,
    path: &str,
    body: Value,
) -> (StatusCode, Value) {
    let r = c
        .request(m, s.url(path))
        .header("x-csrf-token", csrf)
        .json(&body)
        .send()
        .await
        .unwrap();
    (r.status(), r.json().await.unwrap_or_default())
}

async fn get(s: &Stack, c: &reqwest::Client, path: &str) -> (StatusCode, Value) {
    let r = c.get(s.url(path)).send().await.unwrap();
    (r.status(), r.json().await.unwrap_or_default())
}

async fn in_scope(s: &Stack, c: &reqwest::Client, csrf: &str) {
    let (st, _) = call(
        s,
        c,
        csrf,
        reqwest::Method::PUT,
        "/scope",
        json!({ "include": [{ "host": "127.0.0.1", "allow_private": true }] }),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
}

async fn wait_idle(s: &Stack, c: &reqwest::Client, sid: i64) {
    for _ in 0..400 {
        let (_, v) = get(s, c, "/scan/schedules").await;
        let me = v["schedules"]
            .as_array()
            .unwrap()
            .iter()
            .find(|x| x["id"] == sid)
            .unwrap()
            .clone();
        let (_, runs) = get(s, c, &format!("/scan/runs?schedule={sid}")).await;
        if me["running"] == false && !runs["runs"].as_array().unwrap().is_empty() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("schedule {sid} never went idle");
}

#[tokio::test]
async fn notification_settings_are_admin_only_checked_audited_and_a_test_message_goes_through_the_gate() {
    let s = stack(true).await;
    let (c, csrf) = s.admin().await;
    let put = reqwest::Method::PUT;
    let h = hook().await;
    let mine = format!("http://127.0.0.1:{}/hooks/secretpath42", h.port);

    // A tester (and a viewer) can neither read nor change nor test.
    let (st, _) = call(
        &s,
        &c,
        &csrf,
        reqwest::Method::POST,
        "/users",
        json!({ "username": "tester1", "password": "another long password", "role": "tester" }),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let t = client();
    let v: Value = t
        .post(s.url("/auth/login"))
        .json(&json!({ "username": "tester1", "password": "another long password" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let tcsrf = v["csrf"].as_str().unwrap().to_string();
    assert_eq!(
        t.get(s.url("/notifications")).send().await.unwrap().status(),
        StatusCode::FORBIDDEN
    );
    for (m, p) in [
        (put.clone(), "/notifications"),
        (reqwest::Method::POST, "/notifications/test"),
    ] {
        let (st, _) = call(&s, &t, &tcsrf, m, p, json!({ "destinations": [], "name": "x" })).await;
        assert_eq!(st, StatusCode::FORBIDDEN, "{p}");
    }
    assert_eq!(
        reqwest::Client::new()
            .get(s.url("/notifications"))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );

    // Bad settings are refused: credentials or a query in the URL, another scheme, two with one name, no such vault entry.
    let d = |name: &str, url: &str| json!({ "name": name, "url": url, "allow_private": true });
    for bad in [
        json!({ "destinations": [d("a", "https://u:p@hooks.example/x")] }),
        json!({ "destinations": [d("a", "https://hooks.example/x?token=1")] }),
        json!({ "destinations": [d("a", "ftp://hooks.example/x")] }),
        json!({ "destinations": [d("a", "https://hooks.example/x"), d("a", "https://other.example/x")] }),
        json!({ "destinations": [d("", "https://hooks.example/x")] }),
        json!({ "destinations": [{ "name": "a", "url": "https://hooks.example/x", "vault_id": 99 }] }),
    ] {
        let (st, _) = call(&s, &c, &csrf, put.clone(), "/notifications", bad.clone()).await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{bad}");
    }
    assert_eq!(get(&s, &c, "/notifications").await.1["destinations"], json!([]));

    // A destination named by host name that resolves to loopback and does not say `allow_private` is refused by the
    // gate: nothing is sent. (A literal address in the URL is the admin's explicit choice, as in a scope rule.)
    let (st, vault) = call(
        &s,
        &c,
        &csrf,
        reqwest::Method::POST,
        "/vault",
        json!({ "name": "hook", "kind": "token", "secret": "hooktoken-abc123" }),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{vault}");
    let vid = vault["id"].as_i64().unwrap();
    let (st, _) = call(
        &s,
        &c,
        &csrf,
        put.clone(),
        "/notifications",
        json!({ "destinations": [{ "name": "closed", "url": mine.replace("127.0.0.1", "localhost"), "vault_id": vid }] }),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let (st, e) = call(
        &s,
        &c,
        &csrf,
        reqwest::Method::POST,
        "/notifications/test",
        json!({ "name": "closed" }),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_GATEWAY, "{e}");
    assert!(e.to_string().contains("refused by the gate"), "{e}");
    assert_eq!(h.count(), 0);

    // With allow_private it is delivered, with the vault secret as a bearer token, as JSON.
    let (st, saved) = call(
        &s,
        &c,
        &csrf,
        put.clone(),
        "/notifications",
        json!({ "destinations": [
            { "name": "mine", "url": mine, "vault_id": vid, "allow_private": true },
            { "name": "chat", "url": format!("http://127.0.0.1:{}/slack", h.port), "format": "slack", "allow_private": true }
        ] }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{saved}");
    assert_eq!(saved["destinations"][0]["when"], "new_findings");
    let (st, r) = call(
        &s,
        &c,
        &csrf,
        reqwest::Method::POST,
        "/notifications/test",
        json!({ "name": "mine" }),
    )
    .await;
    assert_eq!((st, r["status"].as_u64()), (StatusCode::OK, Some(200)), "{r}");
    h.wait_for(1).await;
    assert!(
        h.head(0).starts_with("POST /hooks/secretpath42 HTTP/1.1"),
        "{}",
        h.head(0)
    );
    assert!(h.head(0).contains("Authorization: Bearer hooktoken-abc123"));
    assert_eq!(h.body(0)["event"], "test");
    let (st, _) = call(
        &s,
        &c,
        &csrf,
        reqwest::Method::POST,
        "/notifications/test",
        json!({ "name": "chat" }),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(h.body(1)["text"].as_str().unwrap().contains("test notification"));
    let (st, _) = call(
        &s,
        &c,
        &csrf,
        reqwest::Method::POST,
        "/notifications/test",
        json!({ "name": "nope" }),
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND);

    // Every change and test is audited, with the host but never the URL's path or the credential.
    let (_, log) = get(&s, &c, "/audit?limit=100").await;
    let text = log.to_string();
    assert!(
        text.contains("notifications.update") && text.contains("notifications.test"),
        "{text}"
    );
    assert!(text.contains(&format!("127.0.0.1:{}", h.port)));
    assert!(
        !text.contains("secretpath42") && !text.contains("hooktoken-abc123"),
        "{text}"
    );
}

#[tokio::test]
async fn scheduled_runs_tell_the_destinations_that_want_to_know_and_failures_are_audited() {
    let s = stack(true).await;
    let (c, csrf) = s.admin().await;
    in_scope(&s, &c, &csrf).await;
    let tb = bosun_testbed::start("127.0.0.1:0", None).await.unwrap();
    let base = format!("http://127.0.0.1:{}", tb.addr.port());
    let new_only = hook().await;
    let every = hook().await;
    // A port nothing listens on: the notification fails, is audited, and the scan is unaffected.
    let dead = {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        l.local_addr().unwrap().port()
    };
    let (st, saved) = call(
        &s,
        &c,
        &csrf,
        reqwest::Method::PUT,
        "/notifications",
        json!({ "destinations": [
            { "name": "new", "url": format!("http://127.0.0.1:{}/n", new_only.port), "allow_private": true },
            { "name": "every", "url": format!("http://127.0.0.1:{}/slack", every.port), "format": "slack", "when": "every_run", "allow_private": true },
            { "name": "dead", "url": format!("http://127.0.0.1:{dead}/d?x=1"), "allow_private": true }
        ] }),
    )
    .await;
    // The query makes the third invalid; fix it, then go on.
    assert_eq!(st, StatusCode::BAD_REQUEST, "{saved}");
    let (st, _) = call(
        &s,
        &c,
        &csrf,
        reqwest::Method::PUT,
        "/notifications",
        json!({ "destinations": [
            { "name": "new", "url": format!("http://127.0.0.1:{}/n", new_only.port), "allow_private": true },
            { "name": "every", "url": format!("http://127.0.0.1:{}/slack", every.port), "format": "slack", "when": "every_run", "allow_private": true },
            { "name": "dead", "url": format!("http://127.0.0.1:{dead}/d"), "allow_private": true }
        ] }),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let one = json!({ "targets": [{ "url": format!("{base}/search?q=boat") }], "concurrency": 1 });
    let (st, sch) = call(
        &s,
        &c,
        &csrf,
        reqwest::Method::POST,
        "/scan/schedules",
        json!({ "name": "nightly", "every_secs": 600, "scan": one }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{sch}");
    let sid = sch["id"].as_i64().unwrap();
    let run = format!("/scan/schedules/{sid}/run");

    // First run: the baseline, every finding is new.
    let (st, _) = call(&s, &c, &csrf, reqwest::Method::POST, &run, json!({})).await;
    assert_eq!(st, StatusCode::OK);
    wait_idle(&s, &c, sid).await;
    new_only.wait_for(1).await;
    every.wait_for(1).await;
    let m = new_only.body(0);
    assert_eq!(m["event"], "scan.run");
    assert_eq!(m["schedule"]["name"], "nightly");
    assert_eq!(m["baseline"], true);
    assert!(m["counts"]["new"].as_u64().unwrap() >= 1, "{m}");
    assert!(m["new"][0]["url"].as_str().unwrap().starts_with(&base), "{m}");
    assert!(every.body(0)["text"].as_str().unwrap().contains("nightly"));
    assert!(new_only.head(0).starts_with("POST /n HTTP/1.1"));

    // Second run: nothing new. The every-run destination hears; the new-findings one does not.
    // (A scheduled scan never has two in flight, so wait for the first one's notification to finish.)
    for _ in 0..200 {
        let (_, log) = get(&s, &c, "/audit?limit=200").await;
        if log.to_string().matches("notify.fail").count() >= 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let (st, _) = call(&s, &c, &csrf, reqwest::Method::POST, &run, json!({})).await;
    assert_eq!(st, StatusCode::OK);
    every.wait_for(2).await;
    wait_idle(&s, &c, sid).await;
    let m = every.body(1);
    assert!(m["text"].as_str().unwrap().contains("0 new"), "{m}");
    assert_eq!(new_only.count(), 1);

    // A scan by hand is not a scheduled run: nobody is told.
    let (st, v) = call(
        &s,
        &c,
        &csrf,
        reqwest::Method::POST,
        "/scan/scans",
        json!({ "targets": [{ "url": format!("{base}/search?q=boat") }, { "url": format!("{base}/item?id=1") }], "concurrency": 1 }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{v}");
    let id = v["id"].as_u64().unwrap();
    for _ in 0..300 {
        if get(&s, &c, &format!("/scan/scans/{id}")).await.1["state"] == "done" {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!((new_only.count(), every.count()), (1, 2));

    // The sends and the dead destination's failures are in the audit log, without a path or a secret.
    let (_, log) = get(&s, &c, "/audit?limit=200").await;
    let text = log.to_string();
    assert!(
        text.contains("notify.send") && text.contains("notify.fail"),
        "{text}"
    );
    assert!(text.contains("destination \\\"dead\\\""), "{text}");
}

#[tokio::test]
async fn a_cron_schedule_is_checked_found_due_at_its_next_time_and_rescheduled_by_the_clock() {
    let s = stack(true).await;
    let (c, csrf) = s.admin().await;
    in_scope(&s, &c, &csrf).await;
    let post = reqwest::Method::POST;
    let one = json!({ "targets": [{ "url": "http://127.0.0.1:9/x" }] });
    let add = |extra: Value| {
        let mut b = json!({ "name": "c", "scan": one });
        b.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        b
    };
    // Exactly one of every_secs and cron; a valid expression; runs at least five minutes apart.
    for bad in [
        add(json!({})),
        add(json!({ "every_secs": 600, "cron": "0 3 * * *" })),
        add(json!({ "cron": "0 3 * *" })),
        add(json!({ "cron": "61 3 * * *" })),
        add(json!({ "cron": "*/2 * * * *" })),
        add(json!({ "cron": "0 0 31 2 *" })),
    ] {
        let (st, e) = call(&s, &c, &csrf, post.clone(), "/scan/schedules", bad.clone()).await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{bad} -> {e}");
    }
    let (st, sch) = call(
        &s,
        &c,
        &csrf,
        post.clone(),
        "/scan/schedules",
        add(json!({ "cron": "*/10 * * * *" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{sch}");
    let sid = sch["id"].as_i64().unwrap();
    assert_eq!(
        (sch["cron"].as_str(), sch["every_secs"].as_u64()),
        (Some("*/10 * * * *"), Some(0))
    );
    let next = sch["next_ms"].as_i64().unwrap();
    let now = bosun_model::now_ms();
    assert!(
        next > now && next - now <= 600_000 && next % 600_000 == 0,
        "{next} {now}"
    );
    // Not due before its time.
    assert!(bosun_api::schedule::tick(&s.state, next - 1).await.is_empty());
    // At its time it starts, and the next run is the next clock time, not an interval after the tick.
    let started = bosun_api::schedule::tick(&s.state, next + 5_000).await;
    assert_eq!(started.len(), 1);
    let (_, v) = get(&s, &c, "/scan/schedules").await;
    assert_eq!(v["schedules"][0]["next_ms"].as_i64(), Some(next + 600_000));
    assert_eq!(v["schedules"][0]["last_ms"].as_i64(), Some(next + 5_000));
    // Off and on again: the next run is the next clock time after now.
    let put = reqwest::Method::PUT;
    for on in [false, true] {
        let (st, _) = call(
            &s,
            &c,
            &csrf,
            put.clone(),
            &format!("/scan/schedules/{sid}"),
            json!({ "enabled": on }),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
    }
    let (_, v) = get(&s, &c, "/scan/schedules").await;
    let n2 = v["schedules"][0]["next_ms"].as_i64().unwrap();
    assert!(n2 % 600_000 == 0 && n2 > bosun_model::now_ms());
    let (_, log) = get(&s, &c, "/audit?limit=100").await;
    assert!(log.to_string().contains("at cron"), "{log}");
    // The cron time survives a reopen of the file.
    let row = s.project.schedule_get(sid).unwrap().unwrap();
    assert_eq!(row.cron.as_deref(), Some("*/10 * * * *"));
}
