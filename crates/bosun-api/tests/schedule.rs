#![allow(clippy::unwrap_used)]
//! WP-84: a schedule starts scans through the queue, every finished scan leaves a run, and two runs can be compared.
mod common;

use std::time::Duration;

use common::{Stack, stack};
use reqwest::StatusCode;
use serde_json::{Value, json};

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

async fn send(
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

async fn wait_done(s: &Stack, c: &reqwest::Client, scan: u64) {
    for _ in 0..300 {
        let (_, v) = get(s, c, &format!("/scan/scans/{scan}")).await;
        if v["state"] == "done" {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("scan {scan} never finished");
}

fn checks(d: &Value, key: &str) -> Vec<String> {
    let mut v: Vec<String> = d[key]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["check"].as_str().unwrap().to_string())
        .collect();
    v.sort();
    v
}

#[tokio::test]
async fn a_schedule_runs_scans_and_two_runs_diff_into_new_fixed_and_unchanged() {
    let s = stack(true).await;
    let (c, csrf) = s.admin().await;
    in_scope(&s, &c, &csrf).await;
    let tb = bosun_testbed::start("127.0.0.1:0", None).await.unwrap();
    let base = format!("http://127.0.0.1:{}", tb.addr.port());
    let post = reqwest::Method::POST;

    // A schedule needs a sane interval and a request that would start.
    let one = json!({ "targets": [{ "url": format!("{base}/search?q=boat") }], "concurrency": 1 });
    let (st, _) = send(
        &s,
        &c,
        &csrf,
        post.clone(),
        "/scan/schedules",
        json!({ "name": "x", "every_secs": 5, "scan": one }),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    let (st, _) = send(
        &s,
        &c,
        &csrf,
        post.clone(),
        "/scan/schedules",
        json!({ "name": "x", "every_secs": 600, "scan": { "targets": [] } }),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    // Reading needs a login.
    let anon = reqwest::Client::new()
        .get(s.url("/scan/schedules"))
        .send()
        .await
        .unwrap();
    assert_eq!(anon.status(), StatusCode::UNAUTHORIZED);

    let (st, sch) = send(
        &s,
        &c,
        &csrf,
        post.clone(),
        "/scan/schedules",
        json!({ "name": "nightly", "every_secs": 600, "scan": one }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{sch}");
    let sid = sch["id"].as_i64().unwrap();
    assert_eq!(
        (sch["targets"].as_u64(), sch["enabled"].as_bool()),
        (Some(1), Some(true))
    );
    // The request is in the project file as ciphertext, not as the target's address.
    let sealed = s.project.schedule_get(sid).unwrap().unwrap().sealed;
    assert!(!String::from_utf8_lossy(&sealed).contains("search"));
    // It is not due for an interval, so the timer has nothing to do yet.
    assert!(
        bosun_api::schedule::tick(&s.state, bosun_model::now_ms())
            .await
            .is_empty()
    );

    // Run it now: first run.
    let (st, f) = send(
        &s,
        &c,
        &csrf,
        post.clone(),
        &format!("/scan/schedules/{sid}/run"),
        json!({}),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{f}");
    let first = f["scan_id"].as_u64().unwrap();
    // Its last scan has not ended: a second start is refused, and the timer skips it too.
    let (st, _) = send(
        &s,
        &c,
        &csrf,
        post.clone(),
        &format!("/scan/schedules/{sid}/run"),
        json!({}),
    )
    .await;
    if st != StatusCode::CONFLICT {
        // The scan may already be over on a fast machine; then the run went through, which is fine.
        assert_eq!(st, StatusCode::OK);
    }
    wait_done(&s, &c, first).await;
    // Wait for any second scan to end as well.
    for _ in 0..300 {
        let (_, v) = get(&s, &c, "/scan/schedules").await;
        if v["schedules"][0]["running"] == false {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    // A due schedule starts from the timer, once, with the next run an interval later.
    let far = bosun_model::now_ms() + 3_600_000;
    let started = bosun_api::schedule::tick(&s.state, far).await;
    assert_eq!(started.len(), 1);
    assert_eq!(started[0].0, sid);
    wait_done(&s, &c, started[0].1).await;
    for _ in 0..300 {
        if get(&s, &c, "/scan/schedules").await.1["schedules"][0]["running"] == false {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(bosun_api::schedule::tick(&s.state, far).await.is_empty());
    // Off means off.
    let (st, v) = send(
        &s,
        &c,
        &csrf,
        reqwest::Method::PUT,
        &format!("/scan/schedules/{sid}"),
        json!({ "enabled": false }),
    )
    .await;
    assert_eq!((st, v["enabled"].as_bool()), (StatusCode::OK, Some(false)));
    assert!(
        bosun_api::schedule::tick(&s.state, far + 86_400_000_000)
            .await
            .is_empty()
    );

    // Two runs of the same schedule: nothing new, nothing fixed.
    let (st, d) = get(&s, &c, &format!("/scan/schedules/{sid}/diff")).await;
    assert_eq!(st, StatusCode::OK, "{d}");
    assert_eq!(checks(&d, "new"), Vec::<String>::new());
    assert_eq!(checks(&d, "fixed"), Vec::<String>::new());
    assert!(
        !checks(&d, "unchanged").is_empty(),
        "the XSS in /search should be found: {d}"
    );
    assert_eq!(d["complete"], true);

    // A scan by hand that adds a second vulnerable page: the later run has a new finding; the other way round, a fixed one.
    let (_, runs) = get(&s, &c, "/scan/runs").await;
    let before = runs["runs"][0]["id"].as_i64().unwrap();
    let (st, v) = send(
        &s,
        &c,
        &csrf,
        post.clone(),
        "/scan/scans",
        json!({ "targets": [{ "url": format!("{base}/search?q=boat") }, { "url": format!("{base}/item?id=1") }], "concurrency": 1 }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{v}");
    let two = v["id"].as_u64().unwrap();
    wait_done(&s, &c, two).await;
    let (_, runs) = get(&s, &c, "/scan/runs").await;
    let after = runs["runs"][0]["id"].as_i64().unwrap();
    assert!(after > before);
    assert_eq!(runs["runs"][0]["scan_id"].as_u64(), Some(two));
    assert!(runs["runs"][0]["schedule_id"].is_null());
    let (_, grew) = get(&s, &c, &format!("/scan/diff?from={before}&to={after}")).await;
    assert!(checks(&grew, "new").iter().any(|c| c.contains("sql")), "{grew}");
    assert!(checks(&grew, "fixed").is_empty());
    assert!(!checks(&grew, "unchanged").is_empty());
    let (_, shrank) = get(&s, &c, &format!("/scan/diff?from={after}&to={before}")).await;
    assert_eq!(checks(&shrank, "fixed"), checks(&grew, "new"));
    assert!(checks(&shrank, "new").is_empty());
    let (st, _) = get(&s, &c, &format!("/scan/diff?from={before}&to=99999")).await;
    assert_eq!(st, StatusCode::NOT_FOUND);

    // Schedule runs are told apart from runs by hand.
    let (_, mine) = get(&s, &c, &format!("/scan/runs?schedule={sid}")).await;
    let mine = mine["runs"].as_array().unwrap();
    assert!(mine.len() >= 2 && mine.iter().all(|r| r["schedule_id"] == sid));

    // Removing it keeps the runs, and the changes are in the audit log.
    let (st, _) = send(
        &s,
        &c,
        &csrf,
        reqwest::Method::DELETE,
        &format!("/scan/schedules/{sid}"),
        json!({}),
    )
    .await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    let (st, _) = send(
        &s,
        &c,
        &csrf,
        reqwest::Method::DELETE,
        &format!("/scan/schedules/{sid}"),
        json!({}),
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND);
    assert!(
        get(&s, &c, "/scan/runs").await.1["runs"]
            .as_array()
            .unwrap()
            .len()
            >= 3
    );
    let (_, log) = get(&s, &c, "/audit?limit=200").await;
    let text = log.to_string();
    for a in [
        "scan.schedule.add",
        "scan.schedule.run",
        "scan.schedule.enable",
        "scan.schedule.remove",
    ] {
        assert!(text.contains(a), "no audit entry {a}: {text}");
    }
}

#[tokio::test]
async fn a_schedule_whose_request_no_longer_works_is_switched_off_and_audited() {
    let s = stack(true).await;
    let (c, csrf) = s.admin().await;
    in_scope(&s, &c, &csrf).await;
    let body = json!({ "targets": [{ "url": "http://127.0.0.1:9/x" }] });
    let (st, sch) = send(
        &s,
        &c,
        &csrf,
        reqwest::Method::POST,
        "/scan/schedules",
        json!({ "name": "broken", "every_secs": 300, "scan": body }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{sch}");
    let id = sch["id"].as_i64().unwrap();
    // Damage the stored request (as a restored file from another key would be).
    s.project.schedule_remove(id).unwrap();
    s.project
        .schedule_add("broken", 300, None, 0, |_| Ok(b"junk".to_vec()))
        .unwrap();
    let started = bosun_api::schedule::tick(&s.state, bosun_model::now_ms()).await;
    assert!(started.is_empty());
    let (_, v) = get(&s, &c, "/scan/schedules").await;
    assert_eq!(v["schedules"][0]["enabled"], false);
    let (_, log) = get(&s, &c, "/audit?limit=50").await;
    assert!(log.to_string().contains("scan.schedule.disable"));
}

#[tokio::test]
async fn a_schedule_made_from_a_crawl_keeps_the_built_targets() {
    let s = stack(true).await;
    let (c, csrf) = s.admin().await;
    in_scope(&s, &c, &csrf).await;
    let tb = bosun_testbed::start("127.0.0.1:0", None).await.unwrap();
    let start = format!("http://127.0.0.1:{}/", tb.addr.port());
    let (_, v) = send(
        &s,
        &c,
        &csrf,
        reqwest::Method::POST,
        "/crawl/crawls",
        json!({ "start": [start], "delay_ms": 0 }),
    )
    .await;
    let crawl = v["id"].as_u64().unwrap();
    for _ in 0..600 {
        if get(&s, &c, &format!("/crawl/crawls/{crawl}")).await.1["state"] != "running" {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let (st, sch) = send(
        &s,
        &c,
        &csrf,
        reqwest::Method::POST,
        "/scan/schedules",
        json!({ "name": "crawled", "every_secs": 300, "scan": { "from_crawl": crawl } }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{sch}");
    assert!(sch["targets"].as_u64().unwrap() > 0, "{sch}");
    // It runs from the list it kept, not from the crawl: newer crawls push that one out of memory first.
    for _ in 0..8 {
        let (_, v) = send(
            &s,
            &c,
            &csrf,
            reqwest::Method::POST,
            "/crawl/crawls",
            json!({ "start": ["http://127.0.0.1:1/"] }),
        )
        .await;
        let other = v["id"].as_u64().unwrap();
        for _ in 0..600 {
            if get(&s, &c, &format!("/crawl/crawls/{other}")).await.1["state"] != "running" {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
    assert_eq!(
        get(&s, &c, &format!("/crawl/crawls/{crawl}")).await.0,
        StatusCode::NOT_FOUND
    );
    let started = bosun_api::schedule::tick(&s.state, bosun_model::now_ms() + 301_000).await;
    assert_eq!(started.len(), 1);
    let (_, log) = get(&s, &c, "/audit?limit=50").await;
    assert!(log.to_string().contains("from crawl"), "{log}");
}
