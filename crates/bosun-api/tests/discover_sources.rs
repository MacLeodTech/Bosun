#![allow(clippy::unwrap_used)]
//! Discovery runs that read their words from a file or the vault, send parameters in batches and sign in.
mod common;

use std::time::Duration;

use common::{Stack, stack_with};
use reqwest::StatusCode;
use serde_json::{Value, json};

async fn post(s: &Stack, c: &reqwest::Client, csrf: &str, path: &str, body: Value) -> (StatusCode, Value) {
    let r = c
        .post(s.url(path))
        .header("x-csrf-token", csrf)
        .json(&body)
        .send()
        .await
        .unwrap();
    let st = r.status();
    let t = r.text().await.unwrap();
    (st, serde_json::from_str(&t).unwrap_or(Value::String(t)))
}

async fn ended(s: &Stack, c: &reqwest::Client, id: u64) -> Value {
    for _ in 0..300 {
        let d: Value = c
            .get(s.url(&format!("/discover/runs/{id}")))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        if d["state"] != "running" {
            return d;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("the run did not end");
}

fn words(d: &Value) -> Vec<String> {
    d["results"]
        .as_array()
        .unwrap()
        .iter()
        .map(|h| h["word"].as_str().unwrap().to_string())
        .collect()
}

#[tokio::test]
async fn words_come_from_a_file_or_the_vault_and_runs_can_sign_in_and_batch() {
    let lists = tempfile::tempdir().unwrap();
    std::fs::write(
        lists.path().join("small.txt"),
        "# a comment\nadmin\nnot a word\n\nnothing-here\nbackup.zip\n",
    )
    .unwrap();
    let dir = lists.path().to_path_buf();
    let s = stack_with(true, move |c| c.wordlist_dir = Some(dir)).await;
    let (c, csrf) = s.admin().await;
    let tb = bosun_testbed::start("127.0.0.1:0", None).await.unwrap();
    let port = tb.addr.port();
    let base = format!("http://127.0.0.1:{port}/");
    let r = c
        .put(s.url("/scope"))
        .header("x-csrf-token", &csrf)
        .json(&json!({ "include": [{ "host": "127.0.0.1", "allow_private": true }] }))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);

    // A file below the wordlist directory: lines that are not single tokens are left out.
    let (st, v) = post(
        &s,
        &c,
        &csrf,
        "/discover/runs",
        json!({ "base": base, "wordlist": { "name": "small.txt" }, "max_depth": 0 }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{v}");
    let d = ended(&s, &c, v["id"].as_u64().unwrap()).await;
    assert_eq!(d["state"], "done", "{d}");
    let mut got = words(&d);
    got.sort();
    assert_eq!(got, ["admin", "backup.zip"], "{d}");

    // Names outside the directory, missing files and an empty result are refused.
    for bad in [
        json!({ "base": base, "wordlist": { "name": "../etc/passwd" } }),
        json!({ "base": base, "wordlist": { "name": "missing.txt" } }),
        json!({ "base": base, "vault_wordlist": 9999 }),
    ] {
        assert_eq!(
            post(&s, &c, &csrf, "/discover/runs", bad).await.0,
            StatusCode::BAD_REQUEST
        );
    }

    // A vault entry as the list: 100 names, one of them real.
    let secret: String = (0..100)
        .map(|i| {
            if i == 61 {
                "debug\n".to_string()
            } else {
                format!("field{i}\n")
            }
        })
        .collect();
    let (st, v) = post(
        &s,
        &c,
        &csrf,
        "/vault",
        json!({ "name": "param list", "kind": "other", "secret": secret }),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{v}");
    let list_id = v["id"].as_i64().unwrap();
    let (st, v) = post(
        &s,
        &c,
        &csrf,
        "/discover/runs",
        json!({
            "base": format!("{base}tool"), "mode": "params", "vault_wordlist": list_id, "batch": 20
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{v}");
    let d = ended(&s, &c, v["id"].as_u64().unwrap()).await;
    assert_eq!(d["state"], "done", "{d}");
    assert_eq!(words(&d), ["debug"], "{d}");
    // 100 names in batches of 20 take far fewer requests than one each.
    assert!(d["requests"].as_u64().unwrap() < 50, "{d}");
    assert_eq!(
        post(
            &s,
            &c,
            &csrf,
            "/discover/runs",
            json!({ "base": base, "mode": "params", "batch": 101 })
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );

    // Signed in: the login uses a vault password; only the session sees /app/ledger.
    let (_, v) = post(
        &s,
        &c,
        &csrf,
        "/vault",
        json!({ "name": "alice pw", "kind": "password", "secret": "alicepw" }),
    )
    .await;
    let pw = v["id"].as_i64().unwrap();
    let app = format!("{base}app/");
    let run = |session: Option<Value>| {
        let (s, c, csrf, app) = (&s, &c, &csrf, app.clone());
        async move {
            let mut b = json!({ "base": app, "words": ["ledger", "nothing-here"], "max_depth": 0 });
            if let Some(x) = session {
                b["session"] = x;
            }
            let (st, v) = post(s, c, csrf, "/discover/runs", b).await;
            assert_eq!(st, StatusCode::OK, "{v}");
            ended(s, c, v["id"].as_u64().unwrap()).await
        }
    };
    assert!(words(&run(None).await).is_empty());
    let login = json!({
        "login": {
            "url": format!("{base}login"),
            "body": format!("user=alice&pass={{{{vault:{pw}|url}}}}"),
        },
        "capture": { "kind": "cookies" },
    });
    let d = run(Some(login)).await;
    assert_eq!(words(&d), ["ledger"], "{d}");
    // A login that cannot be built is refused before anything is sent.
    let nope = json!({
        "login": { "url": format!("{base}login"), "body": "pass={{vault:99999}}" },
        "capture": { "kind": "cookies" },
    });
    assert_eq!(
        post(
            &s,
            &c,
            &csrf,
            "/discover/runs",
            json!({ "base": app, "session": nope })
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );

    // The audit trail says a list and a login were used, and never what they held.
    let audit = c.get(s.url("/audit")).send().await.unwrap().text().await.unwrap();
    assert!(audit.contains("from a wordlist file"), "{audit}");
    assert!(audit.contains(&format!("from vault entry {list_id}")), "{audit}");
    assert!(audit.contains("signed in"), "{audit}");
    assert!(
        !audit.contains("alicepw") && !audit.contains("field61"),
        "{audit}"
    );
}

#[tokio::test]
async fn a_wordlist_file_needs_the_servers_wordlist_directory() {
    let s = common::stack(true).await;
    let (c, csrf) = s.admin().await;
    let (st, v) = post(
        &s,
        &c,
        &csrf,
        "/discover/runs",
        json!({ "base": "http://127.0.0.1:1/", "wordlist": { "name": "x.txt" } }),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{v}");
}
