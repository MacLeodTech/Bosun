//! Per-user interface preferences, and the scope label and summary.

#![allow(clippy::unwrap_used)] // helpers outside #[test] fns

mod common;
use common::*;

use reqwest::StatusCode;
use serde_json::{Value, json};

/// Create a user and sign in; returns the cookie client and its CSRF token.
async fn user(
    s: &Stack,
    admin: &reqwest::Client,
    csrf: &str,
    name: &str,
    role: &str,
) -> (reqwest::Client, String) {
    let r = admin
        .post(s.url("/users"))
        .header("x-csrf-token", csrf)
        .json(&json!({ "username": name, "password": "another long password", "role": role }))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::CREATED);
    let c = client();
    let v: Value = c
        .post(s.url("/auth/login"))
        .json(&json!({ "username": name, "password": "another long password" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    (c, v["csrf"].as_str().unwrap().to_string())
}

async fn put_pref(s: &Stack, c: &reqwest::Client, csrf: &str, key: &str, value: Value) -> StatusCode {
    c.put(s.url(&format!("/me/prefs/{key}")))
        .header("x-csrf-token", csrf)
        .json(&json!({ "value": value }))
        .send()
        .await
        .unwrap()
        .status()
}

async fn prefs(s: &Stack, c: &reqwest::Client) -> Value {
    c.get(s.url("/me/prefs"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap()
}

#[tokio::test]
async fn preferences_round_trip_and_stay_with_their_user() {
    let s = stack(true).await;
    let (admin, acsrf) = s.admin().await;
    let (v, vcsrf) = user(&s, &admin, &acsrf, "watcher", "viewer").await;
    assert_eq!(prefs(&s, &v).await, json!({ "prefs": {} }));
    assert_eq!(
        put_pref(&s, &v, &vcsrf, "theme", json!("dark")).await,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        put_pref(&s, &v, &vcsrf, "bindings", json!({ "a": ["x", 1, null] })).await,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        prefs(&s, &v).await,
        json!({ "prefs": { "theme": "dark", "bindings": { "a": ["x", 1, null] } } })
    );
    // The admin has their own set: nothing of the viewer's, and writing does not touch the viewer's.
    assert_eq!(prefs(&s, &admin).await, json!({ "prefs": {} }));
    assert_eq!(
        put_pref(&s, &admin, &acsrf, "theme", json!("light")).await,
        StatusCode::NO_CONTENT
    );
    assert_eq!(prefs(&s, &v).await["prefs"]["theme"], "dark");
    assert_eq!(prefs(&s, &admin).await["prefs"]["theme"], "light");
    // Replace and delete.
    put_pref(&s, &v, &vcsrf, "theme", json!("light")).await;
    assert_eq!(prefs(&s, &v).await["prefs"]["theme"], "light");
    let r = v
        .delete(s.url("/me/prefs/theme"))
        .header("x-csrf-token", &vcsrf)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::NO_CONTENT);
    assert!(prefs(&s, &v).await["prefs"].get("theme").is_none());
    // Needs a session.
    assert_eq!(
        client().get(s.url("/me/prefs")).send().await.unwrap().status(),
        StatusCode::UNAUTHORIZED
    );
    // A write needs the CSRF token like every change.
    let r = v
        .put(s.url("/me/prefs/theme"))
        .json(&json!({ "value": "x" }))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn unknown_keys_and_oversized_values_are_refused() {
    let s = stack(true).await;
    let (c, csrf) = s.admin().await;
    assert_eq!(
        put_pref(&s, &c, &csrf, "evil", json!(1)).await,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        put_pref(&s, &c, &csrf, "Theme", json!(1)).await,
        StatusCode::BAD_REQUEST,
        "keys match exactly"
    );
    let r = c
        .delete(s.url("/me/prefs/evil"))
        .header("x-csrf-token", &csrf)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::BAD_REQUEST);
    // One value over 16 KiB.
    assert_eq!(
        put_pref(&s, &c, &csrf, "rail", json!("x".repeat(16 * 1024))).await,
        StatusCode::PAYLOAD_TOO_LARGE
    );
    assert_eq!(
        put_pref(&s, &c, &csrf, "rail", json!("x".repeat(1000))).await,
        StatusCode::NO_CONTENT
    );
    // Nesting.
    let mut deep = json!(1);
    for _ in 0..40 {
        deep = json!([deep]);
    }
    assert_eq!(
        put_pref(&s, &c, &csrf, "rail", deep).await,
        StatusCode::BAD_REQUEST
    );
    // The total: 4 values of about 15 KiB fit in 64 KiB, the fifth does not.
    let big = json!("y".repeat(15 * 1024));
    for k in ["theme", "density", "tableDensity", "uiFontSize"] {
        assert_eq!(
            put_pref(&s, &c, &csrf, k, big.clone()).await,
            StatusCode::NO_CONTENT
        );
    }
    assert_eq!(
        put_pref(&s, &c, &csrf, "editorFontSize", big.clone()).await,
        StatusCode::PAYLOAD_TOO_LARGE
    );
    // Replacing a value counts the new one, not both.
    assert_eq!(
        put_pref(&s, &c, &csrf, "theme", big).await,
        StatusCode::NO_CONTENT
    );
}

#[tokio::test]
async fn a_read_only_token_reads_preferences_but_cannot_write_them() {
    let s = stack(true).await;
    let (c, csrf) = s.admin().await;
    put_pref(&s, &c, &csrf, "theme", json!("dark")).await;
    let t: Value = c
        .post(s.url("/tokens"))
        .header("x-csrf-token", &csrf)
        .json(&json!({ "name": "ro", "scope": "read", "expires_days": 1 }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let token = t["token"].as_str().unwrap();
    let bare = client();
    let r = bare
        .get(s.url("/me/prefs"))
        .bearer_auth(token)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let body: Value = r.json().await.unwrap();
    assert_eq!(body["prefs"]["theme"], "dark");
    let r = bare
        .put(s.url("/me/prefs/theme"))
        .bearer_auth(token)
        .json(&json!({ "value": "light" }))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::FORBIDDEN);
    let r = bare
        .delete(s.url("/me/prefs/theme"))
        .bearer_auth(token)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::FORBIDDEN);
    assert_eq!(prefs(&s, &c).await["prefs"]["theme"], "dark");
}

#[tokio::test]
async fn the_scope_label_is_validated_role_checked_and_audited() {
    let s = stack(true).await;
    let (admin, acsrf) = s.admin().await;
    let (v, vcsrf) = user(&s, &admin, &acsrf, "watcher", "viewer").await;
    let unset: Value = v
        .get(s.url("/scope/label"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(unset["name"], "");
    let put = |c: &reqwest::Client, csrf: String, body: Value| {
        let req = c
            .put(s.url("/scope/label"))
            .header("x-csrf-token", csrf)
            .json(&body);
        async move { req.send().await.unwrap() }
    };
    let r = put(&v, vcsrf.clone(), json!({ "name": "Acme", "colour": "red" })).await;
    assert_eq!(r.status(), StatusCode::FORBIDDEN, "viewers cannot set it");
    for bad in [
        json!({ "name": "   " }),
        json!({ "name": "x".repeat(61) }),
        json!({ "name": "a\u{7}b" }),
        json!({ "name": "Acme", "colour": "pink" }),
    ] {
        let r = put(&admin, acsrf.clone(), bad.clone()).await;
        assert_eq!(r.status(), StatusCode::BAD_REQUEST, "{bad}");
    }
    let r = put(
        &admin,
        acsrf.clone(),
        json!({ "name": "  Acme prod  ", "colour": "teal" }),
    )
    .await;
    assert_eq!(r.status(), StatusCode::OK);
    let got: Value = v
        .get(s.url("/scope/label"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(got, json!({ "name": "Acme prod", "colour": "teal" }));
    let audit: Value = admin
        .get(s.url("/audit"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        audit
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["action"] == "scope.label"),
        "{audit}"
    );
}

#[tokio::test]
async fn the_scope_summary_counts_rules_and_hosts() {
    let s = stack(true).await;
    let (admin, acsrf) = s.admin().await;
    let (v, _) = user(&s, &admin, &acsrf, "watcher", "viewer").await;
    recorded(&s, "/x", "", b"hi", None);
    let get = || async {
        let r = v.get(s.url("/scope/summary")).send().await.unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        r.json::<Value>().await.unwrap()
    };
    let before = get().await;
    assert_eq!(before["include_rules"], 0);
    assert_eq!(before["hosts_in_scope"], 0);
    assert_eq!(before["hosts_out_of_scope"], 1);
    assert_eq!(before["label"]["name"], "");
    let r = admin
        .put(s.url("/scope"))
        .header("x-csrf-token", &acsrf)
        .json(&json!({ "include": [{ "host": "a.test" }], "exclude": [{ "host": "b.test" }] }))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    admin
        .put(s.url("/scope/label"))
        .header("x-csrf-token", &acsrf)
        .json(&json!({ "name": "Acme", "colour": "blue" }))
        .send()
        .await
        .unwrap();
    let after = get().await;
    assert_eq!(after["include_rules"], 1);
    assert_eq!(after["exclude_rules"], 1);
    assert_eq!(after["hosts_in_scope"], 1);
    assert_eq!(after["hosts_out_of_scope"], 0);
    assert_eq!(after["label"], json!({ "name": "Acme", "colour": "blue" }));
}
