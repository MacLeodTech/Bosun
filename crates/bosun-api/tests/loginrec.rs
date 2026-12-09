#![allow(clippy::unwrap_used)]
//! Recorded browser logins and saved login macros (WP-56): role checks, validation, audit, and that no secret is in
//! what is saved or listed. The recording itself (needs a browser) is covered with a scripted engine in
//! `loginrec`'s unit tests; here the routes that do not need one.
mod common;

use common::{client, stack};
use reqwest::StatusCode;
use serde_json::{Value, json};

const PASSWORD: &str = "Tr0ub4dor&3-recorded";

async fn vault_entry(s: &common::Stack, c: &reqwest::Client, csrf: &str) -> i64 {
    let r: Value = c
        .post(s.url("/vault"))
        .header("x-csrf-token", csrf)
        .json(&json!({ "name": "shop password", "kind": "password", "secret": PASSWORD }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    r["id"].as_i64().unwrap()
}

#[tokio::test]
async fn macros_are_saved_listed_and_deleted_with_placeholders_only_and_audited() {
    let s = stack(false).await;
    let (c, csrf) = s.admin().await;
    let id = vault_entry(&s, &c, &csrf).await;
    let put = |name: &str, body: Value| {
        let (c, csrf, url) = (c.clone(), csrf.clone(), s.url(&format!("/login-macros/{name}")));
        async move {
            c.put(url)
                .header("x-csrf-token", csrf)
                .json(&body)
                .send()
                .await
                .unwrap()
        }
    };
    let spec = json!({
        "login": {
            "url": "http://shop.test/login",
            "headers": ["X-CSRF: t1"],
            "body": format!("user=alice&pw={{{{vault:{id}|url}}}}"),
            "content_type": "application/x-www-form-urlencoded"
        },
        "capture": { "kind": "cookies" }
    });
    assert_eq!(put("shop", spec.clone()).await.status(), StatusCode::NO_CONTENT);

    // A placeholder for an entry that does not exist, a bad URL and a bad name are refused.
    let missing = json!({
        "login": { "url": "http://shop.test/login", "body": "pw={{vault:999}}" },
        "capture": { "kind": "cookies" }
    });
    assert_eq!(put("m", missing).await.status(), StatusCode::BAD_REQUEST);
    let bad_url = json!({ "login": { "url": "ftp://x" }, "capture": { "kind": "cookies" } });
    assert_eq!(put("m", bad_url).await.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        put(&"n".repeat(65), spec.clone()).await.status(),
        StatusCode::BAD_REQUEST
    );

    let list = c
        .get(s.url("/login-macros"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(
        list.contains("shop") && list.contains(&format!("{{{{vault:{id}|url}}}}")),
        "{list}"
    );
    assert!(!list.contains(PASSWORD));
    // Nor is the secret anywhere in the project file.
    let out = s.dir.path().join("copy.bosun");
    s.project.backup_to(&out).unwrap();
    let raw = std::fs::read(&out).unwrap();
    assert!(!raw.windows(PASSWORD.len()).any(|w| w == PASSWORD.as_bytes()));

    // The recording route needs a role, a browser, and a vault entry.
    let rec = |body: Value| {
        let (c, csrf, url) = (c.clone(), csrf.clone(), s.url("/login-recordings"));
        async move {
            c.post(url)
                .header("x-csrf-token", csrf)
                .json(&body)
                .send()
                .await
                .unwrap()
        }
    };
    assert_eq!(
        rec(json!({ "url": "not a url", "username": "a", "password_vault_id": id }))
            .await
            .status(),
        StatusCode::BAD_REQUEST
    );
    // No browser is configured in this stack.
    assert_eq!(
        rec(json!({ "url": "http://shop.test/login", "username": "a", "password_vault_id": id }))
            .await
            .status(),
        StatusCode::CONFLICT
    );

    // A viewer may list, not save, delete or record.
    c.post(s.url("/users"))
        .header("x-csrf-token", &csrf)
        .json(&json!({ "username": "view", "password": "a long enough password", "role": "viewer" }))
        .send()
        .await
        .unwrap();
    let v = client();
    let me: Value = v
        .post(s.url("/auth/login"))
        .json(&json!({ "username": "view", "password": "a long enough password" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let vcsrf = me["csrf"].as_str().unwrap().to_string();
    assert_eq!(
        v.get(s.url("/login-macros")).send().await.unwrap().status(),
        StatusCode::OK
    );
    let forbidden = |r: reqwest::Response| assert_eq!(r.status(), StatusCode::FORBIDDEN);
    forbidden(
        v.put(s.url("/login-macros/x"))
            .header("x-csrf-token", &vcsrf)
            .json(&spec)
            .send()
            .await
            .unwrap(),
    );
    forbidden(
        v.delete(s.url("/login-macros/shop"))
            .header("x-csrf-token", &vcsrf)
            .send()
            .await
            .unwrap(),
    );
    forbidden(
        v.post(s.url("/login-recordings"))
            .header("x-csrf-token", &vcsrf)
            .json(&json!({ "url": "http://shop.test/", "username": "a", "password_vault_id": id }))
            .send()
            .await
            .unwrap(),
    );

    // Delete, then it is gone and a second delete is a 404.
    let del = |name: &str| {
        let (c, csrf, url) = (c.clone(), csrf.clone(), s.url(&format!("/login-macros/{name}")));
        async move { c.delete(url).header("x-csrf-token", csrf).send().await.unwrap() }
    };
    assert_eq!(del("shop").await.status(), StatusCode::NO_CONTENT);
    assert_eq!(del("shop").await.status(), StatusCode::NOT_FOUND);

    let audit = c.get(s.url("/audit")).send().await.unwrap().text().await.unwrap();
    for a in ["auth.login_macro_save", "auth.login_macro_delete"] {
        assert!(audit.contains(a), "{a} in {audit}");
    }
    assert!(!audit.contains(PASSWORD));
}
