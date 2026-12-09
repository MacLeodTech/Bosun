#![allow(clippy::unwrap_used)]
//! `session_macro` names a saved login macro in place of a copied `session`: scans, crawls and schedules resolve it
//! on the server; an unknown name is a 404 and giving both is a 422.
mod common;

use common::stack;
use reqwest::StatusCode;
use serde_json::{Value, json};

fn with(mut base: Value, extra: &Value) -> Value {
    base.as_object_mut()
        .unwrap()
        .extend(extra.as_object().unwrap().clone());
    base
}

#[tokio::test]
async fn a_saved_login_macro_can_stand_in_for_the_session() {
    let s = stack(false).await;
    let (c, csrf) = s.admin().await;
    let session = json!({
        "login": { "url": "http://shop.test/login", "body": "user=a&pw=b" },
        "capture": { "kind": "cookies" }
    });
    let r = c
        .put(s.url("/login-macros/shop"))
        .header("x-csrf-token", &csrf)
        .json(&session)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::NO_CONTENT);
    let post = |path: &'static str, body: Value| {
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
    let scan = |extra: Value| {
        with(
            json!({ "targets": [{ "url": "http://127.0.0.1:9/" }], "concurrency": 1 }),
            &extra,
        )
    };
    let crawl = |extra: Value| with(json!({ "start": ["http://127.0.0.1:9/"] }), &extra);
    let sched = |extra: Value| json!({ "name": "n", "every_secs": 600, "scan": scan(extra) });

    for (path, make) in [
        ("/scan/scans", &scan as &dyn Fn(Value) -> Value),
        ("/crawl/crawls", &crawl),
    ] {
        let (st, v) = post(path, make(json!({ "session_macro": "nope" }))).await;
        assert_eq!(st, StatusCode::NOT_FOUND, "{path} {v}");
        assert!(v["error"].as_str().unwrap().contains("nope"), "{v}");
        let (st, _) = post(path, make(json!({ "session_macro": "shop", "session": session }))).await;
        assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY, "{path}");
    }
    let (st, _) = post("/scan/schedules", sched(json!({ "session_macro": "nope" }))).await;
    assert_eq!(st, StatusCode::NOT_FOUND);
    let (st, _) = post(
        "/scan/schedules",
        sched(json!({ "session_macro": "shop", "session": session })),
    )
    .await;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY);

    // A known macro is accepted (the same checks as a copied session).
    let (st, v) = post("/scan/schedules", sched(json!({ "session_macro": "shop" }))).await;
    assert!(st.is_success(), "{st} {v}");
    let (st, v) = post("/scan/scans", scan(json!({ "session_macro": "shop" }))).await;
    assert!(st.is_success(), "{st} {v}");
}
