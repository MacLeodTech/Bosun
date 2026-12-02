#![allow(clippy::unwrap_used)]
//! Encrypted projects (WP-29): turning it on, the locked state, a wrong passphrase, changing the passphrase,
//! replacing the key, roles and the audit trail.
mod common;

use common::{client, recorded, stack_with};
use reqwest::StatusCode;
use serde_json::{Value, json};

const SECRET: &str = "Bearer eyJ-super-secret-session-token-42";
const PASS: &str = "a long enough passphrase";

async fn stack() -> common::Stack {
    stack_with(false, |c| c.cheap_project_kdf = true).await
}

fn has(hay: &[u8], needle: &str) -> bool {
    hay.windows(needle.len()).any(|w| w == needle.as_bytes())
}

#[tokio::test]
async fn an_encrypted_project_is_locked_until_unlocked_and_a_copy_holds_ciphertext_only() {
    let s = stack().await;
    let (c, csrf) = s.admin().await;
    let post = |path: &str, body: Value| {
        let (c, csrf, url) = (c.clone(), csrf.clone(), s.url(path));
        async move {
            c.post(url)
                .header("x-csrf-token", csrf)
                .json(&body)
                .send()
                .await
                .unwrap()
        }
    };
    let id = recorded(
        &s,
        "/account",
        &format!("Set-Cookie: sid={SECRET}\r\nContent-Type: text/html\r\n"),
        b"<html>private account page</html>",
        None,
    );
    let state = |v: &Value| (v["encrypted"].as_bool().unwrap(), v["locked"].as_bool().unwrap());

    let v: Value = c
        .get(s.url("/encryption"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(state(&v), (false, false));

    // A short passphrase is refused and changes nothing.
    assert_eq!(
        post("/encryption/enable", json!({ "passphrase": "short" }))
            .await
            .status(),
        StatusCode::BAD_REQUEST
    );
    let r = post("/encryption/enable", json!({ "passphrase": PASS })).await;
    assert_eq!(r.status(), StatusCode::OK);
    let t = r.text().await.unwrap();
    assert!(!t.contains(PASS), "{t}");
    assert_eq!(state(&serde_json::from_str(&t).unwrap()), (true, false));
    assert_eq!(
        post("/encryption/enable", json!({ "passphrase": PASS }))
            .await
            .status(),
        StatusCode::CONFLICT
    );

    // Unlocked: the body is served as before. The copy the export and backup routes take is ciphertext only.
    let body = c
        .get(s.url(&format!("/flows/{id}/response/body")))
        .send()
        .await
        .unwrap();
    assert_eq!(body.status(), StatusCode::OK);
    assert!(body.text().await.unwrap().contains("private account page"));
    let copy = s.dir.path().join("copy.bosun");
    s.project.backup_to(&copy).unwrap();
    let raw = std::fs::read(&copy).unwrap();
    assert!(!has(&raw, SECRET) && !has(&raw, "private account page") && !has(&raw, "Set-Cookie"));

    // Locked: content routes answer 423; sign-in, project management and the encryption routes stay open.
    let r = post("/encryption/lock", json!({})).await;
    assert_eq!(r.status(), StatusCode::OK);
    assert_eq!(state(&r.json().await.unwrap()), (true, true));
    for path in [
        "/flows".to_string(),
        format!("/flows/{id}"),
        format!("/flows/{id}/response/body"),
        "/sitemap".to_string(),
        "/vault".to_string(),
        "/issues".to_string(),
        "/scope".to_string(),
    ] {
        let r = c.get(s.url(&path)).send().await.unwrap();
        assert_eq!(r.status(), StatusCode::LOCKED, "{path}");
        let t = r.text().await.unwrap();
        assert!(!t.contains("private account page"), "{path}: {t}");
    }
    for path in ["/encryption", "/auth/me", "/projects", "/status"] {
        let r = c.get(s.url(path)).send().await.unwrap();
        assert_eq!(r.status(), StatusCode::OK, "{path}");
    }

    // A wrong passphrase, a near miss and an empty one are refused, audited, and leave it locked.
    for bad in ["not the passphrase", "a long enough passphrasE", ""] {
        let r = post("/encryption/unlock", json!({ "passphrase": bad })).await;
        assert_eq!(r.status(), StatusCode::FORBIDDEN, "{bad:?}");
    }
    assert_eq!(
        c.get(s.url("/flows")).send().await.unwrap().status(),
        StatusCode::LOCKED
    );
    let r = post("/encryption/unlock", json!({ "passphrase": PASS })).await;
    assert_eq!(r.status(), StatusCode::OK);
    assert_eq!(state(&r.json().await.unwrap()), (true, false));
    assert_eq!(
        c.get(s.url(&format!("/flows/{id}")))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );

    // A new passphrase: the old one stops working, the data is still there.
    assert_eq!(
        post(
            "/encryption/passphrase",
            json!({ "old_passphrase": "wrong old passphrase", "new_passphrase": "another long passphrase" })
        )
        .await
        .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        post(
            "/encryption/passphrase",
            json!({ "old_passphrase": PASS, "new_passphrase": "short" })
        )
        .await
        .status(),
        StatusCode::BAD_REQUEST
    );
    let r = post(
        "/encryption/passphrase",
        json!({ "old_passphrase": PASS, "new_passphrase": "another long passphrase" }),
    )
    .await;
    assert_eq!(r.status(), StatusCode::OK);
    post("/encryption/lock", json!({})).await;
    assert_eq!(
        post("/encryption/unlock", json!({ "passphrase": PASS }))
            .await
            .status(),
        StatusCode::FORBIDDEN
    );
    let r = post(
        "/encryption/unlock",
        json!({ "passphrase": "another long passphrase" }),
    )
    .await;
    assert_eq!(r.status(), StatusCode::OK);

    // Replacing the key keeps everything readable and leaves it unlocked.
    assert_eq!(
        post("/encryption/rotate", json!({ "passphrase": PASS }))
            .await
            .status(),
        StatusCode::FORBIDDEN
    );
    let r = post(
        "/encryption/rotate",
        json!({ "passphrase": "another long passphrase" }),
    )
    .await;
    assert_eq!(r.status(), StatusCode::OK);
    let body = c
        .get(s.url(&format!("/flows/{id}/response/body")))
        .send()
        .await
        .unwrap();
    assert!(body.text().await.unwrap().contains("private account page"));
    let copy = s.dir.path().join("copy2.bosun");
    s.project.backup_to(&copy).unwrap();
    assert!(!has(&std::fs::read(&copy).unwrap(), SECRET));

    // The audit trail names each step and never a passphrase.
    let audit = c.get(s.url("/audit")).send().await.unwrap().text().await.unwrap();
    for a in [
        "project.encrypt",
        "project.lock",
        "project.unlock",
        "project.unlock_failed",
        "project.passphrase",
        "project.passphrase_failed",
        "project.rotate_key",
        "project.rotate_key_failed",
    ] {
        assert!(audit.contains(a), "{a} in {audit}");
    }
    for p in [
        PASS,
        "another long passphrase",
        "wrong old passphrase",
        "not the passphrase",
    ] {
        assert!(!audit.contains(p), "{p} in {audit}");
    }
}

#[tokio::test]
async fn only_an_admin_may_change_a_projects_encryption() {
    let s = stack().await;
    let (c, csrf) = s.admin().await;
    for (name, role) in [("view", "viewer"), ("test", "tester")] {
        let r = c
            .post(s.url("/users"))
            .header("x-csrf-token", &csrf)
            .json(&json!({ "username": name, "password": "a long enough password", "role": role }))
            .send()
            .await
            .unwrap();
        assert!(r.status().is_success());
        let u = client();
        let me: Value = u
            .post(s.url("/auth/login"))
            .json(&json!({ "username": name, "password": "a long enough password" }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let ucsrf = me["csrf"].as_str().unwrap().to_string();
        // Anyone signed in may see the state; nobody below admin may change it.
        assert_eq!(
            u.get(s.url("/encryption")).send().await.unwrap().status(),
            StatusCode::OK
        );
        for (path, body) in [
            ("/encryption/enable", json!({ "passphrase": PASS })),
            ("/encryption/unlock", json!({ "passphrase": PASS })),
            ("/encryption/lock", json!({})),
            (
                "/encryption/passphrase",
                json!({ "old_passphrase": PASS, "new_passphrase": "another long passphrase" }),
            ),
            ("/encryption/rotate", json!({ "passphrase": PASS })),
        ] {
            let r = u
                .post(s.url(path))
                .header("x-csrf-token", &ucsrf)
                .json(&body)
                .send()
                .await
                .unwrap();
            assert_eq!(r.status(), StatusCode::FORBIDDEN, "{role} {path}");
        }
    }
    // And nothing was turned on by the attempts.
    let v: Value = c
        .get(s.url("/encryption"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(v["encrypted"], false);
}
