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

    // The minimum is 8 characters: 7 is refused (and changes nothing), and the same check guards a change.
    assert_eq!(
        post("/encryption/enable", json!({ "passphrase": "1234567" }))
            .await
            .status(),
        StatusCode::BAD_REQUEST
    );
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
            ("/encryption/decrypt", json!({ "passphrase": PASS })),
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

#[tokio::test]
async fn text_fields_are_sealed_and_decrypting_restores_a_plain_project() {
    const QUERY: &str = "api_key=QUERY-SECRET-1f2e";
    const NOTE: &str = "NOTE-SECRET-77aa";
    const TAB: &str = "REPEATER-COOKIE-SECRET-5b5b";
    let s = stack().await;
    let (c, csrf) = s.admin().await;
    let send = |method: reqwest::Method, path: &str, body: Value| {
        let (c, csrf, url) = (c.clone(), csrf.clone(), s.url(path));
        async move {
            c.request(method, url)
                .header("x-csrf-token", csrf)
                .json(&body)
                .send()
                .await
                .unwrap()
        }
    };
    let id = recorded(
        &s,
        &format!("/account?{QUERY}"),
        "Content-Type: text/html\r\n",
        b"<html>searchable page text</html>",
        None,
    );
    assert_eq!(
        send(
            reqwest::Method::PATCH,
            &format!("/flows/{id}"),
            json!({ "note": NOTE })
        )
        .await
        .status(),
        StatusCode::NO_CONTENT
    );
    let tabs = json!({ "tabs": [{ "request": format!("GET / HTTP/1.1\r\nCookie: {TAB}\r\n\r\n") }], "active": 0, "next": 1 });
    assert_eq!(
        send(reqwest::Method::PUT, "/repeater/tabs", tabs).await.status(),
        StatusCode::OK
    );
    let post = |path: &str, body: Value| send(reqwest::Method::POST, path, body);
    let read = |path: String| {
        let (c, url) = (c.clone(), s.url(&path));
        async move { c.get(url).send().await.unwrap() }
    };
    let on_disk = |name: &str| {
        let copy = s.dir.path().join(name);
        s.project.backup_to(&copy).unwrap();
        std::fs::read(copy).unwrap()
    };
    assert!(has(&on_disk("before.bosun"), QUERY));

    assert_eq!(
        post("/encryption/enable", json!({ "passphrase": PASS }))
            .await
            .status(),
        StatusCode::OK
    );
    // The API shows the same as before ...
    let flow: Value = read(format!("/flows/{id}")).await.json().await.unwrap();
    let text = flow.to_string();
    assert!(text.contains(QUERY) && text.contains(NOTE), "{text}");
    let tabs: Value = read("/repeater/tabs".into()).await.json().await.unwrap();
    assert!(tabs.to_string().contains(TAB));
    // ... and the file holds none of it.
    let raw = on_disk("sealed.bosun");
    for secret in [QUERY, NOTE, TAB, "searchable page text"] {
        assert!(!has(&raw, secret), "{secret} is in the file");
    }

    // Decrypting needs the passphrase; a wrong one is refused and audited, and leaves the project as it was.
    let r = post(
        "/encryption/decrypt",
        json!({ "passphrase": "not the passphrase" }),
    )
    .await;
    assert_eq!(r.status(), StatusCode::FORBIDDEN);
    assert!(s.project.is_encrypted());
    let r = post("/encryption/decrypt", json!({ "passphrase": PASS })).await;
    assert_eq!(r.status(), StatusCode::OK);
    let v: Value = r.json().await.unwrap();
    assert_eq!(
        (v["encrypted"].as_bool(), v["locked"].as_bool()),
        (Some(false), Some(false))
    );
    assert_eq!(
        post("/encryption/decrypt", json!({ "passphrase": PASS }))
            .await
            .status(),
        StatusCode::CONFLICT
    );
    // Everything reads as before, the body search works again, and the file is plain.
    let flow: Value = read(format!("/flows/{id}")).await.json().await.unwrap();
    assert!(flow.to_string().contains(QUERY) && flow.to_string().contains(NOTE));
    let found: Value = read("/flows?text=searchable".into()).await.json().await.unwrap();
    assert!(found.to_string().contains(&format!("\"id\":{id}")), "{found}");
    let raw = on_disk("plain.bosun");
    assert!(has(&raw, QUERY) && has(&raw, TAB) && !has(&raw, "BPE1"));
    // The project can be locked-and-decrypted too: encrypt, lock, then decrypt without unlocking.
    assert_eq!(
        post("/encryption/enable", json!({ "passphrase": PASS }))
            .await
            .status(),
        StatusCode::OK
    );
    post("/encryption/lock", json!({})).await;
    assert_eq!(
        post("/encryption/decrypt", json!({ "passphrase": PASS }))
            .await
            .status(),
        StatusCode::OK
    );
    assert_eq!(read("/flows".into()).await.status(), StatusCode::OK);

    let audit = read("/audit".into()).await.text().await.unwrap();
    for a in ["project.decrypt", "project.decrypt_failed"] {
        assert!(audit.contains(a), "{a} in {audit}");
    }
    assert!(!audit.contains(PASS) && !audit.contains("not the passphrase"));
}
