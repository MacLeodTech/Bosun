//! Optional AI assistance (WP-86), first slice, against a mock model endpoint on loopback. No real network.

#![allow(clippy::unwrap_used)] // helpers outside #[test] fns

mod common;
use common::*;

use std::sync::{Arc, Mutex};

use bosun_client::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

async fn admin(s: &Stack) -> Client {
    let c = Client::new(format!("http://127.0.0.1:{}", s.api.port())).unwrap();
    c.setup(&s.code, "admin", "a long enough password").await.unwrap();
    c
}

/// A model endpoint that records each request and answers in both vendors' shapes.
struct Mock {
    port: u16,
    seen: Arc<Mutex<Vec<String>>>,
}

impl Mock {
    fn count(&self) -> usize {
        self.seen.lock().unwrap().len()
    }
    fn head(&self, i: usize) -> String {
        self.seen.lock().unwrap()[i]
            .split("\r\n\r\n")
            .next()
            .unwrap()
            .to_string()
    }
    fn body(&self, i: usize) -> serde_json::Value {
        let all = self.seen.lock().unwrap()[i].clone();
        serde_json::from_str(all.split_once("\r\n\r\n").unwrap().1).unwrap()
    }
}

const ANSWER: &str = "A login page.\\u001b[31m <script>alert(1)</script>";

async fn mock() -> Mock {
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
                let body = format!(
                    r#"{{"choices":[{{"message":{{"content":"{ANSWER}"}}}}],"content":[{{"type":"text","text":"{ANSWER}"}}]}}"#
                );
                let reply = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(reply.as_bytes()).await;
            });
        }
    });
    Mock { port, seen }
}

fn flow(s: &Stack) -> i64 {
    recorded(
        s,
        "/login",
        "Content-Type: text/html\r\nSet-Cookie: sid=cookievalue99\r\n",
        br#"<form>{"password":"hunter2secret","note":"visible page text"}</form>"#,
        None,
    )
}

fn local(m: &Mock, vault: Option<i64>) -> AiConfig {
    AiConfig {
        url: format!("http://127.0.0.1:{}/v1", m.port),
        model: "test-model".into(),
        vault_id: vault,
        allow_private: true,
        monthly_call_cap: 2,
        ..AiConfig::default()
    }
}

fn status_of(e: &Error) -> u16 {
    match e {
        Error::Api { status, .. } => *status,
        e => panic!("not an API error: {e}"),
    }
}

#[tokio::test]
async fn nothing_is_sent_or_connected_until_an_endpoint_is_configured() {
    let s = stack(true).await;
    let c = admin(&s).await;
    let id = flow(&s);
    let m = mock().await;

    let st = c.ai().await.unwrap();
    assert!(!st.configured);
    assert_eq!(st.calls_used, 0);
    assert_eq!(status_of(&c.ai_preview(id).await.unwrap_err()), 409);
    assert_eq!(status_of(&c.ai_explain(id, "text").await.unwrap_err()), 409);
    // Saving an empty endpoint keeps it off.
    assert!(!c.put_ai(&AiConfig::default()).await.unwrap().configured);
    assert_eq!(status_of(&c.ai_explain(id, "text").await.unwrap_err()), 409);
    assert_eq!(m.count(), 0);

    // Without a session, nothing at all.
    let anon = Client::new(format!("http://127.0.0.1:{}", s.api.port())).unwrap();
    assert_eq!(status_of(&anon.ai().await.unwrap_err()), 401);
    assert_eq!(status_of(&anon.ai_explain(id, "x").await.unwrap_err()), 401);
}

#[tokio::test]
async fn settings_are_checked_and_a_viewer_cannot_send() {
    let s = stack(true).await;
    let c = admin(&s).await;
    let id = flow(&s);
    let m = mock().await;
    let ok = local(&m, None);
    for bad in [
        AiConfig {
            allow_private: false,
            ..ok.clone()
        }, // cleartext to a remote host
        AiConfig {
            model: String::new(),
            ..ok.clone()
        },
        AiConfig {
            vault_id: Some(999),
            ..ok.clone()
        },
        AiConfig {
            kind: AiKind::Anthropic,
            ..ok.clone()
        }, // no key
        AiConfig {
            monthly_call_cap: 0,
            ..ok.clone()
        },
        AiConfig {
            url: "ftp://x.test".into(),
            ..ok.clone()
        },
    ] {
        assert_eq!(status_of(&c.put_ai(&bad).await.unwrap_err()), 400, "{bad:?}");
    }
    assert!(c.put_ai(&ok).await.unwrap().configured);

    c.create_user("view", "another long password", Role::Viewer)
        .await
        .unwrap();
    let v = Client::new(format!("http://127.0.0.1:{}", s.api.port())).unwrap();
    v.login("view", "another long password").await.unwrap();
    assert!(v.ai().await.unwrap().configured, "a viewer may read the settings");
    assert_eq!(status_of(&v.put_ai(&ok).await.unwrap_err()), 403);
    assert_eq!(status_of(&v.ai_preview(id).await.unwrap_err()), 403);
    assert_eq!(status_of(&v.ai_explain(id, "x").await.unwrap_err()), 403);
    assert_eq!(m.count(), 0);
}

#[tokio::test]
async fn what_is_previewed_is_what_is_sent_secrets_are_redacted_and_the_cap_holds() {
    let s = stack(true).await;
    let c = admin(&s).await;
    let id = flow(&s);
    let m = mock().await;
    let key = "sk-test-KEY-0123456789";
    let vid = c
        .create_vault_entry("model key", "api_key", key)
        .await
        .unwrap()
        .id;
    let st = c.put_ai(&local(&m, Some(vid))).await.unwrap();
    assert!(st.configured);
    assert_eq!(st.config.monthly_call_cap, 2);
    assert!(!format!("{st:?}").contains(key), "the key is never returned");

    // The preview makes no connection and uses no call.
    let pv = c.ai_preview(id).await.unwrap();
    assert_eq!(m.count(), 0);
    assert_eq!(pv.calls_used, 0);
    assert!(pv.local && pv.endpoint.starts_with("127.0.0.1:"));
    assert!(pv.text.contains("visible page text"));
    assert!(pv.text.contains("GET https://a.test:443/login"));
    for secret in ["hunter2secret", "cookievalue99"] {
        assert!(
            !pv.text.contains(secret),
            "{secret} must be redacted in the preview"
        );
    }
    assert!(pv.text.contains("[redacted]"));
    assert!(!pv.text.contains('\r'), "LF line ends, as a text box shows them");

    // Sending: the bytes on the wire carry exactly the previewed text, and the key only in the header.
    let out = c.ai_explain(id, &pv.text).await.unwrap();
    assert_eq!(out.calls_used, 1);
    assert_eq!(out.bytes_sent, pv.text.len());
    // The answer is plain text: the control character is gone, the markup is kept as characters for the UI to show.
    assert!(out.text.starts_with("A login page."));
    assert!(out.text.contains("<script>alert(1)</script>"));
    assert!(!out.text.contains('\u{1b}'));
    assert_eq!(m.count(), 1);
    let head = m.head(0);
    assert!(head.starts_with("POST /v1/chat/completions "), "{head}");
    assert!(head.contains(&format!("Bearer {key}")));
    let body = m.body(0);
    assert_eq!(body["model"], "test-model");
    assert_eq!(body["messages"][1]["content"], pv.text);
    assert_eq!(body["messages"][0]["content"], pv.system);
    assert!(!body.to_string().contains(key));

    // A secret typed into the approved text is redacted again before it leaves; an empty one is refused.
    c.ai_explain(id, "password: hunter3secret and more")
        .await
        .unwrap();
    assert!(!m.body(1).to_string().contains("hunter3secret"));
    assert_eq!(status_of(&c.ai_explain(id, "  ").await.unwrap_err()), 400);

    // The monthly cap of 2 is reached: nothing more is sent.
    let e = c.ai_explain(id, &pv.text).await.unwrap_err();
    assert_eq!(status_of(&e), 429);
    assert_eq!(m.count(), 2);
    assert_eq!(c.ai().await.unwrap().calls_used, 2);
    // Raising the cap allows another.
    c.put_ai(&AiConfig {
        monthly_call_cap: 3,
        ..local(&m, Some(vid))
    })
    .await
    .unwrap();
    c.ai_explain(id, &pv.text).await.unwrap();
    assert_eq!(m.count(), 3);

    // A text over the byte cap is refused before anything is sent.
    c.put_ai(&AiConfig {
        monthly_call_cap: 10,
        max_body_bytes: 1024,
        ..local(&m, Some(vid))
    })
    .await
    .unwrap();
    assert_eq!(
        status_of(&c.ai_explain(id, &"x".repeat(2000)).await.unwrap_err()),
        413
    );
    assert_eq!(status_of(&c.ai_explain(999_999, "x").await.unwrap_err()), 404);
    assert_eq!(m.count(), 3);

    // Audited: the settings change and each call, with a byte count and a hash, never the text or the key.
    let audit = c.audit(None, Some(100)).await.unwrap();
    assert!(audit.iter().any(|e| e.action == "ai.update"));
    let calls: Vec<_> = audit.iter().filter(|e| e.action == "ai.explain").collect();
    assert!(calls.len() >= 4, "{calls:?}");
    assert!(
        calls
            .iter()
            .any(|e| e.detail.contains("sha256") && e.detail.contains("bytes"))
    );
    assert!(calls.iter().any(|e| e.detail.contains("monthly cap")));
    let all = format!("{audit:?}");
    assert!(!all.contains(key) && !all.contains("visible page text"));
}

#[tokio::test]
async fn an_anthropic_endpoint_is_called_with_its_key_header_and_the_gate_still_applies() {
    let s = stack(true).await;
    let c = admin(&s).await;
    let id = flow(&s);
    let m = mock().await;
    let vid = c
        .create_vault_entry("anthropic", "api_key", "ant-key-9876543210")
        .await
        .unwrap()
        .id;
    c.put_ai(&AiConfig {
        kind: AiKind::Anthropic,
        ..local(&m, Some(vid))
    })
    .await
    .unwrap();
    let pv = c.ai_preview(id).await.unwrap();
    let out = c.ai_explain(id, &pv.text).await.unwrap();
    assert!(out.text.starts_with("A login page."));
    let head = m.head(0);
    assert!(head.starts_with("POST /v1/messages "), "{head}");
    assert!(head.contains("x-api-key: ant-key-9876543210"));
    assert!(head.contains("anthropic-version: 2023-06-01"));
    assert!(!head.to_ascii_lowercase().contains("authorization"));
    assert_eq!(m.body(0)["messages"][0]["content"], pv.text);

    // A name that resolves to loopback without `local` is refused by the gate: nothing is sent.
    c.put_ai(&AiConfig {
        url: format!("https://localhost:{}", m.port),
        allow_private: false,
        ..local(&m, Some(vid))
    })
    .await
    .unwrap();
    assert_eq!(status_of(&c.ai_explain(id, "text").await.unwrap_err()), 403);
    assert_eq!(m.count(), 1);
}
