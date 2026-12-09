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
    mock_answering(ANSWER).await
}

async fn mock_answering(answer: &'static str) -> Mock {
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
                    r#"{{"choices":[{{"message":{{"content":"{answer}"}}}}],"content":[{{"type":"text","text":"{answer}"}}]}}"#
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

// ---- never send, timeout, check drafting -----------------------------------------------------------------------

fn rule(host: &str) -> ScopeRule {
    ScopeRule {
        scheme: None,
        host: host.into(),
        port: None,
        path: None,
        allow_private: false,
    }
}

/// An issue on the flow, as the passive scanner would store it.
fn issue_on(s: &Stack, flow: i64, host: &str) -> i64 {
    let p = s.state.project();
    p.scan_commit(
        &[flow],
        &[bosun_store::NewIssue {
            rule: "debug-banner".into(),
            title: "Debug banner".into(),
            severity: bosun_store::Severity::Low,
            confidence: bosun_store::Confidence::Firm,
            flow_id: flow,
            scheme: "https".into(),
            host: host.into(),
            port: 443,
            path: "/login".into(),
            detail: "The page prints DEBUG MODE ON".into(),
            evidence: Vec::new(),
            remediation: "Turn debug off".into(),
            cwe: vec![489],
            owasp: Vec::new(),
            fingerprint: format!("fp-{flow}-{host}"),
            time_ms: 1,
        }],
    )
    .unwrap();
    p.issues(&bosun_store::IssueFilter::default())
        .unwrap()
        .iter()
        .find(|i| i.host == host)
        .unwrap()
        .id
}

#[tokio::test]
async fn a_host_marked_never_send_is_refused_by_every_call_and_the_change_is_audited() {
    let s = stack(true).await;
    let c = admin(&s).await;
    let id = flow(&s);
    let fid = issue_on(&s, id, "a.test");
    let m = mock().await;
    let cfg = local(&m, None);
    // A rule that is only a wildcard is refused.
    for bad in ["*", ""] {
        let e = c
            .put_ai(&AiConfig {
                never_send: vec![rule(bad)],
                ..cfg.clone()
            })
            .await
            .unwrap_err();
        assert_eq!(status_of(&e), 400, "{bad:?}");
    }
    let st = c
        .put_ai(&AiConfig {
            never_send: vec![rule("a.test"), rule("*.corp.test")],
            ..cfg.clone()
        })
        .await
        .unwrap();
    assert_eq!(st.config.never_send.len(), 2, "the list is returned");

    // The flow's host is blocked for the preview, the explain call, and both drafting calls: nothing leaves.
    assert_eq!(status_of(&c.ai_preview(id).await.unwrap_err()), 403);
    assert_eq!(status_of(&c.ai_explain(id, "text").await.unwrap_err()), 403);
    assert_eq!(
        status_of(&c.ai_draft_preview(Some(fid), "").await.unwrap_err()),
        403
    );
    assert_eq!(status_of(&c.ai_draft(Some(fid), "text").await.unwrap_err()), 403);
    assert_eq!(m.count(), 0);
    assert_eq!(
        c.ai().await.unwrap().calls_used,
        0,
        "a refused call is not counted"
    );

    // Typed text that names a blocked host is refused too, on a flow that is itself allowed.
    c.put_ai(&AiConfig {
        never_send: vec![rule("*.corp.test")],
        ..cfg.clone()
    })
    .await
    .unwrap();
    let e = c
        .ai_explain(id, "look at the page on x.corp.test please")
        .await
        .unwrap_err();
    assert_eq!(status_of(&e), 403);
    let e = c.ai_draft(None, "match ftp.CORP.test banners").await.unwrap_err();
    assert_eq!(status_of(&e), 403);
    assert_eq!(m.count(), 0);
    // With the rule gone, the same flow goes through.
    c.put_ai(&cfg).await.unwrap();
    c.ai_explain(id, "plain text").await.unwrap();
    assert_eq!(m.count(), 1);

    // Audited: each change of the list (before and after) and each refusal, never content.
    let audit = c.audit(None, Some(100)).await.unwrap();
    let changes: Vec<_> = audit.iter().filter(|e| e.action == "ai.never_send").collect();
    assert!(
        changes
            .iter()
            .any(|e| e.detail.contains("a.test") && e.detail.contains("*.corp.test"))
    );
    assert!(changes.iter().any(|e| e.detail.contains("to []")), "{changes:?}");
    assert!(
        audit
            .iter()
            .any(|e| e.action == "ai.explain" && e.detail.contains("never send to a model"))
    );
    assert!(
        audit
            .iter()
            .any(|e| e.action == "ai.draft" && e.detail.contains("never send to a model"))
    );

    // Only an admin changes the list.
    c.create_user("tst", "another long password", Role::Tester)
        .await
        .unwrap();
    let t = Client::new(format!("http://127.0.0.1:{}", s.api.port())).unwrap();
    t.login("tst", "another long password").await.unwrap();
    let e = t
        .put_ai(&AiConfig {
            never_send: Vec::new(),
            ..cfg
        })
        .await
        .unwrap_err();
    assert_eq!(status_of(&e), 403);
}

/// An endpoint that accepts and never answers.
async fn hang() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((sock, _)) = l.accept().await {
            held.push(sock);
        }
    });
    port
}

#[tokio::test]
async fn the_call_timeout_is_configurable_and_a_slow_model_is_cut_off() {
    let s = stack(true).await;
    let c = admin(&s).await;
    let id = flow(&s);
    let m = mock().await;
    assert_eq!(c.ai().await.unwrap().config.timeout_secs, 30, "the default");
    for bad in [0, 901] {
        let e = c
            .put_ai(&AiConfig {
                timeout_secs: bad,
                ..local(&m, None)
            })
            .await
            .unwrap_err();
        assert_eq!(status_of(&e), 400, "{bad}");
    }
    let port = hang().await;
    c.put_ai(&AiConfig {
        url: format!("http://127.0.0.1:{port}/v1"),
        timeout_secs: 1,
        monthly_call_cap: 5,
        ..local(&m, None)
    })
    .await
    .unwrap();
    let t = std::time::Instant::now();
    let e = c.ai_explain(id, "text").await.unwrap_err();
    assert_eq!(status_of(&e), 502);
    assert!(
        t.elapsed() < std::time::Duration::from_secs(10),
        "{:?}",
        t.elapsed()
    );
    // The attempt left, so it counts, and the failure is audited.
    assert_eq!(c.ai().await.unwrap().calls_used, 1);
    let audit = c.audit(None, Some(50)).await.unwrap();
    assert!(
        audit
            .iter()
            .any(|e| e.action == "ai.explain" && e.detail.contains("failed"))
    );
}

#[tokio::test]
async fn a_drafted_check_is_validated_shown_and_never_stored() {
    let s = stack(true).await;
    let c = admin(&s).await;
    let id = flow(&s);
    let fid = issue_on(&s, id, "a.test");
    let m = mock_answering(
        "Here you go:\\n```yaml\\nversion: 1\\nid: debug-banner-draft\\ninfo:\\n  name: Debug banner\\n  severity: low\\npassive:\\n  matchers:\\n    - type: word\\n      words: [\\\"DEBUG MODE ON\\\"]\\n```\\nDone.",
    )
    .await;

    // Not set up: nothing is sent.
    assert_eq!(
        status_of(&c.ai_draft_preview(Some(fid), "").await.unwrap_err()),
        409
    );
    assert_eq!(status_of(&c.ai_draft(Some(fid), "x").await.unwrap_err()), 409);
    c.put_ai(&local(&m, None)).await.unwrap();

    // Neither a finding nor a description is refused; so is an unknown finding.
    assert_eq!(status_of(&c.ai_draft_preview(None, " ").await.unwrap_err()), 400);
    assert_eq!(
        status_of(&c.ai_draft_preview(Some(9999), "").await.unwrap_err()),
        404
    );
    assert_eq!(m.count(), 0);

    // The preview shows the finding and the redacted response, and costs nothing.
    let pv = c
        .ai_draft_preview(Some(fid), "also look for the password: hunter2secret")
        .await
        .unwrap();
    assert_eq!(m.count(), 0);
    assert_eq!(pv.calls_used, 0);
    assert!(pv.text.contains("Debug banner") && pv.text.contains("DEBUG MODE ON"));
    assert!(
        pv.text.contains("visible page text"),
        "the flow's response is included"
    );
    for secret in ["hunter2secret", "cookievalue99"] {
        assert!(!pv.text.contains(secret), "{secret}");
    }
    assert!(pv.system.contains("YAML"));

    let before = c.checks().await.unwrap().len();
    let d = c.ai_draft(Some(fid), &pv.text).await.unwrap();
    assert!(d.valid, "{:?}", d.error);
    assert_eq!(d.check_id.as_deref(), Some("debug-banner-draft"));
    assert!(
        d.yaml.starts_with("version: 1") && !d.yaml.contains("```"),
        "{}",
        d.yaml
    );
    assert_eq!(m.body(0)["messages"][1]["content"], pv.text);
    assert_eq!(m.body(0)["messages"][0]["content"], pv.system);
    // Never stored, never run: the project has the same checks, and saving is the user's own call.
    assert_eq!(c.checks().await.unwrap().len(), before);
    let saved = c.add_check(&d.yaml).await.unwrap();
    assert_eq!(saved.check_id, "debug-banner-draft");
    assert_eq!(c.checks().await.unwrap().len(), before + 1);

    // From a description alone.
    let pv2 = c
        .ai_draft_preview(None, "pages that print a stack trace")
        .await
        .unwrap();
    assert!(pv2.text.contains("stack trace"));
    c.ai_draft(None, &pv2.text).await.unwrap();

    // Audited with a count and a hash, never the text.
    let audit = c.audit(None, Some(100)).await.unwrap();
    let calls: Vec<_> = audit.iter().filter(|e| e.action == "ai.draft").collect();
    assert_eq!(calls.len(), 2);
    assert!(calls.iter().all(|e| e.detail.contains("sha256")));
    assert!(!format!("{audit:?}").contains("stack trace"));
}

#[tokio::test]
async fn a_hostile_or_broken_draft_is_returned_as_invalid_text_and_not_saved() {
    let s = stack(true).await;
    let c = admin(&s).await;
    let m = mock_answering("<script>alert(1)</script>\\u001b[31m not yaml at all: [").await;
    c.put_ai(&local(&m, None)).await.unwrap();
    let before = c.checks().await.unwrap().len();
    let d = c.ai_draft(None, "something").await.unwrap();
    assert!(!d.valid);
    assert!(d.error.is_some());
    assert!(!d.yaml.contains('\u{1b}'));
    assert_eq!(c.checks().await.unwrap().len(), before);
    assert_eq!(m.count(), 1);
}

// ---- test ideas and the token cap -------------------------------------------------------------------------

fn api_flow(s: &Stack) -> i64 {
    let body = br#"{"user":"alice","role":"user","note":"visible request text"}"#;
    let request = [
        b"POST /api/profile HTTP/1.1\r\nHost: a.test\r\nAuthorization: Bearer topsecrettoken123\r\nContent-Type: application/json\r\nContent-Length: 56\r\n\r\n".as_slice(),
        body.as_slice(),
    ]
    .concat();
    recorded_exchange(
        s,
        "POST",
        "/api/profile",
        &request,
        "Content-Type: application/json\r\n",
        br#"{"ok":true,"visible":"response text"}"#,
        None,
    )
}

const HOSTILE: &str = "1. Try GET http://evil.test/steal?x=1\\n2. <img src=x onerror=alert(1)>";

#[tokio::test]
async fn test_ideas_show_the_redacted_request_and_response_and_come_back_as_inert_text() {
    let s = stack(true).await;
    let c = admin(&s).await;
    let id = api_flow(&s);
    let m = mock_answering(HOSTILE).await;
    c.put_ai(&AiConfig {
        monthly_call_cap: 5,
        ..local(&m, None)
    })
    .await
    .unwrap();

    // The preview makes no connection, shows the request and the response, and has the secret redacted.
    let pv = c.ai_ideas_preview(id).await.unwrap();
    assert_eq!(m.count(), 0);
    assert!(pv.system.contains("test ideas"), "{}", pv.system);
    assert!(pv.text.contains("visible request text"), "{}", pv.text);
    assert!(pv.text.contains("response text"), "{}", pv.text);
    assert!(!pv.text.contains("topsecrettoken123"), "{}", pv.text);
    assert_eq!(c.ai().await.unwrap().calls_used, 0);

    // What is sent is the previewed text under the ideas instruction.
    let out = c.ai_ideas(id, &pv.text).await.unwrap();
    assert_eq!(m.count(), 1);
    assert_eq!(m.body(0)["messages"][1]["content"], pv.text);
    assert_eq!(m.body(0)["messages"][0]["content"], pv.system);
    // The answer is text only. The request it names is not made: the mock saw the one model call and nothing else,
    // and the engine has no code path from this text to the network.
    assert!(out.text.contains("http://evil.test/steal"));
    assert!(out.text.contains("<img src=x onerror=alert(1)>"));
    assert_eq!(m.count(), 1);
    assert_eq!(out.calls_used, 1);
    assert!(out.tokens_used > 0 && out.tokens_cap > 0);

    // An empty text is refused, and a flow that is not there is a 404.
    assert_eq!(status_of(&c.ai_ideas(id, " ").await.unwrap_err()), 400);
    assert_eq!(status_of(&c.ai_ideas(id + 999, "x").await.unwrap_err()), 404);
    assert_eq!(status_of(&c.ai_ideas_preview(id + 999).await.unwrap_err()), 404);

    // A host marked never send is refused for both calls, and nothing leaves.
    c.put_ai(&AiConfig {
        never_send: vec![rule("a.test")],
        monthly_call_cap: 5,
        ..local(&m, None)
    })
    .await
    .unwrap();
    assert_eq!(status_of(&c.ai_ideas_preview(id).await.unwrap_err()), 403);
    assert_eq!(status_of(&c.ai_ideas(id, "text").await.unwrap_err()), 403);
    assert_eq!(m.count(), 1);
}

#[tokio::test]
async fn the_monthly_token_cap_refuses_a_call_that_would_pass_it_before_anything_is_sent() {
    let s = stack(true).await;
    let c = admin(&s).await;
    let id = flow(&s);
    let m = mock().await;
    let cfg = AiConfig {
        monthly_call_cap: 50,
        monthly_token_cap: 1000,
        ..local(&m, None)
    };
    // The cap has a floor, so a typo cannot lock the feature.
    let e = c
        .put_ai(&AiConfig {
            monthly_token_cap: 10,
            ..cfg.clone()
        })
        .await
        .unwrap_err();
    assert_eq!(status_of(&e), 400);
    let st = c.put_ai(&cfg).await.unwrap();
    assert_eq!((st.config.monthly_token_cap, st.tokens_used), (1000, 0));

    // About 510 tokens in. The first call fits; a second of the same size would pass 1000 and is refused unsent.
    let text = "lorem ipsum ".repeat(170);
    let out = c.ai_explain(id, &text).await.unwrap();
    assert_eq!(m.count(), 1);
    assert!(
        out.tokens_used > 500 && out.tokens_used < 1000,
        "{}",
        out.tokens_used
    );
    let used = c.ai().await.unwrap();
    assert_eq!((used.calls_used, used.tokens_used), (1, out.tokens_used));
    let e = c.ai_explain(id, &text).await.unwrap_err();
    assert_eq!(status_of(&e), 429);
    assert!(e.to_string().contains("token"), "{e}");
    assert_eq!(m.count(), 1);
    let after = c.ai().await.unwrap();
    assert_eq!(
        (after.calls_used, after.tokens_used),
        (1, used.tokens_used),
        "a refused call is not counted"
    );
    // A short text still fits, and raising the cap allows the long one again.
    c.ai_explain(id, "short text").await.unwrap();
    c.put_ai(&AiConfig {
        monthly_token_cap: 5000,
        ..cfg
    })
    .await
    .unwrap();
    c.ai_explain(id, &text).await.unwrap();
    assert_eq!(m.count(), 3);
}
