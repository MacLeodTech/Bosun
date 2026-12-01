//! Pushing an issue to a tracker (WP-85), against a mock tracker on loopback. No real network.

#![allow(clippy::unwrap_used)] // helpers outside #[test] fns

mod common;
use common::*;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use bosun_client::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

fn url(s: &Stack) -> String {
    format!("http://127.0.0.1:{}", s.api.port())
}

async fn admin(s: &Stack) -> Client {
    let c = Client::new(url(s)).unwrap();
    c.setup(&s.code, "admin", "a long enough password").await.unwrap();
    c
}

async fn one_issue(s: &Stack, c: &Client) -> i64 {
    recorded(
        s,
        "/p?token=hunter2secret",
        "Content-Type: text/plain\r\nSet-Cookie: sid=cookievalue99\r\n",
        b"x",
        None,
    );
    for _ in 0..400 {
        let l = c.issues(&IssueQuery::default()).await.unwrap();
        if l.pending == 0 && !l.issues.is_empty() {
            return l.issues[0].id;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("the scanner did not catch up");
}

/// A tracker that records each request (head and body as text) and answers with `answer(status, json)`.
struct Mock {
    port: u16,
    seen: Arc<Mutex<Vec<String>>>,
}

async fn mock(status: u16, body: &'static str) -> Mock {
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
                let reply = format!(
                    "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(reply.as_bytes()).await;
            });
        }
    });
    Mock { port, seen }
}

fn local_rule() -> ScopeRule {
    ScopeRule {
        scheme: Some(Scheme::Http),
        host: "127.0.0.1".into(),
        allow_private: true,
        ..Default::default()
    }
}

#[tokio::test]
async fn an_issue_is_pushed_to_each_tracker_with_the_vault_credential() {
    let s = stack(true).await;
    let c = admin(&s).await;
    let id = one_issue(&s, &c).await;
    let gh = mock(
        201,
        r#"{"number":7,"html_url":"https://tracker.test/acme/web/issues/7"}"#,
    )
    .await;
    let jira = mock(201, r#"{"key":"SEC-9"}"#).await;
    let lin = mock(
        200,
        r#"{"data":{"issueCreate":{"success":true,"issue":{"identifier":"ENG-4","url":"https://tracker.test/ENG-4"}}}}"#,
    )
    .await;
    let v_gh = c
        .create_vault_entry("gh", "token", "ghp_secrettoken123")
        .await
        .unwrap();
    let v_jira = c
        .create_vault_entry("jira", "api_key", "jira-api-token-xyz")
        .await
        .unwrap();
    let v_lin = c
        .create_vault_entry("lin", "api_key", "lin_api_key_abc")
        .await
        .unwrap();
    let cfg = TrackerConfig {
        allowed_hosts: vec![local_rule()],
        github: Some(GithubDest {
            base_url: Some(format!("http://127.0.0.1:{}/api/v3", gh.port)),
            repo: "acme/web".into(),
            vault_id: v_gh.id,
        }),
        jira: Some(JiraDest {
            base_url: format!("http://127.0.0.1:{}", jira.port),
            project_key: "SEC".into(),
            issue_type: "Bug".into(),
            email: "me@example.test".into(),
            vault_id: v_jira.id,
        }),
        linear: Some(LinearDest {
            base_url: Some(format!("http://127.0.0.1:{}/graphql", lin.port)),
            team_id: "team-1".into(),
            vault_id: v_lin.id,
        }),
    };
    // The settings come back without any secret.
    let saved = c.put_trackers(&cfg).await.unwrap();
    assert_eq!(saved, cfg);
    assert_eq!(c.trackers().await.unwrap(), cfg);
    assert!(
        !serde_json::to_string(&c.trackers().await.unwrap())
            .unwrap()
            .contains("secrettoken")
    );

    let r = c.push_issue(id, "github", true).await.unwrap();
    assert_eq!(
        (r.key.as_str(), r.url.as_str()),
        ("#7", "https://tracker.test/acme/web/issues/7")
    );
    let r = c.push_issue(id, "jira", true).await.unwrap();
    assert_eq!(r.key, "SEC-9");
    assert_eq!(r.url, format!("http://127.0.0.1:{}/browse/SEC-9", jira.port));
    let r = c.push_issue(id, "linear", true).await.unwrap();
    assert_eq!(r.key, "ENG-4");

    let g = gh.seen.lock().unwrap()[0].clone();
    assert!(
        g.starts_with("POST /api/v3/repos/acme/web/issues HTTP/1.1"),
        "{g}"
    );
    assert!(g.contains("Authorization: Bearer ghp_secrettoken123"));
    assert!(g.contains("\"title\""));
    // Secrets in the evidence are redacted by default.
    assert!(
        !g.contains("hunter2secret") && !g.contains("cookievalue99"),
        "{g}"
    );
    let j = jira.seen.lock().unwrap()[0].clone();
    assert!(j.starts_with("POST /rest/api/3/issue HTTP/1.1"));
    assert!(j.contains("Authorization: Basic "));
    assert!(j.contains(r#""key":"SEC""#) && j.contains(r#""name":"Bug""#));
    let l = lin.seen.lock().unwrap()[0].clone();
    assert!(l.starts_with("POST /graphql HTTP/1.1"));
    assert!(l.contains("Authorization: lin_api_key_abc"));
    assert!(l.contains("\"teamId\":\"team-1\""));

    // Audited by name and outcome, never with a credential.
    let audit = c.audit(None, Some(100)).await.unwrap();
    assert!(audit.iter().any(|e| e.action == "trackers.update"));
    let pushes: Vec<_> = audit
        .iter()
        .filter(|e| e.action == "issues.tracker_push")
        .collect();
    assert_eq!(pushes.len(), 3);
    assert!(!format!("{audit:?}").contains("secrettoken"));
}

#[tokio::test]
async fn a_host_off_the_allow_list_is_refused_and_nothing_is_sent() {
    let s = stack(true).await;
    let c = admin(&s).await;
    let id = one_issue(&s, &c).await;
    let m = mock(201, r#"{"number":1,"html_url":"https://t.test/1"}"#).await;
    let v = c
        .create_vault_entry("gh", "token", "ghp_secrettoken123")
        .await
        .unwrap();
    let dest = GithubDest {
        base_url: Some(format!("http://127.0.0.1:{}", m.port)),
        repo: "acme/web".into(),
        vault_id: v.id,
    };
    // Saving a destination whose host is not on the list is a 400.
    let off = TrackerConfig {
        allowed_hosts: vec![ScopeRule::host("api.example.test")],
        github: Some(dest.clone()),
        ..Default::default()
    };
    assert!(c.put_trackers(&off).await.is_err());
    // https is assumed when a rule names no scheme, so an http mock does not match a bare rule either.
    let bare = TrackerConfig {
        allowed_hosts: vec![ScopeRule::host("127.0.0.1")],
        github: Some(dest.clone()),
        ..Default::default()
    };
    assert!(c.put_trackers(&bare).await.is_err());
    // A vault entry that does not exist is a 400 too.
    let ghost = TrackerConfig {
        allowed_hosts: vec![local_rule()],
        github: Some(GithubDest {
            vault_id: v.id + 99,
            ..dest.clone()
        }),
        ..Default::default()
    };
    assert!(c.put_trackers(&ghost).await.is_err());
    // Without settings a push is refused as not set up.
    assert!(c.push_issue(id, "github", true).await.is_err());

    // A name on the list that resolves to loopback is refused at the gate unless its rule says allow_private
    // (a literal address named by a rule is the user's explicit choice, as in the scope).
    let tight = TrackerConfig {
        allowed_hosts: vec![ScopeRule {
            scheme: Some(Scheme::Http),
            host: "localhost".into(),
            allow_private: false,
            ..Default::default()
        }],
        github: Some(GithubDest {
            base_url: Some(format!("http://localhost:{}", m.port)),
            ..dest
        }),
        ..Default::default()
    };
    c.put_trackers(&tight).await.unwrap();
    let e = c.push_issue(id, "github", true).await.unwrap_err();
    assert!(e.to_string().contains("refused"), "{e}");
    assert!(m.seen.lock().unwrap().is_empty(), "nothing may reach the tracker");
    assert!(
        c.audit(None, Some(100))
            .await
            .unwrap()
            .iter()
            .any(|e| e.action == "issues.tracker_push" && e.detail.contains("failed before it was sent"))
    );
}

#[tokio::test]
async fn pushing_needs_the_right_roles_and_reports_tracker_errors() {
    let s = stack(true).await;
    let c = admin(&s).await;
    let id = one_issue(&s, &c).await;
    let m = mock(401, r#"{"message":"Bad credentials"}"#).await;
    let v = c
        .create_vault_entry("gh", "token", "ghp_secrettoken123")
        .await
        .unwrap();
    let cfg = TrackerConfig {
        allowed_hosts: vec![local_rule()],
        github: Some(GithubDest {
            base_url: Some(format!("http://127.0.0.1:{}", m.port)),
            repo: "acme/web".into(),
            vault_id: v.id,
        }),
        ..Default::default()
    };
    // Not signed in: nothing works.
    let anon = Client::new(url(&s)).unwrap();
    assert!(anon.trackers().await.unwrap_err().is_unauthorized());
    assert!(anon.put_trackers(&cfg).await.unwrap_err().is_unauthorized());
    assert!(
        anon.push_issue(id, "github", true)
            .await
            .unwrap_err()
            .is_unauthorized()
    );
    c.put_trackers(&cfg).await.unwrap();
    // The tracker's refusal is a 502 with its message, and it is audited.
    let e = c.push_issue(id, "github", true).await.unwrap_err();
    assert!(e.to_string().contains("Bad credentials"), "{e}");
    assert!(!e.to_string().contains("secrettoken"));
    assert!(c.push_issue(id + 999, "github", true).await.is_err());
    assert!(c.push_issue(id, "bugzilla", true).await.is_err());
    assert!(
        c.audit(None, Some(100))
            .await
            .unwrap()
            .iter()
            .any(|e| e.action == "issues.tracker_push" && e.detail.contains("not created"))
    );
}

#[tokio::test]
async fn a_second_push_returns_the_kept_link_and_sends_nothing() {
    let s = stack(true).await;
    let c = admin(&s).await;
    let id = one_issue(&s, &c).await;
    let m = mock(
        201,
        r#"{"number":7,"html_url":"https://tracker.test/acme/web/issues/7"}"#,
    )
    .await;
    let v = c
        .create_vault_entry("gh", "token", "ghp_secrettoken123")
        .await
        .unwrap();
    c.put_trackers(&TrackerConfig {
        allowed_hosts: vec![local_rule()],
        github: Some(GithubDest {
            base_url: Some(format!("http://127.0.0.1:{}", m.port)),
            repo: "acme/web".into(),
            vault_id: v.id,
        }),
        ..Default::default()
    })
    .await
    .unwrap();
    assert!(c.issue_links(id).await.unwrap().is_empty());

    let first = c.push_issue(id, "github", true).await.unwrap();
    assert!(!first.already);
    let second = c.push_issue(id, "GitHub", true).await.unwrap();
    assert!(second.already);
    assert_eq!(
        (second.key.as_str(), second.url.as_str()),
        (first.key.as_str(), first.url.as_str())
    );
    assert_eq!(
        m.seen.lock().unwrap().len(),
        1,
        "the second push must not reach the tracker"
    );

    let links = c.issue_links(id).await.unwrap();
    assert_eq!(links.len(), 1);
    assert_eq!(
        (links[0].tracker.as_str(), links[0].key.as_str()),
        ("github", "#7")
    );
    // The settings can go away; the link is still returned and still nothing is sent.
    c.put_trackers(&TrackerConfig::default()).await.unwrap();
    assert!(c.push_issue(id, "github", true).await.unwrap().already);
}

#[tokio::test]
async fn a_failed_push_is_not_remembered() {
    let s = stack(true).await;
    let c = admin(&s).await;
    let id = one_issue(&s, &c).await;
    let m = mock(401, r#"{"message":"Bad credentials"}"#).await;
    let v = c
        .create_vault_entry("gh", "token", "ghp_secrettoken123")
        .await
        .unwrap();
    c.put_trackers(&TrackerConfig {
        allowed_hosts: vec![local_rule()],
        github: Some(GithubDest {
            base_url: Some(format!("http://127.0.0.1:{}", m.port)),
            repo: "acme/web".into(),
            vault_id: v.id,
        }),
        ..Default::default()
    })
    .await
    .unwrap();
    assert!(c.push_issue(id, "github", true).await.is_err());
    assert!(c.issue_links(id).await.unwrap().is_empty());
    // A retry reaches the tracker again.
    assert!(c.push_issue(id, "github", true).await.is_err());
    assert_eq!(m.seen.lock().unwrap().len(), 2);
}

#[tokio::test]
async fn a_viewer_cannot_push_or_change_the_settings_but_can_read_them() {
    let s = stack(true).await;
    let c = admin(&s).await;
    let id = one_issue(&s, &c).await;
    let m = mock(201, r#"{"number":1,"html_url":"https://t.test/1"}"#).await;
    let v = c
        .create_vault_entry("gh", "token", "ghp_secrettoken123")
        .await
        .unwrap();
    let cfg = TrackerConfig {
        allowed_hosts: vec![local_rule()],
        github: Some(GithubDest {
            base_url: Some(format!("http://127.0.0.1:{}", m.port)),
            repo: "acme/web".into(),
            vault_id: v.id,
        }),
        ..Default::default()
    };
    c.put_trackers(&cfg).await.unwrap();
    c.create_user("vic", "a viewer password!", Role::Viewer)
        .await
        .unwrap();
    let vc = Client::new(url(&s)).unwrap();
    vc.login("vic", "a viewer password!").await.unwrap();

    assert!(
        vc.push_issue(id, "github", true)
            .await
            .unwrap_err()
            .is_forbidden()
    );
    assert!(vc.put_trackers(&cfg).await.unwrap_err().is_forbidden());
    assert!(m.seen.lock().unwrap().is_empty(), "a refused push sends nothing");
    assert!(vc.issue_links(id).await.unwrap().is_empty());
    assert_eq!(vc.trackers().await.unwrap(), cfg);
    // Refused before anything was kept: an admin's push still goes out.
    assert!(!c.push_issue(id, "github", true).await.unwrap().already);
}
