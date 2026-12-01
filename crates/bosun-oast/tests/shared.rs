#![allow(clippy::unwrap_used)]
//! The interactsh-compatible client against a stand-in server (with the cryptography replaced by a plain pass
//! through), and the hub that shares one session between several users.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::extract::{Query, State};
use axum::http::HeaderMap;
use axum::routing::{get, post};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use bosun_oast::interactsh::{Crypto, Interactsh, InteractshConfig};
use bosun_oast::{BoxFuture, Hit, Hub, OastError, Observer, Session};
use bosun_scope::{Gate, RuleSpec, Scope, ScopeSpec};
use serde_json::{Value, json};

const CID: &str = "c1234567890abcdefghi";

struct Plain;
impl Crypto for Plain {
    fn public_key_pem(&self) -> String {
        "-----BEGIN PUBLIC KEY-----\nstand-in\n-----END PUBLIC KEY-----".into()
    }
    fn open(&self, _key: &[u8], item: &[u8]) -> Result<Vec<u8>, OastError> {
        Ok(item.to_vec())
    }
}

#[derive(Default)]
struct Server {
    registered: Mutex<Vec<Value>>,
    deregistered: Mutex<Vec<Value>>,
    auth: Mutex<Vec<Option<String>>>,
    /// Interactions the next poll returns, then they are gone (the server forgets what it handed over).
    queue: Mutex<Vec<String>>,
}

async fn register(
    State(s): State<Arc<Server>>,
    h: HeaderMap,
    axum::Json(b): axum::Json<Value>,
) -> &'static str {
    s.auth
        .lock()
        .unwrap()
        .push(h.get("authorization").map(|v| v.to_str().unwrap().to_string()));
    s.registered.lock().unwrap().push(b);
    r#"{"message":"registration successful"}"#
}

async fn poll(
    State(s): State<Arc<Server>>,
    Query(q): Query<std::collections::HashMap<String, String>>,
) -> String {
    assert_eq!(q["id"], CID);
    assert_eq!(q["secret"], "s3cret value/+");
    let items: Vec<String> = std::mem::take(&mut *s.queue.lock().unwrap())
        .iter()
        .map(|i| B64.encode(i))
        .collect();
    json!({ "data": items, "extra": [], "aes_key": B64.encode("key"), "tld_data": [] }).to_string()
}

async fn deregister(State(s): State<Arc<Server>>, axum::Json(b): axum::Json<Value>) -> &'static str {
    s.deregistered.lock().unwrap().push(b);
    "{}"
}

async fn serve() -> (SocketAddr, Arc<Server>) {
    let s = Arc::new(Server::default());
    let app = Router::new()
        .route("/register", post(register))
        .route("/poll", get(poll))
        .route("/deregister", post(deregister))
        .with_state(s.clone());
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    (addr, s)
}

fn gate(port: u16) -> Gate {
    let spec = ScopeSpec {
        include: vec![RuleSpec {
            scheme: None,
            host: "127.0.0.1".into(),
            port: Some(port),
            path: None,
            allow_private: true,
        }],
        exclude: vec![],
    };
    Gate::new(Scope::compile(spec).unwrap())
}

fn cfg(addr: SocketAddr) -> InteractshConfig {
    let mut c = InteractshConfig::new(format!("http://{addr}"), CID.into(), "s3cret value/+".into());
    c.domain = Some("oast.test".into());
    c.token = Some("server-token".into());
    c
}

#[tokio::test]
async fn an_interactsh_session_registers_polls_and_deregisters_through_the_gate() {
    let (addr, srv) = serve().await;
    let g = gate(addr.port());
    let c = Interactsh::connect(&g, cfg(addr), Box::new(Plain)).await.unwrap();
    {
        let reg = srv.registered.lock().unwrap();
        assert_eq!(reg[0]["correlation-id"], CID);
        let pem = String::from_utf8(B64.decode(reg[0]["public-key"].as_str().unwrap()).unwrap()).unwrap();
        assert!(pem.starts_with("-----BEGIN PUBLIC KEY-----"));
        // The token is sent bare, as interactsh servers expect.
        assert_eq!(srv.auth.lock().unwrap()[0].as_deref(), Some("server-token"));
    }
    let p = c.payload("abcdefghijklm");
    assert_eq!(p.host, format!("{CID}abcdefghijklm.oast.test"));
    srv.queue.lock().unwrap().push(format!(
        r#"{{"protocol":"http","full-id":"{CID}abcdefghijklm","raw-request":"GET /x HTTP/1.1\r\n","remote-address":"9.9.9.9"}}"#
    ));
    let hits = c.poll(&g).await.unwrap();
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].tag.as_deref(), Some("abcdefghijklm"));
    assert_eq!(hits[0].summary, "GET /x HTTP/1.1");
    assert!(c.poll(&g).await.unwrap().is_empty(), "handed over once");
    c.close(&g).await;
    assert_eq!(srv.deregistered.lock().unwrap()[0]["correlation-id"], CID);
}

#[tokio::test]
async fn an_interactsh_server_outside_the_scope_is_refused() {
    let (addr, srv) = serve().await;
    let other = gate(addr.port() ^ 1);
    let e = Interactsh::connect(&other, cfg(addr), Box::new(Plain))
        .await
        .unwrap_err();
    assert!(matches!(e, OastError::Refused(_)), "{e}");
    assert!(srv.registered.lock().unwrap().is_empty(), "nothing was sent");
}

#[derive(Debug)]
struct Fake {
    queue: Mutex<Vec<Hit>>,
    polls: Mutex<u32>,
}

impl Session for Fake {
    fn backend(&self) -> &'static str {
        "fake"
    }
    fn host_parts(&self) -> (String, String) {
        (String::new(), ".t.oast.test".into())
    }
    fn payload(&self, tag: &str) -> bosun_oast::Payload {
        bosun_oast::Payload {
            tag: tag.into(),
            host: format!("{tag}.t.oast.test"),
        }
    }
    fn poll<'a>(&'a self, _: &'a Gate) -> BoxFuture<'a, Result<Vec<Hit>, OastError>> {
        Box::pin(async {
            *self.polls.lock().unwrap() += 1;
            Ok(std::mem::take(&mut *self.queue.lock().unwrap()))
        })
    }
    fn close<'a>(&'a self, _: &'a Gate) -> BoxFuture<'a, ()> {
        Box::pin(async {})
    }
}

#[derive(Default)]
struct Seen {
    minted: Mutex<Vec<(String, String)>>,
    hits: Mutex<Vec<String>>,
    notes: Mutex<Vec<(String, String, i64)>>,
}

impl Observer for Seen {
    fn minted(&self, source: &str, tag: &str) {
        self.minted.lock().unwrap().push((source.into(), tag.into()));
    }
    fn hits<'a>(&'a self, hits: &'a [Hit]) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            self.hits
                .lock()
                .unwrap()
                .extend(hits.iter().map(|h| h.name.clone()));
        })
    }
    fn note<'a>(&'a self, source: &'a str, tag: &'a str, flow_id: i64, _: &'a str) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            self.notes
                .lock()
                .unwrap()
                .push((source.into(), tag.into(), flow_id));
        })
    }
}

fn hit(n: u64, name: &str) -> Hit {
    Hit {
        seq: n,
        protocol: bosun_oast::Protocol::Http,
        tag: Some(name.into()),
        name: name.into(),
        remote: "r".into(),
        summary: "s".into(),
    }
}

#[tokio::test]
async fn views_of_one_hub_each_see_every_hit_after_they_were_made_and_the_observer_sees_it_once() {
    let fake = Arc::new(Fake {
        queue: Mutex::new(vec![hit(1, "before")]),
        polls: Mutex::new(0),
    });
    let seen = Arc::new(Seen::default());
    let hub = Hub::new(fake.clone(), seen.clone());
    let g = gate(1);
    hub.refresh(&g).await.unwrap();
    let (scan, rep) = (hub.view("scan").await, hub.view("repeater").await);
    tokio::time::sleep(std::time::Duration::from_millis(250)).await;
    fake.queue.lock().unwrap().push(hit(2, "after"));
    // Whoever asks first makes the server request; the other still gets the hit.
    let a = scan.poll(&g).await.unwrap();
    let b = rep.poll(&g).await.unwrap();
    assert_eq!(a.iter().map(|h| h.name.as_str()).collect::<Vec<_>>(), ["after"]);
    assert_eq!(b.iter().map(|h| h.name.as_str()).collect::<Vec<_>>(), ["after"]);
    assert!(scan.poll(&g).await.unwrap().is_empty(), "each hit once per view");
    assert_eq!(
        *seen.hits.lock().unwrap(),
        ["before", "after"],
        "the observer sees each hit once"
    );
    // Payloads and notes go through the observer with their source; closing a view leaves the session open.
    let p = scan.payload("tag1");
    scan.note(&p.tag, 7, "x").await;
    assert_eq!(
        seen.minted.lock().unwrap()[0],
        ("scan".to_string(), "tag1".to_string())
    );
    assert_eq!(
        seen.notes.lock().unwrap()[0],
        ("scan".to_string(), "tag1".to_string(), 7)
    );
}
