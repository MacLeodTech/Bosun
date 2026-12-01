#![allow(clippy::unwrap_used)]
//! The interactsh client against a REAL interactsh server, with the built-in cryptography. It runs only when
//! `BOSUN_INTERACTSH_URL` is set (and `BOSUN_INTERACTSH_DOMAIN`, `BOSUN_INTERACTSH_TOKEN` if the server needs them), so
//! plain `cargo test` skips it. For example:
//!
//! ```text
//! interactsh-server -domain oast.test -ip 127.0.0.1 -listen-ip 127.0.0.1 -skip-acme -t tok123 -http-port 18080 -dns-port 15353 ...
//! BOSUN_INTERACTSH_URL=http://127.0.0.1:18080 BOSUN_INTERACTSH_DOMAIN=oast.test BOSUN_INTERACTSH_TOKEN=tok123 \
//!   cargo test -p bosun-oast --test interactsh_live -- --nocapture
//! ```

use std::time::Duration;

use bosun_oast::interactsh::{Interactsh, InteractshConfig, builtin_crypto};
use bosun_oast::{Protocol, Session};
use bosun_scope::{Gate, RuleSpec, Scope, ScopeSpec};

/// `n` characters of the alphabet every interactsh server accepts, different from run to run.
fn token(n: usize) -> String {
    let mut x = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos() as u64
        ^ (std::process::id() as u64) << 32;
    (0..n)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            b"bndrfg8ejkmcpqot1uisa345h769"[(x % 28) as usize] as char
        })
        .collect()
}

#[tokio::test]
async fn a_real_interactsh_server_seals_its_answers_to_our_key_and_we_read_them() {
    let Ok(url) = std::env::var("BOSUN_INTERACTSH_URL") else {
        eprintln!("skipped: BOSUN_INTERACTSH_URL is not set");
        return;
    };
    let parsed = reqwest::Url::parse(&url).unwrap();
    let gate = Gate::new(
        Scope::compile(ScopeSpec {
            include: vec![RuleSpec {
                scheme: None,
                host: parsed.host_str().unwrap().into(),
                port: parsed.port(),
                path: None,
                allow_private: true,
            }],
            exclude: vec![],
        })
        .unwrap(),
    );
    let mut cfg = InteractshConfig::new(url.clone(), token(20), token(32));
    cfg.domain = std::env::var("BOSUN_INTERACTSH_DOMAIN").ok();
    cfg.token = std::env::var("BOSUN_INTERACTSH_TOKEN").ok();
    let c = Interactsh::connect(&gate, cfg, builtin_crypto().unwrap())
        .await
        .unwrap();
    let tag = token(13);
    let p = c.payload(&tag);
    // The server answers by Host header, so a request to its address with our payload host in it is an interaction.
    let r = reqwest::Client::new()
        .get(&url)
        .header("Host", p.host.clone())
        .send()
        .await
        .unwrap();
    assert!(r.status().is_success(), "{}", r.status());
    let mut hits = Vec::new();
    for _ in 0..20 {
        hits = c.poll(&gate).await.unwrap();
        if !hits.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    assert_eq!(hits.len(), 1, "{hits:?}");
    assert_eq!(hits[0].tag.as_deref(), Some(tag.as_str()));
    assert!(matches!(hits[0].protocol, Protocol::Http));
    assert!(hits[0].summary.starts_with("GET "), "{}", hits[0].summary);
    c.close(&gate).await;
}
