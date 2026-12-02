//! The `legacy-tls` stack (OpenSSL) against servers that speak old protocols and weak ciphers, and the safe twin.
#![allow(clippy::unwrap_used)]
use std::net::SocketAddr;

use bosun_http::{Engine, SendError, SendOptions};
use bosun_model::{Scheme, Target};
use bosun_proxy::budget::MemoryBudget;
use bosun_scope::{Gate, RuleSpec, Scope, ScopeSpec};

const REQ: &[u8] = b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";

fn scope(host: &str) -> Scope {
    Scope::compile(ScopeSpec {
        include: vec![RuleSpec {
            host: host.into(),
            allow_private: true,
            ..Default::default()
        }],
        exclude: vec![],
    })
    .unwrap()
}

fn engine() -> Engine {
    Engine::new(Gate::new(scope("127.0.0.1")), MemoryBudget::new(64 << 20))
}

fn target(addr: SocketAddr) -> Target {
    Target::new(Scheme::Https, "127.0.0.1", addr.port())
}

fn legacy() -> SendOptions {
    SendOptions {
        legacy_tls: true,
        ..Default::default()
    }
}

#[tokio::test]
async fn without_the_feature_a_legacy_send_says_how_to_get_it() {
    if cfg!(feature = "legacy-tls") {
        return;
    }
    // Nothing is listening: the answer must come from the build, not the network.
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let r = engine()
        .send(&target(l.local_addr().unwrap()), REQ, &legacy())
        .await;
    let Err(SendError::Tls(_, why)) = r else {
        panic!("{r:?}")
    };
    assert!(why.contains("legacy-tls"), "{why}");
}

#[cfg(feature = "legacy-tls")]
mod with_openssl {
    use super::*;
    use bosun_http::Exchange;
    use bosun_proxy::upstream::{Connector, LoopGuard};

    fn body(ex: &Exchange) -> String {
        String::from_utf8_lossy(&ex.response).into_owned()
    }
    use bosun_testbed::{LegacyKind, start_legacy_tls};

    #[tokio::test]
    async fn rustls_cannot_reach_tls_10_but_the_legacy_stack_can() {
        let addr = start_legacy_tls(LegacyKind::Tls10).unwrap();
        let e = engine();
        let r = e.send(&target(addr), REQ, &SendOptions::default()).await;
        assert!(matches!(r, Err(SendError::Tls(..))), "{r:?}");

        let ex = e.send(&target(addr), REQ, &legacy()).await.unwrap();
        assert_eq!(ex.status, Some(200), "{:?}", ex.error);
        let tls = ex.tls.clone().unwrap();
        assert_eq!(tls.version, "TLSv1");
        assert_eq!(tls.cipher, "AES128-SHA");
        assert!(tls.leaf_der.is_some());
        assert_eq!(tls.alpn, None);
        assert!(ex.timings.tls_ms.is_some());
        assert!(body(&ex).ends_with("ok TLSv1 AES128-SHA"), "{}", body(&ex));
    }

    #[tokio::test]
    async fn tls_11_and_the_null_cipher_are_reached_and_reported() {
        let e = engine();
        let addr = start_legacy_tls(LegacyKind::Tls11).unwrap();
        let ex = e.send(&target(addr), REQ, &legacy()).await.unwrap();
        assert_eq!(ex.tls.as_ref().unwrap().version, "TLSv1.1");
        assert_eq!(ex.status, Some(200));

        let addr = start_legacy_tls(LegacyKind::NullCipher).unwrap();
        let r = e.send(&target(addr), REQ, &SendOptions::default()).await;
        assert!(matches!(r, Err(SendError::Tls(..))), "{r:?}");
        let ex = e.send(&target(addr), REQ, &legacy()).await.unwrap();
        let tls = ex.tls.clone().unwrap();
        assert_eq!(tls.cipher, "NULL-SHA256");
        assert_eq!(tls.version, "TLSv1.2");
        assert_eq!(ex.status, Some(200));
    }

    #[tokio::test]
    async fn the_safe_twin_works_with_both_stacks_and_stays_modern() {
        let addr = start_legacy_tls(LegacyKind::Modern).unwrap();
        let e = engine();
        let ex = e.send(&target(addr), REQ, &SendOptions::default()).await.unwrap();
        assert_eq!(ex.status, Some(200), "{:?}", ex.error);
        assert!(ex.tls.as_ref().unwrap().version.contains("1_3"));
        let ex = e.send(&target(addr), REQ, &legacy()).await.unwrap();
        assert_eq!(ex.status, Some(200), "{:?}", ex.error);
        assert_eq!(ex.tls.unwrap().version, "TLSv1.3");
    }

    #[tokio::test]
    async fn a_per_host_setting_turns_it_on_for_that_host_only() {
        let addr = start_legacy_tls(LegacyKind::Tls10).unwrap();
        let connector = Connector::new(None, false, false, LoopGuard::default(), Vec::new())
            .unwrap()
            .with_legacy_tls_hosts(&["127.0.0.1".to_string()]);
        let e = engine().with_connector(connector);
        let ex = e.send(&target(addr), REQ, &SendOptions::default()).await.unwrap();
        assert_eq!(ex.tls.unwrap().version, "TLSv1");

        let other = Connector::new(None, false, false, LoopGuard::default(), Vec::new())
            .unwrap()
            .with_legacy_tls_hosts(&["elsewhere.example".to_string()]);
        let e = engine().with_connector(other);
        let r = e.send(&target(addr), REQ, &SendOptions::default()).await;
        assert!(matches!(r, Err(SendError::Tls(..))), "{r:?}");
    }

    #[tokio::test]
    async fn the_gate_still_decides_before_any_connection() {
        let addr = start_legacy_tls(LegacyKind::Tls10).unwrap();
        let e = Engine::new(Gate::new(scope("other.example")), MemoryBudget::new(64 << 20));
        let r = e.send(&target(addr), REQ, &legacy()).await;
        assert!(matches!(r, Err(SendError::Refused(_))), "{r:?}");
    }

    #[tokio::test]
    async fn a_legacy_send_and_a_normal_one_never_share_a_pooled_connection() {
        let addr = start_legacy_tls(LegacyKind::Modern).unwrap();
        let e = engine();
        let keep = b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";
        let opts = SendOptions {
            reuse: true,
            ..legacy()
        };
        let a = e.send(&target(addr), keep, &opts).await.unwrap();
        assert_eq!(a.tls.unwrap().version, "TLSv1.3");
        let b = e
            .send(
                &target(addr),
                keep,
                &SendOptions {
                    reuse: true,
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert!(!b.reused);
        assert!(b.tls.unwrap().version.contains("1_3"));
    }

    #[tokio::test]
    async fn a_certificate_is_checked_when_asked() {
        let addr = start_legacy_tls(LegacyKind::Tls10).unwrap();
        let opts = SendOptions {
            verify_tls: true,
            ..legacy()
        };
        let r = engine().send(&target(addr), REQ, &opts).await;
        assert!(matches!(r, Err(SendError::Tls(..))), "{r:?}");
    }

    #[tokio::test]
    async fn a_large_request_crosses_the_adapter() {
        // A body well past one TLS record.
        let addr = start_legacy_tls(LegacyKind::Tls10).unwrap();
        let mut raw = b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 40000\r\n\r\n".to_vec();
        raw.extend(vec![b'a'; 40_000]);
        let ex = engine().send(&target(addr), &raw, &legacy()).await.unwrap();
        assert_eq!(ex.status, Some(200), "{:?}", ex.error);
    }

    /// Servers that need the vendored OpenSSL: the system library cannot even build their contexts.
    #[cfg(feature = "legacy-tls-vendored")]
    mod vendored {
        use super::*;

        async fn reached(kind: LegacyKind, version: &str, cipher: &str) {
            let addr = start_legacy_tls(kind).unwrap();
            let e = engine();
            let r = e.send(&target(addr), REQ, &SendOptions::default()).await;
            assert!(matches!(r, Err(SendError::Tls(..))), "{kind:?}: {r:?}");
            let ex = e.send(&target(addr), REQ, &legacy()).await.unwrap();
            assert_eq!(ex.status, Some(200), "{kind:?}: {:?}", ex.error);
            let tls = ex.tls.clone().unwrap();
            assert_eq!(tls.version, version);
            assert_eq!(tls.cipher, cipher);
            assert!(
                body(&ex).ends_with(&format!("ok {version} {cipher}")),
                "{}",
                body(&ex)
            );
        }

        #[tokio::test]
        async fn sslv3_is_reached() {
            reached(LegacyKind::Ssl3, "SSLv3", "AES128-SHA").await;
        }

        #[tokio::test]
        async fn rc4_is_reached() {
            reached(LegacyKind::Rc4, "TLSv1", "RC4-SHA").await;
        }

        #[tokio::test]
        async fn triple_des_is_reached() {
            reached(LegacyKind::Des3, "TLSv1", "DES-CBC3-SHA").await;
        }

        #[tokio::test]
        async fn the_twin_still_refuses_old_protocols_to_a_legacy_client() {
            // The twin offers TLS 1.2+ with strong suites only, so the legacy client lands on the modern ones.
            let addr = start_legacy_tls(LegacyKind::Modern).unwrap();
            let ex = engine().send(&target(addr), REQ, &legacy()).await.unwrap();
            let tls = ex.tls.unwrap();
            assert_eq!(tls.version, "TLSv1.3");
            assert!(
                !tls.cipher.contains("RC4") && !tls.cipher.contains("DES"),
                "{}",
                tls.cipher
            );
        }
    }
}
