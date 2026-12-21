//! HTTP/3 through the raw engine, against the testbed's QUIC server (which has no TCP side at all).
#![allow(clippy::unwrap_used)]
use std::net::SocketAddr;
use std::time::Duration;

use bosun_http::{Engine, SendError, SendOptions};
use bosun_model::{FlowSource, Scheme, Target};
use bosun_proxy::budget::MemoryBudget;
use bosun_proxy::upstream::{Connector, LoopGuard};
use bosun_scope::{Gate, RuleSpec, Scope, ScopeSpec};

fn engine_for(rule_path: Option<&str>) -> Engine {
    let scope = Scope::compile(ScopeSpec {
        include: vec![RuleSpec {
            host: "127.0.0.1".into(),
            path: rule_path.map(str::to_string),
            allow_private: true,
            ..Default::default()
        }],
        exclude: vec![],
    })
    .unwrap();
    Engine::new(Gate::new(scope), MemoryBudget::new(64 << 20))
}

fn target(a: SocketAddr) -> Target {
    Target::new(Scheme::Https, "127.0.0.1", a.port())
}

fn quick() -> SendOptions {
    SendOptions {
        connect_timeout: Duration::from_secs(3),
        total_timeout: Duration::from_secs(10),
        ..SendOptions::default()
    }
}

const GET_ROOT: &[u8] = b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";

#[tokio::test]
async fn a_send_reaches_an_http3_only_server_and_is_recorded_as_http3() {
    let tb = bosun_testbed::start_h3().await.unwrap();
    let ex = engine_for(None)
        .send_h3(&target(tb.addr), GET_ROOT, &quick())
        .await
        .unwrap();
    assert_eq!(ex.error, None);
    assert_eq!(ex.status, Some(200));
    let response = String::from_utf8_lossy(&ex.response).into_owned();
    assert!(response.starts_with("HTTP/3 200\r\n"), "{response}");
    assert!(response.contains("<title>Testbed</title>"), "{response}");
    assert!(ex.request.starts_with(b"GET / HTTP/3\r\n"));
    assert_eq!(ex.tls.as_ref().unwrap().alpn.as_deref(), Some("h3"));
    assert!(ex.tls.as_ref().unwrap().leaf_der.is_some());
    let flow = ex.to_new_flow(1, FlowSource::Repeater);
    assert_eq!(flow.http_version, "HTTP/3");
    assert_eq!(tb.hits(), vec!["GET /".to_string()]);
}

#[tokio::test]
async fn a_body_and_headers_arrive_as_written() {
    let tb = bosun_testbed::start_h3().await.unwrap();
    let raw = b"POST /comment HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 9\r\n\r\ntext=http";
    let ex = engine_for(None)
        .send_h3(&target(tb.addr), raw, &quick())
        .await
        .unwrap();
    assert_eq!(ex.status, Some(200));
    assert!(String::from_utf8_lossy(&ex.response).contains("Thanks: http"));
    assert_eq!(tb.hits(), vec!["POST /comment".to_string()]);
}

#[tokio::test]
async fn an_out_of_scope_path_is_refused_before_anything_is_sent() {
    let tb = bosun_testbed::start_h3().await.unwrap();
    let eng = engine_for(Some("/allowed/*"));
    let r = eng.send_h3(&target(tb.addr), GET_ROOT, &quick()).await;
    assert!(matches!(r, Err(SendError::Refused(_))), "{r:?}");
    assert!(tb.hits().is_empty());
}

#[tokio::test]
async fn a_certificate_that_does_not_verify_is_refused_when_checking_is_on() {
    let tb = bosun_testbed::start_h3().await.unwrap();
    let opts = SendOptions {
        verify_tls: true,
        ..quick()
    };
    let r = engine_for(None).send_h3(&target(tb.addr), GET_ROOT, &opts).await;
    assert!(matches!(r, Err(SendError::Tls(..))), "{r:?}");
    assert!(tb.hits().is_empty());
}

#[tokio::test]
async fn plain_http_has_no_http3() {
    let tb = bosun_testbed::start_h3().await.unwrap();
    let t = Target::new(Scheme::Http, "127.0.0.1", tb.addr.port());
    let r = engine_for(None).send_h3(&t, GET_ROOT, &quick()).await;
    assert!(matches!(r, Err(SendError::BadRequest(_))), "{r:?}");
}

#[tokio::test]
async fn nothing_on_the_udp_port_is_a_connect_failure_not_a_hang() {
    let sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr = sock.local_addr().unwrap();
    let opts = SendOptions {
        connect_timeout: Duration::from_millis(600),
        ..quick()
    };
    let r = engine_for(None).send_h3(&target(addr), GET_ROOT, &opts).await;
    assert!(matches!(r, Err(SendError::Connect(..))), "{r:?}");
}

#[tokio::test]
async fn our_own_listener_is_not_a_target() {
    let tb = bosun_testbed::start_h3().await.unwrap();
    let connector = Connector::new(None, false, false, LoopGuard::default(), vec![tb.addr]).unwrap();
    let eng = engine_for(None).with_connector(connector);
    let r = eng.send_h3(&target(tb.addr), GET_ROOT, &quick()).await;
    assert!(matches!(r, Err(SendError::Connect(..))), "{r:?}");
    assert!(tb.hits().is_empty());
}

#[tokio::test]
async fn a_request_the_conversion_cannot_carry_is_refused_with_a_message() {
    let tb = bosun_testbed::start_h3().await.unwrap();
    // A chunked body would have to be de-chunked, and a header name with a space is not a header name.
    for raw in [
        &b"POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"[..],
        &b"GET / HTTP/1.1\r\n\r\n"[..],
    ] {
        let r = engine_for(None).send_h3(&target(tb.addr), raw, &quick()).await;
        assert!(matches!(r, Err(SendError::BadRequest(_))), "{r:?}");
    }
    assert!(tb.hits().is_empty());
}
