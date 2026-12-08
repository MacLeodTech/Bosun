//! Lookout's ACME client against the in-process mock CA (`bosun_testbed::start_acme`): nothing leaves loopback.
//! The mock checks every JWS and the CSR strictly and validates DNS-01 by asking Lookout's own DNS server.
#![allow(clippy::unwrap_used)]

use std::net::SocketAddr;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bosun_lookout::config::{AcmeCfg, ClientCfg, Config};
use bosun_lookout::dns::{TYPE_TXT, build_query};
use bosun_lookout::token::{hash_key, new_client_key};
use bosun_lookout::{Lookout, start};
use bosun_testbed::{AcmeMock, AcmeOptions, start_acme};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName};
use serde_json::Value;
use tokio::net::{TcpStream, UdpSocket};

const DOMAIN: &str = "oast.test";

struct Env {
    mock: AcmeMock,
    lookout: Lookout,
    state: tempfile::TempDir,
    key: String,
    cfg: Config,
}

/// Whether `port` is free for both UDP and TCP on loopback. Lookout's DNS server binds both on the one port number.
fn free_for_udp_and_tcp(port: u16) -> bool {
    std::net::UdpSocket::bind(("127.0.0.1", port)).is_ok()
        && std::net::TcpListener::bind(("127.0.0.1", port)).is_ok()
}

/// A port the OS gave out for UDP that is also free for TCP, so the DNS server's TCP bind cannot collide.
fn free_udp_port() -> u16 {
    loop {
        let port = std::net::UdpSocket::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        if free_for_udp_and_tcp(port) {
            return port;
        }
    }
}

#[test]
fn a_port_taken_on_tcp_alone_is_not_free() {
    let tcp = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = tcp.local_addr().unwrap().port();
    assert!(!free_for_udp_and_tcp(port));
    drop(tcp);
    assert!(free_for_udp_and_tcp(port));
}

fn config(mock: &AcmeMock, state: &Path, key: &str, dns: SocketAddr) -> Config {
    let lo: SocketAddr = "127.0.0.1:0".parse().unwrap();
    Config {
        domain: DOMAIN.into(),
        public_ipv4: Some("192.0.2.7".parse().unwrap()),
        dns_listen: Some(dns),
        http_listen: Some(lo),
        https_listen: Some(lo),
        smtp_listen: None,
        api_listen: lo,
        clients: vec![ClientCfg {
            name: "alice".into(),
            key_sha256: hash_key(key),
        }],
        acme: Some(AcmeCfg {
            directory: mock.directory_url(),
            state_dir: state.to_path_buf(),
            terms_agreed: true,
            contact: Some("mailto:ops@example.test".into()),
            renew_before_secs: 30 * 24 * 3600,
            retry_base_secs: 1,
            poll_wait_ms: 20,
            ..AcmeCfg::default()
        }),
        ..Config::default()
    }
}

/// Every test logs into one capture installed once for the process (a per-test subscriber races with the other
/// tests' callsite registration), at trace level so the lowest-level library logging is included.
fn captured() -> &'static Capture {
    static CAP: std::sync::OnceLock<Capture> = std::sync::OnceLock::new();
    CAP.get_or_init(|| {
        let cap = Capture::default();
        let _ = tracing::subscriber::set_global_default(
            tracing_subscriber::fmt()
                .with_max_level(tracing::Level::TRACE)
                .with_ansi(false)
                .with_writer(cap.clone())
                .finish(),
        );
        cap
    })
}

async fn env_with(opts: AcmeOptions, tweak: impl FnOnce(&AcmeMock, &mut Config)) -> Env {
    captured();
    let mock = start_acme(opts).await.unwrap();
    let state = tempfile::tempdir().unwrap();
    let key = new_client_key();
    // The CA validates by asking this address, so it has to be known before Lookout starts issuing.
    let dns: SocketAddr = format!("127.0.0.1:{}", free_udp_port()).parse().unwrap();
    mock.set_dns(dns);
    let mut cfg = config(&mock, &state.path().join("acme"), &key, dns);
    tweak(&mock, &mut cfg);
    cfg.validate().unwrap();
    let lookout = start(&cfg).await.unwrap();
    Env {
        mock,
        lookout,
        state,
        key,
        cfg,
    }
}

impl Env {
    fn https(&self) -> SocketAddr {
        self.lookout.addrs.https.unwrap()
    }

    fn audit(&self) -> Vec<Value> {
        std::fs::read_to_string(self.state.path().join("acme/audit.log"))
            .unwrap_or_default()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect()
    }

    fn audit_count(&self, action: &str) -> usize {
        self.audit().iter().filter(|e| e["action"] == action).count()
    }

    /// The leaf certificate the HTTPS listener presents for a name under the zone, verified against the mock CA.
    async fn leaf(&self) -> Result<Vec<u8>, String> {
        let roots = CertificateDer::pem_slice_iter(self.mock.ca_pem().as_bytes())
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        let mut store = rustls::RootCertStore::empty();
        for r in roots {
            store.add(r).unwrap();
        }
        let cfg =
            rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(store)
                .with_no_client_auth();
        let tcp = TcpStream::connect(self.https())
            .await
            .map_err(|e| e.to_string())?;
        let name = ServerName::try_from(format!("some-token.{DOMAIN}")).unwrap();
        let tls = tokio_rustls::TlsConnector::from(Arc::new(cfg))
            .connect(name, tcp)
            .await
            .map_err(|e| e.to_string())?;
        let (_, conn) = tls.get_ref();
        Ok(conn.peer_certificates().unwrap()[0].to_vec())
    }

    async fn wait_leaf(&self) -> Vec<u8> {
        for _ in 0..300 {
            if let Ok(l) = self.leaf().await {
                return l;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        panic!("no certificate was served in 30 s; audit: {:?}", self.audit());
    }

    async fn txt_answers(&self) -> u8 {
        let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        s.send_to(
            &build_query(1, &format!("_acme-challenge.{DOMAIN}"), TYPE_TXT),
            self.lookout.addrs.dns_udp.unwrap(),
        )
        .await
        .unwrap();
        let mut buf = [0u8; 1500];
        let (n, _) = tokio::time::timeout(Duration::from_secs(5), s.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert!(n > 12);
        buf[7]
    }

    async fn until(&self, what: &str, mut cond: impl FnMut(&Self) -> bool) {
        for _ in 0..300 {
            if cond(self) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        panic!(
            "timed out waiting for {what}; stats {:?}, audit {:?}",
            self.mock.stats(),
            self.audit()
        );
    }
}

fn ca_client(mock: &AcmeMock, host: &str, addr: SocketAddr) -> reqwest::Client {
    reqwest::Client::builder()
        .tls_built_in_root_certs(false)
        .add_root_certificate(reqwest::Certificate::from_pem(mock.ca_pem().as_bytes()).unwrap())
        .resolve(host, addr)
        .build()
        .unwrap()
}

#[tokio::test]
async fn issues_a_wildcard_certificate_with_dns_01_and_serves_a_callback_over_it() {
    let e = env_with(AcmeOptions::default(), |_, _| {}).await;
    e.wait_leaf().await;
    let s = e.mock.stats();
    assert_eq!((s.accounts, s.orders, s.challenges_valid, s.issued), (1, 1, 1, 1));
    // The validation value is gone from the zone again.
    assert_eq!(
        e.txt_answers().await,
        0,
        "the challenge record is removed after validation"
    );

    // A real callback over HTTPS, verified against the CA: the wildcard covers `<token>.oast.test`.
    let api = format!("http://{}", e.lookout.addrs.api.unwrap());
    let http = reqwest::Client::new();
    let reg: Value = http
        .post(format!("{api}/v1/sessions"))
        .bearer_auth(&e.key)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let (token, host) = (reg["token"].as_str().unwrap(), reg["host"].as_str().unwrap());
    let r = ca_client(&e.mock, host, e.https())
        .get(format!("https://{host}:{}/probe", e.https().port()))
        .send()
        .await
        .unwrap();
    assert!(r.status().is_success() || r.status().is_client_error());
    let polled: Value = http
        .get(format!("{api}/v1/sessions/{token}/interactions"))
        .bearer_auth(&e.key)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(polled["interactions"][0]["tls"], true);

    // Every change is in the audit trail, in order.
    let actions: Vec<String> = e
        .audit()
        .iter()
        .map(|a| a["action"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(
        actions,
        [
            "acme.account.key_created",
            "acme.account.registered",
            "acme.certificate.issued"
        ]
    );
    let issued = &e.audit()[2]["detail"];
    assert_eq!(issued["names"][0], format!("*.{DOMAIN}"));
    assert_eq!(issued["renewal"], false);
}

#[tokio::test]
async fn a_restart_reuses_the_account_and_the_stored_certificate() {
    let mut e = env_with(AcmeOptions::default(), |_, _| {}).await;
    let first = e.wait_leaf().await;
    // Stop Lookout and start another one on the same state directory.
    let dns: SocketAddr = format!("127.0.0.1:{}", free_udp_port()).parse().unwrap();
    e.mock.set_dns(dns);
    let mut cfg = e.cfg.clone();
    cfg.dns_listen = Some(dns);
    drop(std::mem::replace(&mut e.lookout, start(&cfg).await.unwrap()));
    let second = e.wait_leaf().await;
    assert_eq!(first, second, "the stored certificate is served at once");
    let s = e.mock.stats();
    assert_eq!((s.accounts, s.orders, s.issued), (1, 1, 1), "no second order");
    assert_eq!(e.audit_count("acme.certificate.loaded"), 1);
}

#[tokio::test]
async fn a_certificate_near_expiry_is_renewed_and_swapped_in_without_a_restart() {
    let e = env_with(
        AcmeOptions {
            cert_lifetime_secs: 8,
            ..AcmeOptions::default()
        },
        |_, c| c.acme.as_mut().unwrap().renew_before_secs = 5,
    )
    .await;
    let first = e.wait_leaf().await;
    e.until("a second order", |e| e.mock.stats().issued >= 2).await;
    let mut now = first.clone();
    for _ in 0..100 {
        now = e.leaf().await.unwrap_or_else(|_| now.clone());
        if now != first {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_ne!(now, first, "the listener serves the renewed certificate");
    assert_eq!(e.mock.stats().accounts, 1, "the same account renews");
    let issued: Vec<Value> = e
        .audit()
        .into_iter()
        .filter(|a| a["action"] == "acme.certificate.issued")
        .collect();
    assert!(issued.len() >= 2);
    assert_eq!(issued[1]["detail"]["renewal"], true);
}

#[tokio::test]
async fn a_bad_nonce_is_retried_with_the_fresh_one() {
    let e = env_with(
        AcmeOptions {
            bad_nonce_first: 2,
            ..AcmeOptions::default()
        },
        |_, _| {},
    )
    .await;
    e.wait_leaf().await;
    assert_eq!(e.mock.stats().bad_nonces_sent, 2);
    assert_eq!(
        e.audit_count("acme.certificate.failed"),
        0,
        "retried inside the one attempt"
    );
}

#[tokio::test]
async fn a_refused_order_is_audited_and_retried_while_the_other_listeners_keep_working() {
    let e = env_with(AcmeOptions::default(), |m, _| m.reject_orders(true)).await;
    e.until("two failures", |e| e.audit_count("acme.certificate.failed") >= 2)
        .await;
    let failed = e
        .audit()
        .into_iter()
        .find(|a| a["action"] == "acme.certificate.failed")
        .unwrap();
    assert!(
        failed["detail"]["error"]
            .as_str()
            .unwrap()
            .contains("rateLimited")
    );
    assert!(
        e.leaf().await.is_err(),
        "no certificate, so HTTPS handshakes fail"
    );
    assert_eq!(e.txt_answers().await, 0);
    // DNS and the API still answer.
    let api = format!("http://{}/healthz", e.lookout.addrs.api.unwrap());
    assert!(reqwest::get(api).await.unwrap().status().is_success());
    // The CA recovers: the next retry succeeds.
    e.mock.reject_orders(false);
    e.wait_leaf().await;
    assert_eq!(e.mock.stats().orders, 1);
}

#[tokio::test]
async fn a_failed_challenge_is_reported_and_leaves_no_value_in_the_zone() {
    let e = env_with(AcmeOptions::default(), |m, _| {
        // The CA looks for the record at a port nobody listens on.
        m.set_dns(format!("127.0.0.1:{}", free_udp_port()).parse().unwrap());
    })
    .await;
    e.until("a failed validation", |e| e.mock.stats().challenges_invalid >= 1)
        .await;
    e.until("the failure to be audited", |e| {
        e.audit_count("acme.certificate.failed") >= 1
    })
    .await;
    let failed = e
        .audit()
        .into_iter()
        .find(|a| a["action"] == "acme.certificate.failed")
        .unwrap();
    assert!(failed["detail"]["error"].as_str().unwrap().contains("invalid"));
    assert_eq!(e.txt_answers().await, 0);
    assert!(e.leaf().await.is_err());
    // Fix the CA's view of DNS and it recovers on the next attempt.
    e.mock.set_dns(e.lookout.addrs.dns_udp.unwrap());
    e.wait_leaf().await;
}

#[tokio::test]
async fn keys_are_owner_only_and_appear_in_no_audit_entry() {
    let e = env_with(AcmeOptions::default(), |_, _| {}).await;
    e.wait_leaf().await;
    let dir = e.state.path().join("acme");
    for f in ["account.key", "cert.key", "cert.pem", "audit.log"] {
        assert!(dir.join(f).exists(), "{f}");
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&dir), 0o700);
        for f in ["account.key", "cert.key", "cert.pem", "audit.log"] {
            assert_eq!(mode(&dir.join(f)), 0o600, "{f}");
        }
        assert!(
            std::fs::read_dir(&dir).unwrap().all(|f| !f
                .unwrap()
                .file_name()
                .to_string_lossy()
                .ends_with(".tmp"))
        );
    }
    let audit = std::fs::read_to_string(dir.join("audit.log")).unwrap();
    assert!(!audit.contains("PRIVATE KEY"));
    for f in ["account.key", "cert.key"] {
        let pem = std::fs::read_to_string(dir.join(f)).unwrap();
        let body: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
        assert!(!audit.contains(&body[..40]), "{f} is not in the audit log");
    }
}

/// A `MakeWriter` that collects everything logged.
#[derive(Clone, Default)]
struct Capture(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Capture {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Capture {
    type Writer = Self;

    fn make_writer(&'a self) -> Self {
        self.clone()
    }
}

#[tokio::test]
async fn nothing_secret_reaches_the_log_even_at_trace_level() {
    let e = env_with(AcmeOptions::default(), |_, _| {}).await;
    e.wait_leaf().await;
    // The log line follows the swap by a moment.
    tokio::time::sleep(Duration::from_millis(500)).await;
    let logs = String::from_utf8(captured().0.lock().unwrap().clone()).unwrap();
    assert!(logs.contains("installed a new certificate"), "the capture works");
    assert!(logs.contains("audit"));
    assert!(!logs.contains("PRIVATE KEY"));
    let dir = e.state.path().join("acme");
    for f in ["account.key", "cert.key"] {
        let pem = std::fs::read_to_string(dir.join(f)).unwrap();
        let body: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
        assert!(!logs.contains(&body[..40]), "{f} is not in the log");
    }
    assert!(!logs.contains(&e.key), "the client key is not logged");
}

#[tokio::test]
async fn if_the_audit_log_cannot_be_written_no_certificate_is_served() {
    let state = tempfile::tempdir().unwrap();
    // A directory where the audit log should be: every append fails.
    std::fs::create_dir_all(state.path().join("acme/audit.log")).unwrap();
    let mock = start_acme(AcmeOptions::default()).await.unwrap();
    let key = new_client_key();
    let dns: SocketAddr = format!("127.0.0.1:{}", free_udp_port()).parse().unwrap();
    mock.set_dns(dns);
    let cfg = config(&mock, &state.path().join("acme"), &key, dns);
    let lookout = start(&cfg).await.unwrap();
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert_eq!(
        mock.stats().issued,
        0,
        "nothing is ordered when the change cannot be recorded"
    );
    let tcp = TcpStream::connect(lookout.addrs.https.unwrap()).await.unwrap();
    let mut store = rustls::RootCertStore::empty();
    store
        .add(CertificateDer::from_pem_slice(mock.ca_pem().as_bytes()).unwrap())
        .unwrap();
    let c = rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(store)
        .with_no_client_auth();
    let name = ServerName::try_from(format!("t.{DOMAIN}")).unwrap();
    assert!(
        tokio_rustls::TlsConnector::from(Arc::new(c))
            .connect(name, tcp)
            .await
            .is_err()
    );
}
