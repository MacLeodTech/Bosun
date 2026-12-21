//! Certificates for Lookout's HTTPS listener from an ACME CA (WP-58), with an in-house client.
//!
//! Callback names are `<token>.<domain>`, so the certificate is the wildcard `*.<domain>` and the only challenge
//! that can prove it is DNS-01. Lookout is already the zone's authoritative server, so it publishes the validation
//! value itself, at `_acme-challenge.<domain>`, for the few seconds an order needs (see [`crate::dns`]).
//!
//! The pieces: [`jws`] (the account key and signed requests), [`http`] (the HTTPS client), [`client`] (RFC 8555),
//! [`audit`] (the trail of changes), and here the [`Manager`], which keeps the state directory, issues and renews,
//! and hands each new certificate to the TLS listener without a restart.
//!
//! State directory (created `0700`; every file `0600`, written atomically): `account.key` (the ACME account key),
//! `cert.key` and `cert.pem` (the current certificate and its key) and `audit.log`. Keys are never logged, never
//! printed by `Debug`, and never put in an audit entry.

pub mod audit;
pub mod client;
pub mod http;
pub mod jws;

use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, anyhow, bail};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use serde_json::json;
use x509_parser::prelude::{FromDer, GeneralName, X509Certificate};

use self::audit::{Audit, clean};
use self::client::Client;
use self::http::HttpClient;
use self::jws::AccountKey;
use crate::config::{AcmeCfg, Config};
use crate::dns::ChallengeSlot;

/// An issuance that takes longer than this is abandoned (and retried after a back-off).
const ISSUE_DEADLINE: Duration = Duration::from_secs(300);
/// Longest back-off after a failure.
const MAX_BACKOFF: Duration = Duration::from_secs(6 * 3600);
/// The renewal check wakes at least this often, so a changed clock or a long sleep cannot skip a renewal.
const MAX_SLEEP: Duration = Duration::from_secs(12 * 3600);

fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

struct Current {
    key: Arc<CertifiedKey>,
    not_after: i64,
}

/// The certificate the HTTPS listener serves. Replaced in place when a new one is issued.
#[derive(Default)]
pub struct CertStore {
    current: RwLock<Option<Current>>,
}

impl std::fmt::Debug for CertStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CertStore")
            .field("loaded", &self.not_after().is_some())
            .finish()
    }
}

impl CertStore {
    /// Expiry (Unix seconds) of the certificate being served.
    pub fn not_after(&self) -> Option<i64> {
        self.current.read().ok()?.as_ref().map(|c| c.not_after)
    }

    fn set(&self, key: Arc<CertifiedKey>, not_after: i64) {
        if let Ok(mut g) = self.current.write() {
            *g = Some(Current { key, not_after });
        }
    }
}

impl ResolvesServerCert for CertStore {
    fn resolve(&self, _hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        self.current.read().ok()?.as_ref().map(|c| c.key.clone())
    }
}

/// What was learned from a certificate chain that passed every check.
struct Checked {
    key: Arc<CertifiedKey>,
    not_after: i64,
    serial: String,
}

/// A chain and key are usable only if the chain parses, covers `*.<domain>`, has not expired and matches the key.
fn check_chain(chain_pem: &str, key_pem: &str, domain: &str) -> Result<Checked> {
    let chain = CertificateDer::pem_slice_iter(chain_pem.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| anyhow!("parsing the certificate chain: {e}"))?;
    let leaf = chain.first().ok_or_else(|| anyhow!("the chain is empty"))?;
    let (_, cert) = X509Certificate::from_der(leaf).map_err(|e| anyhow!("parsing the certificate: {e}"))?;
    let wildcard = format!("*.{domain}");
    let covers = cert.subject_alternative_name().ok().flatten().is_some_and(|san| {
        san.value
            .general_names
            .iter()
            .any(|n| matches!(n, GeneralName::DNSName(d) if d.eq_ignore_ascii_case(&wildcard)))
    });
    if !covers {
        bail!("the certificate does not name {wildcard}");
    }
    let not_after = cert.validity().not_after.timestamp();
    if not_after <= now_secs() {
        bail!("the certificate has already expired");
    }
    let serial = cert.raw_serial_as_string();
    let key = PrivateKeyDer::from_pem_slice(key_pem.as_bytes())
        .map_err(|_| anyhow!("parsing the certificate key"))?;
    let signing = rustls::crypto::ring::sign::any_supported_type(&key)
        .map_err(|_| anyhow!("the certificate key is not usable"))?;
    let certified = CertifiedKey::new(chain.clone(), signing);
    certified
        .keys_match()
        .map_err(|_| anyhow!("the certificate does not match its key"))?;
    Ok(Checked {
        key: Arc::new(certified),
        not_after,
        serial,
    })
}

/// Writes `data` to `path` atomically, readable by the owner only.
fn write_private(path: &Path, data: &[u8]) -> Result<()> {
    use std::io::Write;
    let tmp = path.with_extension("tmp");
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts
        .open(&tmp)
        .with_context(|| format!("writing {}", tmp.display()))?;
    f.write_all(data)?;
    f.sync_all()?;
    drop(f);
    std::fs::rename(&tmp, path).with_context(|| format!("replacing {}", path.display()))
}

fn make_state_dir(dir: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
            .with_context(|| format!("creating {}", dir.display()))?;
        // An existing directory may be looser than we want.
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
            .with_context(|| format!("restricting {}", dir.display()))?;
    }
    #[cfg(not(unix))]
    std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    Ok(())
}

/// Issues and renews the certificate. One task runs [`Manager::run`]; nothing else changes the state directory.
pub struct Manager {
    cfg: AcmeCfg,
    domain: String,
    slot: ChallengeSlot,
    store: Arc<CertStore>,
    audit: Audit,
    http: HttpClient,
    state: PathBuf,
}

impl Manager {
    /// Opens the state directory and loads the certificate in it, if it is still good. Does not touch the network.
    pub fn new(cfg: &Config, slot: ChallengeSlot) -> Result<Self> {
        let acme = cfg
            .acme
            .clone()
            .ok_or_else(|| anyhow!("ACME is not configured"))?;
        make_state_dir(&acme.state_dir)?;
        let roots = match &acme.ca_pem {
            Some(p) => CertificateDer::pem_file_iter(p)
                .with_context(|| format!("reading {}", p.display()))?
                .collect::<Result<Vec<_>, _>>()
                .with_context(|| format!("parsing {}", p.display()))?,
            None => Vec::new(),
        };
        let m = Self {
            domain: cfg.domain.clone(),
            slot,
            store: Arc::new(CertStore::default()),
            audit: Audit::new(acme.state_dir.join("audit.log")),
            http: HttpClient::new(&roots)?,
            state: acme.state_dir.clone(),
            cfg: acme,
        };
        m.load_current();
        Ok(m)
    }

    /// The certificate source for the HTTPS listener.
    pub fn store(&self) -> Arc<CertStore> {
        self.store.clone()
    }

    fn path(&self, name: &str) -> PathBuf {
        self.state.join(name)
    }

    fn load_current(&self) {
        let (Ok(chain), Ok(key)) = (
            std::fs::read_to_string(self.path("cert.pem")),
            std::fs::read_to_string(self.path("cert.key")),
        ) else {
            return;
        };
        match check_chain(&chain, &key, &self.domain) {
            Ok(c) => {
                if self
                    .audit
                    .record(
                        "acme.certificate.loaded",
                        json!({"serial": c.serial, "not_after": c.not_after}),
                    )
                    .is_err()
                {
                    tracing::error!("the audit log cannot be written; not loading the stored certificate");
                    return;
                }
                self.store.set(c.key, c.not_after);
                tracing::info!(not_after = c.not_after, "loaded the stored certificate");
            }
            Err(e) => tracing::warn!(error = %clean(&format!("{e:#}")), "ignoring the stored certificate"),
        }
    }

    fn account_key(&self) -> Result<AccountKey> {
        let path = self.path("account.key");
        match std::fs::read_to_string(&path) {
            Ok(pem) => AccountKey::from_pem(&pem).with_context(|| format!("reading {}", path.display())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let key = AccountKey::generate()?;
                write_private(&path, key.to_pem().as_bytes())?;
                self.audit.record("acme.account.key_created", json!({}))?;
                Ok(key)
            }
            Err(e) => Err(e).with_context(|| format!("reading {}", path.display())),
        }
    }

    /// Obtains one certificate and starts serving it.
    pub async fn issue_now(&self) -> Result<()> {
        let key = self.account_key()?;
        let mut client = Client::connect(&self.http, &self.cfg.directory, &key)
            .await?
            .with_poll_wait(Duration::from_millis(self.cfg.poll_wait_ms));
        let reg = client.register(self.cfg.contact.as_deref()).await?;
        if reg.created {
            self.audit.record(
                "acme.account.registered",
                json!({"directory": self.cfg.directory, "contact_set": self.cfg.contact.is_some()}),
            )?;
        }
        let issued = client.issue(&self.domain, &self.slot).await?;
        let checked = check_chain(&issued.chain_pem, &issued.key_pem, &self.domain)
            .context("the CA's certificate is not usable")?;
        let renewal = self.store.not_after().is_some();
        // Persist, then record, then serve: a certificate is only ever live with its audit entry written.
        write_private(&self.path("cert.key"), issued.key_pem.as_bytes())?;
        write_private(&self.path("cert.pem"), issued.chain_pem.as_bytes())?;
        self.audit.record(
            "acme.certificate.issued",
            json!({
                "names": [format!("*.{}", self.domain)],
                "serial": checked.serial,
                "not_after": checked.not_after,
                "renewal": renewal,
                "directory": self.cfg.directory,
            }),
        )?;
        self.store.set(checked.key, checked.not_after);
        tracing::info!(
            not_after = checked.not_after,
            renewal,
            "installed a new certificate"
        );
        Ok(())
    }

    /// How long until the certificate needs renewing; `None` when it does now (or there is none).
    fn until_renewal(&self) -> Option<Duration> {
        let na = self.store.not_after()?;
        let renew_at = na.saturating_sub(i64::try_from(self.cfg.renew_before_secs).unwrap_or(i64::MAX));
        let left = renew_at - now_secs();
        u64::try_from(left)
            .ok()
            .filter(|s| *s > 0)
            .map(Duration::from_secs)
    }

    fn backoff(&self, failures: u32) -> Duration {
        let base = Duration::from_secs(self.cfg.retry_base_secs.max(1));
        base.saturating_mul(2u32.saturating_pow(failures.saturating_sub(1).min(16)))
            .min(MAX_BACKOFF)
    }

    /// Issues when there is no certificate or it is due, then waits; forever.
    pub async fn run(self: Arc<Self>) {
        let floor = Duration::from_secs(self.cfg.retry_base_secs.max(1));
        let mut failures = 0u32;
        let mut last_attempt: Option<Instant> = None;
        loop {
            if let Some(wait) = self.until_renewal() {
                tokio::time::sleep(wait.min(MAX_SLEEP)).await;
                continue;
            }
            // Never ask the CA more often than the floor, even if a certificate is "due" again at once.
            if let Some(t) = last_attempt {
                tokio::time::sleep_until((t + floor).into()).await;
            }
            last_attempt = Some(Instant::now());
            let outcome = match tokio::time::timeout(ISSUE_DEADLINE, self.issue_now()).await {
                Ok(r) => r,
                Err(_) => Err(anyhow!(
                    "issuance took longer than {} seconds",
                    ISSUE_DEADLINE.as_secs()
                )),
            };
            self.slot.clear();
            match outcome {
                Ok(()) => failures = 0,
                Err(e) => {
                    failures += 1;
                    let reason = clean(&format!("{e:#}"));
                    tracing::warn!(error = %reason, failures, "certificate issuance failed");
                    let _ = self.audit.record(
                        "acme.certificate.failed",
                        json!({"error": reason, "failures": failures}),
                    );
                    tokio::time::sleep(self.backoff(failures)).await;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    /// A self-signed certificate for `names` valid from an hour ago to `hours` from now, and its key.
    fn cert_for(names: &[&str], hours: i64) -> (String, String) {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut params =
            rcgen::CertificateParams::new(names.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>()).unwrap();
        let now = time::OffsetDateTime::now_utc();
        params.not_before = now - time::Duration::hours(2);
        params.not_after = now + time::Duration::hours(hours);
        let cert = params.self_signed(&key).unwrap();
        (cert.pem(), key.serialize_pem())
    }

    #[test]
    fn a_wildcard_certificate_for_the_zone_with_its_key_passes() {
        let (chain, key) = cert_for(&["*.oast.test"], 24);
        let c = check_chain(&chain, &key, "oast.test").unwrap();
        assert!(c.not_after > now_secs());
        assert!(!c.serial.is_empty());
    }

    #[test]
    fn wrong_names_expiry_and_keys_are_refused() {
        let (chain, key) = cert_for(&["*.oast.test"], 24);
        assert!(check_chain(&chain, &key, "other.test").is_err(), "wrong zone");
        let (apex, k2) = cert_for(&["oast.test"], 24);
        assert!(check_chain(&apex, &k2, "oast.test").is_err(), "no wildcard");
        let (old, k3) = cert_for(&["*.oast.test"], -1);
        assert!(check_chain(&old, &k3, "oast.test").is_err(), "expired");
        let (_, other_key) = cert_for(&["*.oast.test"], 24);
        assert!(
            check_chain(&chain, &other_key, "oast.test").is_err(),
            "key mismatch"
        );
        assert!(check_chain("", &key, "oast.test").is_err(), "empty chain");
        assert!(check_chain(&chain, "junk", "oast.test").is_err(), "junk key");
    }

    #[test]
    fn private_files_are_written_atomically_and_owner_only() {
        let d = tempfile::tempdir().unwrap();
        let state = d.path().join("state");
        make_state_dir(&state).unwrap();
        let f = state.join("secret");
        write_private(&f, b"one").unwrap();
        write_private(&f, b"two").unwrap();
        assert_eq!(std::fs::read(&f).unwrap(), b"two");
        assert!(!f.with_extension("tmp").exists());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&f).unwrap().permissions().mode() & 0o777, 0o600);
            assert_eq!(
                std::fs::metadata(&state).unwrap().permissions().mode() & 0o777,
                0o700
            );
        }
    }

    #[test]
    fn the_cert_store_reports_nothing_until_set_and_hides_its_content() {
        let s = CertStore::default();
        assert_eq!(s.not_after(), None);
        assert_eq!(format!("{s:?}"), "CertStore { loaded: false }");
    }
}
