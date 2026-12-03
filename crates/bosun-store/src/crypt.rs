//! Encrypted projects (WP-29): key derivation, key wrapping and the record format.
//!
//! A project's captured bodies, header blocks and WebSocket payloads can be sealed with a per-project key. The
//! key is random, and is stored only wrapped: an Argon2id key derived from the passphrase seals it with
//! XChaCha20-Poly1305. Nothing about the install (the data key, the OS keychain) is involved, so the project
//! file is self-contained: copy it anywhere, and it opens with the passphrase and not without it.
//!
//! Records are `BPE1 || nonce(24) || ciphertext+tag`, with the record's purpose and identity as associated
//! data, so a record cannot be moved to another place in the file and still open.

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use hmac::{Hmac, Mac};
use rand::Rng;
use sha2::Sha256;

use crate::StoreError;

const MAGIC: &[u8; 4] = b"BPE1";
const NONCE_LEN: usize = 24;
const TAG_LEN: usize = 16;
/// The smallest sealed record: header, nonce and tag.
pub const OVERHEAD: usize = MAGIC.len() + NONCE_LEN + TAG_LEN;
/// Bytes of salt for the passphrase key.
pub const SALT_LEN: usize = 16;
/// The shortest passphrase the API accepts.
pub const MIN_PASSPHRASE: usize = 12;

/// Argon2id cost. Stored beside the wrapped key (and bound into its associated data), so the cost can be raised
/// later without breaking older projects.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Kdf {
    /// Memory in KiB.
    pub m_kib: u32,
    pub t: u32,
    pub p: u32,
}

impl Default for Kdf {
    /// 64 MiB, 3 passes, one lane: above the OWASP minimum, a fraction of a second on a laptop.
    fn default() -> Self {
        Self {
            m_kib: 64 * 1024,
            t: 3,
            p: 1,
        }
    }
}

impl Kdf {
    /// A cheap setting for tests only. Never used by the API.
    pub fn for_tests() -> Self {
        Self {
            m_kib: 64,
            t: 1,
            p: 1,
        }
    }

    /// A project file can come from someone else: refuse costs that would hang or exhaust the machine.
    pub fn check(&self) -> Result<(), StoreError> {
        if (8..=512 * 1024).contains(&self.m_kib) && (1..=12).contains(&self.t) && (1..=8).contains(&self.p) {
            Ok(())
        } else {
            Err(StoreError::Untrusted(
                "the project's key derivation settings are out of range".into(),
            ))
        }
    }

    fn derive(&self, passphrase: &str, salt: &[u8]) -> Result<[u8; 32], StoreError> {
        self.check()?;
        let params = Params::new(self.m_kib, self.t, self.p, Some(32))
            .map_err(|e| StoreError::Conflict(format!("bad key derivation settings: {e}")))?;
        // The buffer is filled by the KDF below; it starts as random bytes only so no zero literal stands in for a key.
        let mut out: [u8; 32] = rand::random();
        Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
            .hash_password_into(passphrase.as_bytes(), salt, &mut out)
            .map_err(|e| StoreError::Conflict(format!("key derivation failed: {e}")))?;
        Ok(out)
    }
}

/// The per-project key: one half seals records, the other keys the content hashes that name bodies (so the hash
/// of a known file cannot be used to find it in a project).
pub struct ProjectKey {
    enc: [u8; 32],
    mac: [u8; 32],
}

impl std::fmt::Debug for ProjectKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ProjectKey(<redacted>)")
    }
}

impl Drop for ProjectKey {
    fn drop(&mut self) {
        self.enc
            .iter_mut()
            .chain(self.mac.iter_mut())
            .for_each(|b| *b = 0);
        std::hint::black_box((&self.enc, &self.mac));
    }
}

/// The wrapped key as it sits in the project file.
#[derive(Debug, Clone)]
pub struct Wrapped {
    pub salt: Vec<u8>,
    pub kdf: Kdf,
    pub wrapped: Vec<u8>,
}

fn wrap_aad(salt: &[u8], kdf: &Kdf) -> Vec<u8> {
    let mut a = b"bosun-project-key-v1".to_vec();
    a.extend_from_slice(&kdf.m_kib.to_be_bytes());
    a.extend_from_slice(&kdf.t.to_be_bytes());
    a.extend_from_slice(&kdf.p.to_be_bytes());
    a.extend_from_slice(salt);
    a
}

fn seal_with(key: &[u8; 32], aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, StoreError> {
    let cipher = XChaCha20Poly1305::new(&(*key).into());
    let mut nonce = [0u8; NONCE_LEN];
    rand::rng().fill_bytes(&mut nonce);
    let ct = cipher
        .encrypt(&XNonce::from(nonce), Payload { msg: plaintext, aad })
        .map_err(|_| StoreError::Conflict("sealing failed".into()))?;
    let mut out = Vec::with_capacity(MAGIC.len() + NONCE_LEN + ct.len());
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);
    Ok(out)
}

fn open_with(key: &[u8; 32], aad: &[u8], sealed: &[u8]) -> Option<Vec<u8>> {
    if sealed.len() < OVERHEAD || &sealed[..MAGIC.len()] != MAGIC {
        return None;
    }
    let (nonce, ct) = sealed[MAGIC.len()..].split_at(NONCE_LEN);
    let nonce = XNonce::try_from(nonce).ok()?;
    XChaCha20Poly1305::new(&(*key).into())
        .decrypt(&nonce, Payload { msg: ct, aad })
        .ok()
}

impl ProjectKey {
    /// A fresh random key.
    pub fn generate() -> Self {
        Self {
            enc: rand::random(),
            mac: rand::random(),
        }
    }

    /// Wrap the key under a key made from `passphrase` (a fresh salt every time).
    pub fn wrap(&self, passphrase: &str, kdf: Kdf) -> Result<Wrapped, StoreError> {
        let salt: [u8; SALT_LEN] = rand::random();
        let salt = salt.to_vec();
        let mut kek = kdf.derive(passphrase, &salt)?;
        let mut material = [self.enc, self.mac].concat();
        let sealed = seal_with(&kek, &wrap_aad(&salt, &kdf), &material);
        kek.iter_mut().for_each(|b| *b = 0);
        material.iter_mut().for_each(|b| *b = 0);
        Ok(Wrapped {
            salt,
            kdf,
            wrapped: sealed?,
        })
    }

    /// Unwrap with a passphrase. `None` for a wrong passphrase or a wrapped key that was altered (the two cannot
    /// be told apart, by design).
    pub fn unwrap(w: &Wrapped, passphrase: &str) -> Result<Option<Self>, StoreError> {
        let mut kek = w.kdf.derive(passphrase, &w.salt)?;
        let opened = open_with(&kek, &wrap_aad(&w.salt, &w.kdf), &w.wrapped);
        kek.iter_mut().for_each(|b| *b = 0);
        let Some(mut m) = opened else {
            return Ok(None);
        };
        let key = (m.len() == 64).then(|| {
            let mut enc = [0u8; 32];
            let mut mac = [0u8; 32];
            enc.copy_from_slice(&m[..32]);
            mac.copy_from_slice(&m[32..]);
            Self { enc, mac }
        });
        m.iter_mut().for_each(|b| *b = 0);
        Ok(key)
    }

    /// Seal a record. `aad` says what and where it is (see the callers), so it opens only there.
    pub fn seal(&self, aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, StoreError> {
        seal_with(&self.enc, aad, plaintext)
    }

    /// Open a record. A wrong key, a changed byte and a record moved elsewhere all fail the same way.
    pub fn open(&self, aad: &[u8], sealed: &[u8]) -> Result<Vec<u8>, StoreError> {
        open_with(&self.enc, aad, sealed).ok_or_else(|| {
            StoreError::Untrusted("an encrypted record failed to open (damaged or altered)".into())
        })
    }

    /// The keyed hash that names a body.
    pub fn name(&self, plaintext: &[u8]) -> Vec<u8> {
        let mut m = <Hmac<Sha256> as hmac::KeyInit>::new_from_slice(&self.mac)
            .unwrap_or_else(|_| unreachable!("HMAC takes keys of any length"));
        m.update(plaintext);
        m.finalize().into_bytes().to_vec()
    }
}

/// Associated data for a body (the blob's name is its keyed hash, so a body cannot be swapped for another).
pub fn aad_blob(hash: &[u8]) -> Vec<u8> {
    [b"blob:".as_slice(), hash].concat()
}

/// Associated data for a header block: which flow and which of its four messages.
pub fn aad_head(flow: i64, slot: u8) -> Vec<u8> {
    format!("head:{flow}:{slot}").into_bytes()
}

/// Associated data for a WebSocket payload.
pub fn aad_ws(flow: i64, time_ms: i64, opcode: u8, dir: i64) -> Vec<u8> {
    format!("ws:{flow}:{time_ms}:{opcode}:{dir}").into_bytes()
}
