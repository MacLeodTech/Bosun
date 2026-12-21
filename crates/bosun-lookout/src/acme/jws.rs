//! The ACME account key (ECDSA P-256) and the JWS requests it signs (RFC 8555 section 6.2, RFC 7515, RFC 7638).

use anyhow::{Context, Result, anyhow};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ring::rand::SystemRandom;
use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair as _};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

pub fn b64(data: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(data)
}

/// The account key. Never printed: `Debug` shows nothing of it, and the PEM leaves only through [`Self::to_pem`],
/// which only the state directory code calls.
pub struct AccountKey {
    pair: EcdsaKeyPair,
    pem: String,
}

impl std::fmt::Debug for AccountKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AccountKey(..)")
    }
}

impl AccountKey {
    pub fn generate() -> Result<Self> {
        let kp = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
            .map_err(|e| anyhow!("generating the account key: {e}"))?;
        Self::from_pem(&kp.serialize_pem())
    }

    pub fn from_pem(pem: &str) -> Result<Self> {
        let kp = rcgen::KeyPair::from_pem(pem).map_err(|e| anyhow!("parsing the account key: {e}"))?;
        let pair = EcdsaKeyPair::from_pkcs8(
            &ECDSA_P256_SHA256_FIXED_SIGNING,
            &kp.serialize_der(),
            &SystemRandom::new(),
        )
        .map_err(|_| anyhow!("the account key is not an ECDSA P-256 key"))?;
        Ok(Self {
            pair,
            pem: kp.serialize_pem(),
        })
    }

    pub fn to_pem(&self) -> &str {
        &self.pem
    }

    fn xy(&self) -> (String, String) {
        // 0x04 || X || Y, 32 bytes each.
        let p = self.pair.public_key().as_ref();
        (b64(&p[1..33]), b64(&p[33..65]))
    }

    /// The JWK of the public key, members in lexicographic order (also what the thumbprint hashes).
    fn jwk_text(&self) -> String {
        let (x, y) = self.xy();
        format!(r#"{{"crv":"P-256","kty":"EC","x":"{x}","y":"{y}"}}"#)
    }

    pub fn jwk(&self) -> Value {
        serde_json::from_str(&self.jwk_text()).unwrap_or(Value::Null)
    }

    /// RFC 7638 thumbprint, base64url.
    pub fn thumbprint(&self) -> String {
        b64(&Sha256::digest(self.jwk_text().as_bytes()))
    }

    /// The DNS-01 TXT value for a challenge token (RFC 8555 section 8.4).
    pub fn dns01_value(&self, token: &str) -> String {
        b64(&Sha256::digest(
            format!("{token}.{}", self.thumbprint()).as_bytes(),
        ))
    }

    fn sign(&self, msg: &[u8]) -> Result<Vec<u8>> {
        let sig = self
            .pair
            .sign(&SystemRandom::new(), msg)
            .map_err(|_| anyhow!("signing failed"))?;
        Ok(sig.as_ref().to_vec())
    }

    /// A flattened JWS body. `payload` is `None` for POST-as-GET. `kid` is the account URL; without it the JWK is
    /// sent (only `newAccount` does that).
    pub fn jws(&self, url: &str, nonce: &str, kid: Option<&str>, payload: Option<&Value>) -> Result<Vec<u8>> {
        let mut protected = json!({"alg": "ES256", "nonce": nonce, "url": url});
        match kid {
            Some(k) => protected["kid"] = Value::String(k.to_owned()),
            None => protected["jwk"] = self.jwk(),
        }
        let protected = b64(protected.to_string().as_bytes());
        let payload = match payload {
            Some(p) => b64(p.to_string().as_bytes()),
            None => String::new(),
        };
        let sig = self.sign(format!("{protected}.{payload}").as_bytes())?;
        serde_json::to_vec(&json!({"protected": protected, "payload": payload, "signature": b64(&sig)}))
            .context("encoding the request")
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use ring::signature::{ECDSA_P256_SHA256_FIXED, UnparsedPublicKey};

    use super::*;

    fn decode(s: &str) -> Vec<u8> {
        URL_SAFE_NO_PAD.decode(s).unwrap()
    }

    #[test]
    fn a_request_verifies_under_the_published_key() {
        let k = AccountKey::generate().unwrap();
        let body = k
            .jws(
                "https://ca.test/new-order",
                "nonce1",
                Some("https://ca.test/acct/1"),
                Some(&json!({"a": 1})),
            )
            .unwrap();
        let v: Value = serde_json::from_slice(&body).unwrap();
        let (p, pl, sig) = (
            v["protected"].as_str().unwrap(),
            v["payload"].as_str().unwrap(),
            v["signature"].as_str().unwrap(),
        );
        let header: Value = serde_json::from_slice(&decode(p)).unwrap();
        assert_eq!(header["alg"], "ES256");
        assert_eq!(header["nonce"], "nonce1");
        assert_eq!(header["url"], "https://ca.test/new-order");
        assert_eq!(header["kid"], "https://ca.test/acct/1");
        assert!(header.get("jwk").is_none(), "kid and jwk are exclusive");
        assert_eq!(decode(pl), br#"{"a":1}"#);
        let jwk = k.jwk();
        let mut point = vec![4];
        point.extend(decode(jwk["x"].as_str().unwrap()));
        point.extend(decode(jwk["y"].as_str().unwrap()));
        UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, point)
            .verify(format!("{p}.{pl}").as_bytes(), &decode(sig))
            .unwrap();
    }

    #[test]
    fn new_account_requests_carry_the_jwk_and_post_as_get_has_an_empty_payload() {
        let k = AccountKey::generate().unwrap();
        let v: Value = serde_json::from_slice(&k.jws("https://ca.test/x", "n", None, None).unwrap()).unwrap();
        assert_eq!(v["payload"], "");
        let header: Value = serde_json::from_slice(&decode(v["protected"].as_str().unwrap())).unwrap();
        assert_eq!(header["jwk"], k.jwk());
        assert!(header.get("kid").is_none());
    }

    #[test]
    fn the_key_survives_its_pem_and_the_thumbprint_is_stable() {
        let k = AccountKey::generate().unwrap();
        let again = AccountKey::from_pem(k.to_pem()).unwrap();
        assert_eq!(k.thumbprint(), again.thumbprint());
        assert_eq!(k.dns01_value("tok"), again.dns01_value("tok"));
        assert_eq!(k.dns01_value("tok").len(), 43);
        assert_ne!(k.dns01_value("tok"), k.dns01_value("tok2"));
        assert!(AccountKey::from_pem("not a key").is_err());
    }

    #[test]
    fn debug_never_shows_the_key() {
        let k = AccountKey::generate().unwrap();
        let shown = format!("{k:?}");
        assert!(!shown.contains("PRIVATE") && !shown.contains(&k.thumbprint()));
        let body = String::from_utf8(k.jws("https://ca.test/x", "n", None, None).unwrap()).unwrap();
        assert!(!body.contains("PRIVATE"));
    }
}
