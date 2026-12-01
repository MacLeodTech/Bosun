//! Planted JWT key-handling bugs (WP-55), each with a safe twin:
//!
//! - `GET /.well-known/jwks.json` publishes an RSA key (the same one for every endpoint below).
//! - `GET /api/jwt-rs` accepts the one RS256 token in [`RS256_TOKEN`], and also an HS256 token whose HMAC key is the
//!   public key's PEM text (algorithm confusion); `/api/jwt-rs-safe` takes the RS256 token only.
//! - `GET /api/jwt-jwk` accepts an HS256 token signed with the key embedded in its own `jwk` header (an `oct` key),
//!   besides the ones signed with [`STRONG_SECRET`]; `/api/jwt-jwk-safe` ignores the `jwk` header.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use hmac::{Hmac, KeyInit, Mac};
use serde_json::{Value, json};
use sha2::Sha256;

use super::extra::STRONG_SECRET;
use super::{Reply, Rq};

/// The modulus of the published key (Base64url); the exponent is `AQAB`.
pub const RSA_N: &str = "vz0sR3NMYYvhuK_5Njo7L6GfJmBtQCo7ceaSXgBTO1pYTK2O_9hVeJAB3w4-NRy-NgtDPvx16bTX1CdD3Qfpmy1BxigKnkaHZLKmacz8ZgC97-TXFjlhZS8z0jmdg5qLZZzVSSt7j_Dl00gi41v4xkFBbtgmf-KEfPOceMUeyDAVl9M3h8rJM-5bQQZP17KwLUk9JEOcDghkg3NgpTlCCoAD1Ulif3LO6C25w_HsdY2PVazC9qh7HW4CB8upnZjxTqCL0ExDbcefss1tGstnQdEf0xve53XU2WHTmTEHBa2Mb160-EYiuwnd8Pkc6YPt28nPrGBUMT-MJB6TqV2NqQ";

/// The published key as an X.509 `SubjectPublicKeyInfo` PEM, as OpenSSL writes it (what the vulnerable server
/// uses as an HMAC key).
pub const RSA_PUBLIC_PEM: &str = "-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAvz0sR3NMYYvhuK/5Njo7
L6GfJmBtQCo7ceaSXgBTO1pYTK2O/9hVeJAB3w4+NRy+NgtDPvx16bTX1CdD3Qfp
my1BxigKnkaHZLKmacz8ZgC97+TXFjlhZS8z0jmdg5qLZZzVSSt7j/Dl00gi41v4
xkFBbtgmf+KEfPOceMUeyDAVl9M3h8rJM+5bQQZP17KwLUk9JEOcDghkg3NgpTlC
CoAD1Ulif3LO6C25w/HsdY2PVazC9qh7HW4CB8upnZjxTqCL0ExDbcefss1tGstn
QdEf0xve53XU2WHTmTEHBa2Mb160+EYiuwnd8Pkc6YPt28nPrGBUMT+MJB6TqV2N
qQIDAQAB
-----END PUBLIC KEY-----
";

/// A token the key's owner signed (RS256, `kid` `k1`, claims `{"sub":"alice"}`). The testbed has no RSA verifier,
/// so it accepts exactly this one.
pub const RS256_TOKEN: &str = "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCIsImtpZCI6ImsxIn0.eyJzdWIiOiJhbGljZSJ9.hxetnqYrUobNdhmVdXsCULmwJLEwwvCsZjG2iN0HcuS0dXEbVEOxeQJAow68OTbbHsCbRkwXAO3WyDMJWhU0xJq_0lfNIBU92x1UN0F6SosMqmO5KzjGVwazdgnxcstKzPMWyF8CkZeAK5wI-b2rteB5TDS_wQDg0sAB0wQ_ACpooA-ggZTOVb40D1ZNwAAaBwklskRTIliGkvHKoDMf1Kv31zEDMYOYx6dXIzIu7ZKhn_5mQIMKp-0S5BkTS2xgjOt2DJibnHT4RUDUv2DD4MmAUt0iyk5-zWqQV1oqFlqcE_I-2xnamOB9pTV5eTbCSSJaBM9GplNvkFz28v_oOQ";

fn hmac(key: &[u8], input: &str) -> Vec<u8> {
    // HMAC takes a key of any length.
    let mut m = <Hmac<Sha256> as KeyInit>::new_from_slice(key).expect("any key length");
    m.update(input.as_bytes());
    m.finalize().into_bytes().to_vec()
}

fn reply(ok: bool) -> Reply {
    if ok {
        Reply::new(200, "application/json", json!({"user": "alice"}).to_string())
    } else {
        Reply::new(
            401,
            "application/json",
            json!({"error": "invalid token"}).to_string(),
        )
    }
}

pub fn jwks() -> Reply {
    Reply::new(
        200,
        "application/json",
        json!({"keys": [{"kty": "RSA", "use": "sig", "alg": "RS256", "kid": "k1", "n": RSA_N, "e": "AQAB"}]})
            .to_string(),
    )
}

fn parts(rq: &Rq<'_>) -> Option<(String, String, String, Value)> {
    let tok = rq.header("authorization").strip_prefix("Bearer ")?;
    let p: Vec<&str> = tok.split('.').collect();
    let [h, pl, s] = p[..] else { return None };
    let head = serde_json::from_slice::<Value>(&B64.decode(h).ok()?).ok()?;
    Some((h.into(), pl.into(), s.into(), head))
}

/// `confused`: also verify HS256 with the public key's PEM (the bug).
pub fn rs(rq: &Rq<'_>, confused: bool) -> Reply {
    if rq.header("authorization").strip_prefix("Bearer ") == Some(RS256_TOKEN) {
        return reply(true);
    }
    let Some((h, p, s, head)) = parts(rq) else {
        return reply(false);
    };
    let ok = confused
        && head["alg"] == "HS256"
        && B64
            .decode(s)
            .is_ok_and(|sig| sig == hmac(RSA_PUBLIC_PEM.as_bytes(), &format!("{h}.{p}")));
    reply(ok)
}

/// The `jku` and `x5u` URLs in the bearer token's header (what a server that fetches them would fetch).
pub fn key_urls(rq: &Rq<'_>) -> Vec<String> {
    let Some((_, _, _, head)) = parts(rq) else {
        return Vec::new();
    };
    ["jku", "x5u"]
        .iter()
        .filter_map(|k| head[*k].as_str().map(str::to_string))
        .collect()
}

/// Always refuses the token; `fetching`: first fetches the key set the header names (the bug).
pub fn jku(rq: &Rq<'_>, fetching: bool, to: Option<std::net::SocketAddr>) -> Reply {
    if let (true, Some(to)) = (fetching, to) {
        for url in key_urls(rq) {
            tokio::spawn(super::oast::fetch(url, to));
        }
    }
    reply(false)
}

/// `trusting`: take the key from the token's own `jwk` header when there is one (the bug).
pub fn jwk(rq: &Rq<'_>, trusting: bool) -> Reply {
    let Some((h, p, s, head)) = parts(rq) else {
        return reply(false);
    };
    if head["alg"] != "HS256" {
        return reply(false);
    }
    let embedded = head["jwk"]["k"].as_str().and_then(|k| B64.decode(k).ok());
    let key = match (trusting, embedded) {
        (true, Some(k)) => k,
        _ => STRONG_SECRET.as_bytes().to_vec(),
    };
    reply(
        B64.decode(s)
            .is_ok_and(|sig| sig == hmac(&key, &format!("{h}.{p}"))),
    )
}
