//! Session tokens and client keys.

use rand::Rng;
use sha2::{Digest, Sha256};

/// Length of a session token: 24 base32 characters = 120 random bits. It is one DNS label (at most 63).
pub const TOKEN_LEN: usize = 24;

const ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";

/// A fresh unguessable token (lowercase, DNS-safe).
pub fn new_token() -> String {
    let mut b = [0u8; 15];
    rand::rng().fill_bytes(&mut b);
    let mut out = String::with_capacity(TOKEN_LEN);
    let (mut acc, mut bits) = (0u32, 0u32);
    for byte in b {
        acc = (acc << 8) | u32::from(byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(char::from(ALPHABET[((acc >> bits) & 31) as usize]));
        }
        acc &= (1 << bits) - 1;
    }
    out
}

/// True for a string shaped like a token (it still has to be registered to count).
pub fn looks_like_token(s: &str) -> bool {
    s.len() == TOKEN_LEN && s.bytes().all(|c| ALPHABET.contains(&c))
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut s, b| {
            let _ = write!(s, "{b:02x}");
            s
        })
}

/// A fresh client key: 256 random bits, hex.
pub fn new_client_key() -> String {
    let mut b = [0u8; 32];
    rand::rng().fill_bytes(&mut b);
    hex(&b)
}

/// The SHA-256 of a client key, hex. Only this is stored in the configuration.
pub fn hash_key(key: &str) -> String {
    hex(&Sha256::digest(key.as_bytes()))
}

/// The raw SHA-256 of a client key.
pub fn key_digest(key: &str) -> [u8; 32] {
    Sha256::digest(key.as_bytes()).into()
}

/// Parse a 64-character hex digest.
pub fn parse_digest(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64 || !s.is_ascii() {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokens_are_dns_labels_and_distinct() {
        let a = new_token();
        let b = new_token();
        assert_eq!(a.len(), TOKEN_LEN);
        assert!(looks_like_token(&a));
        assert_ne!(a, b);
    }

    #[test]
    fn key_hash_round_trips() {
        let k = new_client_key();
        assert_eq!(k.len(), 64);
        assert_eq!(parse_digest(&hash_key(&k)), Some(key_digest(&k)));
        assert_eq!(parse_digest("zz"), None);
        assert_eq!(parse_digest(&"é".repeat(32)), None);
    }
}
