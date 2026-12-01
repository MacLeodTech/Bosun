//! `bosun advisory keygen|sign`: make the Ed25519 key pair and the detached signature for an advisory feed (WP-82).
//! The engine only verifies; whoever publishes feeds signs them with this (or any Ed25519 tool). Nothing here needs a
//! project or a running engine.

use std::io::Write;
use std::path::Path;

use anyhow::{Context, Result, bail};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair};

/// Make a key pair. The private key (PKCS#8) is written to `out` (never over a file that exists, readable by the
/// owner only); the public key is returned, base64, ready for `PUT /advisories/trust`.
pub fn keygen(out: &Path) -> Result<String> {
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new())
        .map_err(|_| anyhow::anyhow!("no random numbers"))?;
    let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).map_err(|e| anyhow::anyhow!("{e}"))?;
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts
        .open(out)
        .with_context(|| format!("cannot create {} (it must not exist)", out.display()))?;
    f.write_all(STANDARD.encode(pkcs8.as_ref()).as_bytes())?;
    Ok(STANDARD.encode(kp.public_key().as_ref()))
}

/// Sign the feed file's exact bytes. The feed is checked first, so a feed the engine would refuse is not signed.
pub fn sign(key: &Path, feed: &Path) -> Result<String> {
    let raw = std::fs::read_to_string(key).with_context(|| format!("cannot read {}", key.display()))?;
    let pkcs8 = STANDARD
        .decode(raw.trim())
        .context("the key file is not a key made by `bosun advisory keygen`")?;
    let kp = Ed25519KeyPair::from_pkcs8(&pkcs8)
        .map_err(|_| anyhow::anyhow!("the key file is not an Ed25519 key"))?;
    let bytes = std::fs::read(feed).with_context(|| format!("cannot read {}", feed.display()))?;
    if bytes.len() > bosun_checks::advisory::MAX_FEED_BYTES {
        bail!("the feed is too large");
    }
    let parsed: bosun_checks::advisory::Feed =
        serde_json::from_slice(&bytes).context("the feed is not valid JSON of the feed format")?;
    parsed.check().map_err(|e| anyhow::anyhow!("{e}"))?;
    Ok(STANDARD.encode(kp.sign(&bytes).as_ref()))
}

/// The public key (base64) of a key file, for `PUT /advisories/trust` and for `verify`.
pub fn pubkey(key: &Path) -> Result<String> {
    let raw = std::fs::read_to_string(key).with_context(|| format!("cannot read {}", key.display()))?;
    let pkcs8 = STANDARD
        .decode(raw.trim())
        .context("the key file is not a key made by `bosun advisory keygen`")?;
    let kp = Ed25519KeyPair::from_pkcs8(&pkcs8)
        .map_err(|_| anyhow::anyhow!("the key file is not an Ed25519 key"))?;
    Ok(STANDARD.encode(kp.public_key().as_ref()))
}

/// Check a feed against its detached signature file under `public_key`, as the engine would when loading it.
/// Returns a line saying what was verified.
pub fn verify(public_key: &str, feed: &Path, signature: &Path) -> Result<String> {
    let bytes = std::fs::read(feed).with_context(|| format!("cannot read {}", feed.display()))?;
    let sig =
        std::fs::read_to_string(signature).with_context(|| format!("cannot read {}", signature.display()))?;
    let (parsed, _) = bosun_checks::advisory::verify(&bytes, &sig, &[public_key.to_string()])
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    Ok(format!(
        "ok: sequence {}, generated {}, {} advisories",
        parsed.sequence,
        parsed.generated,
        parsed.advisories.len()
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_feed_signed_here_verifies_here_and_nowhere_else() {
        let dir = std::env::temp_dir().join(format!("bosun-advisory-cmd-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (key, other) = (dir.join("k"), dir.join("k2"));
        let public = keygen(&key).unwrap();
        let other_public = keygen(&other).unwrap();
        assert_eq!(pubkey(&key).unwrap(), public);
        let feed = dir.join("feed.json");
        let body = |schema: u32, seq: u32| {
            format!(r#"{{"schema":{schema},"sequence":{seq},"generated":"2026-11-30","advisories":[]}}"#)
        };
        std::fs::write(&feed, body(1, 7)).unwrap();
        let sig = dir.join("feed.sig");
        std::fs::write(&sig, sign(&key, &feed).unwrap()).unwrap();
        assert_eq!(
            verify(&public, &feed, &sig).unwrap(),
            "ok: sequence 7, generated 2026-11-30, 0 advisories"
        );
        assert!(verify(&other_public, &feed, &sig).is_err());
        std::fs::write(&feed, body(1, 8)).unwrap();
        assert!(verify(&public, &feed, &sig).is_err());
        // A feed the engine would refuse is not signed.
        std::fs::write(&feed, body(2, 9)).unwrap();
        assert!(sign(&key, &feed).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
