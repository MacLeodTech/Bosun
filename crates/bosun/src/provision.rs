//! Downloading Chrome for Testing into the data directory (WP-21).
//!
//! Chrome for Testing's own JSON lists download URLs but no hashes, so the hashes are pinned here, for one
//! version at a time, and checked while the file streams in: a download that is the wrong size or hashes to
//! something else is deleted and nothing is unpacked. The download is a request Bosun makes for itself, not a
//! request to a target, so it does not go through the scope gate; it only ever goes to the pinned HTTPS URLs and
//! follows no redirect.
//!
//! The archive comes from the network, so unpacking is bounded: a cap on entries and on the unpacked size, and the
//! `zip` crate's extraction, which refuses names that leave the directory. The browser is unpacked into a new
//! directory beside the old one and swapped in, so a failed install leaves the previous browser in place.

use std::io::Write;
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

/// One pinned download.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Release {
    pub version: &'static str,
    pub platform: &'static str,
    pub url: &'static str,
    pub size: u64,
    pub sha256: &'static str,
}

macro_rules! cft {
    ($p:literal, $size:literal, $sha:literal) => {
        Release {
            version: "158.0.8127.88",
            platform: $p,
            url: concat!(
                "https://storage.googleapis.com/chrome-for-testing-public/158.0.8127.88/",
                $p,
                "/chrome-",
                $p,
                ".zip"
            ),
            size: $size,
            sha256: $sha,
        }
    };
}

/// Chrome for Testing 158.0.8127.88 (stable when pinned). Hashes were computed from the files at these URLs;
/// updating the pin means downloading the new files and recomputing them.
pub const RELEASES: &[Release] = &[
    cft!(
        "linux64",
        208_082_347,
        "59e3b43f8b3aaa292238fbdcfb36a93127debd53e212510dcdc2cc8812b4b57e"
    ),
    cft!(
        "mac-arm64",
        200_337_306,
        "6caf16b007aafaf6d4a4db252262be8ebbf0d91a2af005257e388996dbe463d6"
    ),
    cft!(
        "mac-x64",
        213_548_436,
        "4529a2bdbea10cf69f79b8b0ff43a5a23e8dc8b033da85cbe873afb81855579a"
    ),
    cft!(
        "win64",
        214_931_627,
        "fda73ca9ffc7f02c5c85165cb472152540a76a7cecd8ec11314ea781e4454109"
    ),
];

/// Chrome for Testing's name for this machine, if it publishes a build for it.
pub fn platform() -> Option<&'static str> {
    match (std::env::consts::OS, std::env::consts::ARCH) {
        ("linux", "x86_64") => Some("linux64"),
        ("macos", "aarch64") => Some("mac-arm64"),
        ("macos", "x86_64") => Some("mac-x64"),
        ("windows", "x86_64") => Some("win64"),
        _ => None,
    }
}

pub fn release_for(platform: &str) -> Option<&'static Release> {
    RELEASES.iter().find(|r| r.platform == platform)
}

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error(
        "no pinned Chrome for Testing build for this platform; install a Chromium-based browser or set browser.path"
    )]
    Unsupported,
    #[error("download: {0}")]
    Download(String),
    #[error("the download is {got} bytes but {want} were expected")]
    Size { got: u64, want: u64 },
    #[error("the download's SHA-256 is {got} but {want} was expected; nothing was installed")]
    Hash { got: String, want: String },
    #[error("archive: {0}")]
    Archive(String),
    #[error("{0}")]
    Io(#[from] std::io::Error),
}

/// Most entries and most unpacked bytes accepted from an archive (Chrome for Testing is about 2000 files and
/// 650 MB unpacked).
const MAX_ENTRIES: usize = 20_000;
const MAX_UNPACKED: u64 = 2 * 1024 * 1024 * 1024;

/// Fetch the pinned release into `<dir>.download`, hash it as it arrives, unpack it into `dir` and return the
/// version. `dir` is replaced only once the archive has passed every check.
pub async fn install(dir: &Path, rel: &Release) -> Result<String, Error> {
    install_from(dir, rel.url, rel.size, rel.sha256, rel.version).await
}

pub async fn install_from(
    dir: &Path,
    url: &str,
    size: u64,
    sha256: &str,
    version: &str,
) -> Result<String, Error> {
    let work = sibling(dir, "download");
    let _ = std::fs::remove_dir_all(&work);
    std::fs::create_dir_all(&work)?;
    let result = install_in(dir, &work, url, size, sha256, version).await;
    let _ = std::fs::remove_dir_all(&work);
    result
}

async fn install_in(
    dir: &Path,
    work: &Path,
    url: &str,
    size: u64,
    sha256: &str,
    version: &str,
) -> Result<String, Error> {
    let zip_path = work.join("browser.zip");
    download(url, size, sha256, &zip_path).await?;
    let fresh = sibling(dir, "new");
    let _ = std::fs::remove_dir_all(&fresh);
    let zp = zip_path.clone();
    let out = fresh.clone();
    let unpacked = tokio::task::spawn_blocking(move || unpack(&zp, &out))
        .await
        .map_err(|e| Error::Archive(e.to_string()))?;
    if let Err(e) = unpacked {
        let _ = std::fs::remove_dir_all(&fresh);
        return Err(e);
    }
    std::fs::write(fresh.join("VERSION"), format!("{version}\n"))?;
    let _ = std::fs::remove_dir_all(dir);
    std::fs::rename(&fresh, dir)?;
    Ok(version.to_string())
}

/// `dir` with `.<suffix>` appended to its name, in the same parent (so a rename stays on one file system).
fn sibling(dir: &Path, suffix: &str) -> PathBuf {
    let mut n = dir.file_name().unwrap_or_default().to_os_string();
    n.push(".");
    n.push(suffix);
    dir.with_file_name(n)
}

async fn download(url: &str, size: u64, sha256: &str, to: &Path) -> Result<(), Error> {
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .tls_built_in_root_certs(true)
        .connect_timeout(std::time::Duration::from_secs(20))
        .timeout(std::time::Duration::from_secs(30 * 60))
        .build()
        .map_err(|e| Error::Download(e.to_string()))?;
    let mut resp = client
        .get(url)
        .send()
        .await
        .map_err(|e| Error::Download(e.to_string()))?;
    if !resp.status().is_success() {
        return Err(Error::Download(format!("{url} answered {}", resp.status())));
    }
    let mut file = std::fs::File::create(to)?;
    let mut hash = Sha256::new();
    let mut got: u64 = 0;
    while let Some(chunk) = resp.chunk().await.map_err(|e| Error::Download(e.to_string()))? {
        got += chunk.len() as u64;
        // Stop at one byte past the expected size rather than fill the disk with whatever the server sends.
        if got > size {
            return Err(Error::Size { got, want: size });
        }
        hash.update(&chunk);
        file.write_all(&chunk)?;
    }
    file.flush()?;
    if got != size {
        return Err(Error::Size { got, want: size });
    }
    check_hash(&hex(&hash.finalize()), sha256)
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Compare a computed SHA-256 with the pinned one.
pub fn check_hash(got: &str, want: &str) -> Result<(), Error> {
    if got.eq_ignore_ascii_case(want) {
        Ok(())
    } else {
        Err(Error::Hash {
            got: got.to_string(),
            want: want.to_string(),
        })
    }
}

/// Unpack `zip_path` into `out`, within the entry and size caps. Names that would leave `out` are refused by
/// the extractor.
pub fn unpack(zip_path: &Path, out: &Path) -> Result<(), Error> {
    let file = std::fs::File::open(zip_path)?;
    let mut archive = zip::ZipArchive::new(file).map_err(|e| Error::Archive(e.to_string()))?;
    if archive.len() > MAX_ENTRIES {
        return Err(Error::Archive(format!("{} entries", archive.len())));
    }
    let mut total: u64 = 0;
    for i in 0..archive.len() {
        let e = archive
            .by_index_raw(i)
            .map_err(|e| Error::Archive(e.to_string()))?;
        total = total.saturating_add(e.size());
        if e.enclosed_name().is_none() {
            return Err(Error::Archive(format!(
                "entry {:?} leaves the directory",
                e.name()
            )));
        }
    }
    if total > MAX_UNPACKED {
        return Err(Error::Archive(format!("{total} bytes unpacked")));
    }
    std::fs::create_dir_all(out)?;
    archive.extract(out).map_err(|e| Error::Archive(e.to_string()))?;
    // Declared sizes are the archive's word; check what reached the disk.
    if dir_size(out) > MAX_UNPACKED {
        return Err(Error::Archive("unpacked size exceeds the cap".into()));
    }
    Ok(())
}

fn dir_size(p: &Path) -> u64 {
    let mut total = 0;
    let mut stack = vec![p.to_path_buf()];
    while let Some(d) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&d) else { continue };
        for e in rd.flatten() {
            let Ok(m) = e.metadata() else { continue };
            if m.is_dir() {
                stack.push(e.path());
            } else {
                total += m.len();
            }
        }
    }
    total
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut buf = std::io::Cursor::new(Vec::new());
        {
            let mut w = zip::ZipWriter::new(&mut buf);
            let o = zip::write::SimpleFileOptions::default();
            for (n, d) in entries {
                w.start_file(*n, o).unwrap();
                w.write_all(d).unwrap();
            }
            w.finish().unwrap();
        }
        buf.into_inner()
    }

    /// Serve `body` once on a loopback port; returns the URL.
    async fn serve(body: Vec<u8>) -> String {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((mut s, _)) = l.accept().await {
                let mut b = [0u8; 2048];
                let _ = s.read(&mut b).await;
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = s.write_all(head.as_bytes()).await;
                let _ = s.write_all(&body).await;
            }
        });
        format!("http://{addr}/b.zip")
    }

    fn sha(b: &[u8]) -> String {
        hex(&Sha256::digest(b))
    }

    #[test]
    fn every_pinned_release_is_https_from_the_official_bucket_with_a_full_hash() {
        for r in RELEASES {
            assert!(
                r.url
                    .starts_with("https://storage.googleapis.com/chrome-for-testing-public/")
            );
            assert!(r.url.contains(r.version) && r.url.contains(r.platform));
            assert_eq!(r.sha256.len(), 64);
            assert!(r.sha256.bytes().all(|b| b.is_ascii_hexdigit()));
            assert!(r.size > 100_000_000);
        }
        assert!(release_for("linux64").is_some() && release_for("plan9").is_none());
    }

    #[tokio::test]
    async fn a_good_archive_is_unpacked_and_replaces_the_old_browser() {
        let t = tempfile::tempdir().unwrap();
        let dir = t.path().join("browser");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("old"), "x").unwrap();
        let z = make_zip(&[
            ("chrome-linux64/chrome", b"#!bin"),
            ("chrome-linux64/lib/a.so", b"so"),
        ]);
        let url = serve(z.clone()).await;
        let v = install_from(&dir, &url, z.len() as u64, &sha(&z), "1.2.3")
            .await
            .unwrap();
        assert_eq!(v, "1.2.3");
        assert!(dir.join("chrome-linux64/chrome").exists());
        assert!(!dir.join("old").exists());
        assert!(!sibling(&dir, "download").exists() && !sibling(&dir, "new").exists());
    }

    #[tokio::test]
    async fn a_wrong_hash_installs_nothing_and_keeps_the_old_browser() {
        let t = tempfile::tempdir().unwrap();
        let dir = t.path().join("browser");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("old"), "x").unwrap();
        let z = make_zip(&[("chrome-linux64/chrome", b"evil")]);
        let url = serve(z.clone()).await;
        let err = install_from(&dir, &url, z.len() as u64, &"0".repeat(64), "1")
            .await
            .unwrap_err();
        assert!(matches!(err, Error::Hash { .. }), "{err}");
        assert!(dir.join("old").exists());
        assert!(!dir.join("chrome-linux64").exists());
        assert!(!sibling(&dir, "download").exists() && !sibling(&dir, "new").exists());
    }

    #[tokio::test]
    async fn a_download_longer_or_shorter_than_pinned_is_refused() {
        let t = tempfile::tempdir().unwrap();
        let dir = t.path().join("browser");
        let z = make_zip(&[("a", b"a")]);
        let url = serve(z.clone()).await;
        let err = install_from(&dir, &url, z.len() as u64 - 1, &sha(&z), "1")
            .await
            .unwrap_err();
        assert!(matches!(err, Error::Size { .. }), "{err}");
        let url = serve(z.clone()).await;
        let err = install_from(&dir, &url, z.len() as u64 + 1, &sha(&z), "1")
            .await
            .unwrap_err();
        assert!(matches!(err, Error::Size { .. }), "{err}");
        assert!(!dir.exists());
    }

    #[test]
    fn an_entry_that_leaves_the_directory_is_refused() {
        let t = tempfile::tempdir().unwrap();
        let z = make_zip(&[("../escape", b"x")]);
        let p = t.path().join("a.zip");
        std::fs::write(&p, z).unwrap();
        let out = t.path().join("out");
        assert!(unpack(&p, &out).is_err());
        assert!(!t.path().join("escape").exists());
    }

    #[test]
    fn hash_comparison_ignores_case_only() {
        assert!(check_hash("AB", "ab").is_ok());
        assert!(check_hash("ab", "ac").is_err());
    }
}
