//! Wordlist files for the Intruder (SecLists and the like).
//!
//! The operator names one directory (`api.wordlist_dir`); without it the feature is off. A client names a file by its
//! path below that directory and gets the lines of that file as payloads, so this is the one place an API caller
//! makes the server read its disk, and it is held to the same rules as Map Local (`docs/threat-model.md`): the
//! name is a plain relative path (no `..`, no backslash, no NUL), the file's canonical path (symlinks resolved) must
//! stay inside the directory's canonical path, and it must be a regular file. Listing does not follow symlinks.

use std::io::{BufRead, BufReader, Read};
use std::path::{Component, Path, PathBuf};

use serde::Serialize;
use utoipa::ToSchema;

/// Files listed at most, and how deep the listing goes.
const MAX_LISTED: usize = 20_000;
const MAX_DEPTH: usize = 8;
/// Lines longer than this are left out (they are not payloads).
const MAX_LINE: usize = 4096;

#[derive(Debug, Serialize, ToSchema)]
pub struct WordlistInfo {
    /// The path below the wordlist directory, with `/` between parts.
    pub name: String,
    pub size: u64,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct WordlistList {
    /// False when the server has no `api.wordlist_dir`.
    pub enabled: bool,
    pub wordlists: Vec<WordlistInfo>,
    /// True when the listing stopped at its limit.
    pub truncated: bool,
}

/// The files below `dir`, sorted by name.
pub fn list(dir: &Path) -> WordlistList {
    let mut out = Vec::new();
    let mut truncated = false;
    walk(dir, dir, 0, &mut out, &mut truncated);
    out.sort_by(|a, b| a.name.cmp(&b.name));
    WordlistList {
        enabled: true,
        wordlists: out,
        truncated,
    }
}

fn walk(root: &Path, dir: &Path, depth: usize, out: &mut Vec<WordlistInfo>, truncated: &mut bool) {
    let Ok(rd) = std::fs::read_dir(dir) else { return };
    for e in rd.flatten() {
        if out.len() >= MAX_LISTED {
            *truncated = true;
            return;
        }
        // `DirEntry::file_type` does not follow symlinks: a link is neither a file nor a directory here.
        let Ok(ft) = e.file_type() else { continue };
        let path = e.path();
        if ft.is_dir() {
            if depth < MAX_DEPTH {
                walk(root, &path, depth + 1, out, truncated);
            }
        } else if ft.is_file()
            && let (Ok(rel), Ok(md)) = (path.strip_prefix(root), e.metadata())
        {
            let name = rel
                .components()
                .filter_map(|c| c.as_os_str().to_str())
                .collect::<Vec<_>>()
                .join("/");
            if !name.is_empty() {
                out.push(WordlistInfo { name, size: md.len() });
            }
        }
    }
}

/// Why a wordlist could not be read.
#[derive(Debug, PartialEq, Eq)]
pub enum Refused {
    /// The name is not a plain relative path, or names nothing readable inside the directory.
    NoSuchList,
    /// The list has more lines than allowed and no `limit` was given.
    TooLong(usize),
    Io(String),
}

/// The lines of the wordlist `name` (empty lines and over-long ones left out), at most `limit` of them. Without a
/// `limit`, more than `max` lines is refused rather than cut off silently.
pub fn read(dir: &Path, name: &str, limit: Option<u64>, max: usize) -> Result<Vec<String>, Refused> {
    let rel = Path::new(name);
    if name.is_empty()
        || name.contains(['\\', '\0'])
        || rel.is_absolute()
        || !rel.components().all(|c| matches!(c, Component::Normal(_)))
    {
        return Err(Refused::NoSuchList);
    }
    let root = dir.canonicalize().map_err(|e| Refused::Io(e.to_string()))?;
    let file: PathBuf = root.join(rel).canonicalize().map_err(|_| Refused::NoSuchList)?;
    if !file.starts_with(&root) || !file.is_file() {
        return Err(Refused::NoSuchList);
    }
    let f = std::fs::File::open(&file).map_err(|e| Refused::Io(e.to_string()))?;
    let cap = limit.map_or(max, |l| (l as usize).min(max));
    let mut out = Vec::new();
    let mut rd = BufReader::new(f);
    let mut buf = Vec::new();
    loop {
        buf.clear();
        // Never hold more than a bounded slice of one line, whatever the file holds.
        let n = (&mut rd)
            .take(MAX_LINE as u64 + 2)
            .read_until(b'\n', &mut buf)
            .map_err(|e| Refused::Io(e.to_string()))?;
        if n == 0 {
            break;
        }
        if buf.last() != Some(&b'\n') && n > MAX_LINE {
            // Over-long line: skip the rest of it.
            let mut sink = Vec::new();
            rd.read_until(b'\n', &mut sink)
                .map_err(|e| Refused::Io(e.to_string()))?;
            continue;
        }
        while matches!(buf.last(), Some(b'\n' | b'\r')) {
            buf.pop();
        }
        if buf.is_empty() {
            continue;
        }
        if out.len() >= cap {
            if limit.is_none() {
                return Err(Refused::TooLong(max));
            }
            break;
        }
        out.push(String::from_utf8_lossy(&buf).into_owned());
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dir() -> tempfile::TempDir {
        let d = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(d.path().join("Discovery/Web")).unwrap();
        std::fs::write(
            d.path().join("Discovery/Web/common.txt"),
            "admin\r\n\nlogin\nbackup\n",
        )
        .unwrap();
        std::fs::write(d.path().join("top.txt"), "a\nb\nc\n").unwrap();
        d
    }

    #[test]
    fn lists_files_below_the_directory() {
        let d = dir();
        let l = list(d.path());
        let names: Vec<_> = l.wordlists.iter().map(|w| w.name.as_str()).collect();
        assert_eq!(names, ["Discovery/Web/common.txt", "top.txt"]);
        assert!(!l.truncated);
    }

    #[test]
    fn reads_lines_without_blanks_and_carriage_returns() {
        let d = dir();
        let v = read(d.path(), "Discovery/Web/common.txt", None, 100).unwrap();
        assert_eq!(v, ["admin", "login", "backup"]);
        assert_eq!(read(d.path(), "top.txt", Some(2), 100).unwrap(), ["a", "b"]);
    }

    #[test]
    fn a_list_over_the_maximum_is_refused_unless_a_limit_is_given() {
        let d = dir();
        assert_eq!(read(d.path(), "top.txt", None, 2), Err(Refused::TooLong(2)));
        assert_eq!(read(d.path(), "top.txt", None, 3).unwrap().len(), 3);
        assert_eq!(read(d.path(), "top.txt", Some(5), 2).unwrap().len(), 2);
    }

    #[test]
    fn names_that_leave_the_directory_are_refused() {
        let d = dir();
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(outside.path().join("secret.txt"), "s3cret\n").unwrap();
        for bad in [
            "",
            "../x",
            "Discovery/../../x",
            "/etc/passwd",
            "a\\b",
            "top.txt\0",
            "Discovery",
            "missing.txt",
        ] {
            assert_eq!(read(d.path(), bad, None, 10), Err(Refused::NoSuchList), "{bad:?}");
        }
        #[cfg(unix)]
        {
            // A link out of the directory is not followed, to a file or to a directory.
            std::os::unix::fs::symlink(outside.path().join("secret.txt"), d.path().join("link.txt")).unwrap();
            std::os::unix::fs::symlink(outside.path(), d.path().join("linkdir")).unwrap();
            assert_eq!(read(d.path(), "link.txt", None, 10), Err(Refused::NoSuchList));
            assert_eq!(
                read(d.path(), "linkdir/secret.txt", None, 10),
                Err(Refused::NoSuchList)
            );
            let names: Vec<_> = list(d.path()).wordlists.into_iter().map(|w| w.name).collect();
            assert!(
                !names.iter().any(|n| n.contains("link") || n.contains("secret")),
                "{names:?}"
            );
        }
    }

    #[test]
    fn over_long_lines_are_left_out() {
        let d = tempfile::tempdir().unwrap();
        let long = "x".repeat(10_000);
        std::fs::write(d.path().join("w.txt"), format!("one\n{long}\ntwo\n{long}")).unwrap();
        assert_eq!(read(d.path(), "w.txt", None, 10).unwrap(), ["one", "two"]);
    }
}
