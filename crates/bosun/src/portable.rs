//! Portable mode: all state in a folder beside the program, nothing in the user's profile.
//!
//! Switched on by `--portable` or by an empty file named [`MARKER`] in the folder that holds the executable. The
//! data folder is then `bosun-data` beside the executable. Explicit choices win over the marker: `--data-dir` and a
//! `data_dir` in the configuration file beat everything, `--portable` beats `BOSUN_DATA_DIR`, and `BOSUN_DATA_DIR`
//! beats the marker file.

use std::ffi::OsString;
use std::path::{Path, PathBuf};

/// A file with this name beside the executable switches portable mode on.
pub const MARKER: &str = "bosun.portable";
/// The data folder, beside the executable.
pub const DIR: &str = "bosun-data";

/// Why a data directory was chosen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    /// `--data-dir` or `data_dir` in the configuration file.
    Explicit,
    /// `--portable`.
    PortableFlag,
    /// `BOSUN_DATA_DIR`.
    Env,
    /// The marker file beside the executable.
    Marker,
    /// The platform's per-user data directory.
    Platform,
}

impl Source {
    /// State is kept beside the program (so nothing may be written to the user's profile or keychain).
    pub fn is_portable(self) -> bool {
        matches!(self, Source::PortableFlag | Source::Marker)
    }

    /// One short phrase for `doctor` and the start-up line.
    pub fn describe(self) -> &'static str {
        match self {
            Source::Explicit => "chosen with --data-dir or the configuration file",
            Source::PortableFlag => "portable mode, set by --portable: beside the program",
            Source::Env => "from BOSUN_DATA_DIR",
            Source::Marker => "portable mode, set by the bosun.portable file: beside the program",
            Source::Platform => "the platform's per-user data directory",
        }
    }
}

/// The folder that holds the running executable, when it can be found.
pub fn exe_dir() -> Option<PathBuf> {
    std::env::current_exe().ok()?.parent().map(Path::to_path_buf)
}

/// Pick the data directory. `explicit` is `--data-dir` or the configuration file's `data_dir`; `exe_dir` is where the
/// executable lives; `platform` is the per-user default, computed only when nothing else applies.
pub fn resolve(
    explicit: Option<&Path>,
    flag: bool,
    env: Option<OsString>,
    exe_dir: Option<&Path>,
    platform: impl FnOnce() -> PathBuf,
) -> (PathBuf, Source) {
    if let Some(d) = explicit {
        return (d.to_path_buf(), Source::Explicit);
    }
    let beside = exe_dir.map(|d| d.join(DIR));
    if flag && let Some(b) = beside.clone() {
        return (b, Source::PortableFlag);
    }
    if let Some(e) = env.filter(|e| !e.is_empty()) {
        return (PathBuf::from(e), Source::Env);
    }
    if let (Some(dir), Some(b)) = (exe_dir, beside)
        && dir.join(MARKER).is_file()
    {
        return (b, Source::Marker);
    }
    (platform(), Source::Platform)
}

/// The error for a program folder that cannot be written to.
pub fn not_writable(dir: &Path, e: &anyhow::Error) -> anyhow::Error {
    anyhow::anyhow!(
        "portable mode keeps its state in {}, which cannot be created or written ({e:#}). Run Bosun from a folder \
         you can write to, or give another folder with --data-dir <folder> (which turns portable mode off for this run)",
        dir.display()
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn plat() -> PathBuf {
        PathBuf::from("/home/u/.local/share/bosun")
    }

    #[test]
    fn nothing_set_is_the_platform_directory() {
        let t = tempfile::tempdir().unwrap();
        let (d, s) = resolve(None, false, None, Some(t.path()), plat);
        assert_eq!((d, s), (plat(), Source::Platform));
    }

    #[test]
    fn the_marker_file_beside_the_program_turns_portable_mode_on() {
        let t = tempfile::tempdir().unwrap();
        std::fs::write(t.path().join(MARKER), "").unwrap();
        let (d, s) = resolve(None, false, None, Some(t.path()), plat);
        assert_eq!(d, t.path().join(DIR));
        assert_eq!(s, Source::Marker);
        assert!(s.is_portable());
    }

    #[test]
    fn a_folder_called_like_the_marker_is_not_a_marker() {
        let t = tempfile::tempdir().unwrap();
        std::fs::create_dir(t.path().join(MARKER)).unwrap();
        assert_eq!(
            resolve(None, false, None, Some(t.path()), plat).1,
            Source::Platform
        );
    }

    #[test]
    fn the_flag_works_without_a_marker() {
        let t = tempfile::tempdir().unwrap();
        let (d, s) = resolve(None, true, None, Some(t.path()), plat);
        assert_eq!((d, s), (t.path().join(DIR), Source::PortableFlag));
    }

    #[test]
    fn an_explicit_data_dir_beats_the_flag_and_the_marker() {
        let t = tempfile::tempdir().unwrap();
        std::fs::write(t.path().join(MARKER), "").unwrap();
        let (d, s) = resolve(Some(Path::new("/srv/b")), true, None, Some(t.path()), plat);
        assert_eq!((d, s), (PathBuf::from("/srv/b"), Source::Explicit));
        assert!(!s.is_portable());
    }

    #[test]
    fn the_environment_variable_beats_the_marker_but_not_the_flag() {
        let t = tempfile::tempdir().unwrap();
        std::fs::write(t.path().join(MARKER), "").unwrap();
        let env = || Some(OsString::from("/srv/env"));
        assert_eq!(
            resolve(None, false, env(), Some(t.path()), plat),
            (PathBuf::from("/srv/env"), Source::Env)
        );
        assert_eq!(
            resolve(None, true, env(), Some(t.path()), plat).1,
            Source::PortableFlag
        );
    }

    #[test]
    fn an_empty_environment_variable_is_ignored() {
        let t = tempfile::tempdir().unwrap();
        let (_, s) = resolve(None, false, Some(OsString::new()), Some(t.path()), plat);
        assert_eq!(s, Source::Platform);
    }

    #[test]
    fn without_a_known_program_folder_the_flag_cannot_apply() {
        assert_eq!(resolve(None, true, None, None, plat).1, Source::Platform);
    }
}
