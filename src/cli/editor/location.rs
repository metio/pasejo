// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! Where the file handed to the editor may live.

use std::ffi::OsString;
use std::path::{Path, PathBuf};

/// A directory that may hold the editor's file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Location {
    /// A per-user or RAM-backed directory.
    Private(PathBuf),
    /// The system temp directory, which may be backed by persistent storage.
    Temporary(PathBuf),
}

impl Location {
    pub fn path(&self) -> &Path {
        match self {
            Self::Private(path) | Self::Temporary(path) => path,
        }
    }
}

/// The directories to try, most private first: `$XDG_RUNTIME_DIR`, the
/// shared-memory directory, then the temp directory. The runtime directory
/// counts only when it is absolute, as the XDG Base Directory specification
/// requires; a relative value would be resolved against whatever directory
/// the process happens to run in. Whether a directory exists and is writable
/// is left to the attempt to create the file there, so a broken candidate
/// falls through to the next one.
pub fn candidates(
    runtime_dir: Option<OsString>,
    shared_memory: Option<&Path>,
    temp_dir: PathBuf,
) -> Vec<Location> {
    let mut candidates: Vec<Location> = Vec::with_capacity(3);
    let runtime_dir = runtime_dir
        .map(PathBuf::from)
        .filter(|directory| directory.is_absolute());
    for directory in runtime_dir
        .into_iter()
        .chain(shared_memory.map(Path::to_path_buf))
    {
        if !candidates.iter().any(|known| known.path() == directory) {
            candidates.push(Location::Private(directory));
        }
    }
    candidates.push(Location::Temporary(temp_dir));
    candidates
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp() -> PathBuf {
        PathBuf::from("/tmp")
    }

    /// An absolute path on every platform; `/run/user/1000` has no drive
    /// letter, so Windows counts it as relative.
    fn runtime() -> PathBuf {
        std::env::temp_dir().join("runtime")
    }

    #[test]
    fn runtime_dir_comes_first_then_shared_memory_then_temp() {
        assert_eq!(
            candidates(
                Some(runtime().into_os_string()),
                Some(Path::new("/dev/shm")),
                temp()
            ),
            vec![
                Location::Private(runtime()),
                Location::Private("/dev/shm".into()),
                Location::Temporary(temp()),
            ]
        );
    }

    #[test]
    fn empty_and_relative_runtime_dirs_are_skipped() {
        for runtime in ["", "run/user/1000", "./runtime"] {
            assert_eq!(
                candidates(Some(runtime.into()), Some(Path::new("/dev/shm")), temp()),
                vec![
                    Location::Private("/dev/shm".into()),
                    Location::Temporary(temp())
                ],
                "{runtime:?}"
            );
        }
    }

    #[test]
    fn without_runtime_dir_or_shared_memory_only_temp_remains() {
        assert_eq!(
            candidates(None, None, temp()),
            vec![Location::Temporary(temp())]
        );
    }

    #[test]
    fn a_runtime_dir_equal_to_shared_memory_is_tried_once() {
        assert_eq!(
            candidates(Some("/dev/shm".into()), Some(Path::new("/dev/shm")), temp()),
            vec![
                Location::Private("/dev/shm".into()),
                Location::Temporary(temp())
            ]
        );
    }
}
