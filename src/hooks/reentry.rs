// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! The list of stores whose locks the ancestors of a process hold.
//!
//! A pull hook runs while its store is locked, and may start pasejo again: a
//! `git pull` over HTTPS asks `pasejo git-credential` for the password. The
//! environment of the hook names the locked stores, so that process can tell
//! that waiting for the lock would mean waiting for itself.

use std::env;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::path::{Path, PathBuf};

/// The `inherited` list with the store locked by `lock` added. `None` when
/// the platform's path list cannot hold one of the paths.
#[must_use]
pub fn extend(inherited: Option<&OsStr>, lock: &Path) -> Option<OsString> {
    let mut locks: Vec<PathBuf> = inherited.map_or_else(Vec::new, paths);
    locks.push(canonical(lock));
    env::join_paths(locks).ok()
}

/// Whether the list in `value` names the store locked by `lock`.
#[must_use]
pub fn listed(value: Option<&OsStr>, lock: &Path) -> bool {
    let lock = canonical(lock);
    value.is_some_and(|value| paths(value).iter().any(|path| canonical(path) == lock))
}

fn paths(value: &OsStr) -> Vec<PathBuf> {
    env::split_paths(value)
        .filter(|path| !path.as_os_str().is_empty())
        .collect()
}

fn canonical(path: &Path) -> PathBuf {
    fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extend_starts_a_list() {
        let list = extend(None, Path::new("/missing/a.lock")).unwrap();
        assert!(listed(Some(&list), Path::new("/missing/a.lock")));
        assert!(!listed(Some(&list), Path::new("/missing/b.lock")));
    }

    #[test]
    fn extend_keeps_the_inherited_stores() {
        let first = extend(None, Path::new("/missing/a.lock")).unwrap();
        let both = extend(Some(&first), Path::new("/missing/b.lock")).unwrap();
        for lock in ["/missing/a.lock", "/missing/b.lock"] {
            assert!(listed(Some(&both), Path::new(lock)), "{lock}");
        }
    }

    #[test]
    fn an_unset_or_empty_list_names_no_store() {
        assert!(!listed(None, Path::new("/missing/a.lock")));
        assert!(!listed(Some(OsStr::new("")), Path::new("/missing/a.lock")));
        assert_eq!(
            extend(Some(OsStr::new("")), Path::new("/missing/a.lock")),
            extend(None, Path::new("/missing/a.lock"))
        );
    }

    #[test]
    fn two_spellings_of_one_lock_are_the_same_store() {
        let temp = assert_fs::TempDir::new().unwrap();
        fs::create_dir(temp.path().join("sub")).unwrap();
        fs::write(temp.path().join("store.lock"), "").unwrap();
        let list = extend(None, &temp.path().join("sub/../store.lock")).unwrap();
        assert!(listed(Some(&list), &temp.path().join("store.lock")));
    }

    #[cfg(unix)]
    #[test]
    fn a_path_the_list_cannot_hold_is_refused() {
        assert_eq!(extend(None, Path::new("/missing/a:b.lock")), None);
    }
}
