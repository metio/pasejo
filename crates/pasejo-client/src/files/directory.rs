// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! What the store directories of every platform share.

use std::time::{Duration, SystemTime};

use pasejo_protocol::Id;
use pasejo_protocol::filestore::names::FilePath;

use super::access::Created;
#[cfg(unix)]
pub use super::directory_unix::Directory;
#[cfg(not(unix))]
pub use super::directory_windows::Directory;
use super::refusal::Refusal;
use crate::error::{Error, Result};

/// How old a temporary file is before a write removes it. A younger one may
/// belong to another device and have arrived through the sync.
const TEMPORARY_AGE: Duration = Duration::from_hours(24);

/// A name for a file that is being written. The path grammar does not know
/// it, so no reader takes it for a file of the store.
pub(super) fn temporary_name() -> String {
    format!(".pasejo-{}.tmp", Id::random())
}

/// Whether a file of this name, last written at `modified`, was left behind
/// by a write that never ended.
pub(super) fn is_leftover(name: &str, modified: SystemTime, now: SystemTime) -> bool {
    name.strip_prefix(".pasejo-")
        .and_then(|rest| rest.strip_suffix(".tmp"))
        .is_some_and(|id| id.parse::<Id>().is_ok())
        && now
            .duration_since(modified)
            .is_ok_and(|age| age > TEMPORARY_AGE)
}

/// The directories below the root that lead to `path`, and its file name.
pub(super) fn split(path: &FilePath) -> (Vec<String>, String) {
    let text = path.to_string();
    let mut segments: Vec<String> = text.split('/').map(str::to_owned).collect();
    let name = segments.pop().unwrap_or_default();
    (segments, name)
}

/// Whether a directory in the area `keys` is one of an epoch.
pub(super) fn is_epoch(name: &str) -> bool {
    name.parse::<u64>()
        .is_ok_and(|epoch| epoch.to_string() == name)
}

/// Whether `bytes` are what the file at `path` is meant to hold. The name
/// `FORMAT` says nothing about its bytes, so a changed one is read as it is.
pub(super) fn sound(path: &FilePath, bytes: &[u8]) -> bool {
    *path == FilePath::Format || path.holds(bytes)
}

/// A file as it stands in the store.
pub(super) enum Held {
    Absent,
    /// Larger than the store's limit for it, or not the bytes its name
    /// says.
    Damaged,
    Whole(Vec<u8>),
}

/// What to do about `bytes` at `path`, where `held` stands.
///
/// # Errors
///
/// Fails for bytes the path does not name, and for another `FORMAT`.
pub(super) fn judge(path: &FilePath, bytes: &[u8], held: &Held) -> Result<Created> {
    if !path.holds(bytes) {
        return Err(Error::verification(format!(
            "the bytes are not those {path} names"
        )));
    }
    match held {
        Held::Absent => Ok(Created::New),
        Held::Whole(held) if held == bytes => Ok(Created::Held),
        // Its name carries no hash, so nothing shows that it is damaged.
        Held::Whole(_) | Held::Damaged if *path == FilePath::Format => {
            Err(Refusal::Occupied(path.to_string()).into())
        }
        Held::Whole(_) | Held::Damaged => Ok(Created::Repaired),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_old_temporary_files_of_ours_are_leftovers() {
        let now = SystemTime::now();
        let old = now - Duration::from_hours(25);
        let name = temporary_name();
        assert!(FilePath::parse(&format!("log/{name}")).is_none());
        assert!(is_leftover(&name, old, now));
        assert!(!is_leftover(&name, now, now));
        assert!(!is_leftover(&name, now + Duration::from_hours(48), now));
        for other in ["notes.tmp", ".pasejo-notes.tmp", ".pasejo-", "FORMAT"] {
            assert!(!is_leftover(other, old, now), "{other}");
        }
    }
}
