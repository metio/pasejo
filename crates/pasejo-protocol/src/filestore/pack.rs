// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! Packs: the files of a file store framed into one document, for places
//! that hold single documents (the Storage Access Framework, a browser
//! host reading one file, a transfer).
//!
//! A pack is lossless: it holds every file's relative path and bytes and
//! nothing else. Its encoding is canonical: files are sorted by path, each
//! path appears once, and the whole is padded with zero bytes to the
//! [`padded_length`] of its content, so equal sets of files give equal bytes
//! and the size reveals O(log log n) bits of the content's size. Merging two
//! packs is the union of their files, which is commutative and associative;
//! one path with different bytes on both sides is a [`Conflict`].
//!
//! ```text
//! "pasejo-pack v3\n" ‖ org (16) ‖ store (16) ‖ count (u32)
//!   ‖ count × ( path length (u16) ‖ path ‖ length (u32) ‖ bytes )
//!   ‖ zero padding
//! ```
//!
//! Integers are big-endian. Paths are relative, `/`-separated, and their
//! segments use ASCII letters, digits, `.`, `_` and `-` only, never `.` or
//! `..` alone; two paths that differ only in case are refused, because a
//! case-insensitive file system would store them as one file.

use std::collections::{BTreeMap, BTreeSet};
use std::ops::Bound;

use super::StoreIds;
use crate::encoding::Id;
use crate::padding::padded_length;

const MAGIC: &[u8] = b"pasejo-pack v3\n";
/// The longest path a pack holds.
pub const MAX_PATH: usize = 255;
/// The most segments a path holds.
pub const MAX_SEGMENTS: usize = 8;

/// Why bytes are not a pack, or a set of files cannot become one.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PackError {
    #[error("not a pasejo pack of format v3")]
    Format,
    #[error("the pack is truncated or its padding is not zero")]
    Framing,
    #[error("the path {0:?} is not a valid file store path")]
    Path(String),
    #[error("the paths are not sorted, or one appears twice")]
    Order,
    #[error("the paths {0:?} and {1:?} differ only in case")]
    CaseCollision(String, String),
    #[error("the pack already holds other bytes at {0:?}")]
    Taken(String),
    #[error("the pack is too large")]
    TooLarge,
    #[error("the packs belong to different stores")]
    OtherStore,
}

/// A path that two packs hold with different bytes.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("the packs hold different bytes at {paths:?}")]
pub struct Conflict {
    pub paths: Vec<String>,
}

/// The files of one file store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pack {
    pub ids: StoreIds,
    files: BTreeMap<String, Vec<u8>>,
}

/// Checks a path's shape.
///
/// # Errors
///
/// Fails for paths outside the grammar the module documentation names.
pub fn check_path(path: &str) -> Result<(), PackError> {
    let fail = || PackError::Path(path.to_owned());
    if path.is_empty() || path.len() > MAX_PATH {
        return Err(fail());
    }
    let segments: Vec<&str> = path.split('/').collect();
    if segments.len() > MAX_SEGMENTS {
        return Err(fail());
    }
    for segment in segments {
        let allowed = segment
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'));
        if segment.is_empty() || segment == "." || segment == ".." || !allowed {
            return Err(fail());
        }
    }
    Ok(())
}

fn check_case(paths: impl IntoIterator<Item = impl AsRef<str>>) -> Result<(), PackError> {
    let mut folded: BTreeMap<String, String> = BTreeMap::new();
    for path in paths {
        let path = path.as_ref();
        if let Some(other) = folded.insert(path.to_ascii_lowercase(), path.to_owned()) {
            return Err(PackError::CaseCollision(other, path.to_owned()));
        }
    }
    Ok(())
}

impl Pack {
    /// An empty pack of the store `ids` names.
    #[must_use]
    pub const fn new(ids: StoreIds) -> Self {
        Self {
            ids,
            files: BTreeMap::new(),
        }
    }

    /// Adds a file. Adding the same bytes at a path again changes nothing.
    ///
    /// # Errors
    ///
    /// Fails for an invalid path, a path that differs from a held one only
    /// in case, and different bytes at a held path.
    pub fn insert(&mut self, path: &str, bytes: Vec<u8>) -> Result<(), PackError> {
        check_path(path)?;
        match self.files.get(path) {
            Some(held) if *held == bytes => return Ok(()),
            Some(_) => return Err(PackError::Taken(path.to_owned())),
            None => {}
        }
        check_case(self.files.keys().map(String::as_str).chain([path]))?;
        self.files.insert(path.to_owned(), bytes);
        Ok(())
    }

    /// Takes a file out and answers its bytes, such as a damaged one that
    /// its whole copy replaces.
    pub fn remove(&mut self, path: &str) -> Option<Vec<u8>> {
        self.files.remove(path)
    }

    /// The files by path, sorted.
    #[must_use]
    pub const fn files(&self) -> &BTreeMap<String, Vec<u8>> {
        &self.files
    }

    /// The bytes at `path`.
    #[must_use]
    pub fn get(&self, path: &str) -> Option<&[u8]> {
        self.files.get(path).map(Vec::as_slice)
    }

    /// The files whose path starts with `prefix`, such as `log/`.
    pub fn under<'a>(&'a self, prefix: &'a str) -> impl Iterator<Item = (&'a str, &'a [u8])> {
        self.files
            .range::<str, _>((Bound::Included(prefix), Bound::Unbounded))
            .take_while(move |(path, _)| path.starts_with(prefix))
            .map(|(path, bytes)| (path.as_str(), bytes.as_slice()))
    }

    /// The canonical encoding.
    ///
    /// # Errors
    ///
    /// Fails when a file or the count exceeds what the framing holds.
    pub fn encode(&self) -> Result<Vec<u8>, PackError> {
        let count = u32::try_from(self.files.len()).map_err(|_| PackError::TooLarge)?;
        let mut bytes = Vec::new();
        bytes.extend_from_slice(MAGIC);
        bytes.extend_from_slice(self.ids.org.as_bytes());
        bytes.extend_from_slice(self.ids.store.as_bytes());
        bytes.extend_from_slice(&count.to_be_bytes());
        for (path, data) in &self.files {
            let path_len = u16::try_from(path.len()).map_err(|_| PackError::TooLarge)?;
            let data_len = u32::try_from(data.len()).map_err(|_| PackError::TooLarge)?;
            bytes.extend_from_slice(&path_len.to_be_bytes());
            bytes.extend_from_slice(path.as_bytes());
            bytes.extend_from_slice(&data_len.to_be_bytes());
            bytes.extend_from_slice(data);
        }
        let total = padded_length(bytes.len() as u64)
            .and_then(|total| usize::try_from(total).ok())
            .ok_or(PackError::TooLarge)?;
        bytes.resize(total, 0);
        Ok(bytes)
    }

    /// Reads a pack, accepting only its canonical encoding.
    ///
    /// # Errors
    ///
    /// Fails for anything [`Self::encode`] would not have written.
    pub fn decode(bytes: &[u8]) -> Result<Self, PackError> {
        let mut reader = Reader { bytes, at: 0 };
        if reader.take(MAGIC.len())? != MAGIC {
            return Err(PackError::Format);
        }
        let org = Id(reader.array()?);
        let store = Id(reader.array()?);
        let count = u32::from_be_bytes(reader.array()?);
        let mut files = BTreeMap::new();
        let mut last: Option<&str> = None;
        for _ in 0..count {
            let path_len = usize::from(u16::from_be_bytes(reader.array()?));
            let path = std::str::from_utf8(reader.take(path_len)?)
                .map_err(|_| PackError::Path(String::new()))?;
            check_path(path)?;
            if last.is_some_and(|last| last >= path) {
                return Err(PackError::Order);
            }
            last = Some(path);
            let data_len = usize::try_from(u32::from_be_bytes(reader.array()?))
                .map_err(|_| PackError::Framing)?;
            files.insert(path.to_owned(), reader.take(data_len)?.to_vec());
        }
        let content = reader.at;
        let padding = &bytes[content..];
        if padded_length(content as u64) != Some(bytes.len() as u64)
            || padding.iter().any(|b| *b != 0)
        {
            return Err(PackError::Framing);
        }
        check_case(files.keys())?;
        Ok(Self {
            ids: StoreIds { org, store },
            files,
        })
    }

    /// The union of two packs of one store.
    ///
    /// # Errors
    ///
    /// Fails for packs of different stores, a path both hold with different
    /// bytes (every such path, sorted), and paths that differ only in case.
    pub fn union(&self, other: &Self) -> Result<Result<Self, Conflict>, PackError> {
        if self.ids != other.ids {
            return Err(PackError::OtherStore);
        }
        let paths: Vec<String> = self
            .files
            .iter()
            .filter(|(path, bytes)| {
                other
                    .files
                    .get(*path)
                    .is_some_and(|theirs| theirs != *bytes)
            })
            .map(|(path, _)| path.clone())
            .collect();
        if !paths.is_empty() {
            return Ok(Err(Conflict { paths }));
        }
        let mut files = self.files.clone();
        files.extend(
            other
                .files
                .iter()
                .map(|(path, bytes)| (path.clone(), bytes.clone())),
        );
        let all: BTreeSet<&String> = files.keys().collect();
        check_case(all)?;
        Ok(Ok(Self {
            ids: self.ids,
            files,
        }))
    }
}

struct Reader<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, length: usize) -> Result<&'a [u8], PackError> {
        let end = self.at.checked_add(length).ok_or(PackError::Framing)?;
        let slice = self.bytes.get(self.at..end).ok_or(PackError::Framing)?;
        self.at = end;
        Ok(slice)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], PackError> {
        self.take(N)?.try_into().map_err(|_| PackError::Framing)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HEADER: usize = MAGIC.len() + 16 + 16 + 4;

    fn ids() -> StoreIds {
        StoreIds {
            org: Id([1; 16]),
            store: Id([2; 16]),
        }
    }

    fn pack(files: &[(&str, &[u8])]) -> Pack {
        let mut pack = Pack::new(ids());
        for (path, bytes) in files {
            pack.insert(path, bytes.to_vec()).unwrap();
        }
        pack
    }

    #[test]
    fn a_removed_file_makes_room_for_other_bytes() {
        let mut pack = pack(&[("log/0-abc", b"damaged")]);
        assert_eq!(
            pack.insert("log/0-abc", b"whole".to_vec()),
            Err(PackError::Taken("log/0-abc".into()))
        );
        assert_eq!(pack.remove("log/0-abc"), Some(b"damaged".to_vec()));
        assert_eq!(pack.remove("log/0-abc"), None);
        pack.insert("log/0-abc", b"whole".to_vec()).unwrap();
        assert_eq!(pack.get("log/0-abc"), Some(&b"whole"[..]));
    }

    #[test]
    fn packs_round_trip_canonically_and_padded() {
        let pack = pack(&[
            ("FORMAT", b"pasejo-file-store v3\n"),
            ("log/0-abc", &[7; 300]),
            ("objects/ab/abcd-1", &[]),
        ]);
        let bytes = pack.encode().unwrap();
        assert_eq!(Some(bytes.len() as u64), padded_length(bytes.len() as u64));
        assert!(bytes.len() >= 1024);
        assert_eq!(Pack::decode(&bytes).unwrap(), pack);
        let reordered = self::pack(&[
            ("objects/ab/abcd-1", &[]),
            ("log/0-abc", &[7; 300]),
            ("FORMAT", b"pasejo-file-store v3\n"),
        ]);
        assert_eq!(reordered.encode().unwrap(), bytes);
        assert_eq!(
            pack.under("log/").map(|(path, _)| path).collect::<Vec<_>>(),
            ["log/0-abc"]
        );
    }

    #[test]
    fn only_the_canonical_encoding_decodes() {
        let pack = pack(&[("a", b"1"), ("b", b"2")]);
        let bytes = pack.encode().unwrap();
        let mut extra = bytes.clone();
        extra.push(0);
        let mut dirty = bytes.clone();
        *dirty.last_mut().unwrap() = 1;
        let mut magic = bytes.clone();
        magic[13] = b'4';
        let mut swapped = bytes.clone();
        let first = HEADER + 2;
        swapped[first] = b'b';
        swapped[first + 1 + 4 + 1 + 2] = b'a';
        assert_eq!(Pack::decode(&extra), Err(PackError::Framing));
        assert_eq!(Pack::decode(&dirty), Err(PackError::Framing));
        assert_eq!(Pack::decode(&magic), Err(PackError::Format));
        assert_eq!(Pack::decode(&swapped), Err(PackError::Order));
        assert_eq!(Pack::decode(&bytes[..HEADER - 1]), Err(PackError::Framing));
        let mut count = bytes;
        count[HEADER - 1] = 3;
        assert!(Pack::decode(&count).is_err());
    }

    #[test]
    fn paths_follow_the_grammar_and_never_collide_in_case() {
        for good in ["FORMAT", "log/0-x", "objects/ab/c_d.e-1"] {
            assert!(check_path(good).is_ok(), "{good}");
        }
        let long = "a".repeat(MAX_PATH + 1);
        let deep = ["a"; MAX_SEGMENTS + 1].join("/");
        for bad in [
            "", "/a", "a/", "a//b", ".", "..", "a/../b", "a/./b", "a b", "a\\b", "ä", &long, &deep,
        ] {
            assert!(check_path(bad).is_err(), "{bad:?}");
        }
        let mut pack = pack(&[("log/a", b"1")]);
        assert!(matches!(
            pack.insert("LOG/a", b"2".to_vec()),
            Err(PackError::CaseCollision(..))
        ));
        assert_eq!(
            pack.insert("log/a", b"2".to_vec()),
            Err(PackError::Taken("log/a".into()))
        );
        assert_eq!(pack.insert("log/a", b"1".to_vec()), Ok(()));
    }

    #[test]
    fn unions_are_commutative_associative_and_idempotent() {
        let files: [(&str, &[u8]); 4] = [("a", b"1"), ("b", b"2"), ("c/d", b"3"), ("e", b"")];
        // Every assignment of the four files to three packs, each file in
        // any non-empty subset of them.
        let mut cases = 0;
        for mask in 0..(7u32.pow(4)) {
            let mut packs = [Pack::new(ids()), Pack::new(ids()), Pack::new(ids())];
            let mut digits = mask;
            for (path, bytes) in files {
                let subset = digits % 7 + 1;
                digits /= 7;
                for (index, pack) in packs.iter_mut().enumerate() {
                    if subset & (1 << index) != 0 {
                        pack.insert(path, bytes.to_vec()).unwrap();
                    }
                }
            }
            let [a, b, c] = &packs;
            let ab = a.union(b).unwrap().unwrap();
            assert_eq!(ab, b.union(a).unwrap().unwrap());
            assert_eq!(a.union(a).unwrap().unwrap(), *a);
            let left = ab.union(c).unwrap().unwrap();
            let right = a.union(&b.union(c).unwrap().unwrap()).unwrap().unwrap();
            assert_eq!(left, right);
            assert_eq!(left.files().len(), files.len());
            assert_eq!(left.encode().unwrap(), right.encode().unwrap());
            cases += 1;
        }
        assert_eq!(cases, 2401);
    }

    #[test]
    fn a_path_held_with_different_bytes_conflicts_both_ways() {
        let a = pack(&[("x", b"1"), ("y", b"2"), ("z", b"3")]);
        let b = pack(&[("x", b"9"), ("y", b"2"), ("z", b"8")]);
        let expected = Conflict {
            paths: vec!["x".into(), "z".into()],
        };
        assert_eq!(a.union(&b).unwrap(), Err(expected.clone()));
        assert_eq!(b.union(&a).unwrap(), Err(expected));
        let other = Pack::new(StoreIds {
            org: Id([1; 16]),
            store: Id([3; 16]),
        });
        assert_eq!(a.union(&other), Err(PackError::OtherStore));
        let upper = pack(&[("X", b"1")]);
        assert!(matches!(a.union(&upper), Err(PackError::CaseCollision(..))));
    }
}
