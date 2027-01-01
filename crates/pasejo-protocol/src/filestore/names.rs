// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! The names of a file store's files.
//!
//! A directory and a pack use the same names, and every name but `FORMAT`
//! carries the SHA-256 of the file's bytes, so files written apart never
//! meet at one path with different contents and a union of files needs no
//! decision.
//!
//! | Path | Content |
//! |---|---|
//! | `FORMAT` | [`StoreIds::format_file`] |
//! | `log/<seq>-<hash>` | a sealed log entry ([`super::sealed::seal`]) |
//! | `index/<version>-<hash>` | a signed index envelope as JSON |
//! | `lookup/<hash>` | the lookup object an index names as `lookup_hash` |
//! | `objects/<id[0..2]>/<id>-<version>-<hash>` | the object's ciphertext, so an index entry names its file ([`FilePath::of_object`]) |
//! | `keys/<epoch>/<device>-<hash>` | a wrapping's ciphertext |
//! | `chain/<epoch>-<hash>` | the [`crate::api::ChainLink`] of an epoch as JSON |
//!
//! Hashes are lowercase hexadecimal, because file systems that ignore case
//! would fold two base64url names into one, and numbers are decimal without
//! leading zeros, so a file has one spelling. The numbers and identifiers
//! only help to find a file. Nobody signs them, so a reader relies on what
//! the content is sealed or signed for.

use std::fmt;

use super::StoreIds;
use crate::encoding::{Hash, Id};
use crate::store::IndexEntry;

/// What a path of a file store names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum FilePath {
    Format,
    Log { seq: u64, file: Hash },
    Index { version: u64, file: Hash },
    Lookup { file: Hash },
    Object { id: Id, version: u64, file: Hash },
    Keys { epoch: u64, device: Id, file: Hash },
    Chain { epoch: u64, file: Hash },
}

impl FilePath {
    /// The file of the object an index entry names.
    #[must_use]
    pub const fn of_object(entry: &IndexEntry) -> Self {
        Self::Object {
            id: entry.id,
            version: entry.version,
            file: entry.hash,
        }
    }

    /// Reads a path. `None` for a path this release does not know, which a
    /// writer keeps and a reader ignores.
    #[must_use]
    pub fn parse(path: &str) -> Option<Self> {
        let parsed = Self::parse_loosely(path)?;
        (parsed.to_string() == path).then_some(parsed)
    }

    /// Reads a path without insisting on its one spelling.
    fn parse_loosely(path: &str) -> Option<Self> {
        let segments: Vec<&str> = path.split('/').collect();
        match segments[..] {
            ["FORMAT"] => Some(Self::Format),
            ["log", name] => {
                let (seq, file) = numbered(name)?;
                Some(Self::Log { seq, file })
            }
            ["index", name] => {
                let (version, file) = numbered(name)?;
                Some(Self::Index { version, file })
            }
            ["lookup", name] => Some(Self::Lookup { file: unhex(name)? }),
            ["objects", _, name] => {
                let (id, rest) = name.split_once('-')?;
                let (version, file) = numbered(rest)?;
                Some(Self::Object {
                    id: id.parse().ok()?,
                    version,
                    file,
                })
            }
            ["keys", epoch, name] => {
                let (device, file) = name.split_once('-')?;
                Some(Self::Keys {
                    epoch: epoch.parse().ok()?,
                    device: device.parse().ok()?,
                    file: unhex(file)?,
                })
            }
            ["chain", name] => {
                let (epoch, file) = numbered(name)?;
                Some(Self::Chain { epoch, file })
            }
            _ => None,
        }
    }

    /// Whether `bytes` are what the path names.
    #[must_use]
    pub fn holds(&self, bytes: &[u8]) -> bool {
        match self {
            Self::Format => StoreIds::parse_format_file(bytes).is_ok(),
            Self::Log { file, .. }
            | Self::Index { file, .. }
            | Self::Lookup { file }
            | Self::Object { file, .. }
            | Self::Keys { file, .. }
            | Self::Chain { file, .. } => Hash::of(bytes) == *file,
        }
    }
}

impl fmt::Display for FilePath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Format => f.write_str("FORMAT"),
            Self::Log { seq, file } => write!(f, "log/{seq}-{}", Hex(file)),
            Self::Index { version, file } => write!(f, "index/{version}-{}", Hex(file)),
            Self::Lookup { file } => write!(f, "lookup/{}", Hex(file)),
            Self::Object { id, version, file } => {
                let id = id.to_string();
                write!(f, "objects/{}/{id}-{version}-{}", &id[..2], Hex(file))
            }
            Self::Keys {
                epoch,
                device,
                file,
            } => write!(f, "keys/{epoch}/{device}-{}", Hex(file)),
            Self::Chain { epoch, file } => write!(f, "chain/{epoch}-{}", Hex(file)),
        }
    }
}

/// A hash in lowercase hexadecimal.
struct Hex<'a>(&'a Hash);

impl fmt::Display for Hex<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.0.iter().try_for_each(|byte| write!(f, "{byte:02x}"))
    }
}

fn unhex(text: &str) -> Option<Hash> {
    if text.len() != 64 || !text.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    let mut hash = [0; 32];
    for (at, byte) in hash.iter_mut().enumerate() {
        *byte = u8::from_str_radix(text.get(2 * at..2 * at + 2)?, 16).ok()?;
    }
    Some(Hash(hash))
}

/// Splits `<number>-<hash>`.
fn numbered(name: &str) -> Option<(u64, Hash)> {
    let (number, hash) = name.split_once('-')?;
    Some((number.parse().ok()?, unhex(hash)?))
}

#[cfg(test)]
mod tests {
    use super::super::pack::{Pack, check_path};
    use super::*;

    fn every(bytes: &[u8]) -> Vec<FilePath> {
        let (file, id) = (Hash::of(bytes), Id::random());
        vec![
            FilePath::Log { seq: 0, file },
            FilePath::Index { version: 12, file },
            FilePath::Lookup { file },
            FilePath::Object {
                id,
                version: u64::MAX,
                file,
            },
            FilePath::Keys {
                epoch: u64::MAX,
                device: id,
                file,
            },
            FilePath::Chain { epoch: 3, file },
        ]
    }

    #[test]
    fn paths_round_trip_and_fit_a_pack() {
        for path in every(b"content").into_iter().chain([FilePath::Format]) {
            let text = path.to_string();
            assert_eq!(FilePath::parse(&text), Some(path), "{text}");
            check_path(&text).unwrap();
        }
    }

    #[test]
    fn a_path_has_one_spelling() {
        let file = Hash([0xab; 32]);
        let id = Id([0xcd; 16]);
        let hex = "ab".repeat(32);
        let id_hex = "cd".repeat(16);
        assert_eq!(
            FilePath::Object {
                id,
                version: 7,
                file
            }
            .to_string(),
            format!("objects/cd/{id_hex}-7-{hex}")
        );
        for other in [
            format!("log/07-{hex}"),
            format!("log/+7-{hex}"),
            format!("log/7-{}", hex.to_uppercase()),
            format!("log/7-{hex}0"),
            format!("log/7-{}", &hex[2..]),
            format!("log/7-{}+f", &hex[2..]),
            format!("log//7-{hex}"),
            format!("/log/7-{hex}"),
            format!("log/7-{hex}/"),
            format!("objects/ab/{id_hex}-7-{hex}"),
            format!("keys/01/{id_hex}-{hex}"),
            format!("keys/1/{}-{hex}", id_hex.to_uppercase()),
            "format".to_owned(),
            format!("pending/{hex}"),
            String::new(),
            "log/é".to_owned(),
        ] {
            assert_eq!(FilePath::parse(&other), None, "{other}");
        }
    }

    #[test]
    fn a_path_holds_one_content_so_unions_never_conflict() {
        let ids = StoreIds {
            org: Id::random(),
            store: Id::random(),
        };
        for path in every(b"one") {
            assert!(path.holds(b"one"));
            assert!(!path.holds(b"two"));
        }
        assert!(FilePath::Format.holds(&ids.format_file()));
        assert!(!FilePath::Format.holds(b"one"));
        // Two devices write another version 4 of one object.
        let id = Id::random();
        let pack = |bytes: &[u8]| {
            let mut pack = Pack::new(ids);
            let path = FilePath::Object {
                id,
                version: 4,
                file: Hash::of(bytes),
            };
            pack.insert(&path.to_string(), bytes.to_vec()).unwrap();
            pack
        };
        let union = pack(b"one").union(&pack(b"two")).unwrap().unwrap();
        assert_eq!(union.files().len(), 2);
    }

    #[test]
    fn packs_keep_files_this_release_does_not_know() {
        let mut pack = Pack::new(StoreIds {
            org: Id::random(),
            store: Id::random(),
        });
        pack.insert("pending/later", vec![1]).unwrap();
        let read = Pack::decode(&pack.encode().unwrap()).unwrap();
        assert_eq!(read.get("pending/later"), Some(&[1][..]));
        assert_eq!(FilePath::parse("pending/later"), None);
    }
}
