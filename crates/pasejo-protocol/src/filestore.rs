// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! Stores kept as files without a server (file-store format v3).
//!
//! A file store holds the objects of a remote store on disk: a membership
//! log of its own, sealed so that only holders of the store's keys read it
//! ([`sealed`]), the signed index chain, the lookup object, sealed objects,
//! wrappings and the epoch chain. A [`pack`] frames the same files into one
//! document. [`entries`] holds the log rules only file stores have, [`index`]
//! judges the index versions and [`merge`] combines concurrent ones,
//! [`names`] is the grammar of the file names, and [`verified`] remembers
//! signatures between two openings. This module has no I/O: callers read and
//! write the files.

pub mod entries;
pub mod index;
pub mod merge;
pub mod names;
pub mod pack;
pub mod sealed;
pub mod verified;

use serde::{Deserialize, Serialize};

use crate::crypto::{EpochKeys, data_commitment, names_commitment};
use crate::device::DeviceRecord;
use crate::encoding::Id;
use crate::envelope::{Envelope, Signer};
use crate::log::{Approval, Body, Entry, Settings, genesis, seal_entry};
use crate::{Error, Millis};

/// The first line of a file store's `FORMAT` file, which stays readable to
/// clients that know no other part of the format.
pub const FORMAT: &str = "pasejo-file-store v3";

/// What a file store names in the clear: the organization of its log and
/// its one store, which salt and bind every key and ciphertext.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoreIds {
    pub org: Id,
    pub store: Id,
}

impl StoreIds {
    /// The `FORMAT` file: the format line, then the organization and the
    /// store, one per line.
    #[must_use]
    pub fn format_file(&self) -> Vec<u8> {
        format!("{FORMAT}\n{}\n{}\n", self.org, self.store).into_bytes()
    }

    /// Reads a `FORMAT` file. Only the exact form [`Self::format_file`]
    /// writes is accepted, so the file has one spelling.
    ///
    /// # Errors
    ///
    /// Fails for another format or a malformed file.
    pub fn parse_format_file(bytes: &[u8]) -> Result<Self, Error> {
        let text = std::str::from_utf8(bytes).map_err(|_| Error::Encoding("format file"))?;
        let mut lines = text.split('\n');
        let (Some(format), Some(org), Some(store), Some(""), None) = (
            lines.next(),
            lines.next(),
            lines.next(),
            lines.next(),
            lines.next(),
        ) else {
            return Err(Error::Encoding("format file"));
        };
        if format != FORMAT {
            return Err(Error::Invalid("not a pasejo file store of format v3"));
        }
        Ok(Self {
            org: org.parse()?,
            store: store.parse()?,
        })
    }
}

/// The first entries of a new file store and the keys of its epoch 0.
#[derive(Debug, Clone)]
pub struct Founding {
    pub ids: StoreIds,
    /// `org.genesis`, `store.create` and `store.epoch` 0, each to be sealed
    /// under `keys` with [`sealed::seal`].
    pub entries: Vec<Envelope>,
    pub keys: EpochKeys,
}

/// Founds a file store.
///
/// The log is named `label`, its founder is `device`, it
/// requires post-quantum recipients and manual device approval, creates the
/// store and commits to fresh keys of epoch 0 entitled to `device` alone.
///
/// # Errors
///
/// Fails when the key cannot sign or the entries cannot be serialized.
pub fn found<S: Signer + ?Sized>(
    ids: StoreIds,
    label: &str,
    device: DeviceRecord,
    time: Millis,
    key: &S,
) -> Result<Founding, Error> {
    let settings = Settings {
        device_approval: Approval::Manual,
        pq_wrappings: true,
        ..Settings::default()
    };
    let author = device.id;
    let first = genesis(ids.org, label, device, settings, time, key)?;
    let create = Entry {
        org: ids.org,
        seq: 1,
        prev: Some(first.hash()),
        time,
        author,
        body: Body::StoreCreate { store: ids.store },
    };
    let create = seal_entry(&create, key)?;
    let keys = EpochKeys::generate();
    let epoch = Entry {
        org: ids.org,
        seq: 2,
        prev: Some(create.hash()),
        time,
        author,
        body: Body::StoreEpoch {
            store: ids.store,
            epoch: 0,
            names_commit: names_commitment(ids.store, 0, &keys.names),
            data_commit: data_commitment(ids.store, 0, keys.data()?),
            full: vec![author],
            names_only: Vec::new(),
        },
    };
    let epoch = seal_entry(&epoch, key)?;
    Ok(Founding {
        ids,
        entries: vec![first, create, epoch],
        keys,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn format_files_round_trip_in_one_spelling() {
        let ids = StoreIds {
            org: Id::random(),
            store: Id::random(),
        };
        let file = ids.format_file();
        assert_eq!(StoreIds::parse_format_file(&file).unwrap(), ids);
        let text = String::from_utf8(file).unwrap();
        for broken in [
            text.replace("v3", "v4"),
            text.trim_end().to_owned(),
            format!("{text}\n"),
            text.to_uppercase(),
            text.replace('\n', "\r\n"),
        ] {
            assert!(
                StoreIds::parse_format_file(broken.as_bytes()).is_err(),
                "{broken:?}"
            );
        }
    }
}
