// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! The log, the index versions and the chain links of a store as bytes,
//! read within the limits of one opening.

use std::collections::{BTreeMap, BTreeSet};

use pasejo_protocol::api::ChainLink;
use pasejo_protocol::crypto::Chain;
use pasejo_protocol::filestore::names::FilePath;
use pasejo_protocol::filestore::sealed::epoch_of;

use super::access::{Area, StoreFiles};
use super::limits::{Filling, Limits, size_limit};
use crate::error::Result;

/// The files an opening judges, by path, so each area is in the order of
/// its positions.
#[derive(Debug, Clone, Default)]
pub(super) struct Loaded {
    files: BTreeMap<FilePath, Vec<u8>>,
    /// Files that never count: damaged, or larger than any release writes.
    pub unusable: BTreeSet<FilePath>,
    pub filling: Vec<Filling>,
    /// Whether files were left out because the store is over a limit.
    pub over: bool,
}

const fn area_of(path: &FilePath) -> Option<Area> {
    match path {
        FilePath::Log { .. } => Some(Area::Log),
        FilePath::Index { .. } => Some(Area::Index),
        FilePath::Chain { .. } => Some(Area::Chain),
        FilePath::Keys { .. } => Some(Area::Keys),
        FilePath::Format | FilePath::Lookup { .. } | FilePath::Object { .. } => None,
    }
}

impl Loaded {
    /// Brings the files up to date with `files`, reading only those it does
    /// not hold. Over a limit it holds those of the lowest positions.
    pub fn refresh(&mut self, files: &(impl StoreFiles + ?Sized), limits: &Limits) -> Result<()> {
        let mut next = Self::default();
        let mut bytes = 0_u64;
        for area in [Area::Log, Area::Index, Area::Chain] {
            let limit = limits.files(area);
            let mut count = 0_usize;
            let mut lowest: BTreeMap<FilePath, u64> = BTreeMap::new();
            files.list(area, &mut |path, size| {
                if size > size_limit(&path) {
                    next.unusable.insert(path);
                    return;
                }
                count += 1;
                lowest.insert(path, size);
                if lowest.len() > limit {
                    lowest.pop_last();
                }
            })?;
            next.over |= count > limit;
            if count >= limit.div_ceil(2) {
                next.filling.push(Filling::Files {
                    area,
                    used: count as u64,
                    limit: limit as u64,
                });
            }
            for (path, size) in lowest {
                bytes += size;
                if bytes > limits.bytes {
                    next.over = true;
                    break;
                }
                let held = self.files.remove(&path);
                match held.map_or_else(|| files.read(&path), |held| Ok(Some(held)))? {
                    Some(read) => {
                        next.files.insert(path, read);
                    }
                    None => {
                        next.unusable.insert(path);
                    }
                }
            }
        }
        if bytes >= limits.bytes.div_ceil(2) {
            next.filling.push(Filling::Bytes {
                used: bytes,
                limit: limits.bytes,
            });
        }
        *self = next;
        Ok(())
    }

    /// Adds a file this device wrote.
    pub fn add(&mut self, path: FilePath, bytes: Vec<u8>) {
        self.files.insert(path, bytes);
    }

    /// Whether another index version of `size` bytes stays within the
    /// limits.
    pub fn has_room(&self, size: u64, limits: &Limits) -> bool {
        let used: u64 = self.files.values().map(|bytes| bytes.len() as u64).sum();
        self.area(Area::Index).count() < limits.index_files
            && used.saturating_add(size) <= limits.bytes
    }

    /// The files of `area`, by position.
    pub fn area(&self, area: Area) -> impl Iterator<Item = (&FilePath, &[u8])> {
        self.files
            .iter()
            .filter(move |(path, _)| area_of(path) == Some(area))
            .map(|(path, bytes)| (path, bytes.as_slice()))
    }

    /// The newest epoch a log file says it is sealed under. Nobody signs
    /// that.
    pub fn newest_named_epoch(&self) -> Option<u64> {
        self.area(Area::Log)
            .filter_map(|(_, bytes)| epoch_of(bytes).ok())
            .max()
    }

    /// The chain links that parse, with the epoch each leads back from.
    pub fn links(&self) -> Vec<(u64, Chain)> {
        self.area(Area::Chain)
            .filter_map(|(path, bytes)| parse_link(path, bytes))
            .collect()
    }
}

/// The chain link in the file at `path`.
pub(super) fn parse_link(path: &FilePath, bytes: &[u8]) -> Option<(u64, Chain)> {
    let FilePath::Chain { epoch, .. } = path else {
        return None;
    };
    let link: ChainLink = serde_json::from_slice(bytes).ok()?;
    (link.epoch == *epoch).then_some((
        link.epoch,
        Chain {
            prev_names: link.prev_names.0,
            prev_data: link.prev_data.0,
        },
    ))
}
