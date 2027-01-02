// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! The log, the index versions and the chain links of a store as bytes,
//! read within the limits of one opening.

use std::collections::{BTreeMap, BTreeSet};

use pasejo_protocol::Id;
use pasejo_protocol::api::ChainLink;
use pasejo_protocol::crypto::{Chain, EpochKeys, names_commitment, open_chain};
use pasejo_protocol::encoding::Hash;
use pasejo_protocol::filestore::StoreIds;
use pasejo_protocol::filestore::names::FilePath;
use pasejo_protocol::filestore::sealed::{HeldKeys, epoch_of, unseal};
use pasejo_protocol::log::{Body, Entry};

use super::access::{Area, StoreFiles};
use super::limits::{Filling, Limits, size_limit};
use crate::error::Result;

/// The files an opening judges, by path, so each area is in the order of
/// its positions.
#[derive(Debug, Clone, Default)]
pub(super) struct Loaded {
    files: BTreeMap<FilePath, Vec<u8>>,
    /// Files whose bytes do not match their name.
    pub damaged: BTreeSet<FilePath>,
    /// Files larger than any release writes.
    pub oversized: BTreeSet<FilePath>,
    pub filling: Vec<Filling>,
    /// Whether files were left out because the store is over a limit.
    pub over: bool,
    /// The epochs the log files say they are sealed under.
    epochs: Epochs,
}

/// The epochs that log files name. Nobody signs that, but every rotation
/// has an entry that names its epoch.
#[derive(Debug, Clone)]
enum Epochs {
    Named(BTreeSet<u64>),
    /// The log was not read whole, so a file left out may name any.
    Unknown,
}

impl Default for Epochs {
    fn default() -> Self {
        Self::Named(BTreeSet::new())
    }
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
    /// not hold. Over a limit it holds the log files and index versions of
    /// the lowest positions, and the chain links of the newest epochs, which
    /// lead back to the older ones. Chain links of an epoch no log file
    /// names are left out.
    pub fn refresh(&mut self, files: &(impl StoreFiles + ?Sized), limits: &Limits) -> Result<()> {
        let mut next = Self::default();
        let mut bytes = 0_u64;
        for area in [Area::Log, Area::Chain, Area::Index] {
            let limit = limits.files(area);
            let most = match area {
                Area::Log => limits.log_bytes(),
                _ => limits.bytes,
            };
            let mut count = 0_usize;
            let mut first: BTreeMap<FilePath, u64> = BTreeMap::new();
            files.list(area, &mut |path, size| {
                if matches!(path, FilePath::Chain { epoch, .. } if !next.names(epoch)) {
                    return;
                }
                if size > size_limit(&path) {
                    next.oversized.insert(path);
                    return;
                }
                count += 1;
                first.insert(path, size);
                if first.len() > limit {
                    if area == Area::Chain {
                        first.pop_first();
                    } else {
                        first.pop_last();
                    }
                }
            })?;
            let mut whole = count <= limit;
            if count >= limit.div_ceil(2) {
                next.filling.push(Filling::Files {
                    area,
                    used: count as u64,
                    limit: limit as u64,
                });
            }
            let mut first: Vec<(FilePath, u64)> = first.into_iter().collect();
            if area == Area::Chain {
                first.reverse();
            }
            for (path, size) in first {
                if bytes + size > most {
                    whole = false;
                    break;
                }
                bytes += size;
                let held = self.files.remove(&path);
                match held.map_or_else(|| files.read(&path), |held| Ok(Some(held)))? {
                    Some(read) => {
                        next.files.insert(path, read);
                    }
                    None => {
                        next.damaged.insert(path);
                    }
                }
            }
            next.over |= !whole;
            if area == Area::Log {
                next.epochs = if whole {
                    let named = next.area(Area::Log);
                    Epochs::Named(
                        named
                            .filter_map(|(_, bytes)| epoch_of(bytes).ok())
                            .collect(),
                    )
                } else {
                    Epochs::Unknown
                };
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

    /// Whether a log file may be sealed under keys of `epoch`.
    pub fn names(&self, epoch: u64) -> bool {
        match &self.epochs {
            Epochs::Named(epochs) => epochs.contains(&epoch),
            Epochs::Unknown => true,
        }
    }

    /// Whether every log file was read.
    pub const fn log_whole(&self) -> bool {
        matches!(self.epochs, Epochs::Named(_))
    }

    /// The epochs that the log files `sets` open start, whoever signed
    /// them.
    pub fn introductions(
        &self,
        ids: StoreIds,
        sets: &BTreeMap<u64, Vec<EpochKeys>>,
    ) -> Introductions {
        let mut by_commitment: BTreeMap<(u64, Hash), BTreeSet<Hash>> = BTreeMap::new();
        for (_, bytes) in self.area(Area::Log) {
            let Ok(sealed_under) = epoch_of(bytes) else {
                continue;
            };
            for keys in sets.get(&sealed_under).into_iter().flatten() {
                let Ok(envelope) = unseal(ids, keys, bytes) else {
                    continue;
                };
                if let Ok(Entry {
                    body:
                        Body::StoreEpoch {
                            store,
                            epoch,
                            names_commit,
                            ..
                        },
                    ..
                }) = envelope.open()
                    && store == ids.store
                    && epoch == sealed_under
                {
                    by_commitment
                        .entry((epoch, names_commit))
                        .or_default()
                        .insert(envelope.hash());
                }
            }
        }
        Introductions {
            store: ids.store,
            by_commitment,
        }
    }

    /// A hash over the names of the log files and this release, which may
    /// read entries that another one cannot.
    pub fn log_files(&self) -> Hash {
        let names: Vec<String> = std::iter::once(env!("CARGO_PKG_VERSION").to_owned())
            .chain(self.area(Area::Log).map(|(path, _)| path.to_string()))
            .collect();
        Hash::of(names.join("\n").as_bytes())
    }

    /// The chain links that parse, with the epoch each leads back from.
    pub fn links(&self) -> Vec<(u64, Chain)> {
        self.area(Area::Chain)
            .filter_map(|(path, bytes)| parse_link(path, bytes))
            .collect()
    }
}

/// The log entries that start an epoch and are sealed under the keys they
/// commit to, as every rotation is. That a planted file opens with planted
/// keys says nothing for the keys.
pub(super) struct Introductions {
    store: Id,
    by_commitment: BTreeMap<(u64, Hash), BTreeSet<Hash>>,
}

impl Introductions {
    /// The entries that bring in `keys` as those of `epoch`.
    pub fn of(&self, epoch: u64, keys: &EpochKeys) -> impl Iterator<Item = &Hash> {
        let commitment = names_commitment(self.store, epoch, &keys.names);
        self.by_commitment
            .get(&(epoch, commitment))
            .into_iter()
            .flatten()
    }

    /// Whether any entry brings them in.
    pub fn any(&self, epoch: u64, keys: &EpochKeys) -> bool {
        self.of(epoch, keys).next().is_some()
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

/// Every key set that `held` and the chain links lead to, by epoch.
pub(super) fn key_sets(
    store: Id,
    held: &[HeldKeys],
    links: &[(u64, Chain)],
) -> BTreeMap<u64, Vec<EpochKeys>> {
    let mut by_epoch: BTreeMap<u64, Vec<&Chain>> = BTreeMap::new();
    for (epoch, link) in links {
        by_epoch.entry(*epoch).or_default().push(link);
    }
    let mut sets: BTreeMap<u64, Vec<EpochKeys>> = BTreeMap::new();
    let mut open = held.to_vec();
    while let Some(HeldKeys { epoch, keys }) = open.pop() {
        let known = sets.entry(epoch).or_default();
        if known.contains(&keys) {
            continue;
        }
        if let Some(previous) = epoch.checked_sub(1) {
            for link in by_epoch.get(&epoch).into_iter().flatten() {
                if let Ok(keys) = open_chain(store, epoch, &keys, link) {
                    open.push(HeldKeys {
                        epoch: previous,
                        keys,
                    });
                }
            }
        }
        known.push(keys);
    }
    sets
}
