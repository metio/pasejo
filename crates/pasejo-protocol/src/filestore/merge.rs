// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! Merging concurrent index versions by name.
//!
//! A merge works on index entries (identifier, version and hash of an
//! object) and never on values, so it needs the names key only. It never
//! fails: where two versions changed one name differently, one value becomes
//! current by a fixed rule and the other is reported with the version that
//! holds it. No clock takes part, and every device that merges the same
//! versions gets the same result.

use std::collections::{BTreeMap, BTreeSet};

use super::index::{Index, Version};
use super::sealed::Opened;
use crate::Error;
use crate::encoding::{Hash, Id};
use crate::store::{IndexEntry, IndexPlain, open_index};

/// The kind of a named entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Kind {
    Secret,
    Otp,
    Passkey,
}

/// A value of a setting that did not become current.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Setting {
    Label(String),
    UriKeys(Vec<String>),
    UsernameKeys(Vec<String>),
    Passkeys(Option<bool>),
}

/// Something two versions changed differently.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NameConflict {
    /// `current` is the merged value of the name and `other` the one that
    /// lost, which the version `version` holds; `None` is a deletion.
    Entry {
        kind: Kind,
        name: String,
        current: Option<IndexEntry>,
        other: Option<IndexEntry>,
        version: Hash,
    },
    /// The store's label or a setting lost the value `other`, which the
    /// version `version` holds.
    Setting { other: Setting, version: Hash },
    /// Several names hold one object, as after a rename on one side and an
    /// edit on the other. The next writer gives all but one a new
    /// identifier.
    SharedId { id: Id, names: Vec<(Kind, String)> },
}

/// A merged index.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Merged {
    pub plain: IndexPlain,
    pub conflicts: Vec<NameConflict>,
    /// The versions whose index did not decrypt. Each counts as having
    /// changed nothing, so it does not close the store.
    pub unreadable: Vec<Hash>,
}

/// Decrypts the index of `version` with the keys of `log`.
///
/// # Errors
///
/// Fails when the version names an epoch the log lacks or does not decrypt.
pub fn open_version(log: &Opened, version: &Version) -> Result<IndexPlain, Error> {
    let payload = &version.payload;
    let keys = usize::try_from(payload.epoch)
        .ok()
        .and_then(|epoch| log.keys.get(epoch))
        .ok_or(Error::Decryption)?;
    open_index(
        payload.store,
        payload.epoch,
        payload.version,
        &keys.names,
        &payload.index.0,
    )
}

/// Merges the tips of the view. `None` when nothing counts, which does not
/// mean that the store is empty: see [`super::index::View`].
#[must_use]
pub fn merge(index: &Index, open: impl FnMut(&Version) -> Option<IndexPlain>) -> Option<Merged> {
    let tips = index.tip_hashes();
    (!tips.is_empty()).then(|| merge_versions(index, tips, open))
}

/// Merges `versions`, such as the parents of a version that adopts waiting
/// ones.
///
/// They are taken by descending number, then by hash. Each step compares
/// with the merge of the newest versions both sides were built on, which the
/// same rule produces, or with an empty index when they share none.
#[must_use]
pub fn merge_versions(
    index: &Index,
    versions: impl IntoIterator<Item = Hash>,
    mut open: impl FnMut(&Version) -> Option<IndexPlain>,
) -> Merged {
    let goal = index.newest(versions);
    let mut unreadable = BTreeSet::new();
    let mut plains: BTreeMap<Hash, Option<IndexPlain>> = BTreeMap::new();
    let mut done: BTreeMap<BTreeSet<Hash>, Merged> = BTreeMap::new();
    // Every set a merge needs lies among the ancestors of the one that
    // needs it, so the work ends. A list instead of recursion keeps a long
    // history off the call stack.
    let mut open_sets = vec![goal.clone()];
    while let Some(set) = open_sets.last().cloned() {
        if done.contains_key(&set) {
            open_sets.pop();
            continue;
        }
        let steps = steps(index, &set);
        let mut needed: Vec<BTreeSet<Hash>> = Vec::new();
        for step in &steps {
            let plain = plains
                .entry(step.version)
                .or_insert_with(|| index.get(&step.version).and_then(&mut open));
            if plain.is_none() {
                unreadable.insert(step.version);
                needed.push(parents(index, step.version));
            }
            needed.push(step.base.clone());
        }
        needed.retain(|set| !done.contains_key(set));
        if !needed.is_empty() {
            open_sets.append(&mut needed);
            continue;
        }
        let plain_of = |set: &BTreeSet<Hash>| done.get(set).map(|merged| merged.plain.clone());
        let mut merging: Option<Merging> = None;
        for step in steps {
            let plain = plains
                .get(&step.version)
                .cloned()
                .flatten()
                .or_else(|| plain_of(&parents(index, step.version)))
                .unwrap_or_default();
            let base = plain_of(&step.base).unwrap_or_default();
            merging = Some(match merging {
                None => Merging::new(step.version, plain),
                Some(merging) => merging.absorb(&base, step.version, plain),
            });
        }
        open_sets.pop();
        done.insert(set, merging.map_or_default(Merging::finish));
    }
    let mut merged = done.remove(&goal).unwrap_or_default();
    merged.unreadable = unreadable.into_iter().collect();
    merged
}

/// The versions `version` was built on, without those another was built on.
fn parents(index: &Index, version: Hash) -> BTreeSet<Hash> {
    index.newest(index.get(&version).into_iter().flat_map(Version::parents))
}

/// One version to take into a merge, and what it is compared with.
struct Step {
    version: Hash,
    base: BTreeSet<Hash>,
}

fn steps(index: &Index, set: &BTreeSet<Hash>) -> Vec<Step> {
    let mut taken: BTreeSet<Hash> = BTreeSet::new();
    index
        .merge_order(set)
        .into_iter()
        .map(|version| {
            let lineage = index.lineage([version]);
            let base = index.newest(taken.intersection(&lineage).copied());
            taken.extend(lineage);
            Step { version, base }
        })
        .collect()
}

/// What decides where a value came from.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Slot {
    Name(Kind, String),
    Label,
    UriKeys,
    UsernameKeys,
    Passkeys,
}

/// The entries of one kind, by name.
type Entries = BTreeMap<String, IndexEntry>;

/// A merge in progress: the value of everything so far, and for each value
/// taken from a later version than the first, which one.
struct Merging {
    plain: IndexPlain,
    first: Hash,
    origins: BTreeMap<Slot, Hash>,
    conflicts: Vec<NameConflict>,
}

/// Which side's value a slot takes.
enum Taken {
    Ours,
    Theirs,
    /// Both changed it; the flag says whether ours becomes current.
    Conflict {
        ours: bool,
    },
}

fn decide<T: PartialEq>(base: &T, ours: &T, theirs: &T, prefer_ours: bool) -> Taken {
    if ours == theirs || theirs == base {
        Taken::Ours
    } else if ours == base {
        Taken::Theirs
    } else {
        Taken::Conflict { ours: prefer_ours }
    }
}

/// How much a store refuses passkeys under a setting.
const fn restriction(setting: Option<bool>) -> u8 {
    match setting {
        Some(false) => 2,
        None => 1,
        Some(true) => 0,
    }
}

impl Merging {
    const fn new(version: Hash, plain: IndexPlain) -> Self {
        Self {
            plain,
            first: version,
            origins: BTreeMap::new(),
            conflicts: Vec::new(),
        }
    }

    fn origin(&self, slot: &Slot) -> Hash {
        self.origins.get(slot).copied().unwrap_or(self.first)
    }

    /// Settles one slot. Returns the value that lost and its version when
    /// both sides changed it.
    fn settle<T: PartialEq + Clone>(
        &mut self,
        slot: Slot,
        version: Hash,
        (base, ours, theirs): (&T, &mut T, T),
        prefer_ours: bool,
    ) -> Option<(T, Hash)> {
        match decide(base, ours, &theirs, prefer_ours) {
            Taken::Ours => None,
            Taken::Conflict { ours: true } => Some((theirs, version)),
            taken @ (Taken::Theirs | Taken::Conflict { ours: false }) => {
                let lost = (std::mem::replace(ours, theirs), self.origin(&slot));
                self.origins.insert(slot, version);
                matches!(taken, Taken::Conflict { .. }).then_some(lost)
            }
        }
    }

    /// Takes in `theirs`, the index of `version`, compared with `base`.
    fn absorb(mut self, base: &IndexPlain, version: Hash, theirs: IndexPlain) -> Self {
        let mut ours = std::mem::take(&mut self.plain);
        self.names(
            Kind::Secret,
            version,
            (&base.secrets, &mut ours.secrets, &theirs.secrets),
        );
        self.names(Kind::Otp, version, (&base.otp, &mut ours.otp, &theirs.otp));
        self.names(
            Kind::Passkey,
            version,
            (&base.passkeys, &mut ours.passkeys, &theirs.passkeys),
        );
        let label = self
            .settle(
                Slot::Label,
                version,
                (&base.label, &mut ours.label, theirs.label),
                true,
            )
            .map(|(other, version)| (Setting::Label(other), version));
        let (base, settings, theirs) = (&base.settings, &mut ours.settings, theirs.settings);
        let uri_keys = self
            .settle(
                Slot::UriKeys,
                version,
                (&base.uri_keys, &mut settings.uri_keys, theirs.uri_keys),
                true,
            )
            .map(|(other, version)| (Setting::UriKeys(other), version));
        let username_keys = self
            .settle(
                Slot::UsernameKeys,
                version,
                (
                    &base.username_keys,
                    &mut settings.username_keys,
                    theirs.username_keys,
                ),
                true,
            )
            .map(|(other, version)| (Setting::UsernameKeys(other), version));
        let stricter = restriction(settings.passkeys) >= restriction(theirs.passkeys);
        let passkeys = self
            .settle(
                Slot::Passkeys,
                version,
                (&base.passkeys, &mut settings.passkeys, theirs.passkeys),
                stricter,
            )
            .map(|(other, version)| (Setting::Passkeys(other), version));
        self.conflicts.extend(
            [label, uri_keys, username_keys, passkeys]
                .into_iter()
                .flatten()
                .map(|(other, version)| NameConflict::Setting { other, version }),
        );
        self.plain = ours;
        self
    }

    fn names(
        &mut self,
        kind: Kind,
        version: Hash,
        (base, ours, theirs): (&Entries, &mut Entries, &Entries),
    ) {
        let names: BTreeSet<String> = ours.keys().chain(theirs.keys()).cloned().collect();
        for name in names {
            let mut current = ours.get(&name).cloned();
            // A value wins over a deletion, and otherwise the version taken
            // first.
            let prefer_ours = current.is_some();
            let lost = self.settle(
                Slot::Name(kind, name.clone()),
                version,
                (
                    &base.get(&name).cloned(),
                    &mut current,
                    theirs.get(&name).cloned(),
                ),
                prefer_ours,
            );
            if let Some((other, version)) = lost {
                self.conflicts.push(NameConflict::Entry {
                    kind,
                    name: name.clone(),
                    current: current.clone(),
                    other,
                    version,
                });
            }
            match current {
                Some(entry) => ours.insert(name, entry),
                None => ours.remove(&name),
            };
        }
    }

    fn finish(mut self) -> Merged {
        // A later step may have replaced the value an earlier conflict
        // settled on.
        for conflict in &mut self.conflicts {
            if let NameConflict::Entry {
                kind,
                name,
                current,
                ..
            } = conflict
            {
                let entries = match kind {
                    Kind::Secret => &self.plain.secrets,
                    Kind::Otp => &self.plain.otp,
                    Kind::Passkey => &self.plain.passkeys,
                };
                *current = entries.get(name).cloned();
            }
        }
        self.conflicts.retain(|conflict| {
            !matches!(conflict, NameConflict::Entry { current, other, .. } if current == other)
        });
        let mut holders: BTreeMap<Id, Vec<(Kind, String)>> = BTreeMap::new();
        for (kind, entries) in [
            (Kind::Secret, &self.plain.secrets),
            (Kind::Otp, &self.plain.otp),
            (Kind::Passkey, &self.plain.passkeys),
        ] {
            for (name, entry) in entries {
                holders
                    .entry(entry.id)
                    .or_default()
                    .push((kind, name.clone()));
            }
        }
        self.conflicts.extend(
            holders
                .into_iter()
                .filter(|(_, names)| names.len() > 1)
                .map(|(id, names)| NameConflict::SharedId { id, names }),
        );
        Merged {
            plain: self.plain,
            conflicts: self.conflicts,
            unreadable: Vec::new(),
        }
    }
}
