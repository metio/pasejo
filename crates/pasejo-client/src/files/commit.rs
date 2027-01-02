// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! Writing the next version of a file store.

use std::collections::{BTreeMap, BTreeSet};

use pasejo_protocol::api::Commit;
use pasejo_protocol::encoding::{Bytes, Hash};
use pasejo_protocol::filestore::index::{AdoptError, Parents};
use pasejo_protocol::filestore::merge::{NameConflict, merge_versions, open_version};
use pasejo_protocol::filestore::names::FilePath;
use pasejo_protocol::filestore::sealed;
use pasejo_protocol::rules::stores::check_serialized_commit;
use pasejo_protocol::store::{IndexPlain, LookupPlain, ObjectPlain, sign_index};

use super::access::{Created, StoreFiles};
use super::limits::size_limit;
use super::open::{Inputs, Seat};
use super::refusal::{Refusal, Removable};
use super::store::{FileStore, Judged, refusal_of};
use crate::error::{Error, Result};
use crate::opened::{Access, Block, Committed, ReadOnly};
use crate::store::{Basis, Changes, Draft, Kind, draft_on, entries, lookup_text};
use crate::transport::{DeviceIdentity, system_clock};

/// A file to write.
pub(super) type Write = (FilePath, Vec<u8>);

/// Carries out `writes` in order, the one that puts the others in force
/// last. When one fails, the files this call created go away again.
pub(super) fn carry_out(files: &mut impl StoreFiles, writes: &[Write]) -> Result<()> {
    let mut created: Vec<FilePath> = Vec::new();
    for (at, (path, bytes)) in writes.iter().enumerate() {
        match files.create(path, bytes) {
            Ok(Created::New) => created.push(*path),
            Ok(Created::Held | Created::Repaired) => {}
            Err(error) => {
                // The last file may stand although writing it failed, and
                // then it needs the others.
                let in_force = at + 1 == writes.len() && !matches!(files.read(path), Ok(None));
                if !in_force {
                    for path in created.iter().rev() {
                        // What stays is a file nothing refers to.
                        let _ = files.remove(path);
                    }
                }
                return Err(error);
            }
        }
    }
    Ok(())
}

/// The name an entry called `name` has after the renames of `changes`.
fn renamed(changes: &Changes, kind: Kind, name: &str) -> String {
    changes
        .renames
        .iter()
        .fold(name.to_owned(), |name, (of, from, to)| {
            if *of == kind && *from == name {
                to.clone()
            } else {
                name
            }
        })
}

/// The entries that have to part from an object another name keeps: all but
/// the first of each group, in the order of kind and name.
fn sharing(conflicts: &[NameConflict]) -> BTreeSet<(Kind, String)> {
    conflicts
        .iter()
        .filter_map(|conflict| match conflict {
            NameConflict::SharedId { names, .. } => {
                Some(names.iter().cloned().collect::<BTreeSet<_>>())
            }
            _ => None,
        })
        .flat_map(|names| names.into_iter().skip(1))
        .collect()
}

/// What the next version goes on from.
struct Next {
    parents: Parents,
    plain: IndexPlain,
    conflicts: Vec<NameConflict>,
}

impl Next {
    fn hashes(&self) -> Vec<Hash> {
        self.parents
            .prev
            .into_iter()
            .chain(self.parents.merges.iter().copied())
            .collect()
    }
}

impl<F: StoreFiles> FileStore<F> {
    /// Takes in what others wrote since the store was opened, without asking
    /// for its keys again. The caller holds the store's lock.
    ///
    /// # Errors
    ///
    /// Fails with [`Refusal::OpenAgain`] when the store has newer keys, and
    /// like an opening. The store stays as it was.
    pub fn refresh(&mut self) -> Result<()> {
        let (inputs, judged) = self.judge_again()?;
        self.inputs = inputs;
        self.judged = judged;
        Ok(())
    }

    /// Judges the files as they stand now, with the keys held.
    fn judge_again(&self) -> Result<(Inputs, Judged)> {
        let mut inputs = self.inputs.clone();
        inputs.loaded.refresh(&self.files, &inputs.limits)?;
        let held = inputs.held.len();
        let log = inputs
            .open_log(inputs.trust.head)
            .map_err(|refusal| match refusal {
                sealed::Refusal::MissingKeys { .. } => Refusal::OpenAgain,
                refusal => Refusal::of_log(refusal, held),
            })?;
        let judged = Judged::new(&mut inputs, log)?;
        let known = &self.judged.report.unread;
        if judged
            .report
            .unread
            .iter()
            .any(|entry| !known.contains(entry) && !inputs.aside.contains(&entry.file))
        {
            return Err(Refusal::OpenAgain.into());
        }
        Ok((inputs, judged))
    }

    /// The device that writes, while nothing keeps it from writing.
    fn writer(&self, adopt: &[Hash]) -> Result<DeviceIdentity> {
        let state = self.judged.log.log.state();
        match &self.judged.view.access {
            Access::Writable => {}
            Access::ReadOnly(reason) => return Err(Refusal::ReadOnly(*reason).into()),
            Access::Blocked(blocks) => {
                let lifted =
                    |block: &&Block| !adopt.is_empty() && matches!(block, Block::OnlyWaiting(_));
                if let Some(block) = blocks.iter().find(|block| !lifted(block)) {
                    return Err(refusal_of(block, state).into());
                }
            }
        }
        match &self.inputs.seat {
            Seat::Device(device) => Ok(device.clone()),
            Seat::Keyholder { .. } => Err(Refusal::ReadOnly(ReadOnly::Keyholder).into()),
        }
    }

    fn next(&self, adopt: &[Hash]) -> Result<Next> {
        let index = &self.judged.index;
        let parents = index.next_parents(adopt).map_err(|error| match error {
            AdoptError::NotWaiting(version) => Refusal::NotWaiting(version),
            AdoptError::OnlyWaiting => {
                Refusal::OnlyWaiting(index.waiting().iter().map(|version| version.hash).collect())
            }
        })?;
        let named = parents
            .prev
            .into_iter()
            .chain(parents.merges.iter().copied());
        let merged = merge_versions(index, named, |version| {
            open_version(&self.judged.log, version).ok()
        });
        Ok(Next {
            parents,
            plain: merged.plain,
            conflicts: merged.conflicts,
        })
    }

    /// The lookup of the next version. What no parent's lookup object says
    /// comes from the objects themselves.
    fn next_lookup(&self, next: &Next, changes: &Changes) -> Result<LookupPlain> {
        let lookup = self.lookup_from(&next.hashes(), &next.plain)?;
        let mut plain = lookup.plain;
        for (kind, name) in lookup.incomplete {
            let replaced = match kind {
                Kind::Secret => changes.secrets.contains_key(&name),
                Kind::Passkey => changes.passkeys.contains_key(&name),
                Kind::Otp => continue,
            };
            let entry = &entries(&next.plain, kind)[&name];
            match self.object(entry)? {
                Some(ObjectPlain::Secret { ref secret }) => {
                    plain
                        .secrets
                        .insert(name, lookup_text(secret, &next.plain.settings));
                }
                Some(ObjectPlain::Passkey { ref passkey }) => {
                    plain.passkeys.insert(name, passkey.lookup());
                }
                None if replaced => {}
                _ => return Err(Refusal::LookupMissing(name).into()),
            }
        }
        Ok(plain)
    }

    /// Adds to `changes` the one-time passwords whose sides differ in the
    /// counter alone and whose highest counter lost, and answers the
    /// conflicts that remain.
    fn settle_counters(
        &self,
        conflicts: Vec<NameConflict>,
        changes: &mut Changes,
    ) -> Result<Vec<NameConflict>> {
        let mut settled = BTreeSet::new();
        for conflict in &conflicts {
            if let NameConflict::Entry {
                kind: Kind::Otp,
                name,
                current: Some(current),
                ..
            } = conflict
            {
                let to = renamed(changes, Kind::Otp, name);
                if changes.otp.contains_key(&to) || settled.contains(name) {
                    continue;
                }
                let Some(otp) = self.furthest(name, &conflicts)? else {
                    continue;
                };
                let counter = match self.object(current)? {
                    Some(ObjectPlain::Otp { ref otp }) => Some(otp.counter),
                    _ => None,
                };
                if counter != Some(otp.counter) {
                    changes.otp.insert(to, Some(otp));
                }
                settled.insert(name.clone());
            }
        }
        Ok(conflicts
            .into_iter()
            .filter(|conflict| match conflict {
                NameConflict::Entry {
                    kind: Kind::Otp,
                    name,
                    ..
                } => !settled.contains(name),
                NameConflict::SharedId { .. } => false,
                _ => true,
            })
            .collect())
    }

    /// The current values of `names`, under those names.
    fn values(
        &self,
        plain: &IndexPlain,
        names: impl IntoIterator<Item = (Kind, String)>,
    ) -> Result<BTreeMap<(Kind, String), ObjectPlain>> {
        let mut values = BTreeMap::new();
        for (kind, name) in names {
            if let Some(entry) = entries(plain, kind).get(&name) {
                let value = self
                    .object(entry)?
                    .ok_or_else(|| Refusal::ObjectMissing(name.clone()))?;
                values.insert((kind, name), value);
            }
        }
        Ok(values)
    }

    /// Writes the next version of the store. The caller holds the store's
    /// lock. A refused write leaves the view as it was, so trying it again
    /// does not pass over a change the caller has not seen.
    pub(super) fn write_version(&mut self, changes: &Changes, adopt: &[Hash]) -> Result<Committed> {
        let (inputs, judged) = self.judge_again()?;
        let inputs = std::mem::replace(&mut self.inputs, inputs);
        let judged = std::mem::replace(&mut self.judged, judged);
        let written = self.write_onto(&judged.view.plain, changes, adopt);
        if written.is_err() {
            self.inputs = inputs;
            self.judged = judged;
        }
        written
    }

    /// Writes `changes`, which the caller made looking at `before`, onto the
    /// versions judged last.
    fn write_onto(
        &mut self,
        before: &IndexPlain,
        changes: &Changes,
        adopt: &[Hash],
    ) -> Result<Committed> {
        let device = self.writer(adopt)?;
        let next = self.next(adopt)?;
        let moved = changes
            .touched()
            .into_iter()
            .chain(changes.rewrite.iter().cloned())
            .find(|(kind, name)| {
                entries(before, *kind).get(name) != entries(&next.plain, *kind).get(name)
            });
        if let Some((_, name)) = moved {
            return Err(Error::ConcurrentChange(name));
        }
        let lookup = self.next_lookup(&next, changes)?;
        let mut changes = changes.clone();
        let renew = sharing(&next.conflicts);
        let settled = self.settle_counters(next.conflicts, &mut changes)?;
        let wanted = changes.rewrite.iter().chain(&renew).cloned();
        let values = self.values(&next.plain, wanted)?;
        let draft = draft_on(
            &self.judged.log.log,
            &self.judged.ring,
            Basis {
                store: self.inputs.ids.store,
                plain: next.plain,
                parents: next.parents,
                lookup,
                renew,
            },
            &changes,
            &values,
            system_clock()(),
        )?;
        let writes = self.writes(&device, draft)?;
        carry_out(&mut self.files, &writes)?;
        if let Some((path, bytes)) = writes.into_iter().next_back() {
            self.inputs.loaded.add(path, bytes);
        }
        let held = self.inputs.held.len();
        let log = self
            .inputs
            .open_log(self.inputs.trust.head)
            .map_err(|refusal| Refusal::of_log(refusal, held))?;
        self.judged = Judged::new(&mut self.inputs, log)?;
        Ok(Committed { settled })
    }

    /// Signs `draft` and answers its files: objects and the lookup object,
    /// then the version that names them.
    fn writes(&self, device: &DeviceIdentity, draft: Draft) -> Result<Vec<Write>> {
        let version = draft.payload.version;
        let commit = Commit {
            index: sign_index(&draft.payload, device.id, &*device.signer)?,
            lookup: draft.lookup.map(Bytes),
            objects: draft.objects,
        };
        let mut writes: Vec<Write> = Vec::new();
        for object in &commit.objects {
            let path = FilePath::Object {
                id: object.id,
                version: object.version,
                file: Hash::of(&object.ciphertext.0),
            };
            writes.push((path, object.ciphertext.0.clone()));
        }
        if let Some(Bytes(lookup)) = &commit.lookup {
            let file = Hash::of(lookup);
            writes.push((FilePath::Lookup { file }, lookup.clone()));
        }
        let bytes = serde_json::to_vec(&commit.index)
            .map_err(|error| Error::verification(error.to_string()))?;
        let room = self
            .inputs
            .loaded
            .has_room(bytes.len() as u64, &self.inputs.limits);
        let file = Hash::of(&bytes);
        writes.push((FilePath::Index { version, file }, bytes));
        for (path, bytes) in &writes {
            let (size, limit) = (bytes.len() as u64, size_limit(path));
            if size > limit {
                return Err(Refusal::TooLarge {
                    part: path.to_string(),
                    size,
                    limit,
                }
                .into());
            }
        }
        if !room {
            return Err(Refusal::TooManyFiles(Removable::default()).into());
        }
        check_serialized_commit(&self.judged.log.log, &self.judged.index, &commit).map_err(
            |refusal| Error::verification(format!("the version this device built: {refusal}")),
        )?;
        Ok(writes)
    }
}
