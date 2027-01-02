// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! Administering stores from the apps: creating them, settling their
//! pending wrap-keys and rotate-epoch actions, rekeying, purging classic
//! wrappings and listing what a user who lost access could still know.
//!
//! The rules live in `pasejo-admin` and the sequences in `pasejo-client`,
//! which the CLI calls as well; this module holds the key rings the device
//! keeps for the unlock period in step with what those calls change.

use std::collections::BTreeMap;
use std::sync::Arc;

use pasejo_admin::stores::{EntryKind as AdminEntryKind, exposed, needs_lookup};
use pasejo_client::keys::KeyRing;
use pasejo_client::store::{Changes, Created};
use pasejo_protocol::Id;

use super::{Device, Inner, Opened, parse_id};
use crate::admin::{ActionOutcome, AdminRefusal};
use crate::error::{MobileError, WriteRefusal};
use crate::keys::{DecryptionIdentity, Shared};
use crate::{StoreView, admin};

/// The kind of a store entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum EntryKind {
    Secret,
    Otp,
    Passkey,
}

impl From<AdminEntryKind> for EntryKind {
    fn from(kind: AdminEntryKind) -> Self {
        match kind {
            AdminEntryKind::Secret => Self::Secret,
            AdminEntryKind::Otp => Self::Otp,
            AdminEntryKind::Passkey => Self::Passkey,
        }
    }
}

/// An entry a user who lost access may still know.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ExposedEntry {
    /// `None` when the store's index no longer holds the entry.
    pub kind: Option<EntryKind>,
    pub id: String,
    /// `None` when the store's index no longer holds the entry.
    pub name: Option<String>,
    /// The relying party of a passkey.
    pub rp_id: Option<String>,
}

/// What to rotate after `user` lost access to a store.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct RotationView {
    pub user: String,
    /// When the access ended, in milliseconds since the epoch; `None`
    /// while it lasts, and then `entries` is empty.
    pub ended: Option<u64>,
    /// Every passkey the store holds, since pasejo cannot rotate one, and
    /// the other entries the user fetched, unless rewritten since.
    pub entries: Vec<ExposedEntry>,
}

/// What a purge of a store's classic wrappings did.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PurgeResult {
    /// The store's pending actions, settled first.
    pub settled: Vec<ActionOutcome>,
    /// The entries rewritten under the current epoch.
    pub rewritten: u64,
    /// The classic wrappings the server deleted.
    pub wrappings: u64,
    /// The object versions the server deleted.
    pub objects: u64,
}

fn identities(identity: Option<&Arc<DecryptionIdentity>>) -> Vec<Box<dyn age::Identity>> {
    identity
        .map(|identity| Box::new(Shared(Arc::clone(identity))) as Box<dyn age::Identity>)
        .into_iter()
        .collect()
}

/// The number of entries `index` holds.
fn entries(index: &pasejo_protocol::store::IndexPlain) -> u64 {
    (index.secrets.len() + index.otp.len() + index.passkeys.len()) as u64
}

impl Inner {
    /// Refuses store administration that needs the stores unlocked from the
    /// server: locked, after the unlock period, or open from the offline
    /// copy.
    fn unlocked_online(&mut self) -> Result<(), MobileError> {
        self.expire()?;
        if self.offline.is_some() {
            return Err(WriteRefusal::Offline.into());
        }
        if self.unlocked_at.is_none() {
            return Err(MobileError::Locked);
        }
        Ok(())
    }

    /// The rings this device holds, for a client call that may change them.
    fn held_rings(&self) -> BTreeMap<Id, KeyRing> {
        self.stores
            .iter()
            .map(|(store, opened)| (*store, opened.ring.clone()))
            .collect()
    }

    /// Takes the rings a client call left in `rings`, whether it succeeded
    /// or failed, for the stores this device holds, and returns the stores
    /// whose epoch moved. Their old rings write nothing any more.
    fn take_rings(&mut self, rings: BTreeMap<Id, KeyRing>) -> Vec<Id> {
        let mut moved = Vec::new();
        for (store, ring) in rings {
            if let Some(opened) = self.stores.get_mut(&store)
                && opened.ring.current != ring.current
            {
                opened.ring = ring;
                moved.push(store);
            }
        }
        moved
    }

    /// Fetches the indexes of `stores`, so the next write builds on what a
    /// client call committed. A failure is left to that write, which
    /// fetches the index again on a conflict; the call's own result matters
    /// more to the caller.
    fn refresh_indexes(&mut self, stores: impl IntoIterator<Item = Id>) {
        for store in stores {
            let _ = self.fresh(store);
        }
    }

    /// Forgets everything this device holds of a deleted store.
    fn forget_store(&mut self, store: Id) {
        self.stores.remove(&store);
        self.state.pins.remove(&store);
        self.state.offline.retain(|record| record.store != store);
        self.state.journal.remove(&store);
    }

    /// Runs `work` with the client, the freshly verified log, the policy in
    /// force and this device's facts, keeping the log it leaves.
    fn with_log<T>(
        &mut self,
        work: impl FnOnce(
            &pasejo_client::Client,
            &mut pasejo_protocol::log::OrgLog,
            &pasejo_protocol::policy::Policy,
            pasejo_protocol::policy::ClientFacts,
        ) -> pasejo_client::Result<T>,
    ) -> Result<pasejo_client::Result<T>, MobileError> {
        let mut log = self.fetch_log()?.clone();
        let policy = self.merged(&log);
        let facts = self.facts();
        let result = work(&self.client, &mut log, &policy, facts);
        self.state.log = log.entries().to_vec();
        self.log = Some(log);
        Ok(result)
    }
}

#[uniffi::export]
#[allow(clippy::needless_pass_by_value, clippy::significant_drop_tightening)]
impl Device {
    /// Creates a store labelled `label`, with this device's user as its
    /// admin, and holds its keys at once, so the store is writable. The
    /// policy in force decides, since creating a store changes the
    /// organization.
    ///
    /// # Errors
    ///
    /// `Locked` unless the stores are unlocked from the server, `Write`
    /// with `Offline` while open from the offline copy, `Admin` with
    /// `EmptyLabel` for a blank label, `Policy` when the policy forbids
    /// changing the organization, and like every call otherwise.
    pub fn create_store(&self, label: String) -> Result<StoreView, MobileError> {
        let label = label.trim().to_owned();
        if label.is_empty() {
            return Err(AdminRefusal::EmptyLabel.into());
        }
        let mut inner = self.lock_inner();
        inner.unlocked_online()?;
        let created = inner.with_log(|client, log, policy, facts| {
            client.create_store(log, policy, facts, &label)
        })?;
        let Created { ring, snapshot, .. } = inner.checked(created)?;
        let store = ring.store;
        if let Some(pin) = snapshot.pin() {
            inner.state.pins.insert(store, pin);
        }
        inner.stores.insert(store, Opened { ring, snapshot });
        let id = store.to_string();
        inner
            .views()
            .into_iter()
            .find(|view| view.id == id)
            .ok_or(MobileError::NotFound)
    }

    /// Runs the pending actions of `store`, or of every store with `None`:
    /// wrapping keys for newly entitled devices, and a new epoch once
    /// someone lost access. The keys this device holds are used first;
    /// `identity` opens the keys of a store it does not hold, so a phone
    /// whose identity needs the person passes it only when the stores are
    /// locked. Every store whose epoch moves stays open under its new keys.
    ///
    /// # Errors
    ///
    /// `Policy` when the policy in force forbids changing the
    /// organization, the identity's own failure when it refuses, and like
    /// every call otherwise; a failing action is reported in its outcome
    /// and the rest still run.
    pub fn run_store_actions(
        &self,
        store: Option<String>,
        identity: Option<Arc<DecryptionIdentity>>,
    ) -> Result<Vec<ActionOutcome>, MobileError> {
        let store = store.as_deref().map(parse_id).transpose()?;
        let server_key = self.checkpoint_key()?;
        let identities = identities(identity.as_ref());
        let mut inner = self.lock_inner();
        inner.expire()?;
        let mut rings = inner.held_rings();
        let settled = inner.with_log(|client, log, policy, facts| {
            client.settle(
                log,
                policy,
                facts,
                &mut rings,
                &identities,
                &server_key,
                store,
            )
        })?;
        let moved = inner.take_rings(rings);
        inner.refresh_indexes(moved);
        let outcomes = match settled {
            Err(error) => {
                if let Some(failure) = identity
                    .as_ref()
                    .and_then(|identity| identity.take_failure())
                {
                    return Err(failure);
                }
                return inner.checked(Err(error));
            }
            Ok(outcomes) => outcomes,
        };
        Ok(outcomes.into_iter().map(ActionOutcome::from).collect())
    }

    /// Rewrites every entry of `store` under its current epoch, and returns
    /// how many it rewrote. It is a write, so it runs the checks and the
    /// conflict handling of every write.
    ///
    /// # Errors
    ///
    /// Fails like [`Device::set_secret`].
    pub fn rekey_store(&self, store: String) -> Result<u64, MobileError> {
        let store = parse_id(&store)?;
        let mut inner = self.lock_inner();
        inner.writable(store)?;
        let changes = Changes::rekey(&inner.snapshot(store)?.plain);
        let (_, next) = inner.commit(store, &changes)?;
        Ok(entries(&next.plain))
    }

    /// Retires every wrapping of `store`'s keys that a classic key opens:
    /// settles the store, rewrites every entry under the current epoch and
    /// asks the server to delete the classic wrappings of all epochs and
    /// the object versions sealed under an epoch they exposed. The store
    /// stays open under its new keys.
    ///
    /// # Errors
    ///
    /// `Locked` unless the store is unlocked from the server, `Admin` with
    /// `ClassicKeys` while classic keys are entitled to the store and
    /// `PurgePending` when the server still finds classic wrappings or
    /// older entries, `Refused` when another writer changed the store
    /// meanwhile, `Policy` when the policy forbids changing the
    /// organization, and like every call otherwise.
    pub fn purge_store(
        &self,
        store: String,
        identity: Option<Arc<DecryptionIdentity>>,
    ) -> Result<PurgeResult, MobileError> {
        let store = parse_id(&store)?;
        let server_key = self.checkpoint_key()?;
        let identities = identities(identity.as_ref());
        let mut inner = self.lock_inner();
        inner.unlocked_online()?;
        if !inner.stores.contains_key(&store) {
            return Err(MobileError::NotFound);
        }
        let mut rings = inner.held_rings();
        let pinned = inner.state.pins.get(&store).copied();
        let purged = inner.with_log(|client, log, policy, facts| {
            client.purge_classic(
                log,
                policy,
                facts,
                &mut rings,
                &identities,
                &server_key,
                store,
                pinned,
            )
        })?;
        inner.take_rings(rings);
        let purge = match purged {
            Err(error) => {
                // The entries may be rewritten although the purge failed.
                inner.refresh_indexes([store]);
                if let Some(failure) = identity
                    .as_ref()
                    .and_then(|identity| identity.take_failure())
                {
                    return Err(failure);
                }
                return inner.checked(Err(error));
            }
            Ok(purge) => purge,
        };
        if let Some(pin) = purge.snapshot.pin() {
            inner.state.pins.insert(store, pin);
        }
        let rewritten = entries(&purge.snapshot.plain);
        inner.stores.insert(
            store,
            Opened {
                ring: purge.ring,
                snapshot: purge.snapshot,
            },
        );
        Ok(PurgeResult {
            settled: purge
                .outcomes
                .into_iter()
                .map(ActionOutcome::from)
                .collect(),
            rewritten,
            wrappings: purge.purged.wrappings,
            objects: purge.purged.objects,
        })
    }

    /// What to rotate in `store` after `user` lost access to it. The
    /// server answers admins of the store only.
    ///
    /// # Errors
    ///
    /// `Locked` unless the store is unlocked from the server, and like
    /// every call otherwise.
    pub fn rotation(&self, store: String, user: String) -> Result<RotationView, MobileError> {
        let store = parse_id(&store)?;
        let user = parse_id(&user)?;
        let mut inner = self.lock_inner();
        inner.unlocked_online()?;
        if !inner.stores.contains_key(&store) {
            return Err(MobileError::NotFound);
        }
        inner.fresh(store)?;
        let listed = {
            let log = inner.log.as_ref().ok_or(MobileError::Locked)?;
            let opened = inner.stores.get(&store).ok_or(MobileError::NotFound)?;
            inner
                .client
                .rotation(log, store, user)
                .and_then(|rotation| {
                    let lookup = if needs_lookup(&opened.snapshot.plain) {
                        Some(inner.client.lookup(log, &opened.ring, &opened.snapshot)?)
                    } else {
                        None
                    };
                    Ok((
                        rotation.ended,
                        exposed(&rotation, &opened.snapshot.plain, lookup.as_ref()),
                    ))
                })
        };
        let (ended, entries) = inner.checked(listed)?;
        Ok(RotationView {
            user: user.to_string(),
            ended,
            entries: entries
                .into_iter()
                .map(|item| ExposedEntry {
                    kind: item.kind.map(EntryKind::from),
                    id: item.id.to_string(),
                    name: item.name,
                    rp_id: item.rp_id,
                })
                .collect(),
        })
    }
}

impl Device {
    /// Forgets the held keys, pin and offline records of `store` once its
    /// deletion is recorded.
    pub(crate) fn forget_deleted(&self, change: &admin::OrgChange) -> Result<(), MobileError> {
        if let admin::OrgChange::DeleteStore { store } = change {
            let store = parse_id(store)?;
            self.lock_inner().forget_store(store);
        }
        Ok(())
    }
}
