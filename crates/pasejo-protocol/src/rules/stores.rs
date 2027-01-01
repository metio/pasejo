// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! Rules for stores: who reads and writes them, which wrappings and chain
//! links they accept, and which commits.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use super::{Refusal, RuleResult, require_fresh};
use crate::api::{ChainLink, Commit, ErrorCode, Wrapping, WrappingUpload};
use crate::envelope::Envelope;
use crate::log::{OrgLog, Recipients, StoreRole, StoreState};
use crate::store::IndexPayload;
use crate::{Hash, Id, Millis};

/// Object versions kept per identifier.
pub const HISTORY: u64 = 10;
/// Largest accepted object ciphertext.
pub const MAX_OBJECT: usize = 1 << 20;
/// Largest accepted wrapping ciphertext.
pub const MAX_WRAPPING: usize = 64 * 1024;

/// A store's current version and the hash of its current index, which a
/// commit must name as its predecessor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StoreHead {
    pub version: u64,
    pub index_hash: Option<Hash>,
}

/// An index version as it was committed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndexVersion {
    pub envelope: Envelope,
    pub time: Millis,
}

#[must_use]
pub fn unknown_store() -> Refusal {
    Refusal::new(ErrorCode::UnknownStore, "unknown store")
}

/// The current epoch of `store`, if the log names one.
#[must_use]
pub fn current_epoch(log: &OrgLog, store: Id) -> Option<u64> {
    log.state()
        .stores
        .get(&store)
        .and_then(StoreState::current_epoch)
}

/// The devices entitled to `store` now, or `unknown_store`.
pub fn entitled(log: &OrgLog, store: Id, now: Millis) -> RuleResult<Recipients> {
    match log.state().stores.get(&store) {
        Some(state) if !state.deleted => Ok(log.state().entitled(store, now)),
        _ => Err(unknown_store()),
    }
}

/// Requires `device` to hold `store`'s keys now: full keys, or at least the
/// names key.
pub fn require_keys(
    log: &OrgLog,
    device: Id,
    store: Id,
    now: Millis,
    full: bool,
) -> RuleResult<()> {
    let recipients = entitled(log, store, now)?;
    let allowed =
        recipients.full.contains(&device) || (!full && recipients.names_only.contains(&device));
    if allowed {
        Ok(())
    } else {
        Err(Refusal::forbidden("this device may not read this store"))
    }
}

/// Whether `user` administers `store` now.
#[must_use]
pub fn store_admin(log: &OrgLog, user: Option<Id>, store: Id, now: Millis) -> bool {
    user.is_some_and(|user| log.state().store_role(store, user, now) == Some(StoreRole::Admin))
}

/// Checks that each wrapping goes to a device entitled to what it carries.
pub fn check_targets(recipients: &Recipients, wrappings: &[WrappingUpload]) -> RuleResult<()> {
    let mut seen = BTreeSet::new();
    for wrapping in wrappings {
        if !seen.insert(wrapping.device) {
            return Err(Refusal::bad_request("a device appears twice"));
        }
        let allowed = recipients.full.contains(&wrapping.device)
            || (!wrapping.full && recipients.names_only.contains(&wrapping.device));
        if !allowed {
            return Err(Refusal::forbidden(
                "a wrapping goes to a device not entitled to it",
            ));
        }
        if wrapping.ciphertext.0.is_empty() || wrapping.ciphertext.0.len() > MAX_WRAPPING {
            return Err(Refusal::bad_request("a wrapping has an invalid size"));
        }
    }
    Ok(())
}

/// Whether wrappings of the organization must be post-quantum: when its log
/// requires them, or when the server requires them of every organization.
#[must_use]
pub const fn post_quantum_required(log: &OrgLog, server_requires: bool) -> bool {
    server_requires || log.state().settings.pq_wrappings
}

/// Refuses classic wrappings while post-quantum ones are required (see
/// [`crate::wrapping::post_quantum`]).
pub fn check_post_quantum(required: bool, wrappings: &[WrappingUpload]) -> RuleResult<()> {
    if required
        && wrappings
            .iter()
            .any(|wrapping| !crate::wrapping::post_quantum(&wrapping.ciphertext.0))
    {
        return Err(Refusal::new(
            ErrorCode::Rejected,
            "post-quantum wrappings are required",
        ));
    }
    Ok(())
}

/// Whether any of `wrappings` opens with a classic key.
#[must_use]
pub fn any_classic(wrappings: &[Wrapping]) -> bool {
    wrappings
        .iter()
        .any(|wrapping| !crate::wrapping::post_quantum(&wrapping.ciphertext.0))
}

/// What a purge of classic wrappings deletes.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PurgePlan {
    /// Every classic wrapping, by epoch and device.
    pub wrappings: Vec<(u64, Id)>,
    /// The epochs a classic wrapping exposed, whose object versions go too.
    pub epochs: BTreeSet<u64>,
}

/// The purge of `store`'s classic wrappings, given all its wrappings and the
/// epochs its latest object versions are sealed under.
///
/// A purge deletes the classic wrappings of every epoch and the object
/// versions sealed under an epoch one of them exposed. Older epoch keys then
/// stay reachable only through the chain from the current epoch, so the
/// current epoch must already be post-quantum, and every latest object
/// version must be sealed under it, or the purge would delete live values.
pub fn purge_plan(
    current: u64,
    wrappings: &[Wrapping],
    latest_epochs: impl IntoIterator<Item = u64>,
) -> RuleResult<PurgePlan> {
    let mut plan = PurgePlan::default();
    for wrapping in wrappings {
        if crate::wrapping::post_quantum(&wrapping.ciphertext.0) {
            continue;
        }
        if wrapping.epoch == current {
            return Err(Refusal::new(
                ErrorCode::Conflict,
                "the current epoch has classic wrappings; rotate the store's keys first",
            ));
        }
        plan.wrappings.push((wrapping.epoch, wrapping.device));
        plan.epochs.insert(wrapping.epoch);
    }
    if latest_epochs.into_iter().any(|epoch| epoch != current) {
        return Err(Refusal::new(
            ErrorCode::Conflict,
            "entries are sealed under an older epoch; rewrite them first",
        ));
    }
    Ok(plan)
}

/// The chain link an epoch upload must store: none for epoch 0, and the
/// link into `epoch` for every later epoch.
pub fn epoch_chain(epoch: u64, chain: Option<&ChainLink>) -> RuleResult<Option<&ChainLink>> {
    match (chain, epoch) {
        (None, 0) => Ok(None),
        (Some(chain), _) if epoch > 0 && chain.epoch == epoch => Ok(Some(chain)),
        _ => Err(Refusal::bad_request(
            "epochs after the first need exactly their chain link",
        )),
    }
}

/// Refuses an uploaded chain link that differs from the one stored for its
/// epoch.
pub fn check_stored_chain(stored: &ChainLink, uploaded: &ChainLink) -> RuleResult<()> {
    if stored.prev_names != uploaded.prev_names || stored.prev_data != uploaded.prev_data {
        return Err(Refusal::new(
            ErrorCode::Conflict,
            "the epoch's chain is already stored",
        ));
    }
    Ok(())
}

/// Requires the uploader to hold a wrapping of the epoch's keys that
/// carries at least what its uploads carry.
///
/// Only a device holding the keys can wrap them; anything else would hand
/// others a wrapping that fails their commitment check.
pub fn require_held(held: Option<bool>, carries_data: bool) -> RuleResult<()> {
    match held {
        Some(full) if full || !carries_data => Ok(()),
        _ => Err(Refusal::forbidden(
            "this device holds no wrapping of these keys",
        )),
    }
}

/// Checks a commit by `device` of `user` against the log and the stored
/// head, before anything is written.
pub fn check_commit(
    log: &OrgLog,
    user: Option<Id>,
    store: Id,
    device: Id,
    head: &StoreHead,
    commit: &Commit,
    now: Millis,
) -> RuleResult<IndexPayload> {
    let user = user.ok_or_else(|| Refusal::forbidden("this session has no user"))?;
    match log.state().store_role(store, user, now) {
        Some(StoreRole::Writer | StoreRole::Admin) => {}
        _ => return Err(Refusal::forbidden("you may not write this store")),
    }
    if commit
        .index
        .signatures
        .first()
        .map(|signature| signature.device)
        != Some(device)
    {
        return Err(Refusal::forbidden(
            "the index must be signed by this device",
        ));
    }
    let payload = log.check_index(&commit.index)?;
    require_fresh(payload.time, now)?;
    if !payload.merges.is_empty() {
        return Err(Refusal::bad_request(
            "a server puts index versions in order, so none merges others",
        ));
    }
    check_placed(log, store, head, commit, payload)
}

/// Checks a commit against the log and the head of a store that a
/// serializing caller holds, such as a client of a file store whose git
/// remote refuses a push that is not a fast-forward.
///
/// Unlike [`check_commit`] there is no session and no clock: the index is
/// attributed to its signing device by [`OrgLog::check_index`], which checks
/// that device's grant at the index's own time and log head, and the time
/// is not compared with the checker's clock, because a commit authored
/// offline reaches others later. A [`Refusal::conflict`] tells the caller to
/// rebase the commit onto the head it reports.
pub fn check_serialized_commit(
    log: &OrgLog,
    store: Id,
    head: &StoreHead,
    commit: &Commit,
) -> RuleResult<IndexPayload> {
    let payload = log.check_index(&commit.index)?;
    check_placed(log, store, head, commit, payload)
}

/// The rules both commit checks share once the index is attributed: store,
/// epoch, position after `head`, uploaded objects and the lookup object.
fn check_placed(
    log: &OrgLog,
    store: Id,
    head: &StoreHead,
    commit: &Commit,
    payload: IndexPayload,
) -> RuleResult<IndexPayload> {
    if payload.store != store {
        return Err(Refusal::bad_request("the index names another store"));
    }
    if Some(payload.epoch) != current_epoch(log, store) {
        return Err(Refusal::bad_request("the index must use the current epoch"));
    }
    if payload.version != head.version + 1 || payload.prev != head.index_hash {
        return Err(Refusal::conflict(head.version));
    }
    let changed: BTreeSet<Id> = payload.changed.iter().copied().collect();
    let uploaded: BTreeSet<Id> = commit.objects.iter().map(|object| object.id).collect();
    if changed.len() != payload.changed.len()
        || uploaded.len() != commit.objects.len()
        || changed != uploaded
    {
        return Err(Refusal::bad_request(
            "changed identifiers must match the uploaded objects",
        ));
    }
    let deleted: BTreeSet<Id> = payload.deleted.iter().copied().collect();
    if !deleted.is_disjoint(&changed) {
        return Err(Refusal::bad_request(
            "an identifier cannot change and be deleted",
        ));
    }
    for object in &commit.objects {
        if object.epoch != payload.epoch {
            return Err(Refusal::bad_request("objects must use the index's epoch"));
        }
        if object.ciphertext.0.is_empty() || object.ciphertext.0.len() > MAX_OBJECT {
            return Err(Refusal::bad_request("an object has an invalid size"));
        }
    }
    match (&payload.lookup_hash, &commit.lookup) {
        (Some(hash), Some(lookup)) if Hash::of(&lookup.0) == *hash => {}
        (None, None) => {}
        _ => {
            return Err(Refusal::bad_request(
                "the lookup object does not match its hash",
            ));
        }
    }
    Ok(payload)
}

/// When `user`'s access to `store` ended, replaying the log entry by entry:
/// the time of the entry that took it away, or of an expiry. `None` while
/// the access lasts or when the user never had any.
#[must_use]
pub fn access_ended(log: &OrgLog, store: Id, user: Id, now: Millis) -> Option<Option<Millis>> {
    let entries = log.entries();
    let mut replay = OrgLog::genesis(entries.first()?.clone()).ok()?;
    let mut had = false;
    let mut ended = None;
    let mut last_expiry = None;
    for envelope in &entries[1..] {
        let entry = replay.append(envelope.clone()).ok()?;
        let state = replay.state();
        let role = state.store_role(store, user, entry.time);
        if role.is_some() {
            had = true;
            ended = None;
            last_expiry = state
                .stores
                .get(&store)
                .and_then(|store| {
                    store
                        .grants
                        .values()
                        .filter(|grant| grant.effective(entry.time))
                        .map(|grant| grant.expires)
                        .max()
                })
                .flatten();
        } else if had && ended.is_none() {
            ended = Some(
                last_expiry
                    .filter(|expiry| *expiry <= entry.time)
                    .unwrap_or(entry.time),
            );
        }
    }
    if !had {
        return None;
    }
    if ended.is_none() && log.state().store_role(store, user, now).is_none() {
        ended = Some(last_expiry.unwrap_or(now).min(now));
    }
    Some(ended)
}

/// The identifiers that existed in a store at `cutoff`, by replaying its
/// index versions up to that time.
pub fn existing_at(versions: &[IndexVersion], cutoff: Millis) -> RuleResult<BTreeSet<Id>> {
    let mut existing = BTreeSet::new();
    for version in versions {
        if version.time > cutoff {
            break;
        }
        let payload: IndexPayload = version.envelope.open()?;
        for id in &payload.changed {
            existing.insert(*id);
        }
        for id in &payload.deleted {
            existing.remove(id);
        }
    }
    Ok(existing)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::ErrorCode;
    use crate::composite::CompositeKey;
    use crate::device::{DeviceKind, DeviceRecord};
    use crate::encoding::Bytes;
    use crate::envelope::{Context, Envelope, Signer as _};
    use crate::log::{
        Body, Principal, RoleChange, Settings, StoreRoleChange, genesis, next_entry, seal_entry,
    };
    use crate::store::SealedObject;

    const TIME: Millis = 1_800_000_000_000;
    const HOUR: Millis = 3_600_000;

    /// An organization whose founder created one store with one epoch.
    struct Org {
        log: OrgLog,
        key: CompositeKey,
        founder: Id,
        device: Id,
        store: Id,
    }

    impl Org {
        fn new(settings: Settings) -> Self {
            let key = CompositeKey::generate();
            let founder = Id::random();
            let device = Id::random();
            let record = DeviceRecord {
                id: device,
                user: founder,
                kind: DeviceKind::Age,
                recipient: "age1test".into(),
                signing_key: key.public_key(),
                label: "laptop".into(),
                protection: None,
                attestation: None,
            };
            let envelope = genesis(Id::random(), "Acme", record, settings, TIME, &key).unwrap();
            let mut org = Self {
                log: OrgLog::genesis(envelope).unwrap(),
                key,
                founder,
                device,
                store: Id::random(),
            };
            org.append(TIME, Body::StoreCreate { store: org.store });
            org.append(
                TIME,
                Body::StoreEpoch {
                    store: org.store,
                    epoch: 0,
                    names_commit: Hash([1; 32]),
                    data_commit: Hash([2; 32]),
                    full: vec![device],
                    names_only: Vec::new(),
                },
            );
            org
        }

        fn append(&mut self, time: Millis, body: Body) {
            let entry = next_entry(&self.log, self.device, time, body);
            self.log
                .append(seal_entry(&entry, &self.key).unwrap())
                .unwrap();
        }

        fn add_member(&mut self, time: Millis) -> Id {
            let user = Id::random();
            self.append(
                time,
                Body::MemberRole {
                    user,
                    role: RoleChange::Member,
                },
            );
            user
        }

        fn grant(
            &mut self,
            time: Millis,
            user: Id,
            role: StoreRoleChange,
            expires: Option<Millis>,
        ) {
            self.append(
                time,
                Body::StoreGrant {
                    store: self.store,
                    principal: Principal::User(user),
                    role,
                    expires,
                },
            );
        }

        fn payload(&self, version: u64, objects: &[SealedObject]) -> IndexPayload {
            IndexPayload {
                store: self.store,
                version,
                prev: None,
                merges: Vec::new(),
                epoch: 0,
                log_head: self.log.state().head,
                time: TIME,
                index: Bytes(vec![7; 16]),
                lookup_hash: None,
                changed: objects.iter().map(|object| object.id).collect(),
                deleted: Vec::new(),
            }
        }

        fn commit(&self, payload: &IndexPayload, objects: Vec<SealedObject>) -> Commit {
            Commit {
                index: Envelope::seal(Context::Index, payload, self.device, &self.key).unwrap(),
                lookup: None,
                objects,
            }
        }

        fn check(&self, commit: &Commit, head: &StoreHead) -> RuleResult<IndexPayload> {
            check_commit(
                &self.log,
                Some(self.founder),
                self.store,
                self.device,
                head,
                commit,
                TIME,
            )
        }
    }

    fn object(version: u64) -> SealedObject {
        SealedObject {
            id: Id::random(),
            version,
            epoch: 0,
            ciphertext: Bytes(vec![1; 32]),
        }
    }

    const EMPTY: StoreHead = StoreHead {
        version: 0,
        index_hash: None,
    };

    fn upload(device: Id, full: bool, size: usize) -> WrappingUpload {
        WrappingUpload {
            device,
            full,
            ciphertext: Bytes(vec![0; size]),
        }
    }

    fn link(epoch: u64, byte: u8) -> ChainLink {
        ChainLink {
            epoch,
            prev_names: Bytes(vec![byte; 8]),
            prev_data: Bytes(vec![byte; 8]),
        }
    }

    fn stored(epoch: u64, ciphertext: Vec<u8>) -> Wrapping {
        Wrapping {
            epoch,
            device: Id::random(),
            full: true,
            ciphertext: Bytes(ciphertext),
        }
    }

    fn pq_wrapping() -> Vec<u8> {
        b"age-encryption.org/v1\n-> mlkem768x25519 enc\nbody\n--- mac\n".to_vec()
    }

    fn classic_wrapping() -> Vec<u8> {
        b"age-encryption.org/v1\n-> X25519 share\nbody\n--- mac\n".to_vec()
    }

    #[test]
    fn required_post_quantum_wrappings_refuse_classic_ones() {
        let device = Id::random();
        let pq = WrappingUpload {
            device,
            full: true,
            ciphertext: Bytes(pq_wrapping()),
        };
        let classic = WrappingUpload {
            ciphertext: Bytes(classic_wrapping()),
            ..pq.clone()
        };
        assert!(check_post_quantum(true, std::slice::from_ref(&pq)).is_ok());
        assert!(check_post_quantum(false, std::slice::from_ref(&classic)).is_ok());
        assert_eq!(
            check_post_quantum(true, &[pq, classic]).unwrap_err().code,
            ErrorCode::Rejected
        );
        let mut org = Org::new(Settings::default());
        assert!(!post_quantum_required(&org.log, false));
        assert!(post_quantum_required(&org.log, true));
        org.log = Org::new(Settings {
            pq_wrappings: false,
            ..Settings::default()
        })
        .log;
        assert!(!post_quantum_required(&org.log, false));
    }

    #[test]
    fn a_purge_deletes_classic_wrappings_and_the_epochs_they_exposed() {
        let wrappings = [
            stored(0, classic_wrapping()),
            stored(0, pq_wrapping()),
            stored(1, pq_wrapping()),
            stored(2, pq_wrapping()),
        ];
        assert!(any_classic(&wrappings));
        assert!(!any_classic(&wrappings[1..]));
        let plan = purge_plan(2, &wrappings, [2, 2]).unwrap();
        assert_eq!(plan.wrappings, vec![(0, wrappings[0].device)]);
        assert_eq!(plan.epochs, BTreeSet::from([0]));
        assert_eq!(
            purge_plan(2, &wrappings, [2, 1]).unwrap_err().code,
            ErrorCode::Conflict
        );
        let current_classic = [stored(2, classic_wrapping())];
        assert_eq!(
            purge_plan(2, &current_classic, []).unwrap_err().code,
            ErrorCode::Conflict
        );
        assert_eq!(
            purge_plan(2, &wrappings[1..], [2]).unwrap(),
            PurgePlan::default()
        );
    }

    #[test]
    fn only_existing_stores_have_entitled_devices() {
        let mut org = Org::new(Settings::default());
        let recipients = entitled(&org.log, org.store, TIME).unwrap();
        assert!(recipients.full.contains(&org.device));
        assert_eq!(
            entitled(&org.log, Id::random(), TIME).unwrap_err().code,
            ErrorCode::UnknownStore
        );
        org.append(TIME, Body::StoreDelete { store: org.store });
        assert_eq!(
            entitled(&org.log, org.store, TIME).unwrap_err().code,
            ErrorCode::UnknownStore
        );
    }

    #[test]
    fn reading_keys_needs_an_entitled_device() {
        let org = Org::new(Settings::default());
        assert!(require_keys(&org.log, org.device, org.store, TIME, true).is_ok());
        let error = require_keys(&org.log, Id::random(), org.store, TIME, false).unwrap_err();
        assert_eq!(error.code, ErrorCode::Forbidden);
    }

    #[test]
    fn the_store_creator_administers_it() {
        let mut org = Org::new(Settings::default());
        assert!(store_admin(&org.log, Some(org.founder), org.store, TIME));
        assert!(!store_admin(&org.log, None, org.store, TIME));
        let member = org.add_member(TIME);
        assert!(!store_admin(&org.log, Some(member), org.store, TIME));
    }

    #[test]
    fn wrappings_go_once_to_entitled_devices_at_a_sane_size() {
        let full = Id::random();
        let names = Id::random();
        let recipients = Recipients {
            full: [full].into(),
            names_only: [names].into(),
        };
        assert!(
            check_targets(
                &recipients,
                &[upload(full, true, 32), upload(names, false, 32)]
            )
            .is_ok()
        );
        let code =
            |wrappings: &[WrappingUpload]| check_targets(&recipients, wrappings).unwrap_err().code;
        assert_eq!(
            code(&[upload(full, true, 32), upload(full, false, 32)]),
            ErrorCode::BadRequest
        );
        assert_eq!(code(&[upload(names, true, 32)]), ErrorCode::Forbidden);
        assert_eq!(
            code(&[upload(Id::random(), false, 32)]),
            ErrorCode::Forbidden
        );
        assert_eq!(code(&[upload(full, true, 0)]), ErrorCode::BadRequest);
        assert_eq!(
            code(&[upload(full, true, MAX_WRAPPING + 1)]),
            ErrorCode::BadRequest
        );
        assert!(check_targets(&recipients, &[upload(full, true, MAX_WRAPPING)]).is_ok());
    }

    #[test]
    fn only_epochs_after_the_first_carry_their_chain_link() {
        assert_eq!(epoch_chain(0, None).unwrap(), None);
        assert_eq!(
            epoch_chain(2, Some(&link(2, 1))).unwrap(),
            Some(&link(2, 1))
        );
        for (epoch, chain) in [(0, Some(link(0, 1))), (1, None), (2, Some(link(1, 1)))] {
            let error = epoch_chain(epoch, chain.as_ref()).unwrap_err();
            assert_eq!(error.code, ErrorCode::BadRequest);
        }
    }

    #[test]
    fn a_stored_chain_link_cannot_be_replaced() {
        assert!(check_stored_chain(&link(1, 1), &link(1, 1)).is_ok());
        let error = check_stored_chain(&link(1, 1), &link(1, 2)).unwrap_err();
        assert_eq!(error.code, ErrorCode::Conflict);
    }

    #[test]
    fn only_holders_of_the_data_key_wrap_it() {
        assert!(require_held(Some(true), true).is_ok());
        assert!(require_held(Some(false), false).is_ok());
        assert_eq!(
            require_held(Some(false), true).unwrap_err().code,
            ErrorCode::Forbidden
        );
        assert_eq!(
            require_held(None, false).unwrap_err().code,
            ErrorCode::Forbidden
        );
    }

    #[test]
    fn a_well_formed_commit_passes() {
        let org = Org::new(Settings::default());
        let objects = vec![object(1), object(1)];
        let payload = org.payload(1, &objects);
        let checked = org.check(&org.commit(&payload, objects), &EMPTY).unwrap();
        assert_eq!(checked, payload);
    }

    #[test]
    fn a_commit_against_a_moved_store_conflicts() {
        let org = Org::new(Settings::default());
        let objects = vec![object(1)];
        let commit = org.commit(&org.payload(1, &objects), objects);
        let moved = StoreHead {
            version: 1,
            index_hash: Some(Hash([3; 32])),
        };
        let error = org.check(&commit, &moved).unwrap_err();
        assert_eq!(error.code, ErrorCode::Conflict);
        assert_eq!(error.current_version, Some(1));
    }

    #[test]
    fn a_commit_needs_a_writer_signing_with_this_device() {
        let mut org = Org::new(Settings::default());
        let objects = vec![object(1)];
        let commit = org.commit(&org.payload(1, &objects), objects);
        let without_user =
            check_commit(&org.log, None, org.store, org.device, &EMPTY, &commit, TIME);
        assert_eq!(without_user.unwrap_err().code, ErrorCode::Forbidden);
        let other_device = check_commit(
            &org.log,
            Some(org.founder),
            org.store,
            Id::random(),
            &EMPTY,
            &commit,
            TIME,
        );
        assert_eq!(other_device.unwrap_err().code, ErrorCode::Forbidden);
        let reader = org.add_member(TIME);
        org.grant(TIME, reader, StoreRoleChange::Reader, None);
        let as_reader = check_commit(
            &org.log,
            Some(reader),
            org.store,
            org.device,
            &EMPTY,
            &commit,
            TIME,
        );
        assert_eq!(as_reader.unwrap_err().code, ErrorCode::Forbidden);
    }

    #[test]
    fn a_commit_uploads_exactly_the_changed_objects() {
        let org = Org::new(Settings::default());
        let objects = vec![object(1), object(1)];
        let payload = org.payload(1, &objects[..1]);
        let error = org
            .check(&org.commit(&payload, objects), &EMPTY)
            .unwrap_err();
        assert_eq!(error.code, ErrorCode::BadRequest);

        let objects = vec![object(1)];
        let mut payload = org.payload(1, &objects);
        payload.deleted = vec![objects[0].id];
        let error = org
            .check(&org.commit(&payload, objects), &EMPTY)
            .unwrap_err();
        assert_eq!(error.message, "an identifier cannot change and be deleted");
    }

    #[test]
    fn committed_objects_use_the_index_epoch_and_a_sane_size() {
        let org = Org::new(Settings::default());
        for broken in [
            SealedObject {
                epoch: 1,
                ..object(1)
            },
            SealedObject {
                ciphertext: Bytes(Vec::new()),
                ..object(1)
            },
            SealedObject {
                ciphertext: Bytes(vec![0; MAX_OBJECT + 1]),
                ..object(1)
            },
        ] {
            let objects = vec![broken];
            let commit = org.commit(&org.payload(1, &objects), objects);
            assert_eq!(
                org.check(&commit, &EMPTY).unwrap_err().code,
                ErrorCode::BadRequest
            );
        }
    }

    #[test]
    fn a_commit_carries_the_lookup_its_index_names() {
        let org = Org::new(Settings::default());
        let objects = vec![object(1)];
        let lookup = Bytes(vec![5; 64]);
        let mut payload = org.payload(1, &objects);
        payload.lookup_hash = Some(Hash::of(&lookup.0));
        let mut commit = org.commit(&payload, objects);
        assert_eq!(
            org.check(&commit, &EMPTY).unwrap_err().code,
            ErrorCode::BadRequest
        );
        commit.lookup = Some(lookup);
        assert!(org.check(&commit, &EMPTY).is_ok());
        commit.lookup = Some(Bytes(vec![6; 64]));
        assert_eq!(
            org.check(&commit, &EMPTY).unwrap_err().code,
            ErrorCode::BadRequest
        );
    }

    #[test]
    fn a_serialized_commit_takes_no_clock_and_conflicts_when_the_head_moved() {
        let org = Org::new(Settings::default());
        let objects = vec![object(1)];
        let mut payload = org.payload(1, &objects);
        payload.time = TIME + 30 * 24 * HOUR;
        let commit = org.commit(&payload, objects);
        assert_eq!(
            check_serialized_commit(&org.log, org.store, &EMPTY, &commit).unwrap(),
            payload
        );
        let moved = StoreHead {
            version: 1,
            index_hash: Some(Hash([3; 32])),
        };
        let error = check_serialized_commit(&org.log, org.store, &moved, &commit).unwrap_err();
        assert_eq!(error.code, ErrorCode::Conflict);
        assert_eq!(error.current_version, Some(1));
        let elsewhere = check_serialized_commit(&org.log, Id::random(), &EMPTY, &commit);
        assert_eq!(elsewhere.unwrap_err().code, ErrorCode::BadRequest);
    }

    #[test]
    fn a_serialized_commit_needs_a_writer_at_the_index_time() {
        let mut org = Org::new(Settings::default());
        let reader = org.add_member(TIME);
        org.grant(TIME, reader, StoreRoleChange::Reader, None);
        let reader_key = CompositeKey::generate();
        let reader_device = Id::random();
        org.append(
            TIME,
            Body::DeviceAdd {
                device: DeviceRecord {
                    id: reader_device,
                    user: reader,
                    kind: DeviceKind::Age,
                    recipient: "age1reader".into(),
                    signing_key: reader_key.public_key(),
                    label: "reader".into(),
                    protection: None,
                    attestation: None,
                },
            },
        );
        let objects = vec![object(1)];
        let payload = org.payload(1, &objects);
        let commit = Commit {
            index: Envelope::seal(Context::Index, &payload, reader_device, &reader_key).unwrap(),
            lookup: None,
            objects,
        };
        let error = check_serialized_commit(&org.log, org.store, &EMPTY, &commit).unwrap_err();
        assert_eq!(error.code, ErrorCode::BadRequest);
        assert!(error.message.contains("may not write"), "{}", error.message);
    }

    #[test]
    fn a_server_takes_no_commit_that_merges_versions() {
        let org = Org::new(Settings::default());
        let objects = vec![object(1)];
        let mut payload = org.payload(1, &objects);
        payload.merges = vec![Hash([3; 32])];
        let commit = org.commit(&payload, objects);
        let error = org.check(&commit, &EMPTY).unwrap_err();
        assert_eq!(error.code, ErrorCode::BadRequest);
        assert!(error.message.contains("merges"), "{}", error.message);
    }

    #[test]
    fn a_commit_names_this_store_at_a_fresh_time() {
        let org = Org::new(Settings::default());
        let objects = vec![object(1)];
        let mut payload = org.payload(1, &objects);
        payload.time = TIME - super::super::MAX_ENTRY_SKEW - 1;
        let stale = org.commit(&payload, objects.clone());
        assert_eq!(
            org.check(&stale, &EMPTY).unwrap_err().code,
            ErrorCode::BadRequest
        );
        let payload = org.payload(1, &objects);
        let commit = org.commit(&payload, objects);
        let elsewhere = check_commit(
            &org.log,
            Some(org.founder),
            Id::random(),
            org.device,
            &EMPTY,
            &commit,
            TIME,
        );
        assert_eq!(elsewhere.unwrap_err().code, ErrorCode::Forbidden);
    }

    #[test]
    fn access_ends_with_the_entry_that_takes_it_away() {
        let mut org = Org::new(Settings::default());
        let user = org.add_member(TIME);
        assert_eq!(access_ended(&org.log, org.store, user, TIME), None);
        org.grant(TIME + HOUR, user, StoreRoleChange::Reader, None);
        assert_eq!(
            access_ended(&org.log, org.store, user, TIME + 2 * HOUR),
            Some(None)
        );
        org.grant(TIME + 3 * HOUR, user, StoreRoleChange::None, None);
        assert_eq!(
            access_ended(&org.log, org.store, user, TIME + 4 * HOUR),
            Some(Some(TIME + 3 * HOUR))
        );
    }

    #[test]
    fn access_ends_when_its_grant_expires() {
        let mut org = Org::new(Settings::default());
        let user = org.add_member(TIME);
        org.grant(TIME, user, StoreRoleChange::Reader, Some(TIME + HOUR));
        assert_eq!(
            access_ended(&org.log, org.store, user, TIME + 2 * HOUR),
            Some(Some(TIME + HOUR))
        );
        assert_eq!(
            access_ended(&org.log, org.store, user, TIME + HOUR / 2),
            Some(None)
        );
    }

    #[test]
    fn existing_identifiers_replay_index_versions_up_to_the_cutoff() {
        let org = Org::new(Settings::default());
        let (first, second) = (object(1), object(1));
        let version = |payload: &IndexPayload, time| IndexVersion {
            envelope: Envelope::seal(Context::Index, payload, org.device, &org.key).unwrap(),
            time,
        };
        let created = org.payload(1, &[first.clone(), second.clone()]);
        let mut removed = org.payload(2, &[]);
        removed.deleted = vec![first.id];
        let versions = [version(&created, TIME), version(&removed, TIME + HOUR)];
        assert_eq!(
            existing_at(&versions, TIME).unwrap(),
            [first.id, second.id].into()
        );
        assert_eq!(
            existing_at(&versions, TIME + HOUR).unwrap(),
            [second.id].into()
        );
        assert!(existing_at(&versions, TIME - 1).unwrap().is_empty());
    }
}
