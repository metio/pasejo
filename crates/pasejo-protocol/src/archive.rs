// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! Organization archives: the signed file a server exports, and everything
//! a reader checks before it trusts one.
//!
//! An archive holds an organization's membership log, its stores with every
//! index version, the kept object versions, wrappings and epoch chain
//! links, its audit chain with the checkpoints, its access reviews, the
//! SCIM state, and the records of the users the log and SCIM name.
//!
//! The exporting server signs the archive's bytes with its checkpoint key
//! under [`Context::Export`]. A reader names that key, checks the
//! signature, and then verifies the content the way clients do: it replays
//! the log from genesis, checks every index version against the log and the
//! one before it, recomputes the audit chain and checks every checkpoint
//! and co-signature.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;

use crate::api::{ChainLink, CheckpointEntry, Review, Wrapping};
use crate::checkpoint::{AuditEvent, verify_chain};
use crate::encoding::Bytes;
use crate::envelope::{Context, Envelope, PublicKey, Signer, sign, verify};
use crate::log::{Body, Entry, OrgLog};
use crate::rules::stores::{HISTORY, IndexVersion, MAX_OBJECT, MAX_WRAPPING, existing_at};
use crate::store::{IndexPayload, Pin, SealedObject, check_chain};
use crate::{Error, Hash, Id, Millis};

/// The format an archive file names.
pub const FORMAT: &str = "pasejo-org-export/v1";

/// One organization as an export carries it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrgArchive {
    pub org: Id,
    pub name: String,
    /// When the archive was read.
    pub exported: Millis,
    /// The checkpoint key of the exporting server, which signs the
    /// archive and every checkpoint in it.
    pub server_key: PublicKey,
    /// The membership log from genesis.
    pub log: Vec<Envelope>,
    pub stores: Vec<StoreArchive>,
    pub users: Vec<UserRecord>,
    /// The organization's audit chain as the server keeps it, oldest first.
    pub audit: Vec<AuditEvent>,
    pub checkpoints: Vec<CheckpointEntry>,
    pub reviews: Vec<Review>,
    pub scim_users: Vec<ScimUserRecord>,
    pub scim_groups: Vec<ScimGroupRecord>,
}

/// One store as an export carries it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoreArchive {
    pub id: Id,
    pub created: Millis,
    pub version: u64,
    pub index_hash: Option<Hash>,
    pub lookup: Option<Bytes>,
    /// Every index version, oldest first.
    pub index_versions: Vec<IndexVersion>,
    pub objects: Vec<StoredObject>,
    pub wrappings: Vec<StoredWrapping>,
    pub chain: Vec<ChainLink>,
}
/// A SCIM user of the organization, deleted ones included, so a user SCIM
/// suspended stays suspended after the move.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScimUserRecord {
    pub user: Id,
    pub external_id: Option<String>,
    pub user_name: String,
    pub active: bool,
    pub deleted: bool,
    pub resource: serde_json::Value,
    pub created: Millis,
    pub modified: Millis,
}
/// A SCIM group of the organization, deleted ones included.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScimGroupRecord {
    pub id: Id,
    pub display_name: String,
    pub external_id: Option<String>,
    pub members: Vec<Id>,
    pub deleted: bool,
    pub created: Millis,
    pub modified: Millis,
}
/// One kept version of an object and when the server stored it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredObject {
    pub object: SealedObject,
    pub created: Millis,
}

/// One wrapping and the device that uploaded it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredWrapping {
    pub wrapping: Wrapping,
    pub uploaded_by: Id,
}

/// A user record with the identity it signs in as. Sessions, passkeys and
/// recovery codes are not part of it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserRecord {
    pub id: Id,
    pub issuer: String,
    pub subject: String,
    pub email: String,
    pub name: String,
    pub machine: bool,
    pub active: bool,
    pub created: Millis,
}

/// The file an export answers: the archive's exact bytes and the exporting
/// server's signature over them.
#[derive(Serialize)]
struct SignedOut<'a> {
    format: &'static str,
    key: &'a PublicKey,
    signature: Bytes,
    archive: &'a RawValue,
}

#[derive(Deserialize)]
struct SignedIn<'a> {
    format: String,
    key: PublicKey,
    signature: Bytes,
    #[serde(borrow)]
    archive: &'a RawValue,
}
/// Serializes `archive` and signs its bytes with the checkpoint key.
///
/// # Errors
///
/// Fails when the key cannot sign.
pub fn seal<S: Signer + ?Sized>(archive: &OrgArchive, key: &S) -> Result<Vec<u8>, Error> {
    let bytes = serde_json::to_string(archive)?;
    let signature = sign(Context::Export, bytes.as_bytes(), key)?;
    let raw = RawValue::from_string(bytes)?;
    Ok(serde_json::to_vec(&SignedOut {
        format: FORMAT,
        key: &archive.server_key,
        signature: Bytes(signature),
        archive: &raw,
    })?)
}

/// Why an archive is refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ArchiveError {
    #[error("the file is not an organization archive: {0}")]
    Malformed(String),
    #[error("the archive has format {0}, expected {FORMAT}")]
    Format(String),
    #[error("the archive is signed by another server key than the one named")]
    OtherKey,
    #[error("the archive's signature does not verify")]
    Signature,
    #[error("the membership log does not replay at entry {0}: {1}")]
    Log(u64, String),
    #[error("{0}")]
    Invalid(String),
}

fn invalid(message: impl Into<String>) -> ArchiveError {
    ArchiveError::Invalid(message.into())
}

/// An archive whose signature and content verified.
#[derive(Debug, Clone)]
pub struct VerifiedArchive {
    pub archive: OrgArchive,
    pub log: OrgLog,
    /// SHA-256 of the signed archive bytes.
    pub digest: Hash,
}

/// Checks an archive file signed by the server whose checkpoint key is
/// `source_key`, and everything in it.
///
/// # Errors
///
/// Fails at the first check the archive does not pass.
pub fn open(bytes: &[u8], source_key: &PublicKey) -> Result<VerifiedArchive, ArchiveError> {
    let signed: SignedIn<'_> = serde_json::from_slice(bytes)
        .map_err(|error| ArchiveError::Malformed(error.to_string()))?;
    if signed.format != FORMAT {
        return Err(ArchiveError::Format(signed.format));
    }
    if signed.key != *source_key {
        return Err(ArchiveError::OtherKey);
    }
    let raw = signed.archive.get().as_bytes();
    verify(Context::Export, raw, source_key, &signed.signature.0)
        .map_err(|_| ArchiveError::Signature)?;
    let archive: OrgArchive =
        serde_json::from_slice(raw).map_err(|error| ArchiveError::Malformed(error.to_string()))?;
    if archive.server_key != *source_key {
        return Err(ArchiveError::OtherKey);
    }
    let log = check(&archive)?;
    Ok(VerifiedArchive {
        archive,
        log,
        digest: Hash::of(raw),
    })
}

/// Checks an archive's content and answers its replayed log.
///
/// # Errors
///
/// Fails at the first check the archive does not pass.
pub fn check(archive: &OrgArchive) -> Result<OrgLog, ArchiveError> {
    let log = OrgLog::replay(archive.log.iter().cloned())
        .map_err(|(seq, rejection)| ArchiveError::Log(seq, rejection.to_string()))?;
    if log.state().org != archive.org || log.state().name != archive.name {
        return Err(invalid("the log belongs to another organization"));
    }
    // The state does not show a keyholder that was removed again, so the
    // entries are asked.
    for envelope in &archive.log {
        let entry: Entry = envelope
            .open()
            .map_err(|error| ArchiveError::Malformed(error.to_string()))?;
        if matches!(
            entry.body,
            Body::KeyholderAdd { .. } | Body::KeyholderRemove { .. }
        ) {
            return Err(invalid(format!(
                "entry {} concerns a keyholder, which only file stores have",
                entry.seq
            )));
        }
    }
    let mut stores = BTreeSet::new();
    for store in &archive.stores {
        if !stores.insert(store.id) {
            return Err(invalid(format!("store {} appears twice", store.id)));
        }
        check_store(&log, store)?;
    }
    if stores.iter().ne(log.state().stores.keys()) {
        return Err(invalid("the stores differ from those the log creates"));
    }
    check_audit(archive, &log)?;
    let mut reviews = BTreeSet::new();
    for review in &archive.reviews {
        if !reviews.insert(review.id) || !stores.contains(&review.store) {
            return Err(invalid(format!(
                "review {} is duplicated or names an unknown store",
                review.id
            )));
        }
    }
    let mut users = BTreeSet::new();
    let mut identities = BTreeSet::new();
    for user in &archive.users {
        if !users.insert(user.id) || !identities.insert((&user.issuer, &user.subject)) {
            return Err(invalid(format!("user {} appears twice", user.id)));
        }
    }
    let mut scim = BTreeSet::new();
    for user in &archive.scim_users {
        if !scim.insert(user.user) || !users.contains(&user.user) {
            return Err(invalid(format!(
                "SCIM user {} is duplicated or has no user record",
                user.user
            )));
        }
    }
    let mut groups = BTreeSet::new();
    for group in &archive.scim_groups {
        if !groups.insert(group.id) {
            return Err(invalid(format!("SCIM group {} appears twice", group.id)));
        }
    }
    Ok(log)
}

/// Checks one store of an archive against the log on its own.
///
/// It checks index versions chained and attributed, the head and lookup
/// object, objects named by the index within the history, and wrappings and
/// chain links of known epochs.
///
/// # Errors
///
/// Fails with what does not match.
pub fn check_store(log: &OrgLog, store: &StoreArchive) -> Result<(), ArchiveError> {
    let id = store.id;
    let fail = |what: &str| invalid(format!("store {id}: {what}"));
    let state = log
        .state()
        .stores
        .get(&id)
        .ok_or_else(|| fail("the log does not create it"))?;
    let epochs = state.epochs.len() as u64;
    let mut previous: Option<(u64, Hash)> = None;
    let mut last: Option<IndexPayload> = None;
    for (offset, version) in store.index_versions.iter().enumerate() {
        let payload = log
            .check_index(&version.envelope)
            .map_err(|error| fail(&format!("index version {}: {error}", offset + 1)))?;
        let pin = previous.map(|(version, hash)| Pin { version, hash });
        check_chain(&version.envelope, &payload, id, pin)
            .map_err(|error| fail(&format!("index version {}: {error}", offset + 1)))?;
        if payload.version != offset as u64 + 1 {
            return Err(fail("index versions are not contiguous"));
        }
        if !payload.merges.is_empty() {
            return Err(fail("an index version merges others"));
        }
        previous = Some((payload.version, version.envelope.hash()));
        last = Some(payload);
    }
    if store.version != store.index_versions.len() as u64
        || store.index_hash != previous.map(|(_, hash)| hash)
    {
        return Err(fail("the head does not match the last index version"));
    }
    let lookup_hash = store.lookup.as_ref().map(|lookup| Hash::of(&lookup.0));
    if lookup_hash != last.as_ref().and_then(|payload| payload.lookup_hash) {
        return Err(fail("the lookup object does not match the index"));
    }
    let mut changed = BTreeSet::new();
    for version in &store.index_versions {
        let payload: IndexPayload = version
            .envelope
            .open()
            .map_err(|error| fail(&error.to_string()))?;
        changed.extend(payload.changed);
    }
    let mut versions: BTreeMap<Id, BTreeSet<u64>> = BTreeMap::new();
    for stored in &store.objects {
        let object = &stored.object;
        if !changed.contains(&object.id) {
            return Err(fail("an object is named by no index version"));
        }
        if object.epoch >= epochs
            || object.ciphertext.0.is_empty()
            || object.ciphertext.0.len() > MAX_OBJECT
        {
            return Err(fail("an object has an invalid epoch or size"));
        }
        let kept = versions.entry(object.id).or_default();
        if !kept.insert(object.version) || kept.len() as u64 > HISTORY {
            return Err(fail(
                "an object version is duplicated or beyond the history",
            ));
        }
    }
    let existing =
        existing_at(&store.index_versions, Millis::MAX).map_err(|error| fail(&error.message))?;
    if let Some(missing) = existing.iter().find(|id| !versions.contains_key(id)) {
        return Err(fail(&format!("object {missing} is missing")));
    }
    let mut wrapped = BTreeSet::new();
    for stored in &store.wrappings {
        let wrapping = &stored.wrapping;
        if wrapping.epoch >= epochs
            || wrapping.ciphertext.0.is_empty()
            || wrapping.ciphertext.0.len() > MAX_WRAPPING
            || !wrapped.insert((wrapping.epoch, wrapping.device))
        {
            return Err(fail("a wrapping is duplicated or invalid"));
        }
    }
    let mut linked = BTreeSet::new();
    for link in &store.chain {
        if link.epoch == 0 || link.epoch >= epochs || !linked.insert(link.epoch) {
            return Err(fail("a chain link names an invalid epoch"));
        }
    }
    Ok(())
}

fn check_audit(archive: &OrgArchive, log: &OrgLog) -> Result<(), ArchiveError> {
    let org = archive.org;
    let (Some(first), Some(last)) = (archive.audit.first(), archive.audit.last()) else {
        return Err(invalid("the audit chain is empty"));
    };
    if archive.audit.iter().any(|event| event.org != Some(org)) {
        return Err(invalid("an audit event belongs to another chain"));
    }
    let mut payloads = BTreeMap::new();
    for entry in &archive.checkpoints {
        let fail = |what: &str| invalid(format!("checkpoint {}: {what}", entry.seq));
        let payload = entry
            .checkpoint
            .verify_server(&archive.server_key)
            .map_err(|_| fail("not signed by the exporting server"))?;
        if payload.org != Some(org) || payload.seq != entry.seq || entry.seq > last.seq {
            return Err(fail("names another chain or position"));
        }
        if payload
            .log_head
            .is_none_or(|head| log.seq_of(&head).is_none())
        {
            return Err(fail("names a log head the log does not hold"));
        }
        for cosignature in &entry.checkpoint.cosignatures {
            let device = log
                .state()
                .devices
                .get(&cosignature.device)
                .ok_or_else(|| fail("co-signed by an unknown device"))?;
            entry
                .checkpoint
                .verify_cosignature(cosignature.device, &device.record.signing_key)
                .map_err(|_| fail("a co-signature does not verify"))?;
        }
        if payloads.insert(entry.seq, payload).is_some() {
            return Err(fail("appears twice"));
        }
    }
    let start = if first.seq == 1 {
        Hash::default()
    } else {
        payloads
            .get(&(first.seq - 1))
            .map(|payload| payload.hash)
            .ok_or_else(|| invalid("no checkpoint vouches for the first kept audit event"))?
    };
    verify_chain(start, first.seq, &archive.audit)
        .map_err(|error| invalid(format!("audit chain: {error}")))?;
    for event in &archive.audit {
        if let Some(payload) = payloads.get(&event.seq)
            && payload.hash != event.hash
        {
            return Err(invalid(format!(
                "checkpoint {} contradicts the audit chain",
                event.seq
            )));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checkpoint::{Checkpoint, CheckpointPayload};
    use crate::composite::CompositeKey;
    use crate::rules::fixtures::{Org, TIME};

    fn event(org: Id, seq: u64, prev: Hash, action: &str) -> AuditEvent {
        let mut event = AuditEvent {
            seq,
            time: TIME,
            org: Some(org),
            actor_user: None,
            actor_device: None,
            session_kind: None,
            ip: None,
            user_agent: None,
            action: action.into(),
            store: None,
            object: None,
            version: None,
            outcome: "ok".into(),
            detail: None,
            prev_hash: prev,
            hash: Hash::default(),
        };
        event.hash = event.compute_hash();
        event
    }

    /// An archive of `org` without stores, with two audit events, the
    /// second checkpointed by `key`.
    fn archive_of(org: &Org, key: &CompositeKey) -> OrgArchive {
        let id = org.log.state().org;
        let first = event(id, 1, Hash::default(), "org.create");
        let second = event(id, 2, first.hash, "org.export");
        let checkpoint = Checkpoint::sign(
            &CheckpointPayload {
                chain: None,
                org: Some(id),
                seq: 2,
                hash: second.hash,
                log_head: Some(org.log.head()),
                time: TIME,
            },
            key,
        )
        .unwrap();
        OrgArchive {
            org: id,
            name: org.log.state().name.clone(),
            exported: TIME,
            server_key: key.public_key(),
            log: org.log.entries().to_vec(),
            stores: Vec::new(),
            users: Vec::new(),
            audit: vec![first, second],
            checkpoints: vec![CheckpointEntry { seq: 2, checkpoint }],
            reviews: Vec::new(),
            scim_users: Vec::new(),
            scim_groups: Vec::new(),
        }
    }

    fn archive(key: &CompositeKey) -> OrgArchive {
        archive_of(&Org::new(), key)
    }

    /// An organization with one store of two index versions: the first
    /// writes one object, the second deletes nothing and writes another.
    fn with_store(key: &CompositeKey) -> OrgArchive {
        with_store_merging(key, Vec::new())
    }

    /// The same, whose second index version merges `merges`.
    fn with_store_merging(key: &CompositeKey, merges: Vec<Hash>) -> OrgArchive {
        let mut org = Org::new();
        let store = Id::random();
        org.append(Body::StoreCreate { store });
        org.append(Body::StoreEpoch {
            store,
            epoch: 0,
            names_commit: Hash([1; 32]),
            data_commit: Hash([2; 32]),
            full: vec![org.device],
            names_only: Vec::new(),
        });
        let lookup = Bytes(vec![5; 64]);
        let objects = [object(1), object(1)];
        let payload = |version: u64, prev: Option<Hash>, changed: Id| IndexPayload {
            store,
            version,
            prev,
            merges: Vec::new(),
            epoch: 0,
            log_head: org.log.head(),
            time: TIME,
            index: Bytes(vec![7; 16]),
            lookup_hash: Some(Hash::of(&lookup.0)),
            changed: vec![changed],
            deleted: Vec::new(),
        };
        let seal = |payload: &IndexPayload| IndexVersion {
            envelope: Envelope::seal(Context::Index, payload, org.device, &org.key).unwrap(),
            time: TIME,
        };
        let first = seal(&payload(1, None, objects[0].id));
        let second = seal(&IndexPayload {
            merges,
            ..payload(2, Some(first.envelope.hash()), objects[1].id)
        });
        let head = second.envelope.hash();
        let mut archive = archive_of(&org, key);
        archive.stores.push(StoreArchive {
            id: store,
            created: TIME,
            version: 2,
            index_hash: Some(head),
            lookup: Some(lookup),
            index_versions: vec![first, second],
            objects: objects
                .into_iter()
                .map(|object| StoredObject {
                    object,
                    created: TIME,
                })
                .collect(),
            wrappings: vec![StoredWrapping {
                wrapping: Wrapping {
                    epoch: 0,
                    device: org.device,
                    full: true,
                    ciphertext: Bytes(vec![1; 32]),
                },
                uploaded_by: org.device,
            }],
            chain: Vec::new(),
        });
        archive
    }

    fn object(version: u64) -> SealedObject {
        SealedObject {
            id: Id::random(),
            version,
            epoch: 0,
            ciphertext: Bytes(vec![1; 32]),
        }
    }

    fn refusal(archive: &OrgArchive) -> String {
        check(archive).unwrap_err().to_string()
    }

    /// Exports check the format and the key before the rest of the archive
    /// arrives, which needs them at its start.
    #[test]
    fn sealed_archives_start_with_the_format_and_the_key() {
        let key = CompositeKey::generate();
        let bytes = seal(&with_store(&key), &key).unwrap();
        let start = format!(
            r#"{{"format":"{FORMAT}","key":{},"#,
            serde_json::to_string(&key.public_key()).unwrap()
        );
        assert!(bytes.starts_with(start.as_bytes()));
    }

    #[test]
    fn sealed_archives_open_with_the_exporting_key() {
        let key = CompositeKey::generate();
        let archive = with_store(&key);
        let bytes = seal(&archive, &key).unwrap();
        let verified = open(&bytes, &key.public_key()).unwrap();
        assert_eq!(verified.archive, archive);
        assert_eq!(verified.log.state().org, archive.org);
        assert_eq!(
            verified.digest,
            Hash::of(serde_json::to_string(&archive).unwrap().as_bytes())
        );
    }

    #[test]
    fn another_key_another_format_or_changed_bytes_are_refused() {
        let key = CompositeKey::generate();
        let bytes = seal(&archive(&key), &key).unwrap();
        let other = CompositeKey::generate();
        assert_eq!(
            open(&bytes, &other.public_key()).unwrap_err(),
            ArchiveError::OtherKey
        );

        let text = String::from_utf8(bytes).unwrap();
        let renamed = text.replace(FORMAT, "pasejo-org-export/v0");
        assert!(matches!(
            open(renamed.as_bytes(), &key.public_key()).unwrap_err(),
            ArchiveError::Format(_)
        ));
        let changed = text.replace("\"Acme\"", "\"Acmf\"");
        assert_eq!(
            open(changed.as_bytes(), &key.public_key()).unwrap_err(),
            ArchiveError::Signature
        );
        assert!(matches!(
            open(b"{}", &key.public_key()).unwrap_err(),
            ArchiveError::Malformed(_)
        ));
    }

    #[test]
    fn an_archive_signed_by_one_key_naming_another_is_refused() {
        let key = CompositeKey::generate();
        let other = CompositeKey::generate();
        let mut archive = archive(&key);
        archive.server_key = other.public_key();
        let bytes = seal(&archive, &key).unwrap();
        // The file names the archive's key, which did not sign it.
        assert_eq!(
            open(&bytes, &other.public_key()).unwrap_err(),
            ArchiveError::Signature
        );
    }

    #[test]
    fn checkpoints_of_another_server_or_beyond_the_chain_are_refused() {
        let key = CompositeKey::generate();
        let mut archive = archive(&key);
        let other = CompositeKey::generate();
        archive.checkpoints[0].checkpoint.server_signature = Bytes(
            sign(
                Context::Checkpoint,
                &archive.checkpoints[0].checkpoint.payload.0,
                &other,
            )
            .unwrap(),
        );
        assert!(refusal(&archive).contains("not signed"));

        let mut archive = self::archive(&key);
        archive.audit.pop();
        assert!(refusal(&archive).contains("another chain or position"));

        let mut archive = self::archive(&key);
        archive.audit.remove(0);
        assert!(refusal(&archive).contains("no checkpoint vouches"));
    }

    #[test]
    fn a_log_of_another_organization_is_refused() {
        let key = CompositeKey::generate();
        let mut archive = archive(&key);
        archive.name = "Other".into();
        assert!(refusal(&archive).contains("another organization"));
        let mut archive = self::archive(&key);
        archive.log.clear();
        assert!(matches!(check(&archive), Err(ArchiveError::Log(..))));
    }

    #[test]
    fn a_store_the_log_creates_passes() {
        let key = CompositeKey::generate();
        let archive = with_store(&key);
        check(&archive).unwrap();
    }

    #[test]
    fn stores_must_be_exactly_those_the_log_creates() {
        let key = CompositeKey::generate();
        let mut archive = with_store(&key);
        archive.stores.push(archive.stores[0].clone());
        assert!(refusal(&archive).contains("appears twice"));

        let mut archive = with_store(&key);
        archive.stores.clear();
        assert!(refusal(&archive).contains("differ from those the log creates"));

        let mut archive = with_store(&key);
        archive.stores[0].id = Id::random();
        assert!(refusal(&archive).contains("the log does not create it"));
    }

    #[test]
    fn index_versions_chain_up_to_the_head_and_its_lookup() {
        let key = CompositeKey::generate();
        let mut archive = with_store(&key);
        archive.stores[0].index_versions.swap(0, 1);
        assert!(refusal(&archive).contains("index versions are not contiguous"));

        let mut archive = with_store(&key);
        archive.stores[0].version = 3;
        assert!(refusal(&archive).contains("the head does not match"));

        let mut archive = with_store(&key);
        archive.stores[0].index_hash = Some(Hash([9; 32]));
        assert!(refusal(&archive).contains("the head does not match"));

        let mut archive = with_store(&key);
        archive.stores[0].lookup = Some(Bytes(vec![6; 64]));
        assert!(refusal(&archive).contains("the lookup object does not match"));
    }

    #[test]
    fn what_only_file_stores_have_is_refused() {
        let key = CompositeKey::generate();
        let mut org = Org::new();
        let store = Id::random();
        org.append(Body::StoreCreate { store });
        let recipient = "age1keyholder".to_owned();
        let keyholder = crate::device::keyholder_id(store, &recipient);
        org.append(Body::KeyholderAdd {
            store,
            recipient,
            label: "host".into(),
        });
        assert!(refusal(&archive_of(&org, &key)).contains("entry 2 concerns a keyholder"));
        org.append(Body::KeyholderRemove { store, keyholder });
        assert!(refusal(&archive_of(&org, &key)).contains("entry 2 concerns a keyholder"));

        let merging = with_store_merging(&key, vec![Hash([1; 32])]);
        assert!(refusal(&merging).contains("an index version merges others"));
    }

    #[test]
    fn objects_are_named_by_the_index_kept_within_the_history_and_present() {
        let key = CompositeKey::generate();
        let mut archive = with_store(&key);
        archive.stores[0].objects.push(StoredObject {
            object: object(1),
            created: TIME,
        });
        assert!(refusal(&archive).contains("named by no index version"));

        let mut archive = with_store(&key);
        archive.stores[0].objects[0].object.epoch = 1;
        assert!(refusal(&archive).contains("invalid epoch or size"));

        let mut archive = with_store(&key);
        archive.stores[0].objects[0].object.ciphertext = Bytes(vec![0; MAX_OBJECT + 1]);
        assert!(refusal(&archive).contains("invalid epoch or size"));

        let mut archive = with_store(&key);
        let kept = archive.stores[0].objects[0].clone();
        archive.stores[0].objects.push(kept);
        assert!(refusal(&archive).contains("duplicated or beyond the history"));

        let mut archive = with_store(&key);
        let first = archive.stores[0].objects[0].clone();
        archive.stores[0]
            .objects
            .extend((2..=HISTORY).map(|version| StoredObject {
                object: SealedObject {
                    version,
                    ..first.object.clone()
                },
                created: TIME,
            }));
        check(&archive).unwrap();
        archive.stores[0].objects.push(StoredObject {
            object: SealedObject {
                version: HISTORY + 1,
                ..first.object
            },
            created: TIME,
        });
        assert!(refusal(&archive).contains("duplicated or beyond the history"));

        let mut archive = with_store(&key);
        let missing = archive.stores[0].objects.remove(1).object.id;
        assert!(refusal(&archive).contains(&format!("object {missing} is missing")));
    }

    #[test]
    fn wrappings_and_chain_links_name_known_epochs_once() {
        let key = CompositeKey::generate();
        let mut archive = with_store(&key);
        let wrapping = archive.stores[0].wrappings[0].clone();
        archive.stores[0].wrappings.push(wrapping);
        assert!(refusal(&archive).contains("a wrapping is duplicated or invalid"));

        let mut archive = with_store(&key);
        archive.stores[0].wrappings[0].wrapping.epoch = 1;
        assert!(refusal(&archive).contains("a wrapping is duplicated or invalid"));

        let mut archive = with_store(&key);
        archive.stores[0].wrappings[0].wrapping.ciphertext = Bytes(vec![0; MAX_WRAPPING + 1]);
        assert!(refusal(&archive).contains("a wrapping is duplicated or invalid"));

        for epoch in [0, 1] {
            let mut archive = with_store(&key);
            archive.stores[0].chain.push(ChainLink {
                epoch,
                prev_names: Bytes(vec![1; 8]),
                prev_data: Bytes(vec![1; 8]),
            });
            assert!(refusal(&archive).contains("a chain link names an invalid epoch"));
        }
    }

    #[test]
    fn users_reviews_and_scim_records_appear_once_and_refer_to_what_exists() {
        let key = CompositeKey::generate();
        let user = UserRecord {
            id: Id::random(),
            issuer: "https://issuer".into(),
            subject: "ada".into(),
            email: "ada@example.com".into(),
            name: "Ada".into(),
            machine: false,
            active: true,
            created: TIME,
        };
        let mut archive = archive(&key);
        archive.users = vec![user.clone(), user.clone()];
        assert!(refusal(&archive).contains("appears twice"));

        let mut archive = self::archive(&key);
        archive.users = vec![user.clone()];
        archive.scim_users = vec![ScimUserRecord {
            user: Id::random(),
            external_id: None,
            user_name: "ada".into(),
            active: true,
            deleted: false,
            resource: serde_json::json!({}),
            created: TIME,
            modified: TIME,
        }];
        assert!(refusal(&archive).contains("has no user record"));
        archive.scim_users[0].user = user.id;
        check(&archive).unwrap();

        let group = ScimGroupRecord {
            id: Id::random(),
            display_name: "Ops".into(),
            external_id: None,
            members: Vec::new(),
            deleted: false,
            created: TIME,
            modified: TIME,
        };
        archive.scim_groups = vec![group.clone(), group];
        assert!(refusal(&archive).contains("SCIM group"));

        let mut archive = self::archive(&key);
        archive.reviews = vec![Review {
            id: Id::random(),
            store: Id::random(),
            reviewers: Vec::new(),
            due: TIME,
            created: TIME,
            created_by: Id::random(),
            items: Vec::new(),
            complete: false,
        }];
        assert!(refusal(&archive).contains("names an unknown store"));
    }
}
