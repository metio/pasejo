// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Organization archives: what an export reads through the storage traits,
//! how the exporting server signs it, and everything an import checks
//! before it writes a row.
//!
//! An archive holds an organization's membership log, its stores with every
//! index version, the kept object versions, wrappings and epoch chain
//! links, its audit chain with the checkpoints, its access reviews, the
//! SCIM state, and the records of the users the log and SCIM name. It holds
//! no sessions, nonces, sign-in flows, passkeys, recovery codes or SCIM
//! tokens, and none of the pending inputs a member can repeat: enrollments,
//! join requests and proposals.
//!
//! The exporting server signs the archive's bytes with its checkpoint key
//! under [`Context::Export`]. An import requires the operator to name that
//! key, checks the signature, and then verifies the content the way clients
//! do: it replays the log from genesis, checks every index version against
//! the log and the one before it, recomputes the audit chain and checks
//! every checkpoint and co-signature.

use std::collections::{BTreeMap, BTreeSet};

use pasejo_protocol::api::{ChainLink, CheckpointEntry, Review};
use pasejo_protocol::checkpoint::{AuditEvent, verify_chain};
use pasejo_protocol::encoding::{Bytes, Fixed};
use pasejo_protocol::envelope::{Context, Envelope, PublicKeys, Signer, try_sign, verify};
use pasejo_protocol::log::{Entry, OrgLog};
use pasejo_protocol::store::{IndexPayload, Pin, check_chain};
use pasejo_protocol::{Hash, Id, Millis};
use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;

use crate::audit;
use crate::error::{ApiError, ApiResult};
use crate::storage::{
    ArchiveStorage, AuditStorage, ImportedCheckpoint, IndexVersion, LogStorage, OrgStorage,
    ReviewStorage, ScimGroup, ScimStorage, ScimUser, StorageError, StoredObject, StoredWrapping,
    UserRecord,
};
use crate::stores::{HISTORY, MAX_OBJECT, MAX_WRAPPING, existing_at};

/// The format an archive file names.
pub const FORMAT: &str = "pasejo-org-export/v1";

/// How often an export reads again when the organization changed while it
/// read.
const ATTEMPTS: usize = 5;

/// Audit events read per page.
const PAGE: u64 = 1000;

/// One organization as an export carries it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrgArchive {
    pub org: Id,
    pub name: String,
    /// When the archive was read.
    pub exported: Millis,
    /// The checkpoint key of the exporting server, which signs the
    /// archive and every checkpoint in it.
    pub server_key: Fixed<32>,
    /// The ML-DSA-65 half of that key when it is hybrid; its checkpoints
    /// then carry hybrid signatures. The archive's own signature by
    /// `server_key` covers it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_ml_dsa_key: Option<Bytes>,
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

impl From<ScimUser> for ScimUserRecord {
    fn from(user: ScimUser) -> Self {
        Self {
            user: user.user,
            external_id: user
                .resource
                .get("externalId")
                .and_then(serde_json::Value::as_str)
                .map(ToOwned::to_owned),
            user_name: user.user_name,
            active: user.active,
            deleted: user.deleted,
            resource: user.resource,
            created: user.created,
            modified: user.modified,
        }
    }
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

impl From<ScimGroup> for ScimGroupRecord {
    fn from(group: ScimGroup) -> Self {
        Self {
            id: group.id,
            display_name: group.display_name,
            external_id: group.external_id,
            members: group.members,
            deleted: group.deleted,
            created: group.created,
            modified: group.modified,
        }
    }
}

/// The file an export answers: the archive's exact bytes and the exporting
/// server's signature over them.
#[derive(Serialize)]
struct SignedOut<'a> {
    format: &'static str,
    key: Fixed<32>,
    signature: Fixed<64>,
    archive: &'a RawValue,
}

#[derive(Deserialize)]
struct SignedIn<'a> {
    format: String,
    key: Fixed<32>,
    signature: Fixed<64>,
    #[serde(borrow)]
    archive: &'a RawValue,
}

fn internal(error: impl std::fmt::Display) -> ApiError {
    StorageError::from(anyhow::anyhow!("{error}")).into()
}

/// Reads `org` through the storage traits.
///
/// The reads are not one transaction, so the export reads the log before
/// and after everything else and reads again while it moved; a store whose
/// head moved while its versions were read is read again too.
///
/// # Errors
///
/// Fails with `unknown_org` for an organization without a log, and with
/// `conflict` when the organization keeps changing.
// The storage traits leave their futures without a `Send` bound; a caller
// naming a backend whose futures are `Send` gets a `Send` future.
#[allow(clippy::future_not_send)]
pub async fn export<S>(
    storage: &S,
    org: Id,
    server_key: &PublicKeys,
    now: Millis,
) -> ApiResult<OrgArchive>
where
    S: LogStorage + OrgStorage + AuditStorage + ReviewStorage + ScimStorage + ArchiveStorage,
{
    for _ in 0..ATTEMPTS {
        let entries = storage.log_after(org, None).await?;
        if entries.is_empty() {
            return Err(ApiError::new(
                pasejo_protocol::api::ErrorCode::UnknownOrg,
                "unknown organization",
            ));
        }
        let log = OrgLog::replay(entries.clone())
            .map_err(|(seq, rejection)| internal(format!("log entry {seq}: {rejection}")))?;
        let chain = audit::chain(Some(org));
        // Checkpoints first: every one of them names an event the later
        // read of the chain holds.
        let checkpoints = storage
            .checkpoints(&chain, 0)
            .await?
            .into_iter()
            .map(|(seq, checkpoint)| CheckpointEntry { seq, checkpoint })
            .collect();
        let mut stores = Vec::new();
        for (id, state) in &log.state().stores {
            let created = entries
                .get(usize::try_from(state.created_seq).unwrap_or(usize::MAX))
                .and_then(|envelope| envelope.open::<Entry>().ok())
                .map_or(0, |entry| entry.time);
            match read_store(storage, org, *id, created).await? {
                Some(store) => stores.push(store),
                None => break,
            }
        }
        let mut events = Vec::new();
        loop {
            let since = events.last().map_or(0, |event: &AuditEvent| event.seq);
            let page = storage.audit_events(&chain, since, PAGE).await?;
            let done = (page.len() as u64) < PAGE;
            events.extend(page);
            if done {
                break;
            }
        }
        let reviews = storage.reviews(org).await?;
        let scim_users: Vec<ScimUserRecord> = storage
            .scim_users(org, true)
            .await?
            .into_iter()
            .map(ScimUserRecord::from)
            .collect();
        let scim_groups = storage
            .scim_groups(org, true)
            .await?
            .into_iter()
            .map(ScimGroupRecord::from)
            .collect();
        let named: BTreeSet<Id> = log
            .state()
            .members
            .keys()
            .copied()
            .chain(
                log.state()
                    .devices
                    .values()
                    .map(|device| device.record.user),
            )
            .chain(scim_users.iter().map(|user| user.user))
            .collect();
        let users = storage
            .user_records(&named.into_iter().collect::<Vec<_>>())
            .await?;
        let last = storage.log_last_seq(org).await?;
        let consistent =
            stores.len() == log.state().stores.len() && last == Some(log.state().next_seq - 1);
        if consistent {
            return Ok(OrgArchive {
                org,
                name: log.state().name.clone(),
                exported: now,
                server_key: server_key.ed25519,
                server_ml_dsa_key: server_key.ml_dsa.clone(),
                log: entries,
                stores,
                users,
                audit: events,
                checkpoints,
                reviews,
                scim_users,
                scim_groups,
            });
        }
    }
    Err(ApiError::new(
        pasejo_protocol::api::ErrorCode::Conflict,
        "the organization kept changing during the export; export it again",
    ))
}

/// One store, or `None` when a commit moved it while it was read.
#[allow(clippy::future_not_send)]
async fn read_store<S>(
    storage: &S,
    org: Id,
    store: Id,
    created: Millis,
) -> ApiResult<Option<StoreArchive>>
where
    S: OrgStorage + ArchiveStorage,
{
    for _ in 0..ATTEMPTS {
        let Some(head) = storage.store_head(org, store).await? else {
            return Ok(None);
        };
        let Some(lookup) = storage.store_lookup(org, store).await? else {
            return Ok(None);
        };
        let index_versions = storage.index_versions(store).await?;
        let objects = storage.object_versions(store).await?;
        let wrappings = storage.store_wrappings(store).await?;
        let chain = storage.chain(store).await?;
        let after = storage.store_head(org, store).await?;
        if after == Some(head)
            && lookup.version == head.version
            && index_versions.len() as u64 == head.version
        {
            return Ok(Some(StoreArchive {
                id: store,
                created,
                version: head.version,
                index_hash: head.index_hash,
                lookup: lookup.lookup.map(Bytes),
                index_versions,
                objects,
                wrappings,
                chain,
            }));
        }
    }
    Ok(None)
}

/// Serializes and signs an archive with the checkpoint key.
///
/// # Errors
///
/// Fails when the key cannot sign.
pub fn seal<S: Signer + ?Sized>(archive: &OrgArchive, key: &S) -> ApiResult<Vec<u8>> {
    let bytes = serde_json::to_string(archive).map_err(internal)?;
    // The archive names the Ed25519 half of the checkpoint key and carries
    // a classic signature by that half.
    let signature = key
        .sign_message(&Context::Export.message(bytes.as_bytes()))
        .map_err(internal)?;
    let raw = RawValue::from_string(bytes).map_err(internal)?;
    serde_json::to_vec(&SignedOut {
        format: FORMAT,
        key: Fixed(archive.server_key.0),
        signature: Fixed(signature),
        archive: &raw,
    })
    .map_err(internal)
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
pub fn open(bytes: &[u8], source_key: &[u8; 32]) -> Result<VerifiedArchive, ArchiveError> {
    let signed: SignedIn<'_> = serde_json::from_slice(bytes)
        .map_err(|error| ArchiveError::Malformed(error.to_string()))?;
    if signed.format != FORMAT {
        return Err(ArchiveError::Format(signed.format));
    }
    if signed.key.0 != *source_key {
        return Err(ArchiveError::OtherKey);
    }
    let raw = signed.archive.get().as_bytes();
    verify(Context::Export, raw, source_key, &signed.signature.0)
        .map_err(|_| ArchiveError::Signature)?;
    let archive: OrgArchive =
        serde_json::from_slice(raw).map_err(|error| ArchiveError::Malformed(error.to_string()))?;
    if archive.server_key.0 != *source_key {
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

fn check_store(log: &OrgLog, store: &StoreArchive) -> Result<(), ArchiveError> {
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
    let keys = PublicKeys {
        ed25519: archive.server_key,
        ml_dsa: archive.server_ml_dsa_key.clone(),
    };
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
            .verify_server_keys(&keys)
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
                .verify_cosignature_keys(cosignature.device, &device.record.keys())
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

/// Signs every checkpoint of an archive again with `key`.
///
/// Payloads and co-signatures stay as they are, so clients that pinned this
/// server's key verify the whole chain. [`open`] verified the exporting
/// server's signatures first.
///
/// # Errors
///
/// Fails when the key cannot sign or a payload does not parse.
pub fn resign<S: Signer + ?Sized>(
    archive: &OrgArchive,
    key: &S,
) -> Result<Vec<ImportedCheckpoint>, pasejo_protocol::Error> {
    archive
        .checkpoints
        .iter()
        .map(|entry| {
            let payload = &entry.checkpoint.payload.0;
            let parsed: pasejo_protocol::checkpoint::CheckpointPayload =
                serde_json::from_slice(payload)?;
            let signature = try_sign(Context::Checkpoint, payload, key)?;
            Ok(ImportedCheckpoint {
                seq: entry.seq,
                payload: payload.clone(),
                signature: signature.ed25519,
                ml_dsa_signature: signature.ml_dsa,
                cosignatures: entry.checkpoint.cosignatures.clone(),
                time: parsed.time,
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use ed25519_dalek::SigningKey;
    use pasejo_protocol::checkpoint::Checkpoint;
    use rand_core::OsRng;

    use super::*;
    use crate::audit::{Event, Origin, Sealer};
    use crate::fixtures::{Org, TIME};
    use crate::storage::AuditHead;

    /// An archive of an organization with only its genesis and two audit
    /// events, the second checkpointed by `key`.
    fn archive(key: &SigningKey) -> OrgArchive {
        let org = Org::new();
        let id = org.log.state().org;
        let sealer = Sealer {
            now: TIME,
            log_head: Some(org.log.head()),
            checkpoint_every: 2,
            key,
        };
        let first = sealer
            .seal(
                AuditHead::default(),
                Event::ok("org.create").org(id),
                Origin::default(),
            )
            .unwrap();
        let head = AuditHead {
            seq: 1,
            hash: first.event.hash,
            checkpoint_seq: 0,
        };
        let second = sealer
            .seal(head, Event::ok("org.export").org(id), Origin::default())
            .unwrap();
        let checkpoint = second.checkpoint.clone().unwrap();
        OrgArchive {
            org: id,
            name: org.log.state().name.clone(),
            exported: TIME,
            server_key: Fixed(key.verifying_key().to_bytes()),
            server_ml_dsa_key: None,
            log: org.log.entries().to_vec(),
            stores: Vec::new(),
            users: Vec::new(),
            audit: vec![first.event, second.event],
            checkpoints: vec![CheckpointEntry {
                seq: checkpoint.seq,
                checkpoint: Checkpoint {
                    payload: Bytes(checkpoint.payload),
                    server_signature: Fixed(checkpoint.signature),
                    server_ml_dsa: None,
                    cosignatures: Vec::new(),
                },
            }],
            reviews: Vec::new(),
            scim_users: Vec::new(),
            scim_groups: Vec::new(),
        }
    }

    fn key_of(key: &SigningKey) -> [u8; 32] {
        key.verifying_key().to_bytes()
    }

    #[test]
    fn sealed_archives_open_with_the_exporting_key() {
        let key = SigningKey::generate(&mut OsRng);
        let archive = archive(&key);
        let bytes = seal(&archive, &key).unwrap();
        let verified = open(&bytes, &key_of(&key)).unwrap();
        assert_eq!(verified.archive, archive);
        assert_eq!(
            verified.digest,
            Hash::of(serde_json::to_string(&archive).unwrap().as_bytes())
        );
    }

    #[test]
    fn another_key_another_format_or_changed_bytes_are_refused() {
        let key = SigningKey::generate(&mut OsRng);
        let bytes = seal(&archive(&key), &key).unwrap();
        let other = SigningKey::generate(&mut OsRng);
        assert_eq!(
            open(&bytes, &key_of(&other)).unwrap_err(),
            ArchiveError::OtherKey
        );

        let text = String::from_utf8(bytes.clone()).unwrap();
        let renamed = text.replace(FORMAT, "pasejo-org-export/v0");
        assert!(matches!(
            open(renamed.as_bytes(), &key_of(&key)).unwrap_err(),
            ArchiveError::Format(_)
        ));
        let changed = text.replace("\"Acme\"", "\"Acmf\"");
        assert_eq!(
            open(changed.as_bytes(), &key_of(&key)).unwrap_err(),
            ArchiveError::Signature
        );
        assert!(matches!(
            open(b"{}", &key_of(&key)).unwrap_err(),
            ArchiveError::Malformed(_)
        ));
    }

    #[test]
    fn an_archive_signed_by_one_key_naming_another_is_refused() {
        let key = SigningKey::generate(&mut OsRng);
        let other = SigningKey::generate(&mut OsRng);
        let mut archive = archive(&key);
        archive.server_key = Fixed(key_of(&other));
        let bytes = seal(&archive, &key).unwrap();
        // The file names the archive's key, which did not sign it.
        assert_eq!(
            open(&bytes, &key_of(&other)).unwrap_err(),
            ArchiveError::Signature
        );
    }

    #[test]
    fn checkpoints_of_another_server_or_beyond_the_chain_are_refused() {
        let key = SigningKey::generate(&mut OsRng);
        let mut archive = archive(&key);
        let other = SigningKey::generate(&mut OsRng);
        archive.checkpoints[0].checkpoint.server_signature =
            Fixed(pasejo_protocol::envelope::sign(
                Context::Checkpoint,
                &archive.checkpoints[0].checkpoint.payload.0,
                &other,
            ));
        assert!(
            check(&archive)
                .unwrap_err()
                .to_string()
                .contains("not signed")
        );

        let mut archive = self::archive(&key);
        archive.audit.pop();
        assert!(
            check(&archive)
                .unwrap_err()
                .to_string()
                .contains("another chain or position")
        );

        let mut archive = self::archive(&key);
        archive.audit.remove(0);
        assert!(
            check(&archive)
                .unwrap_err()
                .to_string()
                .contains("no checkpoint vouches")
        );
    }

    #[test]
    fn resigned_checkpoints_keep_payload_and_verify_under_the_new_key() {
        let key = SigningKey::generate(&mut OsRng);
        let archive = archive(&key);
        let new = SigningKey::generate(&mut OsRng);
        let resigned = resign(&archive, &new).unwrap();
        assert_eq!(resigned.len(), 1);
        assert_eq!(
            resigned[0].payload,
            archive.checkpoints[0].checkpoint.payload.0
        );
        assert_eq!(resigned[0].time, TIME);
        verify(
            Context::Checkpoint,
            &resigned[0].payload,
            &key_of(&new),
            &resigned[0].signature,
        )
        .unwrap();
    }
}
