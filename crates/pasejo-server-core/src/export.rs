// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Organization archives: what an export reads through the storage traits
//! and how the exporting server signs it.
//!
//! The archive format and the checks an import runs before it writes a row
//! live in [`pasejo_protocol::archive`].
//!
//! An archive holds no sessions, nonces, sign-in flows, passkeys, recovery
//! codes or SCIM tokens, and none of the pending inputs a member can
//! repeat: enrollments, join requests and proposals.

use std::collections::BTreeSet;

use pasejo_protocol::api::CheckpointEntry;
pub use pasejo_protocol::archive::{
    ArchiveError, FORMAT, OrgArchive, ScimGroupRecord, ScimUserRecord, StoreArchive,
    VerifiedArchive, check, open,
};
use pasejo_protocol::checkpoint::AuditEvent;
use pasejo_protocol::encoding::Bytes;
use pasejo_protocol::envelope::{Context, PublicKey, Signer, sign};
use pasejo_protocol::log::{Entry, OrgLog};
use pasejo_protocol::{Id, Millis};

use crate::audit;
use crate::error::{ApiError, ApiResult};
use crate::storage::{
    ArchiveStorage, AuditStorage, ImportedCheckpoint, LogStorage, OrgStorage, ReviewStorage,
    ScimGroup, ScimStorage, ScimUser, StorageError,
};

/// How often an export reads again when the organization changed while it
/// read.
const ATTEMPTS: usize = 5;

/// Audit events read per page.
const PAGE: u64 = 1000;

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
    server_key: &PublicKey,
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
                server_key: server_key.clone(),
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
    pasejo_protocol::archive::seal(archive, key).map_err(internal)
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
            let signature = sign(Context::Checkpoint, payload, key)?;
            Ok(ImportedCheckpoint {
                seq: entry.seq,
                payload: payload.clone(),
                signature,
                cosignatures: entry.checkpoint.cosignatures.clone(),
                time: parsed.time,
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use pasejo_protocol::Hash;
    use pasejo_protocol::checkpoint::Checkpoint;
    use pasejo_protocol::composite::CompositeKey;
    use pasejo_protocol::envelope::verify;

    use super::*;
    use crate::audit::{Event, Origin, Sealer};
    use crate::fixtures::{Org, TIME};
    use crate::storage::AuditHead;

    /// An archive of an organization with only its genesis and two audit
    /// events, the second checkpointed by `key`.
    fn archive(key: &CompositeKey) -> OrgArchive {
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
            server_key: key.public_key(),
            log: org.log.entries().to_vec(),
            stores: Vec::new(),
            users: Vec::new(),
            audit: vec![first.event, second.event],
            checkpoints: vec![CheckpointEntry {
                seq: checkpoint.seq,
                checkpoint: Checkpoint {
                    payload: Bytes(checkpoint.payload),
                    server_signature: Bytes(checkpoint.signature),
                    cosignatures: Vec::new(),
                },
            }],
            reviews: Vec::new(),
            scim_users: Vec::new(),
            scim_groups: Vec::new(),
        }
    }

    fn key_of(key: &CompositeKey) -> PublicKey {
        key.public_key()
    }

    #[test]
    fn sealed_archives_open_with_the_exporting_key() {
        let key = CompositeKey::generate();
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
    fn resigned_checkpoints_keep_payload_and_verify_under_the_new_key() {
        let key = CompositeKey::generate();
        let archive = archive(&key);
        let new = CompositeKey::generate();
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
