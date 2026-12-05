// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! `pasejo-server import`: loads an organization archive another server
//! exported, after verifying it the way clients verify what a server
//! serves.

use anyhow::{Context as _, bail};
use pasejo_protocol::encoding::b64;
use pasejo_protocol::envelope::{PublicKey, Signer as _};
use pasejo_protocol::{Hash, Id};
use pasejo_server_core::export::{self, VerifiedArchive};
use pasejo_server_core::storage::{ArchiveStorage, ImportOutcome, ImportPlan};

use crate::audit::{self, Event};
use crate::state::AppState;

/// What an import loaded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Imported {
    pub org: Id,
    pub name: String,
    /// The genesis hash clients pinned for the organization.
    pub genesis: Hash,
    pub stores: usize,
    pub events: usize,
    /// This server's checkpoint key, which clients pin in place of the
    /// exporting server's.
    pub checkpoint_key: PublicKey,
}

/// Verifies `bytes` as an archive signed by the server whose checkpoint key
/// is `source_key`, and writes the organization.
///
/// The archive's checkpoints are signed again with this server's
/// checkpoint key, keeping their payloads and co-signatures. The import is
/// audited as `org.import` in the organization's chain, naming the source
/// key and the archive's digest, and that event is checkpointed at once.
///
/// # Errors
///
/// Fails when the archive does not verify, when the organization, one of
/// its stores or users exists here already, or when the database does.
pub async fn import(
    state: &AppState,
    bytes: &[u8],
    source_key: &PublicKey,
) -> anyhow::Result<Imported> {
    let VerifiedArchive {
        archive,
        log,
        digest,
    } = export::open(bytes, source_key).context("the archive is refused")?;
    let checkpoints = export::resign(&archive, &state.keys.checkpoint)?;
    let outcome = state
        .db
        .import_org(ImportPlan {
            archive: &archive,
            checkpoints: &checkpoints,
        })
        .await
        .map_err(|error| anyhow::anyhow!("{error:#}"))?;
    match outcome {
        ImportOutcome::Imported => {}
        ImportOutcome::OrgExists => bail!("organization {} exists on this server", archive.org),
        ImportOutcome::StoreExists(store) => bail!("store {store} exists on this server"),
        ImportOutcome::UserConflict(user) => bail!(
            "user {user} exists on this server with another identity, or its identity belongs to another user"
        ),
    }
    let org = archive.org;
    audit::record(
        state,
        None,
        Event::ok("org.import").org(org).detail(format!(
            "source key {}, archive {}",
            b64(source_key.bytes()),
            b64(&digest.0)
        )),
    )
    .await
    .map_err(|error| anyhow::anyhow!(error.message))?;
    audit::checkpoint_chain(state, &audit::chain(Some(org)))
        .await
        .map_err(|error| anyhow::anyhow!(error.message))?;
    Ok(Imported {
        org,
        name: archive.name,
        genesis: log.genesis_hash(),
        stores: archive.stores.len(),
        events: archive.audit.len(),
        checkpoint_key: state.keys.checkpoint.public_key(),
    })
}
