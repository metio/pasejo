// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! `pasejo-server import`: loads an organization archive another server
//! exported, after verifying it the way clients verify what a server
//! serves.

use std::collections::BTreeSet;

use anyhow::{Context as _, bail};
use pasejo_protocol::api::PlanView;
use pasejo_protocol::encoding::b64;
use pasejo_protocol::envelope::{PublicKey, Signer as _};
use pasejo_protocol::{Hash, Id};
use pasejo_server_core::export::{self, OrgArchive, VerifiedArchive};
use pasejo_server_core::plans::{self as rules, Limited};
use pasejo_server_core::storage::{ArchiveStorage, ImportOutcome, ImportPlan};

use crate::audit::{self, Event};
use crate::plans;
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
    /// Where the organization stands under the plan it was given.
    pub plan: PlanView,
}

/// The bytes of every object version in `archive`, which is what the
/// importing server stores and counts.
fn storage_bytes(archive: &OrgArchive) -> u64 {
    archive
        .stores
        .iter()
        .flat_map(|store| &store.objects)
        .map(|stored| stored.object.ciphertext.0.len() as u64)
        .sum()
}

/// What `pasejo-server import` prints about the plan of `org`: its name,
/// every limit the organization is above with what that blocks, and how to
/// change the plan if there is one.
#[must_use]
pub fn plan_lines(org: Id, view: &PlanView) -> Vec<String> {
    let Some(plan) = &view.plan else {
        return vec!["plan: none; the organization is unlimited".into()];
    };
    let mut lines = vec![format!("plan: {plan}")];
    for rules::Excess {
        limited,
        used,
        limit,
    } in rules::excess(view)
    {
        lines.push(match limited {
            Limited::Seats => format!(
                "over the plan's seats: {used} used, {limit} allowed; no person can be added until members leave"
            ),
            Limited::DevicesPerPerson => format!(
                "over the plan's devices per person: one person holds {used}, {limit} allowed; whoever holds {limit} or more adds no device until they are below the limit"
            ),
            Limited::Stores => format!(
                "over the plan's stores: {used} used, {limit} allowed; no store can be created until some are deleted"
            ),
            Limited::StorageBytes => format!(
                "over the plan's storage: {used} bytes used, {limit} allowed; no value can be added or changed, HOTP counters included"
            ),
        });
    }
    if lines.len() > 1 {
        lines.push(format!(
            "to change the plan: pasejo-server plan set {org} --plan NAME"
        ));
    }
    lines
}

/// Verifies `bytes` as an archive signed by the server whose checkpoint key
/// is `source_key`, and writes the organization with an active record of
/// `plan`, or of the configured default plan without one.
///
/// The archive's checkpoints are signed again with this server's
/// checkpoint key, keeping their payloads and co-signatures. The import is
/// audited as `org.import` in the organization's chain, naming the source
/// key, the archive's digest and the plan, and that event is checkpointed at
/// once. An organization above a limit of its plan is imported all the same.
///
/// # Errors
///
/// Fails when the catalog lacks `plan`, when the archive does not verify, when
/// the organization, one of its stores or users exists here already, or when
/// the database does.
pub async fn import(
    state: &AppState,
    bytes: &[u8],
    source_key: &PublicKey,
    plan: Option<&str>,
) -> anyhow::Result<Imported> {
    let record =
        plans::import_record(state, plan).map_err(|error| anyhow::anyhow!(error.message))?;
    let VerifiedArchive {
        archive,
        log,
        digest,
    } = export::open(bytes, source_key).context("the archive is refused")?;
    let checkpoints = export::resign(&archive, &state.keys.checkpoint)?;
    let machines: BTreeSet<Id> = archive
        .users
        .iter()
        .filter(|user| user.machine)
        .map(|user| user.id)
        .collect();
    // Counted from the archive, so no read after the write can fail and hide
    // that the organization was imported.
    let view = rules::view(
        record.as_ref(),
        record
            .as_ref()
            .and_then(|record| state.config.plans.catalog.get(&record.plan).copied()),
        log.state(),
        &machines,
        storage_bytes(&archive),
        state.now(),
    );
    let outcome = state
        .db
        .import_org(ImportPlan {
            archive: &archive,
            checkpoints: &checkpoints,
            record: record.as_ref(),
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
    let mut detail = format!(
        "source key {}, archive {}",
        b64(source_key.bytes()),
        b64(&digest.0)
    );
    if let Some(record) = &record {
        detail.push_str(", plan ");
        detail.push_str(&record.plan);
    }
    // Repeating the import is refused from here on, so a failure says that
    // the organization is there.
    audit::record(state, None, Event::ok("org.import").org(org).detail(detail))
        .await
        .map_err(|error| anyhow::anyhow!(error.message))
        .with_context(|| {
            format!(
                "organization {org} was imported, but its import could not be recorded in the audit chain"
            )
        })?;
    audit::checkpoint_chain(state, &audit::chain(Some(org)))
        .await
        .map_err(|error| anyhow::anyhow!(error.message))
        .with_context(|| {
            format!(
                "organization {org} was imported, but its audit chain could not be checkpointed"
            )
        })?;
    Ok(Imported {
        org,
        name: archive.name,
        genesis: log.genesis_hash(),
        stores: archive.stores.len(),
        events: archive.audit.len(),
        checkpoint_key: state.keys.checkpoint.public_key(),
        plan: view,
    })
}

#[cfg(test)]
mod tests {
    use pasejo_protocol::api::{DeviceUsage, PlanLimits, PlanPhase, PlanStatus, PlanUsage};

    use super::*;

    fn view(plan: Option<&str>, limits: PlanLimits) -> PlanView {
        PlanView {
            plan: plan.map(Into::into),
            status: plan.map(|_| PlanStatus::Active),
            unknown_plan: false,
            updated: None,
            phase: PlanPhase::Active,
            lapsed_at: None,
            disabled_from: None,
            deletable_from: None,
            limits,
            usage: PlanUsage {
                seats: 5,
                stores: 3,
                storage_bytes: 52_311,
                devices_per_person: DeviceUsage {
                    most: 4,
                    at_limit: Vec::new(),
                },
            },
        }
    }

    #[test]
    fn the_plan_is_printed_with_every_limit_the_organization_is_above() {
        let org = Id::random();
        assert_eq!(
            plan_lines(org, &view(None, PlanLimits::default())),
            ["plan: none; the organization is unlimited"]
        );
        let at = PlanLimits {
            seats: Some(5),
            devices_per_person: Some(4),
            stores: Some(3),
            storage_bytes: Some(52_311),
        };
        assert_eq!(plan_lines(org, &view(Some("team"), at)), ["plan: team"]);
        let below = PlanLimits {
            seats: Some(2),
            devices_per_person: Some(2),
            stores: Some(1),
            storage_bytes: Some(1000),
        };
        assert_eq!(
            plan_lines(org, &view(Some("team"), below)),
            [
                "plan: team".to_owned(),
                "over the plan's seats: 5 used, 2 allowed; no person can be added until members leave".into(),
                "over the plan's devices per person: one person holds 4, 2 allowed; whoever holds 2 or more adds no device until they are below the limit".into(),
                "over the plan's stores: 3 used, 1 allowed; no store can be created until some are deleted".into(),
                "over the plan's storage: 52311 bytes used, 1000 allowed; no value can be added or changed, HOTP counters included".into(),
                format!("to change the plan: pasejo-server plan set {org} --plan NAME"),
            ]
        );
    }
}
