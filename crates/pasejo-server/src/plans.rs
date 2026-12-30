// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Holding organizations to their plans.
//!
//! Every organization request passes the gate of its plan's phase, the
//! limits are checked where the server already decides, and organizations
//! whose subscription lapsed long ago are deleted when configured.

use std::collections::BTreeSet;

use pasejo_protocol::api::ErrorCode;
use pasejo_protocol::log::{Body, Entry, OrgLog};
use pasejo_protocol::store::IndexPayload;
use pasejo_protocol::{Id, Millis};
use pasejo_server_core::plans::{self, Gate, Limits, Phase, PlanRecord};
use pasejo_server_core::storage::plans::PlanStorage;
use pasejo_server_core::storage::{DailyAllowance, Directory, OrgStorage};
use pasejo_server_core::stores;

use crate::audit::{self, Event};
use crate::error::{ApiError, ApiResult};
use crate::state::AppState;

/// Where an organization stands under its plan right now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Standing {
    pub phase: Phase,
    pub limits: Limits,
}

impl Standing {
    /// An organization without a plan record: active and unlimited.
    const UNLIMITED: Self = Self {
        phase: Phase::Active,
        limits: Limits {
            seats: None,
            devices_per_person: None,
            stores: None,
            storage_bytes: None,
        },
    };
}

/// The standing `record` gives at `now` under the configured catalog.
#[must_use]
pub fn standing_of(state: &AppState, record: Option<&PlanRecord>, now: Millis) -> Standing {
    record.map_or(Standing::UNLIMITED, |record| Standing {
        phase: record.phase(now),
        limits: record.limits(state.config.plans.catalog.get(&record.plan).copied()),
    })
}

/// The standing of `org` now.
///
/// # Errors
///
/// Fails when the database does.
pub async fn standing(state: &AppState, org: Id) -> ApiResult<Standing> {
    let record = state.db.plan(org).await?;
    Ok(standing_of(state, record.as_ref(), state.now()))
}

/// The path segments after `/v1/orgs/{org}/`, or `None` for a path
/// outside an organization.
fn org_route(path: &str) -> Option<Vec<&str>> {
    let rest = path.strip_prefix("/v1/orgs/")?;
    let mut segments = rest.split('/');
    segments.next()?;
    Some(segments.filter(|segment| !segment.is_empty()).collect())
}

/// Refuses a request to `org` by `method` on `path` that the
/// organization's phase does not allow.
///
/// Requests whose gate depends on their body pass while the organization
/// is lapsed; their handlers decide with [`admit_entry`] and
/// [`admit_commit`].
///
/// # Errors
///
/// Fails with `plan_lapsed` or `plan_disabled`, or when the database does.
pub async fn admit_route(state: &AppState, org: Id, method: &str, path: &str) -> ApiResult<()> {
    let Some(rest) = org_route(path) else {
        return Ok(());
    };
    let gate = plans::route_gate(method, &rest);
    standing(state, org).await?.phase.admit(gate)
}

/// The machine users among `users`.
async fn machines(
    state: &AppState,
    users: impl IntoIterator<Item = Id>,
) -> ApiResult<BTreeSet<Id>> {
    Ok(plans::machines(&state.db, users).await?)
}

/// The seats `log`'s organization uses.
///
/// # Errors
///
/// Fails when the database does.
pub async fn seats(state: &AppState, log: &OrgLog) -> ApiResult<u64> {
    let members = log.state().members.keys().copied().collect::<Vec<_>>();
    let machines = machines(state, members).await?;
    Ok(plans::seats(log.state(), &machines))
}

/// Refuses an entry to `log`'s organization that its plan does not allow.
///
/// # Errors
///
/// Fails with `plan_lapsed`, `plan_disabled` or `plan_limit`, or when the
/// database does.
pub async fn admit_entry(state: &AppState, log: &OrgLog, body: &Body) -> ApiResult<()> {
    let standing = standing(state, log.state().org).await?;
    let machines = match body {
        Body::MemberRole { user, .. } if standing.limits.seats.is_some() => {
            let mut users: Vec<Id> = log.state().members.keys().copied().collect();
            users.push(*user);
            machines(state, users).await?
        }
        _ => BTreeSet::new(),
    };
    plans::admit_entry(
        standing.phase,
        &standing.limits,
        body,
        log.state(),
        &machines,
    )
}

/// Refuses a commit with index `payload` and `added` bytes of objects to
/// `store` of `org` whose current index uses `current_epoch`.
///
/// A lapsed organization's commit that replaces one existing object passes
/// with the daily allowance it draws on, which the commit's transaction
/// counts; every other admitted commit answers `None`.
///
/// # Errors
///
/// Fails with `plan_lapsed`, `plan_disabled` or `plan_limit`, or when the
/// database does.
pub async fn admit_commit(
    state: &AppState,
    org: Id,
    store: Id,
    payload: &IndexPayload,
    current_epoch: Option<u64>,
    added: u64,
) -> ApiResult<Option<DailyAllowance>> {
    let standing = standing(state, org).await?;
    let gate = plans::commit_gate(payload, current_epoch);
    let allowance = if standing.phase == Phase::Lapsed && gate == Gate::Change {
        let limit = state.config.plans.lapsed_replacements_per_day;
        let existing = match plans::replaced_object(payload) {
            Some(_) if limit > 0 => {
                stores::existing_at(&state.db.index_versions(store).await?, Millis::MAX)?
            }
            _ => BTreeSet::new(),
        };
        plans::admit_lapsed_replacement(payload, &existing, limit)?;
        Some(DailyAllowance {
            org,
            day: plans::day_of(state.now()),
            limit,
        })
    } else {
        standing.phase.admit(gate)?;
        None
    };
    if standing.limits.storage_bytes.is_some() {
        let used = state.db.storage_bytes(org).await?;
        plans::require_storage(&standing.limits, used, added)?;
    }
    Ok(allowance)
}

/// The user who founded `log`'s organization.
fn founder(log: &OrgLog) -> Option<Id> {
    let entry: Entry = log.entries().first()?.open().ok()?;
    match entry.body {
        Body::Genesis { founder, .. } => Some(founder),
        _ => None,
    }
}

/// Refuses `user` founding another organization beyond the configured
/// number.
///
/// # Errors
///
/// Fails with `plan_limit`, or when the database does.
pub async fn require_org_slot(state: &AppState, user: Id) -> ApiResult<()> {
    let Some(limit) = state.config.plans.orgs_per_account else {
        return Ok(());
    };
    let mut founded = 0;
    for org in state.db.orgs().await? {
        let log = state.logs.get(&state.db, org.id).await?;
        if founder(&log) == Some(user) {
            founded += 1;
        }
    }
    plans::require_org_slot(Some(limit), founded)
}

/// Gives a new organization the configured default plan, if any.
///
/// # Errors
///
/// Fails when the database does.
pub async fn assign_default(state: &AppState, org: Id) -> ApiResult<()> {
    if let Some(plan) = &state.config.plans.default {
        state
            .db
            .put_plan(org, &PlanRecord::active(plan.clone(), state.now()))
            .await?;
    }
    Ok(())
}

/// Refuses a plan the catalog does not name.
fn require_cataloged(state: &AppState, plan: &str) -> ApiResult<()> {
    if state.config.plans.catalog.contains_key(plan) {
        Ok(())
    } else {
        Err(ApiError::bad_request(format!(
            "plans.catalog names no plan {plan}"
        )))
    }
}

/// The active record an imported organization starts with: of `plan`, else
/// of the configured default plan, else none.
///
/// # Errors
///
/// Fails with `bad_request` for a plan the catalog does not name.
pub fn import_record(state: &AppState, plan: Option<&str>) -> ApiResult<Option<PlanRecord>> {
    if let Some(plan) = plan {
        require_cataloged(state, plan)?;
    }
    Ok(plan
        .or(state.config.plans.default.as_deref())
        .map(|plan| PlanRecord::active(plan, state.now())))
}

/// Sets `org`'s plan to `plan` and its status to `status`, keeping what
/// is not given.
///
/// The lapse clock starts when the record enters `lapsed`. The change is
/// recorded in the organization's audit chain.
///
/// # Errors
///
/// Fails with `unknown_org`, with `bad_request` for a plan the catalog does
/// not name or for an organization without a record and no plan given, or
/// when the database does.
pub async fn set_plan(
    state: &AppState,
    org: Id,
    plan: Option<&str>,
    status: Option<plans::Status>,
) -> ApiResult<PlanRecord> {
    if !state.db.org_exists(org).await? {
        return Err(ApiError::new(ErrorCode::UnknownOrg, "unknown organization"));
    }
    if let Some(plan) = plan {
        require_cataloged(state, plan)?;
    }
    let now = state.now();
    let current = match (state.db.plan(org).await?, plan) {
        (Some(current), _) => current,
        (None, Some(plan)) => PlanRecord::active(plan, now),
        (None, None) => {
            return Err(ApiError::bad_request(
                "the organization has no plan; name one",
            ));
        }
    };
    let mut record = current.with_status(status.unwrap_or(current.status), now);
    if let Some(plan) = plan {
        plan.clone_into(&mut record.plan);
    }
    state.db.put_plan(org, &record).await?;
    audit::record(
        state,
        None,
        Event::ok("plan.set").org(org).detail(format!(
            "{} {}",
            record.plan,
            record.status.as_str()
        )),
    )
    .await?;
    Ok(record)
}

/// Deletes the organizations whose subscription lapsed thirty days ago,
/// when `plans.delete_lapsed` is set, and records each deletion in the
/// server's audit chain. Answers the deleted organizations.
///
/// # Errors
///
/// Fails when the database does.
pub async fn delete_lapsed(state: &AppState) -> ApiResult<Vec<Id>> {
    if !state.config.plans.delete_lapsed {
        return Ok(Vec::new());
    }
    let now = state.now();
    let mut deleted = Vec::new();
    for (org, record) in state.db.plans().await? {
        if !record.due_for_deletion(now) {
            continue;
        }
        state.db.delete_org(org).await?;
        audit::record(
            state,
            None,
            Event::ok("org.delete").detail(format!("{org}: lapsed {}", record.plan)),
        )
        .await?;
        deleted.push(org);
    }
    Ok(deleted)
}

/// Refuses an invitation to `log`'s organization when its plan has no
/// free seat.
///
/// # Errors
///
/// Fails with `plan_limit`, or when the database does.
pub async fn require_free_seat(state: &AppState, log: &OrgLog) -> ApiResult<()> {
    let standing = standing(state, log.state().org).await?;
    if standing.limits.seats.is_none() {
        return Ok(());
    }
    plans::require_free_seat(&standing.limits, seats(state, log).await?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn routes_are_split_after_the_organization() {
        assert_eq!(org_route("/v1/orgs/x/log"), Some(vec!["log"]));
        assert_eq!(
            org_route("/v1/orgs/x/stores/s/commits"),
            Some(vec!["stores", "s", "commits"])
        );
        assert_eq!(org_route("/v1/orgs/x"), Some(vec![]));
        assert_eq!(org_route("/v1/orgs"), None);
        assert_eq!(org_route("/v1/me"), None);
    }
}
