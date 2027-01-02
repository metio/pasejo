// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Plans: what an organization's subscription allows, and how a lapsed
//! subscription winds down.
//!
//! An organization without a plan record is unlimited. With one, its
//! status and the time it lapsed decide its [`Phase`] at any moment: a
//! lapsed organization is read-only except for writes that protect what it
//! holds and a limited number of commits a day that each replace one
//! existing object, which keeps HOTP counters advancing, seven days later it is
//! disabled except for the requests behind [`Gate::Export`], and thirty days
//! after lapsing its data may be deleted. A `past_due` subscription has not
//! lapsed; the payment provider is still retrying.
//!
//! Every rule takes the time as an input, so the rules run anywhere,
//! `wasm32-unknown-unknown` included, and tests drive them with any clock.

use std::collections::{BTreeMap, BTreeSet};

use pasejo_protocol::api::{
    DeviceUsage, ErrorCode, PlanLimits, PlanPhase, PlanStatus, PlanUsage, PlanView,
};
use pasejo_protocol::log::{Body, OrgState, StoreRoleChange};
use pasejo_protocol::store::IndexPayload;
use pasejo_protocol::{Id, Millis};
use serde::{Deserialize, Serialize};

use crate::error::{ApiError, ApiResult};
use crate::storage::{MemberStorage, StorageResult};

/// One day in milliseconds.
pub const DAY: Millis = 86_400_000;

/// How long a lapsed organization stays read-only before it is disabled.
pub const READ_ONLY_FOR: Millis = 7 * DAY;

/// How long after lapsing an organization's data may be deleted.
pub const DELETE_AFTER: Millis = 30 * DAY;

/// How many commits replacing one existing object a lapsed organization
/// may make on one day, unless the server configures another number.
///
/// Showing an HOTP code is such a commit, since it advances the counter.
/// A hundred covers about 25 people signing in with HOTP codes four times
/// a day, while rewriting a store of a few hundred entries takes longer
/// than the seven days before the organization is disabled.
pub const LAPSED_REPLACEMENTS_PER_DAY: u64 = 100;

/// The subscription status a plan record stores.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    /// Paid, or a payment succeeded.
    Active,
    /// A renewal payment failed and the payment provider is still retrying.
    PastDue,
    /// The subscription was cancelled, or the payment retries ran out.
    Lapsed,
}

impl Status {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::PastDue => "past_due",
            Self::Lapsed => "lapsed",
        }
    }

    /// Parses the stored form; the hyphenated `past-due` is accepted too.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "active" => Some(Self::Active),
            "past_due" | "past-due" => Some(Self::PastDue),
            "lapsed" => Some(Self::Lapsed),
            _ => None,
        }
    }
}

impl From<Status> for PlanStatus {
    fn from(status: Status) -> Self {
        match status {
            Status::Active => Self::Active,
            Status::PastDue => Self::PastDue,
            Status::Lapsed => Self::Lapsed,
        }
    }
}

/// An organization's plan record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanRecord {
    /// The name of the plan in the operator's catalog.
    pub plan: String,
    pub status: Status,
    /// When the subscription lapsed; set exactly while `status` is
    /// `lapsed`.
    pub lapsed_at: Option<Millis>,
    pub updated: Millis,
    /// The seats bought from the payment provider. Set, they take the
    /// place of the catalog's seat limit for a plan the catalog names.
    #[serde(default)]
    pub seats: Option<u64>,
}

impl PlanRecord {
    /// A new active record of `plan`.
    #[must_use]
    pub fn active(plan: impl Into<String>, now: Millis) -> Self {
        Self {
            plan: plan.into(),
            status: Status::Active,
            lapsed_at: None,
            updated: now,
            seats: None,
        }
    }

    /// The record after a move to `status` at `now`. The lapse clock starts
    /// when the record enters `lapsed` and keeps running while it stays
    /// there; any other status stops it.
    #[must_use]
    pub fn with_status(&self, status: Status, now: Millis) -> Self {
        let lapsed_at = match status {
            Status::Lapsed => Some(self.lapsed_at.unwrap_or(now)),
            Status::Active | Status::PastDue => None,
        };
        Self {
            plan: self.plan.clone(),
            status,
            lapsed_at,
            updated: now,
            seats: self.seats,
        }
    }

    /// The limits this record allows under `catalog`, the catalog's limits
    /// of its plan. Bought seats replace the catalog's seat limit; a plan
    /// the catalog does not name (`None`) allows nothing to grow, whatever
    /// was bought.
    #[must_use]
    pub fn limits(&self, catalog: Option<Limits>) -> Limits {
        catalog.map_or_else(Limits::none, |limits| Limits {
            seats: self.seats.or(limits.seats),
            ..limits
        })
    }

    /// The phase the organization is in at `now`.
    #[must_use]
    pub fn phase(&self, now: Millis) -> Phase {
        match (self.status, self.lapsed_at) {
            (Status::Active, _) => Phase::Active,
            (Status::PastDue, _) => Phase::PastDue,
            (Status::Lapsed, at) => {
                let at = at.unwrap_or(self.updated);
                if now < at.saturating_add(READ_ONLY_FOR) {
                    Phase::Lapsed
                } else {
                    Phase::Disabled
                }
            }
        }
    }

    /// When a lapsed organization becomes disabled.
    #[must_use]
    pub fn disabled_from(&self) -> Option<Millis> {
        self.lapsed_since()
            .map(|at| at.saturating_add(READ_ONLY_FOR))
    }

    /// From when a lapsed organization's data may be deleted.
    #[must_use]
    pub fn deletable_from(&self) -> Option<Millis> {
        self.lapsed_since()
            .map(|at| at.saturating_add(DELETE_AFTER))
    }

    /// Whether the organization's data may be deleted at `now`.
    #[must_use]
    pub fn due_for_deletion(&self, now: Millis) -> bool {
        self.deletable_from().is_some_and(|from| now >= from)
    }

    fn lapsed_since(&self) -> Option<Millis> {
        match self.status {
            Status::Lapsed => Some(self.lapsed_at.unwrap_or(self.updated)),
            Status::Active | Status::PastDue => None,
        }
    }
}

/// Where an organization stands at one moment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Phase {
    Active,
    PastDue,
    /// Read-only, except for protective writes.
    Lapsed,
    /// Every request is refused except those passing [`Gate::Export`].
    Disabled,
}

impl Phase {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::PastDue => "past_due",
            Self::Lapsed => "lapsed",
            Self::Disabled => "disabled",
        }
    }

    /// Refuses a request of `gate` that the phase does not allow.
    pub fn admit(self, gate: Gate) -> ApiResult<()> {
        match (self, gate) {
            (Self::Active | Self::PastDue, _)
            | (Self::Lapsed, Gate::Read | Gate::Export | Gate::Protect | Gate::Inspect)
            | (Self::Disabled, Gate::Export) => Ok(()),
            (Self::Lapsed, Gate::Grow | Gate::Change) => Err(ApiError::plan_lapsed()),
            (Self::Disabled, _) => Err(ApiError::plan_disabled()),
        }
    }
}

impl From<Phase> for PlanPhase {
    fn from(phase: Phase) -> Self {
        match phase {
            Phase::Active => Self::Active,
            Phase::PastDue => Self::PastDue,
            Phase::Lapsed => Self::Lapsed,
            Phase::Disabled => Self::Disabled,
        }
    }
}

/// What a request does to an organization, as far as plans care.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Gate {
    /// Reads what the organization holds.
    Read,
    /// Exports the organization's data, reports its plan, or opens the
    /// payment provider's customer portal, where a lapsed or disabled
    /// organization pays again.
    Export,
    /// Protects what the organization holds: revocations, removals, key
    /// rotation and the uploads that complete them.
    Protect,
    /// Adds members, devices, stores or invitations.
    Grow,
    /// Any other write.
    Change,
    /// Decided by the handler from the request body: log entries and
    /// commits.
    Inspect,
}

/// The gate of a request to `/v1/orgs/{org}/…` by `method`, where `rest`
/// holds the path segments after the organization.
///
/// Writes a handler does not decide from its body default to
/// [`Gate::Change`], so an endpoint added without a rule here is refused
/// while an organization is lapsed.
#[must_use]
pub fn route_gate(method: &str, rest: &[&str]) -> Gate {
    if method.eq_ignore_ascii_case("GET") || method.eq_ignore_ascii_case("HEAD") {
        return match rest {
            ["log" | "recovery" | "export" | "plan"] => Gate::Export,
            _ => Gate::Read,
        };
    }
    match rest {
        ["billing", "portal"] => Gate::Export,
        ["stores", _, "objects" | "offline-reads"] => Gate::Read,
        ["log"]
        | ["log", "proposals"]
        | ["log", "proposals", _, "cosign"]
        | ["stores", _, "commits"] => Gate::Inspect,
        ["stores", _, "epochs" | "wrappings"]
        | ["audit", "checkpoints", _, "cosign"]
        | ["reviews", _, "decisions"]
        | ["enrollments" | "invitations" | "scim-tokens", _] => Gate::Protect,
        ["enrollments" | "invitations" | "machines"] => Gate::Grow,
        _ => Gate::Change,
    }
}

/// Whether an entry protects what the organization holds: it revokes a
/// device, removes a member, takes access to a store or a team away,
/// rotates a store's keys, distrusts a SPIFFE domain or unbinds a machine.
const fn protects(body: &Body) -> bool {
    match body {
        Body::DeviceRevoke { .. } | Body::StoreEpoch { .. } => true,
        Body::MemberRole { role, .. } => role.role().is_none(),
        Body::StoreGrant { role, .. } => matches!(role, StoreRoleChange::None),
        Body::TeamMember { member, .. } => !*member,
        Body::SpiffeTrust(trust) => !trust.trusted,
        Body::MemberWorkload(record) => record.spiffe_id.is_none(),
        _ => false,
    }
}

/// The gate of a log entry appended to an organization in `state`.
#[must_use]
pub fn entry_gate(body: &Body, state: &OrgState) -> Gate {
    if protects(body) {
        return Gate::Protect;
    }
    match body {
        Body::MemberRole { user, .. } if !state.members.contains_key(user) => Gate::Grow,
        Body::Genesis { .. } | Body::DeviceAdd { .. } | Body::StoreCreate { .. } => Gate::Grow,
        _ => Gate::Change,
    }
}

/// The gate of a commit whose index is `payload`, over a store whose
/// current index uses `current_epoch` (`None` before the first commit).
///
/// A commit that changes and deletes no object and moves the index to a
/// newer epoch re-encrypts the index after a rotation, which completes a
/// revocation. Every other commit changes the store's contents; a lapsed
/// organization may still make some of those, see
/// [`admit_lapsed_replacement`].
#[must_use]
pub fn commit_gate(payload: &IndexPayload, current_epoch: Option<u64>) -> Gate {
    let reseal = payload.changed.is_empty()
        && payload.deleted.is_empty()
        && current_epoch.is_some_and(|epoch| payload.epoch > epoch);
    if reseal { Gate::Protect } else { Gate::Change }
}

/// The object a commit replaces when it uploads exactly one object and
/// deletes none; `None` for every other shape.
#[must_use]
pub const fn replaced_object(payload: &IndexPayload) -> Option<Id> {
    match (payload.changed.as_slice(), payload.deleted.is_empty()) {
        ([id], true) => Some(*id),
        _ => None,
    }
}

/// Admits a lapsed organization's commit that replaces one object the store
/// holds now (`existing`) under the same identifier, while `limit`
/// replacements a day are allowed.
///
/// The server sees identifiers only, so this is the commit's shape: an
/// addition uploads an identifier the store does not hold, a removal lists
/// a deleted one, and a rename on its own uploads nothing. Names live in the
/// encrypted index, so a rename made in the same commit as the replacement
/// of the renamed entry looks like the replacement alone.
///
/// # Errors
///
/// Fails with `plan_lapsed` for every other shape, and for every commit
/// when `limit` is zero.
pub fn admit_lapsed_replacement(
    payload: &IndexPayload,
    existing: &BTreeSet<Id>,
    limit: u64,
) -> ApiResult<Id> {
    replaced_object(payload)
        .filter(|id| limit > 0 && existing.contains(id))
        .ok_or_else(ApiError::plan_lapsed)
}

/// The day of `now`, in whole days since the Unix epoch in UTC, which a
/// daily allowance counts in.
#[must_use]
pub const fn day_of(now: Millis) -> u64 {
    now / DAY
}

/// What a plan allows. An unset limit is unlimited.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Limits {
    /// Members with a role who are not machine users.
    #[serde(default)]
    pub seats: Option<u64>,
    /// Active devices of one user.
    #[serde(default)]
    pub devices_per_person: Option<u64>,
    /// Stores that are not deleted.
    #[serde(default)]
    pub stores: Option<u64>,
    /// Bytes of stored objects, every kept version included.
    #[serde(default)]
    pub storage_bytes: Option<u64>,
}

impl Limits {
    /// Limits that allow nothing to grow, for a plan the catalog does not
    /// name.
    #[must_use]
    pub const fn none() -> Self {
        Self {
            seats: Some(0),
            devices_per_person: Some(0),
            stores: Some(0),
            storage_bytes: Some(0),
        }
    }
}

impl From<Limits> for PlanLimits {
    fn from(limits: Limits) -> Self {
        let Limits {
            seats,
            devices_per_person,
            stores,
            storage_bytes,
        } = limits;
        Self {
            seats,
            devices_per_person,
            stores,
            storage_bytes,
        }
    }
}

fn count(items: usize) -> u64 {
    u64::try_from(items).unwrap_or(u64::MAX)
}

/// The seats an organization uses: members with a role who are not among
/// `machines`.
#[must_use]
pub fn seats(state: &OrgState, machines: &BTreeSet<Id>) -> u64 {
    count(
        state
            .members
            .keys()
            .filter(|user| !machines.contains(user))
            .count(),
    )
}

/// The stores an organization holds that are not deleted.
#[must_use]
pub fn stores(state: &OrgState) -> u64 {
    count(state.stores.values().filter(|store| !store.deleted).count())
}

/// The machine users among `users`. A user the backend does not know counts
/// as a person.
///
/// # Errors
///
/// Fails when storage does.
pub async fn machines<S: MemberStorage>(
    storage: &S,
    users: impl IntoIterator<Item = Id>,
) -> StorageResult<BTreeSet<Id>> {
    let mut machines = BTreeSet::new();
    for user in users {
        if let Some(summary) = storage.member_summary(user).await?
            && summary.machine
        {
            machines.insert(user);
        }
    }
    Ok(machines)
}

/// What an organization in `state`, whose machine users are `machines` and
/// whose stored objects take `storage_bytes`, uses of `limits`, counted as
/// [`require_entry_within`] and [`require_storage`] count.
#[must_use]
pub fn usage(
    state: &OrgState,
    machines: &BTreeSet<Id>,
    storage_bytes: u64,
    limits: &Limits,
) -> PlanUsage {
    let mut devices: BTreeMap<Id, u64> = BTreeMap::new();
    for device in state.devices.values().filter(|device| device.active) {
        *devices.entry(device.record.user).or_default() += 1;
    }
    let at_limit = limits.devices_per_person.map_or_else(Vec::new, |limit| {
        devices
            .iter()
            .filter(|(_, held)| **held >= limit)
            .map(|(user, _)| *user)
            .collect()
    });
    PlanUsage {
        seats: seats(state, machines),
        stores: stores(state),
        storage_bytes,
        devices_per_person: DeviceUsage {
            most: devices.values().copied().max().unwrap_or(0),
            at_limit,
        },
    }
}

/// Where an organization in `state` stands at `now` under `record`, where
/// `catalog` holds the catalog's limits of the plan the record names.
/// Without a record it is active and unlimited.
#[must_use]
pub fn view(
    record: Option<&PlanRecord>,
    catalog: Option<Limits>,
    state: &OrgState,
    machines: &BTreeSet<Id>,
    storage_bytes: u64,
    now: Millis,
) -> PlanView {
    let limits = record.map_or_else(Limits::default, |record| record.limits(catalog));
    PlanView {
        plan: record.map(|record| record.plan.clone()),
        status: record.map(|record| record.status.into()),
        unknown_plan: record.is_some() && catalog.is_none(),
        updated: record.map(|record| record.updated),
        phase: record
            .map_or(Phase::Active, |record| record.phase(now))
            .into(),
        lapsed_at: record.and_then(PlanRecord::lapsed_since),
        disabled_from: record.and_then(PlanRecord::disabled_from),
        deletable_from: record.and_then(PlanRecord::deletable_from),
        limits: limits.into(),
        usage: usage(state, machines, storage_bytes, &limits),
    }
}

/// A limit of a plan.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Limited {
    Seats,
    DevicesPerPerson,
    Stores,
    StorageBytes,
}

/// A limit an organization uses more of than its plan allows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Excess {
    pub limited: Limited,
    /// What is used; for devices, what the person with the most holds.
    pub used: u64,
    pub limit: u64,
}

/// The limits `view`'s organization is above. Usage at a limit is no
/// excess.
#[must_use]
pub fn excess(view: &PlanView) -> Vec<Excess> {
    let PlanView { limits, usage, .. } = view;
    [
        (Limited::Seats, usage.seats, limits.seats),
        (
            Limited::DevicesPerPerson,
            usage.devices_per_person.most,
            limits.devices_per_person,
        ),
        (Limited::Stores, usage.stores, limits.stores),
        (
            Limited::StorageBytes,
            usage.storage_bytes,
            limits.storage_bytes,
        ),
    ]
    .into_iter()
    .filter_map(|(limited, used, limit)| {
        limit.filter(|limit| used > *limit).map(|limit| Excess {
            limited,
            used,
            limit,
        })
    })
    .collect()
}

/// Refuses taking another seat when `used` seats fill the plan.
pub fn require_free_seat(limits: &Limits, used: u64) -> ApiResult<()> {
    match limits.seats {
        Some(limit) if used >= limit => Err(ApiError::plan_limit(format!(
            "the plan's {limit} seats are taken"
        ))),
        _ => Ok(()),
    }
}

/// Refuses a commit that would hold more than the plan's storage once
/// `added` bytes join the `used` ones.
pub fn require_storage(limits: &Limits, used: u64, added: u64) -> ApiResult<()> {
    match limits.storage_bytes {
        Some(limit) if added > 0 && used.saturating_add(added) > limit => Err(
            ApiError::plan_limit(format!("the plan's {limit} bytes of storage are used")),
        ),
        _ => Ok(()),
    }
}

/// Refuses creating another organization when `owned` ones reach `limit`.
pub fn require_org_slot(limit: Option<u64>, owned: u64) -> ApiResult<()> {
    match limit {
        Some(limit) if owned >= limit => Err(ApiError::plan_limit(format!(
            "an account founds at most {limit} organizations"
        ))),
        _ => Ok(()),
    }
}

/// Refuses an entry that the plan's limits do not allow, for an
/// organization in `state` whose machine users are `machines`.
pub fn require_entry_within(
    limits: &Limits,
    body: &Body,
    state: &OrgState,
    machines: &BTreeSet<Id>,
) -> ApiResult<()> {
    match body {
        Body::MemberRole { user, role }
            if role.role().is_some()
                && !state.members.contains_key(user)
                && !machines.contains(user) =>
        {
            require_free_seat(limits, seats(state, machines))
        }
        Body::DeviceAdd { device } => match limits.devices_per_person {
            Some(limit) if count(state.devices_of(device.user).count()) >= limit => Err(
                ApiError::plan_limit(format!("a person holds at most {limit} devices")),
            ),
            _ => Ok(()),
        },
        Body::StoreCreate { .. } => match limits.stores {
            Some(limit) if stores(state) >= limit => Err(ApiError::plan_limit(format!(
                "the plan holds at most {limit} stores"
            ))),
            _ => Ok(()),
        },
        _ => Ok(()),
    }
}

/// Refuses an entry in `phase` under `limits`: the phase's gate first, then
/// the limits.
pub fn admit_entry(
    phase: Phase,
    limits: &Limits,
    body: &Body,
    state: &OrgState,
    machines: &BTreeSet<Id>,
) -> ApiResult<()> {
    phase.admit(entry_gate(body, state))?;
    require_entry_within(limits, body, state, machines)
}

impl ApiError {
    /// A refusal because the plan's limit is reached.
    pub fn plan_limit(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::PlanLimit, message)
    }

    /// A refusal because the subscription lapsed.
    #[must_use]
    pub fn plan_lapsed() -> Self {
        Self::new(
            ErrorCode::PlanLapsed,
            "the subscription lapsed; the organization is read-only",
        )
    }

    /// A refusal because a lapsed organization replaced `limit` objects
    /// today.
    #[must_use]
    pub fn plan_lapsed_limit(limit: u64) -> Self {
        Self::new(
            ErrorCode::PlanLapsedLimit,
            format!(
                "the subscription lapsed and today's {limit} replacements of existing objects are used"
            ),
        )
    }

    /// A refusal because the organization is disabled.
    #[must_use]
    pub fn plan_disabled() -> Self {
        Self::new(
            ErrorCode::PlanDisabled,
            "the organization is disabled until its subscription is paid again",
        )
    }
}

#[cfg(test)]
mod tests {
    use pasejo_protocol::composite::{CompositeKey, EcdsaKey, MlDsaKey};
    use pasejo_protocol::device::{DeviceKind, DeviceRecord};
    use pasejo_protocol::encoding::{Bytes, Hash};
    use pasejo_protocol::envelope::Signer as _;
    use pasejo_protocol::log::{
        MemberWorkload, OrgLog, Principal, RoleChange, Settings, SpiffeTrust, genesis,
    };

    use super::*;

    const NOW: Millis = 1_800_000_000_000;

    fn key() -> CompositeKey {
        CompositeKey {
            ml_dsa: MlDsaKey::from_seed(&[3; 32]),
            ecdsa: EcdsaKey::from_scalar(&[3; 48]).unwrap(),
        }
    }

    fn record(user: Id) -> DeviceRecord {
        let key = key();
        DeviceRecord {
            id: Id::random(),
            user,
            kind: DeviceKind::Age,
            recipient: "age1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq".into(),
            signing_key: key.public_key(),
            label: "laptop".into(),
            protection: None,
            attestation: None,
        }
    }

    fn state() -> (OrgState, Id) {
        let founder = Id::random();
        let key = key();
        let envelope = genesis(
            Id::random(),
            "Acme",
            record(founder),
            Settings::default(),
            NOW,
            &key,
        )
        .unwrap();
        (OrgLog::genesis(envelope).unwrap().state().clone(), founder)
    }

    fn lapsed(at: Millis) -> PlanRecord {
        PlanRecord::active("team", at - 1).with_status(Status::Lapsed, at)
    }

    fn payload(changed: Vec<Id>, deleted: Vec<Id>, epoch: u64) -> IndexPayload {
        IndexPayload {
            store: Id::random(),
            version: 2,
            prev: None,
            merges: Vec::new(),
            epoch,
            log_head: Hash::of(b"head"),
            time: NOW,
            index: Bytes(vec![1]),
            lookup_hash: None,
            changed,
            deleted,
        }
    }

    #[test]
    fn bought_seats_replace_the_catalogs_seat_limit_of_a_known_plan() {
        let catalog = Limits {
            seats: Some(5),
            stores: Some(3),
            ..Limits::default()
        };
        let mut record = PlanRecord::active("team", NOW);
        assert_eq!(record.limits(Some(catalog)), catalog);
        record.seats = Some(12);
        assert_eq!(
            record.limits(Some(catalog)),
            Limits {
                seats: Some(12),
                ..catalog
            }
        );
        assert_eq!(record.limits(None), Limits::none());
        assert_eq!(record.with_status(Status::Lapsed, NOW + 1).seats, Some(12));
    }

    #[test]
    fn an_excess_is_usage_above_a_limit_and_never_at_it() {
        let (state, _) = state();
        let used = |limits: Limits| {
            let mut view = view(
                Some(&PlanRecord::active("team", NOW)),
                Some(limits),
                &state,
                &BTreeSet::new(),
                40,
                NOW,
            );
            view.usage.seats = 10;
            view.usage.devices_per_person.most = 20;
            view.usage.stores = 30;
            excess(&view)
        };
        let at = Limits {
            seats: Some(10),
            devices_per_person: Some(20),
            stores: Some(30),
            storage_bytes: Some(40),
        };
        assert_eq!(used(Limits::default()), []);
        assert_eq!(used(at), []);
        for (limits, limited, used_now) in [
            (
                Limits {
                    seats: Some(9),
                    ..at
                },
                Limited::Seats,
                10,
            ),
            (
                Limits {
                    devices_per_person: Some(19),
                    ..at
                },
                Limited::DevicesPerPerson,
                20,
            ),
            (
                Limits {
                    stores: Some(29),
                    ..at
                },
                Limited::Stores,
                30,
            ),
            (
                Limits {
                    storage_bytes: Some(39),
                    ..at
                },
                Limited::StorageBytes,
                40,
            ),
        ] {
            assert_eq!(
                used(limits),
                [Excess {
                    limited,
                    used: used_now,
                    limit: used_now - 1,
                }]
            );
        }
    }

    #[test]
    fn statuses_parse_their_stored_and_hyphenated_forms() {
        for status in [Status::Active, Status::PastDue, Status::Lapsed] {
            assert_eq!(Status::parse(status.as_str()), Some(status));
        }
        assert_eq!(Status::parse("past-due"), Some(Status::PastDue));
        assert_eq!(Status::parse("trial"), None);
    }

    #[test]
    fn active_and_past_due_organizations_are_not_lapsed() {
        let record = PlanRecord::active("team", NOW);
        assert_eq!(record.phase(NOW + 365 * DAY), Phase::Active);
        let past_due = record.with_status(Status::PastDue, NOW);
        assert_eq!(past_due.phase(NOW + 365 * DAY), Phase::PastDue);
        assert_eq!(past_due.lapsed_at, None);
        assert!(!past_due.due_for_deletion(NOW + 365 * DAY));
    }

    #[test]
    fn a_lapsed_organization_is_read_only_for_seven_days_then_disabled() {
        let record = lapsed(NOW);
        assert_eq!(record.lapsed_at, Some(NOW));
        assert_eq!(record.phase(NOW), Phase::Lapsed);
        assert_eq!(record.phase(NOW + READ_ONLY_FOR - 1), Phase::Lapsed);
        assert_eq!(record.phase(NOW + READ_ONLY_FOR), Phase::Disabled);
        assert_eq!(record.phase(NOW + DELETE_AFTER * 2), Phase::Disabled);
        assert_eq!(record.disabled_from(), Some(NOW + READ_ONLY_FOR));
    }

    #[test]
    fn data_is_due_for_deletion_thirty_days_after_the_lapse() {
        let record = lapsed(NOW);
        assert!(!record.due_for_deletion(NOW + DELETE_AFTER - 1));
        assert!(record.due_for_deletion(NOW + DELETE_AFTER));
        assert_eq!(record.deletable_from(), Some(NOW + DELETE_AFTER));
    }

    #[test]
    fn the_lapse_clock_keeps_running_and_stops_on_payment() {
        let record = lapsed(NOW);
        let again = record.with_status(Status::Lapsed, NOW + DAY);
        assert_eq!(again.lapsed_at, Some(NOW));
        let paid = again.with_status(Status::Active, NOW + 2 * DAY);
        assert_eq!(paid.lapsed_at, None);
        assert_eq!(paid.phase(NOW + 40 * DAY), Phase::Active);
        let lapsed_again = paid.with_status(Status::Lapsed, NOW + 3 * DAY);
        assert_eq!(lapsed_again.lapsed_at, Some(NOW + 3 * DAY));
    }

    #[test]
    fn phases_admit_their_gates() {
        let all = [
            Gate::Read,
            Gate::Export,
            Gate::Protect,
            Gate::Grow,
            Gate::Change,
            Gate::Inspect,
        ];
        for gate in all {
            assert!(Phase::Active.admit(gate).is_ok());
            assert!(Phase::PastDue.admit(gate).is_ok());
        }
        for gate in [Gate::Read, Gate::Export, Gate::Protect, Gate::Inspect] {
            assert!(Phase::Lapsed.admit(gate).is_ok());
        }
        for gate in [Gate::Grow, Gate::Change] {
            assert_eq!(
                Phase::Lapsed.admit(gate).unwrap_err().code,
                ErrorCode::PlanLapsed
            );
        }
        assert!(Phase::Disabled.admit(Gate::Export).is_ok());
        for gate in all.into_iter().filter(|gate| *gate != Gate::Export) {
            assert_eq!(
                Phase::Disabled.admit(gate).unwrap_err().code,
                ErrorCode::PlanDisabled
            );
        }
    }

    #[test]
    fn routes_map_to_gates() {
        assert_eq!(route_gate("GET", &["log"]), Gate::Export);
        assert_eq!(route_gate("GET", &["recovery"]), Gate::Export);
        assert_eq!(route_gate("GET", &["export"]), Gate::Export);
        assert_eq!(route_gate("GET", &["plan"]), Gate::Export);
        assert_eq!(route_gate("HEAD", &["plan"]), Gate::Export);
        assert_eq!(route_gate("PUT", &["plan"]), Gate::Change);
        assert_eq!(route_gate("POST", &["billing", "portal"]), Gate::Export);
        assert_eq!(route_gate("GET", &["audit"]), Gate::Read);
        assert_eq!(route_gate("GET", &["stores", "s", "keys"]), Gate::Read);
        assert_eq!(route_gate("POST", &["stores", "s", "objects"]), Gate::Read);
        assert_eq!(
            route_gate("POST", &["stores", "s", "offline-reads"]),
            Gate::Read
        );
        for rest in [
            &["log"][..],
            &["log", "proposals"],
            &["log", "proposals", "p", "cosign"],
            &["stores", "s", "commits"],
        ] {
            assert_eq!(route_gate("POST", rest), Gate::Inspect);
        }
        assert_eq!(
            route_gate("POST", &["stores", "s", "epochs"]),
            Gate::Protect
        );
        assert_eq!(
            route_gate("POST", &["stores", "s", "wrappings"]),
            Gate::Protect
        );
        assert_eq!(
            route_gate("POST", &["audit", "checkpoints", "3", "cosign"]),
            Gate::Protect
        );
        assert_eq!(
            route_gate("POST", &["reviews", "r", "decisions"]),
            Gate::Protect
        );
        assert_eq!(route_gate("DELETE", &["invitations", "i"]), Gate::Protect);
        assert_eq!(route_gate("DELETE", &["scim-tokens", "t"]), Gate::Protect);
        assert_eq!(route_gate("POST", &["enrollments"]), Gate::Grow);
        assert_eq!(route_gate("DELETE", &["enrollments", "d"]), Gate::Protect);
        assert_eq!(route_gate("POST", &["invitations"]), Gate::Grow);
        assert_eq!(route_gate("POST", &["machines"]), Gate::Grow);
        assert_eq!(route_gate("GET", &["machines"]), Gate::Read);
        assert_eq!(route_gate("POST", &["reviews"]), Gate::Change);
        assert_eq!(route_gate("POST", &["scim-tokens"]), Gate::Change);
        assert_eq!(route_gate("POST", &["something", "new"]), Gate::Change);
    }

    #[test]
    fn entries_map_to_gates() {
        let (state, founder) = state();
        let stranger = Id::random();
        let store = Id::random();
        let gate = |body: Body| entry_gate(&body, &state);
        assert_eq!(
            gate(Body::DeviceRevoke {
                device: Id::random()
            }),
            Gate::Protect
        );
        assert_eq!(
            gate(Body::MemberRole {
                user: founder,
                role: RoleChange::None
            }),
            Gate::Protect
        );
        assert_eq!(
            gate(Body::MemberRole {
                user: founder,
                role: RoleChange::Member
            }),
            Gate::Change
        );
        assert_eq!(
            gate(Body::MemberRole {
                user: stranger,
                role: RoleChange::Member
            }),
            Gate::Grow
        );
        assert_eq!(
            gate(Body::StoreGrant {
                store,
                principal: Principal::User(founder),
                role: StoreRoleChange::None,
                expires: None
            }),
            Gate::Protect
        );
        assert_eq!(
            gate(Body::StoreGrant {
                store,
                principal: Principal::User(founder),
                role: StoreRoleChange::Reader,
                expires: None
            }),
            Gate::Change
        );
        assert_eq!(
            gate(Body::TeamMember {
                team: store,
                user: founder,
                member: false
            }),
            Gate::Protect
        );
        assert_eq!(
            gate(Body::TeamMember {
                team: store,
                user: founder,
                member: true
            }),
            Gate::Change
        );
        assert_eq!(
            gate(Body::StoreEpoch {
                store,
                epoch: 1,
                names_commit: Hash::of(b"n"),
                data_commit: Hash::of(b"d"),
                full: vec![],
                names_only: vec![],
            }),
            Gate::Protect
        );
        assert_eq!(gate(Body::StoreCreate { store }), Gate::Grow);
        assert_eq!(
            gate(Body::DeviceAdd {
                device: record(founder)
            }),
            Gate::Grow
        );
        assert_eq!(gate(Body::StoreDelete { store }), Gate::Change);
        assert_eq!(gate(Body::RecoverySet { recipient: None }), Gate::Change);
        for (trusted, expected) in [(true, Gate::Change), (false, Gate::Protect)] {
            assert_eq!(
                gate(Body::SpiffeTrust(SpiffeTrust {
                    trust_domain: "example.org".parse().unwrap(),
                    trusted
                })),
                expected
            );
        }
        for (spiffe_id, expected) in [
            (Some("spiffe://example.org/ci"), Gate::Change),
            (None, Gate::Protect),
        ] {
            assert_eq!(
                gate(Body::MemberWorkload(MemberWorkload {
                    user: founder,
                    spiffe_id: spiffe_id.map(|id| id.parse().unwrap()),
                    devices: vec![],
                })),
                expected
            );
        }
    }

    #[test]
    fn only_a_reseal_under_a_newer_epoch_is_a_protective_commit() {
        assert_eq!(
            commit_gate(&payload(vec![], vec![], 2), Some(1)),
            Gate::Protect
        );
        assert_eq!(
            commit_gate(&payload(vec![], vec![], 1), Some(1)),
            Gate::Change
        );
        assert_eq!(commit_gate(&payload(vec![], vec![], 1), None), Gate::Change);
        assert_eq!(
            commit_gate(&payload(vec![Id::random()], vec![], 2), Some(1)),
            Gate::Change
        );
        assert_eq!(
            commit_gate(&payload(vec![], vec![Id::random()], 2), Some(1)),
            Gate::Change
        );
    }

    #[test]
    fn a_lapsed_organization_replaces_one_existing_object_at_a_time() {
        let (held, other) = (Id::random(), Id::random());
        let existing = BTreeSet::from([held, other]);
        let lapsed = |payload: IndexPayload, limit: u64| {
            admit_lapsed_replacement(&payload, &existing, limit).map_err(|error| error.code)
        };
        assert_eq!(lapsed(payload(vec![held], vec![], 1), 100), Ok(held));
        assert_eq!(lapsed(payload(vec![held], vec![], 1), 1), Ok(held));
        for refused in [
            payload(vec![Id::random()], vec![], 1),
            payload(vec![held, other], vec![], 1),
            payload(vec![held], vec![other], 1),
            payload(vec![], vec![other], 1),
            payload(vec![], vec![], 1),
        ] {
            assert_eq!(lapsed(refused, 100), Err(ErrorCode::PlanLapsed));
        }
        assert_eq!(
            lapsed(payload(vec![held], vec![], 1), 0),
            Err(ErrorCode::PlanLapsed)
        );
        assert_eq!(replaced_object(&payload(vec![held], vec![], 1)), Some(held));
        assert_eq!(replaced_object(&payload(vec![held], vec![other], 1)), None);
    }

    #[test]
    fn days_start_at_midnight_utc() {
        assert_eq!(day_of(0), 0);
        assert_eq!(day_of(DAY - 1), 0);
        assert_eq!(day_of(DAY), 1);
        assert_eq!(
            ApiError::plan_lapsed_limit(3).code,
            ErrorCode::PlanLapsedLimit
        );
    }

    #[test]
    fn seats_leave_out_machine_users() {
        let (mut state, founder) = state();
        let machine = Id::random();
        state
            .members
            .insert(machine, pasejo_protocol::log::Role::Member);
        assert_eq!(seats(&state, &BTreeSet::new()), 2);
        assert_eq!(seats(&state, &BTreeSet::from([machine])), 1);
        assert!(state.members.contains_key(&founder));
    }

    #[test]
    fn plan_views_name_statuses_and_phases_as_the_records_do() {
        fn same<A: Serialize, B: Serialize + From<A> + Copy>(core: A) -> bool
        where
            A: Copy,
        {
            serde_json::to_value(core).unwrap() == serde_json::to_value(B::from(core)).unwrap()
        }
        for status in [Status::Active, Status::PastDue, Status::Lapsed] {
            assert!(same::<_, PlanStatus>(status), "{status:?}");
        }
        for phase in [
            Phase::Active,
            Phase::PastDue,
            Phase::Lapsed,
            Phase::Disabled,
        ] {
            assert!(same::<_, PlanPhase>(phase), "{phase:?}");
        }
        let limits = Limits {
            seats: Some(1),
            devices_per_person: Some(2),
            stores: Some(3),
            storage_bytes: Some(4),
        };
        assert!(same::<_, PlanLimits>(limits));
    }

    #[test]
    fn an_organization_without_a_record_is_viewed_as_active_and_unlimited() {
        let (state, _) = state();
        let view = view(None, None, &state, &BTreeSet::new(), 7, NOW);
        assert_eq!(
            view,
            PlanView {
                plan: None,
                status: None,
                unknown_plan: false,
                updated: None,
                phase: PlanPhase::Active,
                lapsed_at: None,
                disabled_from: None,
                deletable_from: None,
                limits: PlanLimits::default(),
                usage: PlanUsage {
                    seats: 1,
                    stores: 0,
                    storage_bytes: 7,
                    devices_per_person: DeviceUsage {
                        most: 1,
                        at_limit: Vec::new(),
                    },
                },
            }
        );
    }

    #[test]
    fn a_view_shows_the_limits_in_force() {
        let (state, founder) = state();
        let none = BTreeSet::new();
        let catalog = Limits {
            seats: Some(5),
            stores: Some(3),
            ..Limits::default()
        };
        let mut record = PlanRecord::active("team", NOW - 1);
        let active = view(Some(&record), Some(catalog), &state, &none, 0, NOW);
        assert_eq!(active.plan.as_deref(), Some("team"));
        assert_eq!(active.status, Some(PlanStatus::Active));
        assert_eq!(active.updated, Some(NOW - 1));
        assert_eq!(active.limits, catalog.into());
        assert!(!active.unknown_plan);

        record.seats = Some(12);
        let bought = view(Some(&record), Some(catalog), &state, &none, 0, NOW);
        assert_eq!(bought.limits.seats, Some(12));
        assert_eq!(bought.limits.stores, Some(3));

        let unknown = view(Some(&record), None, &state, &none, 0, NOW);
        assert!(unknown.unknown_plan);
        assert_eq!(unknown.limits, Limits::none().into());
        assert_eq!(unknown.usage.devices_per_person.at_limit, vec![founder]);
    }

    #[test]
    fn a_view_dates_the_phases_of_a_lapsed_organization_only() {
        let (state, _) = state();
        let none = BTreeSet::new();
        let at = |record: &PlanRecord, now| {
            view(Some(record), Some(Limits::default()), &state, &none, 0, now)
        };
        let record = lapsed(NOW);
        for (now, phase) in [
            (NOW, PlanPhase::Lapsed),
            (NOW + 7 * DAY - 1, PlanPhase::Lapsed),
            (NOW + 7 * DAY, PlanPhase::Disabled),
        ] {
            let view = at(&record, now);
            assert_eq!(view.phase, phase);
            assert_eq!(view.status, Some(PlanStatus::Lapsed));
            assert_eq!(view.lapsed_at, Some(NOW));
            assert_eq!(view.disabled_from, Some(NOW + 7 * DAY));
            assert_eq!(view.deletable_from, Some(NOW + 30 * DAY));
        }
        let past_due = at(&record.with_status(Status::PastDue, NOW + 1), NOW + 1);
        assert_eq!(past_due.phase, PlanPhase::PastDue);
        assert_eq!(past_due.status, Some(PlanStatus::PastDue));
        assert_eq!(
            (
                past_due.lapsed_at,
                past_due.disabled_from,
                past_due.deletable_from
            ),
            (None, None, None)
        );
    }

    #[test]
    fn usage_counts_what_the_limits_count() {
        use pasejo_protocol::log::{DeviceState, Role, StoreState};

        let (mut state, founder) = state();
        let machine = Id::random();
        state.members.insert(machine, Role::Member);
        for deleted in [false, true] {
            state.stores.insert(
                Id::random(),
                StoreState {
                    deleted,
                    ..StoreState::default()
                },
            );
        }
        let mut hold = |user: Id, active: bool| {
            let record = record(user);
            state.devices.insert(
                record.id,
                DeviceState {
                    record,
                    active,
                    added: NOW,
                    keys_seq: None,
                },
            );
        };
        hold(founder, true);
        hold(founder, false);
        hold(machine, true);
        let machines = BTreeSet::from([machine]);
        let of = |limit| {
            usage(
                &state,
                &machines,
                9,
                &Limits {
                    devices_per_person: limit,
                    ..Limits::default()
                },
            )
        };
        let unlimited = of(None);
        assert_eq!(
            (unlimited.seats, unlimited.stores, unlimited.storage_bytes),
            (1, 1, 9)
        );
        assert_eq!(
            unlimited.devices_per_person,
            DeviceUsage {
                most: 2,
                at_limit: Vec::new(),
            }
        );
        assert_eq!(of(Some(2)).devices_per_person.at_limit, vec![founder]);
        assert!(of(Some(3)).devices_per_person.at_limit.is_empty());
        let mut both = vec![founder, machine];
        both.sort();
        assert_eq!(of(Some(1)).devices_per_person.at_limit, both);
    }

    #[test]
    fn a_full_plan_refuses_new_members_but_not_machines_or_role_changes() {
        let (state, founder) = state();
        let limits = Limits {
            seats: Some(1),
            ..Limits::default()
        };
        let none = BTreeSet::new();
        let stranger = Id::random();
        let join = Body::MemberRole {
            user: stranger,
            role: RoleChange::Member,
        };
        assert_eq!(
            require_entry_within(&limits, &join, &state, &none)
                .unwrap_err()
                .code,
            ErrorCode::PlanLimit
        );
        assert!(require_entry_within(&limits, &join, &state, &BTreeSet::from([stranger])).is_ok());
        let promote = Body::MemberRole {
            user: founder,
            role: RoleChange::Approver,
        };
        assert!(require_entry_within(&limits, &promote, &state, &none).is_ok());
        assert!(require_entry_within(&Limits::default(), &join, &state, &none).is_ok());
    }

    #[test]
    fn device_and_store_limits_count_what_the_log_holds() {
        let (state, founder) = state();
        let none = BTreeSet::new();
        let one_device = Limits {
            devices_per_person: Some(1),
            ..Limits::default()
        };
        let add = Body::DeviceAdd {
            device: record(founder),
        };
        assert_eq!(
            require_entry_within(&one_device, &add, &state, &none)
                .unwrap_err()
                .code,
            ErrorCode::PlanLimit
        );
        let other = Body::DeviceAdd {
            device: record(Id::random()),
        };
        assert!(require_entry_within(&one_device, &other, &state, &none).is_ok());
        let no_stores = Limits {
            stores: Some(0),
            ..Limits::default()
        };
        let create = Body::StoreCreate {
            store: Id::random(),
        };
        assert_eq!(
            require_entry_within(&no_stores, &create, &state, &none)
                .unwrap_err()
                .code,
            ErrorCode::PlanLimit
        );
    }

    #[test]
    fn storage_seats_and_organizations_refuse_at_their_limit() {
        let limits = Limits {
            seats: Some(2),
            storage_bytes: Some(100),
            ..Limits::default()
        };
        assert!(require_free_seat(&limits, 1).is_ok());
        assert_eq!(
            require_free_seat(&limits, 2).unwrap_err().code,
            ErrorCode::PlanLimit
        );
        assert!(require_storage(&limits, 60, 40).is_ok());
        assert_eq!(
            require_storage(&limits, 60, 41).unwrap_err().code,
            ErrorCode::PlanLimit
        );
        assert!(require_storage(&limits, 200, 0).is_ok());
        assert!(require_org_slot(None, 10).is_ok());
        assert!(require_org_slot(Some(1), 0).is_ok());
        assert_eq!(
            require_org_slot(Some(1), 1).unwrap_err().code,
            ErrorCode::PlanLimit
        );
        assert_eq!(
            require_free_seat(&Limits::none(), 0).unwrap_err().code,
            ErrorCode::PlanLimit
        );
    }

    #[test]
    fn a_lapsed_organization_admits_removals_before_limits() {
        let (state, founder) = state();
        let removal = Body::MemberRole {
            user: founder,
            role: RoleChange::None,
        };
        assert!(
            admit_entry(
                Phase::Lapsed,
                &Limits::none(),
                &removal,
                &state,
                &BTreeSet::new()
            )
            .is_ok()
        );
        let create = Body::StoreCreate {
            store: Id::random(),
        };
        assert_eq!(
            admit_entry(
                Phase::Lapsed,
                &Limits::default(),
                &create,
                &state,
                &BTreeSet::new()
            )
            .unwrap_err()
            .code,
            ErrorCode::PlanLapsed
        );
    }
}
