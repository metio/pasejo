// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Holding hosted organizations to the plan records their subscriptions
//! give them, with the self-hosted server's rules from
//! [`pasejo_server_core::plans`].
//!
//! The organization object keeps the plan record the directory pushes
//! ([`crate::billing::PLAN_PATH`]). Every organization request passes the
//! gate of the record's phase after authentication, and log appends and
//! proposals pass once more with their entry, which also meets the plan's
//! limits. The limits of each plan come from the catalog in the Worker's
//! [`CATALOG_VAR`] variable; a plan the catalog does not name allows nothing
//! to grow. An organization without a plan record, such as one founded by
//! the operator's grant without a subscription, is active and unlimited.

use std::collections::BTreeMap;

use pasejo_protocol::Millis;
use pasejo_server_core::error::ApiResult;
use pasejo_server_core::plans::{self, Gate, Limits, Phase, PlanRecord};

/// The Worker variable holding the plan catalog: a JSON object mapping each
/// plan name to its limits (`seats`, `devices_per_person`, `stores`,
/// `storage_bytes`, each optional and unlimited when absent).
pub const CATALOG_VAR: &str = "PLAN_CATALOG";

/// The limits of every plan the hosted service sells, by plan name.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Catalog(BTreeMap<String, Limits>);

impl Catalog {
    /// The catalog a [`CATALOG_VAR`] value describes; empty without one.
    ///
    /// # Errors
    ///
    /// Fails for a value that is not a JSON object of limits, or that names
    /// a limit the server does not know.
    pub fn parse(text: Option<&str>) -> anyhow::Result<Self> {
        match text {
            Some(text) if !text.trim().is_empty() => {
                Ok(Self(serde_json::from_str(text).map_err(|error| {
                    anyhow::anyhow!("{CATALOG_VAR} is not a plan catalog: {error}")
                })?))
            }
            _ => Ok(Self::default()),
        }
    }

    /// The catalog's limits of `plan`.
    #[must_use]
    pub fn limits(&self, plan: &str) -> Option<Limits> {
        self.0.get(plan).copied()
    }
}

/// Where an organization stands under its plan at one moment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Standing {
    pub phase: Phase,
    pub limits: Limits,
}

impl Standing {
    /// An organization without a plan record: active and unlimited.
    pub const UNLIMITED: Self = Self {
        phase: Phase::Active,
        limits: Limits {
            seats: None,
            devices_per_person: None,
            stores: None,
            storage_bytes: None,
        },
    };
}

/// The standing `record` gives at `now` under `catalog`: active and
/// unlimited without a record.
#[must_use]
pub fn standing(record: Option<&PlanRecord>, catalog: &Catalog, now: Millis) -> Standing {
    record.map_or(Standing::UNLIMITED, |record| Standing {
        phase: record.phase(now),
        limits: record.limits(catalog.limits(&record.plan)),
    })
}

/// The gate of a request to `/v1/orgs/{org}/…` by `method`, where `rest`
/// holds the path segments after the organization.
///
/// The data export (`GET …/export`) passes the export gate, which a
/// disabled organization still opens, as the decision on lapsed
/// subscriptions requires; every other route takes the self-hosted
/// server's gate.
#[must_use]
pub fn route_gate(method: &str, rest: &[&str]) -> Gate {
    let read = method.eq_ignore_ascii_case("GET") || method.eq_ignore_ascii_case("HEAD");
    if read && rest == ["export"] {
        Gate::Export
    } else {
        plans::route_gate(method, rest)
    }
}

/// The path segments after `/v1/orgs/{org}/`, or `None` for a path
/// outside an organization.
fn org_route(path: &str) -> Option<Vec<&str>> {
    let rest = path.strip_prefix("/v1/orgs/")?;
    let mut segments = rest.split('/');
    segments.next()?;
    Some(segments.filter(|segment| !segment.is_empty()).collect())
}

/// Refuses a request by `method` on `path` that `standing`'s phase does not
/// allow.
///
/// Requests whose gate depends on their body pass while the organization
/// is lapsed; their handlers decide with the entry.
///
/// # Errors
///
/// Fails with `plan_lapsed` or `plan_disabled`.
pub fn admit_route(standing: &Standing, method: &str, path: &str) -> ApiResult<()> {
    org_route(path).map_or(Ok(()), |rest| {
        standing.phase.admit(route_gate(method, &rest))
    })
}

#[cfg(test)]
mod tests;
