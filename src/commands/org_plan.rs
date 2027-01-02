// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! `pasejo org plan`: the organization's plan, its phase, and what the
//! organization uses of each limit, for its admins.

use anyhow::Result;
use pasejo_protocol::Millis;
use pasejo_protocol::api::{PlanPhase, PlanView};
use pasejo_protocol::log::Principal;

use crate::cli::i18n;
use crate::commands::audit::rfc3339;
use crate::commands::org::OrgContext;
use crate::models::configuration::Configuration;
use crate::remote::errors::Localize;

pub fn show(configuration: &Configuration, org: Option<&str>) -> Result<()> {
    let context = OrgContext::open(configuration, org)?;
    let client = &context.remote.client;
    let Some(view) = client.plan(context.id()).localized()? else {
        anyhow::bail!(i18n::error_remote_plan_not_reported(
            &context.remote.server.url
        ));
    };
    // Names only decorate the answer, so failing to read them leaves the
    // identifiers.
    let users = if may_name_users(&view) {
        client.users(context.id()).unwrap_or_default()
    } else {
        Vec::new()
    };
    let at_limit: Vec<String> = view
        .usage
        .devices_per_person
        .at_limit
        .iter()
        .map(|id| {
            let name = context.describe(&Principal::User(*id), &users);
            // A person without an email address has an empty name.
            if name.is_empty() {
                id.to_string()
            } else {
                name
            }
        })
        .collect();
    for line in lines(&view, &at_limit) {
        println!("{line}");
    }
    Ok(())
}

/// Whether the users at the device limit are worth a line. A plan the
/// server's catalog lacks allows no devices, which puts everybody with a
/// device at the limit.
const fn lists_users(view: &PlanView) -> bool {
    !view.unknown_plan && !view.usage.devices_per_person.at_limit.is_empty()
}

/// Whether to ask the server for the names of the users [`lists_users`]
/// lists. The server refuses that request for a disabled organization and
/// records every refusal in the organization's audit chain.
const fn may_name_users(view: &PlanView) -> bool {
    lists_users(view) && !matches!(view.phase, PlanPhase::Disabled)
}

/// What the command prints about `view`, whose users at the device limit
/// are named `at_limit`.
fn lines(view: &PlanView, at_limit: &[String]) -> Vec<String> {
    let mut lines = Vec::new();
    if let Some(plan) = &view.plan {
        lines.push(i18n::remote_plan_name(plan));
        if view.unknown_plan {
            lines.push(i18n::remote_plan_unknown());
        }
        lines.push(phase(view));
    } else {
        lines.push(i18n::remote_plan_none());
    }
    let (limits, used) = (&view.limits, &view.usage);
    let count = |count: u64| count.to_string();
    lines.extend([
        usage(&i18n::remote_plan_seats(), used.seats, limits.seats, count),
        usage(
            &i18n::remote_plan_devices(),
            used.devices_per_person.most,
            limits.devices_per_person,
            count,
        ),
        usage(
            &i18n::remote_plan_stores(),
            used.stores,
            limits.stores,
            count,
        ),
        usage(
            &i18n::remote_plan_storage(),
            used.storage_bytes,
            limits.storage_bytes,
            storage,
        ),
    ]);
    if lists_users(view) {
        lines.push(i18n::remote_plan_at_device_limit(&at_limit.join(", ")));
    }
    lines
}

/// The status line. The phase says all the subscription's status does, and
/// tells a lapsed organization from a disabled one.
fn phase(view: &PlanView) -> String {
    let time = |time: Option<Millis>| time.map_or_default(rfc3339);
    i18n::remote_plan_phase(
        match view.phase {
            PlanPhase::Active => "active",
            PlanPhase::PastDue => "past_due",
            PlanPhase::Lapsed => "lapsed",
            PlanPhase::Disabled => "disabled",
        },
        &time(view.lapsed_at),
        &time(view.disabled_from),
        &time(view.deletable_from),
    )
}

fn usage(what: &str, used: u64, limit: Option<u64>, form: impl Fn(u64) -> String) -> String {
    limit.map_or_else(
        || i18n::remote_plan_usage_unlimited(what, &form(used)),
        |limit| i18n::remote_plan_usage(what, &form(used), &form(limit)),
    )
}

/// `bytes` in the largest binary unit it fills, with one decimal. The
/// decimal is cut off, not rounded, so usage below its limit never reads as
/// more than it is.
fn storage(bytes: u64) -> String {
    const UNITS: [(&str, u32); 4] = [("TiB", 40), ("GiB", 30), ("MiB", 20), ("KiB", 10)];
    UNITS
        .into_iter()
        .find(|(_, shift)| bytes >> shift > 0)
        .map_or_else(
            || format!("{bytes} B"),
            |(unit, shift)| {
                let tenths = (u128::from(bytes) * 10) >> shift;
                format!("{}.{} {unit}", tenths / 10, tenths % 10)
            },
        )
}

#[cfg(test)]
mod tests {
    use pasejo_protocol::Id;
    use pasejo_protocol::api::{DeviceUsage, PlanLimits, PlanStatus, PlanUsage};

    use super::*;

    const DAY: Millis = 86_400_000;

    fn view(phase: PlanPhase) -> PlanView {
        let lapsed = matches!(phase, PlanPhase::Lapsed | PlanPhase::Disabled);
        PlanView {
            plan: Some("team".into()),
            status: Some(match phase {
                PlanPhase::Active => PlanStatus::Active,
                PlanPhase::PastDue => PlanStatus::PastDue,
                PlanPhase::Lapsed | PlanPhase::Disabled => PlanStatus::Lapsed,
            }),
            unknown_plan: false,
            updated: Some(0),
            phase,
            lapsed_at: lapsed.then_some(0),
            disabled_from: lapsed.then_some(7 * DAY),
            deletable_from: lapsed.then_some(30 * DAY),
            limits: PlanLimits {
                seats: Some(5),
                devices_per_person: Some(2),
                stores: None,
                storage_bytes: Some(1 << 30),
            },
            usage: PlanUsage {
                seats: 3,
                stores: 4,
                storage_bytes: 3 << 19,
                devices_per_person: DeviceUsage {
                    most: 2,
                    at_limit: vec![Id([1; 16]), Id([2; 16])],
                },
            },
        }
    }

    fn rendered(view: &PlanView) -> Vec<String> {
        i18n::init_for_tests();
        lines(view, &["alice@example.com".into(), "machine:ci".into()])
    }

    #[test]
    fn an_active_plan_prints_usage_beside_limited_and_unlimited_values() {
        assert_eq!(
            rendered(&view(PlanPhase::Active)),
            [
                "Plan: team",
                "Status: active",
                "Seats: 3 of 5",
                "Most devices held by one person: 2 of 2",
                "Stores: 4, unlimited",
                "Storage: 1.5 MiB of 1.0 GiB",
                "At the device limit: alice@example.com, machine:ci",
            ]
        );
    }

    #[test]
    fn an_organization_without_a_plan_is_unlimited_and_has_no_status() {
        let mut view = view(PlanPhase::Active);
        view.plan = None;
        view.status = None;
        view.limits = PlanLimits::default();
        view.usage.devices_per_person.at_limit.clear();
        assert_eq!(
            rendered(&view),
            [
                "No plan: the server sets this organization no limits.",
                "Seats: 3, unlimited",
                "Most devices held by one person: 2, unlimited",
                "Stores: 4, unlimited",
                "Storage: 1.5 MiB, unlimited",
            ]
        );
    }

    #[test]
    fn a_plan_the_catalog_lacks_is_explained_and_lists_nobody() {
        let mut view = view(PlanPhase::Active);
        view.unknown_plan = true;
        view.limits = PlanLimits {
            seats: Some(0),
            devices_per_person: Some(0),
            stores: Some(0),
            storage_bytes: Some(0),
        };
        assert_eq!(
            rendered(&view),
            [
                "Plan: team",
                "The server's catalog does not contain this plan, so nothing can be added until \
                 the server's operator corrects it.",
                "Status: active",
                "Seats: 3 of 0",
                "Most devices held by one person: 2 of 0",
                "Stores: 4 of 0",
                "Storage: 1.5 MiB of 0 B",
            ]
        );
    }

    #[test]
    fn every_phase_is_worded_apart() {
        let status = |phase| rendered(&view(phase)).swap_remove(1);
        assert_eq!(
            status(PlanPhase::PastDue),
            "Status: payment overdue. A renewal payment failed; nothing is restricted yet."
        );
        assert_eq!(
            status(PlanPhase::Lapsed),
            "Status: lapsed since 1970-01-01T00:00:00Z. The organization is read-only, apart \
             from revoking and removing access and updating existing entries one at a time. \
             Unless it is paid, it is disabled from 1970-01-08T00:00:00Z and its data may be \
             deleted from 1970-01-31T00:00:00Z."
        );
        assert_eq!(
            status(PlanPhase::Disabled),
            "Status: disabled since 1970-01-08T00:00:00Z, because the subscription lapsed on \
             1970-01-01T00:00:00Z. Only exporting the data and paying remain possible. The data \
             may be deleted from 1970-01-31T00:00:00Z."
        );
    }

    #[test]
    fn names_are_fetched_only_when_they_are_printed_and_the_server_gives_them() {
        for phase in [PlanPhase::Active, PlanPhase::PastDue, PlanPhase::Lapsed] {
            assert!(may_name_users(&view(phase)), "{phase:?}");
        }
        let disabled = view(PlanPhase::Disabled);
        assert!(lists_users(&disabled));
        assert!(!may_name_users(&disabled));
        let mut unknown = view(PlanPhase::Active);
        unknown.unknown_plan = true;
        assert!(!lists_users(&unknown) && !may_name_users(&unknown));
        let mut nobody = view(PlanPhase::Active);
        nobody.usage.devices_per_person.at_limit.clear();
        assert!(!lists_users(&nobody) && !may_name_users(&nobody));
    }

    #[test]
    fn storage_is_cut_off_at_one_decimal() {
        for (bytes, text) in [
            (0, "0 B"),
            (1023, "1023 B"),
            (1024, "1.0 KiB"),
            (1536, "1.5 KiB"),
            ((1 << 20) - 1, "1023.9 KiB"),
            (1 << 30, "1.0 GiB"),
            (u64::MAX, "16777215.9 TiB"),
        ] {
            assert_eq!(storage(bytes), text);
        }
    }
}
