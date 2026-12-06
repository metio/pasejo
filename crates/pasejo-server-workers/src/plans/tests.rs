// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

use pasejo_protocol::api::ErrorCode;
use pasejo_server_core::plans::{DAY, Status};

use super::*;

const NOW: Millis = 1_800_000_000_000;

fn catalog() -> Catalog {
    Catalog::parse(Some(r#"{"team": {"seats": 5, "stores": 3}}"#)).unwrap()
}

fn record(status: Status, since: Millis) -> PlanRecord {
    PlanRecord::active("team", since - DAY).with_status(status, since)
}

/// What a phase answers for `method` on `/v1/orgs/{org}/{rest}`: `None` when
/// admitted, else the refusal's code.
fn verdict(standing: &Standing, method: &str, rest: &str) -> Option<ErrorCode> {
    let path = format!("/v1/orgs/{}/{rest}", pasejo_protocol::Id::random());
    admit_route(standing, method, &path)
        .err()
        .map(|error| error.code)
}

#[test]
fn the_catalog_is_a_json_object_of_limits() {
    assert_eq!(Catalog::parse(None).unwrap(), Catalog::default());
    assert_eq!(Catalog::parse(Some("  ")).unwrap(), Catalog::default());
    let catalog = catalog();
    assert_eq!(
        catalog.limits("team"),
        Some(Limits {
            seats: Some(5),
            devices_per_person: None,
            stores: Some(3),
            storage_bytes: None,
        })
    );
    assert_eq!(catalog.limits("other"), None);
    for text in ["[]", r#"{"team": {"seat": 5}}"#, r#"{"team": 5}"#, "{"] {
        assert!(Catalog::parse(Some(text)).is_err(), "{text}");
    }
}

#[test]
fn an_organization_without_a_plan_record_is_active_and_unlimited() {
    assert_eq!(
        standing(None, &Catalog::default(), NOW),
        Standing {
            phase: Phase::Active,
            limits: Limits::default(),
        }
    );
}

#[test]
fn a_plan_record_takes_its_limits_from_the_catalog_and_fails_closed() {
    let active = record(Status::Active, NOW);
    assert_eq!(
        standing(Some(&active), &catalog(), NOW).limits,
        catalog().limits("team").unwrap()
    );
    assert_eq!(
        standing(Some(&active), &Catalog::default(), NOW).limits,
        Limits::none()
    );
    let mut bought = active;
    bought.seats = Some(12);
    assert_eq!(
        standing(Some(&bought), &catalog(), NOW).limits.seats,
        Some(12)
    );
}

#[test]
fn the_phase_follows_the_record_and_the_clock() {
    let phase = |record: &PlanRecord, now| standing(Some(record), &catalog(), now).phase;
    assert_eq!(phase(&record(Status::Active, NOW), NOW), Phase::Active);
    assert_eq!(phase(&record(Status::PastDue, NOW), NOW), Phase::PastDue);
    let lapsed = record(Status::Lapsed, NOW);
    assert_eq!(phase(&lapsed, NOW), Phase::Lapsed);
    assert_eq!(phase(&lapsed, NOW + 7 * DAY - 1), Phase::Lapsed);
    assert_eq!(phase(&lapsed, NOW + 7 * DAY), Phase::Disabled);
}

#[test]
fn the_export_passes_the_export_gate_and_other_routes_the_self_hosted_one() {
    assert_eq!(route_gate("GET", &["export"]), Gate::Export);
    assert_eq!(route_gate("HEAD", &["export"]), Gate::Export);
    assert_eq!(route_gate("POST", &["export"]), Gate::Change);
    for (method, rest) in [
        ("GET", vec!["log"]),
        ("GET", vec!["users"]),
        ("GET", vec!["export", "x"]),
        ("POST", vec!["log"]),
        ("POST", vec!["enrollments"]),
        ("POST", vec!["stores", "s", "wrappings"]),
    ] {
        assert_eq!(
            route_gate(method, &rest),
            plans::route_gate(method, &rest),
            "{method} {rest:?}"
        );
    }
}

#[test]
fn active_and_past_due_organizations_pass_every_route() {
    for status in [Status::Active, Status::PastDue] {
        let standing = standing(Some(&record(status, NOW)), &catalog(), NOW);
        for (method, rest) in [
            ("GET", "log"),
            ("GET", "users"),
            ("GET", "export"),
            ("POST", "enrollments"),
            ("POST", "log"),
            ("POST", "something/new"),
        ] {
            assert_eq!(verdict(&standing, method, rest), None, "{method} {rest}");
        }
    }
}

#[test]
fn a_lapsed_organization_reads_exports_and_protects_but_does_not_grow_or_change() {
    let standing = standing(Some(&record(Status::Lapsed, NOW)), &catalog(), NOW);
    for (method, rest) in [
        ("GET", "log"),
        ("GET", "users"),
        ("GET", "enrollments"),
        ("GET", "export"),
        ("POST", "log"),
        ("POST", "log/proposals"),
        ("POST", "stores/s/wrappings"),
    ] {
        assert_eq!(verdict(&standing, method, rest), None, "{method} {rest}");
    }
    for (method, rest) in [
        ("POST", "enrollments"),
        ("POST", "invitations"),
        ("POST", "something/new"),
    ] {
        assert_eq!(
            verdict(&standing, method, rest),
            Some(ErrorCode::PlanLapsed),
            "{method} {rest}"
        );
    }
}

#[test]
fn a_disabled_organization_exports_and_refuses_everything_else() {
    let standing = standing(
        Some(&record(Status::Lapsed, NOW - 7 * DAY)),
        &catalog(),
        NOW,
    );
    assert_eq!(standing.phase, Phase::Disabled);
    for rest in ["export", "log", "recovery"] {
        assert_eq!(verdict(&standing, "GET", rest), None, "{rest}");
    }
    for (method, rest) in [
        ("GET", "users"),
        ("GET", "enrollments"),
        ("GET", "log/proposals"),
        ("POST", "log"),
        ("POST", "enrollments"),
        ("POST", "stores/s/wrappings"),
        ("POST", "export"),
    ] {
        assert_eq!(
            verdict(&standing, method, rest),
            Some(ErrorCode::PlanDisabled),
            "{method} {rest}"
        );
    }
}

#[test]
fn paths_outside_an_organization_pass() {
    let disabled = standing(
        Some(&record(Status::Lapsed, NOW - 30 * DAY)),
        &catalog(),
        NOW,
    );
    for path in ["/v1/orgs", "/v1/me", "/_pasejo/found"] {
        assert!(admit_route(&disabled, "POST", path).is_ok(), "{path}");
    }
}
