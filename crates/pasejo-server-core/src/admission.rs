// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! What the server checks about a membership log entry beyond replay, and
//! about a device's attestation: the same checks for every backend.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use pasejo_protocol::Rejection;
use pasejo_protocol::api::ErrorCode;
use pasejo_protocol::attestation::Anchors;
use pasejo_protocol::attestation::requirement::{
    self, Level, Requirement, Shortfall, parse_boot_keys,
};
use pasejo_protocol::device::{DeviceKind, DeviceRecord, post_quantum};
use pasejo_protocol::log::{Approval, Body, Entry, OrgLog, Settings};
use pasejo_protocol::policy::{self, ApprovalPolicy, Policy, Protection, Scope, Source};

use crate::auth::{Session, SessionKind};
use crate::error::{ApiError, ApiResult};
use crate::policy::{OperatorTable, networks};
use crate::storage::MemberStorage;

/// Whether the server knows the server-scoped `key` and accepts `value`.
/// Clients keep such keys without parsing them; the server enforces them.
#[must_use]
pub fn parse_server(key: &str, value: &serde_json::Value) -> bool {
    match key {
        "allowed_networks" => networks(value).is_some(),
        "attestation_required" => Level::parse(value).is_some(),
        "attestation_boot_keys" => parse_boot_keys(value).is_some(),
        "attestation_max_age_seconds" => max_age(value).is_some(),
        "machine_sign_in" => value == SPIFFE,
        _ => false,
    }
}

/// The shortest and longest `attestation_max_age_seconds`: an hour and a
/// year.
const MAX_AGE_RANGE: std::ops::RangeInclusive<u64> = 3_600..=31_536_000;

/// An `attestation_max_age_seconds` value, in seconds.
fn max_age(value: &serde_json::Value) -> Option<u64> {
    value
        .as_u64()
        .filter(|seconds| MAX_AGE_RANGE.contains(seconds))
}

/// The value of the server-scoped `key` the organization `log` holds.
fn organization_value<'a>(log: &'a OrgLog, key: &str) -> Option<&'a serde_json::Value> {
    log.state()
        .policy
        .get(key)
        .filter(|held| held.scope == Scope::Server)
        .map(|held| &held.value)
}

/// The one value of `machine_sign_in`.
const SPIFFE: &str = "spiffe";

/// Whether machines reach the organization `log` describes only through a
/// binding in its log: either the organization or the operator set
/// `machine_sign_in`.
#[must_use]
pub fn binding_required(operator: &OperatorTable, log: &OrgLog) -> bool {
    organization_value(log, "machine_sign_in").is_some_and(|value| value == SPIFFE)
        || operator_requires_binding(operator)
}

/// Whether the operator set `machine_sign_in`, which closes the
/// `[[workload]]` sign-in to everybody.
#[must_use]
pub fn operator_requires_binding(operator: &OperatorTable) -> bool {
    operator
        .get("machine_sign_in")
        .is_some_and(|value| value == SPIFFE)
}

/// The refusal of a machine that did not sign in through a binding.
#[must_use]
pub fn binding_refusal() -> ApiError {
    ApiError::policy(
        "machine_sign_in",
        "machines sign in through a SPIFFE ID the organization binds to them",
    )
}

/// Whether `session` is a machine's that no binding started. An emergency
/// session has a kind of its own, so its user decides.
async fn unbound_machine<S: MemberStorage>(storage: &S, session: &Session) -> ApiResult<bool> {
    Ok(match (session.kind, session.user) {
        (SessionKind::Machine, _) => true,
        (SessionKind::Emergency, Some(user)) => storage.machine_user(user).await?,
        _ => false,
    })
}

/// Refuses a machine's `session` that no binding started where
/// `machine_sign_in` is in force.
///
/// # Errors
///
/// Fails with `policy`, naming `machine_sign_in`, and with `internal` when
/// storage fails.
pub async fn require_binding_session<S: MemberStorage>(
    storage: &S,
    operator: &OperatorTable,
    log: &OrgLog,
    session: &Session,
) -> ApiResult<()> {
    if binding_required(operator, log) && unbound_machine(storage, session).await? {
        Err(binding_refusal())
    } else {
        Ok(())
    }
}

/// Refuses an `org.policy` entry that sets `machine_sign_in` from a session
/// it would lock out.
///
/// # Errors
///
/// Fails with `policy`, naming `machine_sign_in`, and with `internal` when
/// storage fails.
pub async fn admit_machine_sign_in<S: MemberStorage>(
    storage: &S,
    session: &Session,
    entry: &Entry,
) -> ApiResult<()> {
    let sets = matches!(&entry.body, Body::OrgPolicy { set, .. } if set
        .get("machine_sign_in")
        .is_some_and(|setting| setting.scope == Scope::Server));
    if sets && unbound_machine(storage, session).await? {
        return Err(ApiError::policy(
            "machine_sign_in",
            "machine_sign_in would lock out the session this change comes from",
        ));
    }
    Ok(())
}

/// The longest a person's device may stay before it is listed for
/// replacement, in milliseconds.
///
/// It is the shorter of the organization's and the operator's
/// `attestation_max_age_seconds`.
#[must_use]
pub fn attestation_max_age(operator: &OperatorTable, log: &OrgLog) -> Option<u64> {
    [
        organization_value(log, "attestation_max_age_seconds"),
        operator.get("attestation_max_age_seconds"),
    ]
    .into_iter()
    .flatten()
    .filter_map(max_age)
    .min()
    .map(|seconds| seconds * 1000)
}

/// The attestation a person's device needs in the organization `log`
/// describes, under the organization's and the operator's layers.
#[must_use]
pub fn attestation_policy(operator: &OperatorTable, log: &OrgLog) -> Requirement {
    Requirement::from_layers(
        [
            organization_value(log, "attestation_required"),
            operator.get("attestation_required"),
        ]
        .into_iter()
        .flatten(),
        [
            organization_value(log, "attestation_boot_keys"),
            operator.get("attestation_boot_keys"),
        ]
        .into_iter()
        .flatten(),
    )
}

/// Refuses `device` when `requirement` asks for an attestation its record
/// does not carry, at `now` (seconds since the Unix epoch).
///
/// # Errors
///
/// Fails with `policy`, naming `attestation_required`.
pub fn require_attestation(
    requirement: &Requirement,
    anchors: &Anchors,
    device: &DeviceRecord,
    now: u64,
) -> ApiResult<()> {
    requirement::check(requirement, anchors, device, now).map_err(|shortfall| {
        let message = match shortfall {
            Shortfall::Missing => format!(
                "the organization requires a {} attestation of the device's keys",
                requirement.level.as_str()
            ),
            other => other.to_string(),
        };
        ApiError::policy("attestation_required", message)
    })
}

/// Refuses a `device.add` or `device.keys` that leaves the device without
/// the attestation the organization `log` describes asks for, at `now`
/// (seconds since the Unix epoch).
///
/// # Errors
///
/// Fails like [`require_attestation`].
pub fn admit_attestation(
    operator: &OperatorTable,
    anchors: &Anchors,
    log: &OrgLog,
    entry: &Entry,
    now: u64,
) -> ApiResult<()> {
    let require = |device: &DeviceRecord| {
        require_attestation(&attestation_policy(operator, log), anchors, device, now)
    };
    match &entry.body {
        Body::DeviceAdd { device } => require(device),
        Body::DeviceKeys {
            device,
            recipient,
            attestation,
        } => {
            // Replay refuses the keys of a device that is not active.
            log.state().active_device(*device).map_or(Ok(()), |record| {
                require(&DeviceRecord {
                    recipient: recipient.clone(),
                    attestation: attestation.clone(),
                    ..record.clone()
                })
            })
        }
        _ => Ok(()),
    }
}

/// Refuses an `org.policy` entry whose `allowed_networks` leaves out
/// `address`, the address appending or proposing it, so an admin cannot
/// lock themselves out by mistake.
///
/// # Errors
///
/// Fails with `policy`, naming `allowed_networks`.
pub fn admit_network(entry: &Entry, address: IpAddr) -> ApiResult<()> {
    if let Body::OrgPolicy { set, .. } = &entry.body
        && let Some(ranges) = set
            .get("allowed_networks")
            .filter(|setting| setting.scope == Scope::Server)
            .and_then(|setting| networks(&setting.value))
        && !ranges.iter().any(|range| range.contains(address))
    {
        return Err(ApiError::policy(
            "allowed_networks",
            format!("allowed_networks must include {address}, the address this change comes from"),
        ));
    }
    Ok(())
}

/// Refuses a person what only a machine user may have.
///
/// That is a device with a machine's protection, which is exempt from
/// `key_protection`, and a SPIFFE ID, so a workload's token never signs in
/// as a person. A record without an ID
/// passes for everybody, so unbinding always works.
///
/// # Errors
///
/// Fails with `policy`, naming `key_protection`, with `rejected` for the
/// SPIFFE ID of a person, and with `internal` when storage fails.
pub async fn admit_machine<S: MemberStorage>(storage: &S, entry: &Entry) -> ApiResult<()> {
    if let Body::DeviceAdd { device } = &entry.body
        && device.protection == Some(Protection::Machine)
        && !storage.machine_user(device.user).await?
    {
        return Err(ApiError::policy(
            "key_protection",
            "only devices of machine users declare a machine's protection",
        ));
    }
    if let Body::MemberWorkload(record) = &entry.body
        && record.spiffe_id.is_some()
        && !storage.machine_user(record.user).await?
    {
        return Err(ApiError::new(
            ErrorCode::Rejected,
            "only a machine user has a SPIFFE ID",
        ));
    }
    Ok(())
}

/// Whether this server accepts `key` set to `value` with `scope`.
fn known(key: &str, scope: Scope, value: &serde_json::Value) -> bool {
    match scope {
        Scope::Server => parse_server(key, value),
        Scope::Client => policy::parse(key, scope, value).is_some(),
    }
}

fn looser(key: &str) -> ApiError {
    ApiError::policy(
        key,
        format!("the server's operator requires a stricter value of {key}"),
    )
}

fn short(key_protection: &str) -> ApiError {
    ApiError::policy(
        "key_protection",
        format!("the device's key protection falls short of {key_protection}"),
    )
}

/// What the settings make of the two policies the log keeps there.
fn settings_layer(settings: Settings, compare: bool) -> Policy {
    Policy {
        offline_reads: settings.offline_reads,
        device_approval: match settings.device_approval {
            Approval::Automatic => ApprovalPolicy::Automatic,
            Approval::Manual if compare => ApprovalPolicy::Compared,
            Approval::Manual => ApprovalPolicy::Manual,
        },
        ..Policy::default()
    }
}

/// Refuses settings looser than the operator layer on a key it sets.
fn check_settings(settings: Settings, compare: bool, operator: &Policy) -> ApiResult<()> {
    let layer = settings_layer(settings, compare);
    for key in ["offline_reads", "device_approval"] {
        if operator.sources.contains_key(key) && !layer.holds(operator, key) {
            return Err(looser(key));
        }
    }
    Ok(())
}

/// Refuses a genesis whose settings are looser than the operator layer.
///
/// # Errors
///
/// Fails with `policy`, naming the first such key.
pub fn admit_genesis(entry: &Entry, operator: &Policy) -> ApiResult<()> {
    if let Body::Genesis { settings, .. } = &entry.body {
        check_settings(*settings, false, operator)?;
    }
    Ok(())
}

/// What the server checks about an entry beyond replay.
///
/// `log` is the log the entry extends. The log never holds a policy the server
/// could not enforce or check, nor an organization value looser than the
/// operator layer, so it never claims a policy the server overrides. Unsetting
/// any key stays allowed: the operator layer still applies. A `device.add` of a
/// device whose declared protection falls short of the effective
/// `key_protection`, and a `store.epoch` naming such a device, are refused.
///
/// # Errors
///
/// Fails with `rejected` for an unknown key or value and for the keyholder
/// kinds, which only file stores have, and with `policy` naming the policy
/// otherwise.
pub fn admit(entry: &Entry, log: &OrgLog, operator: &Policy) -> ApiResult<()> {
    let org = Policy::from_log(log);
    match &entry.body {
        Body::KeyholderAdd { .. } | Body::KeyholderRemove { .. } => {
            return Err(ApiError::new(
                ErrorCode::Rejected,
                "only file stores have keyholders",
            ));
        }
        Body::OrgPolicy { set, .. } => {
            if let Some(key) = set
                .iter()
                .find(|(key, setting)| !known(key, setting.scope, &setting.value))
                .map(|(key, _)| key)
            {
                return Err(ApiError::new(
                    ErrorCode::Rejected,
                    format!("the policy {key} is unknown to this server, or its value is invalid"),
                ));
            }
            for (key, setting) in set {
                if setting.scope == Scope::Server {
                    continue;
                }
                if key == "approval_compare" {
                    let compare = setting.value.as_bool() == Some(true);
                    let layer = settings_layer(log.state().settings, compare);
                    if operator.sources.contains_key("device_approval")
                        && !layer.holds(operator, "device_approval")
                    {
                        return Err(looser("device_approval"));
                    }
                    continue;
                }
                let layer = Policy::from_entries(
                    &BTreeMap::from([(key.clone(), (setting.scope, setting.value.clone()))]),
                    Source::Operator,
                );
                if operator.sources.contains_key(key) && !layer.holds(operator, key) {
                    return Err(looser(key));
                }
            }
        }
        Body::OrgSettings { settings } => {
            let compare = log
                .state()
                .policy
                .get("approval_compare")
                .is_some_and(|held| held.value == serde_json::Value::Bool(true));
            check_settings(*settings, compare, operator)?;
        }
        Body::DeviceAdd { device } => {
            let effective = Policy::merge(&[org, operator.clone()]);
            if !effective.admits(device) {
                return Err(short(effective.key_protection.as_str()));
            }
        }
        Body::StoreEpoch {
            full, names_only, ..
        } => {
            let effective = Policy::merge(&[org, operator.clone()]);
            let short_devices: BTreeSet<_> = effective
                .short_devices(log.state())
                .map(|device| device.id)
                .collect();
            if full
                .iter()
                .chain(names_only)
                .any(|id| short_devices.contains(id))
            {
                return Err(short(effective.key_protection.as_str()));
            }
        }
        _ => {}
    }
    Ok(())
}

/// Refuses an entry that brings in a recipient a classic key opens.
///
/// Such an entry founds with or adds a device with a classic recipient,
/// changes a device to one, or sets a classic recovery recipient.
/// A backend that requires post-quantum recipients of every organization
/// applies it to every entry and enrollment, whatever the organization's
/// own `pq_wrappings` setting says, so no device or recovery recipient it
/// would have to refuse wrappings for ever enters the log. `log` is the log
/// the entry extends, and is ignored for a genesis.
///
/// # Errors
///
/// Fails with `rejected` for such an entry.
pub fn admit_post_quantum(body: &Body, log: Option<&OrgLog>) -> ApiResult<()> {
    let classic = match body {
        Body::Genesis { device, .. } | Body::DeviceAdd { device } => !device.post_quantum(),
        Body::DeviceKeys {
            device, recipient, ..
        } => {
            // A device the log does not hold is refused by replay; its kind
            // decides how the recipient is read.
            let kind = log
                .and_then(|log| log.state().active_device(*device))
                .map(|record| record.kind);
            kind.is_some_and(|kind| !post_quantum(kind, recipient))
        }
        Body::RecoverySet {
            recipient: Some(recipient),
        } => !post_quantum(DeviceKind::Age, recipient),
        _ => false,
    };
    if classic {
        return Err(Rejection::ClassicRecipient.into());
    }
    Ok(())
}

/// The audit detail of an entry: its kind, and for `org.policy` the keys it
/// sets and unsets.
#[must_use]
pub fn describe(body: &Body) -> String {
    match body {
        Body::OrgPolicy { set, unset } => {
            let mut parts = Vec::new();
            if !set.is_empty() {
                parts.push(format!(
                    "set {}",
                    set.keys()
                        .map(String::as_str)
                        .collect::<Vec<_>>()
                        .join(", ")
                ));
            }
            if !unset.is_empty() {
                parts.push(format!("unset {}", unset.join(", ")));
            }
            format!("{}: {}", body.kind(), parts.join("; "))
        }
        _ => body.kind().to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use pasejo_protocol::Id;
    use pasejo_protocol::log::PolicySetting;
    use serde_json::json;

    use super::*;

    fn patch(set: &[(&str, Scope, serde_json::Value)], unset: &[&str]) -> Body {
        Body::OrgPolicy {
            set: set
                .iter()
                .map(|(key, scope, value)| {
                    (
                        (*key).to_owned(),
                        PolicySetting {
                            scope: *scope,
                            value: value.clone(),
                        },
                    )
                })
                .collect(),
            unset: unset.iter().map(|key| (*key).to_owned()).collect(),
        }
    }

    #[test]
    fn machines_need_a_binding_where_either_layer_says_so() {
        for (organization, operator) in [(false, false), (true, false), (false, true), (true, true)]
        {
            let mut org = crate::fixtures::Org::new();
            if organization {
                org.append(patch(
                    &[("machine_sign_in", Scope::Server, json!("spiffe"))],
                    &[],
                ));
            }
            let mut table = OperatorTable::new();
            if operator {
                table.insert("machine_sign_in".into(), json!("spiffe"));
            }
            assert_eq!(binding_required(&table, &org.log), organization || operator);
            assert_eq!(operator_requires_binding(&table), operator);
        }
        assert!(parse_server("machine_sign_in", &json!("spiffe")));
        for value in [json!("any"), json!(true), json!(["spiffe"]), json!(null)] {
            assert!(!parse_server("machine_sign_in", &value), "{value}");
        }
    }

    #[test]
    fn only_entries_bringing_in_a_classic_recipient_are_refused_as_classic() {
        let org = crate::fixtures::Org::new();
        let key = pasejo_protocol::composite::CompositeKey::generate();
        let device = |recipient: &str| DeviceRecord {
            recipient: recipient.into(),
            ..crate::fixtures::record(Id::random(), org.founder, &key)
        };
        let keys = |device, recipient: &str| Body::DeviceKeys {
            device,
            recipient: recipient.into(),
            attestation: None,
        };
        let recovery = |recipient: Option<&str>| Body::RecoverySet {
            recipient: recipient.map(Into::into),
        };
        let log = Some(&org.log);
        for body in [
            Body::DeviceAdd {
                device: device("age1classic"),
            },
            keys(org.device, "age1classic"),
            recovery(Some("age1classic")),
        ] {
            assert_eq!(
                admit_post_quantum(&body, log).unwrap_err().code,
                ErrorCode::Rejected
            );
        }
        for body in [
            Body::DeviceAdd {
                device: device("age1pq1new"),
            },
            keys(org.device, "age1pq1new"),
            keys(Id::random(), "age1classic"),
            recovery(Some("age1pq1recovery")),
            recovery(None),
            Body::StoreCreate {
                store: Id::random(),
            },
        ] {
            assert!(admit_post_quantum(&body, log).is_ok());
        }
    }

    #[test]
    fn the_audit_detail_names_the_keys() {
        let body = patch(
            &[
                ("clipboard_allowed", Scope::Client, json!(false)),
                ("clipboard_clear_seconds", Scope::Client, json!(20)),
            ],
            &["export_allowed"],
        );
        assert_eq!(
            describe(&body),
            "org.policy: set clipboard_allowed, clipboard_clear_seconds; unset export_allowed"
        );
        assert_eq!(describe(&patch(&[], &["a"])), "org.policy: unset a");
        assert_eq!(
            describe(&Body::StoreDelete { store: Id([1; 16]) }),
            "store.delete"
        );
    }

    #[test]
    fn a_network_list_holds_one_to_sixty_four_ranges() {
        assert_eq!(
            networks(&json!(["10.0.0.0/8", "2001:db8::/32"])).map(|list| list.len()),
            Some(2)
        );
        let many: Vec<String> = (0..=64).map(|n| format!("10.{n}.0.0/16")).collect();
        for refused in [
            json!([]),
            json!(["10.0.0.0/33"]),
            json!(["host"]),
            json!("10.0.0.0/8"),
            json!([8]),
            json!(many),
        ] {
            assert!(networks(&refused).is_none(), "{refused}");
        }
        assert!(parse_server("allowed_networks", &json!(["10.0.0.0/8"])));
        assert!(!parse_server("allowed_countries", &json!(["CH"])));
    }

    #[test]
    fn an_entry_excluding_its_own_address_is_refused() {
        let entry = |ranges: serde_json::Value| Entry {
            org: Id::random(),
            seq: 1,
            prev: None,
            time: 0,
            author: Id::random(),
            body: patch(&[("allowed_networks", Scope::Server, ranges)], &[]),
        };
        let address = "10.1.2.3".parse().unwrap();
        assert!(admit_network(&entry(json!(["10.0.0.0/8"])), address).is_ok());
        let refused = admit_network(&entry(json!(["192.0.2.0/24"])), address).unwrap_err();
        assert_eq!(refused.policy.as_deref(), Some("allowed_networks"));
    }
}
