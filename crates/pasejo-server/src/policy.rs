// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! What the server checks about policies beyond replay.

use std::collections::BTreeMap;

use pasejo_protocol::api::ErrorCode;
use pasejo_protocol::attestation::requirement::{
    self, Level, Requirement, Shortfall, parse_boot_keys,
};
use pasejo_protocol::log::{Approval, Body, Entry, OrgLog, PolicySetting, Settings};
use pasejo_protocol::policy::{self, ApprovalPolicy, Policy, Scope, Source};

use crate::config::Config;
use crate::error::{ApiError, ApiResult};
use crate::net::Network;
use crate::state::AppState;

/// The most address ranges one `allowed_networks` value may list.
const MAX_NETWORKS: usize = 64;

/// The address ranges of an `allowed_networks` value: a list of 1 to 64
/// CIDR ranges.
fn networks(value: &serde_json::Value) -> Option<Vec<Network>> {
    let list = value.as_array()?;
    if list.is_empty() || list.len() > MAX_NETWORKS {
        return None;
    }
    list.iter()
        .map(|item| item.as_str()?.parse().ok())
        .collect()
}

/// Whether this server knows the server-scoped `key` and accepts `value`.
/// Clients keep such keys without parsing them; the server enforces them.
#[must_use]
pub fn parse_server(key: &str, value: &serde_json::Value) -> bool {
    match key {
        "allowed_networks" => networks(value).is_some(),
        "attestation_required" => Level::parse(value).is_some(),
        "attestation_boot_keys" => parse_boot_keys(value).is_some(),
        "attestation_max_age_seconds" => max_age(value).is_some(),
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

/// The longest a person's device may stay before it is listed for
/// replacement, in milliseconds.
///
/// It is the shorter of the organization's and the operator's
/// `attestation_max_age_seconds`.
#[must_use]
pub fn attestation_max_age(config: &Config, log: &OrgLog) -> Option<u64> {
    [
        organization_value(log, "attestation_max_age_seconds"),
        config.policy.get("attestation_max_age_seconds"),
    ]
    .into_iter()
    .flatten()
    .filter_map(max_age)
    .min()
    .map(|seconds| seconds * 1000)
}

/// Whether this server accepts `key` set to `value` with `scope`.
fn known(key: &str, scope: Scope, value: &serde_json::Value) -> bool {
    match scope {
        Scope::Server => parse_server(key, value),
        Scope::Client => policy::parse(key, scope, value).is_some(),
    }
}

/// The scope a key of the operator's `[policy]` table takes.
#[must_use]
pub fn operator_scope(key: &str) -> Scope {
    if matches!(
        key,
        "allowed_networks"
            | "attestation_required"
            | "attestation_boot_keys"
            | "attestation_max_age_seconds"
    ) {
        Scope::Server
    } else {
        Scope::Client
    }
}

/// The value of the server-scoped `key` the organization `log` holds.
fn organization_value<'a>(log: &'a OrgLog, key: &str) -> Option<&'a serde_json::Value> {
    log.state()
        .policy
        .get(key)
        .filter(|held| held.scope == Scope::Server)
        .map(|held| &held.value)
}

/// The attestation a person's device needs in the organization `log`
/// describes, under the organization's and the operator's layers.
#[must_use]
pub fn attestation_policy(config: &Config, log: &OrgLog) -> Requirement {
    Requirement::from_layers(
        [
            organization_value(log, "attestation_required"),
            config.policy.get("attestation_required"),
        ]
        .into_iter()
        .flatten(),
        [
            organization_value(log, "attestation_boot_keys"),
            config.policy.get("attestation_boot_keys"),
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
    anchors: &pasejo_protocol::attestation::Anchors,
    device: &pasejo_protocol::device::DeviceRecord,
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

/// Refuses a `device.add` whose device lacks the attestation the
/// organization `log` describes asks for.
///
/// # Errors
///
/// Fails like [`require_attestation`].
pub fn admit_attestation(state: &AppState, log: &OrgLog, entry: &Entry) -> ApiResult<()> {
    if let Body::DeviceAdd { device } = &entry.body {
        require_attestation(
            &attestation_policy(&state.config, log),
            &state.attestation,
            device,
            state.now() / 1000,
        )?;
    }
    Ok(())
}

/// Every layer's `allowed_networks` in force for the organization `log`
/// describes: the organization's and the operator's. An address must lie
/// in a range of each.
fn network_layers(config: &Config, log: &OrgLog) -> Vec<Vec<Network>> {
    let organization = log
        .state()
        .policy
        .get("allowed_networks")
        .filter(|held| held.scope == Scope::Server)
        .and_then(|held| networks(&held.value));
    let operator = config.policy.get("allowed_networks").and_then(networks);
    organization.into_iter().chain(operator).collect()
}

/// Refuses a request from `address` that the organization's or the
/// operator's `allowed_networks` leaves out.
///
/// # Errors
///
/// Fails with `policy`, naming `allowed_networks`.
pub fn require_network(config: &Config, log: &OrgLog, address: std::net::IpAddr) -> ApiResult<()> {
    if network_layers(config, log)
        .iter()
        .all(|ranges| ranges.iter().any(|range| range.contains(address)))
    {
        Ok(())
    } else {
        Err(ApiError::policy(
            "allowed_networks",
            format!("the organization does not allow requests from {address}"),
        ))
    }
}

/// Refuses a sign-in of `user` from `address` that every organization of
/// `user` leaves out.
///
/// A person in no
/// organization, or in one that admits the address, signs in, and each
/// request is then checked against its own organization.
///
/// # Errors
///
/// Fails with `policy`, naming `allowed_networks`, and when the database
/// does.
pub async fn require_sign_in_network(
    state: &AppState,
    user: pasejo_protocol::Id,
    address: std::net::IpAddr,
) -> ApiResult<()> {
    let rows = sqlx::query("SELECT id FROM orgs")
        .fetch_all(state.db.pool())
        .await?;
    let mut member_of_any = false;
    for row in rows {
        let org = crate::db::id(&row, "id")?;
        let log = state.logs.get(&state.db, org).await?;
        if !log.state().members.contains_key(&user) {
            continue;
        }
        member_of_any = true;
        if require_network(&state.config, &log, address).is_ok() {
            return Ok(());
        }
    }
    if member_of_any {
        Err(ApiError::policy(
            "allowed_networks",
            format!("no organization of this user allows sign-ins from {address}"),
        ))
    } else {
        Ok(())
    }
}

/// Refuses an `org.policy` entry whose `allowed_networks` leaves out
/// `address`, the address appending or proposing it, so an admin cannot
/// lock themselves out by mistake.
///
/// # Errors
///
/// Fails with `policy`, naming `allowed_networks`.
pub fn admit_network(entry: &Entry, address: std::net::IpAddr) -> ApiResult<()> {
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

/// The operator layer as the server information publishes it.
#[must_use]
pub fn operator_settings(config: &Config) -> BTreeMap<String, PolicySetting> {
    config
        .policy
        .iter()
        .map(|(key, value)| {
            (
                key.clone(),
                PolicySetting {
                    scope: operator_scope(key),
                    value: value.clone(),
                },
            )
        })
        .collect()
}

/// The operator layer of `config`.
#[must_use]
pub fn operator(config: &Config) -> Policy {
    Policy::operator(&operator_settings(config))
}

/// The policy the server enforces in the organization `log` describes: its
/// own merged with the operator layer.
#[must_use]
pub fn effective(state: &AppState, log: &OrgLog) -> Policy {
    Policy::merge(&[Policy::from_log(log), operator(&state.config)])
}

/// Refuses a client whose `User-Agent` declares a release below the
/// effective `min_client_version`.
///
/// Requests without a pasejo `User-Agent`, such as the console's, are not
/// checked: the console is served by the server and is never older than it.
///
/// # Errors
///
/// Fails with `policy`, naming `min_client_version`.
pub fn require_version(effective: &Policy, user_agent: Option<&str>) -> ApiResult<()> {
    if let (Some(minimum), Some(declared)) = (
        effective.min_client_version,
        user_agent.and_then(policy::declared_version),
    ) && declared < minimum
    {
        return Err(ApiError::policy(
            "min_client_version",
            format!("this organization requires pasejo {minimum} or later"),
        ));
    }
    Ok(())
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
/// Fails with `rejected` for an unknown key or value and with `policy`
/// naming the policy otherwise.
pub fn admit(entry: &Entry, log: &OrgLog, operator: &Policy) -> ApiResult<()> {
    let org = Policy::from_log(log);
    match &entry.body {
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
            let short_devices: std::collections::BTreeSet<_> = effective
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

/// Refuses a `device.add` declaring a machine's protection for a person's
/// device: only machine users' devices are exempt from `key_protection`.
///
/// # Errors
///
/// Fails with `policy`, naming `key_protection`.
pub async fn admit_machine(state: &AppState, entry: &Entry) -> ApiResult<()> {
    if let Body::DeviceAdd { device } = &entry.body
        && device.protection == Some(policy::Protection::Machine)
        && !crate::users::is_machine(state, device.user).await?
    {
        return Err(ApiError::policy(
            "key_protection",
            "only devices of machine users declare a machine's protection",
        ));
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
    use pasejo_protocol::log::PolicySetting;
    use pasejo_protocol::policy::Scope;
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
            describe(&Body::StoreDelete {
                store: pasejo_protocol::Id([1; 16])
            }),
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
            org: pasejo_protocol::Id::random(),
            seq: 1,
            prev: None,
            time: 0,
            author: pasejo_protocol::Id::random(),
            body: patch(&[("allowed_networks", Scope::Server, ranges)], &[]),
        };
        let address = "10.1.2.3".parse().unwrap();
        assert!(admit_network(&entry(json!(["10.0.0.0/8"])), address).is_ok());
        let refused = admit_network(&entry(json!(["192.0.2.0/24"])), address).unwrap_err();
        assert_eq!(refused.policy.as_deref(), Some("allowed_networks"));
    }
}
