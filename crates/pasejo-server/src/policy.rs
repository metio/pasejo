// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! What the server checks about policies beyond replay.

use std::collections::BTreeMap;

use pasejo_protocol::api::ErrorCode;
use pasejo_protocol::log::{Approval, Body, Entry, OrgLog, PolicySetting, Settings};
use pasejo_protocol::policy::{self, ApprovalPolicy, Policy, Scope, Source};

use crate::config::Config;
use crate::error::{ApiError, ApiResult};
use crate::state::AppState;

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
                    scope: Scope::Client,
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
                .find(|(key, setting)| policy::parse(key, setting.scope, &setting.value).is_none())
                .map(|(key, _)| key)
            {
                return Err(ApiError::new(
                    ErrorCode::Rejected,
                    format!("the policy {key} is unknown to this server, or its value is invalid"),
                ));
            }
            for (key, setting) in set {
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
}
