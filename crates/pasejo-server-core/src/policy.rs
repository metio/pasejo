// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The policy rules every request passes: the operator's layer, the
//! networks requests may come from and the oldest client admitted.

use std::collections::BTreeMap;
use std::net::IpAddr;

use pasejo_protocol::log::{OrgLog, PolicySetting};
use pasejo_protocol::policy::{self, Policy, Scope};

use crate::error::{ApiError, ApiResult};
use crate::net::Network;

/// The operator's policy table, as the self-hosted server's `[policy]`
/// section holds it: keys mapped to their values.
pub type OperatorTable = BTreeMap<String, serde_json::Value>;

/// The most address ranges one `allowed_networks` value may list.
const MAX_NETWORKS: usize = 64;

/// The address ranges of an `allowed_networks` value: a list of 1 to 64
/// CIDR ranges.
#[must_use]
pub fn networks(value: &serde_json::Value) -> Option<Vec<Network>> {
    let list = value.as_array()?;
    if list.is_empty() || list.len() > MAX_NETWORKS {
        return None;
    }
    list.iter()
        .map(|item| item.as_str()?.parse().ok())
        .collect()
}

/// The scope a key of the operator's table takes.
#[must_use]
pub fn operator_scope(key: &str) -> Scope {
    if matches!(
        key,
        "allowed_networks"
            | "attestation_required"
            | "attestation_boot_keys"
            | "attestation_max_age_seconds"
            | "machine_sign_in"
    ) {
        Scope::Server
    } else {
        Scope::Client
    }
}

/// The operator layer as the server information publishes it.
#[must_use]
pub fn operator_settings(table: &OperatorTable) -> BTreeMap<String, PolicySetting> {
    table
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

/// The operator layer of `table`.
#[must_use]
pub fn operator(table: &OperatorTable) -> Policy {
    Policy::operator(&operator_settings(table))
}

/// The policy enforced in the organization `log` describes: its own merged
/// with the operator layer.
#[must_use]
pub fn effective(table: &OperatorTable, log: &OrgLog) -> Policy {
    Policy::merge(&[Policy::from_log(log), operator(table)])
}

/// Every layer's `allowed_networks` in force for the organization `log`
/// describes: the organization's and the operator's. An address must lie
/// in a range of each.
fn network_layers(table: &OperatorTable, log: &OrgLog) -> Vec<Vec<Network>> {
    let organization = log
        .state()
        .policy
        .get("allowed_networks")
        .filter(|held| held.scope == Scope::Server)
        .and_then(|held| networks(&held.value));
    let operator = table.get("allowed_networks").and_then(networks);
    organization.into_iter().chain(operator).collect()
}

/// Refuses a request from `address` that the organization's or the
/// operator's `allowed_networks` leaves out.
///
/// # Errors
///
/// Fails with `policy`, naming `allowed_networks`.
pub fn require_network(table: &OperatorTable, log: &OrgLog, address: IpAddr) -> ApiResult<()> {
    if network_layers(table, log)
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

/// Admits a sign-in from `address` unless every organization of the person
/// refuses it.
///
/// `admitted` holds, per organization the person is a member of, whether
/// [`require_network`] admits the address; a person in no organization is
/// admitted. Each later request is checked against its own organization.
///
/// # Errors
///
/// Fails with `policy`, naming `allowed_networks`.
pub fn require_sign_in_network(
    admitted: impl IntoIterator<Item = bool>,
    address: IpAddr,
) -> ApiResult<()> {
    let mut member_of_any = false;
    for admits in admitted {
        if admits {
            return Ok(());
        }
        member_of_any = true;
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

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn server_keys_are_server_scoped() {
        assert_eq!(operator_scope("allowed_networks"), Scope::Server);
        assert_eq!(operator_scope("min_client_version"), Scope::Client);
    }

    #[test]
    fn network_lists_hold_one_to_sixty_four_ranges() {
        assert_eq!(
            networks(&json!(["10.0.0.0/8"])).map(|list| list.len()),
            Some(1)
        );
        assert!(networks(&json!([])).is_none());
        assert!(networks(&json!(["nonsense"])).is_none());
        assert!(networks(&json!(vec!["10.0.0.0/8"; 65])).is_none());
    }

    #[test]
    fn sign_ins_pass_when_any_organization_admits_the_address() {
        let address = "192.0.2.1".parse().unwrap();
        assert!(require_sign_in_network([], address).is_ok());
        assert!(require_sign_in_network([false, true], address).is_ok());
        let error = require_sign_in_network([false, false], address).unwrap_err();
        assert_eq!(error.code, pasejo_protocol::api::ErrorCode::Policy);
    }
}
