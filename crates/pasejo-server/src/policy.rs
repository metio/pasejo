// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! What the server checks about policies beyond replay.
//!
//! The rules every backend shares live in `pasejo_server_core::admission`
//! and `pasejo_server_core::policy`; this module applies them to the
//! configuration and state of the self-hosted server.

use std::collections::BTreeMap;

use pasejo_protocol::attestation::requirement::Requirement;
use pasejo_protocol::log::{Entry, OrgLog, PolicySetting};
use pasejo_protocol::policy::{Policy, Scope};
pub use pasejo_server_core::admission::{
    admit, admit_genesis, admit_network, describe, parse_server, require_attestation,
};
pub use pasejo_server_core::policy::networks;
use pasejo_server_core::storage::Directory;

use crate::config::Config;
use crate::error::ApiResult;
use crate::state::AppState;

/// The longest a person's device may stay before it is listed for
/// replacement, in milliseconds.
#[must_use]
pub fn attestation_max_age(config: &Config, log: &OrgLog) -> Option<u64> {
    pasejo_server_core::admission::attestation_max_age(&config.policy, log)
}

/// The scope a key of the operator's `[policy]` table takes.
#[must_use]
pub fn operator_scope(key: &str) -> Scope {
    pasejo_server_core::policy::operator_scope(key)
}

/// The attestation a person's device needs in the organization `log`
/// describes, under the organization's and the operator's layers.
#[must_use]
pub fn attestation_policy(config: &Config, log: &OrgLog) -> Requirement {
    pasejo_server_core::admission::attestation_policy(&config.policy, log)
}

/// Refuses a `device.add` or `device.keys` that leaves the device without
/// the attestation the organization `log` describes asks for.
///
/// # Errors
///
/// Fails like [`require_attestation`].
pub fn admit_attestation(state: &AppState, log: &OrgLog, entry: &Entry) -> ApiResult<()> {
    pasejo_server_core::admission::admit_attestation(
        &state.config.policy,
        &state.attestation,
        log,
        entry,
        state.now() / 1000,
    )
}

/// Refuses a request from `address` that the organization's or the
/// operator's `allowed_networks` leaves out.
///
/// # Errors
///
/// Fails with `policy`, naming `allowed_networks`.
pub fn require_network(config: &Config, log: &OrgLog, address: std::net::IpAddr) -> ApiResult<()> {
    pasejo_server_core::policy::require_network(&config.policy, log, address)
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
    let mut admitted = Vec::new();
    for org in state.db.orgs().await? {
        let log = state.logs.get(&state.db, org.id).await?;
        if log.state().members.contains_key(&user) {
            admitted.push(require_network(&state.config, &log, address).is_ok());
        }
    }
    pasejo_server_core::policy::require_sign_in_network(admitted, address)
}

/// The operator layer as the server information publishes it.
#[must_use]
pub fn operator_settings(config: &Config) -> BTreeMap<String, PolicySetting> {
    pasejo_server_core::policy::operator_settings(&config.policy)
}

/// The operator layer of `config`.
#[must_use]
pub fn operator(config: &Config) -> Policy {
    pasejo_server_core::policy::operator(&config.policy)
}

/// The policy the server enforces in the organization `log` describes: its
/// own merged with the operator layer.
#[must_use]
pub fn effective(state: &AppState, log: &OrgLog) -> Policy {
    pasejo_server_core::policy::effective(&state.config.policy, log)
}

pub use pasejo_server_core::policy::require_version;

/// Refuses a `device.add` declaring a machine's protection for a person's
/// device: only machine users' devices are exempt from `key_protection`.
///
/// # Errors
///
/// Fails with `policy`, naming `key_protection`.
pub async fn admit_machine(state: &AppState, entry: &Entry) -> ApiResult<()> {
    pasejo_server_core::admission::admit_machine(&state.db, entry).await
}
