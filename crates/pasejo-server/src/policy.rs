// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! What the server checks about policies beyond replay.

use std::collections::BTreeMap;

use pasejo_protocol::api::ErrorCode;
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

/// The most verified boot keys one `attestation_boot_keys` value may list.
const MAX_BOOT_KEYS: usize = 32;

/// What `attestation_required` asks of a person's device.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub enum AttestationLevel {
    #[default]
    None,
    /// Both device keys were generated in secure hardware.
    Hardware,
    /// `Hardware`, on a phone whose locked bootloader verified the operating
    /// system with the manufacturer's key or with a key the organization
    /// accepts.
    VerifiedBoot,
}

impl AttestationLevel {
    const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Hardware => "hardware",
            Self::VerifiedBoot => "verified_boot",
        }
    }
}

fn attestation_level(value: &serde_json::Value) -> Option<AttestationLevel> {
    match value.as_str()? {
        "none" => Some(AttestationLevel::None),
        "hardware" => Some(AttestationLevel::Hardware),
        "verified_boot" => Some(AttestationLevel::VerifiedBoot),
        _ => None,
    }
}

/// The verified boot keys of an `attestation_boot_keys` value: 1 to 32
/// SHA-256 digests in lowercase hexadecimal, as Android reports them for a
/// self-signed boot.
fn boot_keys(value: &serde_json::Value) -> Option<Vec<String>> {
    let list = value.as_array()?;
    if list.is_empty() || list.len() > MAX_BOOT_KEYS {
        return None;
    }
    list.iter()
        .map(|item| {
            let key = item.as_str()?;
            (key.len() == 64
                && key
                    .bytes()
                    .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f')))
            .then(|| key.to_owned())
        })
        .collect()
}

/// Whether this server knows the server-scoped `key` and accepts `value`.
/// Clients keep such keys without parsing them; the server enforces them.
#[must_use]
pub fn parse_server(key: &str, value: &serde_json::Value) -> bool {
    match key {
        "allowed_networks" => networks(value).is_some(),
        "attestation_required" => attestation_level(value).is_some(),
        "attestation_boot_keys" => boot_keys(value).is_some(),
        _ => false,
    }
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
        "allowed_networks" | "attestation_required" | "attestation_boot_keys"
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

/// The attestation a person's device needs in an organization.
///
/// The level is the stricter of the organization's and the operator's, and
/// the boot keys are the self-signed ones either accepts. Without listed
/// keys only the manufacturer's verified boot counts.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AttestationPolicy {
    pub level: AttestationLevel,
    pub boot_keys: std::collections::BTreeSet<String>,
}

#[must_use]
pub fn attestation_policy(config: &Config, log: &OrgLog) -> AttestationPolicy {
    let layers = [
        organization_value(log, "attestation_required"),
        config.policy.get("attestation_required"),
    ];
    let keys = [
        organization_value(log, "attestation_boot_keys"),
        config.policy.get("attestation_boot_keys"),
    ];
    AttestationPolicy {
        level: layers
            .into_iter()
            .flatten()
            .filter_map(attestation_level)
            .max()
            .unwrap_or_default(),
        boot_keys: keys
            .into_iter()
            .flatten()
            .filter_map(boot_keys)
            .flatten()
            .collect(),
    }
}

fn unattested(message: impl Into<String>) -> ApiError {
    ApiError::policy("attestation_required", message)
}

/// Refuses `device` when `policy` asks for an attestation its record does
/// not carry, at `now` (seconds since the Unix epoch). Machine users'
/// devices are exempt, as they are from `key_protection`.
///
/// # Errors
///
/// Fails with `policy`, naming `attestation_required`.
pub fn require_attestation(
    policy: &AttestationPolicy,
    anchors: &pasejo_protocol::attestation::Anchors,
    device: &pasejo_protocol::device::DeviceRecord,
    now: u64,
) -> ApiResult<()> {
    use pasejo_protocol::attestation::{self, BootState, KeyAlgorithm, SecurityLevel};
    if policy.level == AttestationLevel::None
        || device.protection == Some(policy::Protection::Machine)
    {
        return Ok(());
    }
    let required = policy.level.as_str();
    let Some(evidence) = &device.attestation else {
        return Err(unattested(format!(
            "the organization requires a {required} attestation of the device's keys"
        )));
    };
    let (signing, agreement) = attestation::verify(evidence, anchors, now).map_err(|error| {
        unattested(format!("the device's attestation does not verify: {error}"))
    })?;
    let agreement_key = pasejo_protocol::device::agreement_key(device.kind, &device.recipient);
    if signing.algorithm != KeyAlgorithm::Ed25519
        || signing.key != device.signing_key.0
        || agreement.algorithm != KeyAlgorithm::X25519
        || agreement_key.is_none_or(|key| agreement.key != key)
    {
        return Err(unattested(
            "the device's attestation names keys other than the device's",
        ));
    }
    if signing.security < SecurityLevel::TrustedEnvironment
        || agreement.security < SecurityLevel::TrustedEnvironment
    {
        return Err(unattested(
            "the device's attestation does not place its keys in secure hardware",
        ));
    }
    if policy.level == AttestationLevel::VerifiedBoot {
        let booted = |attested: &attestation::Attested| {
            attested.root_of_trust.as_ref().is_some_and(|root| {
                root.locked
                    && match root.state {
                        BootState::Verified => true,
                        BootState::SelfSigned => {
                            policy.boot_keys.contains(&attestation::hex(&root.boot_key))
                        }
                        BootState::Unverified | BootState::Failed => false,
                    }
            })
        };
        if !booted(&signing) || !booted(&agreement) {
            return Err(unattested(
                "the device did not boot an operating system the organization accepts",
            ));
        }
    }
    Ok(())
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
