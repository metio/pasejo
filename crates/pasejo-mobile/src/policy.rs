// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! Organization policies on this device: the device layer the app passes
//! from its managed configuration, the effective policy the core enforces,
//! and the denials the app words.

use std::collections::BTreeMap;

use pasejo_protocol::policy::{
    CalVer, Denial, DenialReason, Policy, Protection, Scope, Source, parse_layer,
};
use serde_json::Value;

/// Where the device keys live, as the device declares when it enrolls.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum DeviceTier {
    /// The keys never leave the phone's secure hardware.
    Hardware,
    /// The keys are sealed under keys of the phone's secure hardware.
    Sealed,
}

impl DeviceTier {
    #[must_use]
    pub const fn protection(self) -> Protection {
        match self {
            Self::Hardware => Protection::Hardware,
            Self::Sealed => Protection::Sealed,
        }
    }
}

/// A value of the device layer, as managed configuration types it.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum PolicyValue {
    Flag { value: bool },
    Number { value: i64 },
    Text { value: String },
}

/// One key of the device layer, named as the organization's policies name
/// it.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PolicyEntry {
    pub key: String,
    pub value: PolicyValue,
}

/// Which layer set the value that refused an action.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum PolicySource {
    /// The organization's membership log.
    Organization,
    /// This phone's managed configuration.
    Device,
    /// The server's operator.
    Operator,
}

/// Why a policy refused an action.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum PolicyReason {
    /// The policy forbids the action.
    Forbidden,
    /// The action asks for more than `max` allows.
    Limit { max: u32 },
    /// This release does not know the policy or its value.
    Unsupported,
    /// This release is older than `minimum`.
    Outdated { minimum: String },
    /// The device's key protection falls short of `required`.
    Protection { required: String },
    /// The approval needs a compared fingerprint.
    NotCompared,
    /// The server refused the request under the policy.
    Server,
}

/// A refusal under a policy: the policy's key, why, and who set it.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PolicyDenial {
    pub key: String,
    pub reason: PolicyReason,
    pub source: Option<PolicySource>,
}

/// The policy in force on this device. The flags mirror the policy keys of
/// the same names, so they stay separate fields.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PolicyView {
    /// The longest the stores stay unlocked, in seconds.
    pub unlock_max_seconds: Option<u32>,
    pub clipboard_allowed: bool,
    /// The longest a copied value stays on the clipboard, in seconds.
    pub clipboard_clear_seconds: Option<u32>,
    pub export_allowed: bool,
    pub file_stores_allowed: bool,
    pub offline_reads: bool,
    /// `any`, `verified` or `hardware`.
    pub key_protection: String,
    pub min_client_version: Option<String>,
    /// Whether this release is older than `min_client_version`.
    pub outdated: bool,
    /// Policies this release does not know; while any is set, no value is
    /// released.
    pub unsupported: Vec<String>,
}

/// This release's version. A build that skipped `dev/set-version.sh`
/// reports `1.0.0`, older than every release.
pub fn version() -> CalVer {
    CalVer::parse(pasejo_protocol::api::VERSION).unwrap_or(CalVer(0, 0, 0))
}

/// The device layer of `entries`. Keys this release does not know and
/// values of the wrong type are left out, which leaves the organization's
/// value in force.
pub fn device_layer(entries: &[PolicyEntry]) -> Policy {
    let known: BTreeMap<String, (Scope, Value)> = entries
        .iter()
        .filter_map(|entry| {
            let value = match &entry.value {
                PolicyValue::Flag { value } => Value::Bool(*value),
                PolicyValue::Number { value } => Value::from(*value),
                PolicyValue::Text { value } => Value::String(value.clone()),
            };
            parse_layer(&entry.key, Scope::Client, &value)
                .map(|_| (entry.key.clone(), (Scope::Client, value)))
        })
        .collect();
    Policy::from_entries(&known, Source::Device)
}

pub fn denial(denial: Denial) -> PolicyDenial {
    PolicyDenial {
        key: denial.key,
        reason: match denial.reason {
            DenialReason::Forbidden => PolicyReason::Forbidden,
            DenialReason::Limit(max) => PolicyReason::Limit { max },
            DenialReason::Unsupported => PolicyReason::Unsupported,
            DenialReason::Outdated(minimum) => PolicyReason::Outdated {
                minimum: minimum.to_string(),
            },
            DenialReason::Protection(required) => PolicyReason::Protection {
                required: required.as_str().to_owned(),
            },
            DenialReason::NotCompared => PolicyReason::NotCompared,
        },
        source: denial.source.map(|source| match source {
            Source::Organization { .. } => PolicySource::Organization,
            Source::Device => PolicySource::Device,
            Source::Operator => PolicySource::Operator,
        }),
    }
}

pub fn view(policy: &Policy) -> PolicyView {
    PolicyView {
        unlock_max_seconds: policy.unlock_max_seconds,
        clipboard_allowed: policy.clipboard_allowed,
        clipboard_clear_seconds: policy.clipboard_clear_seconds,
        export_allowed: policy.export_allowed,
        file_stores_allowed: policy.file_stores_allowed,
        offline_reads: policy.offline_reads,
        key_protection: policy.key_protection.as_str().to_owned(),
        min_client_version: policy.min_client_version.map(|version| version.to_string()),
        outdated: policy
            .min_client_version
            .is_some_and(|minimum| version() < minimum),
        unsupported: policy.unsupported.iter().cloned().collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(key: &str, value: PolicyValue) -> PolicyEntry {
        PolicyEntry {
            key: key.to_owned(),
            value,
        }
    }

    #[test]
    fn the_device_layer_keeps_known_keys_of_the_right_type_only() {
        let layer = device_layer(&[
            entry("clipboard_allowed", PolicyValue::Flag { value: false }),
            entry("unlock_max_seconds", PolicyValue::Number { value: 60 }),
            entry("offline_reads", PolicyValue::Text { value: "no".into() }),
            entry("export_allowed", PolicyValue::Number { value: 0 }),
            entry("no_such_policy", PolicyValue::Flag { value: true }),
            entry("unlock_max_seconds", PolicyValue::Number { value: 1 }),
        ]);
        assert!(!layer.clipboard_allowed);
        assert_eq!(layer.unlock_max_seconds, Some(60));
        assert!(layer.offline_reads);
        assert!(layer.export_allowed);
        assert!(layer.unsupported.is_empty());
        assert_eq!(
            layer.sources.get("clipboard_allowed"),
            Some(&Source::Device)
        );
    }

    #[test]
    fn a_source_build_is_older_than_every_release() {
        let policy = Policy {
            min_client_version: CalVer::release("9999.1.1"),
            ..Policy::default()
        };
        assert!(view(&policy).outdated);
        assert!(!view(&Policy::default()).outdated);
    }
}
