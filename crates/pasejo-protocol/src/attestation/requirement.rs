// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! What `attestation_required` and `attestation_boot_keys` ask of a
//! person's device, checked the same way by the server and by approvers.

use std::collections::BTreeSet;

use serde_json::Value;

use super::{
    Anchors, AttestationError, Attested, BootState, KeyAlgorithm, SecurityLevel, Verified, hex,
};
use crate::device::{DeviceKind, DeviceRecord, agreement_key, yubikey_agreement_key};
use crate::log::OrgState;
use crate::policy::{Protection, Scope};

/// The most verified boot keys one `attestation_boot_keys` value may list.
pub const MAX_BOOT_KEYS: usize = 32;

/// What `attestation_required` asks of a person's device.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub enum Level {
    #[default]
    None,
    /// Both device keys were generated in secure hardware; for a CLI with
    /// an age-plugin-yubikey identity, whose signing key lives in a file,
    /// the agreement key that opens store keys.
    Hardware,
    /// `Hardware`, on a phone whose locked bootloader verified the operating
    /// system with the manufacturer's key or with a key the organization
    /// accepts.
    VerifiedBoot,
}

impl Level {
    /// The level an `attestation_required` value names.
    #[must_use]
    pub fn parse(value: &Value) -> Option<Self> {
        match value.as_str()? {
            "none" => Some(Self::None),
            "hardware" => Some(Self::Hardware),
            "verified_boot" => Some(Self::VerifiedBoot),
            _ => None,
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Hardware => "hardware",
            Self::VerifiedBoot => "verified_boot",
        }
    }
}

/// The verified boot keys of an `attestation_boot_keys` value: 1 to 32
/// SHA-256 digests in lowercase hexadecimal, as Android reports them for a
/// self-signed boot.
#[must_use]
pub fn parse_boot_keys(value: &Value) -> Option<Vec<String>> {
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

/// The attestation a person's device needs: the strictest level of every
/// layer and the self-signed boot keys any layer accepts. Without listed
/// keys only the manufacturer's verified boot counts.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Requirement {
    pub level: Level,
    pub boot_keys: BTreeSet<String>,
}

impl Requirement {
    /// The requirement of the given layers' values. Values that do not
    /// parse count for nothing.
    #[must_use]
    pub fn from_layers<'a>(
        levels: impl IntoIterator<Item = &'a Value>,
        boot_keys: impl IntoIterator<Item = &'a Value>,
    ) -> Self {
        Self {
            level: levels
                .into_iter()
                .filter_map(Level::parse)
                .max()
                .unwrap_or_default(),
            boot_keys: boot_keys
                .into_iter()
                .filter_map(parse_boot_keys)
                .flatten()
                .collect(),
        }
    }

    /// The organization's own layer, as its membership log holds it.
    #[must_use]
    pub fn of_organization(state: &OrgState) -> Self {
        let value = |key: &str| {
            state
                .policy
                .get(key)
                .filter(|held| held.scope == Scope::Server)
                .map(|held| &held.value)
        };
        Self::from_layers(
            value("attestation_required"),
            value("attestation_boot_keys"),
        )
    }
}

/// Why a device falls short of a [`Requirement`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Shortfall {
    #[error("the device carries no attestation of its keys")]
    Missing,
    #[error("the device's attestation does not verify: {0}")]
    Invalid(AttestationError),
    #[error("the device's attestation names keys other than the device's")]
    ForeignKeys,
    #[error("the device's attestation does not place its keys in secure hardware")]
    Software,
    #[error("the device did not boot an operating system the organization accepts")]
    Boot,
}

fn booted(requirement: &Requirement, attested: &Attested) -> bool {
    attested.root_of_trust.as_ref().is_some_and(|root| {
        root.locked
            && match root.state {
                BootState::Verified => true,
                BootState::SelfSigned => requirement.boot_keys.contains(&hex(&root.boot_key)),
                BootState::Unverified | BootState::Failed => false,
            }
    })
}

/// Whether `attested` is the key of the agreement `recipient`: an X25519
/// age or HPKE key, or the P-256 key of an age-plugin-yubikey recipient.
#[must_use]
pub fn attests_recipient(attested: &Attested, kind: DeviceKind, recipient: &str) -> bool {
    match attested.algorithm {
        KeyAlgorithm::X25519 => {
            agreement_key(kind, recipient).is_some_and(|key| attested.key == key)
        }
        KeyAlgorithm::P256 => yubikey_agreement_key(kind, recipient).is_some_and(|key| {
            p256::PublicKey::from_sec1_bytes(&attested.key).is_ok_and(|point| point == key)
        }),
        KeyAlgorithm::Ed25519 | KeyAlgorithm::P384 | KeyAlgorithm::Other => false,
    }
}

/// Checks `device` against `requirement` at `now` (seconds since the Unix
/// epoch). Machine users' devices are exempt, as they are from
/// `key_protection`.
///
/// # Errors
///
/// Fails with the first [`Shortfall`] found.
pub fn check(
    requirement: &Requirement,
    anchors: &Anchors,
    device: &DeviceRecord,
    now: u64,
) -> Result<(), Shortfall> {
    if requirement.level == Level::None || device.protection == Some(Protection::Machine) {
        return Ok(());
    }
    let evidence = device.attestation.as_ref().ok_or(Shortfall::Missing)?;
    let Verified { signing, agreement } =
        super::verify(evidence, anchors, now).map_err(Shortfall::Invalid)?;
    let agreement_matches = attests_recipient(&agreement, device.kind, &device.recipient);
    let signing_matches = signing.as_ref().is_none_or(|signing| {
        signing.algorithm == KeyAlgorithm::P384
            && Some(signing.key.as_slice()) == device.signing_key.ecdsa_half()
    });
    if !agreement_matches || !signing_matches {
        return Err(Shortfall::ForeignKeys);
    }
    let attested = || signing.iter().chain(std::iter::once(&agreement));
    if attested().any(|key| key.security < SecurityLevel::TrustedEnvironment) {
        return Err(Shortfall::Software);
    }
    // A YubiKey has no boot to report, so only a phone meets `verified_boot`.
    if requirement.level == Level::VerifiedBoot
        && !(signing.is_some() && attested().all(|key| booted(requirement, key)))
    {
        return Err(Shortfall::Boot);
    }
    Ok(())
}
