// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! What a device's attestation proves about the device's own keys, whatever
//! an organization requires.
//!
//! [`Evidence`] is what a [`Requirement`] judges, and [`Report`] is how an
//! approver reads it, so what is shown and what is refused rest on one
//! evaluation.

use std::collections::BTreeSet;

use serde::Serialize;

use super::requirement::{Requirement, attests_recipient, xwing_challenge};
use super::{
    Anchors, AttestationError, BootState, KeyAlgorithm, RootOfTrust, SecurityLevel, Verified, hex,
};
use crate::device::{DeviceRecord, xwing_halves};
use crate::policy::Protection;

/// What a device's attestation proves about the device's own keys.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Evidence {
    /// The device carries no attestation.
    Absent,
    Invalid(AttestationError),
    /// The chains verify and attest keys other than the device's.
    ForeignKeys,
    /// The chains attest the device's keys and do not bind the ML-KEM half
    /// of its X-Wing key.
    Unbound,
    Attested(Proof),
}

/// What verified chains over a device's own keys say.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Proof {
    /// The weaker level of the attested keys.
    pub security: SecurityLevel,
    pub boot: Boot,
}

/// The boot the attested keys report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Boot {
    /// The platform has no boot to report: a YubiKey.
    Unreported,
    /// The root of trust in the chain of each key of a phone. The chains can
    /// differ, since nothing ties them to one phone.
    Phone {
        signing: Option<RootOfTrust>,
        agreement: Option<RootOfTrust>,
    },
}

impl Evidence {
    /// Evaluates the attestation of `device` at `now` (seconds since the
    /// Unix epoch).
    #[must_use]
    pub fn of(device: &DeviceRecord, anchors: &Anchors, now: u64) -> Self {
        let Some(attestation) = &device.attestation else {
            return Self::Absent;
        };
        let Verified { signing, agreement } = match super::verify(attestation, anchors, now) {
            Ok(verified) => verified,
            Err(error) => return Self::Invalid(error),
        };
        let agreement_matches = attests_recipient(&agreement, device.kind, &device.recipient);
        let signing_matches = signing.as_ref().is_none_or(|signing| {
            signing.algorithm == KeyAlgorithm::P384
                && Some(signing.key.as_slice()) == device.signing_key.ecdsa_half()
        });
        if !agreement_matches || !signing_matches {
            return Self::ForeignKeys;
        }
        if let Some((pk_m, _)) = xwing_halves(device.kind, &device.recipient)
            && agreement.challenge != xwing_challenge(&pk_m)
        {
            return Self::Unbound;
        }
        Self::Attested(match signing {
            Some(signing) => Proof {
                security: signing.security.min(agreement.security),
                boot: Boot::Phone {
                    signing: signing.root_of_trust,
                    agreement: agreement.root_of_trust,
                },
            },
            None => Proof {
                security: agreement.security,
                boot: Boot::Unreported,
            },
        })
    }
}

/// How a reported boot stands with an organization, the worst first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum BootStanding {
    /// The bootloader is unlocked, or nothing verified the operating system.
    Untrusted,
    /// The chain names no root of trust.
    Unreported,
    /// A locked bootloader verified the system with a key the organization
    /// does not list.
    Unlisted,
    /// A locked bootloader verified the system with a key the organization
    /// lists.
    Listed,
    /// A locked bootloader verified the system with the manufacturer's key.
    Manufacturer,
}

impl BootStanding {
    /// The standing of `root` with an organization that lists `boot_keys`.
    /// The list matters for a locked, self-signed boot alone.
    #[must_use]
    pub fn of(root: Option<&RootOfTrust>, boot_keys: &BTreeSet<String>) -> Self {
        match root {
            None => Self::Unreported,
            Some(root) if !root.locked => Self::Untrusted,
            Some(root) => match root.state {
                BootState::Verified => Self::Manufacturer,
                BootState::SelfSigned if boot_keys.contains(&hex(&root.boot_key)) => Self::Listed,
                BootState::SelfSigned => Self::Unlisted,
                BootState::Unverified | BootState::Failed => Self::Untrusted,
            },
        }
    }

    /// Whether the boot meets `verified_boot`.
    #[must_use]
    pub const fn accepted(self) -> bool {
        matches!(self, Self::Manufacturer | Self::Listed)
    }
}

/// What an approver is told about a device's attestation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "evidence", rename_all = "kebab-case")]
pub enum Report {
    None,
    /// A machine's device without an attestation, which it does not need.
    Exempt,
    Invalid {
        reason: InvalidReason,
    },
    Foreign,
    Unbound,
    Phone {
        /// The weaker level of the P-384 and X25519 keys.
        security: SecurityLevel,
        /// One boot for both keys, or one for each when they differ.
        boots: Vec<BootReport>,
    },
    /// A YubiKey holds the key that opens store keys.
    Yubikey,
}

/// Why an attestation does not verify, as far as an approver can act on it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum InvalidReason {
    /// A certificate is not valid at the time of the check. Dates are
    /// checked before signatures, so this does not say that the chain ever
    /// verified.
    Expired,
    Revoked,
    UnknownRoot,
    Broken,
}

impl From<&AttestationError> for InvalidReason {
    fn from(error: &AttestationError) -> Self {
        match error {
            AttestationError::Expired(_) => Self::Expired,
            AttestationError::Revoked(_) => Self::Revoked,
            AttestationError::UnknownRoot => Self::UnknownRoot,
            AttestationError::Shape
            | AttestationError::Encoding(_)
            | AttestationError::Signature(_)
            | AttestationError::KeyDescription
            | AttestationError::MisplacedKeyDescription
            | AttestationError::Imported
            | AttestationError::Platform(_)
            | AttestationError::NotPiv => Self::Broken,
        }
    }
}

/// The keys of a phone a [`BootReport`] speaks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum AttestedKeys {
    Both,
    Signing,
    Agreement,
}

/// The boot a phone's keys report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BootReport {
    pub keys: AttestedKeys,
    pub standing: BootStanding,
    pub state: Option<BootState>,
    pub locked: Option<bool>,
    /// The verified boot key in lowercase hexadecimal, as
    /// `attestation_boot_keys` lists it.
    pub boot_key: Option<String>,
}

impl BootReport {
    fn of(keys: AttestedKeys, root: Option<&RootOfTrust>, boot_keys: &BTreeSet<String>) -> Self {
        Self {
            keys,
            standing: BootStanding::of(root, boot_keys),
            state: root.map(|root| root.state),
            locked: root.map(|root| root.locked),
            boot_key: root.map(|root| hex(&root.boot_key)),
        }
    }
}

impl Report {
    /// Reports on `device` at `now` (seconds since the Unix epoch). Of
    /// `requirement` only the listed boot keys matter, not its level.
    #[must_use]
    pub fn of(
        device: &DeviceRecord,
        requirement: &Requirement,
        anchors: &Anchors,
        now: u64,
    ) -> Self {
        match Evidence::of(device, anchors, now) {
            Evidence::Absent if device.protection == Some(Protection::Machine) => Self::Exempt,
            Evidence::Absent => Self::None,
            Evidence::Invalid(error) => Self::Invalid {
                reason: InvalidReason::from(&error),
            },
            Evidence::ForeignKeys => Self::Foreign,
            Evidence::Unbound => Self::Unbound,
            Evidence::Attested(Proof {
                boot: Boot::Unreported,
                ..
            }) => Self::Yubikey,
            Evidence::Attested(Proof {
                security,
                boot: Boot::Phone { signing, agreement },
            }) => {
                let report = |keys, root: &Option<RootOfTrust>| {
                    BootReport::of(keys, root.as_ref(), &requirement.boot_keys)
                };
                Self::Phone {
                    security,
                    boots: if signing == agreement {
                        vec![report(AttestedKeys::Both, &signing)]
                    } else {
                        vec![
                            report(AttestedKeys::Signing, &signing),
                            report(AttestedKeys::Agreement, &agreement),
                        ]
                    },
                }
            }
        }
    }
}

#[cfg(all(test, feature = "testing"))]
mod tests {
    use super::super::DeviceAttestation;
    use super::super::requirement::{Level, Shortfall, check};
    use super::super::testing::{Authority, Description, LeafKey};
    use super::*;
    use crate::composite::CompositeKey;
    use crate::device::DeviceKind;
    use crate::encoding::{Id, b64};
    use crate::envelope::Signer;

    const NOW: u64 = 1_795_910_400;
    const DAY: u64 = 86_400;
    const AGREEMENT: [u8; 32] = [4; 32];

    fn device() -> DeviceRecord {
        DeviceRecord {
            id: Id::random(),
            user: Id::random(),
            kind: DeviceKind::Hpke,
            recipient: b64(&AGREEMENT),
            signing_key: Signer::public_key(&CompositeKey::generate()),
            label: "phone".into(),
            protection: Some(Protection::Hardware),
            attestation: None,
        }
    }

    fn booted(boot: Option<(u8, bool, BootState)>) -> Description {
        Description {
            boot: boot.map(|(key, locked, state)| (vec![key; 32], locked, state)),
            ..Description::verified()
        }
    }

    /// `device` with a chain per key, described apart.
    fn attested(
        authority: &Authority,
        mut device: DeviceRecord,
        signing: &Description,
        agreement: &Description,
    ) -> DeviceRecord {
        let key = device.signing_key.ecdsa_half().unwrap().try_into().unwrap();
        device.attestation = Some(DeviceAttestation {
            platform: "android".into(),
            signing: authority.chain(LeafKey::P384(key), signing, NOW - DAY, NOW + DAY),
            agreement: authority.chain(LeafKey::X25519(AGREEMENT), agreement, NOW - DAY, NOW + DAY),
        });
        device
    }

    fn listing(level: Level, key: u8) -> Requirement {
        Requirement {
            level,
            boot_keys: BTreeSet::from([hex(&[key; 32])]),
        }
    }

    #[test]
    fn the_list_decides_a_locked_self_signed_boot_alone() {
        let root = |locked, state| RootOfTrust {
            boot_key: vec![9; 32],
            locked,
            state,
        };
        let listed = BTreeSet::from([hex(&[9; 32])]);
        let unlisted = BTreeSet::from([hex(&[8; 32])]);
        for (root, with_key, without_key) in [
            (None, BootStanding::Unreported, BootStanding::Unreported),
            (
                Some(root(true, BootState::Verified)),
                BootStanding::Manufacturer,
                BootStanding::Manufacturer,
            ),
            (
                Some(root(true, BootState::SelfSigned)),
                BootStanding::Listed,
                BootStanding::Unlisted,
            ),
            (
                Some(root(true, BootState::Unverified)),
                BootStanding::Untrusted,
                BootStanding::Untrusted,
            ),
            (
                Some(root(true, BootState::Failed)),
                BootStanding::Untrusted,
                BootStanding::Untrusted,
            ),
            (
                Some(root(false, BootState::Verified)),
                BootStanding::Untrusted,
                BootStanding::Untrusted,
            ),
            (
                Some(root(false, BootState::SelfSigned)),
                BootStanding::Untrusted,
                BootStanding::Untrusted,
            ),
            (
                Some(root(false, BootState::Unverified)),
                BootStanding::Untrusted,
                BootStanding::Untrusted,
            ),
        ] {
            assert_eq!(BootStanding::of(root.as_ref(), &listed), with_key);
            assert_eq!(BootStanding::of(root.as_ref(), &unlisted), without_key);
        }
    }

    #[test]
    fn equal_boots_are_reported_once_and_different_ones_per_key() {
        let authority = Authority::new();
        let stock = booted(Some((7, true, BootState::Verified)));
        let own = booted(Some((9, true, BootState::SelfSigned)));
        let silent = booted(None);
        let boots = |signing, agreement| match Report::of(
            &attested(&authority, device(), signing, agreement),
            &listing(Level::None, 9),
            &authority.anchors(),
            NOW,
        ) {
            Report::Phone { boots, .. } => boots
                .into_iter()
                .map(|boot| (boot.keys, boot.standing, boot.locked))
                .collect::<Vec<_>>(),
            other => panic!("{other:?}"),
        };
        assert_eq!(
            boots(&stock, &stock),
            [(AttestedKeys::Both, BootStanding::Manufacturer, Some(true))]
        );
        assert_eq!(
            boots(&silent, &silent),
            [(AttestedKeys::Both, BootStanding::Unreported, None)]
        );
        assert_eq!(
            boots(&stock, &own),
            [
                (
                    AttestedKeys::Signing,
                    BootStanding::Manufacturer,
                    Some(true)
                ),
                (AttestedKeys::Agreement, BootStanding::Listed, Some(true)),
            ]
        );
        assert_eq!(
            boots(&silent, &stock),
            [
                (AttestedKeys::Signing, BootStanding::Unreported, None),
                (
                    AttestedKeys::Agreement,
                    BootStanding::Manufacturer,
                    Some(true)
                ),
            ]
        );
    }

    #[test]
    fn a_verified_boot_needs_an_accepted_boot_of_both_keys() {
        let authority = Authority::new();
        let boots = [
            None,
            Some((7, true, BootState::Verified)),
            Some((9, true, BootState::SelfSigned)),
            Some((8, true, BootState::SelfSigned)),
            Some((9, false, BootState::Unverified)),
        ];
        let requirement = listing(Level::VerifiedBoot, 9);
        for (first, signing) in boots.iter().enumerate() {
            for (second, agreement) in boots.iter().enumerate() {
                let device = attested(&authority, device(), &booted(*signing), &booted(*agreement));
                let judged = requirement.judge(&Evidence::of(&device, &authority.anchors(), NOW));
                let accepted = |index| index == 1 || index == 2;
                let expected = if accepted(first) && accepted(second) {
                    Ok(())
                } else {
                    Err(Shortfall::Boot)
                };
                assert_eq!(judged, expected, "{signing:?} {agreement:?}");
                assert_eq!(
                    check(&requirement, &authority.anchors(), &device, NOW),
                    expected
                );
            }
        }
    }

    #[test]
    fn the_weaker_key_gives_the_level() {
        let authority = Authority::new();
        let level = |security| Description {
            security,
            ..Description::verified()
        };
        for (signing, agreement, weaker) in [
            (
                SecurityLevel::StrongBox,
                SecurityLevel::TrustedEnvironment,
                SecurityLevel::TrustedEnvironment,
            ),
            (
                SecurityLevel::Software,
                SecurityLevel::StrongBox,
                SecurityLevel::Software,
            ),
        ] {
            let device = attested(&authority, device(), &level(signing), &level(agreement));
            assert!(matches!(
                Evidence::of(&device, &authority.anchors(), NOW),
                Evidence::Attested(Proof { security, .. }) if security == weaker
            ));
        }
    }

    #[test]
    fn chains_copied_from_another_device_are_foreign_whatever_is_required() {
        let authority = Authority::new();
        let verified = Description::verified();
        let mut copy = device();
        copy.attestation = attested(&authority, device(), &verified, &verified).attestation;
        assert_eq!(
            Report::of(&copy, &Requirement::default(), &authority.anchors(), NOW),
            Report::Foreign
        );
    }

    #[test]
    fn only_a_machine_without_an_attestation_is_exempt() {
        let authority = Authority::new();
        let report = |device: &DeviceRecord| {
            Report::of(device, &Requirement::default(), &authority.anchors(), NOW)
        };
        let mut machine = device();
        assert_eq!(report(&machine), Report::None);
        machine.protection = Some(Protection::Machine);
        assert_eq!(report(&machine), Report::Exempt);
        let verified = Description::verified();
        let machine = attested(&authority, machine, &verified, &verified);
        assert!(matches!(report(&machine), Report::Phone { .. }));
    }

    #[test]
    fn an_invalid_chain_names_what_an_approver_can_act_on() {
        let authority = Authority::new();
        let verified = Description::verified();
        let device = attested(&authority, device(), &verified, &verified);
        let reason = |device: &DeviceRecord, anchors: &Anchors, now| match Report::of(
            device,
            &Requirement::default(),
            anchors,
            now,
        ) {
            Report::Invalid { reason } => reason,
            other => panic!("{other:?}"),
        };
        let anchors = authority.anchors();
        assert_eq!(
            reason(&device, &anchors, NOW + 2 * DAY),
            InvalidReason::Expired
        );
        assert_eq!(
            reason(&device, &Anchors::bundled(), NOW),
            InvalidReason::UnknownRoot
        );
        assert_eq!(
            reason(&device, &anchors.clone().with_revoked(["1"]), NOW),
            InvalidReason::Revoked
        );
        let mut broken = device;
        broken.attestation.as_mut().unwrap().platform = "other".into();
        assert_eq!(reason(&broken, &anchors, NOW), InvalidReason::Broken);
    }
}
