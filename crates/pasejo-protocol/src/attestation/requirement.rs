// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! What `attestation_required` and `attestation_boot_keys` ask of a
//! person's device, checked the same way by the server and by approvers.

use std::collections::BTreeSet;

use serde_json::Value;
use sha2::{Digest, Sha256};

use super::{
    Anchors, AttestationError, Attested, BootState, KeyAlgorithm, Platform, SecurityLevel,
    Verified, hex,
};
use crate::device::{DeviceKind, DeviceRecord, agreement_key, xwing_halves, yubikey_agreement_key};
use crate::log::OrgState;
use crate::policy::{Protection, Scope};

/// The most verified boot keys one `attestation_boot_keys` value may list.
pub const MAX_BOOT_KEYS: usize = 32;

/// The label [`xwing_challenge`] hashes the ML-KEM-768 key under.
pub const XWING_BINDING_LABEL: &[u8] = b"pasejo x-wing attestation v1";

/// The attestation challenge that binds the ML-KEM-768 encapsulation key
/// `pk_m` of an X-Wing key to its X25519 half:
/// `SHA-256(label ‖ 0x00 ‖ pk_m)`.
///
/// A phone's key store holds the X25519 half, which can only agree and so
/// signs nothing; the challenge its attestation carries is fixed when the
/// key is generated. It proves that `pk_m` was chosen by then. It says
/// nothing about where the ML-KEM seed is kept.
#[must_use]
pub fn xwing_challenge(pk_m: &[u8]) -> [u8; 32] {
    let mut digest = Sha256::new();
    digest.update(XWING_BINDING_LABEL);
    digest.update([0]);
    digest.update(pk_m);
    digest.finalize().into()
}

/// What `attestation_required` asks of a person's device.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub enum Level {
    #[default]
    None,
    /// The keys the platform can attest were generated in secure hardware:
    /// on a phone, the P-384 half of the signing key and the X25519
    /// agreement key or X25519 half of an X-Wing key; for a CLI with an
    /// age-plugin-yubikey identity, whose signing key lives in a file, the
    /// P-256 key, or P-256 half, that opens store keys. A phone's ML-DSA-87
    /// and ML-KEM-768 halves are software keys sealed under its key store,
    /// and the ML-KEM-768 seed of a hybrid YubiKey identity lies in a PIV
    /// data object it can be extracted from. No attestation covers them.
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
    #[error("the device's attestation does not bind the ML-KEM half of its X-Wing key")]
    Unbound,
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

/// Whether `attested` is the key of the agreement `recipient`.
///
/// That is an X25519 age or HPKE key, the X25519 half of an X-Wing one, or,
/// attested by a YubiKey, the P-256 key of an `age1yubikey1…`, `age1tag1…` or
/// `age1tagpq1…` recipient. [`check`] also asks for the binding of an X-Wing
/// key's other half. A YubiKey can bind none: its attestation carries no
/// challenge, so the ML-KEM half of an `age1tagpq1…` recipient is unattested.
#[must_use]
pub fn attests_recipient(attested: &Attested, kind: DeviceKind, recipient: &str) -> bool {
    match attested.algorithm {
        KeyAlgorithm::X25519 => agreement_key(kind, recipient)
            .or_else(|| xwing_halves(kind, recipient).map(|(_, pk_x)| pk_x))
            .is_some_and(|key| attested.key == key),
        KeyAlgorithm::P256 => {
            attested.platform == Platform::YubiKeyPiv
                && yubikey_agreement_key(kind, recipient).is_some_and(|key| {
                    p256::PublicKey::from_sec1_bytes(&attested.key).is_ok_and(|point| point == key)
                })
        }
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
    if let Some((pk_m, _)) = xwing_halves(device.kind, &device.recipient)
        && agreement.challenge != xwing_challenge(&pk_m)
    {
        return Err(Shortfall::Unbound);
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

#[cfg(all(test, feature = "testing"))]
mod tests {
    use super::super::DeviceAttestation;
    use super::super::testing::{Authority, Description, LeafKey, PivIssuer, hybrid_recipient};
    use super::*;
    use crate::composite::CompositeKey;
    use crate::encoding::{Id, b64};
    use crate::envelope::Signer;

    const NOW: u64 = 1_795_910_400;
    const DAY: u64 = 86_400;

    fn phone(kind: DeviceKind, recipient: String) -> DeviceRecord {
        DeviceRecord {
            id: Id::random(),
            user: Id::random(),
            kind,
            recipient,
            signing_key: Signer::public_key(&CompositeKey::generate()),
            label: "phone".into(),
            protection: Some(Protection::Hardware),
            attestation: None,
        }
    }

    /// An HPKE phone with an X-Wing key, and that key's halves.
    fn hpke_phone() -> (DeviceRecord, Vec<u8>, [u8; 32]) {
        let (pk_m, pk_x) = (vec![3; 1184], [4; 32]);
        let recipient = b64(&[pk_m.as_slice(), &pk_x].concat());
        (phone(DeviceKind::Hpke, recipient), pk_m, pk_x)
    }

    fn bound(pk_m: &[u8]) -> Description {
        Description {
            challenge: xwing_challenge(pk_m).to_vec(),
            ..Description::verified()
        }
    }

    /// What `device` lacks for `level` when its key store attests the
    /// device's signing key and `agreement` as the descriptions say.
    fn checked(
        level: Level,
        mut device: DeviceRecord,
        agreement: [u8; 32],
        description: &Description,
    ) -> Result<(), Shortfall> {
        let authority = Authority::new();
        let signing = device.signing_key.ecdsa_half().unwrap().try_into().unwrap();
        device.attestation = Some(DeviceAttestation {
            platform: "android".into(),
            signing: authority.chain(
                LeafKey::P384(signing),
                &Description {
                    boot: description.boot.clone(),
                    ..Description::verified()
                },
                NOW - DAY,
                NOW + DAY,
            ),
            agreement: authority.chain(
                LeafKey::X25519(agreement),
                description,
                NOW - DAY,
                NOW + DAY,
            ),
        });
        let requirement = Requirement {
            level,
            boot_keys: BTreeSet::new(),
        };
        check(&requirement, &authority.anchors(), &device, NOW)
    }

    #[test]
    fn the_challenge_hashes_the_label_a_zero_byte_and_the_ml_kem_key() {
        let expected: [u8; 32] = Sha256::digest(b"pasejo x-wing attestation v1\0key").into();
        assert_eq!(xwing_challenge(b"key"), expected);
    }

    #[test]
    fn an_x_wing_phone_with_a_bound_challenge_meets_hardware() {
        let (device, pk_m, pk_x) = hpke_phone();
        assert_eq!(
            checked(Level::Hardware, device, pk_x, &bound(&pk_m)),
            Ok(())
        );
    }

    #[cfg(feature = "age")]
    #[test]
    fn an_age_phone_with_a_bound_challenge_meets_hardware() {
        let recipient = age::pq::Identity::generate().to_public().to_string();
        let (pk_m, pk_x) = xwing_halves(DeviceKind::Age, &recipient).unwrap();
        let device = phone(DeviceKind::Age, recipient);
        assert_eq!(
            checked(Level::Hardware, device.clone(), pk_x, &bound(&pk_m)),
            Ok(())
        );
        assert_eq!(
            checked(Level::Hardware, device, pk_x, &Description::verified()),
            Err(Shortfall::Unbound)
        );
    }

    #[test]
    fn an_x_wing_phone_attesting_another_x25519_key_is_refused() {
        let (device, pk_m, _) = hpke_phone();
        assert_eq!(
            checked(Level::Hardware, device, [5; 32], &bound(&pk_m)),
            Err(Shortfall::ForeignKeys)
        );
    }

    #[test]
    fn an_x_wing_phone_without_the_binding_of_its_ml_kem_key_is_refused() {
        let (device, _, pk_x) = hpke_phone();
        for description in [Description::verified(), bound(&[6; 1184])] {
            assert_eq!(
                checked(Level::Hardware, device.clone(), pk_x, &description),
                Err(Shortfall::Unbound)
            );
        }
    }

    #[test]
    fn a_classic_phone_needs_no_binding() {
        let device = phone(DeviceKind::Hpke, b64(&[4; 32]));
        for description in [Description::verified(), bound(&[3; 1184])] {
            assert_eq!(
                checked(Level::Hardware, device.clone(), [4; 32], &description),
                Ok(())
            );
        }
    }

    #[test]
    fn a_bound_x_wing_phone_still_needs_hardware_and_a_verified_boot() {
        let (device, pk_m, pk_x) = hpke_phone();
        let software = Description {
            security: SecurityLevel::Software,
            ..bound(&pk_m)
        };
        assert_eq!(
            checked(Level::Hardware, device.clone(), pk_x, &software),
            Err(Shortfall::Software)
        );
        assert_eq!(
            checked(Level::VerifiedBoot, device.clone(), pk_x, &bound(&pk_m)),
            Ok(())
        );
        let unlocked = Description {
            boot: Some((vec![7; 32], false, BootState::Unverified)),
            ..bound(&pk_m)
        };
        assert_eq!(
            checked(Level::VerifiedBoot, device, pk_x, &unlocked),
            Err(Shortfall::Boot)
        );
    }

    fn p256_key() -> p256::PublicKey {
        p256::ecdsa::SigningKey::random(&mut rand_core::OsRng)
            .verifying_key()
            .into()
    }

    fn point(key: &p256::PublicKey, compress: bool) -> Vec<u8> {
        use p256::elliptic_curve::sec1::ToEncodedPoint as _;
        key.to_encoded_point(compress).as_bytes().to_vec()
    }

    /// The `age1yubikey1…`, `age1tag1…` and `age1tagpq1…` recipients of `key`.
    fn yubikey_recipients(key: &p256::PublicKey) -> [String; 3] {
        let classic = |prefix| {
            bech32::encode::<bech32::Bech32>(bech32::Hrp::parse(prefix).unwrap(), &point(key, true))
                .unwrap()
        };
        [
            classic("age1yubikey"),
            classic("age1tag"),
            hybrid_recipient(&[3; 1184], key),
        ]
    }

    /// What a CLI device of `recipient` lacks for `level` when a YubiKey
    /// attests `key`.
    fn checked_piv(
        level: Level,
        recipient: String,
        key: &p256::PublicKey,
    ) -> Result<(), Shortfall> {
        checked_piv_through(level, recipient, key, &[PivIssuer::new(false)])
    }

    /// What the device lacks when the attestation of `key` runs through
    /// `issuers`.
    fn checked_piv_through(
        level: Level,
        recipient: String,
        key: &p256::PublicKey,
        issuers: &[PivIssuer],
    ) -> Result<(), Shortfall> {
        let authority = Authority::new();
        let mut device = phone(DeviceKind::Age, recipient);
        device.attestation = Some(DeviceAttestation {
            platform: "yubikey-piv".into(),
            signing: Vec::new(),
            agreement: authority.piv_chain_through(key, issuers, NOW - DAY, NOW + DAY),
        });
        let requirement = Requirement {
            level,
            boot_keys: BTreeSet::new(),
        };
        check(&requirement, &authority.anchors(), &device, NOW)
    }

    #[test]
    fn a_yubikey_attests_its_recipients_for_hardware_but_not_for_a_verified_boot() {
        let key = p256_key();
        for recipient in yubikey_recipients(&key) {
            assert_eq!(
                checked_piv(Level::Hardware, recipient.clone(), &key),
                Ok(())
            );
            assert_eq!(
                checked_piv(Level::Hardware, recipient.clone(), &p256_key()),
                Err(Shortfall::ForeignKeys)
            );
            assert_eq!(
                checked_piv(Level::VerifiedBoot, recipient, &key),
                Err(Shortfall::Boot)
            );
        }
    }

    #[test]
    fn a_longer_piv_chain_over_its_key_gives_a_device_no_hardware() {
        let key = p256_key();
        for recipient in yubikey_recipients(&key) {
            assert_eq!(
                checked_piv_through(
                    Level::Hardware,
                    recipient,
                    &key,
                    &[PivIssuer::new(true), PivIssuer::new(false)]
                ),
                Err(Shortfall::Invalid(AttestationError::PivLength(3)))
            );
        }
    }

    #[test]
    fn an_android_chain_over_the_p256_key_attests_no_yubikey_recipient() {
        let key = p256_key();
        let authority = Authority::new();
        let chain = authority.chain(
            LeafKey::P256(point(&key, false).try_into().unwrap()),
            &Description::verified(),
            NOW - DAY,
            NOW + DAY,
        );
        for recipient in yubikey_recipients(&key) {
            let mut device = phone(DeviceKind::Age, recipient);
            let signing = device.signing_key.ecdsa_half().unwrap().try_into().unwrap();
            device.attestation = Some(DeviceAttestation {
                platform: "android".into(),
                signing: authority.chain(
                    LeafKey::P384(signing),
                    &Description::verified(),
                    NOW - DAY,
                    NOW + DAY,
                ),
                agreement: chain.clone(),
            });
            let requirement = Requirement {
                level: Level::Hardware,
                boot_keys: BTreeSet::new(),
            };
            assert_eq!(
                check(&requirement, &authority.anchors(), &device, NOW),
                Err(Shortfall::ForeignKeys)
            );
        }
    }
}
