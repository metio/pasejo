// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! What the attestation of the device keys proves, checked by the same
//! verifier the server runs.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use pasejo_protocol::attestation::evidence::{Boot, BootStanding, Evidence, Proof};
use pasejo_protocol::attestation::requirement::{Requirement, Shortfall};
use pasejo_protocol::attestation::{
    Anchors, BootState, DeviceAttestation, RootOfTrust, SecurityLevel, Verified, hex, verify,
};
use pasejo_protocol::device::DeviceRecord;

/// The attestation of the device keys as the server will judge it.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct AttestationReport {
    /// Why the attestation proves nothing about the keys, or `None` when it
    /// does.
    pub problem: Option<String>,
    /// The weaker key's level: `software`, `trusted_environment` or
    /// `strong_box`.
    pub security: Option<String>,
    /// `verified`, `self_signed`, `unverified` or `failed`.
    pub boot_state: Option<String>,
    pub locked: bool,
    /// The verified boot key in lowercase hexadecimal, which an organization
    /// lists in `attestation_boot_keys` to accept a self-signed boot.
    pub boot_key: Option<String>,
}

const fn security(level: SecurityLevel) -> &'static str {
    match level {
        SecurityLevel::Software => "software",
        SecurityLevel::TrustedEnvironment => "trusted_environment",
        SecurityLevel::StrongBox => "strong_box",
    }
}

const fn boot(state: BootState) -> &'static str {
    match state {
        BootState::Verified => "verified",
        BootState::SelfSigned => "self_signed",
        BootState::Unverified => "unverified",
        BootState::Failed => "failed",
    }
}

fn proven(level: SecurityLevel, root: Option<&RootOfTrust>) -> AttestationReport {
    AttestationReport {
        problem: None,
        security: Some(security(level).to_owned()),
        boot_state: root.map(|root| boot(root.state).to_owned()),
        locked: root.is_some_and(|root| root.locked),
        boot_key: root.map(|root| hex(&root.boot_key)),
    }
}

fn unproven(problem: &impl ToString) -> AttestationReport {
    AttestationReport {
        problem: Some(problem.to_string()),
        security: None,
        boot_state: None,
        locked: false,
        boot_key: None,
    }
}

/// Checks the Android Key Attestation chains of the signing and agreement
/// keys (DER, leaf first) against the bundled roots at `now_seconds`.
///
/// It is given no device, so it does not compare the attested keys with
/// anything: it serves an app looking at the chains its own key store just
/// made. The boot is the one the signing chain reports.
#[uniffi::export]
#[allow(clippy::needless_pass_by_value)]
#[must_use]
pub fn attestation_report(
    signing_chain: Vec<Vec<u8>>,
    agreement_chain: Vec<Vec<u8>>,
    now_seconds: u64,
) -> AttestationReport {
    let encode = |chain: &[Vec<u8>]| chain.iter().map(|der| STANDARD.encode(der)).collect();
    let attestation = DeviceAttestation {
        platform: "android".to_owned(),
        signing: encode(&signing_chain),
        agreement: encode(&agreement_chain),
    };
    match verify(&attestation, &Anchors::bundled(), now_seconds) {
        Ok(Verified {
            signing: Some(signing),
            agreement,
        }) => proven(
            signing.security.min(agreement.security),
            signing.root_of_trust.as_ref(),
        ),
        // An Android attestation always carries the signing key's chain.
        Ok(Verified { signing: None, .. }) => unproven(&"the attestation carries no signing key"),
        Err(error) => unproven(&error),
    }
}

/// What the attestation of `device` proves about the device's own keys at
/// `now_seconds`, or `None` without one.
///
/// When the two keys of a phone report different boots, the report carries
/// the one that stands worse with the boot keys `requirement` lists.
pub fn report_of(
    device: &DeviceRecord,
    requirement: &Requirement,
    anchors: &Anchors,
    now_seconds: u64,
) -> Option<AttestationReport> {
    Some(match Evidence::of(device, anchors, now_seconds) {
        Evidence::Absent => return None,
        Evidence::Invalid(error) => unproven(&error),
        Evidence::ForeignKeys => unproven(&Shortfall::ForeignKeys),
        Evidence::Unbound => unproven(&Shortfall::Unbound),
        Evidence::Attested(Proof {
            security,
            boot: Boot::Unreported,
        }) => proven(security, None),
        Evidence::Attested(Proof {
            security,
            boot: Boot::Phone { signing, agreement },
        }) => {
            let standing = |root: &Option<RootOfTrust>| {
                BootStanding::of(root.as_ref(), &requirement.boot_keys)
            };
            let worse = if standing(&agreement) < standing(&signing) {
                &agreement
            } else {
                &signing
            };
            proven(security, worse.as_ref())
        }
    })
}

#[cfg(test)]
mod tests {
    use pasejo_protocol::attestation::testing::{Authority, Description, LeafKey};
    use pasejo_protocol::composite::CompositeKey;
    use pasejo_protocol::device::DeviceKind;
    use pasejo_protocol::encoding::{Id, b64};
    use pasejo_protocol::envelope::Signer as _;

    use super::*;

    const NOW: u64 = 1_795_910_400;
    const DAY: u64 = 86_400;
    const AGREEMENT: [u8; 32] = [4; 32];

    fn phone() -> DeviceRecord {
        DeviceRecord {
            id: Id::random(),
            user: Id::random(),
            kind: DeviceKind::Hpke,
            recipient: b64(&AGREEMENT),
            signing_key: CompositeKey::generate().public_key(),
            label: "phone".into(),
            protection: None,
            attestation: None,
        }
    }

    fn booted(key: u8, locked: bool, state: BootState) -> Description {
        Description {
            boot: Some((vec![key; 32], locked, state)),
            ..Description::verified()
        }
    }

    fn attest(
        authority: &Authority,
        device: &mut DeviceRecord,
        signing: &Description,
        agreement: &Description,
    ) {
        let key = device.signing_key.ecdsa_half().unwrap().try_into().unwrap();
        device.attestation = Some(DeviceAttestation {
            platform: "android".into(),
            signing: authority.chain(LeafKey::P384(key), signing, NOW - DAY, NOW + DAY),
            agreement: authority.chain(LeafKey::X25519(AGREEMENT), agreement, NOW - DAY, NOW + DAY),
        });
    }

    #[test]
    fn chains_that_do_not_parse_name_the_problem() {
        let report = attestation_report(vec![vec![1, 2, 3]], vec![], 0);
        assert!(report.problem.is_some());
        assert_eq!(report.security, None);
    }

    #[test]
    fn a_chain_copied_from_another_device_is_a_problem() {
        let authority = Authority::new();
        let report = |device: &DeviceRecord| {
            report_of(device, &Requirement::default(), &authority.anchors(), NOW)
        };
        let mut device = phone();
        assert_eq!(report(&device), None);
        attest(
            &authority,
            &mut device,
            &Description::verified(),
            &Description::verified(),
        );
        let own = report(&device).unwrap();
        assert_eq!(own.problem, None);
        assert_eq!(own.boot_state.as_deref(), Some("verified"));
        let mut copy = phone();
        copy.attestation = device.attestation;
        let copied = report(&copy).unwrap();
        assert!(copied.problem.is_some());
        assert_eq!(copied.security, None);
    }

    #[test]
    fn a_yubikey_is_no_problem_and_reports_no_boot() {
        use p256::elliptic_curve::sec1::ToEncodedPoint as _;
        let authority = Authority::new();
        let key = p256::PublicKey::from(
            p256::ecdsa::SigningKey::from_slice(&[7; 32])
                .unwrap()
                .verifying_key(),
        );
        let mut device = phone();
        device.kind = DeviceKind::Age;
        device.recipient = bech32::encode::<bech32::Bech32>(
            bech32::Hrp::parse("age1yubikey").unwrap(),
            key.to_encoded_point(true).as_bytes(),
        )
        .unwrap();
        device.attestation = Some(DeviceAttestation {
            platform: "yubikey-piv".into(),
            signing: Vec::new(),
            agreement: authority.piv_chain(&key, NOW - DAY, NOW + DAY),
        });
        assert_eq!(
            report_of(&device, &Requirement::default(), &authority.anchors(), NOW),
            Some(AttestationReport {
                problem: None,
                security: Some("strong_box".into()),
                boot_state: None,
                locked: false,
                boot_key: None,
            })
        );
    }

    #[test]
    fn differing_boots_answer_the_worse_one_whichever_key_reports_it() {
        let authority = Authority::new();
        let requirement = Requirement {
            boot_keys: [hex(&[9; 32])].into(),
            ..Requirement::default()
        };
        let stock = booted(7, true, BootState::Verified);
        let listed = booted(9, true, BootState::SelfSigned);
        let unlisted = booted(8, true, BootState::SelfSigned);
        let silent = Description {
            boot: None,
            ..Description::verified()
        };
        let unlocked = booted(9, false, BootState::Unverified);
        let ordered = [
            (&unlocked, Some("unverified"), Some(9)),
            (&silent, None, None),
            (&unlisted, Some("self_signed"), Some(8)),
            (&listed, Some("self_signed"), Some(9)),
            (&stock, Some("verified"), Some(7)),
        ];
        for (index, (worse, state, key)) in ordered.iter().enumerate() {
            for (better, _, _) in &ordered[index + 1..] {
                for (signing, agreement) in [(worse, better), (better, worse)] {
                    let mut device = phone();
                    attest(&authority, &mut device, signing, agreement);
                    let report =
                        report_of(&device, &requirement, &authority.anchors(), NOW).unwrap();
                    assert_eq!(report.boot_state.as_deref(), *state);
                    assert_eq!(report.boot_key, key.map(|key: u8| hex(&[key; 32])));
                }
            }
        }
    }
}
