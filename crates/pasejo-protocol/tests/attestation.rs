// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! The attestation verifier over chains recorded on a Pixel 9a running
//! GrapheneOS.

#![allow(clippy::unwrap_used)]

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use pasejo_protocol::attestation::{
    Anchors, AttestationError, BootState, DeviceAttestation, KeyAlgorithm, SecurityLevel, verify,
    verify_android,
};
use serde_json::Value;

/// 2026-11-29, inside the validity of every recorded certificate.
const NOW: u64 = 1_795_910_400;

fn chain(name: &str) -> Vec<String> {
    let recorded: Value = serde_json::from_str(include_str!("attestation/pixel-9a.json")).unwrap();
    serde_json::from_value(recorded["chains"][name].clone()).unwrap()
}

#[test]
fn a_tee_ed25519_key_attests_hardware_and_a_self_signed_boot() {
    let attested = verify_android(&chain("ed25519-tee"), &Anchors::bundled(), NOW).unwrap();
    assert_eq!(attested.security, SecurityLevel::TrustedEnvironment);
    assert_eq!(attested.algorithm, KeyAlgorithm::Ed25519);
    assert_eq!(attested.key.len(), 32);
    assert_eq!(attested.challenge, b"pasejo-attestation-recording");
    let root = attested.root_of_trust.unwrap();
    assert_eq!(root.state, BootState::SelfSigned);
    assert!(root.locked);
    assert_eq!(root.boot_key.len(), 32);
}

#[test]
fn an_x25519_key_and_a_strongbox_key_attest_their_levels() {
    let agreement = verify_android(&chain("x25519-tee"), &Anchors::bundled(), NOW).unwrap();
    assert_eq!(agreement.algorithm, KeyAlgorithm::X25519);
    assert_eq!(agreement.security, SecurityLevel::TrustedEnvironment);
    let strongbox = verify_android(&chain("p256-strongbox"), &Anchors::bundled(), NOW).unwrap();
    assert_eq!(strongbox.security, SecurityLevel::StrongBox);
    assert_eq!(strongbox.algorithm, KeyAlgorithm::Other);
}

#[test]
fn both_chains_of_a_device_verify_together() {
    let attestation = DeviceAttestation {
        platform: "android".into(),
        signing: chain("ed25519-tee"),
        agreement: chain("x25519-tee"),
    };
    let (signing, agreement) = verify(&attestation, &Anchors::bundled(), NOW).unwrap();
    assert_eq!(signing.algorithm, KeyAlgorithm::Ed25519);
    assert_eq!(agreement.algorithm, KeyAlgorithm::X25519);
    let other = DeviceAttestation {
        platform: "yubikey-piv".into(),
        ..attestation
    };
    assert_eq!(
        verify(&other, &Anchors::bundled(), NOW),
        Err(AttestationError::Platform("yubikey-piv".into()))
    );
}

#[test]
fn an_expired_chain_is_refused() {
    let in_2027 = NOW + 60 * 86_400;
    assert!(matches!(
        verify_android(&chain("ed25519-tee"), &Anchors::bundled(), in_2027),
        Err(AttestationError::Expired(_))
    ));
}

#[test]
fn a_revoked_intermediate_is_refused() {
    let anchors = Anchors::bundled().with_revoked(["9561609246FF1DFD8BAA528AA113E4AC"]);
    assert_eq!(
        verify_android(&chain("ed25519-tee"), &anchors, NOW),
        Err(AttestationError::Revoked(1))
    );
}

#[test]
fn a_chain_without_its_root_or_with_a_foreign_leaf_is_refused() {
    let mut truncated = chain("ed25519-tee");
    truncated.pop();
    assert_eq!(
        verify_android(&truncated, &Anchors::bundled(), NOW),
        Err(AttestationError::UnknownRoot)
    );
    let mut swapped = chain("ed25519-tee");
    swapped[0] = chain("p256-strongbox")[0].clone();
    assert_eq!(
        verify_android(&swapped, &Anchors::bundled(), NOW),
        Err(AttestationError::Signature(0))
    );
}

#[test]
fn a_tampered_leaf_is_refused() {
    let mut tampered = chain("ed25519-tee");
    let mut der = STANDARD.decode(&tampered[0]).unwrap();
    let challenge = der
        .windows(6)
        .position(|window| window == b"pasejo")
        .unwrap();
    der[challenge] = b'P';
    tampered[0] = STANDARD.encode(der);
    assert_eq!(
        verify_android(&tampered, &Anchors::bundled(), NOW),
        Err(AttestationError::Signature(0))
    );
}

#[test]
fn malformed_chains_are_refused() {
    assert_eq!(
        verify_android(&[], &Anchors::bundled(), NOW),
        Err(AttestationError::Shape)
    );
    assert_eq!(
        verify_android(&["not base64!".into()], &Anchors::bundled(), NOW),
        Err(AttestationError::Encoding(0))
    );
    let long = vec![chain("ed25519-tee")[0].clone(); 9];
    assert_eq!(
        verify_android(&long, &Anchors::bundled(), NOW),
        Err(AttestationError::Shape)
    );
}

mod authority {
    use pasejo_protocol::attestation::testing::{Authority, Description, LeafKey};
    use pasejo_protocol::attestation::{
        AttestationError, BootState, KeyAlgorithm, SecurityLevel, verify_android,
    };

    use super::NOW;

    const DAY: u64 = 86_400;

    #[test]
    fn a_chain_of_the_test_authority_verifies_only_under_its_anchors() {
        let authority = Authority::new();
        let chain = authority.chain(
            LeafKey::Ed25519([5; 32]),
            &Description::verified(),
            NOW - DAY,
            NOW + DAY,
        );
        let attested = verify_android(&chain, &authority.anchors(), NOW).unwrap();
        assert_eq!(attested.algorithm, KeyAlgorithm::Ed25519);
        assert_eq!(attested.key, [5; 32]);
        assert_eq!(attested.security, SecurityLevel::TrustedEnvironment);
        assert_eq!(attested.root_of_trust.unwrap().state, BootState::Verified);
        assert_eq!(
            verify_android(&chain, &Authority::new().anchors(), NOW),
            Err(AttestationError::UnknownRoot)
        );
    }

    #[test]
    fn an_imported_key_is_refused_and_a_software_key_reports_its_level() {
        let authority = Authority::new();
        let imported = Description {
            origin: 2,
            ..Description::verified()
        };
        let chain = authority.chain(LeafKey::X25519([6; 32]), &imported, NOW - DAY, NOW + DAY);
        assert_eq!(
            verify_android(&chain, &authority.anchors(), NOW),
            Err(AttestationError::Imported)
        );
        let software = Description {
            security: SecurityLevel::Software,
            origin: 2,
            boot: None,
        };
        let chain = authority.chain(LeafKey::X25519([6; 32]), &software, NOW - DAY, NOW + DAY);
        let attested = verify_android(&chain, &authority.anchors(), NOW).unwrap();
        assert_eq!(attested.security, SecurityLevel::Software);
        assert_eq!(attested.root_of_trust, None);
    }
}
