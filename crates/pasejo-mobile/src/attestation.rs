// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! What the attestation of the device keys proves, checked by the same
//! verifier the server runs.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use pasejo_protocol::attestation::{
    Anchors, Attested, BootState, DeviceAttestation, SecurityLevel, Verified, verify,
};

/// The attestation of the device keys as the server will judge it.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct AttestationReport {
    /// Why the chains do not verify, or `None` when they do.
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

fn report(signing: &Attested, agreement: &Attested) -> AttestationReport {
    let root = signing.root_of_trust.as_ref();
    AttestationReport {
        problem: None,
        security: Some(security(signing.security.min(agreement.security)).to_owned()),
        boot_state: root.map(|root| boot(root.state).to_owned()),
        locked: root.is_some_and(|root| root.locked),
        boot_key: root.map(|root| pasejo_protocol::attestation::hex(&root.boot_key)),
    }
}

/// Checks the Android Key Attestation chains of the signing and agreement
/// keys (DER, leaf first) against the bundled roots at `now_seconds`.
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
    report_of(&attestation, now_seconds)
}

/// What `attestation`, as a device record carries it, proves at
/// `now_seconds`.
pub fn report_of(attestation: &DeviceAttestation, now_seconds: u64) -> AttestationReport {
    match verify(attestation, &Anchors::bundled(), now_seconds) {
        Ok(Verified {
            signing: Some(signing),
            agreement,
        }) => report(&signing, &agreement),
        // An Android attestation always carries the signing key's chain.
        Ok(Verified { signing: None, .. }) => missing_signing_report(),
        Err(error) => AttestationReport {
            problem: Some(error.to_string()),
            security: None,
            boot_state: None,
            locked: false,
            boot_key: None,
        },
    }
}

fn missing_signing_report() -> AttestationReport {
    AttestationReport {
        problem: Some("the attestation carries no signing key".to_owned()),
        security: None,
        boot_state: None,
        locked: false,
        boot_key: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chains_that_do_not_parse_name_the_problem() {
        let report = attestation_report(vec![vec![1, 2, 3]], vec![], 0);
        assert!(report.problem.is_some());
        assert_eq!(report.security, None);
    }
}
