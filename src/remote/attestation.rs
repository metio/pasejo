// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! The YubiKey PIV attestation of a device's age-plugin-yubikey recipient,
//! read from a PEM file at `server login` and `server keys` and carried into
//! every enrollment of the device.

use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context as _, Result};
use pasejo_protocol::attestation::requirement::attests_recipient;
use pasejo_protocol::attestation::{Anchors, AttestationError, DeviceAttestation, verify_piv};
use pasejo_protocol::device::DeviceKind;

use crate::cli::i18n;
use crate::recipients::read::abbreviate;

/// Why an attestation file cannot attest a recipient.
#[derive(Debug, PartialEq, Eq)]
pub enum Problem {
    /// The file holds no PEM certificate.
    Unreadable,
    /// The chain holds more or fewer certificates than a PIV attestation.
    Length,
    Invalid(AttestationError),
    /// The chain attests a key other than the recipient's.
    Foreign,
}

impl Problem {
    pub const fn reason(&self) -> &'static str {
        match self {
            Self::Unreadable => "unreadable",
            Self::Length => "length",
            Self::Invalid(_) => "invalid",
            Self::Foreign => "foreign",
        }
    }
}

/// The base64 DER of every `CERTIFICATE` block in `text`, in order.
fn certificates(text: &str) -> Vec<String> {
    let mut found = Vec::new();
    let mut block: Option<String> = None;
    for line in text.lines().map(str::trim) {
        match (&mut block, line) {
            (None, "-----BEGIN CERTIFICATE-----") => block = Some(String::new()),
            (Some(body), "-----END CERTIFICATE-----") => {
                found.push(std::mem::take(body));
                block = None;
            }
            (Some(body), line) => body.push_str(line),
            (None, _) => {}
        }
    }
    found
}

/// The attestation of `recipient` that the PEM `text` holds: the slot's
/// attestation certificate, then the YubiKey's `f9` certificate, as
/// `ykman piv keys attest` and `ykman piv certificates export f9` write
/// them. It must verify against `anchors` at `now` and attest the
/// recipient's key.
///
/// # Errors
///
/// Fails with the [`Problem`] found.
pub fn from_pem(
    text: &str,
    recipient: &str,
    anchors: &Anchors,
    now: u64,
) -> std::result::Result<DeviceAttestation, Problem> {
    let chain = certificates(text);
    if chain.is_empty() {
        return Err(Problem::Unreadable);
    }
    from_chain(chain, recipient, anchors, now)
}

/// The attestation of `recipient` that `chain` (base64 DER, the slot's
/// attestation certificate first) holds, verified against `anchors` at
/// `now`.
///
/// # Errors
///
/// Fails with [`Problem::Length`], [`Problem::Invalid`] or
/// [`Problem::Foreign`].
pub fn from_chain(
    chain: Vec<String>,
    recipient: &str,
    anchors: &Anchors,
    now: u64,
) -> std::result::Result<DeviceAttestation, Problem> {
    let attested = verify_piv(&chain, anchors, now).map_err(|error| match error {
        AttestationError::PivLength(_) => Problem::Length,
        error => Problem::Invalid(error),
    })?;
    if !attests_recipient(&attested, DeviceKind::Age, recipient) {
        return Err(Problem::Foreign);
    }
    Ok(DeviceAttestation {
        platform: "yubikey-piv".to_owned(),
        signing: Vec::new(),
        agreement: chain,
    })
}

/// Seconds since the Unix epoch.
pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

/// Reads the attestation file at `path` for `recipient` and checks it
/// against the bundled anchors now.
///
/// # Errors
///
/// Fails when the file cannot be read or its attestation does not attest
/// the recipient.
pub fn read(path: &Path, recipient: &str) -> Result<DeviceAttestation> {
    let file = path.display().to_string();
    let shown = abbreviate(recipient);
    let text = std::fs::read_to_string(path).with_context(|| {
        i18n::error_remote_attestation_file(&file, Problem::Unreadable.reason(), &shown)
    })?;
    from_pem(&text, recipient, &Anchors::bundled(), now()).map_err(|problem| {
        let message = i18n::error_remote_attestation_file(&file, problem.reason(), &shown);
        match problem {
            Problem::Invalid(error) => anyhow::Error::new(error).context(message),
            Problem::Unreadable | Problem::Length | Problem::Foreign => anyhow::anyhow!(message),
        }
    })
}

#[cfg(test)]
mod tests {
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD;
    use p256::elliptic_curve::sec1::ToEncodedPoint as _;
    use pasejo_protocol::attestation::testing::{Authority, hybrid_recipient};
    use pasejo_protocol::device::yubikey_agreement_key;

    use super::*;

    const NOW: u64 = 1_795_910_400;

    fn pem(chain: &[String]) -> String {
        chain
            .iter()
            .map(|der| format!("-----BEGIN CERTIFICATE-----\n{der}\n-----END CERTIFICATE-----\n"))
            .collect()
    }

    fn yubikey() -> (String, p256::PublicKey) {
        let key = p256::PublicKey::from(
            p256::ecdsa::SigningKey::random(&mut rand_core::OsRng).verifying_key(),
        );
        let recipient = bech32::encode::<bech32::Bech32>(
            bech32::Hrp::parse("age1yubikey").unwrap_or_else(|_| unreachable!()),
            key.to_encoded_point(true).as_bytes(),
        )
        .unwrap_or_else(|_| unreachable!());
        (recipient, key)
    }

    #[test]
    fn a_file_attesting_the_recipient_becomes_a_piv_attestation() {
        let authority = Authority::new();
        let (recipient, key) = yubikey();
        let chain = authority.piv_chain(&key, NOW - 60, NOW + 60);
        let attestation = from_pem(&pem(&chain), &recipient, &authority.anchors(), NOW);
        assert_eq!(
            attestation,
            Ok(DeviceAttestation {
                platform: "yubikey-piv".into(),
                signing: Vec::new(),
                agreement: chain,
            })
        );
    }

    #[test]
    fn a_file_names_why_it_cannot_attest_the_recipient() {
        let authority = Authority::new();
        let (recipient, key) = yubikey();
        let chain = authority.piv_chain(&key, NOW - 60, NOW + 60);
        assert_eq!(
            from_pem("no certificates", &recipient, &authority.anchors(), NOW),
            Err(Problem::Unreadable)
        );
        assert_eq!(
            from_pem(&pem(&chain), &recipient, &Anchors::bundled(), NOW),
            Err(Problem::Invalid(AttestationError::UnknownRoot))
        );
        assert_eq!(
            from_pem(&pem(&chain), &yubikey().0, &authority.anchors(), NOW),
            Err(Problem::Foreign)
        );
        assert_eq!(
            from_pem(
                &pem(&chain),
                "age1qyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqs3290gq",
                &authority.anchors(),
                NOW
            ),
            Err(Problem::Foreign)
        );
    }

    #[test]
    fn a_file_holding_the_anchor_as_well_has_one_certificate_too_many() {
        let authority = Authority::new();
        let (recipient, key) = yubikey();
        let mut chain = authority.piv_chain(&key, NOW - 60, NOW + 60);
        chain.push(STANDARD.encode(authority.root()));
        assert_eq!(
            from_pem(&pem(&chain), &recipient, &authority.anchors(), NOW),
            Err(Problem::Length)
        );
    }

    /// Slots 82, 83 and 84 of a YubiKey 5 (firmware 5.4.3), each holding an
    /// age-plugin-yubikey identity, attested with `ykman piv keys attest`
    /// and followed by `ykman piv certificates export f9`, with the
    /// recipient of each slot.
    const RECORDED: [(&str, &str); 3] = [
        (
            include_str!(
                "../../crates/pasejo-protocol/tests/attestation/yubikey-5.4.3-slot-82.pem"
            ),
            "age1yubikey1qwsty007m06gpd0cky5ccern8v5tmg8m3n5ec7c64s9n8hzlaqrv6u3njvu",
        ),
        (
            include_str!(
                "../../crates/pasejo-protocol/tests/attestation/yubikey-5.4.3-slot-83.pem"
            ),
            "age1yubikey1qtskfvn56ajdxnpznm6zcjcuxud77pgw7erx4ztdk9jxuarwdpxc6mnkfrp",
        ),
        (
            include_str!(
                "../../crates/pasejo-protocol/tests/attestation/yubikey-5.4.3-slot-84.pem"
            ),
            "age1yubikey1q2t4zsl7xu2tvdqgwmt7zmtzlytf3ppyagq6y3aqw49v8fe5stncvaj0xzn",
        ),
    ];

    #[test]
    fn a_recorded_yubikey_slot_attests_its_own_recipient_under_the_bundled_anchors() {
        let anchors = Anchors::bundled();
        for (index, (pem, recipient)) in RECORDED.iter().enumerate() {
            let attestation = from_pem(pem, recipient, &anchors, NOW).unwrap();
            assert_eq!(attestation.platform, "yubikey-piv");
            assert_eq!(attestation.agreement.len(), 2);
            for (other, (_, foreign)) in RECORDED.iter().enumerate() {
                if other != index {
                    assert_eq!(from_pem(pem, foreign, &anchors, NOW), Err(Problem::Foreign));
                }
            }
        }
    }

    #[test]
    fn a_recorded_yubikey_slot_attests_a_hybrid_recipient_over_its_own_key() {
        let anchors = Anchors::bundled();
        let hybrid = |recipient: &str| {
            let key = yubikey_agreement_key(DeviceKind::Age, recipient).unwrap();
            hybrid_recipient(&[3; 1184], &key)
        };
        for (index, (pem, _)) in RECORDED.iter().enumerate() {
            for (other, (_, recipient)) in RECORDED.iter().enumerate() {
                let found = from_pem(pem, &hybrid(recipient), &anchors, NOW);
                if other == index {
                    assert_eq!(found.unwrap().platform, "yubikey-piv");
                } else {
                    assert_eq!(found, Err(Problem::Foreign));
                }
            }
        }
    }
}
