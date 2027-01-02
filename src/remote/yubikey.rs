// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! Records the PIV attestation of an age-plugin-yubikey recipient from the
//! YubiKey that holds it, over PC/SC. Builds without the `yubikey`
//! feature refuse with a message naming `ykman` and `--attestation`.

use anyhow::Result;
use pasejo_protocol::attestation::DeviceAttestation;
use pasejo_protocol::device::{DeviceKind, yubikey_agreement_key};

use crate::cli::i18n;
use crate::recipients::read::abbreviate;

/// Why no YubiKey attestation of a recipient could be recorded.
#[derive(Debug)]
enum Problem {
    /// The recipient is no age-plugin-yubikey recipient.
    NotYubiKey,
    /// This build has no PC/SC support.
    #[cfg_attr(feature = "yubikey", allow(dead_code))]
    Unsupported,
    /// No YubiKey answered over PC/SC.
    #[cfg_attr(not(feature = "yubikey"), allow(dead_code))]
    NoYubiKey,
    /// No connected YubiKey holds the recipient's key.
    #[cfg_attr(not(feature = "yubikey"), allow(dead_code))]
    NoSlot,
    /// The YubiKey answered the attestation request with an error.
    #[cfg_attr(not(feature = "yubikey"), allow(dead_code))]
    Refused,
    /// The recorded chain did not attest the recipient.
    #[cfg_attr(not(feature = "yubikey"), allow(dead_code))]
    Chain(super::attestation::Problem),
}

impl Problem {
    const fn reason(&self) -> &'static str {
        match self {
            Self::NotYubiKey => "not-yubikey",
            Self::Unsupported => "unsupported",
            Self::NoYubiKey => "no-yubikey",
            Self::NoSlot => "no-slot",
            Self::Refused => "refused",
            Self::Chain(problem) => problem.reason(),
        }
    }

    fn into_error(self, recipient: &str) -> anyhow::Error {
        let message = i18n::error_remote_attestation_yubikey(self.reason(), &abbreviate(recipient));
        match self {
            Self::Chain(super::attestation::Problem::Invalid(error)) => {
                anyhow::Error::new(error).context(message)
            }
            _ => anyhow::anyhow!(message),
        }
    }
}

/// The first of `keys` (a slot and the SEC1 bytes of the P-256 key it
/// holds) whose key is the one of the age-plugin-yubikey `recipient`, of a
/// hybrid one its P-256 half.
#[cfg_attr(not(feature = "yubikey"), allow(dead_code))]
fn slot_for<S>(recipient: &str, keys: impl IntoIterator<Item = (S, Vec<u8>)>) -> Option<S> {
    let wanted = yubikey_agreement_key(DeviceKind::Age, recipient)?;
    keys.into_iter()
        .find(|(_, key)| p256::PublicKey::from_sec1_bytes(key).is_ok_and(|key| key == wanted))
        .map(|(slot, _)| slot)
}

/// Records the attestation of `recipient` from the connected YubiKey
/// holding its key: the attestation certificate of that slot and the
/// YubiKey's `f9` certificate, verified as an `--attestation` file is. The
/// ML-KEM half of a hybrid recipient is neither compared nor attested.
///
/// # Errors
///
/// Fails when the recipient is no age-plugin-yubikey recipient, when this
/// build has no YubiKey support, or when no connected YubiKey attests it.
pub fn record(recipient: &str) -> Result<DeviceAttestation> {
    if yubikey_agreement_key(DeviceKind::Age, recipient).is_none() {
        return Err(Problem::NotYubiKey.into_error(recipient));
    }
    attest(recipient).map_err(|problem| problem.into_error(recipient))
}

#[cfg(not(feature = "yubikey"))]
const fn attest(_recipient: &str) -> Result<DeviceAttestation, Problem> {
    Err(Problem::Unsupported)
}

#[cfg(feature = "yubikey")]
fn attest(recipient: &str) -> Result<DeviceAttestation, Problem> {
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD;
    use pasejo_protocol::attestation::Anchors;
    use x509_cert::der::Encode as _;
    use yubikey::certificate::Certificate;
    use yubikey::piv::{self, SlotId};

    let mut context = yubikey::reader::Context::open().map_err(|_| Problem::NoYubiKey)?;
    let readers = context.iter().map_err(|_| Problem::NoYubiKey)?;
    let mut reached = false;
    for reader in readers {
        let Ok(mut device) = reader.open() else {
            continue;
        };
        reached = true;
        let keys: Vec<(SlotId, Vec<u8>)> = piv::SLOTS
            .iter()
            .copied()
            .filter(|slot| matches!(slot, SlotId::Retired(_)))
            .filter_map(|slot| {
                let certificate = Certificate::read(&mut device, slot).ok()?;
                let key = certificate
                    .subject_pki()
                    .subject_public_key
                    .raw_bytes()
                    .to_vec();
                Some((slot, key))
            })
            .collect();
        let Some(slot) = slot_for(recipient, keys) else {
            continue;
        };
        let leaf = piv::attest(&mut device, slot).map_err(|_| Problem::Refused)?;
        let f9 = Certificate::read(&mut device, SlotId::Attestation)
            .ok()
            .and_then(|certificate| certificate.cert.to_der().ok())
            .ok_or(Problem::Refused)?;
        let chain = vec![STANDARD.encode(&*leaf), STANDARD.encode(f9)];
        return super::attestation::from_chain(
            chain,
            recipient,
            &Anchors::bundled(),
            super::attestation::now(),
        )
        .map_err(Problem::Chain);
    }
    Err(if reached {
        Problem::NoSlot
    } else {
        Problem::NoYubiKey
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD;
    use x509_cert::Certificate;
    use x509_cert::der::Decode as _;

    use super::*;

    const SLOTS: [(u8, &str, &str); 3] = [
        (
            0x82,
            include_str!(
                "../../crates/pasejo-protocol/tests/attestation/yubikey-5.4.3-slot-82.pem"
            ),
            "age1yubikey1qwsty007m06gpd0cky5ccern8v5tmg8m3n5ec7c64s9n8hzlaqrv6u3njvu",
        ),
        (
            0x83,
            include_str!(
                "../../crates/pasejo-protocol/tests/attestation/yubikey-5.4.3-slot-83.pem"
            ),
            "age1yubikey1qtskfvn56ajdxnpznm6zcjcuxud77pgw7erx4ztdk9jxuarwdpxc6mnkfrp",
        ),
        (
            0x84,
            include_str!(
                "../../crates/pasejo-protocol/tests/attestation/yubikey-5.4.3-slot-84.pem"
            ),
            "age1yubikey1q2t4zsl7xu2tvdqgwmt7zmtzlytf3ppyagq6y3aqw49v8fe5stncvaj0xzn",
        ),
    ];

    /// The key each recorded slot holds, as its attestation certificate
    /// names it.
    fn keys() -> Vec<(u8, Vec<u8>)> {
        SLOTS
            .iter()
            .map(|(slot, pem, _)| {
                let body: String = pem
                    .lines()
                    .skip(1)
                    .take_while(|line| !line.starts_with("-----END"))
                    .collect();
                let certificate = Certificate::from_der(&STANDARD.decode(body).unwrap()).unwrap();
                let key = certificate
                    .tbs_certificate
                    .subject_public_key_info
                    .subject_public_key
                    .raw_bytes()
                    .to_vec();
                (*slot, key)
            })
            .collect()
    }

    #[test]
    fn the_slot_holding_the_recipients_key_is_chosen() {
        for (slot, _, recipient) in SLOTS {
            assert_eq!(slot_for(recipient, keys()), Some(slot));
        }
    }

    #[test]
    fn the_slot_holding_the_p256_half_of_a_hybrid_recipient_is_chosen() {
        for (slot, key) in keys() {
            let key = p256::PublicKey::from_sec1_bytes(&key).unwrap();
            let recipient =
                pasejo_protocol::attestation::testing::hybrid_recipient(&[3; 1184], &key);
            assert_eq!(slot_for(&recipient, keys()), Some(slot));
        }
    }

    #[test]
    fn no_slot_is_chosen_for_a_key_no_slot_holds() {
        let others: Vec<_> = keys()
            .into_iter()
            .filter(|(slot, _)| *slot != 0x82)
            .collect();
        assert_eq!(slot_for(SLOTS[0].2, others), None);
        assert_eq!(
            slot_for(
                "age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p",
                keys()
            ),
            None
        );
    }
}
