// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! Devices: the installations that hold signing keys and receive wrapped
//! epoch keys.

use std::fmt::Write as _;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::Error;
use crate::encoding::{Id, unb64};
use crate::envelope::PublicKey;
use crate::policy::Protection;

/// How a device receives wrapped epoch keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DeviceKind {
    /// An age recipient: X25519, SSH or an age plugin. CLI and bridge
    /// devices.
    Age,
    /// A public key for HPKE: X25519 (32 bytes) or X-Wing (1216 bytes).
    /// Browser devices, which only ever receive names-only wrappings.
    Hpke,
}

impl DeviceKind {
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Age => "age",
            Self::Hpke => "hpke",
        }
    }
}

/// A device as the membership log records it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceRecord {
    pub id: Id,
    pub user: Id,
    pub kind: DeviceKind,
    /// The age recipient string, or the base64url X25519 or X-Wing public
    /// key of an HPKE device.
    pub recipient: String,
    pub signing_key: PublicKey,
    pub label: String,
    /// How the device protects its identity, as it declared when it
    /// enrolled. Records from releases that did not declare it have none,
    /// and so does a record declaring a protection this release does not
    /// know, which therefore counts as the weakest.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "known_protection"
    )]
    pub protection: Option<Protection>,
    /// The hardware attestation of the device's keys, which every approver
    /// can re-check against the bundled roots.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attestation: Option<crate::attestation::DeviceAttestation>,
}

fn known_protection<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<Protection>, D::Error> {
    let value = Option::<serde_json::Value>::deserialize(deserializer)?;
    Ok(value.and_then(|value| serde_json::from_value(value).ok()))
}

impl DeviceRecord {
    /// Whether the record declares a paper device, whose keys were
    /// generated offline and which the log lets approve and revoke only
    /// devices of its own user.
    #[must_use]
    pub fn is_paper(&self) -> bool {
        self.protection == Some(Protection::Paper)
    }

    /// The declared protection, or what a device of this kind that declared
    /// nothing gets: a plain file for age devices, browser for HPKE ones.
    #[must_use]
    pub fn protection(&self) -> Protection {
        self.protection.unwrap_or(match self.kind {
            DeviceKind::Age => Protection::File,
            DeviceKind::Hpke => Protection::Browser,
        })
    }
}

/// Longest device label the log accepts.
pub const MAX_LABEL_LEN: usize = 200;
/// Longest age recipient the log accepts; plugin recipients are long, but
/// not this long.
pub const MAX_RECIPIENT_LEN: usize = 2048;
/// Length of an X25519 public key of an HPKE device.
pub const X25519_PUBLIC_KEY_LEN: usize = 32;
/// Length of an X-Wing public key of an HPKE device: the ML-KEM-768
/// encapsulation key followed by the X25519 public key
/// (draft-connolly-cfrg-xwing-kem-11, section 5.2).
pub const XWING_PUBLIC_KEY_LEN: usize = 1216;
/// The human-readable parts of the age recipients whose stanzas only a
/// post-quantum key opens: X-Wing (`age1pq1…`) and ML-KEM-768 with P-256
/// for hardware keys (`age1tagpq1…`).
const POST_QUANTUM_AGE_PREFIXES: [&str; 2] = ["age1pq", "age1tagpq"];

impl DeviceRecord {
    /// The fingerprint approvers compare: the first 20 bytes of
    /// `SHA-256(kind ‖ 0x00 ‖ recipient ‖ 0x00 ‖ algorithm ‖ 0x00 ‖ signing
    /// key)`, as five groups of eight hexadecimal characters.
    #[must_use]
    pub fn fingerprint(&self) -> String {
        fingerprint(self.kind, &self.recipient, &self.signing_key)
    }

    /// Checks the record's shape. Whether its author may add it is the
    /// membership log's decision.
    ///
    /// # Errors
    ///
    /// Fails for empty or overlong labels and malformed recipients.
    pub fn validate(&self) -> Result<(), Error> {
        if self.label.trim().is_empty()
            || self.label.len() > MAX_LABEL_LEN
            || self.label.chars().any(char::is_control)
        {
            return Err(Error::Invalid("device label"));
        }
        self.signing_key.check()?;
        validate_recipient(self.kind, &self.recipient)
    }
}

/// Checks that `recipient` has the shape `kind` requires.
///
/// # Errors
///
/// Fails for malformed recipients.
pub fn validate_recipient(kind: DeviceKind, recipient: &str) -> Result<(), Error> {
    match kind {
        DeviceKind::Hpke => {
            let bytes = unb64(recipient).map_err(|_| Error::Invalid("hpke recipient"))?;
            if bytes.len() == X25519_PUBLIC_KEY_LEN || bytes.len() == XWING_PUBLIC_KEY_LEN {
                Ok(())
            } else {
                Err(Error::Invalid("hpke recipient"))
            }
        }
        DeviceKind::Age => {
            let shaped = !recipient.is_empty()
                && recipient.len() <= MAX_RECIPIENT_LEN
                && recipient.is_ascii()
                && !recipient.chars().any(|c| c.is_ascii_control())
                && (recipient.starts_with("age1") || recipient.starts_with("ssh-"));
            if shaped {
                Ok(())
            } else {
                Err(Error::Invalid("age recipient"))
            }
        }
    }
}

/// Whether wrappings to `recipient` open only with a post-quantum key.
///
/// Post-quantum keys are X-Wing HPKE keys and `age1pq1…` or `age1tagpq1…`
/// age recipients. The human-readable part of a Bech32 string ends at its last
/// `1`, which the data alphabet never contains.
#[must_use]
pub fn post_quantum(kind: DeviceKind, recipient: &str) -> bool {
    match kind {
        DeviceKind::Hpke => unb64(recipient).is_ok_and(|key| key.len() == XWING_PUBLIC_KEY_LEN),
        DeviceKind::Age => recipient.rsplit_once('1').is_some_and(|(hrp, _)| {
            POST_QUANTUM_AGE_PREFIXES
                .iter()
                .any(|prefix| hrp.eq_ignore_ascii_case(prefix))
        }),
    }
}

impl DeviceRecord {
    /// See [`post_quantum`].
    #[must_use]
    pub fn post_quantum(&self) -> bool {
        post_quantum(self.kind, &self.recipient)
    }
}

/// The X25519 public key behind `recipient`: an HPKE device's key, or the
/// key of an `age1` recipient. SSH and plugin recipients have none.
#[must_use]
pub fn agreement_key(kind: DeviceKind, recipient: &str) -> Option<[u8; 32]> {
    let bytes = match kind {
        DeviceKind::Hpke => unb64(recipient).ok()?,
        DeviceKind::Age => {
            let (hrp, data) = bech32::decode(recipient).ok()?;
            if !hrp.as_str().eq_ignore_ascii_case("age") {
                return None;
            }
            data
        }
    };
    bytes.try_into().ok()
}

#[must_use]
/// The P-256 key of an age-plugin-yubikey recipient, which carries the
/// compressed point under the human-readable part `age1yubikey`.
pub fn yubikey_agreement_key(kind: DeviceKind, recipient: &str) -> Option<p256::PublicKey> {
    if kind != DeviceKind::Age {
        return None;
    }
    let (hrp, data) = bech32::decode(recipient).ok()?;
    if !hrp.as_str().eq_ignore_ascii_case("age1yubikey") {
        return None;
    }
    p256::PublicKey::from_sec1_bytes(&data).ok()
}

/// See [`DeviceRecord::fingerprint`].
#[must_use]
pub fn fingerprint(kind: DeviceKind, recipient: &str, signing_key: &PublicKey) -> String {
    let mut digest = Sha256::new();
    digest.update(kind.label().as_bytes());
    digest.update([0]);
    digest.update(recipient.as_bytes());
    digest.update([0]);
    digest.update(signing_key.algorithm().as_bytes());
    digest.update([0]);
    digest.update(signing_key.bytes());
    groups(&digest.finalize())
}

/// An organization's fingerprint: the first 20 bytes of its genesis entry's
/// hash, grouped like a device fingerprint. Members compare it over another
/// channel when they join.
#[must_use]
pub fn org_fingerprint(genesis: &crate::encoding::Hash) -> String {
    groups(&genesis.0)
}

/// The first 20 bytes of `hash` as five groups of eight hexadecimal
/// characters.
fn groups(hash: &[u8]) -> String {
    let mut text = String::with_capacity(44);
    for (index, byte) in hash[..20].iter().enumerate() {
        if index > 0 && index % 4 == 0 {
            text.push(' ');
        }
        let _ = write!(text, "{byte:02x}");
    }
    text
}

/// The identifier under which wrappings for the organization's recovery
/// recipient are stored: the first 16 bytes of
/// `SHA-256("pasejo recovery v1" ‖ 0x00 ‖ recipient)`.
#[must_use]
pub fn recovery_id(recipient: &str) -> Id {
    let mut digest = Sha256::new();
    digest.update(b"pasejo recovery v1");
    digest.update([0]);
    digest.update(recipient.as_bytes());
    let hash = digest.finalize();
    let mut id = [0u8; 16];
    id.copy_from_slice(&hash[..16]);
    Id(id)
}

/// The identifier of a store's keyholder with `recipient`, under which its
/// wrappings are stored.
///
/// It is the first 16 bytes of
/// `SHA-256("pasejo keyholder v1" ‖ 0x00 ‖ store ‖ recipient)`. The store is
/// part of it, so one recipient holding keys of two stores has two
/// identifiers, and the label keeps it apart from [`recovery_id`].
#[must_use]
pub fn keyholder_id(store: Id, recipient: &str) -> Id {
    let mut digest = Sha256::new();
    digest.update(b"pasejo keyholder v1");
    digest.update([0]);
    digest.update(store.as_bytes());
    digest.update(recipient.as_bytes());
    let hash = digest.finalize();
    let mut id = [0u8; 16];
    id.copy_from_slice(&hash[..16]);
    Id(id)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::composite::CompositeKey;
    use crate::encoding::{Bytes, b64};
    use crate::envelope::Signer;

    #[test]
    fn org_fingerprints_group_the_genesis_hash() {
        let hash = crate::encoding::Hash(core::array::from_fn(|index| {
            u8::try_from(index).unwrap_or(0)
        }));
        assert_eq!(
            org_fingerprint(&hash),
            "00010203 04050607 08090a0b 0c0d0e0f 10111213"
        );
    }

    fn record() -> DeviceRecord {
        DeviceRecord {
            id: Id::random(),
            user: Id::random(),
            kind: DeviceKind::Age,
            recipient: "age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p".into(),
            signing_key: Signer::public_key(&CompositeKey::generate()),
            label: "laptop".into(),
            protection: None,
            attestation: None,
        }
    }

    #[test]
    fn fingerprints_have_five_groups_and_depend_on_every_key() {
        let device = record();
        let print = device.fingerprint();
        assert_eq!(print.len(), 44);
        assert_eq!(print.split(' ').count(), 5);
        assert!(print.split(' ').all(|group| group.len() == 8));
        let mut other = device.clone();
        other.signing_key = Signer::public_key(&CompositeKey::generate());
        assert_ne!(other.fingerprint(), print);
        let mut other = device.clone();
        other.recipient.push('x');
        assert_ne!(other.fingerprint(), print);
        let mut other = device.clone();
        other.kind = DeviceKind::Hpke;
        assert_ne!(other.fingerprint(), print);
        let mut digest = Sha256::new();
        digest.update(b"age\0");
        digest.update(device.recipient.as_bytes());
        digest.update(b"\0mldsa87-p384\0");
        digest.update(device.signing_key.bytes());
        assert_eq!(print, groups(&digest.finalize()));
    }

    #[test]
    fn a_malformed_signing_key_is_refused() {
        let mut device = record();
        device.validate().unwrap();
        let mut bytes = device.signing_key.bytes().to_vec();
        bytes.pop();
        device.signing_key = PublicKey::MlDsa87P384(Bytes(bytes));
        assert!(device.validate().is_err());
    }

    #[test]
    fn the_fingerprint_ignores_label_and_identifiers() {
        let device = record();
        let mut other = device.clone();
        other.label = "renamed".into();
        other.id = Id::random();
        assert_eq!(other.fingerprint(), device.fingerprint());
    }

    #[test]
    fn age_recipients_are_checked_for_shape() {
        assert!(validate_recipient(DeviceKind::Age, &record().recipient).is_ok());
        assert!(validate_recipient(DeviceKind::Age, "ssh-ed25519 AAAAC3Nza").is_ok());
        assert!(validate_recipient(DeviceKind::Age, "age1yubikey1qabc").is_ok());
        assert!(validate_recipient(DeviceKind::Age, "").is_err());
        assert!(validate_recipient(DeviceKind::Age, "pgp key").is_err());
        assert!(validate_recipient(DeviceKind::Age, "age1\nage1").is_err());
        assert!(validate_recipient(DeviceKind::Age, &"age1".repeat(600)).is_err());
    }

    #[test]
    fn post_quantum_recipients_are_x_wing_keys_and_pq_age_recipients() {
        assert!(post_quantum(
            DeviceKind::Hpke,
            &b64(&[7; XWING_PUBLIC_KEY_LEN])
        ));
        assert!(!post_quantum(DeviceKind::Hpke, &b64(&[7; 32])));
        assert!(validate_recipient(DeviceKind::Hpke, &b64(&[7; XWING_PUBLIC_KEY_LEN])).is_ok());
        assert!(validate_recipient(DeviceKind::Hpke, &b64(&[7; 1215])).is_err());
        assert!(post_quantum(DeviceKind::Age, "age1pq1qqqqzzz"));
        assert!(post_quantum(DeviceKind::Age, "age1tagpq1qqqqzzz"));
        assert!(!post_quantum(DeviceKind::Age, "age1tag1qqqqzzz"));
        assert!(!post_quantum(DeviceKind::Age, "age1yubikey1qqqqzzz"));
        assert!(!post_quantum(
            DeviceKind::Age,
            "age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p"
        ));
        assert!(!post_quantum(
            DeviceKind::Age,
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHsKLqeplhpW+uObz5dvMgjz1OxfM/XXUB+VHtZ6isGN"
        ));
        assert!(!post_quantum(DeviceKind::Age, "age1pq"));
    }

    #[test]
    fn hpke_recipients_are_32_byte_keys() {
        assert!(validate_recipient(DeviceKind::Hpke, &b64(&[5; 32])).is_ok());
        assert!(validate_recipient(DeviceKind::Hpke, &b64(&[5; 31])).is_err());
        assert!(validate_recipient(DeviceKind::Hpke, "age1abc").is_err());
    }

    #[test]
    fn labels_must_be_present_short_and_printable() {
        let mut device = record();
        device.validate().unwrap();
        device.label = " ".into();
        assert!(device.validate().is_err());
        device.label = "a\u{7}b".into();
        assert!(device.validate().is_err());
        device.label = "x".repeat(MAX_LABEL_LEN + 1);
        assert!(device.validate().is_err());
    }

    #[test]
    fn recovery_identifiers_are_stable_per_recipient() {
        assert_eq!(recovery_id("age1abc"), recovery_id("age1abc"));
        assert_ne!(recovery_id("age1abc"), recovery_id("age1abd"));
    }

    #[test]
    fn kinds_serialize_lowercase() {
        assert_eq!(
            serde_json::to_string(&DeviceKind::Hpke).unwrap(),
            "\"hpke\""
        );
        assert_eq!(
            serde_json::from_str::<DeviceKind>("\"age\"").unwrap(),
            DeviceKind::Age
        );
    }

    #[test]
    fn a_yubikey_recipient_names_its_point() {
        let recipient = "age1yubikey1qwsty007m06gpd0cky5ccern8v5tmg8m3n5ec7c64s9n8hzlaqrv6u3njvu";
        assert!(yubikey_agreement_key(DeviceKind::Age, recipient).is_some());
        assert!(yubikey_agreement_key(DeviceKind::Hpke, recipient).is_none());
        assert!(
            yubikey_agreement_key(
                DeviceKind::Age,
                "age1qyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqs3290gq"
            )
            .is_none()
        );
    }
}
