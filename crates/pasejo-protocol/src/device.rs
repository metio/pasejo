// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! Devices: the installations that hold signing keys and receive wrapped
//! epoch keys.

use std::fmt::{self, Write as _};
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::Error;
use crate::encoding::{Hash, Id, unb64};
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
/// Length of the ML-KEM-768 encapsulation key an X-Wing public key starts
/// with.
const MLKEM_PUBLIC_KEY_LEN: usize = 1184;
/// Lengths of a P-256 key's SEC1 point.
const P256_COMPRESSED_LEN: usize = 33;
const P256_UNCOMPRESSED_LEN: usize = 65;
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

    /// The full SHA-256 digest whose start the fingerprint and the approval
    /// code show. A `member.workload` entry lists a machine's devices by it.
    /// It covers kind, recipient and signing key, and neither label,
    /// protection nor attestation.
    #[must_use]
    pub fn digest(&self) -> Hash {
        digest(self.kind, &self.recipient, &self.signing_key)
    }

    /// The approval code people type instead of the fingerprint: its first
    /// 80 bits in another spelling. See [`approval_code`].
    #[must_use]
    pub fn approval_code(&self) -> String {
        approval_code(self.kind, &self.recipient, &self.signing_key)
    }

    /// Whether `typed` confirms this record: it is the whole fingerprint,
    /// whatever its spacing and case, or the whole approval code, whatever
    /// its case, spaces and dashes, with `O` read as `0` and `I` and `L` as
    /// `1`. Nothing shorter confirms a record.
    #[must_use]
    pub fn confirmed_by(&self, typed: &str) -> bool {
        let digest = record_digest(self.kind, &self.recipient, &self.signing_key);
        let fingerprint: String = typed
            .chars()
            .filter(|c| !c.is_whitespace())
            .map(|c| c.to_ascii_lowercase())
            .collect();
        if fingerprint == compact_fingerprint(&digest) {
            return true;
        }
        let code: String = typed
            .chars()
            .filter(|c| !c.is_whitespace() && *c != '-')
            .map(|c| match c.to_ascii_uppercase() {
                'O' => '0',
                'I' | 'L' => '1',
                other => other,
            })
            .collect();
        code == code_characters(&digest)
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

/// Checks that an age recipient decodes: its Bech32 checksum, and for
/// `age1…` and `age1pq1…` the padding and the length of the key.
///
/// A plugin's recipient passes on its checksum, since only the plugin knows
/// its key format, and an SSH recipient on its shape, since it carries no
/// checksum.
///
/// # Errors
///
/// Fails for a recipient that is malformed or does not decode.
pub fn check_age_recipient(recipient: &str) -> Result<(), Error> {
    validate_recipient(DeviceKind::Age, recipient)?;
    if recipient.starts_with("ssh-") || age_key_decodes(recipient) {
        Ok(())
    } else {
        Err(Error::Invalid("age recipient"))
    }
}

fn age_key_decodes(recipient: &str) -> bool {
    let Some((prefix, key)) = age_recipient(recipient) else {
        return false;
    };
    let length = match prefix.as_str() {
        "age" => X25519_PUBLIC_KEY_LEN,
        "age1pq" => XWING_PUBLIC_KEY_LEN,
        _ => return true,
    };
    key.is_some_and(|key| key.len() == length)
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
            let (prefix, key) = age_recipient(recipient)?;
            if prefix != "age" {
                return None;
            }
            key?
        }
    };
    bytes.try_into().ok()
}

/// Bech32 without its 1023-character limit, as age encodes `age1pq1…` and
/// `age1tagpq1…` recipients.
// A marker without values, like the checksums of the bech32 crate.
#[allow(clippy::empty_enums)]
pub(crate) enum AgeBech32 {}

/// The lowercase human-readable part of an age `recipient` and the bytes it
/// carries, or `None` in their place when leftover bits are set, so a key has
/// one spelling. SSH recipients and strings that are no Bech32 have neither.
fn age_recipient(recipient: &str) -> Option<(String, Option<Vec<u8>>)> {
    let checked = bech32::primitives::decode::CheckedHrpstring::new::<AgeBech32>(recipient).ok()?;
    let padded = checked.validate_segwit_padding().is_ok();
    Some((
        checked.hrp().as_str().to_ascii_lowercase(),
        padded.then(|| checked.byte_iter().collect()),
    ))
}

impl bech32::Checksum for AgeBech32 {
    type MidstateRepr = <bech32::Bech32 as bech32::Checksum>::MidstateRepr;
    type CorrectionField = <bech32::Bech32 as bech32::Checksum>::CorrectionField;

    const ROOT_GENERATOR: Self::CorrectionField = bech32::Bech32::ROOT_GENERATOR;
    const ROOT_EXPONENTS: core::ops::RangeInclusive<usize> = bech32::Bech32::ROOT_EXPONENTS;
    const CODE_LENGTH: usize = usize::MAX;
    const CHECKSUM_LENGTH: usize = bech32::Bech32::CHECKSUM_LENGTH;
    const GENERATOR_SH: [Self::MidstateRepr; 5] = bech32::Bech32::GENERATOR_SH;
    const TARGET_RESIDUE: Self::MidstateRepr = bech32::Bech32::TARGET_RESIDUE;
}

/// The halves of the X-Wing key behind `recipient`: the ML-KEM-768
/// encapsulation key and the X25519 public key of an X-Wing HPKE device or
/// an `age1pq1…` recipient. Every other recipient has none.
#[must_use]
pub fn xwing_halves(kind: DeviceKind, recipient: &str) -> Option<(Vec<u8>, [u8; 32])> {
    let mut mlkem = match kind {
        DeviceKind::Hpke => unb64(recipient).ok()?,
        DeviceKind::Age => {
            let (prefix, key) = age_recipient(recipient)?;
            if prefix != "age1pq" {
                return None;
            }
            key?
        }
    };
    if mlkem.len() != XWING_PUBLIC_KEY_LEN {
        return None;
    }
    let x25519 = mlkem.split_off(MLKEM_PUBLIC_KEY_LEN).try_into().ok()?;
    Some((mlkem, x25519))
}

/// The P-256 key of an age-plugin-yubikey recipient.
///
/// `age1yubikey1…` and `age1tag1…` recipients carry its compressed point, a
/// hybrid `age1tagpq1…` one an ML-KEM-768 encapsulation key and then the
/// uncompressed point. The ML-KEM key is not checked here.
#[must_use]
pub fn yubikey_agreement_key(kind: DeviceKind, recipient: &str) -> Option<p256::PublicKey> {
    if kind != DeviceKind::Age {
        return None;
    }
    let (prefix, data) = age_recipient(recipient)?;
    let data = data?;
    let point = match prefix.as_str() {
        "age1yubikey" | "age1tag" if data.len() == P256_COMPRESSED_LEN => data.as_slice(),
        "age1tagpq" if data.len() == MLKEM_PUBLIC_KEY_LEN + P256_UNCOMPRESSED_LEN => {
            &data[MLKEM_PUBLIC_KEY_LEN..]
        }
        _ => return None,
    };
    p256::PublicKey::from_sec1_bytes(point).ok()
}

/// The digest behind a record's fingerprint and approval code.
fn record_digest(kind: DeviceKind, recipient: &str, signing_key: &PublicKey) -> [u8; 32] {
    let mut digest = Sha256::new();
    digest.update(kind.label().as_bytes());
    digest.update([0]);
    digest.update(recipient.as_bytes());
    digest.update([0]);
    digest.update(signing_key.algorithm().as_bytes());
    digest.update([0]);
    digest.update(signing_key.bytes());
    digest.finalize().into()
}

/// See [`DeviceRecord::digest`].
#[must_use]
pub fn digest(kind: DeviceKind, recipient: &str, signing_key: &PublicKey) -> Hash {
    Hash(record_digest(kind, recipient, signing_key))
}

/// See [`DeviceRecord::fingerprint`].
#[must_use]
pub fn fingerprint(kind: DeviceKind, recipient: &str, signing_key: &PublicKey) -> String {
    groups(&record_digest(kind, recipient, signing_key))
}

/// The fingerprint a device grant's approval page shows for the signing key:
/// the first 20 bytes of the SHA-256 of the composite public key, grouped
/// like a device fingerprint.
///
/// A pending grant holds no recipient, so this differs from
/// [`DeviceRecord::fingerprint`], which approvers compare when they admit a
/// device to an organization.
#[must_use]
pub fn key_fingerprint(key: &PublicKey) -> String {
    groups(&Sha256::digest(key.bytes()))
}

/// The first 10 bytes of the fingerprint in Crockford's base32, as four
/// groups of four characters.
///
/// 80 bits keep a forged device out of reach: matching a given code takes
/// about 2^80 hashes.
#[must_use]
pub fn approval_code(kind: DeviceKind, recipient: &str, signing_key: &PublicKey) -> String {
    let characters = code_characters(&record_digest(kind, recipient, signing_key));
    let mut text = String::with_capacity(19);
    for (index, character) in characters.chars().enumerate() {
        if index > 0 && index % 4 == 0 {
            text.push('-');
        }
        text.push(character);
    }
    text
}

/// Crockford's base32 alphabet: no `I`, `L`, `O` or `U`.
const CROCKFORD: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// The 16 characters of an approval code, five bits each.
fn code_characters(digest: &[u8; 32]) -> String {
    digest[..10]
        .chunks(5)
        .flat_map(|chunk| {
            let bits = chunk
                .iter()
                .fold(0_u64, |bits, byte| (bits << 8) | u64::from(*byte));
            (0..8)
                .rev()
                .map(move |place| char::from(CROCKFORD[(bits >> (place * 5) & 31) as usize]))
        })
        .collect()
}

/// The fingerprint's 40 hexadecimal digits without spaces.
fn compact_fingerprint(digest: &[u8; 32]) -> String {
    groups(digest).replace(' ', "")
}

/// A device digest as people read it: 64 lowercase hexadecimal digits.
#[must_use]
pub fn digest_text(digest: &Hash) -> String {
    digest
        .0
        .iter()
        .fold(String::with_capacity(64), |mut text, byte| {
            let _ = write!(text, "{byte:02x}");
            text
        })
}

/// Reads a whole device digest, whatever its spacing and case. `None` for
/// anything but 64 hexadecimal digits.
#[must_use]
pub fn parse_digest(typed: &str) -> Option<Hash> {
    let digits: Vec<u8> = typed
        .chars()
        .filter(|c| !c.is_whitespace())
        .map(|c| c.to_digit(16).and_then(|digit| u8::try_from(digit).ok()))
        .collect::<Option<_>>()?;
    let bytes: Vec<u8> = digits
        .as_chunks::<2>()
        .0
        .iter()
        .map(|[high, low]| high << 4 | low)
        .collect();
    (digits.len() == 64)
        .then(|| bytes.try_into().ok())
        .flatten()
        .map(Hash)
}

/// What the QR code of a new device carries: the organization it asks to
/// join, its identifier and its whole fingerprint, so an approver's camera
/// compares all 160 bits.
///
/// Written as `pasejo-approve:1:<org>:<device>:<40 lowercase hex digits>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalLink {
    pub org: Id,
    pub device: Id,
    /// The fingerprint's 40 lowercase hexadecimal digits.
    pub fingerprint: String,
}

const APPROVAL_LINK_PREFIX: &str = "pasejo-approve:1:";

impl ApprovalLink {
    /// The link of `record`, which asks to join `org`.
    #[must_use]
    pub fn for_record(org: Id, record: &DeviceRecord) -> Self {
        Self::new(
            org,
            record.id,
            record.kind,
            &record.recipient,
            &record.signing_key,
        )
    }

    /// The link of the device `device` with these keys.
    #[must_use]
    pub fn new(
        org: Id,
        device: Id,
        kind: DeviceKind,
        recipient: &str,
        signing_key: &PublicKey,
    ) -> Self {
        Self {
            org,
            device,
            fingerprint: compact_fingerprint(&record_digest(kind, recipient, signing_key)),
        }
    }

    /// Whether the link names `record` in `org` and carries its
    /// fingerprint.
    #[must_use]
    pub fn confirms(&self, org: Id, record: &DeviceRecord) -> bool {
        self.org == org && self.device == record.id && record.confirmed_by(&self.fingerprint)
    }
}

impl fmt::Display for ApprovalLink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{APPROVAL_LINK_PREFIX}{}:{}:{}",
            self.org, self.device, self.fingerprint
        )
    }
}

impl FromStr for ApprovalLink {
    type Err = Error;

    fn from_str(text: &str) -> Result<Self, Error> {
        let parse = || {
            let mut fields = text.strip_prefix(APPROVAL_LINK_PREFIX)?.split(':');
            let link = Self {
                org: fields.next()?.parse().ok()?,
                device: fields.next()?.parse().ok()?,
                fingerprint: fields.next()?.to_owned(),
            };
            let digits = link.fingerprint.len() == 40
                && link
                    .fingerprint
                    .bytes()
                    .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'));
            // The identifiers have one spelling, so the link does too.
            (digits && fields.next().is_none() && link.to_string() == text).then_some(link)
        };
        parse().ok_or(Error::Invalid("approval link"))
    }
}

/// An organization's fingerprint: the first 20 bytes of its genesis entry's
/// hash, grouped like a device fingerprint. Members compare it over another
/// channel when they join.
#[must_use]
pub fn org_fingerprint(genesis: &Hash) -> String {
    groups(&genesis.0)
}

/// What a person joining an organization was given to recognize it by: its
/// whole genesis hash, or the fingerprint [`org_fingerprint`] prints.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OrgFingerprint(Form);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Form {
    Whole(Hash),
    Printed([u8; 20]),
}

impl OrgFingerprint {
    /// Whether the organization whose genesis entry hashes to `genesis` is
    /// the one meant.
    #[must_use]
    pub fn matches(&self, genesis: &Hash) -> bool {
        match &self.0 {
            Form::Whole(hash) => hash == genesis,
            Form::Printed(digits) => genesis.0.starts_with(digits),
        }
    }
}

/// Reads a whole hash, or exactly 40 hexadecimal digits of either case once
/// white space is removed. Any other character is refused rather than
/// dropped, so text that only contains a fingerprint is none.
impl FromStr for OrgFingerprint {
    type Err = Error;

    fn from_str(text: &str) -> Result<Self, Error> {
        if let Ok(hash) = text.trim().parse() {
            return Ok(Self(Form::Whole(hash)));
        }
        let digits: Option<Vec<u8>> = text
            .chars()
            .filter(|c| !c.is_whitespace())
            .map(|c| c.to_digit(16).and_then(|digit| u8::try_from(digit).ok()))
            .collect();
        let digits = digits
            .filter(|digits| digits.len() == 40)
            .ok_or(Error::Invalid("organization fingerprint"))?;
        let mut bytes = [0u8; 20];
        for (byte, [high, low]) in bytes.iter_mut().zip(digits.as_chunks().0) {
            *byte = high << 4 | low;
        }
        Ok(Self(Form::Printed(bytes)))
    }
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
    use crate::composite::{CompositeKey, EcdsaKey, MlDsaKey};
    use crate::encoding::{Bytes, b64};
    use crate::envelope::Signer;

    #[test]
    fn org_fingerprints_group_the_genesis_hash() {
        let hash = Hash(core::array::from_fn(|index| {
            u8::try_from(index).unwrap_or(0)
        }));
        assert_eq!(
            org_fingerprint(&hash),
            "00010203 04050607 08090a0b 0c0d0e0f 10111213"
        );
    }

    #[test]
    fn an_organization_is_recognized_by_its_hash_or_its_printed_fingerprint() {
        let hash = Hash(crate::encoding::random());
        let print = org_fingerprint(&hash);
        // Equal to `hash` in the 20 bytes the fingerprint prints.
        let mut twin = hash;
        twin.0[31] ^= 1;
        let mut other = hash;
        other.0[19] ^= 1;
        let whole: OrgFingerprint = format!(" {hash}\n").parse().unwrap();
        assert!(whole.matches(&hash));
        assert!(!whole.matches(&twin) && !whole.matches(&other));
        for text in [
            print.clone(),
            print.to_uppercase(),
            print.replace(' ', ""),
            print.replace(' ', "\r\n"),
            format!("\t{print} "),
        ] {
            let printed: OrgFingerprint = text.parse().unwrap();
            assert!(printed.matches(&hash) && printed.matches(&twin), "{text:?}");
            assert!(!printed.matches(&other), "{text:?}");
        }
    }

    #[test]
    fn text_that_only_contains_an_organization_fingerprint_is_refused() {
        let print = org_fingerprint(&Hash([0xab; 32]));
        let hash = Hash([0xab; 32]).to_string();
        for text in [
            String::new(),
            print[..print.len() - 1].to_owned(),
            format!("{print}a"),
            print.replacen('a', "g", 1),
            format!("{print}."),
            print.replace(' ', ":"),
            format!("fingerprint: {print}"),
            hash[..hash.len() - 1].to_owned(),
            format!("{} {}", &hash[..20], &hash[20..]),
        ] {
            assert!(text.parse::<OrgFingerprint>().is_err(), "{text:?}");
        }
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
    fn key_fingerprints_have_five_groups_and_cover_the_key_alone() {
        let device = record();
        let key = &device.signing_key;
        let print = key_fingerprint(key);
        assert_eq!(print.split(' ').count(), 5);
        assert!(print.split(' ').all(|group| group.len() == 8));
        assert_eq!(print, groups(&Sha256::digest(key.bytes())));
        assert_ne!(print, fingerprint(device.kind, &device.recipient, key));
    }

    #[test]
    fn the_approval_code_spells_the_first_80_bits_of_the_fingerprint() {
        let device = record();
        let code = device.approval_code();
        let groups: Vec<&str> = code.split('-').collect();
        assert_eq!(groups.len(), 4, "{code}");
        assert!(groups.iter().all(|group| group.len() == 4), "{code}");
        let bits = code
            .bytes()
            .filter(|byte| *byte != b'-')
            .fold(0_u128, |bits, byte| {
                let value = CROCKFORD.iter().position(|c| *c == byte).unwrap();
                (bits << 5) | u128::try_from(value).unwrap()
            });
        let digits = device.fingerprint().replace(' ', "");
        assert_eq!(format!("{bits:020x}"), digits[..20]);
    }

    #[test]
    fn known_digests_have_known_codes() {
        let mut digest = [0_u8; 32];
        assert_eq!(code_characters(&digest), "0000000000000000");
        digest[4] = 1;
        digest[5] = 0xff;
        assert_eq!(code_characters(&digest), "00000001ZW000000");
    }

    #[test]
    fn a_record_is_confirmed_by_its_whole_fingerprint_or_code() {
        let device = record();
        let print = device.fingerprint();
        let code = device.approval_code();
        for typed in [
            print.clone(),
            print.to_uppercase(),
            print.replace(' ', ""),
            format!("  {print}\n"),
            code.clone(),
            code.to_lowercase(),
            code.replace('-', ""),
            code.replace('-', " "),
        ] {
            assert!(device.confirmed_by(&typed), "{typed} for {print} {code}");
        }
        let other = DeviceRecord {
            signing_key: Signer::public_key(&CompositeKey::generate()),
            ..device.clone()
        };
        for typed in [
            String::new(),
            " - ".into(),
            print[..43].to_owned(),
            print[..22].to_owned(),
            code[..18].to_owned(),
            format!("{code}0"),
            format!("{print}0"),
            other.fingerprint(),
            other.approval_code(),
        ] {
            assert!(!device.confirmed_by(&typed), "{typed} for {print} {code}");
        }
    }

    #[test]
    fn look_alike_characters_of_a_code_count_as_its_digits() {
        let key = CompositeKey {
            ml_dsa: MlDsaKey::from_seed(&[5; 32]),
            ecdsa: EcdsaKey::from_scalar(&[5; 48]).unwrap(),
        };
        let device = DeviceRecord {
            signing_key: key.public_key(),
            ..record()
        };
        assert_eq!(device.approval_code(), "6MG1-DA22-31Z6-TJB0");
        for typed in [
            "6MG1-DA22-31Z6-TJBO",
            "6mg1-da22-31z6-tjbo",
            "6MGI-DA22-3IZ6-TJB0",
            "6mgi-da22-3iz6-tjb0",
            "6MGL-DA22-3LZ6-TJB0",
            "6mgl-da22-3lz6-tjb0",
        ] {
            assert!(device.confirmed_by(typed), "{typed}");
        }
        for typed in ["6MG0-DA22-31Z6-TJB0", "6MG1-DA22-31Z6-TJBQ"] {
            assert!(!device.confirmed_by(typed), "{typed}");
        }
    }

    #[test]
    fn approval_links_round_trip_and_are_read_strictly() {
        let device = record();
        let org = Id::random();
        let link = ApprovalLink::for_record(org, &device);
        let text = link.to_string();
        assert_eq!(text.parse::<ApprovalLink>().unwrap(), link);
        assert!(link.confirms(org, &device));
        assert!(!link.confirms(Id::random(), &device));
        assert!(!link.confirms(
            org,
            &DeviceRecord {
                id: Id::random(),
                ..device.clone()
            }
        ));
        assert!(!link.confirms(
            org,
            &DeviceRecord {
                signing_key: Signer::public_key(&CompositeKey::generate()),
                ..device
            }
        ));
        let print = &link.fingerprint;
        for malformed in [
            String::new(),
            text.replace("approve:1:", "approve:2:"),
            text[..text.len() - 1].to_owned(),
            format!("{text}0"),
            format!("{text}:"),
            format!("{text}:extra"),
            format!(" {text}"),
            text.replace(print.as_str(), &"A".repeat(40)),
            text.replace(&org.to_string(), "nope"),
        ] {
            assert!(malformed.parse::<ApprovalLink>().is_err(), "{malformed}");
        }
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

    /// An `hrp` recipient over `data`, as age encodes long ones.
    fn long_bech32(hrp: &str, data: &[u8]) -> String {
        bech32::encode_lower::<AgeBech32>(bech32::Hrp::parse(hrp).unwrap(), data).unwrap()
    }

    fn xwing_key() -> Vec<u8> {
        let mut key = vec![3; MLKEM_PUBLIC_KEY_LEN];
        key.extend([4; 32]);
        key
    }

    #[test]
    fn the_unlimited_bech32_checksum_is_consistent() {
        <AgeBech32 as bech32::Checksum>::sanity_check();
    }

    #[test]
    fn an_x_wing_key_splits_into_its_halves() {
        let halves = Some((vec![3; MLKEM_PUBLIC_KEY_LEN], [4; 32]));
        let recipient = long_bech32("age1pq", &xwing_key());
        assert_eq!(xwing_halves(DeviceKind::Age, &recipient), halves);
        assert_eq!(
            xwing_halves(DeviceKind::Age, &recipient.to_ascii_uppercase()),
            halves
        );
        assert_eq!(xwing_halves(DeviceKind::Hpke, &b64(&xwing_key())), halves);
        assert_eq!(xwing_halves(DeviceKind::Hpke, &recipient), None);
    }

    #[cfg(feature = "age")]
    #[test]
    fn a_recipient_age_generated_splits_into_its_halves() {
        let recipient = age::pq::Identity::generate().to_public().to_string();
        let (mut key, x25519) = xwing_halves(DeviceKind::Age, &recipient).unwrap();
        assert_eq!(key.len(), MLKEM_PUBLIC_KEY_LEN);
        key.extend(x25519);
        assert_eq!(long_bech32("age1pq", &key), recipient);
    }

    #[test]
    fn a_recipient_without_an_x_wing_key_has_no_halves() {
        let recipient = long_bech32("age1pq", &xwing_key());
        let mut broken = recipient.clone();
        let last = if broken.pop() == Some('q') { 'p' } else { 'q' };
        broken.push(last);
        let mut mixed = recipient;
        mixed.replace_range(..1, "A");
        for refused in [
            broken,
            mixed,
            long_bech32("age1tagpq", &xwing_key()),
            long_bech32("age", &xwing_key()),
            long_bech32("age1pq", &xwing_key()[1..]),
            long_bech32("age1pq", &[4; 32]),
            record().recipient,
        ] {
            assert_eq!(xwing_halves(DeviceKind::Age, &refused), None, "{refused}");
        }
        for length in [32, 1215, 1217] {
            assert_eq!(xwing_halves(DeviceKind::Hpke, &b64(&vec![7; length])), None);
        }
    }

    #[test]
    fn an_x_wing_recipient_with_leftover_bits_is_refused() {
        use bech32::primitives::iter::{ByteIterExt as _, Fe32IterExt as _};
        // 1216 bytes leave two padding bits in the last character.
        let mut characters: Vec<bech32::Fe32> =
            xwing_key().iter().copied().bytes_to_fes().collect();
        let last = characters.pop().unwrap();
        characters.push(bech32::Fe32::try_from(last.to_u8() | 1).unwrap());
        let hrp = bech32::Hrp::parse("age1pq").unwrap();
        let recipient: String = characters
            .into_iter()
            .with_checksum::<AgeBech32>(&hrp)
            .chars()
            .collect();
        assert_eq!(xwing_halves(DeviceKind::Age, &recipient), None);
    }

    /// Two recipients age generated and one an age plugin did.
    const X25519: &str = "age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p";
    const YUBIKEY: &str = "age1yubikey1qwsty007m06gpd0cky5ccern8v5tmg8m3n5ec7c64s9n8hzlaqrv6u3njvu";
    const SSH: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHsKLqeplhpW+uObz5dvMgjz1OxfM/XXUB+VHtZ6isGN";

    #[test]
    fn a_recipient_that_decodes_passes_the_check() {
        let xwing = long_bech32("age1pq", &xwing_key());
        for recipient in [X25519, &xwing, YUBIKEY, SSH] {
            assert!(check_age_recipient(recipient).is_ok(), "{recipient}");
        }
    }

    #[test]
    fn a_recipient_with_any_character_changed_fails_the_check() {
        for recipient in [X25519, YUBIKEY, &long_bech32("age1pq", &xwing_key())] {
            let data = recipient.rfind('1').unwrap() + 1;
            for at in data..recipient.len() {
                let mut changed = recipient.to_owned();
                let other = if &recipient[at..=at] == "q" { "p" } else { "q" };
                changed.replace_range(at..=at, other);
                assert!(check_age_recipient(&changed).is_err(), "{changed}");
            }
        }
    }

    #[test]
    fn a_recipient_that_does_not_decode_fails_the_check() {
        for refused in [
            &X25519[..X25519.len() - 1],
            &format!("{X25519}{X25519}"),
            &X25519.to_ascii_uppercase(),
            &format!(" {X25519}"),
            &long_bech32("age", &[7; 31]),
            &long_bech32("age", &xwing_key()),
            &long_bech32("age1pq", &[7; 32]),
            &long_bech32("age1pq", &xwing_key()[1..]),
            "age1hello, this is not a key",
            "age1pq1nonsense",
            "",
        ] {
            assert!(check_age_recipient(refused).is_err(), "{refused}");
        }
    }

    #[test]
    fn an_agreement_key_is_read_from_bech32_only() {
        assert!(agreement_key(DeviceKind::Age, X25519).is_some());
        assert!(agreement_key(DeviceKind::Age, YUBIKEY).is_none());
        let hrp = bech32::Hrp::parse("age").unwrap();
        let bech32m = bech32::encode::<bech32::Bech32m>(hrp, &[7; 32]).unwrap();
        assert!(agreement_key(DeviceKind::Age, &bech32m).is_none());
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

    /// The key of `YUBIKEY`, and its compressed and uncompressed points.
    fn yubikey_points() -> (p256::PublicKey, Vec<u8>, Vec<u8>) {
        use p256::elliptic_curve::sec1::ToEncodedPoint as _;
        let key = yubikey_agreement_key(DeviceKind::Age, YUBIKEY).unwrap();
        (
            key,
            key.to_encoded_point(true).as_bytes().to_vec(),
            key.to_encoded_point(false).as_bytes().to_vec(),
        )
    }

    fn hybrid(point: &[u8]) -> Vec<u8> {
        [&[3; MLKEM_PUBLIC_KEY_LEN], point].concat()
    }

    #[test]
    fn the_three_encodings_of_a_yubikey_recipient_name_the_same_key() {
        let (key, compressed, uncompressed) = yubikey_points();
        for recipient in [
            long_bech32("age1yubikey", &compressed),
            long_bech32("age1tag", &compressed),
            long_bech32("age1tagpq", &hybrid(&uncompressed)),
        ] {
            for spelled in [recipient.clone(), recipient.to_ascii_uppercase()] {
                assert_eq!(yubikey_agreement_key(DeviceKind::Age, &spelled), Some(key));
                assert_eq!(yubikey_agreement_key(DeviceKind::Hpke, &spelled), None);
            }
        }
    }

    #[test]
    fn a_malformed_yubikey_recipient_names_no_key() {
        use bech32::primitives::iter::{ByteIterExt as _, Fe32IterExt as _};
        let (_, compressed, uncompressed) = yubikey_points();
        let recipient = long_bech32("age1tagpq", &hybrid(&uncompressed));
        let mut broken = recipient.clone();
        let last = if broken.pop() == Some('q') { 'p' } else { 'q' };
        broken.push(last);
        let mut mixed = recipient;
        mixed.replace_range(..1, "A");
        // 33 bytes leave one padding bit in the last character.
        let mut characters: Vec<bech32::Fe32> = compressed.iter().copied().bytes_to_fes().collect();
        let last = characters.pop().unwrap();
        characters.push(bech32::Fe32::try_from(last.to_u8() | 1).unwrap());
        let leftover: String = characters
            .into_iter()
            .with_checksum::<AgeBech32>(&bech32::Hrp::parse("age1yubikey").unwrap())
            .chars()
            .collect();
        let mut off_curve = uncompressed.clone();
        *off_curve.last_mut().unwrap() ^= 1;
        let whole = hybrid(&uncompressed);
        for refused in [
            broken,
            mixed,
            leftover,
            long_bech32("age1tagpq", &whole[1..]),
            long_bech32("age1tagpq", &[whole.as_slice(), &[0]].concat()),
            long_bech32("age1tagpq", &hybrid(&compressed)),
            long_bech32("age1tagpq", &hybrid(&off_curve)),
            long_bech32("age1yubikey", &uncompressed),
            long_bech32("age1tag", &uncompressed),
            long_bech32("age1pq", &whole),
            long_bech32("age1pq", &xwing_key()),
            bech32::encode::<bech32::Bech32m>(
                bech32::Hrp::parse("age1yubikey").unwrap(),
                &compressed,
            )
            .unwrap(),
        ] {
            assert_eq!(
                yubikey_agreement_key(DeviceKind::Age, &refused),
                None,
                "{refused}"
            );
        }
    }
}
