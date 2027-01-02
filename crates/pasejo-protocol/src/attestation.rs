// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! Hardware attestations of device keys, verified against bundled anchors.
//!
//! Android Key Attestation chains are checked against Google's roots and
//! revocation list, YubiKey PIV attestations against Yubico's anchors.
//!
//! A chain proves where its leaf key was generated and what the bootloader
//! reported at that moment. It proves nothing about the code running now.

pub mod requirement;
pub mod revoked;
pub mod roots;
#[cfg(feature = "testing")]
pub mod testing;

use std::collections::BTreeSet;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use p256::ecdsa::signature::hazmat::PrehashVerifier;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256, Sha384};
use x509_cert::Certificate;
use x509_cert::der::{Decode, Encode};

/// The most certificates one chain may hold. Android chains hold four or
/// five.
pub const MAX_CHAIN: usize = 8;

/// The largest certificate this verifier reads, in bytes of DER.
pub const MAX_CERTIFICATE: usize = 4096;

const KEY_DESCRIPTION: &str = "1.3.6.1.4.1.11129.2.1.17";
const ECDSA_SHA256: &str = "1.2.840.10045.4.3.2";
const ECDSA_SHA384: &str = "1.2.840.10045.4.3.3";
const RSA_SHA256: &str = "1.2.840.113549.1.1.11";
const EC_PUBLIC_KEY: &str = "1.2.840.10045.2.1";
const RSA_ENCRYPTION: &str = "1.2.840.113549.1.1.1";
const P256: &str = "1.2.840.10045.3.1.7";
const P384: &str = "1.3.132.0.34";
const ED25519: &str = "1.3.101.112";
const X25519: &str = "1.3.101.110";
/// The PIN and touch policies of a key a YubiKey attests, which only its
/// PIV attestation certificates carry.
const PIV_POLICY: &str = "1.3.6.1.4.1.41482.3.8";
/// The certificates of a PIV attestation: the slot's and the YubiKey's own.
const PIV_CHAIN: usize = 2;

/// The attestation evidence of one device: per key, the chain as base64 DER
/// certificates, leaf first.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceAttestation {
    /// `android` for Android Key Attestation of both keys, `yubikey-piv`
    /// for a YubiKey PIV attestation of the agreement key alone.
    pub platform: String,
    /// Empty for `yubikey-piv`: the CLI's signing key lives in a file.
    pub signing: Vec<String>,
    pub agreement: Vec<String>,
}

/// Where a key lives, as its attestation reports it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecurityLevel {
    Software,
    TrustedEnvironment,
    /// A discrete secure element: Android's StrongBox, or a YubiKey.
    StrongBox,
}

/// The verified boot state the bootloader reported.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BootState {
    /// A locked bootloader verified the operating system with the
    /// manufacturer's key.
    Verified,
    /// A locked bootloader verified the operating system with a key the
    /// owner installed.
    SelfSigned,
    /// The bootloader is unlocked.
    Unverified,
    Failed,
}

/// The root of trust of an attested key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RootOfTrust {
    /// The verified boot key, for a self-signed state the SHA-256 of the
    /// owner's key.
    pub boot_key: Vec<u8>,
    pub locked: bool,
    pub state: BootState,
}

/// The algorithm of an attested leaf key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyAlgorithm {
    Ed25519,
    X25519,
    /// NIST P-256, the curve of age-plugin-yubikey identities.
    P256,
    /// NIST P-384, the curve of the ECDSA half of a device's signing key.
    P384,
    Other,
}

/// The platform whose chain attests a key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Platform {
    /// Android Key Attestation.
    Android,
    /// The PIV attestation of a YubiKey slot.
    YubiKeyPiv,
}

/// What a verified chain says about its leaf key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attested {
    pub platform: Platform,
    /// The weaker of the attestation's and the key store's security level.
    pub security: SecurityLevel,
    pub algorithm: KeyAlgorithm,
    /// The leaf's public key: 32 bytes for Ed25519 and X25519, a SEC1
    /// point for P-256 and P-384.
    pub key: Vec<u8>,
    pub challenge: Vec<u8>,
    /// Present when the secure hardware enforces it.
    pub root_of_trust: Option<RootOfTrust>,
}

/// Why a chain does not verify.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AttestationError {
    #[error("the chain is empty, too long, or holds a certificate that is too large")]
    Shape,
    #[error("certificate {0} is not base64 DER")]
    Encoding(usize),
    #[error("certificate {0} is not valid at the given time")]
    Expired(usize),
    #[error("certificate {0} is not signed by the next one")]
    Signature(usize),
    #[error("the chain does not end in a known root")]
    UnknownRoot,
    #[error("certificate {0} is revoked")]
    Revoked(usize),
    #[error("the leaf carries no key description, or one that does not parse")]
    KeyDescription,
    #[error("a certificate other than the leaf carries a key description")]
    MisplacedKeyDescription,
    #[error("the key was imported, not generated in the key store")]
    Imported,
    #[error("the platform {0} is unknown, or its evidence has the wrong shape")]
    Platform(String),
    #[error("the leaf is no YubiKey PIV attestation")]
    NotPiv,
    #[error(
        "a YubiKey PIV attestation holds two certificates, the slot's and the YubiKey's own from slot f9, not {0}"
    )]
    PivLength(usize),
    #[error("a certificate other than the leaf carries a PIN and touch policy")]
    MisplacedPivPolicy,
}

/// The trust anchors and revocations a verification uses.
#[derive(Debug, Clone)]
pub struct Anchors {
    roots: Vec<Vec<u8>>,
    revoked: BTreeSet<String>,
    /// The certificates that sign YubiKey PIV attestation certificates.
    /// They stay apart from `roots`, so a Yubico anchor never vouches for
    /// an Android chain and a Google root never for a YubiKey.
    yubico: Vec<Certificate>,
}

impl Anchors {
    /// The roots and revocation list bundled with this release. They age
    /// with the binary.
    #[must_use]
    pub fn bundled() -> Self {
        Self {
            roots: roots::GOOGLE
                .iter()
                .filter_map(|root| STANDARD.decode(root).ok())
                .filter_map(|der| {
                    Certificate::from_der(&der)
                        .ok()?
                        .tbs_certificate
                        .subject_public_key_info
                        .to_der()
                        .ok()
                })
                .collect(),
            revoked: revoked::GOOGLE
                .iter()
                .map(|serial| (*serial).to_owned())
                .collect(),
            yubico: roots::YUBICO_PIV
                .iter()
                .filter_map(|anchor| STANDARD.decode(anchor).ok())
                .filter_map(|der| Certificate::from_der(&der).ok())
                .collect(),
        }
    }

    /// Anchors trusting the given certificates (DER): `google` as roots of
    /// Android chains, `yubico` as signers of YubiKey PIV chains, with no
    /// revocations. Certificates that do not parse are left out.
    #[must_use]
    pub fn from_certificates(google: &[Vec<u8>], yubico: &[Vec<u8>]) -> Self {
        let parse = |list: &[Vec<u8>]| -> Vec<Certificate> {
            list.iter()
                .filter_map(|der| Certificate::from_der(der).ok())
                .collect()
        };
        Self {
            roots: parse(google)
                .iter()
                .filter_map(|root| root.tbs_certificate.subject_public_key_info.to_der().ok())
                .collect(),
            revoked: BTreeSet::new(),
            yubico: parse(yubico),
        }
    }

    /// These anchors with `serials` revoked as well, such as a fresher list
    /// a caller fetched.
    #[must_use]
    pub fn with_revoked<'a>(mut self, serials: impl IntoIterator<Item = &'a str>) -> Self {
        self.revoked
            .extend(serials.into_iter().map(str::to_ascii_lowercase));
        self
    }
}

/// Verifies an Android Key Attestation `chain` (base64 DER, leaf first) at
/// `now` (seconds since the Unix epoch) against `anchors`.
///
/// # Errors
///
/// Fails when any certificate is malformed, expired, revoked or not signed
/// by the next, when the last does not carry a bundled root's key, and when
/// the leaf's key description is missing, misplaced or reports an imported
/// key.
pub fn verify_android(
    chain: &[String],
    anchors: &Anchors,
    now: u64,
) -> Result<Attested, AttestationError> {
    let certificates = certificates(chain)?;
    let last = certificates.last().ok_or(AttestationError::Shape)?;
    let anchor = last
        .tbs_certificate
        .subject_public_key_info
        .to_der()
        .map_err(|_| AttestationError::UnknownRoot)?;
    if !anchors.roots.contains(&anchor) {
        return Err(AttestationError::UnknownRoot);
    }
    for (index, certificate) in certificates.iter().enumerate() {
        if !valid_at(certificate, now) {
            return Err(AttestationError::Expired(index));
        }
        if anchors.revoked.contains(&serial(
            certificate.tbs_certificate.serial_number.as_bytes(),
        )) {
            return Err(AttestationError::Revoked(index));
        }
        let issuer = certificates.get(index + 1).unwrap_or(certificate);
        if !signed_by(certificate, issuer) {
            return Err(AttestationError::Signature(index));
        }
        if index > 0 && extension(certificate, KEY_DESCRIPTION).is_some() {
            return Err(AttestationError::MisplacedKeyDescription);
        }
    }
    let leaf = &certificates[0];
    let description = extension(leaf, KEY_DESCRIPTION).ok_or(AttestationError::KeyDescription)?;
    let mut attested = parse_key_description(description)?;
    let spki = &leaf.tbs_certificate.subject_public_key_info;
    attested.algorithm = algorithm(leaf);
    attested.key = spki.subject_public_key.raw_bytes().to_vec();
    Ok(attested)
}

/// Verifies a YubiKey PIV attestation `chain` (base64 DER, leaf first).
///
/// The chain holds the attestation certificate of one slot and the
/// YubiKey's own attestation certificate from slot `f9`, which one of
/// Yubico's anchors signed. The YubiKey generated the leaf key itself; PIV
/// refuses to attest an imported key.
///
/// # Errors
///
/// Fails when the chain does not hold exactly these two certificates, when
/// one of them is malformed, expired or not signed by the next, when no
/// Yubico anchor signed the last, and when the PIN and touch policy is
/// missing from the leaf or stands on the certificate above it.
pub fn verify_piv(
    chain: &[String],
    anchors: &Anchors,
    now: u64,
) -> Result<Attested, AttestationError> {
    if chain.len() != PIV_CHAIN {
        return Err(AttestationError::PivLength(chain.len()));
    }
    let certificates = certificates(chain)?;
    for (index, certificate) in certificates.iter().enumerate() {
        if !valid_at(certificate, now) {
            return Err(AttestationError::Expired(index));
        }
        match certificates.get(index + 1) {
            Some(issuer) if !signed_by(certificate, issuer) => {
                return Err(AttestationError::Signature(index));
            }
            Some(_) => {}
            None => {
                if !anchors
                    .yubico
                    .iter()
                    .any(|anchor| valid_at(anchor, now) && signed_by(certificate, anchor))
                {
                    return Err(AttestationError::UnknownRoot);
                }
            }
        }
        if index > 0 && extension(certificate, PIV_POLICY).is_some() {
            return Err(AttestationError::MisplacedPivPolicy);
        }
    }
    let leaf = &certificates[0];
    let policy = extension(leaf, PIV_POLICY).ok_or(AttestationError::NotPiv)?;
    if policy.len() != 2 {
        return Err(AttestationError::NotPiv);
    }
    Ok(Attested {
        platform: Platform::YubiKeyPiv,
        security: SecurityLevel::StrongBox,
        algorithm: algorithm(leaf),
        key: leaf
            .tbs_certificate
            .subject_public_key_info
            .subject_public_key
            .raw_bytes()
            .to_vec(),
        challenge: Vec::new(),
        root_of_trust: None,
    })
}

/// The certificates of `chain`, with its shape checked.
fn certificates(chain: &[String]) -> Result<Vec<Certificate>, AttestationError> {
    if chain.is_empty() || chain.len() > MAX_CHAIN {
        return Err(AttestationError::Shape);
    }
    chain
        .iter()
        .enumerate()
        .map(|(index, text)| {
            let der = STANDARD
                .decode(text)
                .map_err(|_| AttestationError::Encoding(index))?;
            if der.len() > MAX_CERTIFICATE {
                return Err(AttestationError::Shape);
            }
            Certificate::from_der(&der).map_err(|_| AttestationError::Encoding(index))
        })
        .collect()
}

fn valid_at(certificate: &Certificate, now: u64) -> bool {
    let validity = &certificate.tbs_certificate.validity;
    let from = validity.not_before.to_unix_duration().as_secs();
    let until = validity.not_after.to_unix_duration().as_secs();
    from <= now && now <= until
}

fn algorithm(certificate: &Certificate) -> KeyAlgorithm {
    let spki = &certificate.tbs_certificate.subject_public_key_info;
    match spki.algorithm.oid.to_string().as_str() {
        ED25519 => KeyAlgorithm::Ed25519,
        X25519 => KeyAlgorithm::X25519,
        EC_PUBLIC_KEY
            if spki
                .algorithm
                .parameters
                .as_ref()
                .and_then(|parameters| {
                    parameters
                        .decode_as::<x509_cert::der::asn1::ObjectIdentifier>()
                        .ok()
                })
                .is_some_and(|curve| curve.to_string() == P256) =>
        {
            KeyAlgorithm::P256
        }
        EC_PUBLIC_KEY
            if spki
                .algorithm
                .parameters
                .as_ref()
                .and_then(|parameters| {
                    parameters
                        .decode_as::<x509_cert::der::asn1::ObjectIdentifier>()
                        .ok()
                })
                .is_some_and(|curve| curve.to_string() == P384) =>
        {
            KeyAlgorithm::P384
        }
        _ => KeyAlgorithm::Other,
    }
}

/// What a device's attestation says about its keys: the signing key's
/// attestation, absent where the platform cannot attest it, and the
/// agreement key's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verified {
    pub signing: Option<Attested>,
    pub agreement: Attested,
}

/// Verifies the chains of `attestation` at `now`.
///
/// # Errors
///
/// Fails for an unknown platform, for a `yubikey-piv` attestation that
/// carries a signing chain, and like [`verify_android`] and [`verify_piv`].
pub fn verify(
    attestation: &DeviceAttestation,
    anchors: &Anchors,
    now: u64,
) -> Result<Verified, AttestationError> {
    match attestation.platform.as_str() {
        "android" => Ok(Verified {
            signing: Some(verify_android(&attestation.signing, anchors, now)?),
            agreement: verify_android(&attestation.agreement, anchors, now)?,
        }),
        "yubikey-piv" if attestation.signing.is_empty() => Ok(Verified {
            signing: None,
            agreement: verify_piv(&attestation.agreement, anchors, now)?,
        }),
        _ => Err(AttestationError::Platform(attestation.platform.clone())),
    }
}

/// A serial number as Google's revocation list writes it.
fn serial(bytes: &[u8]) -> String {
    let digits = hex(bytes);
    let trimmed = digits.trim_start_matches('0');
    if trimmed.is_empty() {
        "0".to_owned()
    } else {
        trimmed.to_owned()
    }
}

fn signed_by(certificate: &Certificate, issuer: &Certificate) -> bool {
    let Ok(tbs) = certificate.tbs_certificate.to_der() else {
        return false;
    };
    let Some(signature) = certificate.signature.as_bytes() else {
        return false;
    };
    let key = &issuer.tbs_certificate.subject_public_key_info;
    let raw = key.subject_public_key.raw_bytes();
    let curve = key
        .algorithm
        .parameters
        .as_ref()
        .and_then(|parameters| {
            parameters
                .decode_as::<x509_cert::der::asn1::ObjectIdentifier>()
                .ok()
        })
        .map(|oid| oid.to_string());
    let digest = match certificate.signature_algorithm.oid.to_string().as_str() {
        ECDSA_SHA256 | RSA_SHA256 => Sha256::digest(&tbs).to_vec(),
        ECDSA_SHA384 => Sha384::digest(&tbs).to_vec(),
        _ => return false,
    };
    match (
        certificate.signature_algorithm.oid.to_string().as_str(),
        key.algorithm.oid.to_string().as_str(),
        curve.as_deref(),
    ) {
        (ECDSA_SHA256 | ECDSA_SHA384, EC_PUBLIC_KEY, Some(P256)) => {
            match (
                p256::ecdsa::VerifyingKey::from_sec1_bytes(raw),
                p256::ecdsa::Signature::from_der(signature),
            ) {
                (Ok(key), Ok(signature)) => key.verify_prehash(&digest, &signature).is_ok(),
                _ => false,
            }
        }
        (ECDSA_SHA256 | ECDSA_SHA384, EC_PUBLIC_KEY, Some(P384)) => {
            match (
                p384::ecdsa::VerifyingKey::from_sec1_bytes(raw),
                p384::ecdsa::Signature::from_der(signature),
            ) {
                (Ok(key), Ok(signature)) => key.verify_prehash(&digest, &signature).is_ok(),
                _ => false,
            }
        }
        (RSA_SHA256, RSA_ENCRYPTION, _) => {
            use rsa::pkcs1::DecodeRsaPublicKey as _;
            rsa::PublicKey::from_pkcs1_der(raw).is_ok_and(|key| {
                key.verify(
                    rsa::Pkcs1v15Sign::new::<rsa::sha2::Sha256>(),
                    &digest,
                    signature,
                )
                .is_ok()
            })
        }
        _ => false,
    }
}

/// The value of the extension `oid`, if the certificate carries one.
fn extension<'a>(certificate: &'a Certificate, oid: &str) -> Option<&'a [u8]> {
    certificate
        .tbs_certificate
        .extensions
        .as_ref()?
        .iter()
        .find(|extension| extension.extn_id.to_string() == oid)
        .map(|extension| extension.extn_value.as_bytes())
}

/// One DER element: its class and constructed bits, tag number and content.
struct Element<'a> {
    class: u8,
    number: u32,
    content: &'a [u8],
}

/// Reads one DER element from the front of `input`, with high tag numbers,
/// which the key description's authorization lists use.
fn element(input: &[u8]) -> Option<(Element<'_>, &[u8])> {
    let (&first, mut rest) = input.split_first()?;
    let class = first >> 6;
    let mut number = u32::from(first & 0x1f);
    if number == 0x1f {
        number = 0;
        loop {
            let (&byte, tail) = rest.split_first()?;
            rest = tail;
            number = number.checked_mul(128)? | u32::from(byte & 0x7f);
            if byte & 0x80 == 0 {
                break;
            }
        }
    }
    let (&length, mut rest) = rest.split_first()?;
    let length = if length & 0x80 == 0 {
        usize::from(length)
    } else {
        let count = usize::from(length & 0x7f);
        if count == 0 || count > 4 {
            return None;
        }
        let mut length = 0usize;
        for _ in 0..count {
            let (&byte, tail) = rest.split_first()?;
            rest = tail;
            length = (length << 8) | usize::from(byte);
        }
        length
    };
    if rest.len() < length {
        return None;
    }
    let (content, rest) = rest.split_at(length);
    Some((
        Element {
            class,
            number,
            content,
        },
        rest,
    ))
}

/// The elements of a constructed element's content, in order.
fn elements(mut input: &[u8]) -> Option<Vec<Element<'_>>> {
    let mut list = Vec::new();
    while !input.is_empty() {
        let (item, rest) = element(input)?;
        list.push(item);
        input = rest;
    }
    Some(list)
}

const UNIVERSAL: u8 = 0;
const CONTEXT: u8 = 2;

fn small(element: &Element<'_>) -> Option<u64> {
    if element.content.is_empty() || element.content.len() > 8 || element.content[0] & 0x80 != 0 {
        return None;
    }
    Some(
        element
            .content
            .iter()
            .fold(0u64, |value, byte| (value << 8) | u64::from(*byte)),
    )
}

fn security_level(element: &Element<'_>) -> Option<SecurityLevel> {
    match (element.class, element.number, small(element)?) {
        (UNIVERSAL, 10, 0) => Some(SecurityLevel::Software),
        (UNIVERSAL, 10, 1) => Some(SecurityLevel::TrustedEnvironment),
        (UNIVERSAL, 10, 2) => Some(SecurityLevel::StrongBox),
        _ => None,
    }
}

/// Parses `KeyDescription`: version, the two security levels, the
/// challenge, and from the hardware-enforced list the origin and the root
/// of trust.
fn parse_key_description(value: &[u8]) -> Result<Attested, AttestationError> {
    let malformed = || AttestationError::KeyDescription;
    let (sequence, rest) = element(value).ok_or_else(malformed)?;
    if !rest.is_empty() || sequence.class != UNIVERSAL || sequence.number != 16 {
        return Err(malformed());
    }
    let fields = elements(sequence.content).ok_or_else(malformed)?;
    if fields.len() < 8 {
        return Err(malformed());
    }
    let attestation_level = security_level(&fields[1]).ok_or_else(malformed)?;
    let key_store_level = security_level(&fields[3]).ok_or_else(malformed)?;
    if fields[4].class != UNIVERSAL || fields[4].number != 4 {
        return Err(malformed());
    }
    let challenge = fields[4].content.to_vec();
    let hardware = elements(fields[7].content).ok_or_else(malformed)?;
    let tagged = |number: u32| {
        hardware
            .iter()
            .find(|item| item.class == CONTEXT && item.number == number)
            .and_then(|item| element(item.content).map(|(inner, _)| inner))
    };
    let security = attestation_level.min(key_store_level);
    if security > SecurityLevel::Software {
        match tagged(702).as_ref().and_then(small) {
            Some(0) => {}
            Some(_) => return Err(AttestationError::Imported),
            None => return Err(malformed()),
        }
    }
    let root_of_trust = match tagged(704) {
        Some(root) => {
            let parts = elements(root.content).ok_or_else(malformed)?;
            if parts.len() < 3 {
                return Err(malformed());
            }
            let state = match small(&parts[2]) {
                Some(0) => BootState::Verified,
                Some(1) => BootState::SelfSigned,
                Some(2) => BootState::Unverified,
                Some(3) => BootState::Failed,
                _ => return Err(malformed()),
            };
            Some(RootOfTrust {
                boot_key: parts[0].content.to_vec(),
                locked: parts[1].content == [0xff],
                state,
            })
        }
        None => None,
    };
    Ok(Attested {
        platform: Platform::Android,
        security,
        algorithm: KeyAlgorithm::Other,
        key: Vec::new(),
        challenge,
        root_of_trust,
    })
}

/// Bytes in lowercase hexadecimal, as organizations name the verified boot
/// keys they accept.
#[must_use]
pub fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut text, byte| {
        let _ = write!(text, "{byte:02x}");
        text
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    #[test]
    fn the_bundled_roots_parse() {
        assert_eq!(Anchors::bundled().roots.len(), roots::GOOGLE.len());
        assert_eq!(Anchors::bundled().revoked.len(), revoked::GOOGLE.len());
    }

    #[test]
    fn serials_are_written_as_the_revocation_list_writes_them() {
        assert_eq!(serial(&[0x00, 0x0a, 0xbc]), "abc");
        assert_eq!(serial(&[0x00]), "0");
    }

    #[test]
    fn high_tag_numbers_parse() {
        // [704] EXPLICIT INTEGER 5
        let (item, rest) = element(&[0xbf, 0x85, 0x40, 0x03, 0x02, 0x01, 0x05]).unwrap();
        assert!(rest.is_empty());
        assert_eq!((item.class, item.number), (CONTEXT, 704));
        let (inner, _) = element(item.content).unwrap();
        assert_eq!(small(&inner), Some(5));
        assert!(element(&[0x30, 0x05, 0x00]).is_none());
        assert!(element(&[0x30, 0x80]).is_none());
    }
}
