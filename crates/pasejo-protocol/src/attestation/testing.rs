// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! A test authority issuing Android-shaped and YubiKey-shaped attestation
//! chains for keys a test holds, so consumers can test enrollments without
//! a phone or a YubiKey.

#![allow(clippy::missing_panics_doc, clippy::unwrap_used, clippy::expect_used)]

use std::str::FromStr;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use p256::ecdsa::{DerSignature, SigningKey};
use x509_cert::builder::{Builder, CertificateBuilder, Profile};
use x509_cert::der::asn1::{Any, BitString, ObjectIdentifier, UtcTime};
use x509_cert::der::{Decode, Encode};
use x509_cert::ext::{AsExtension, Extension};
use x509_cert::name::{Name, RdnSequence};
use x509_cert::serial_number::SerialNumber;
use x509_cert::spki::{AlgorithmIdentifierOwned, SubjectPublicKeyInfoOwned};
use x509_cert::time::{Time, Validity};

use super::{Anchors, BootState, SecurityLevel};

/// The key a leaf certificate attests.
#[derive(Debug, Clone, Copy)]
pub enum LeafKey {
    Ed25519([u8; 32]),
    X25519([u8; 32]),
    /// The uncompressed point of a P-256 key.
    P256([u8; 65]),
    /// The uncompressed point of a P-384 key, the ECDSA half of a device's
    /// signing key.
    P384([u8; 97]),
}

/// What the leaf's key description reports.
#[derive(Debug, Clone)]
pub struct Description {
    pub security: SecurityLevel,
    /// 0 for a key generated in the key store, 2 for an imported one.
    pub origin: u64,
    /// The verified boot key, whether the bootloader is locked, and the
    /// boot state.
    pub boot: Option<(Vec<u8>, bool, BootState)>,
    /// The challenge the key was generated with.
    pub challenge: Vec<u8>,
}

impl Description {
    /// A key generated in a trusted environment of a phone that booted the
    /// manufacturer's system.
    #[must_use]
    pub fn verified() -> Self {
        Self {
            security: SecurityLevel::TrustedEnvironment,
            origin: 0,
            boot: Some((vec![7; 32], true, BootState::Verified)),
            challenge: b"pasejo".to_vec(),
        }
    }
}

/// The `age1tagpq1…` recipient of the ML-KEM-768 encapsulation key `mlkem`
/// and the P-256 key `key`, as age-plugin-yubikey prints a hybrid identity.
#[must_use]
pub fn hybrid_recipient(mlkem: &[u8; 1184], key: &p256::PublicKey) -> String {
    use p256::elliptic_curve::sec1::ToEncodedPoint as _;
    let data = [mlkem.as_slice(), key.to_encoded_point(false).as_bytes()].concat();
    bech32::encode_lower::<crate::device::AgeBech32>(
        bech32::Hrp::parse("age1tagpq").unwrap(),
        &data,
    )
    .unwrap()
}

/// A root that signs leaves directly.
pub struct Authority {
    key: SigningKey,
    root: Vec<u8>,
}

impl Default for Authority {
    fn default() -> Self {
        Self::new()
    }
}

struct KeyDescription(Any);

impl x509_cert::der::FixedTag for KeyDescription {
    const TAG: x509_cert::der::Tag = x509_cert::der::Tag::Sequence;
}

impl x509_cert::der::EncodeValue for KeyDescription {
    fn value_len(&self) -> x509_cert::der::Result<x509_cert::der::Length> {
        self.0.value_len()
    }

    fn encode_value(&self, writer: &mut impl x509_cert::der::Writer) -> x509_cert::der::Result<()> {
        self.0.encode_value(writer)
    }
}

impl x509_cert::der::oid::AssociatedOid for KeyDescription {
    const OID: ObjectIdentifier = ObjectIdentifier::new_unwrap(super::KEY_DESCRIPTION);
}

impl AsExtension for KeyDescription {
    fn critical(&self, _subject: &Name, _extensions: &[Extension]) -> bool {
        false
    }
}

fn length(len: usize) -> Vec<u8> {
    if len < 0x80 {
        vec![u8::try_from(len).unwrap()]
    } else {
        let bytes: Vec<u8> = len
            .to_be_bytes()
            .into_iter()
            .skip_while(|byte| *byte == 0)
            .collect();
        let mut out = vec![0x80 | u8::try_from(bytes.len()).unwrap()];
        out.extend(bytes);
        out
    }
}

fn tlv(tag: &[u8], content: &[u8]) -> Vec<u8> {
    let mut out = tag.to_vec();
    out.extend(length(content.len()));
    out.extend_from_slice(content);
    out
}

fn integer(tag: u8, value: u64) -> Vec<u8> {
    let mut bytes: Vec<u8> = value
        .to_be_bytes()
        .into_iter()
        .skip_while(|byte| *byte == 0)
        .collect();
    if bytes.first().is_none_or(|byte| byte & 0x80 != 0) {
        bytes.insert(0, 0);
    }
    tlv(&[tag], &bytes)
}

const fn level(security: SecurityLevel) -> u64 {
    match security {
        SecurityLevel::Software => 0,
        SecurityLevel::TrustedEnvironment => 1,
        SecurityLevel::StrongBox => 2,
    }
}

/// The DER of a `KeyDescription` reporting `description`.
fn key_description(description: &Description) -> Vec<u8> {
    let mut hardware = tlv(&[0xbf, 0x85, 0x3e], &integer(0x02, description.origin));
    if let Some((key, locked, state)) = &description.boot {
        let state = match state {
            BootState::Verified => 0,
            BootState::SelfSigned => 1,
            BootState::Unverified => 2,
            BootState::Failed => 3,
        };
        let mut root = tlv(&[0x04], key);
        root.extend(tlv(&[0x01], &[if *locked { 0xff } else { 0x00 }]));
        root.extend(integer(0x0a, state));
        root.extend(tlv(&[0x04], &[0; 32]));
        hardware.extend(tlv(&[0xbf, 0x85, 0x40], &tlv(&[0x30], &root)));
    }
    let mut fields = integer(0x02, 300);
    fields.extend(integer(0x0a, level(description.security)));
    fields.extend(integer(0x02, 300));
    fields.extend(integer(0x0a, level(description.security)));
    fields.extend(tlv(&[0x04], &description.challenge));
    fields.extend(tlv(&[0x04], &[]));
    fields.extend(tlv(&[0x30], &[]));
    fields.extend(tlv(&[0x30], &hardware));
    tlv(&[0x30], &fields)
}

fn validity(from: u64, until: u64) -> Validity {
    Validity {
        not_before: Time::UtcTime(UtcTime::from_unix_duration(Duration::from_secs(from)).unwrap()),
        not_after: Time::UtcTime(UtcTime::from_unix_duration(Duration::from_secs(until)).unwrap()),
    }
}

impl Authority {
    /// A fresh root key.
    #[must_use]
    pub fn new() -> Self {
        let key = SigningKey::random(&mut rand_core::OsRng);
        let spki = SubjectPublicKeyInfoOwned::from_key(*key.verifying_key()).unwrap();
        let builder = CertificateBuilder::new(
            Profile::Root,
            SerialNumber::from(1u32),
            validity(0, 2_493_072_000),
            Name::from_str("CN=pasejo test attestation root").unwrap(),
            spki,
            &key,
        )
        .unwrap();
        let root = builder.build::<DerSignature>().unwrap().to_der().unwrap();
        Self { key, root }
    }

    /// The root certificate, DER.
    #[must_use]
    pub fn root(&self) -> &[u8] {
        &self.root
    }

    /// Anchors trusting this authority alone, as a Google root and as a
    /// Yubico anchor.
    #[must_use]
    pub fn anchors(&self) -> Anchors {
        let root = x509_cert::Certificate::from_der(&self.root).unwrap();
        Anchors {
            yubico: vec![root.clone()],
            roots: vec![
                root.tbs_certificate
                    .subject_public_key_info
                    .to_der()
                    .unwrap(),
            ],
            revoked: std::collections::BTreeSet::new(),
        }
    }

    /// A chain (leaf, root) attesting `key` as `description` says, valid
    /// from `from` to `until` (seconds since the Unix epoch).
    #[must_use]
    pub fn chain(
        &self,
        key: LeafKey,
        description: &Description,
        from: u64,
        until: u64,
    ) -> Vec<String> {
        let (oid, curve, raw): (_, _, &[u8]) = match &key {
            LeafKey::Ed25519(raw) => (super::ED25519, None, raw),
            LeafKey::X25519(raw) => (super::X25519, None, raw),
            LeafKey::P256(raw) => (super::EC_PUBLIC_KEY, Some(super::P256), raw),
            LeafKey::P384(raw) => (super::EC_PUBLIC_KEY, Some(super::P384), raw),
        };
        let spki = SubjectPublicKeyInfoOwned {
            algorithm: AlgorithmIdentifierOwned {
                oid: ObjectIdentifier::new_unwrap(oid),
                parameters: curve.map(|curve| {
                    x509_cert::der::Any::encode_from(&ObjectIdentifier::new_unwrap(curve)).unwrap()
                }),
            },
            subject_public_key: BitString::from_bytes(raw).unwrap(),
        };
        let issuer = x509_cert::Certificate::from_der(&self.root)
            .unwrap()
            .tbs_certificate
            .subject;
        let mut builder = CertificateBuilder::new(
            Profile::Leaf {
                issuer,
                enable_key_agreement: matches!(key, LeafKey::X25519(_)),
                enable_key_encipherment: false,
                include_subject_key_identifier: true,
            },
            SerialNumber::from(1u32),
            validity(from, until),
            Name::from(RdnSequence::from_str("CN=Android Keystore Key").unwrap()),
            spki,
            &self.key,
        )
        .unwrap();
        let description = Any::from_der(&key_description(description)).unwrap();
        builder.add_extension(&KeyDescription(description)).unwrap();
        let leaf = builder.build::<DerSignature>().unwrap().to_der().unwrap();
        vec![STANDARD.encode(leaf), STANDARD.encode(&self.root)]
    }

    /// A YubiKey-shaped chain (slot attestation, the YubiKey's `f9`
    /// certificate) attesting the P-256 key `key`, valid from `from` to
    /// `until`. The root is left out, as a YubiKey leaves Yubico's anchor
    /// out.
    #[must_use]
    pub fn piv_chain(&self, key: &p256::PublicKey, from: u64, until: u64) -> Vec<String> {
        self.piv_chain_through(key, &[PivIssuer::new(false)], from, until)
    }

    /// A chain attesting the P-256 key `key` with a PIN and touch policy
    /// through `issuers`: the first signs the leaf, each is certified by the
    /// next, and the last by this authority, which signs the leaf itself
    /// when there are none. The root is left out.
    #[must_use]
    pub fn piv_chain_through(
        &self,
        key: &p256::PublicKey,
        issuers: &[PivIssuer],
        from: u64,
        until: u64,
    ) -> Vec<String> {
        let root = x509_cert::Certificate::from_der(&self.root)
            .unwrap()
            .tbs_certificate
            .subject;
        let signer = |index: usize| {
            issuers.get(index).map_or_else(
                || (root.clone(), &self.key),
                |issuer| (PivIssuer::name(), &issuer.key),
            )
        };
        let (issuer, signing) = signer(0);
        let mut leaf = CertificateBuilder::new(
            Profile::Leaf {
                issuer,
                enable_key_agreement: true,
                enable_key_encipherment: false,
                include_subject_key_identifier: true,
            },
            SerialNumber::from(3u32),
            validity(from, until),
            Name::from_str("CN=YubiKey PIV Attestation 82").unwrap(),
            SubjectPublicKeyInfoOwned::from_key(*key).unwrap(),
            signing,
        )
        .unwrap();
        leaf.add_extension(&PivPolicy).unwrap();
        let mut chain = vec![leaf];
        for (index, certified) in issuers.iter().enumerate() {
            let (issuer, signing) = signer(index + 1);
            let mut certificate = CertificateBuilder::new(
                Profile::SubCA {
                    issuer,
                    path_len_constraint: None,
                },
                SerialNumber::from(2u32),
                validity(from, until),
                PivIssuer::name(),
                SubjectPublicKeyInfoOwned::from_key(*certified.key.verifying_key()).unwrap(),
                signing,
            )
            .unwrap();
            if certified.policy {
                certificate.add_extension(&PivPolicy).unwrap();
            }
            chain.push(certificate);
        }
        chain
            .into_iter()
            .map(|certificate| {
                let certificate = certificate.build::<DerSignature>().unwrap();
                STANDARD.encode(certificate.to_der().unwrap())
            })
            .collect()
    }
}

/// A certificate above the leaf of a YubiKey-shaped chain, with a fresh key.
pub struct PivIssuer {
    key: SigningKey,
    policy: bool,
}

impl PivIssuer {
    /// An issuer whose certificate carries a PIN and touch policy when
    /// `policy` says so. A YubiKey's `f9` certificate carries none.
    #[must_use]
    pub fn new(policy: bool) -> Self {
        Self {
            key: SigningKey::random(&mut rand_core::OsRng),
            policy,
        }
    }

    fn name() -> Name {
        Name::from_str("CN=Yubico PIV Attestation").unwrap()
    }
}

/// The PIN and touch policy extension of a slot attestation: PIN never,
/// touch never. A YubiKey writes the two bytes as the extension's value
/// itself, without a DER wrapping of their own.
struct PivPolicy;

impl x509_cert::der::Encode for PivPolicy {
    fn encoded_len(&self) -> x509_cert::der::Result<x509_cert::der::Length> {
        Ok(x509_cert::der::Length::new(2))
    }

    fn encode(&self, writer: &mut impl x509_cert::der::Writer) -> x509_cert::der::Result<()> {
        writer.write(&[1, 1])
    }
}

impl x509_cert::der::oid::AssociatedOid for PivPolicy {
    const OID: ObjectIdentifier = ObjectIdentifier::new_unwrap(super::PIV_POLICY);
}

impl AsExtension for PivPolicy {
    fn critical(&self, _subject: &Name, _extensions: &[Extension]) -> bool {
        false
    }
}
