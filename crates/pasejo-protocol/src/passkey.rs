// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! Passkeys kept in pasejo stores.
//!
//! This holds the WebAuthn credential source a store holds, the metadata a
//! query may see, the rule that decides whether a store accepts passkeys,
//! and the authenticator's side of WebAuthn's registration and assertion
//! for a stored passkey.
//!
//! pasejo's passkeys are synced multi-device credentials: every operation
//! sets the backup eligible and backed up flags, the signature counter stays
//! 0, and attestation is `none` with [`AAGUID`]. The private key is secret
//! material; it never leaves a [`Passkey`] except as a signature.

use std::fmt;

use ed25519_dalek::pkcs8::DecodePrivateKey as _;
use p256::ecdsa::signature::Signer as _;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::encoding::{sha256, unb64};

/// The AAGUID of pasejo's authenticator, the same in every pasejo client.
/// Relying parties that keep it name the provider of a passkey by it.
pub const AAGUID: [u8; 16] = [
    0x40, 0x8d, 0x07, 0xd2, 0x5c, 0x4f, 0x41, 0x00, 0xa2, 0x37, 0x88, 0x0e, 0x7f, 0x9e, 0xfd, 0x10,
];

/// COSE algorithm identifier of ECDSA with P-256 and SHA-256.
pub const ES256: i64 = -7;
/// COSE algorithm identifier of `EdDSA`, here Ed25519.
pub const EDDSA: i64 = -8;

/// The longest credential identifier WebAuthn allows, in bytes.
const MAX_CREDENTIAL_ID: usize = 1023;
/// The longest user handle WebAuthn allows, in bytes.
const MAX_USER_HANDLE: usize = 64;
/// The longest user name or display name a passkey keeps, in characters.
const MAX_NAME: usize = 1024;

const UP: u8 = 0x01;
const UV: u8 = 0x04;
const BE: u8 = 0x08;
const BS: u8 = 0x10;
const AT: u8 = 0x40;

/// A passkey as a store holds it: WebAuthn's public key credential source
/// with the display data the relying party sent.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct Passkey {
    /// The relying party identifier, a domain.
    pub rp_id: String,
    /// The credential identifier, base64url without padding.
    pub credential_id: String,
    /// The user handle, base64url without padding, as the relying party
    /// sent it.
    pub user_handle: String,
    #[serde(default)]
    pub user_name: String,
    #[serde(default)]
    pub user_display_name: String,
    /// The COSE algorithm of the key: [`ES256`] or [`EDDSA`].
    pub algorithm: i64,
    /// The private key as base64url PKCS#8 DER.
    pub key: String,
    /// When the passkey was created, in milliseconds since the Unix epoch.
    #[serde(default)]
    pub created: u64,
}

impl fmt::Debug for Passkey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Passkey")
            .field("rp_id", &self.rp_id)
            .field("credential_id", &self.credential_id)
            .field("user_name", &self.user_name)
            .field("algorithm", &self.algorithm)
            .finish_non_exhaustive()
    }
}

/// What a query may learn about a passkey: nothing a relying party does
/// not show anyway. The key and the user handle stay in the object.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasskeyLookup {
    pub rp_id: String,
    pub user_name: String,
    pub credential_id: String,
}

/// Why a passkey is unusable.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PasskeyError {
    #[error("the relying party identifier is not a domain")]
    RpId,
    #[error("the credential identifier is not 1 to 1023 bytes of base64url")]
    CredentialId,
    #[error("the user handle is not 1 to 64 bytes of base64url")]
    UserHandle,
    #[error("a user name is longer than 1024 characters or holds control characters")]
    UserName,
    #[error("the algorithm {0} is neither ES256 (-7) nor EdDSA (-8)")]
    Algorithm(i64),
    #[error("the key is not a PKCS#8 private key of the passkey's algorithm")]
    Key,
}

/// Whether `rp_id` is a domain in the form WebAuthn compares: lowercase
/// ASCII labels of letters, digits and inner hyphens, internationalized
/// labels in their `xn--` form.
#[must_use]
pub fn is_rp_id(rp_id: &str) -> bool {
    !rp_id.is_empty()
        && rp_id.len() <= 253
        && rp_id.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        })
}

fn decodes_to(value: &str, max: usize) -> bool {
    unb64(value).is_ok_and(|bytes| !bytes.is_empty() && bytes.len() <= max)
}

fn is_name(value: &str) -> bool {
    value.chars().count() <= MAX_NAME && !value.chars().any(char::is_control)
}

/// A private key ready to sign.
enum SigningKey {
    Es256(p256::ecdsa::SigningKey),
    EdDsa(ed25519_dalek::SigningKey),
}

impl Passkey {
    /// A new ES256 passkey for `rp_id` with a random 16-byte credential
    /// identifier, holding the user fields the relying party sent.
    ///
    /// # Errors
    ///
    /// The first [`PasskeyError`] of [`Self::check`] for the given fields.
    pub fn generate(
        rp_id: &str,
        user_handle: &str,
        user_name: &str,
        user_display_name: &str,
        created: u64,
    ) -> Result<Self, PasskeyError> {
        use p256::pkcs8::EncodePrivateKey as _;
        use rand_core::RngCore as _;
        let mut credential_id = [0; 16];
        rand_core::OsRng.fill_bytes(&mut credential_id);
        let secret = p256::SecretKey::random(&mut rand_core::OsRng);
        let der = secret.to_pkcs8_der().map_err(|_| PasskeyError::Key)?;
        let passkey = Self {
            rp_id: rp_id.to_owned(),
            credential_id: crate::encoding::b64(&credential_id),
            user_handle: user_handle.to_owned(),
            user_name: user_name.to_owned(),
            user_display_name: user_display_name.to_owned(),
            algorithm: ES256,
            key: crate::encoding::b64(der.as_bytes()),
            created,
        };
        passkey.check()?;
        Ok(passkey)
    }

    /// Checks every field: a domain as relying party, identifiers within
    /// WebAuthn's limits, single-line names, and a key of the passkey's
    /// algorithm.
    ///
    /// # Errors
    ///
    /// The first [`PasskeyError`] in field order.
    pub fn check(&self) -> Result<(), PasskeyError> {
        if !is_rp_id(&self.rp_id) {
            return Err(PasskeyError::RpId);
        }
        if !decodes_to(&self.credential_id, MAX_CREDENTIAL_ID) {
            return Err(PasskeyError::CredentialId);
        }
        if !decodes_to(&self.user_handle, MAX_USER_HANDLE) {
            return Err(PasskeyError::UserHandle);
        }
        if !is_name(&self.user_name) || !is_name(&self.user_display_name) {
            return Err(PasskeyError::UserName);
        }
        self.signing_key().map(drop)
    }

    /// The metadata of this passkey a query may see.
    #[must_use]
    pub fn lookup(&self) -> PasskeyLookup {
        PasskeyLookup {
            rp_id: self.rp_id.clone(),
            user_name: self.user_name.clone(),
            credential_id: self.credential_id.clone(),
        }
    }

    fn signing_key(&self) -> Result<SigningKey, PasskeyError> {
        let der = Zeroizing::new(unb64(&self.key).map_err(|_| PasskeyError::Key)?);
        match self.algorithm {
            ES256 => p256::SecretKey::from_pkcs8_der(&der)
                .map(|secret| SigningKey::Es256(secret.into()))
                .map_err(|_| PasskeyError::Key),
            EDDSA => ed25519_dalek::SigningKey::from_pkcs8_der(&der)
                .map(SigningKey::EdDsa)
                .map_err(|_| PasskeyError::Key),
            other => Err(PasskeyError::Algorithm(other)),
        }
    }

    /// The public key as a COSE key, the form attested credential data
    /// carries.
    ///
    /// # Errors
    ///
    /// [`PasskeyError::Key`] or [`PasskeyError::Algorithm`] for an unusable
    /// key.
    pub fn cose_public_key(&self) -> Result<Vec<u8>, PasskeyError> {
        let map = match self.signing_key()? {
            SigningKey::Es256(key) => {
                let point = key.verifying_key().to_encoded_point(false);
                let (Some(x), Some(y)) = (point.x(), point.y()) else {
                    return Err(PasskeyError::Key);
                };
                vec![
                    (Cbor::Int(1), Cbor::Int(2)),
                    (Cbor::Int(3), Cbor::Int(ES256)),
                    (Cbor::Int(-1), Cbor::Int(1)),
                    (Cbor::Int(-2), Cbor::Bytes(x.to_vec())),
                    (Cbor::Int(-3), Cbor::Bytes(y.to_vec())),
                ]
            }
            SigningKey::EdDsa(key) => vec![
                (Cbor::Int(1), Cbor::Int(1)),
                (Cbor::Int(3), Cbor::Int(EDDSA)),
                (Cbor::Int(-1), Cbor::Int(6)),
                (
                    Cbor::Int(-2),
                    Cbor::Bytes(key.verifying_key().to_bytes().to_vec()),
                ),
            ],
        };
        Ok(Cbor::Map(map).encode())
    }

    /// The authenticator data of a registration of this passkey: the
    /// relying party's hash, the flags, a zero counter and the attested
    /// credential.
    ///
    /// # Errors
    ///
    /// A [`PasskeyError`] for a passkey that does not [`Self::check`].
    pub fn registration_authenticator_data(
        &self,
        user_verified: bool,
    ) -> Result<Vec<u8>, PasskeyError> {
        self.check()?;
        let credential_id = unb64(&self.credential_id).map_err(|_| PasskeyError::CredentialId)?;
        let mut data = authenticator_data(&self.rp_id, flags(user_verified) | AT);
        data.extend(AAGUID);
        let length = u16::try_from(credential_id.len()).map_err(|_| PasskeyError::CredentialId)?;
        data.extend(length.to_be_bytes());
        data.extend(&credential_id);
        data.extend(self.cose_public_key()?);
        Ok(data)
    }

    /// The attestation object of a registration of this passkey: format
    /// `none`, an empty statement, and
    /// [`Self::registration_authenticator_data`].
    ///
    /// # Errors
    ///
    /// A [`PasskeyError`] for a passkey that does not [`Self::check`].
    pub fn attestation_object(&self, user_verified: bool) -> Result<Vec<u8>, PasskeyError> {
        let data = self.registration_authenticator_data(user_verified)?;
        Ok(Cbor::Map(vec![
            (Cbor::Text("fmt"), Cbor::Text("none")),
            (Cbor::Text("attStmt"), Cbor::Map(Vec::new())),
            (Cbor::Text("authData"), Cbor::Bytes(data)),
        ])
        .encode())
    }

    /// The public key as DER `SubjectPublicKeyInfo`, the form WebAuthn's
    /// `getPublicKey()` returns.
    ///
    /// # Errors
    ///
    /// [`PasskeyError::Key`] or [`PasskeyError::Algorithm`] for an unusable
    /// key.
    pub fn public_key_der(&self) -> Result<Vec<u8>, PasskeyError> {
        use p256::pkcs8::EncodePublicKey as _;
        let document = match self.signing_key()? {
            SigningKey::Es256(key) => {
                p256::PublicKey::from(key.verifying_key()).to_public_key_der()
            }
            SigningKey::EdDsa(key) => key.verifying_key().to_public_key_der(),
        };
        document
            .map(|document| document.as_bytes().to_vec())
            .map_err(|_| PasskeyError::Key)
    }

    /// Signs an assertion for the client data whose SHA-256 is
    /// `client_data_hash`.
    ///
    /// # Errors
    ///
    /// A [`PasskeyError`] for a passkey that does not [`Self::check`].
    pub fn assert(
        &self,
        client_data_hash: &[u8; 32],
        user_verified: bool,
    ) -> Result<Assertion, PasskeyError> {
        self.check()?;
        let authenticator_data = authenticator_data(&self.rp_id, flags(user_verified));
        let mut message = authenticator_data.clone();
        message.extend(client_data_hash);
        let signature = match self.signing_key()? {
            SigningKey::Es256(key) => {
                let signature: p256::ecdsa::Signature = key.sign(&message);
                signature.to_der().as_bytes().to_vec()
            }
            SigningKey::EdDsa(key) => {
                use ed25519_dalek::Signer as _;
                key.sign(&message).to_bytes().to_vec()
            }
        };
        Ok(Assertion {
            authenticator_data,
            signature,
        })
    }
}

/// The authenticator's answer to an assertion request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Assertion {
    pub authenticator_data: Vec<u8>,
    /// DER for ES256, the 64 raw bytes for `EdDSA`.
    pub signature: Vec<u8>,
}

/// User presence always, user verification when the client verified the
/// person, and the flags of a synced passkey.
const fn flags(user_verified: bool) -> u8 {
    UP | BE | BS | if user_verified { UV } else { 0 }
}

/// Authenticator data without attested credential data or extensions:
/// the relying party's hash, the flags and a signature counter of 0.
fn authenticator_data(rp_id: &str, flags: u8) -> Vec<u8> {
    let mut data = sha256(rp_id.as_bytes()).to_vec();
    data.push(flags);
    data.extend([0; 4]);
    data
}

/// The WebAuthn origin of a native app that acts as its own WebAuthn
/// client, as the client data of its ceremonies names it.
///
/// A relying party accepts an app origin only when its operator lists it,
/// because nothing in the origin itself proves which app sent it; the app's
/// platform binds the origin to the app's signing key. Each platform has
/// its own form, and a platform pasejo has no app for yet gets its variant
/// when that app exists.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AppOrigin {
    /// `android:apk-key-hash:` followed by the base64url SHA-256 of the
    /// certificate the APK is signed with, the origin Android's Credential
    /// Manager gives an app's own requests.
    Android { certificate_sha256: [u8; 32] },
}

impl AppOrigin {
    const ANDROID: &'static str = "android:apk-key-hash:";

    /// The app origin `origin` names, in its one canonical spelling.
    #[must_use]
    pub fn parse(origin: &str) -> Option<Self> {
        let hash = origin.strip_prefix(Self::ANDROID)?;
        let bytes = unb64(hash).ok()?;
        let certificate_sha256: [u8; 32] = bytes.try_into().ok()?;
        let parsed = Self::Android { certificate_sha256 };
        (parsed.to_string() == origin).then_some(parsed)
    }
}

impl fmt::Display for AppOrigin {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Android { certificate_sha256 } => write!(
                formatter,
                "{}{}",
                Self::ANDROID,
                crate::encoding::b64(certificate_sha256)
            ),
        }
    }
}

/// Whether a store accepts passkeys.
///
/// The store's own `setting` decides when it has one; without it, only a store
/// a single person reads accepts them, because a passkey in a shared store is a
/// credential every reader holds and cannot be taken back from pasejo.
#[must_use]
pub const fn allowed(setting: Option<bool>, readers: usize) -> bool {
    match setting {
        Some(allowed) => allowed,
        None => readers <= 1,
    }
}

/// The subset of CBOR the authenticator writes, in CTAP2 canonical form
/// when map keys are given in canonical order.
enum Cbor {
    Int(i64),
    Bytes(Vec<u8>),
    Text(&'static str),
    Map(Vec<(Self, Self)>),
}

fn head(out: &mut Vec<u8>, major: u8, value: u64) {
    let major = major << 5;
    match value {
        0..=23 => out.push(major | value.to_be_bytes()[7]),
        24..=0xff => out.extend([major | 0x18, value.to_be_bytes()[7]]),
        0x100..=0xffff => {
            out.push(major | 0x19);
            out.extend(&value.to_be_bytes()[6..]);
        }
        0x1_0000..=0xffff_ffff => {
            out.push(major | 0x1a);
            out.extend(&value.to_be_bytes()[4..]);
        }
        _ => {
            out.push(major | 0x1b);
            out.extend(value.to_be_bytes());
        }
    }
}

impl Cbor {
    fn write(&self, out: &mut Vec<u8>) {
        match self {
            Self::Int(value) if *value >= 0 => head(out, 0, value.unsigned_abs()),
            Self::Int(value) => head(out, 1, (-1 - value).unsigned_abs()),
            Self::Bytes(bytes) => {
                head(out, 2, bytes.len() as u64);
                out.extend(bytes);
            }
            Self::Text(text) => {
                head(out, 3, text.len() as u64);
                out.extend(text.as_bytes());
            }
            Self::Map(entries) => {
                head(out, 5, entries.len() as u64);
                for (key, value) in entries {
                    key.write(out);
                    value.write(out);
                }
            }
        }
    }

    fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.write(&mut out);
        out
    }
}

#[cfg(test)]
mod tests {
    use ed25519_dalek::pkcs8::EncodePrivateKey as _;
    use p256::ecdsa::signature::Verifier as _;
    use rand_core::OsRng;

    use super::*;
    use crate::encoding::b64;

    fn es256() -> Passkey {
        let secret = p256::SecretKey::random(&mut OsRng);
        Passkey {
            rp_id: "example.com".into(),
            credential_id: b64(&[7; 16]),
            user_handle: b64(&[9; 16]),
            user_name: "alice@example.com".into(),
            user_display_name: "Alice".into(),
            algorithm: ES256,
            key: b64(secret.to_pkcs8_der().unwrap().as_bytes()),
            created: 1,
        }
    }

    fn eddsa() -> Passkey {
        let key = ed25519_dalek::SigningKey::generate(&mut OsRng);
        with(|passkey| {
            passkey.algorithm = EDDSA;
            passkey.key = b64(key.to_pkcs8_der().unwrap().as_bytes());
        })
    }

    /// An ES256 passkey changed by `change`.
    fn with(change: impl FnOnce(&mut Passkey)) -> Passkey {
        let mut passkey = es256();
        change(&mut passkey);
        passkey
    }

    #[test]
    fn android_app_origins_parse_only_in_their_canonical_form() {
        let hash = crate::encoding::b64(&[0xff; 32]);
        let origin = format!("android:apk-key-hash:{hash}");
        assert_eq!(
            AppOrigin::parse(&origin),
            Some(AppOrigin::Android {
                certificate_sha256: [0xff; 32]
            })
        );
        assert_eq!(
            AppOrigin::parse(&origin).map(|parsed| parsed.to_string()),
            Some(origin.clone())
        );
        for refused in [
            String::from("https://app.pasejo.org"),
            format!("android:apk-key-hash:{}", crate::encoding::b64(&[0xff; 31])),
            format!("{origin}="),
            format!("{origin} "),
            format!("ios:{hash}"),
            String::from("android:apk-key-hash:"),
            origin.replace('_', "/"),
        ] {
            assert_eq!(AppOrigin::parse(&refused), None, "{refused}");
        }
    }

    #[test]
    fn well_formed_passkeys_check() {
        assert_eq!(es256().check(), Ok(()));
        assert_eq!(eddsa().check(), Ok(()));
    }

    #[test]
    fn every_field_is_checked() {
        for rp_id in [
            "",
            "Example.com",
            "https://example.com",
            "a..b",
            "-a.b",
            "a b",
        ] {
            let passkey = with(|passkey| passkey.rp_id = rp_id.into());
            assert_eq!(passkey.check(), Err(PasskeyError::RpId), "{rp_id}");
        }
        assert!(is_rp_id("localhost"));
        assert!(is_rp_id("xn--bcher-kva.example"));
        let cases = [
            (
                with(|passkey| passkey.credential_id = String::new()),
                PasskeyError::CredentialId,
            ),
            (
                with(|passkey| passkey.credential_id = b64(&[1; 1024])),
                PasskeyError::CredentialId,
            ),
            (
                with(|passkey| passkey.user_handle = b64(&[1; 65])),
                PasskeyError::UserHandle,
            ),
            (
                with(|passkey| passkey.user_name = "a\nb".into()),
                PasskeyError::UserName,
            ),
            (
                with(|passkey| passkey.user_display_name = "\u{1b}[2J".into()),
                PasskeyError::UserName,
            ),
            (
                with(|passkey| passkey.algorithm = -257),
                PasskeyError::Algorithm(-257),
            ),
            (with(|passkey| passkey.algorithm = EDDSA), PasskeyError::Key),
            (with(|passkey| passkey.key = "!".into()), PasskeyError::Key),
        ];
        for (passkey, error) in cases {
            assert_eq!(passkey.check(), Err(error));
        }
    }

    #[test]
    fn debug_output_leaves_out_the_key_and_the_user_handle() {
        let passkey = es256();
        let debug = format!("{passkey:?}");
        assert!(!debug.contains(&passkey.key));
        assert!(!debug.contains(&passkey.user_handle));
    }

    #[test]
    fn the_lookup_carries_no_key_material() {
        let passkey = es256();
        let json = serde_json::to_string(&passkey.lookup()).unwrap();
        assert!(!json.contains(&passkey.key));
        assert!(!json.contains(&passkey.user_handle));
        assert!(json.contains("example.com"));
    }

    #[test]
    fn assertions_carry_synced_flags_a_zero_counter_and_a_valid_signature() {
        let passkey = es256();
        let hash = sha256(b"client data");
        let assertion = passkey.assert(&hash, false).unwrap();
        let data = &assertion.authenticator_data;
        assert_eq!(&data[..32], &sha256(b"example.com"));
        assert_eq!(data[32], UP | BE | BS);
        assert_eq!(&data[33..37], &[0; 4]);
        assert_eq!(data.len(), 37);
        assert_eq!(
            passkey.assert(&hash, true).unwrap().authenticator_data[32],
            UP | UV | BE | BS
        );
        let SigningKey::Es256(key) = passkey.signing_key().unwrap() else {
            panic!("ES256 key expected");
        };
        let mut message = data.clone();
        message.extend(hash);
        let signature = p256::ecdsa::Signature::from_der(&assertion.signature).unwrap();
        assert!(key.verifying_key().verify(&message, &signature).is_ok());
    }

    #[test]
    fn attestation_objects_name_format_none_and_the_pasejo_aaguid() {
        let passkey = eddsa();
        let object = passkey.attestation_object(true).unwrap();
        // {"fmt": "none", "attStmt": {}, "authData": …}
        assert_eq!(object[0], 0xa3);
        assert_eq!(&object[1..10], b"\x63fmt\x64none");
        assert_eq!(&object[10..19], b"\x67attStmt\xa0");
        let position = object
            .windows(16)
            .position(|window| window == AAGUID)
            .unwrap();
        assert_eq!(object[position - 5], UP | UV | BE | BS | AT);
        assert_eq!(&object[position + 16..position + 18], &[0, 16]);
        assert_eq!(&object[position + 18..position + 34], &[7; 16]);
        assert!(object.ends_with(&passkey.cose_public_key().unwrap()));
    }

    #[test]
    fn generated_passkeys_are_es256_with_random_credential_identifiers() {
        let user_handle = b64(&[9; 16]);
        let first = Passkey::generate("example.com", &user_handle, "alice", "Alice", 5).unwrap();
        let second = Passkey::generate("example.com", &user_handle, "alice", "Alice", 5).unwrap();
        assert_eq!(first.check(), Ok(()));
        assert_eq!(first.algorithm, ES256);
        assert_eq!(unb64(&first.credential_id).unwrap().len(), 16);
        assert_ne!(first.credential_id, second.credential_id);
        assert_ne!(first.key, second.key);
        assert_eq!(first.user_handle, user_handle);
        assert_eq!(first.created, 5);
        assert_eq!(
            Passkey::generate("Example.com", &user_handle, "", "", 0),
            Err(PasskeyError::RpId)
        );
        assert_eq!(
            Passkey::generate("example.com", "", "", "", 0),
            Err(PasskeyError::UserHandle)
        );
    }

    #[test]
    fn the_attestation_object_carries_the_registration_authenticator_data() {
        let passkey = es256();
        let data = passkey.registration_authenticator_data(false).unwrap();
        let object = passkey.attestation_object(false).unwrap();
        assert!(object.ends_with(&data));
        assert_eq!(data[32], UP | BE | BS | AT);
    }

    #[test]
    fn the_public_key_der_holds_the_signing_key_s_public_half() {
        use p256::pkcs8::DecodePublicKey as _;
        let passkey = es256();
        let der = passkey.public_key_der().unwrap();
        let public = p256::ecdsa::VerifyingKey::from_public_key_der(&der).unwrap();
        let SigningKey::Es256(key) = passkey.signing_key().unwrap() else {
            panic!("ES256 key expected");
        };
        assert_eq!(&public, key.verifying_key());
        let eddsa = eddsa();
        let der = eddsa.public_key_der().unwrap();
        assert!(ed25519_dalek::VerifyingKey::from_public_key_der(&der).is_ok());
    }

    #[test]
    fn unchecked_passkeys_neither_attest_nor_assert() {
        let passkey = with(|passkey| passkey.rp_id = "Example.com".into());
        assert_eq!(passkey.assert(&[0; 32], true), Err(PasskeyError::RpId));
        assert_eq!(passkey.attestation_object(true), Err(PasskeyError::RpId));
    }

    #[test]
    fn stores_without_a_setting_accept_passkeys_only_with_one_reader() {
        assert!(allowed(None, 0));
        assert!(allowed(None, 1));
        assert!(!allowed(None, 2));
        assert!(allowed(Some(true), 5));
        assert!(!allowed(Some(false), 1));
    }

    #[test]
    fn cbor_heads_use_the_shortest_form() {
        let mut out = Vec::new();
        for value in [0, 23, 24, 255, 256, 65_535, 65_536, u64::from(u32::MAX) + 1] {
            head(&mut out, 0, value);
        }
        assert_eq!(
            out,
            [
                0x00, 0x17, 0x18, 0x18, 0x18, 0xff, 0x19, 0x01, 0x00, 0x19, 0xff, 0xff, 0x1a, 0x00,
                0x01, 0x00, 0x00, 0x1b, 0, 0, 0, 1, 0, 0, 0, 0
            ]
        );
    }
}
