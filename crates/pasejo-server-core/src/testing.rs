// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! A software authenticator for tests.
//!
//! It answers WebAuthn creation and request options the way a browser's
//! `PublicKeyCredential.toJSON()` does, with ES256, `EdDSA` or ML-DSA keys
//! and attestation `none`. The self-hosted server's and the Worker's suites
//! both drive their ceremonies with it.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::missing_panics_doc)]

use ed25519_dalek::Signer as _;
use pasejo_protocol::encoding::{b64, random, sha256, unb64};
use pasejo_protocol::passkey::{EDDSA, ES256, ML_DSA_65, ML_DSA_87, Passkey};
use rand_core::OsRng;
use serde_json::{Value, json};

/// The algorithm of the passkeys an authenticator creates.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Algorithm {
    Es256,
    EdDsa,
    MlDsa65,
    MlDsa87,
}

impl Algorithm {
    const fn cose(self) -> i64 {
        match self {
            Self::Es256 => ES256,
            Self::EdDsa => EDDSA,
            Self::MlDsa65 => ML_DSA_65,
            Self::MlDsa87 => ML_DSA_87,
        }
    }
}

enum Key {
    Es256(p256::ecdsa::SigningKey),
    EdDsa(ed25519_dalek::SigningKey),
    MlDsa(Box<Passkey>),
}

impl Key {
    /// A new key for `user` at `rp_id`, which an ML-DSA passkey names.
    fn generate(algorithm: Algorithm, rp_id: &str, user: &[u8]) -> Self {
        match algorithm {
            Algorithm::Es256 => Self::Es256(p256::ecdsa::SigningKey::random(&mut OsRng)),
            Algorithm::EdDsa => Self::EdDsa(ed25519_dalek::SigningKey::generate(&mut OsRng)),
            Algorithm::MlDsa65 | Algorithm::MlDsa87 => Self::MlDsa(Box::new(
                Passkey::generate(rp_id, &b64(user), "", "", algorithm.cose(), 0).unwrap(),
            )),
        }
    }

    fn cose_key(&self) -> Vec<u8> {
        match self {
            Self::Es256(key) => {
                let point = key.verifying_key().to_encoded_point(false);
                Cbor::Map(vec![
                    (Cbor::Int(1), Cbor::Int(2)),
                    (Cbor::Int(3), Cbor::Int(-7)),
                    (Cbor::Int(-1), Cbor::Int(1)),
                    (Cbor::Int(-2), Cbor::Bytes(point.x().unwrap().to_vec())),
                    (Cbor::Int(-3), Cbor::Bytes(point.y().unwrap().to_vec())),
                ])
                .bytes()
            }
            Self::EdDsa(key) => Cbor::Map(vec![
                (Cbor::Int(1), Cbor::Int(1)),
                (Cbor::Int(3), Cbor::Int(-8)),
                (Cbor::Int(-1), Cbor::Int(6)),
                (
                    Cbor::Int(-2),
                    Cbor::Bytes(key.verifying_key().to_bytes().to_vec()),
                ),
            ])
            .bytes(),
            Self::MlDsa(passkey) => passkey.cose_public_key().unwrap(),
        }
    }

    /// Signs `auth_data` and the client data hash `client`.
    fn sign(&self, auth_data: &[u8], client: &[u8; 32]) -> Vec<u8> {
        let message = [auth_data, client].concat();
        match self {
            Self::Es256(key) => {
                let signature: p256::ecdsa::Signature = key.sign(&message);
                signature.to_der().as_bytes().to_vec()
            }
            Self::EdDsa(key) => key.sign(&message).to_bytes().to_vec(),
            Self::MlDsa(passkey) => {
                let verified = auth_data[32] & UV != 0;
                let assertion = passkey.assert(client, verified).unwrap();
                assert_eq!(assertion.authenticator_data, auth_data);
                assertion.signature
            }
        }
    }
}

/// The subset of CBOR an authenticator writes, in CTAP2 canonical form
/// when map keys are given in canonical order.
enum Cbor {
    Int(i64),
    Bytes(Vec<u8>),
    Text(&'static str),
    Map(Vec<(Self, Self)>),
}

fn head(out: &mut Vec<u8>, major: u8, value: u64) {
    let major = major << 5;
    if value < 24 {
        out.push(major | u8::try_from(value).unwrap());
    } else if let Ok(byte) = u8::try_from(value) {
        out.extend([major | 0x18, byte]);
    } else if let Ok(short) = u16::try_from(value) {
        out.push(major | 0x19);
        out.extend(short.to_be_bytes());
    } else {
        out.push(major | 0x1a);
        out.extend(u32::try_from(value).unwrap().to_be_bytes());
    }
}

impl Cbor {
    fn encode(&self, out: &mut Vec<u8>) {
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
                    key.encode(out);
                    value.encode(out);
                }
            }
        }
    }

    fn bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.encode(&mut out);
        out
    }
}

const UP: u8 = 0x01;
const UV: u8 = 0x04;
const BE: u8 = 0x08;
const BS: u8 = 0x10;
const AT: u8 = 0x40;

struct Credential {
    id: Vec<u8>,
    rp_id: String,
    user: Vec<u8>,
    key: Key,
    count: u32,
}

/// A software authenticator: a platform authenticator with synced
/// passkeys, whose answers a test can falsify.
pub struct Authenticator {
    pub algorithm: Algorithm,
    /// The origin the "browser" puts into the client data.
    pub origin: String,
    /// The relying party the authenticator scopes credentials to, in place
    /// of the one the options name.
    pub rp_id: Option<String>,
    /// Whether the authenticator verifies the user.
    pub uv: bool,
    /// Whether signatures advance the sign count; synced passkeys keep 0,
    /// and so do ML-DSA ones always.
    pub counts: bool,
    credentials: Vec<Credential>,
}

fn public_key(options: &Value) -> &Value {
    options.get("publicKey").unwrap_or(options)
}

impl Authenticator {
    /// An authenticator whose "browser" runs on `origin`.
    #[must_use]
    pub fn new(origin: &str, algorithm: Algorithm) -> Self {
        Self {
            algorithm,
            origin: origin.to_owned(),
            rp_id: None,
            uv: true,
            counts: algorithm == Algorithm::Es256,
            credentials: Vec::new(),
        }
    }

    const fn flags(&self) -> u8 {
        UP | BE | BS | if self.uv { UV } else { 0 }
    }

    /// The client data in the order browsers serialize it.
    fn client_data(&self, kind: &str, options: &Value) -> Vec<u8> {
        format!(
            "{{\"type\":{},\"challenge\":{},\"origin\":{},\"crossOrigin\":false}}",
            json!(kind),
            public_key(options)["challenge"],
            json!(self.origin),
        )
        .into_bytes()
    }

    /// Answers creation options with a new discoverable credential.
    pub fn create(&mut self, options: &Value) -> Value {
        let options_key = public_key(options);
        let rp_id = self
            .rp_id
            .clone()
            .unwrap_or_else(|| options_key["rp"]["id"].as_str().unwrap().to_owned());
        assert!(
            options_key["pubKeyCredParams"]
                .as_array()
                .unwrap()
                .iter()
                .any(|param| param["alg"] == self.algorithm.cose()),
            "{options}"
        );
        assert_eq!(
            options_key["authenticatorSelection"]["residentKey"], "required",
            "{options}"
        );
        assert_eq!(
            options_key["authenticatorSelection"]["userVerification"], "required",
            "{options}"
        );
        let user = unb64(options_key["user"]["id"].as_str().unwrap()).unwrap();
        let key = Key::generate(self.algorithm, &rp_id, &user);
        let id = random::<16>().to_vec();
        let mut auth_data = sha256(rp_id.as_bytes()).to_vec();
        auth_data.push(self.flags() | AT);
        auth_data.extend(0_u32.to_be_bytes());
        auth_data.extend([0; 16]);
        auth_data.extend(u16::try_from(id.len()).unwrap().to_be_bytes());
        auth_data.extend(&id);
        auth_data.extend(key.cose_key());
        let attestation = Cbor::Map(vec![
            (Cbor::Text("fmt"), Cbor::Text("none")),
            (Cbor::Text("attStmt"), Cbor::Map(Vec::new())),
            (Cbor::Text("authData"), Cbor::Bytes(auth_data.clone())),
        ])
        .bytes();
        let client_data = self.client_data("webauthn.create", options);
        self.credentials.push(Credential {
            id: id.clone(),
            rp_id,
            user,
            key,
            count: 0,
        });
        json!({
            "id": b64(&id),
            "rawId": b64(&id),
            "type": "public-key",
            "response": {
                "clientDataJSON": b64(&client_data),
                "attestationObject": b64(&attestation),
                "authenticatorData": b64(&auth_data),
                "transports": ["internal", "hybrid"],
                "publicKeyAlgorithm": self.algorithm.cose(),
            },
            "clientExtensionResults": {},
            "authenticatorAttachment": "platform",
        })
    }

    /// Answers request options with the newest credential for the relying
    /// party, naming the account `user_handle` overrides.
    pub fn get(&mut self, options: &Value) -> Value {
        self.get_with(options, None)
    }

    /// Answers request options, naming `user_handle` as the account when
    /// one is given.
    pub fn get_with(&mut self, options: &Value, user_handle: Option<&[u8]>) -> Value {
        let options_key = public_key(options);
        assert_eq!(options_key["userVerification"], "required", "{options}");
        let rp_id = options_key["rpId"].as_str().unwrap().to_owned();
        let flags = self.flags();
        let counts = self.counts;
        let client_data = self.client_data("webauthn.get", options);
        let credential = self
            .credentials
            .iter_mut()
            .rev()
            .find(|credential| credential.rp_id == rp_id)
            .expect("no credential for the relying party");
        if counts {
            credential.count += 1;
        }
        let mut auth_data = sha256(credential.rp_id.as_bytes()).to_vec();
        auth_data.push(flags);
        auth_data.extend(credential.count.to_be_bytes());
        let signature = credential.key.sign(&auth_data, &sha256(&client_data));
        json!({
            "id": b64(&credential.id),
            "rawId": b64(&credential.id),
            "type": "public-key",
            "response": {
                "clientDataJSON": b64(&client_data),
                "authenticatorData": b64(&auth_data),
                "signature": b64(&signature),
                "userHandle": b64(user_handle.unwrap_or(&credential.user)),
            },
            "clientExtensionResults": {},
            "authenticatorAttachment": "platform",
        })
    }

    /// The account the newest credential belongs to.
    #[must_use]
    pub fn user_handle(&self) -> Vec<u8> {
        self.credentials.last().unwrap().user.clone()
    }

    /// Forgets every credential but the newest, as a lost phone would.
    pub fn keep_only_newest(&mut self) {
        let newest = self.credentials.pop().unwrap();
        self.credentials = vec![newest];
    }

    /// Whether the authenticator holds a credential.
    #[must_use]
    pub const fn has_credentials(&self) -> bool {
        !self.credentials.is_empty()
    }

    /// Forgets every credential.
    pub fn forget(&mut self) {
        self.credentials.clear();
    }
}
