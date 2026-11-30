// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! A software authenticator that answers WebAuthn creation and request
//! options the way a browser's `PublicKeyCredential.toJSON()` does, with
//! ES256 or EdDSA keys and attestation `none`, and the steps the passkey
//! page's module takes against the server.

use ed25519_dalek::Signer as _;
use pasejo_protocol::encoding::{b64, random, sha256, unb64};
use rand_core::OsRng;
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};

use super::{Client, Harness, Reply, between};

/// The algorithm of the passkeys an authenticator creates.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Algorithm {
    Es256,
    EdDsa,
}

impl Algorithm {
    const fn cose(self) -> i64 {
        match self {
            Self::Es256 => -7,
            Self::EdDsa => -8,
        }
    }
}

enum Key {
    Es256(p256::ecdsa::SigningKey),
    EdDsa(ed25519_dalek::SigningKey),
}

impl Key {
    fn generate(algorithm: Algorithm) -> Self {
        match algorithm {
            Algorithm::Es256 => Self::Es256(p256::ecdsa::SigningKey::random(&mut OsRng)),
            Algorithm::EdDsa => Self::EdDsa(ed25519_dalek::SigningKey::generate(&mut OsRng)),
        }
    }

    fn cose_key(&self) -> Cbor {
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
            }
            Self::EdDsa(key) => Cbor::Map(vec![
                (Cbor::Int(1), Cbor::Int(1)),
                (Cbor::Int(3), Cbor::Int(-8)),
                (Cbor::Int(-1), Cbor::Int(6)),
                (
                    Cbor::Int(-2),
                    Cbor::Bytes(key.verifying_key().to_bytes().to_vec()),
                ),
            ]),
        }
    }

    fn sign(&self, message: &[u8]) -> Vec<u8> {
        match self {
            Self::Es256(key) => {
                let signature: p256::ecdsa::Signature = key.sign(message);
                signature.to_der().as_bytes().to_vec()
            }
            Self::EdDsa(key) => key.sign(message).to_bytes().to_vec(),
        }
    }
}

/// The subset of CBOR an authenticator writes, in CTAP2 canonical form
/// when map keys are given in canonical order.
enum Cbor {
    Int(i64),
    Bytes(Vec<u8>),
    Text(&'static str),
    Map(Vec<(Cbor, Cbor)>),
}

fn head(out: &mut Vec<u8>, major: u8, value: u64) {
    let major = major << 5;
    if value < 24 {
        out.push(major | u8::try_from(value).unwrap());
    } else if let Ok(byte) = u8::try_from(value) {
        out.extend([major | 24, byte]);
    } else if let Ok(short) = u16::try_from(value) {
        out.push(major | 25);
        out.extend(short.to_be_bytes());
    } else {
        out.push(major | 26);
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
    /// Whether signatures advance the sign count; synced passkeys keep 0.
    pub counts: bool,
    credentials: Vec<Credential>,
}

fn public_key(options: &Value) -> &Value {
    options.get("publicKey").unwrap_or(options)
}

impl Authenticator {
    pub fn new(harness: &Harness, algorithm: Algorithm) -> Self {
        Self {
            algorithm,
            origin: harness.url.clone(),
            rp_id: None,
            uv: true,
            counts: algorithm == Algorithm::Es256,
            credentials: Vec::new(),
        }
    }

    fn flags(&self) -> u8 {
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
        let key = Key::generate(self.algorithm);
        let id = random::<16>().to_vec();
        let mut auth_data = sha256(rp_id.as_bytes()).to_vec();
        auth_data.push(self.flags() | AT);
        auth_data.extend(0_u32.to_be_bytes());
        auth_data.extend([0; 16]);
        auth_data.extend(u16::try_from(id.len()).unwrap().to_be_bytes());
        auth_data.extend(&id);
        auth_data.extend(key.cose_key().bytes());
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
        let mut message = auth_data.clone();
        message.extend(sha256(&client_data));
        let signature = credential.key.sign(&message);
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
    pub fn user_handle(&self) -> Vec<u8> {
        self.credentials.last().unwrap().user.clone()
    }

    /// Forgets every credential but the newest, as a lost phone would.
    pub fn keep_only_newest(&mut self) {
        let newest = self.credentials.pop().unwrap();
        self.credentials = vec![newest];
    }

    /// Forgets every credential.
    pub fn forget(&mut self) {
        self.credentials.clear();
    }
}

impl Reply {
    /// The `name=value` pairs of the cookies the reply sets.
    pub fn cookies(&self) -> Vec<String> {
        self.headers
            .get_all("set-cookie")
            .iter()
            .filter_map(|value| value.to_str().ok())
            .filter_map(|value| value.split(';').next())
            .map(ToOwned::to_owned)
            .collect()
    }
}

impl Harness {
    /// Sends JSON to a passkey endpoint with `cookies`.
    pub async fn passkey_post(&self, path: &str, body: &Value, cookies: &[String]) -> Reply {
        let mut request = self
            .http
            .post(format!("{}{path}", self.url))
            .header("content-type", "application/json")
            .body(body.to_string());
        if !cookies.is_empty() {
            request = request.header("cookie", cookies.join("; "));
        }
        Reply::from(request.send().await.unwrap()).await
    }

    /// Opens a page of a browser flow and answers the passkey flow it
    /// carries.
    pub async fn passkey_flow(&self, url: &str) -> String {
        let page = Reply::from(self.http.get(url).send().await.unwrap()).await;
        assert_eq!(page.status, StatusCode::OK, "{}", page.text());
        assert!(page.text().contains("/console/js/passkey-main.js"));
        between(&page.text(), "data-flow=\"", "\"").expect("a passkey flow")
    }

    /// Creates an account named `name` with a new passkey of
    /// `authenticator`, continuing `flow`.
    pub async fn passkey_sign_up(
        &self,
        authenticator: &mut Authenticator,
        flow: Option<&str>,
        name: &str,
    ) -> Reply {
        let options = self
            .passkey_post(
                "/auth/passkey/sign-up/options",
                &json!({"flow": flow, "name": name}),
                &[],
            )
            .await;
        assert_eq!(options.status, StatusCode::OK, "{}", options.text());
        let options: Value = options.json();
        let credential = authenticator.create(&options["options"]);
        self.passkey_post(
            "/auth/passkey/sign-up",
            &json!({"token": options["token"], "credential": credential}),
            &[],
        )
        .await
    }

    /// Signs in with `authenticator`'s newest passkey, continuing `flow`.
    pub async fn passkey_sign_in(
        &self,
        authenticator: &mut Authenticator,
        flow: Option<&str>,
    ) -> Reply {
        let options = self
            .passkey_post("/auth/passkey/sign-in/options", &json!({"flow": flow}), &[])
            .await;
        assert_eq!(options.status, StatusCode::OK, "{}", options.text());
        let options: Value = options.json();
        let credential = authenticator.get(&options["options"]);
        self.passkey_post(
            "/auth/passkey/sign-in",
            &json!({"token": options["token"], "credential": credential}),
            &[],
        )
        .await
    }

    /// Signs a new device in through the device grant, approving it after
    /// a sign-up as `name` with `authenticator`, or a sign-in when the
    /// authenticator already holds a passkey.
    pub async fn passkey_client(&self, authenticator: &mut Authenticator, name: &str) -> Client {
        let key = ed25519_dalek::SigningKey::generate(&mut OsRng);
        let authorization: pasejo_protocol::api::DeviceAuthorization = self
            .raw(
                Method::POST,
                "/v1/auth/device",
                Some(json!({
                    "signing_key": b64(key.verifying_key().as_bytes()),
                    "label": name,
                })),
            )
            .await
            .ok();
        let approval = self
            .passkey_approval(
                authenticator,
                &authorization.verification_uri_complete,
                name,
            )
            .await;
        assert_eq!(
            self.approve(&approval, "approve").await.status,
            StatusCode::OK
        );
        let response = self.poll(&key, &authorization.device_code).await.ok();
        self.client(key, response)
    }

    /// Follows a device grant's verification URL through the passkey page
    /// and answers the approval token of its decision.
    pub async fn passkey_approval(
        &self,
        authenticator: &mut Authenticator,
        url: &str,
        name: &str,
    ) -> String {
        let flow = self.passkey_flow(url).await;
        let reply = if authenticator.credentials.is_empty() {
            self.passkey_sign_up(authenticator, Some(&flow), name).await
        } else {
            self.passkey_sign_in(authenticator, Some(&flow)).await
        };
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.text());
        let finished: Value = reply.json();
        finished["next"]["approve"]["approval"]
            .as_str()
            .unwrap_or_else(|| panic!("no approval in {finished}"))
            .to_owned()
    }
}

/// The configuration of a server that signs in with passkeys only and
/// lets anyone sign up.
pub fn options() -> super::Options {
    super::Options {
        oidc: false,
        extra: "[passkeys]\nenabled = true\nregistration = \"anyone\"\n".into(),
        ..super::Options::default()
    }
}
