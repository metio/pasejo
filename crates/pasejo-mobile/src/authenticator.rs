// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! The WebAuthn client and authenticator the core is: for the account
//! passkey it reads the server's options, builds the client data with the
//! app's origin, and answers with a passkey kept in a file store, in the
//! form `PublicKeyCredential.toJSON()` takes. For the platform's credential
//! provider it answers other relying parties the same way, over client data
//! a browser built and hashed, or client data built here for an app.
//!
//! The authenticator primitives (authenticator data, attestation `none`,
//! signatures) are `pasejo_protocol::passkey`'s, the same the browser host
//! uses. Every platform's app runs this code; only the origin it passes
//! differs, and [`AppOrigin`] names the platforms the core knows.

use pasejo_protocol::encoding::{b64, sha256};
use pasejo_protocol::passkey::{self, AppOrigin, Passkey, prf};
use serde::Deserialize as _;
use serde_json::{Value, json};

use crate::error::{MobileError, PasskeyRefusal};

/// What creation options ask the authenticator for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Creation {
    pub rp_id: String,
    /// The account's user handle, base64url.
    pub user_handle: String,
    pub user_name: String,
    pub user_display_name: String,
    /// The credentials the relying party already holds for this account,
    /// base64url, which the authenticator must not create another one
    /// beside.
    pub exclude: Vec<String>,
    /// The algorithm of the new passkey: the first one the relying party
    /// offers that pasejo creates ([`passkey::select`]).
    pub algorithm: i64,
    pub challenge: String,
    /// How long the relying party waits for the answer, in milliseconds,
    /// when the options say.
    pub timeout: Option<u64>,
    /// Whether `authenticatorSelection.userVerification` is `required`.
    pub verification_required: bool,
    /// The input of the `prf` extension, when the relying party asks for
    /// it.
    pub prf: Option<prf::Request>,
}

/// What request options ask the authenticator for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    pub rp_id: String,
    pub challenge: String,
    /// The credentials the server accepts, base64url; empty for a
    /// discoverable sign-in.
    pub allow: Vec<String>,
    /// Whether `userVerification` is `required`.
    pub verification_required: bool,
    /// The input of the `prf` extension, when the relying party asks for
    /// it.
    pub prf: Option<prf::Request>,
}

fn malformed() -> MobileError {
    MobileError::verification("the server's passkey options do not parse")
}

/// The options themselves, with or without their `publicKey` wrapper.
fn public_key(options: &Value) -> &Value {
    options.get("publicKey").unwrap_or(options)
}

fn text<'a>(value: &'a Value, key: &str) -> Result<&'a str, MobileError> {
    value.get(key).and_then(Value::as_str).ok_or_else(malformed)
}

/// The input of the `prf` extension in `options`.
fn prf_input(options: &Value) -> Result<Option<prf::Request>, MobileError> {
    options
        .get("extensions")
        .and_then(|extensions| extensions.get("prf"))
        .filter(|input| !input.is_null())
        .map(prf::Request::deserialize)
        .transpose()
        .map_err(|_| malformed())
}

/// Reads creation options, choosing the first algorithm they offer that
/// pasejo creates.
///
/// # Errors
///
/// `Verification` for options that do not parse, and
/// [`PasskeyRefusal::Algorithm`] when they offer none of
/// [`passkey::CREATED`].
pub fn creation(options: &Value) -> Result<Creation, MobileError> {
    let options = public_key(options);
    let rp = options.get("rp").ok_or_else(malformed)?;
    let user = options.get("user").ok_or_else(malformed)?;
    let offered: Vec<i64> = options
        .get("pubKeyCredParams")
        .and_then(Value::as_array)
        .ok_or_else(malformed)?
        .iter()
        .filter_map(|param| param.get("alg").and_then(Value::as_i64))
        .collect();
    let algorithm = passkey::select(&offered).ok_or(PasskeyRefusal::Algorithm)?;
    let user_name = text(user, "name")?.to_owned();
    Ok(Creation {
        rp_id: text(rp, "id")?.to_owned(),
        user_handle: text(user, "id")?.to_owned(),
        user_display_name: user
            .get("displayName")
            .and_then(Value::as_str)
            .unwrap_or(&user_name)
            .to_owned(),
        user_name,
        exclude: credential_ids(options, "excludeCredentials"),
        algorithm,
        challenge: text(options, "challenge")?.to_owned(),
        timeout: options.get("timeout").and_then(Value::as_u64),
        verification_required: requires_verification(options.get("authenticatorSelection")),
        prf: prf_input(options)?,
    })
}

/// Reads request options.
///
/// # Errors
///
/// `Verification` for options that do not parse.
pub fn request(options: &Value) -> Result<Request, MobileError> {
    let options = public_key(options);
    let allow = credential_ids(options, "allowCredentials");
    Ok(Request {
        rp_id: text(options, "rpId")?.to_owned(),
        challenge: text(options, "challenge")?.to_owned(),
        allow,
        verification_required: requires_verification(Some(options)),
        prf: prf_input(options)?,
    })
}

/// Whether `userVerification` of `options` is `required`. `preferred`, the
/// default, and `discouraged` leave the choice to the authenticator.
fn requires_verification(options: Option<&Value>) -> bool {
    options
        .and_then(|options| options.get("userVerification"))
        .and_then(Value::as_str)
        == Some("required")
}

/// The app origin `origin` names.
///
/// # Errors
///
/// [`PasskeyRefusal::AppOrigin`] for anything else.
pub fn app_origin(origin: &str) -> Result<AppOrigin, MobileError> {
    AppOrigin::parse(origin.trim()).ok_or_else(|| PasskeyRefusal::AppOrigin.into())
}

/// Whether `rp_id` may scope passkeys for a server at `host`: the host
/// itself or a domain above it, as WebAuthn allows a page on that host.
#[must_use]
pub fn covers(rp_id: &str, host: &str) -> bool {
    !rp_id.is_empty() && (host == rp_id || host.ends_with(&format!(".{rp_id}")))
}

/// The client data of a ceremony of `kind` (`webauthn.create` or
/// `webauthn.get`), in the order WebAuthn's serialization prescribes.
#[must_use]
pub fn client_data(kind: &str, challenge: &str, origin: AppOrigin) -> Vec<u8> {
    format!(
        "{{\"type\":{},\"challenge\":{},\"origin\":{},\"crossOrigin\":false}}",
        json!(kind),
        json!(challenge),
        json!(origin.to_string()),
    )
    .into_bytes()
}

fn unusable(error: &pasejo_protocol::passkey::PasskeyError) -> MobileError {
    MobileError::key(error.to_string())
}

/// The credential identifiers a list of credential descriptors names.
fn credential_ids(options: &Value, key: &str) -> Vec<String> {
    options
        .get(key)
        .and_then(Value::as_array)
        .map_or_default(|credentials| {
            credentials
                .iter()
                .filter_map(|credential| credential.get("id").and_then(Value::as_str))
                .map(ToOwned::to_owned)
                .collect()
        })
}

/// A new passkey for what `creation` asks, created at `now` (milliseconds
/// since the epoch).
///
/// # Errors
///
/// `Verification` for user fields a passkey cannot hold.
pub fn generate(creation: &Creation, now: u64) -> Result<Passkey, MobileError> {
    Passkey::generate(
        &creation.rp_id,
        &creation.user_handle,
        &creation.user_name,
        &creation.user_display_name,
        creation.algorithm,
        now,
    )
    .map_err(|error| MobileError::verification(error.to_string()))
}

/// The client data a ceremony is answered over.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientData<'a> {
    /// Client data the core built, which the answer carries.
    Json(&'a [u8]),
    /// The SHA-256 of client data a browser built and keeps. The answer's
    /// `clientDataJSON` is empty, since the core never saw the client
    /// data; the browser answers the page with its own.
    Hash(&'a [u8; 32]),
}

impl ClientData<'_> {
    fn hash(self) -> [u8; 32] {
        match self {
            Self::Json(data) => sha256(data),
            Self::Hash(hash) => *hash,
        }
    }

    fn json(self) -> String {
        match self {
            Self::Json(data) => b64(data),
            Self::Hash(_) => String::new(),
        }
    }
}

/// The registration of `passkey` for `client_data`, as
/// `PublicKeyCredential.toJSON()` writes it. Attestation `none` signs
/// nothing, so only the answer's `clientDataJSON` depends on the client
/// data. A new passkey holds a PRF secret exactly when its relying party
/// asked for the `prf` extension, and the answer then says it is enabled.
///
/// # Errors
///
/// A key error for a passkey that does not check.
pub fn registration(
    passkey: &Passkey,
    client_data: ClientData<'_>,
    user_verified: bool,
) -> Result<Value, MobileError> {
    let authenticator_data = passkey
        .registration_authenticator_data(user_verified)
        .map_err(|error| unusable(&error))?;
    let attestation = passkey
        .attestation_object(user_verified)
        .map_err(|error| unusable(&error))?;
    let public_key = passkey.public_key_der().map_err(|error| unusable(&error))?;
    let extensions = if passkey.prf.is_some() {
        json!({"prf": {"enabled": true}})
    } else {
        json!({})
    };
    Ok(json!({
        "id": passkey.credential_id,
        "rawId": passkey.credential_id,
        "type": "public-key",
        "response": {
            "clientDataJSON": client_data.json(),
            "attestationObject": b64(&attestation),
            "authenticatorData": b64(&authenticator_data),
            "publicKey": b64(&public_key),
            "publicKeyAlgorithm": passkey.algorithm,
            "transports": ["internal"],
        },
        "clientExtensionResults": extensions,
        "authenticatorAttachment": "platform",
    }))
}

/// The `clientExtensionResults` of an assertion: nothing unless the request
/// asked for the `prf` extension, and `results` only with `outputs`.
#[must_use]
pub fn assertion_extensions(requested: bool, outputs: Option<&prf::Outputs>) -> Value {
    match outputs {
        _ if !requested => json!({}),
        None => json!({"prf": {}}),
        Some(outputs) => json!({"prf": {"results": outputs}}),
    }
}

/// The assertion of `passkey` over `client_data`, as
/// `PublicKeyCredential.toJSON()` writes it, with `extensions` as its
/// `clientExtensionResults`.
///
/// # Errors
///
/// A key error for a passkey that does not check.
pub fn assertion(
    passkey: &Passkey,
    client_data: ClientData<'_>,
    user_verified: bool,
    extensions: &Value,
) -> Result<Value, MobileError> {
    let signed = passkey
        .assert(&client_data.hash(), user_verified)
        .map_err(|error| unusable(&error))?;
    Ok(json!({
        "id": passkey.credential_id,
        "rawId": passkey.credential_id,
        "type": "public-key",
        "response": {
            "clientDataJSON": client_data.json(),
            "authenticatorData": b64(&signed.authenticator_data),
            "signature": b64(&signed.signature),
            "userHandle": passkey.user_handle,
        },
        "clientExtensionResults": extensions,
        "authenticatorAttachment": "platform",
    }))
}

#[cfg(test)]
mod tests {
    use p256::ecdsa::signature::Verifier as _;
    use p256::pkcs8::DecodePublicKey as _;
    use pasejo_protocol::encoding::unb64;

    use super::*;

    const UP: u8 = 0x01;
    const UV: u8 = 0x04;
    const BE: u8 = 0x08;
    const BS: u8 = 0x10;
    const AT: u8 = 0x40;
    /// The AAGUID of pasejo's authenticator, spelled out here so the test
    /// does not read it from the code under test.
    const AAGUID: &str = "408d07d2-5c4f-4100-a237-880e7f9efd10";

    fn origin() -> AppOrigin {
        AppOrigin::Android {
            certificate_sha256: sha256(b"signing certificate"),
        }
    }

    fn passkey() -> Passkey {
        Passkey::generate(
            "app.pasejo.org",
            &b64(&[5; 16]),
            "Alice",
            "Alice",
            passkey::ES256,
            1,
        )
        .unwrap()
    }

    fn field(value: &Value, path: &[&str]) -> Vec<u8> {
        let mut value = value;
        for key in path {
            value = &value[*key];
        }
        unb64(value.as_str().unwrap()).unwrap()
    }

    fn key(public_key: &[u8]) -> p256::ecdsa::VerifyingKey {
        p256::PublicKey::from_public_key_der(public_key)
            .unwrap()
            .into()
    }

    #[test]
    fn creation_options_name_the_account_and_the_first_algorithm_pasejo_creates() {
        let options = json!({"publicKey": {
            "rp": {"id": "app.pasejo.org", "name": "pasejo"},
            "user": {"id": "BQUF", "name": "Alice", "displayName": "Alice A."},
            "challenge": "Y2hhbGxlbmdl",
            "timeout": 300_000,
            "pubKeyCredParams": [{"type": "public-key", "alg": -8}, {"type": "public-key", "alg": -7}],
            "excludeCredentials": [{"type": "public-key", "id": "AQ"}],
        }});
        assert_eq!(
            creation(&options).unwrap(),
            Creation {
                rp_id: "app.pasejo.org".into(),
                user_handle: "BQUF".into(),
                user_name: "Alice".into(),
                user_display_name: "Alice A.".into(),
                exclude: vec!["AQ".into()],
                algorithm: passkey::ES256,
                challenge: "Y2hhbGxlbmdl".into(),
                timeout: Some(300_000),
                verification_required: false,
                prf: None,
            }
        );
        let mut required = options.clone();
        required["publicKey"]["authenticatorSelection"] = json!({"userVerification": "required"});
        assert!(creation(&required).unwrap().verification_required);
        let mut ml_dsa = options.clone();
        ml_dsa["publicKey"]["pubKeyCredParams"] = json!([
            {"type": "public-key", "alg": -49},
            {"type": "public-key", "alg": -50},
            {"type": "public-key", "alg": -7},
        ]);
        assert_eq!(creation(&ml_dsa).unwrap().algorithm, passkey::ML_DSA_65);
        let mut eddsa_only = options.clone();
        eddsa_only["publicKey"]["pubKeyCredParams"] = json!([{"type": "public-key", "alg": -8}]);
        assert_eq!(creation(&eddsa_only), Err(PasskeyRefusal::Algorithm.into()));
        let mut no_user = options;
        no_user["publicKey"]["user"] = Value::Null;
        assert!(matches!(
            creation(&no_user),
            Err(MobileError::Verification { .. })
        ));
    }

    #[test]
    fn request_options_name_the_relying_party_and_the_allowed_credentials() {
        let options = json!({"publicKey": {"rpId": "app.pasejo.org", "challenge": "Yw", "userVerification": "required"}});
        assert_eq!(
            request(&options).unwrap(),
            Request {
                rp_id: "app.pasejo.org".into(),
                challenge: "Yw".into(),
                allow: Vec::new(),
                verification_required: true,
                prf: None,
            }
        );
        let listed = json!({"rpId": "a.org", "challenge": "Yw", "allowCredentials": [{"type": "public-key", "id": "AQ"}]});
        assert_eq!(request(&listed).unwrap().allow, vec!["AQ"]);
        assert!(!request(&listed).unwrap().verification_required);
    }

    #[test]
    fn options_carry_the_prf_extension_s_input() {
        let mut create = json!({
            "rp": {"id": "a.org"},
            "user": {"id": "BQUF", "name": "Alice"},
            "challenge": "Yw",
            "pubKeyCredParams": [{"type": "public-key", "alg": -7}],
            "extensions": {"prf": {}},
        });
        assert_eq!(
            creation(&create).unwrap().prf,
            Some(prf::Request::default())
        );
        create["extensions"] = json!({"credProps": true});
        assert_eq!(creation(&create).unwrap().prf, None);
        let mut get = json!({
            "rpId": "a.org",
            "challenge": "Yw",
            "extensions": {"prf": {"eval": {"first": "AQ"}, "evalByCredential": {"BQ": {"first": "Ag", "second": "Aw"}}}},
        });
        let input = request(&get).unwrap().prf.unwrap();
        assert_eq!(input.eval.unwrap().first, [1]);
        assert_eq!(input.eval_by_credential["BQ"].second, Some(vec![3]));
        get["extensions"] = json!({"prf": {"eval": {"first": "not base64!"}}});
        assert!(matches!(
            request(&get),
            Err(MobileError::Verification { .. })
        ));
    }

    #[test]
    fn relying_parties_cover_their_host_and_hosts_below_them() {
        assert!(covers("app.pasejo.org", "app.pasejo.org"));
        assert!(covers("pasejo.org", "app.pasejo.org"));
        assert!(!covers("app.pasejo.org", "pasejo.org"));
        assert!(!covers("sejo.org", "app.pasejo.org"));
        assert!(!covers("", "app.pasejo.org"));
    }

    #[test]
    fn client_data_follows_webauthns_serialization_with_the_app_origin() {
        let data = client_data("webauthn.get", "Yw", origin());
        let expected = format!(
            "{{\"type\":\"webauthn.get\",\"challenge\":\"Yw\",\"origin\":\"android:apk-key-hash:{}\",\"crossOrigin\":false}}",
            b64(&sha256(b"signing certificate"))
        );
        assert_eq!(String::from_utf8(data).unwrap(), expected);
        assert!(app_origin("https://app.pasejo.org").is_err());
        assert_eq!(app_origin(&origin().to_string()), Ok(origin()));
    }

    #[test]
    fn a_registration_carries_the_attested_credential_in_its_authenticator_data() {
        let passkey = passkey();
        let data = client_data("webauthn.create", "Yw", origin());
        let response = registration(&passkey, ClientData::Json(&data), true).unwrap();
        assert_eq!(field(&response, &["response", "clientDataJSON"]), data);
        let authenticator_data = field(&response, &["response", "authenticatorData"]);
        assert_eq!(authenticator_data[..32], sha256(b"app.pasejo.org"));
        assert_eq!(authenticator_data[32], UP | UV | BE | BS | AT);
        assert_eq!(authenticator_data[33..37], [0, 0, 0, 0]);
        let aaguid: Vec<u8> = (0..16)
            .map(|index| {
                let hex = AAGUID.replace('-', "");
                u8::from_str_radix(&hex[index * 2..index * 2 + 2], 16).unwrap()
            })
            .collect();
        assert_eq!(authenticator_data[37..53], aaguid);
        let credential_id = unb64(&passkey.credential_id).unwrap();
        assert_eq!(authenticator_data[53..55], [0, 16]);
        assert_eq!(authenticator_data[55..71], credential_id);
        let attestation = field(&response, &["response", "attestationObject"]);
        assert!(attestation.ends_with(&authenticator_data));
        // The COSE key after the credential carries the SPKI's point.
        let point = key(&field(&response, &["response", "publicKey"])).to_encoded_point(false);
        let cose = &authenticator_data[71..];
        assert!(
            cose.windows(32)
                .any(|window| window == point.x().unwrap().as_slice())
        );
        assert!(
            cose.windows(32)
                .any(|window| window == point.y().unwrap().as_slice())
        );
        assert_eq!(response["response"]["publicKeyAlgorithm"], -7);
        assert_eq!(
            field(&response, &["rawId"]),
            unb64(&passkey.credential_id).unwrap()
        );
    }

    #[test]
    fn an_assertion_verifies_with_the_registered_public_key() {
        let passkey = passkey();
        let registered = registration(
            &passkey,
            ClientData::Json(&client_data("webauthn.create", "Yw", origin())),
            true,
        )
        .unwrap();
        let public_key = key(&field(&registered, &["response", "publicKey"]));
        let data = client_data("webauthn.get", "Zg", origin());
        let response = assertion(&passkey, ClientData::Json(&data), false, &json!({})).unwrap();
        let authenticator_data = field(&response, &["response", "authenticatorData"]);
        assert_eq!(authenticator_data.len(), 37);
        assert_eq!(authenticator_data[..32], sha256(b"app.pasejo.org"));
        assert_eq!(authenticator_data[32], UP | BE | BS);
        assert_eq!(authenticator_data[33..], [0, 0, 0, 0]);
        let signature =
            p256::ecdsa::Signature::from_der(&field(&response, &["response", "signature"]))
                .unwrap();
        let mut message = authenticator_data;
        message.extend(sha256(&data));
        assert!(public_key.verify(&message, &signature).is_ok());
        let mut other = message;
        other[0] ^= 1;
        assert!(public_key.verify(&other, &signature).is_err());
        assert_eq!(field(&response, &["response", "userHandle"]), vec![5; 16]);
    }

    #[test]
    fn answers_over_a_browser_s_hash_sign_that_hash_and_carry_no_client_data() {
        let passkey = passkey();
        let registered = registration(&passkey, ClientData::Hash(&[9; 32]), true).unwrap();
        assert_eq!(registered["response"]["clientDataJSON"], "");
        let public_key = key(&field(&registered, &["response", "publicKey"]));
        let browser_data =
            br#"{"type":"webauthn.get","challenge":"Yw","origin":"https://example.com"}"#;
        let hash = sha256(browser_data);
        let response = assertion(&passkey, ClientData::Hash(&hash), true, &json!({})).unwrap();
        assert_eq!(response["response"]["clientDataJSON"], "");
        let authenticator_data = field(&response, &["response", "authenticatorData"]);
        assert_eq!(authenticator_data[32], UP | UV | BE | BS);
        let signature =
            p256::ecdsa::Signature::from_der(&field(&response, &["response", "signature"]))
                .unwrap();
        let mut message = authenticator_data;
        message.extend(hash);
        assert!(public_key.verify(&message, &signature).is_ok());
        let same = assertion(&passkey, ClientData::Json(browser_data), true, &json!({})).unwrap();
        assert_eq!(
            same["response"]["authenticatorData"],
            response["response"]["authenticatorData"]
        );
    }
}
