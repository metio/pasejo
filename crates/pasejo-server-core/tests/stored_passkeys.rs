// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Passkeys kept in a store register at and sign in to a relying party
//! that verifies them with `webauthn_rp`, a WebAuthn library written
//! independently of the authenticator code in `pasejo_protocol::passkey`.

use pasejo_protocol::api::ErrorCode;
use pasejo_protocol::encoding::{b64, random, sha256};
use pasejo_protocol::passkey::{EDDSA, ES256, ML_DSA_65, ML_DSA_87, Passkey};
use pasejo_protocol::{Id, Millis};
use pasejo_server_core::passkeys::{
    Accepted, Assertion, RelyingParty, RequirePostQuantum, StoredCredential, cose_algorithm,
    finish_assertion, finish_registration, post_quantum, start_assertion, start_registration,
};
use serde_json::{Value, json};

const ORIGIN: &str = "https://example.com";

/// Keys made for these tests only.
const P256_KEY: &str = "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgHtZHwfZyc_wnMxw1UHgh9e3ULAL0iInliuHgktijRGChRANCAAS2h4u_1v7swZhU-l9WdaUXYawsSrRgdfev1rgEm4NcvI4AsSUZ-DIb2Ja2SO51H-30CO60HnJrqMksd1tubc1p";
const OTHER_P256_KEY: &str = "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgRllVrZ50oWVex6JD86t6fJ7Y0_kr0zzUyCUDVzfNr-KhRANCAAQLKc0fZi9LfN5Mt_29jAfMj1TBgV--JVptZRe_F47t2V3eKvaav5hkJEDKvrCRWt5Y8Q9NmFz5gXLhJX9rIg-7";
const ED25519_KEY: &str = "MC4CAQAwBQYDK2VwBCIEIJgJ4gITBHZyrXKQP2WPQc8uSab84n0dv0TqDtjW_DBp";

/// The time every ceremony of these tests runs at.
const NOW: Millis = 1_800_000_000_000;

fn party() -> RelyingParty {
    RelyingParty::new("example.com", vec![ORIGIN.to_owned()]).unwrap()
}

fn passkey(user: Id, algorithm: i64, key: &str) -> Passkey {
    let mut passkey = Passkey::default();
    passkey.rp_id = String::from("example.com");
    passkey.credential_id = b64(&random::<16>());
    passkey.user_handle = b64(user.as_bytes());
    passkey.user_name = String::from("alice");
    passkey.algorithm = algorithm;
    passkey.key = key.to_owned();
    passkey
}

fn client_data(kind: &str, options: &Value, origin: &str) -> Vec<u8> {
    let options = options.get("publicKey").unwrap_or(options);
    format!(
        "{{\"type\":{},\"challenge\":{},\"origin\":{},\"crossOrigin\":false}}",
        json!(kind),
        options["challenge"],
        json!(origin),
    )
    .into_bytes()
}

fn register(party: &RelyingParty, user: Id, passkey: &Passkey) -> StoredCredential {
    try_register(party, user, passkey, ORIGIN).unwrap()
}

/// Registers `passkey` from a client whose client data names `origin`.
fn try_register(
    party: &RelyingParty,
    user: Id,
    passkey: &Passkey,
    origin: &str,
) -> Option<StoredCredential> {
    let started = start_registration(party, user, "alice", &[], Accepted::Any, NOW).unwrap();
    let response = json!({
        "id": passkey.credential_id,
        "rawId": passkey.credential_id,
        "type": "public-key",
        "response": {
            "clientDataJSON": b64(&client_data("webauthn.create", &started.options, origin)),
            "attestationObject": b64(&passkey.attestation_object(true).unwrap()),
            "transports": ["internal", "hybrid"],
        },
        "clientExtensionResults": {},
    });
    let (credential, _) = finish_registration(
        party,
        &started.state,
        response.to_string().as_bytes(),
        Accepted::Any,
        NOW,
    )
    .ok()?;
    assert_eq!(b64(&credential.id), passkey.credential_id);
    assert_eq!(credential.user, user);
    Some(StoredCredential {
        id: credential.id,
        user: credential.user,
        static_state: credential.static_state,
        dynamic_state: credential.dynamic_state,
    })
}

/// Signs in with `passkey`, letting `tamper` change the signed answer.
fn sign_in(
    party: &RelyingParty,
    passkey: &Passkey,
    stored: &StoredCredential,
    tamper: impl FnOnce(&mut Vec<u8>, &mut Vec<u8>),
) -> bool {
    sign_in_from(party, passkey, stored, ORIGIN, tamper)
}

/// Signs in from a client whose client data names `origin`.
fn sign_in_from(
    party: &RelyingParty,
    passkey: &Passkey,
    stored: &StoredCredential,
    origin: &str,
    tamper: impl FnOnce(&mut Vec<u8>, &mut Vec<u8>),
) -> bool {
    let started = start_assertion(party, NOW).unwrap();
    let client_data = client_data("webauthn.get", &started.options, origin);
    let assertion = passkey.assert(&sha256(&client_data), true).unwrap();
    let mut authenticator_data = assertion.authenticator_data.clone();
    let mut signature = assertion.signature.clone();
    tamper(&mut authenticator_data, &mut signature);
    let response = json!({
        "id": passkey.credential_id,
        "rawId": passkey.credential_id,
        "type": "public-key",
        "response": {
            "clientDataJSON": b64(&client_data),
            "authenticatorData": b64(&authenticator_data),
            "signature": b64(&signature),
            "userHandle": passkey.user_handle,
        },
        "clientExtensionResults": {},
    });
    let parsed = Assertion::parse(response.to_string().as_bytes()).unwrap();
    finish_assertion(party, &started.state, &parsed, stored, NOW).is_ok()
}

#[test]
fn stored_passkeys_register_and_sign_in_at_an_independent_relying_party() {
    let party = party();
    for (algorithm, key) in [(ES256, P256_KEY), (EDDSA, ED25519_KEY)] {
        let user = Id::random();
        let passkey = passkey(user, algorithm, key);
        let stored = register(&party, user, &passkey);
        assert_eq!(cose_algorithm(&stored.static_state), Some(algorithm));
        assert!(!post_quantum(algorithm));
        assert!(sign_in(&party, &passkey, &stored, |_, _| {}), "{algorithm}");
        assert!(sign_in(&party, &passkey, &stored, |_, _| {}), "{algorithm}");
    }
}

#[test]
fn the_relying_party_refuses_altered_answers_and_other_keys() {
    let party = party();
    let user = Id::random();
    let passkey = passkey(user, ES256, P256_KEY);
    let stored = register(&party, user, &passkey);
    assert!(!sign_in(&party, &passkey, &stored, |data, _| data[32] &= !0x04));
    assert!(!sign_in(&party, &passkey, &stored, |data, _| data[0] ^= 1));
    assert!(!sign_in(&party, &passkey, &stored, |_, signature| {
        let last = signature.len() - 1;
        signature[last] ^= 1;
    }));
    let mut other = passkey.clone();
    other.key = String::from(OTHER_P256_KEY);
    assert!(!sign_in(&party, &other, &stored, |_, _| {}));
}

/// `webauthn_rp` compares the client data's origin with the allowed
/// origins as exact strings, so an Android app's
/// `android:apk-key-hash:` origin verifies once the relying party lists
/// it, and only then.
#[test]
fn a_listed_app_origin_registers_and_signs_in_and_an_unlisted_one_does_not() {
    let app = format!(
        "android:apk-key-hash:{}",
        b64(&sha256(b"signing certificate"))
    );
    let other = format!(
        "android:apk-key-hash:{}",
        b64(&sha256(b"another certificate"))
    );
    let listed = party()
        .with_app_origins(std::slice::from_ref(&app))
        .unwrap();
    let user = Id::random();
    let passkey = passkey(user, ES256, P256_KEY);
    let stored = try_register(&listed, user, &passkey, &app).expect("a listed app registers");
    assert!(sign_in_from(&listed, &passkey, &stored, &app, |_, _| {}));
    assert!(sign_in_from(&listed, &passkey, &stored, ORIGIN, |_, _| {}));
    assert!(!sign_in_from(&listed, &passkey, &stored, &other, |_, _| {}));
    assert!(!sign_in_from(&party(), &passkey, &stored, &app, |_, _| {}));
    assert!(try_register(&party(), Id::random(), &passkey, &app).is_none());
    assert!(try_register(&listed, Id::random(), &passkey, &other).is_none());
}

#[test]
fn only_app_origins_are_accepted_as_app_origins() {
    for refused in [
        "https://evil.test",
        "android:apk-key-hash:*",
        "android:apk-key-hash:",
        "ios:example",
    ] {
        assert!(
            party().with_app_origins(&[refused.to_owned()]).is_err(),
            "{refused}"
        );
    }
}

/// A new passkey of `algorithm` for `user`.
fn generated(user: Id, algorithm: i64) -> Passkey {
    Passkey::generate(
        "example.com",
        &b64(user.as_bytes()),
        "alice",
        "Alice",
        algorithm,
        NOW,
    )
    .unwrap()
}

#[test]
fn ml_dsa_passkeys_register_and_sign_in_and_refuse_altered_answers() {
    let party = party();
    for algorithm in [ML_DSA_87, ML_DSA_65] {
        let user = Id::random();
        let passkey = generated(user, algorithm);
        let stored = register(&party, user, &passkey);
        assert_eq!(cose_algorithm(&stored.static_state), Some(algorithm));
        assert!(post_quantum(algorithm));
        assert!(sign_in(&party, &passkey, &stored, |_, _| {}), "{algorithm}");
        assert!(!sign_in(&party, &passkey, &stored, |data, _| data[0] ^= 1));
        assert!(!sign_in(&party, &passkey, &stored, |_, signature| {
            signature[0] ^= 1;
        }));
        assert!(!sign_in(&party, &passkey, &stored, |_, signature| {
            signature.pop();
        }));
        let other = generated(user, algorithm);
        let mut impostor = passkey.clone();
        impostor.key.clone_from(&other.key);
        assert!(!sign_in(&party, &impostor, &stored, |_, _| {}));
    }
}

/// The browser host and the mobile core answer with the public key in DER
/// form and its algorithm beside the attestation object, as
/// `PublicKeyCredential.toJSON()` does.
#[test]
fn ml_dsa_registrations_carrying_the_public_key_and_its_algorithm_verify() {
    let party = party();
    for algorithm in [ML_DSA_87, ML_DSA_65] {
        let user = Id::random();
        let passkey = generated(user, algorithm);
        let registration = |public_key_algorithm: i64| {
            let started =
                start_registration(&party, user, "alice", &[], Accepted::Any, NOW).unwrap();
            let response = json!({
                "id": passkey.credential_id,
                "rawId": passkey.credential_id,
                "type": "public-key",
                "response": {
                    "clientDataJSON": b64(&client_data("webauthn.create", &started.options, ORIGIN)),
                    "attestationObject": b64(&passkey.attestation_object(true).unwrap()),
                    "authenticatorData": b64(&passkey.registration_authenticator_data(true).unwrap()),
                    "publicKey": b64(&passkey.public_key_der().unwrap()),
                    "publicKeyAlgorithm": public_key_algorithm,
                    "transports": ["internal", "hybrid"],
                },
                "clientExtensionResults": {},
            });
            finish_registration(
                &party,
                &started.state,
                response.to_string().as_bytes(),
                Accepted::Any,
                NOW,
            )
        };
        assert!(registration(algorithm).is_ok(), "{algorithm}");
        assert!(registration(ES256).is_err(), "{algorithm}");
    }
}

#[test]
fn the_server_offers_ml_dsa_before_the_classic_algorithms() {
    let started =
        start_registration(&party(), Id::random(), "alice", &[], Accepted::Any, NOW).unwrap();
    let options = started.options.get("publicKey").unwrap_or(&started.options);
    let offered: Vec<i64> = options["pubKeyCredParams"]
        .as_array()
        .unwrap()
        .iter()
        .map(|param| param["alg"].as_i64().unwrap())
        .collect();
    assert_eq!(offered, [ML_DSA_87, ML_DSA_65, EDDSA, ES256, -257]);
    assert_eq!(pasejo_protocol::passkey::select(&offered), Some(ML_DSA_87));
}

fn offered(accepted: Accepted) -> Vec<i64> {
    let started = start_registration(&party(), Id::random(), "alice", &[], accepted, NOW).unwrap();
    let options = started.options.get("publicKey").unwrap_or(&started.options);
    options["pubKeyCredParams"]
        .as_array()
        .unwrap()
        .iter()
        .map(|param| param["alg"].as_i64().unwrap())
        .collect()
}

#[test]
fn a_registration_offers_and_admits_what_the_server_accepts() {
    let register = Accepted::under(Some(RequirePostQuantum::Register), false);
    assert_eq!(register, Accepted::PostQuantum);
    assert_eq!(Accepted::under(None, false), Accepted::Any);
    assert_eq!(Accepted::under(None, true), Accepted::PostQuantum);
    assert_eq!(offered(register), [ML_DSA_87, ML_DSA_65]);
    assert_eq!(
        offered(Accepted::Any),
        [ML_DSA_87, ML_DSA_65, EDDSA, ES256, -257]
    );
    for algorithm in [Some(EDDSA), Some(ES256), Some(-257), None] {
        assert!(Accepted::Any.admits(algorithm));
        assert!(!Accepted::PostQuantum.admits(algorithm), "{algorithm:?}");
    }
    assert!(Accepted::PostQuantum.admits(Some(ML_DSA_87)));
    assert!(Accepted::PostQuantum.admits(Some(ML_DSA_65)));
}

/// The sealed ceremony state holds the algorithms offered at the start, so a
/// rule that came into force meanwhile is checked at the finish.
#[test]
fn a_registration_started_under_a_looser_rule_is_held_to_the_current_one() {
    let party = party();
    for (algorithm, admitted) in [(ES256, false), (ML_DSA_65, true)] {
        let user = Id::random();
        let passkey = generated(user, algorithm);
        let started = start_registration(&party, user, "alice", &[], Accepted::Any, NOW).unwrap();
        let response = json!({
            "id": passkey.credential_id,
            "rawId": passkey.credential_id,
            "type": "public-key",
            "response": {
                "clientDataJSON": b64(&client_data("webauthn.create", &started.options, ORIGIN)),
                "attestationObject": b64(&passkey.attestation_object(true).unwrap()),
                "transports": ["internal", "hybrid"],
            },
            "clientExtensionResults": {},
        })
        .to_string();
        let finish = |accepted| {
            finish_registration(&party, &started.state, response.as_bytes(), accepted, NOW)
        };
        assert!(finish(Accepted::Any).is_ok());
        match finish(Accepted::PostQuantum) {
            Ok(_) => assert!(admitted, "{algorithm}"),
            Err(error) => {
                assert!(!admitted, "{algorithm}");
                assert_eq!(error.code, ErrorCode::ClassicPasskey);
            }
        }
    }
}
