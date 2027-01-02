// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

#![allow(clippy::unwrap_used)]
// Classic keys stay supported next to post-quantum ones.
#![allow(deprecated)]

use std::sync::Arc;

use p256::ecdsa::signature::Verifier as _;
use p256::pkcs8::DecodePublicKey as _;
use pasejo_protocol::encoding::{b64, sha256, unb64};
use pasejo_protocol::passkey::{ES256, ML_DSA_87, Passkey};
use pasejo_store::recipient::encryption_recipients;
use pasejo_store::{PasswordStore, Recipient};
use serde_json::{Value, json};

use super::*;
use crate::error::FileRefusal;
use crate::keys::{DecryptionIdentity, generate_secret, software_agreement};

const UV: u8 = 0x04;

fn identity() -> Arc<DecryptionIdentity> {
    DecryptionIdentity::classic(software_agreement(generate_secret()).unwrap()).unwrap()
}

fn store(
    recipients: &[String],
    passkeys: &[(&str, Passkey)],
    secrets: &[(&str, &str)],
) -> PasswordStore {
    let mut store = PasswordStore::default();
    store.recipients = recipients
        .iter()
        .map(|key| Recipient {
            name: "someone".into(),
            public_key: key.clone(),
        })
        .collect();
    store.secrets = secrets
        .iter()
        .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
        .collect();
    store.passkeys = passkeys
        .iter()
        .map(|(name, passkey)| ((*name).to_owned(), passkey.clone()))
        .collect();
    store
}

fn encrypt(store: &PasswordStore) -> Vec<u8> {
    pasejo_store::encrypt_store(store, &encryption_recipients(&store.recipients).unwrap()).unwrap()
}

/// Opens `store` as `id` and answers its bytes.
fn open(
    files: &FileStores,
    phone: &Arc<DecryptionIdentity>,
    id: &str,
    store: &PasswordStore,
) -> Vec<u8> {
    let bytes = encrypt(store);
    files
        .open(id.into(), id.into(), bytes.clone(), Arc::clone(phone))
        .unwrap();
    bytes
}

fn passkey(rp_id: &str, user: &str) -> Passkey {
    Passkey::generate(
        rp_id,
        &b64(user.as_bytes()),
        user,
        &format!("{user} A."),
        ES256,
        1,
    )
    .unwrap()
}

fn app_origin() -> String {
    format!(
        "android:apk-key-hash:{}",
        b64(&sha256(b"calling app certificate"))
    )
}

fn app() -> PasskeyCaller {
    PasskeyCaller::App {
        origin: app_origin(),
    }
}

fn browser(origin: &str, client_data: &[u8]) -> PasskeyCaller {
    PasskeyCaller::Browser {
        origin: origin.into(),
        client_data_hash: sha256(client_data).to_vec(),
    }
}

fn field(value: &Value, path: &[&str]) -> Vec<u8> {
    let mut value = value;
    for key in path {
        value = &value[*key];
    }
    unb64(value.as_str().unwrap()).unwrap()
}

fn verifying_key(passkey: &Passkey) -> p256::ecdsa::VerifyingKey {
    p256::PublicKey::from_public_key_der(&passkey.public_key_der().unwrap())
        .unwrap()
        .into()
}

/// Whether `answer` is an assertion signed by `key` over its authenticator
/// data and `client_data_hash`.
fn verifies(answer: &Value, key: &p256::ecdsa::VerifyingKey, client_data_hash: &[u8; 32]) -> bool {
    let mut message = field(answer, &["response", "authenticatorData"]);
    message.extend(client_data_hash);
    let signature =
        p256::ecdsa::Signature::from_der(&field(answer, &["response", "signature"])).unwrap();
    key.verify(&message, &signature).is_ok()
}

fn refusal(result: Result<impl std::fmt::Debug, MobileError>) -> PasskeyRefusal {
    match result {
        Err(MobileError::Passkey { refusal }) => refusal,
        other => panic!("expected a passkey refusal, got {other:?}"),
    }
}

fn request(rp_id: &str, allow: &[&str]) -> String {
    json!({
        "rpId": rp_id,
        "challenge": "Y2hhbGxlbmdl",
        "allowCredentials": allow.iter().map(|id| json!({"type": "public-key", "id": id})).collect::<Vec<_>>(),
        "userVerification": "preferred",
    })
    .to_string()
}

fn creation_options(rp_id: &str, exclude: &[&str]) -> String {
    json!({
        "rp": {"id": rp_id, "name": "Example"},
        "user": {"id": b64(b"bob"), "name": "bob@example.com", "displayName": "Bob B."},
        "challenge": "bmV3IGNoYWxsZW5nZQ",
        "pubKeyCredParams": [{"type": "public-key", "alg": -8}, {"type": "public-key", "alg": -7}],
        "excludeCredentials": exclude.iter().map(|id| json!({"type": "public-key", "id": id})).collect::<Vec<_>>(),
    })
    .to_string()
}

fn written(outcome: SaveOutcome) -> Vec<u8> {
    match outcome {
        SaveOutcome::Write { bytes } => bytes,
        other => panic!("expected bytes to write, got {other:?}"),
    }
}

#[test]
fn a_query_offers_the_relying_party_s_passkeys_over_every_open_store_without_keys() {
    let phone = identity();
    let files = FileStores::new();
    assert_eq!(
        files.query_passkeys("example.com".into(), app_origin(), vec![]),
        Err(MobileError::Locked)
    );
    let alice = passkey("example.com", "alice");
    let work = passkey("example.com", "work");
    open(
        &files,
        &phone,
        "personal",
        &store(
            &[phone.recipient()],
            &[
                ("alice", alice.clone()),
                ("other", passkey("example.org", "x")),
            ],
            &[],
        ),
    );
    open(
        &files,
        &phone,
        "work",
        &store(
            &[phone.recipient()],
            &[
                ("work", work.clone()),
                ("hidden", passkey("example.com", "h")),
            ],
            &[("hidden", "pw\npasejo-fill: never")],
        ),
    );
    let offered = files
        .query_passkeys("example.com".into(), app_origin(), vec![])
        .unwrap();
    assert_eq!(
        offered,
        vec![
            PasskeyOffer {
                store: "personal".into(),
                name: "alice".into(),
                rp_id: "example.com".into(),
                user_name: "alice".into(),
                user_display_name: "alice A.".into(),
                credential_id: alice.credential_id.clone(),
                confirm: false,
            },
            PasskeyOffer {
                store: "work".into(),
                name: "work".into(),
                rp_id: "example.com".into(),
                user_name: "work".into(),
                user_display_name: "work A.".into(),
                credential_id: work.credential_id.clone(),
                confirm: false,
            },
        ]
    );
    let from_page = files
        .query_passkeys(
            "example.com".into(),
            "https://login.example.com".into(),
            vec![work.credential_id.clone()],
        )
        .unwrap();
    assert_eq!(from_page.len(), 1);
    assert_eq!(from_page[0].name, "work");
    assert!(
        files
            .query_passkeys(
                "example.com".into(),
                "https://attacker.example".into(),
                vec![]
            )
            .unwrap()
            .is_empty()
    );
    assert!(
        files
            .query_passkeys("com".into(), app_origin(), vec![])
            .unwrap()
            .is_empty()
    );
}

#[test]
fn an_app_s_assertion_carries_client_data_with_its_origin_and_verifies() {
    let phone = identity();
    let files = FileStores::new();
    let alice = passkey("example.com", "alice");
    open(
        &files,
        &phone,
        "personal",
        &store(&[phone.recipient()], &[("alice", alice.clone())], &[]),
    );
    let answer: Value = serde_json::from_str(
        &files
            .assert_passkey(
                "personal".into(),
                "alice".into(),
                request("example.com", &[]),
                app(),
                true,
            )
            .unwrap(),
    )
    .unwrap();
    let client_data = field(&answer, &["response", "clientDataJSON"]);
    let parsed: Value = serde_json::from_slice(&client_data).unwrap();
    assert_eq!(parsed["type"], "webauthn.get");
    assert_eq!(parsed["challenge"], "Y2hhbGxlbmdl");
    assert_eq!(parsed["origin"], app_origin());
    assert!(verifies(
        &answer,
        &verifying_key(&alice),
        &sha256(&client_data)
    ));
    assert_eq!(
        field(&answer, &["response", "authenticatorData"])[32] & UV,
        UV
    );
    assert_eq!(field(&answer, &["response", "userHandle"]), b"alice");
    assert_eq!(answer["id"], alice.credential_id);
}

#[test]
fn a_browser_s_assertion_signs_its_hash_and_defaults_the_relying_party_to_the_page() {
    let phone = identity();
    let files = FileStores::new();
    let alice = passkey("example.com", "alice");
    open(
        &files,
        &phone,
        "personal",
        &store(&[phone.recipient()], &[("alice", alice.clone())], &[]),
    );
    let client_data = br#"{"type":"webauthn.get","challenge":"Yw","origin":"https://example.com"}"#;
    let without_rp_id = json!({"challenge": "Yw"}).to_string();
    let answer: Value = serde_json::from_str(
        &files
            .assert_passkey(
                "personal".into(),
                "alice".into(),
                without_rp_id,
                browser("https://example.com", client_data),
                false,
            )
            .unwrap(),
    )
    .unwrap();
    assert_eq!(answer["response"]["clientDataJSON"], "");
    assert!(verifies(
        &answer,
        &verifying_key(&alice),
        &sha256(client_data)
    ));
    assert_eq!(
        field(&answer, &["response", "authenticatorData"])[32] & UV,
        0
    );
}

#[test]
fn an_assertion_signs_only_with_a_passkey_the_query_offers() {
    let phone = identity();
    let files = FileStores::new();
    let alice = passkey("example.com", "alice");
    open(
        &files,
        &phone,
        "personal",
        &store(
            &[phone.recipient()],
            &[
                ("alice", alice.clone()),
                ("hidden", passkey("example.com", "h")),
                ("exact", passkey("example.com", "e")),
            ],
            &[
                ("hidden", "pw\npasejo-fill: never"),
                ("exact", "pw\npasejo-fill: exact-host"),
            ],
        ),
    );
    let assert = |name: &str, request: String, caller: PasskeyCaller| {
        files.assert_passkey("personal".into(), name.into(), request, caller, false)
    };
    assert_eq!(
        refusal(assert("alice", request("example.org", &[]), app())),
        PasskeyRefusal::NotOffered
    );
    assert_eq!(
        refusal(assert("alice", request("example.com", &["AQ"]), app())),
        PasskeyRefusal::NotOffered
    );
    assert_eq!(
        refusal(assert("hidden", request("example.com", &[]), app())),
        PasskeyRefusal::NotOffered
    );
    assert_eq!(
        refusal(assert("exact", request("example.com", &[]), app())),
        PasskeyRefusal::NotOffered
    );
    assert_eq!(
        refusal(assert("ghost", request("example.com", &[]), app())),
        PasskeyRefusal::NotOffered
    );
    assert_eq!(
        refusal(assert(
            "alice",
            request("example.com", &[]),
            browser("https://attacker.example", b"x")
        )),
        PasskeyRefusal::OriginMismatch
    );
    assert_eq!(
        refusal(assert(
            "alice",
            request("example.com", &[]),
            PasskeyCaller::App {
                origin: "https://example.com".into()
            }
        )),
        PasskeyRefusal::AppOrigin
    );
    assert!(matches!(
        assert(
            "alice",
            request("example.com", &[]),
            PasskeyCaller::Browser {
                origin: "https://example.com".into(),
                client_data_hash: vec![0; 31]
            }
        ),
        Err(MobileError::Verification { .. })
    ));
    assert!(
        assert(
            "exact",
            request("example.com", &[]),
            browser("https://example.com", b"x")
        )
        .is_ok()
    );
    assert!(
        assert(
            "alice",
            request("example.com", &[&alice.credential_id]),
            app()
        )
        .is_ok()
    );
}

#[test]
fn a_created_passkey_s_registration_is_answered_once_its_save_is_written() {
    let phone = identity();
    let files = FileStores::new();
    let bytes = open(
        &files,
        &phone,
        "personal",
        &store(&[phone.recipient()], &[], &[]),
    );
    let save = files
        .create_passkey(
            "personal".into(),
            "bob".into(),
            creation_options("example.com", &[]),
            app(),
            true,
            bytes,
            None,
        )
        .unwrap();
    assert_eq!(
        refusal(files.passkey_registration("personal".into(), "bob".into())),
        PasskeyRefusal::NotSaved
    );
    files.committed("personal".into(), written(save)).unwrap();
    let registration: Value = serde_json::from_str(
        &files
            .passkey_registration("personal".into(), "bob".into())
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        files.passkey_registration("personal".into(), "bob".into()),
        Err(MobileError::NotFound)
    );
    let client_data: Value =
        serde_json::from_slice(&field(&registration, &["response", "clientDataJSON"])).unwrap();
    assert_eq!(client_data["type"], "webauthn.create");
    assert_eq!(client_data["challenge"], "bmV3IGNoYWxsZW5nZQ");
    assert_eq!(client_data["origin"], app_origin());
    assert_eq!(registration["response"]["publicKeyAlgorithm"], -7);
    let authenticator_data = field(&registration, &["response", "authenticatorData"]);
    assert_eq!(authenticator_data[..32], sha256(b"example.com"));
    assert_eq!(authenticator_data[32] & UV, UV);

    let offered = files
        .query_passkeys("example.com".into(), app_origin(), vec![])
        .unwrap();
    assert_eq!(offered.len(), 1);
    assert_eq!(offered[0].name, "bob");
    assert_eq!(offered[0].user_name, "bob@example.com");
    assert_eq!(offered[0].user_display_name, "Bob B.");
    assert_eq!(offered[0].credential_id, registration["id"]);
    // The public key the relying party registered verifies the passkey's
    // assertions.
    let registered: p256::ecdsa::VerifyingKey =
        p256::PublicKey::from_public_key_der(&field(&registration, &["response", "publicKey"]))
            .unwrap()
            .into();
    let answer: Value = serde_json::from_str(
        &files
            .assert_passkey(
                "personal".into(),
                "bob".into(),
                request("example.com", &[]),
                app(),
                false,
            )
            .unwrap(),
    )
    .unwrap();
    assert!(verifies(
        &answer,
        &registered,
        &sha256(&field(&answer, &["response", "clientDataJSON"]))
    ));
}

#[test]
fn a_creation_stores_the_algorithm_the_relying_party_lists_first() {
    for (offered, algorithm, post_quantum) in
        [([-50, -7], ML_DSA_87, true), ([-7, -50], ES256, false)]
    {
        let phone = identity();
        let files = FileStores::new();
        let bytes = open(
            &files,
            &phone,
            "personal",
            &store(&[phone.recipient()], &[], &[]),
        );
        let mut options: Value =
            serde_json::from_str(&creation_options("example.com", &[])).unwrap();
        options["pubKeyCredParams"] = offered
            .iter()
            .map(|alg| json!({"type": "public-key", "alg": alg}))
            .collect();
        let save = files
            .create_passkey(
                "personal".into(),
                "bob".into(),
                options.to_string(),
                app(),
                true,
                bytes,
                None,
            )
            .unwrap();
        files.committed("personal".into(), written(save)).unwrap();
        let listed = files.passkeys("personal".into()).unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].algorithm, algorithm);
        assert_eq!(listed[0].post_quantum, post_quantum);
        let registration: Value = serde_json::from_str(
            &files
                .passkey_registration("personal".into(), "bob".into())
                .unwrap(),
        )
        .unwrap();
        assert_eq!(registration["response"]["publicKeyAlgorithm"], algorithm);
    }
}

#[test]
fn a_browser_s_creation_needs_an_origin_that_may_use_the_relying_party() {
    let phone = identity();
    let files = FileStores::new();
    let bytes = open(
        &files,
        &phone,
        "personal",
        &store(&[phone.recipient()], &[], &[]),
    );
    let client_data = b"{}";
    assert_eq!(
        refusal(files.create_passkey(
            "personal".into(),
            "bob".into(),
            creation_options("example.com", &[]),
            browser("https://example.org", client_data),
            false,
            bytes.clone(),
            None,
        )),
        PasskeyRefusal::OriginMismatch
    );
    let save = files
        .create_passkey(
            "personal".into(),
            "bob".into(),
            creation_options("example.com", &[]),
            browser("https://login.example.com", client_data),
            false,
            bytes,
            None,
        )
        .unwrap();
    files.committed("personal".into(), written(save)).unwrap();
    let registration: Value = serde_json::from_str(
        &files
            .passkey_registration("personal".into(), "bob".into())
            .unwrap(),
    )
    .unwrap();
    assert_eq!(registration["response"]["clientDataJSON"], "");
}

#[test]
fn a_creation_is_refused_without_writing_anything() {
    let phone = identity();
    let other = identity();
    let files = FileStores::new();
    let existing = passkey("example.com", "bob");
    let bytes = open(
        &files,
        &phone,
        "personal",
        &store(
            &[phone.recipient()],
            &[("taken", passkey("example.org", "x"))],
            &[],
        ),
    );
    let shared = open(
        &files,
        &phone,
        "shared",
        &store(
            &[phone.recipient(), other.recipient()],
            &[("bob", existing.clone())],
            &[],
        ),
    );
    let create = |store: &str, name: &str, options: String, current: Vec<u8>| {
        files.create_passkey(
            store.into(),
            name.into(),
            options,
            app(),
            true,
            current,
            None,
        )
    };
    assert_eq!(
        refusal(create(
            "personal",
            "bob",
            creation_options("example.com", &[&existing.credential_id]),
            bytes.clone()
        )),
        PasskeyRefusal::Excluded
    );
    let eddsa_only = json!({
        "rp": {"id": "example.com"},
        "user": {"id": "Ym9i", "name": "bob"},
        "challenge": "Yw",
        "pubKeyCredParams": [{"type": "public-key", "alg": -8}],
    })
    .to_string();
    assert_eq!(
        refusal(create("personal", "bob", eddsa_only, bytes.clone())),
        PasskeyRefusal::Algorithm
    );
    assert_eq!(
        refusal(create(
            "shared",
            "new",
            creation_options("example.com", &[]),
            shared
        )),
        PasskeyRefusal::StoreRefuses
    );
    assert_eq!(
        create(
            "personal",
            "taken",
            creation_options("example.com", &[]),
            bytes.clone()
        ),
        Err(FileRefusal::NameTaken.into())
    );
    assert!(matches!(
        create("personal", "bob", "not json".into(), bytes.clone()),
        Err(MobileError::Verification { .. })
    ));
    // A file changed meanwhile needs the identity to merge: the passkey goes
    // back out and no registration waits.
    let changed = encrypt(&store(&[phone.recipient()], &[], &[("new", "x")]));
    assert_eq!(
        create(
            "personal",
            "bob",
            creation_options("example.com", &[]),
            changed
        ),
        Ok(SaveOutcome::NeedsIdentity)
    );
    assert_eq!(
        files.passkey_registration("personal".into(), "bob".into()),
        Err(MobileError::NotFound)
    );
    assert!(!files.edited("personal".into()).unwrap());
    let names: Vec<String> = files
        .passkeys("personal".into())
        .unwrap()
        .into_iter()
        .map(|passkey| passkey.name)
        .collect();
    assert_eq!(names, ["taken"]);
    assert_eq!(files.passkeys("shared".into()).unwrap().len(), 1);
}

#[test]
fn passkey_stores_lists_the_open_stores_that_take_new_passkeys() {
    let phone = identity();
    let other = identity();
    let files = FileStores::new();
    assert!(files.passkey_stores().is_empty());
    open(
        &files,
        &phone,
        "personal",
        &store(&[phone.recipient()], &[], &[]),
    );
    open(
        &files,
        &phone,
        "shared",
        &store(&[phone.recipient(), other.recipient()], &[], &[]),
    );
    let mut allowed = store(&[phone.recipient(), other.recipient()], &[], &[]);
    allowed.settings.passkeys = Some(true);
    open(&files, &phone, "team", &allowed);
    let ids: Vec<String> = files
        .passkey_stores()
        .into_iter()
        .map(|view| view.id)
        .collect();
    assert_eq!(ids, ["personal", "team"]);
    files.close("team".into());
    let ids: Vec<String> = files
        .passkey_stores()
        .into_iter()
        .map(|view| view.id)
        .collect();
    assert_eq!(ids, ["personal"]);
}

#[test]
fn locking_forgets_registrations_that_wait_for_their_save() {
    let phone = identity();
    let files = FileStores::new();
    let bytes = open(
        &files,
        &phone,
        "personal",
        &store(&[phone.recipient()], &[], &[]),
    );
    let save = files
        .create_passkey(
            "personal".into(),
            "bob".into(),
            creation_options("example.com", &[]),
            app(),
            true,
            bytes,
            None,
        )
        .unwrap();
    files.lock();
    let written = written(save);
    files
        .open(
            "personal".into(),
            "personal".into(),
            written.clone(),
            Arc::clone(&phone),
        )
        .unwrap();
    assert_eq!(
        files.passkey_registration("personal".into(), "bob".into()),
        Err(MobileError::NotFound)
    );
}

fn required(options: &str, at: Option<&str>) -> String {
    let mut options: Value = serde_json::from_str(options).unwrap();
    let target = match at {
        Some(key) => &mut options[key],
        None => &mut options,
    };
    target["userVerification"] = json!("required");
    options.to_string()
}

#[test]
fn an_assertion_requiring_verification_is_refused_unless_the_app_verified_the_person() {
    let phone = identity();
    let files = FileStores::new();
    let alice = passkey("example.com", "alice");
    open(
        &files,
        &phone,
        "personal",
        &store(&[phone.recipient()], &[("alice", alice.clone())], &[]),
    );
    let options = required(&request("example.com", &[]), None);
    assert_eq!(
        refusal(files.assert_passkey(
            "personal".into(),
            "alice".into(),
            options.clone(),
            app(),
            false,
        )),
        PasskeyRefusal::VerificationRequired
    );
    let answer: Value = serde_json::from_str(
        &files
            .assert_passkey("personal".into(), "alice".into(), options, app(), true)
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        field(&answer, &["response", "authenticatorData"])[32] & UV,
        UV
    );
    let preferred: Value = serde_json::from_str(
        &files
            .assert_passkey(
                "personal".into(),
                "alice".into(),
                request("example.com", &[]),
                app(),
                false,
            )
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        field(&preferred, &["response", "authenticatorData"])[32] & UV,
        0
    );
}

#[test]
fn a_creation_requiring_verification_is_refused_unless_the_app_verified_the_person() {
    let phone = identity();
    let files = FileStores::new();
    let bytes = open(
        &files,
        &phone,
        "personal",
        &store(&[phone.recipient()], &[], &[]),
    );
    let mut options: Value = serde_json::from_str(&creation_options("example.com", &[])).unwrap();
    options["authenticatorSelection"] = json!({});
    let options = required(&options.to_string(), Some("authenticatorSelection"));
    assert_eq!(
        refusal(files.create_passkey(
            "personal".into(),
            "bob".into(),
            options.clone(),
            app(),
            false,
            bytes.clone(),
            None,
        )),
        PasskeyRefusal::VerificationRequired
    );
    assert!(files.passkeys("personal".into()).unwrap().is_empty());
    let save = files
        .create_passkey(
            "personal".into(),
            "bob".into(),
            options,
            app(),
            true,
            bytes,
            None,
        )
        .unwrap();
    files.committed("personal".into(), written(save)).unwrap();
    let registration: Value = serde_json::from_str(
        &files
            .passkey_registration("personal".into(), "bob".into())
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        field(&registration, &["response", "authenticatorData"])[32] & UV,
        UV
    );
}

/// `options` with `input` as the `prf` extension's input.
fn with_prf(options: &str, input: &Value) -> String {
    let mut options: Value = serde_json::from_str(options).unwrap();
    options["extensions"] = json!({"prf": input});
    options.to_string()
}

#[test]
fn an_assertion_releases_prf_results_only_after_verification() {
    let phone = identity();
    let files = FileStores::new();
    let secret = passkey("example.com", "alice").with_new_prf();
    let plain = passkey("example.com", "bob");
    open(
        &files,
        &phone,
        "s",
        &store(
            &[phone.recipient()],
            &[("alice", secret.clone()), ("bob", plain)],
            &[],
        ),
    );
    let assert = |name: &str, options: &str, verified: bool| {
        files.assert_passkey("s".into(), name.into(), options.into(), app(), verified)
    };
    let input = json!({"eval": {"first": "AQ", "second": "Ag"}});
    let options = with_prf(&request("example.com", &[]), &input);
    assert_eq!(
        refusal(assert("alice", &options, false)),
        PasskeyRefusal::VerificationRequired
    );
    let answer: Value = serde_json::from_str(&assert("alice", &options, true).unwrap()).unwrap();
    let expected = secret
        .evaluate_prf(
            &prf::Values {
                first: vec![1],
                second: Some(vec![2]),
            },
            true,
        )
        .unwrap();
    assert_eq!(
        answer["clientExtensionResults"],
        json!({"prf": {"results": {
            "first": b64(&*expected.first),
            "second": b64(&*expected.second.unwrap()),
        }}})
    );
    // A passkey without a secret answers no results and needs no
    // verification for them.
    let answer: Value = serde_json::from_str(&assert("bob", &options, false).unwrap()).unwrap();
    assert_eq!(answer["clientExtensionResults"], json!({"prf": {}}));
    let unasked = request("example.com", &[]);
    let answer: Value = serde_json::from_str(&assert("alice", &unasked, true).unwrap()).unwrap();
    assert_eq!(answer["clientExtensionResults"], json!({}));

    let by_credential = json!({"evalByCredential": {"AQ": {"first": "AQ"}}});
    assert_eq!(
        refusal(assert(
            "alice",
            &with_prf(&request("example.com", &[]), &by_credential),
            true
        )),
        PasskeyRefusal::PrfNotSupported
    );
    assert_eq!(
        refusal(assert(
            "alice",
            &with_prf(
                &request("example.com", &[&secret.credential_id]),
                &by_credential
            ),
            true
        )),
        PasskeyRefusal::PrfSyntax
    );
}

#[test]
fn a_creation_with_the_prf_extension_stores_a_secret_and_answers_enabled() {
    let phone = identity();
    let files = FileStores::new();
    let bytes = open(&files, &phone, "s", &store(&[phone.recipient()], &[], &[]));
    let create = |name: &str, options: String, current: Vec<u8>| {
        files.create_passkey(
            "s".into(),
            name.into(),
            options,
            app(),
            false,
            current,
            None,
        )
    };
    let options = creation_options("example.com", &[]);
    assert_eq!(
        refusal(create(
            "prf",
            with_prf(
                &options,
                &json!({"evalByCredential": {"AQ": {"first": "AQ"}}})
            ),
            bytes.clone()
        )),
        PasskeyRefusal::PrfNotSupported
    );
    let bytes = written(create("prf", with_prf(&options, &json!({})), bytes).unwrap());
    files.committed("s".into(), bytes.clone()).unwrap();
    let answer: Value = serde_json::from_str(
        &files
            .passkey_registration("s".into(), "prf".into())
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        answer["clientExtensionResults"],
        json!({"prf": {"enabled": true}})
    );
    let bytes = written(create("plain", options, bytes).unwrap());
    files.committed("s".into(), bytes).unwrap();
    let answer: Value = serde_json::from_str(
        &files
            .passkey_registration("s".into(), "plain".into())
            .unwrap(),
    )
    .unwrap();
    assert_eq!(answer["clientExtensionResults"], json!({}));
    let files = files.lock_files();
    let passkeys = &files["s"].store.passkeys;
    assert!(passkeys["prf"].prf.is_some());
    assert!(passkeys["plain"].prf.is_none());
}
