// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! SPIFFE IDs, the key-bound audience and the verification of JWT-SVIDs,
//! against tokens another implementation signed (`spiffe/mint.mjs`) and
//! against tokens made here for every refusal.

#![allow(clippy::unwrap_used)]

use std::collections::BTreeMap;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use p256::ecdsa::signature::Signer as _;
use pasejo_protocol::Millis;
use pasejo_protocol::composite::CompositeKey;
use pasejo_protocol::encoding::{b64, sha256};
use pasejo_protocol::envelope::PublicKey;
use pasejo_protocol::spiffe::audience::{Origin, audience, key_commitment};
use pasejo_protocol::spiffe::svid::{Bundle, BundleError, MAX_TOKEN_LEN, Refusal, Svid, verify};
use pasejo_protocol::spiffe::{SpiffeId, TrustDomain};
use serde_json::{Value, json};

const COMMITMENT: &str = "6c08f2b9dfcfa9086638d9928acc603e88d973ec7f16d33ac8f2c94058a69fa9";
const HEADER: &str = r#"{"alg":"ES256","kid":"a","typ":"JWT"}"#;
const SUBJECT: &str = "spiffe://metio.example/ci/deploy";
const NOW: Millis = 1_800_000_000_000;
const NOW_SECONDS: u64 = NOW / 1_000;

fn origin() -> Origin {
    Origin::of_url("https://pasejo.example").unwrap()
}

/// The device key every token of the vectors is bound to.
fn device_key() -> PublicKey {
    let vector: Value = serde_json::from_str(include_str!("rfc10073/mldsa87-p384.json")).unwrap();
    let key = STANDARD.decode(vector["pk"].as_str().unwrap()).unwrap();
    PublicKey::from_parts("mldsa87-p384", &key).unwrap()
}

fn other_device_key() -> PublicKey {
    let key = CompositeKey::generate().encoded_public_key();
    PublicKey::from_parts("mldsa87-p384", &key).unwrap()
}

fn vectors() -> Value {
    serde_json::from_str(include_str!("spiffe/svids.json")).unwrap()
}

fn parse(bundle: &Value) -> Result<Bundle, BundleError> {
    Bundle::parse(bundle.to_string().as_bytes())
}

fn check(token: &str, bundle: &Value) -> Result<Svid, Refusal> {
    let bundles = BTreeMap::from([(
        TrustDomain::parse("metio.example").unwrap(),
        parse(bundle).unwrap(),
    )]);
    verify(token, &bundles, &origin(), &device_key(), NOW)
}

/// A P-256 issuer whose tokens may say anything.
struct Issuer(p256::ecdsa::SigningKey);

impl Issuer {
    fn new() -> Self {
        Self(p256::ecdsa::SigningKey::random(&mut rand_core::OsRng))
    }

    fn sign(&self, message: &str) -> p256::ecdsa::Signature {
        self.0.sign(message.as_bytes())
    }

    fn token(&self, header: &str, claims: &str) -> String {
        let signed = format!("{}.{}", b64(header.as_bytes()), b64(claims.as_bytes()));
        let signature = self.sign(&signed);
        format!("{signed}.{}", b64(&signature.to_bytes()))
    }

    fn jwk(&self, kid: &str) -> Value {
        let point = self.0.verifying_key().to_encoded_point(false);
        json!({
            "kty": "EC", "crv": "P-256", "use": "jwt-svid", "kid": kid,
            "x": b64(point.x().unwrap()), "y": b64(point.y().unwrap()),
        })
    }

    fn bundle(&self) -> Value {
        json!({"keys": [self.jwk("a")]})
    }

    fn check(&self, header: &str, claims: &str) -> Result<Svid, Refusal> {
        check(&self.token(header, claims), &self.bundle())
    }
}

/// The claims of a good token, with `member` set to `value` or, for
/// `Value::Null`, left out.
fn claims_with(member: &str, value: Value) -> String {
    let mut claims = json!({
        "sub": SUBJECT,
        "aud": audience(&origin(), &device_key()),
        "exp": NOW_SECONDS + 300,
    });
    if value.is_null() {
        claims.as_object_mut().unwrap().remove(member);
    } else {
        claims[member] = value;
    }
    claims.to_string()
}

fn claims() -> String {
    claims_with("iat", json!(NOW_SECONDS))
}

fn with(mut jwk: Value, member: &str, value: Value) -> Value {
    jwk[member] = value;
    jwk
}

// Tokens of another implementation

#[test]
fn tokens_of_every_algorithm_verify() {
    let vectors = vectors();
    assert_eq!(vectors["now"], NOW);
    assert_eq!(vectors["audience"], audience(&origin(), &device_key()));
    let accepted = vectors["accepted"].as_array().unwrap();
    let names: Vec<_> = accepted.iter().map(|vector| &vector["name"]).collect();
    assert_eq!(names, ["ES256", "ES384", "RS256", "ML-DSA-87"]);
    for vector in accepted {
        let svid = check(vector["token"].as_str().unwrap(), &vector["bundle"]);
        let expected = Svid {
            spiffe_id: SpiffeId::parse(SUBJECT).unwrap(),
            expires: vectors["expires"].as_u64().unwrap(),
        };
        assert_eq!(svid, Ok(expected), "{}", vector["name"]);
    }
}

#[test]
fn a_changed_bit_in_any_part_refuses_the_token() {
    for vector in vectors()["accepted"].as_array().unwrap() {
        let token = vector["token"].as_str().unwrap();
        let parts: Vec<Vec<u8>> = token
            .split('.')
            .map(|part| pasejo_protocol::encoding::unb64(part).unwrap())
            .collect();
        for changed in 0..3 {
            for position in [0, parts[changed].len() / 2, parts[changed].len() - 1] {
                let mut parts = parts.clone();
                parts[changed][position] ^= 1;
                let token = parts.iter().map(|part| b64(part)).collect::<Vec<_>>();
                let refusal = check(&token.join("."), &vector["bundle"]).unwrap_err();
                if changed == 2 {
                    assert_eq!(refusal, Refusal::Signature, "{}", vector["name"]);
                }
            }
        }
        // Still well-formed JSON with the values of the original.
        let (header, rest) = token.split_once('.').unwrap();
        let (claims, signature) = rest.split_once('.').unwrap();
        let mut spaced = pasejo_protocol::encoding::unb64(claims).unwrap();
        spaced.push(b' ');
        let token = format!("{header}.{}.{signature}", b64(&spaced));
        assert_eq!(check(&token, &vector["bundle"]), Err(Refusal::Signature));
    }
}

#[test]
fn the_vector_in_spires_shape_has_that_shape() {
    let vectors = vectors();
    let vector = &vectors["accepted"][0];
    let keys = vector["bundle"]["keys"].as_array().unwrap();
    assert!(keys.iter().all(|key| key.get("alg").is_none()));
    assert!(keys.iter().any(|key| key["use"] == "x509-svid"));
    let claims = vector["token"].as_str().unwrap().split('.').nth(1).unwrap();
    let claims: Value =
        serde_json::from_slice(&pasejo_protocol::encoding::unb64(claims).unwrap()).unwrap();
    assert!(claims.get("iss").is_none());
    assert_eq!(claims["aud"].as_array().unwrap().len(), 1);
}

// The algorithm

#[test]
fn a_header_naming_another_algorithm_than_the_keys_is_refused() {
    let vectors = vectors();
    let confused = vectors["confused"].as_array().unwrap();
    assert_eq!(confused.len(), 5);
    for vector in confused {
        assert_eq!(
            check(vector["token"].as_str().unwrap(), &vector["bundle"]),
            Err(Refusal::Algorithm),
            "{}",
            vector["name"]
        );
    }
    let issuer = Issuer::new();
    for alg in ["EdDSA", "ML-DSA-65", "ML-DSA-87", "RS256", "es256", ""] {
        let header = json!({"alg": alg, "kid": "a"}).to_string();
        assert_eq!(issuer.check(&header, &claims()), Err(Refusal::Algorithm));
    }
}

#[test]
fn keys_of_unsupported_algorithms_are_never_used() {
    let issuer = Issuer::new();
    for vector in vectors()["unsupported"].as_array().unwrap() {
        assert_eq!(
            parse(&vector["bundle"]).unwrap_err(),
            BundleError::NoUsableKey
        );
        let mut bundle = vector["bundle"].clone();
        bundle["keys"].as_array_mut().unwrap().push(issuer.jwk("a"));
        assert_eq!(
            check(vector["token"].as_str().unwrap(), &bundle),
            Err(Refusal::UnknownKey)
        );
    }
}

#[test]
fn an_ec_key_verifies_only_fixed_width_signatures() {
    let issuer = Issuer::new();
    let signed = format!("{}.{}", b64(HEADER.as_bytes()), b64(claims().as_bytes()));
    let signature = issuer.sign(&signed);
    let raw = signature.to_bytes().to_vec();
    let mut longer = raw.clone();
    longer.push(0);
    for (signature, expected) in [
        (raw.clone(), true),
        (signature.to_der().as_bytes().to_vec(), false),
        (raw[..63].to_vec(), false),
        (longer, false),
        (vec![0; 64], false),
    ] {
        let token = format!("{signed}.{}", b64(&signature));
        let result = check(&token, &issuer.bundle());
        if expected {
            result.unwrap();
        } else {
            assert_eq!(result, Err(Refusal::Signature));
        }
    }
}

// Bundles

/// An odd number of exactly `bits` bits, which is all the check of a
/// modulus looks at.
fn modulus(bits: usize) -> String {
    let mut bytes = vec![0xff; bits.div_ceil(8)];
    bytes[0] = 0xff >> (bytes.len() * 8 - bits);
    b64(&bytes)
}

fn rsa(bits: usize) -> Value {
    json!({"kty": "RSA", "use": "jwt-svid", "kid": "a", "n": modulus(bits), "e": "AQAB"})
}

#[test]
fn only_keys_that_meet_every_condition_are_usable() {
    let vectors = vectors();
    let key = |index: usize| {
        let keys = vectors["accepted"][index]["bundle"]["keys"].as_array();
        keys.unwrap().last().unwrap().clone()
    };
    let (p256, p384, ml_dsa) = (key(0), key(1), key(3));
    let without = |mut jwk: Value, member: &str| {
        jwk.as_object_mut().unwrap().remove(member);
        jwk
    };

    for usable in [
        p256.clone(),
        with(p256.clone(), "alg", json!("ES256")),
        with(p384.clone(), "alg", json!("ES384")),
        ml_dsa.clone(),
        rsa(2048),
        rsa(4096),
        with(rsa(2048), "alg", json!("RS256")),
    ] {
        assert!(parse(&json!({"keys": [usable]})).is_ok(), "{usable}");
    }

    let short = |jwk: &Value, member: &str| {
        let bytes = pasejo_protocol::encoding::unb64(jwk[member].as_str().unwrap()).unwrap();
        json!(b64(&bytes[1..]))
    };
    for unusable in [
        with(p256.clone(), "alg", json!("ES384")),
        with(p256.clone(), "alg", json!(null)),
        with(p256.clone(), "crv", json!("P-384")),
        with(p256.clone(), "crv", json!("P-521")),
        with(p256.clone(), "crv", json!("secp256k1")),
        with(p256.clone(), "x", short(&p256, "x")),
        // The same point swapped is off the curve.
        with(
            with(p256.clone(), "x", p256["y"].clone()),
            "y",
            p256["x"].clone(),
        ),
        without(p256.clone(), "y"),
        with(p384.clone(), "alg", json!("ES256")),
        with(p384.clone(), "y", short(&p384, "y")),
        without(ml_dsa.clone(), "alg"),
        with(ml_dsa.clone(), "alg", json!("ML-DSA-65")),
        with(ml_dsa.clone(), "pub", short(&ml_dsa, "pub")),
        rsa(1024),
        rsa(2047),
        rsa(4097),
        rsa(8192),
        with(rsa(2048), "alg", json!("PS256")),
        with(rsa(2048), "alg", json!("RS512")),
        with(rsa(2048), "n", json!("")),
        with(rsa(2048), "e", json!("")),
        with(rsa(2048), "e", json!("AQ")),
        with(rsa(2048), "e", json!(b64(&[0xff; 8]))),
        with(rsa(2048), "e", json!(b64(&[0xff; 9]))),
        json!({"kty": "oct", "use": "jwt-svid", "kid": "a", "k": "AAAA"}),
        json!({"use": "jwt-svid", "kid": "a"}),
        with(p256.clone(), "use", json!("x509-svid")),
        with(p256.clone(), "use", json!("sig")),
        without(p256.clone(), "use"),
        with(p256.clone(), "kid", json!("")),
        with(p256.clone(), "kid", json!(null)),
        without(p256, "kid"),
    ] {
        assert_eq!(
            parse(&json!({"keys": [unusable]})).unwrap_err(),
            BundleError::NoUsableKey,
            "{unusable}"
        );
    }
    assert_eq!(
        parse(&json!({"keys": []})).unwrap_err(),
        BundleError::NoUsableKey
    );
}

#[test]
fn a_repeated_kid_refuses_the_bundle_only_between_counting_keys() {
    let (one, two) = (Issuer::new().jwk("a"), Issuer::new().jwk("a"));
    let duplicate = Err(BundleError::DuplicateKid);
    let outcome = |second: Value| parse(&json!({"keys": [one, second]})).map(|_| ());
    assert_eq!(outcome(two.clone()), duplicate);
    assert_eq!(outcome(one.clone()), duplicate);
    assert_eq!(outcome(with(two.clone(), "kty", json!("new"))), duplicate);
    assert_eq!(outcome(with(two, "use", json!("x509-svid"))), Ok(()));
}

#[test]
fn a_bundle_that_is_no_strict_jwk_set_is_malformed() {
    let jwk = Issuer::new().jwk("a").to_string();
    let twice = jwk.replacen('{', r#"{"kid":"b","#, 1);
    for text in [
        String::new(),
        "{}".to_owned(),
        "null".to_owned(),
        format!("[{jwk}]"),
        format!("[[{jwk}]]"),
        format!(r#"{{"keys":{jwk}}}"#),
        r#"{"keys":null}"#.to_owned(),
        format!(r#"{{"keys":[{jwk},1]}}"#),
        format!(r#"{{"keys":[{jwk}],"keys":[]}}"#),
        format!(r#"{{"keys":[{jwk}],"\u006beys":[]}}"#),
        format!(r#"{{"keys":[{jwk}],"new":[{{"a":1,"a":1}}]}}"#),
        format!(r#"{{"keys":[{twice}]}}"#),
        format!(r#"{{"keys":[{jwk}]}} x"#),
    ] {
        assert_eq!(
            Bundle::parse(text.as_bytes()).unwrap_err(),
            BundleError::Malformed,
            "{text}"
        );
    }
    let extended = format!(r#"{{"new":[{{"a":[1,-1,0.5,true,null,"b"]}}],"keys":[{jwk}]}}"#);
    assert!(Bundle::parse(extended.as_bytes()).is_ok());
}

// The token's form

#[test]
fn a_token_that_is_not_three_plain_base64url_parts_is_malformed() {
    let issuer = Issuer::new();
    let token = issuer.token(HEADER, &claims());
    let (signed, signature) = token.rsplit_once('.').unwrap();
    let (header, claims) = signed.split_once('.').unwrap();
    for text in [
        String::new(),
        ".".to_owned(),
        "..".to_owned(),
        signed.to_owned(),
        format!("{signed}."),
        format!(".{claims}.{signature}"),
        format!("{header}..{signature}"),
        format!("{token}.{signature}"),
        format!("{token}."),
        format!("{token}=="),
        format!(" {token}"),
        format!("{token}\n"),
        format!("{header}.{claims}.+/{signature}"),
    ] {
        assert_eq!(
            check(&text, &issuer.bundle()),
            Err(Refusal::Malformed),
            "{text:?}"
        );
    }
}

#[test]
fn the_length_limit_admits_its_own_length() {
    let bundle = Issuer::new().bundle();
    assert_eq!(
        check(&"a".repeat(MAX_TOKEN_LEN), &bundle),
        Err(Refusal::Malformed)
    );
    assert_eq!(
        check(&"a".repeat(MAX_TOKEN_LEN + 1), &bundle),
        Err(Refusal::TooLong)
    );
    assert_eq!(MAX_TOKEN_LEN, 16384);
}

#[test]
fn a_header_holds_alg_kid_and_typ_only() {
    let issuer = Issuer::new();
    for header in [
        HEADER,
        r#"{"alg":"ES256","kid":"a"}"#,
        r#"{"typ":"JOSE","alg":"ES256","kid":"a"}"#,
        r#"{"alg":"ES256"}"#,
    ] {
        assert!(issuer.check(header, &claims()).is_ok(), "{header}");
    }
    for header in [
        "",
        "null",
        "{}",
        r#"["ES256","a","JWT"]"#,
        r#"["ES256",null,null]"#,
        r#"{"kid":"a"}"#,
        r#"{"alg":null,"kid":"a"}"#,
        r#"{"alg":"ES256","kid":null}"#,
        r#"{"alg":"ES256","kid":1}"#,
        r#"{"alg":"ES256","typ":null}"#,
        r#"{"alg":"ES256","typ":"jwt"}"#,
        r#"{"alg":"ES256","typ":"at+jwt"}"#,
        r#"{"alg":"ES256","alg":"ES256"}"#,
        r#"{"alg":"none","alg":"ES256"}"#,
        r#"{"alg":"ES256","kid":"a","\u006bid":"b"}"#,
        r#"{"alg":"ES256","crit":["exp"]}"#,
        r#"{"alg":"ES256","jwk":{}}"#,
        r#"{"alg":"ES256","jku":"https://a.example"}"#,
        r#"{"alg":"ES256","x5c":[]}"#,
        r#"{"alg":"ES256","b64":false}"#,
    ] {
        // An empty header is an empty part.
        let expected = if header.is_empty() {
            Refusal::Malformed
        } else {
            Refusal::Header
        };
        assert_eq!(issuer.check(header, &claims()), Err(expected), "{header}");
    }
}

#[test]
fn claims_of_another_shape_are_malformed() {
    let issuer = Issuer::new();
    let malformed = |claims: &str| {
        assert_eq!(
            issuer.check(HEADER, claims),
            Err(Refusal::Malformed),
            "{claims}"
        );
    };
    for member in ["sub", "aud", "exp"] {
        malformed(&claims_with(member, Value::Null));
        malformed(&claims_with(member, json!({})));
    }
    malformed(&claims_with("sub", json!([SUBJECT])));
    malformed(&claims_with("aud", json!([1])));
    for member in ["exp", "nbf"] {
        for value in [
            json!("1800000300"),
            json!(1_800_000_300.5),
            json!(1_800_000_300.0),
            json!(-1),
            json!([1]),
            // The seconds fit into 64 bits, the milliseconds do not.
            json!(u64::MAX / 1_000 + 1),
            json!(u64::MAX),
        ] {
            malformed(&claims_with(member, value));
        }
        malformed(&claims().replacen('{', &format!(r#"{{"{member}":null,"#), 1));
    }
    malformed(&claims().replacen('{', r#"{"exp":18446744073709551616,"#, 1));
    malformed(&claims().replacen('{', r#"{"sub":"spiffe://metio.example/other","#, 1));
    malformed(&claims().replacen('{', r#"{"new":{"a":1,"a":2},"#, 1));
    malformed(&claims().replacen('{', r#"{"new":1,"new":1,"#, 1));
    malformed(&format!("[{}]", claims()));

    let extended = claims().replacen('{', r#"{"iss":7,"iat":"x","new":{"a":[null]},"#, 1);
    // `claims` has an `iat` already.
    malformed(&extended);
    issuer
        .check(HEADER, &extended.replace(r#""iat":"x","#, ""))
        .unwrap();
}

// Subject and key

#[test]
fn a_subject_that_is_no_spiffe_id_is_refused() {
    let issuer = Issuer::new();
    for subject in [
        "",
        "alice",
        "spiffe://metio.example",
        "SPIFFE://metio.example/a",
    ] {
        assert_eq!(
            issuer.check(HEADER, &claims_with("sub", json!(subject))),
            Err(Refusal::Subject)
        );
    }
}

#[test]
fn the_subjects_trust_domain_picks_the_bundle() {
    let (ours, theirs) = (Issuer::new(), Issuer::new());
    let domain = |name: &str| TrustDomain::parse(name).unwrap();
    let bundles = BTreeMap::from([
        (domain("metio.example"), parse(&ours.bundle()).unwrap()),
        (domain("other.example"), parse(&theirs.bundle()).unwrap()),
    ]);
    let check = |token: String| verify(&token, &bundles, &origin(), &device_key(), NOW);
    let other = claims_with("sub", json!("spiffe://other.example/ci"));
    let unknown = claims_with("sub", json!("spiffe://sub.metio.example/ci"));

    assert!(check(ours.token(HEADER, &claims())).is_ok());
    assert!(check(theirs.token(HEADER, &other)).is_ok());
    // One domain's key never signs for another domain.
    assert_eq!(check(ours.token(HEADER, &other)), Err(Refusal::Signature));
    assert_eq!(
        check(theirs.token(HEADER, &claims())),
        Err(Refusal::Signature)
    );
    assert_eq!(
        check(ours.token(HEADER, &unknown)),
        Err(Refusal::UnknownTrustDomain)
    );
}

#[test]
fn a_token_without_a_kid_needs_a_bundle_with_one_usable_key() {
    let (issuer, other) = (Issuer::new(), Issuer::new());
    let nameless = issuer.token(r#"{"alg":"ES256"}"#, &claims());
    let named = issuer.token(HEADER, &claims());
    let unknown = issuer.token(r#"{"alg":"ES256","kid":"c"}"#, &claims());

    let one = issuer.bundle();
    assert!(check(&nameless, &one).is_ok());
    assert_eq!(check(&unknown, &one), Err(Refusal::UnknownKey));

    let two = json!({"keys": [issuer.jwk("a"), other.jwk("b")]});
    assert!(check(&named, &two).is_ok());
    assert_eq!(check(&nameless, &two), Err(Refusal::UnknownKey));

    // Keys that are not usable do not make the choice ambiguous.
    let one_usable = json!({"keys": [
        issuer.jwk("a"),
        with(other.jwk("b"), "crv", json!("P-521")),
        with(other.jwk("c"), "use", json!("x509-svid")),
    ]});
    assert!(check(&nameless, &one_usable).is_ok());
}

#[test]
fn an_x509_authority_never_signs_a_token() {
    let (issuer, other) = (Issuer::new(), Issuer::new());
    let bundle = json!({"keys": [
        with(issuer.jwk("a"), "use", json!("x509-svid")),
        other.jwk("b"),
    ]});
    assert_eq!(
        check(&issuer.token(HEADER, &claims()), &bundle),
        Err(Refusal::UnknownKey)
    );
}

// Audience

#[test]
fn the_commitment_is_the_pinned_one() {
    assert_eq!(key_commitment(&device_key()), COMMITMENT);
    assert_eq!(
        audience(&origin(), &device_key()),
        format!("https://pasejo.example#pasejo-key-{COMMITMENT}")
    );
}

#[test]
fn a_token_is_bound_to_one_key_at_one_server() {
    let issuer = Issuer::new();
    let bundles = BTreeMap::from([(
        TrustDomain::parse("metio.example").unwrap(),
        parse(&issuer.bundle()).unwrap(),
    )]);
    let token = issuer.token(HEADER, &claims());
    let check = |origin: &str, key: &PublicKey| {
        verify(&token, &bundles, &Origin::of_url(origin).unwrap(), key, NOW)
    };
    assert!(check("https://pasejo.example", &device_key()).is_ok());
    assert_eq!(
        check("https://pasejo.example", &other_device_key()),
        Err(Refusal::Audience)
    );
    for origin in [
        "http://pasejo.example",
        "https://pasejo.example:8443",
        "https://pasejo.example.",
        "https://other.example",
    ] {
        assert_eq!(check(origin, &device_key()), Err(Refusal::Audience));
    }
}

#[test]
fn only_the_exact_audience_alone_is_accepted() {
    let issuer = Issuer::new();
    let good = audience(&origin(), &device_key());
    let digest = sha256(format!("mldsa87-p384 {}", b64(device_key().bytes())).as_bytes());
    for accepted in [json!(good), json!([good])] {
        assert!(issuer.check(HEADER, &claims_with("aud", accepted)).is_ok());
    }
    for refused in [
        json!("https://pasejo.example"),
        json!(format!(
            "https://pasejo.example#pasejo-key-{}",
            b64(&digest)
        )),
        json!(format!(
            "https://pasejo.example#pasejo-key-{}",
            COMMITMENT.to_uppercase()
        )),
        json!(format!("https://pasejo.example/#pasejo-key-{COMMITMENT}")),
        json!(format!("{good} ")),
        json!([good, "https://other.example"]),
        json!([good, good]),
        json!([]),
        json!(""),
    ] {
        assert_eq!(
            issuer.check(HEADER, &claims_with("aud", refused)),
            Err(Refusal::Audience)
        );
    }
}

// Times

#[test]
fn the_leeway_ends_at_the_exact_millisecond() {
    let issuer = Issuer::new();
    let bundles = BTreeMap::from([(
        TrustDomain::parse("metio.example").unwrap(),
        parse(&issuer.bundle()).unwrap(),
    )]);
    let at = |claims: &str, now: Millis| {
        let token = issuer.token(HEADER, claims);
        verify(&token, &bundles, &origin(), &device_key(), now).map(|svid| svid.expires)
    };
    let expiring = claims_with("exp", json!(NOW_SECONDS));
    assert_eq!(at(&expiring, NOW + 59_999), Ok(NOW));
    assert_eq!(at(&expiring, NOW + 60_000), Err(Refusal::Expired));
    assert_eq!(at(&expiring, Millis::MAX), Err(Refusal::Expired));

    let starting = claims_with("nbf", json!(NOW_SECONDS));
    let expires = Ok(NOW + 300_000);
    assert_eq!(at(&starting, NOW), expires);
    assert_eq!(at(&starting, NOW - 60_000), expires);
    assert_eq!(at(&starting, NOW - 60_001), Err(Refusal::NotYetValid));
    assert_eq!(at(&starting, 0), Err(Refusal::NotYetValid));

    // The largest time in milliseconds overflows neither sum.
    let latest = u64::MAX / 1_000;
    let endless = claims_with("exp", json!(latest));
    assert_eq!(at(&endless, NOW), Ok(latest * 1_000));
}

// Identifiers and origins

#[test]
fn trust_domains_have_one_spelling() {
    let longest = "a".repeat(255);
    for name in ["metio.example", "a", "a-b_c.0", "..", longest.as_str()] {
        assert_eq!(TrustDomain::parse(name).unwrap().as_str(), name);
    }
    let too_long = "a".repeat(256);
    for name in [
        "",
        "Metio.example",
        "metio.example/",
        "metio.example:443",
        "user@metio.example",
        "m%65tio",
        "mötio",
        " metio",
        too_long.as_str(),
    ] {
        assert!(TrustDomain::parse(name).is_err(), "{name}");
    }
}

#[test]
fn spiffe_ids_have_one_spelling() {
    let prefix = "spiffe://metio.example/";
    let longest = format!("{prefix}{}", "a".repeat(2048 - prefix.len()));
    for (text, path) in [
        ("spiffe://metio.example/a", "/a"),
        ("spiffe://metio.example/ci/Deploy_1.0-x", "/ci/Deploy_1.0-x"),
        ("spiffe://metio.example/person/seb", "/person/seb"),
        ("spiffe://metio.example/.../.a", "/.../.a"),
        (longest.as_str(), &longest[prefix.len() - 1..]),
    ] {
        let id = SpiffeId::parse(text).unwrap();
        assert_eq!(id.as_str(), text);
        assert_eq!(id.to_string(), text);
        assert_eq!(id.trust_domain().as_str(), "metio.example");
        assert_eq!(id.path(), path);
    }
    let too_long = format!("{longest}a");
    for text in [
        "",
        "metio.example/a",
        "https://metio.example/a",
        "SPIFFE://metio.example/a",
        "spiffe:/metio.example/a",
        "spiffe://",
        "spiffe:///a",
        "spiffe://metio.example",
        "spiffe://metio.example/",
        "spiffe://metio.example/a/",
        "spiffe://metio.example//a",
        "spiffe://metio.example/./a",
        "spiffe://metio.example/a/..",
        "spiffe://metio.example/%61",
        "spiffe://metio.example/a?b",
        "spiffe://metio.example/a#b",
        "spiffe://metio.example/a b",
        "spiffe://metio.example/ä",
        "spiffe://Metio.example/a",
        "spiffe://user@metio.example/a",
        "spiffe://metio.example:443/a",
        too_long.as_str(),
    ] {
        assert!(SpiffeId::parse(text).is_err(), "{text}");
    }
}

#[test]
fn identifiers_are_strings_in_json() {
    let id: SpiffeId = serde_json::from_value(json!(SUBJECT)).unwrap();
    assert_eq!(serde_json::to_value(&id).unwrap(), json!(SUBJECT));
    assert_eq!(SUBJECT.parse(), Ok(id.clone()));
    assert!(serde_json::from_value::<SpiffeId>(json!("spiffe://metio.example")).is_err());

    let bundles: BTreeMap<TrustDomain, u8> =
        serde_json::from_value(json!({"metio.example": 1})).unwrap();
    assert!(bundles.contains_key(&id.trust_domain()));
    assert!(serde_json::from_value::<TrustDomain>(json!("Metio")).is_err());
}

#[test]
fn origins_have_one_spelling() {
    let label = "a".repeat(63);
    let longest = format!("{label}.{label}.{label}.{}", &label[..61]);
    let longest_url = format!("https://{longest}");
    for (url, origin) in [
        ("https://pasejo.example", "https://pasejo.example"),
        ("https://pasejo.example/", "https://pasejo.example"),
        ("HTTPS://Pasejo.Example/Path?q#f", "https://pasejo.example"),
        ("https://pasejo.example?q", "https://pasejo.example"),
        ("https://pasejo.example#f@g", "https://pasejo.example"),
        ("https://pasejo.example:443", "https://pasejo.example"),
        ("http://pasejo.example:80/", "http://pasejo.example"),
        ("http://pasejo.example:443", "http://pasejo.example:443"),
        (
            "https://pasejo.example:8443/a:b",
            "https://pasejo.example:8443",
        ),
        ("https://pasejo.example.", "https://pasejo.example."),
        (
            "https://xn--mller-kva.example",
            "https://xn--mller-kva.example",
        ),
        ("http://localhost:65535", "http://localhost:65535"),
        ("http://127.0.0.1:8080", "http://127.0.0.1:8080"),
        ("https://[::1]", "https://[::1]"),
        (
            "https://[2001:DB8:0:0:0:0:0:1]:443",
            "https://[2001:db8::1]",
        ),
        ("https://[2001:db8::1]:8443/", "https://[2001:db8::1]:8443"),
        (longest_url.as_str(), longest_url.as_str()),
    ] {
        assert_eq!(Origin::of_url(url).unwrap().as_str(), origin, "{url}");
    }
    let too_long = format!("{longest_url}a");
    let long_label = format!("https://{label}a.example");
    for url in [
        "",
        "pasejo.example",
        "//pasejo.example",
        "ftp://pasejo.example",
        " https://pasejo.example",
        "https:/pasejo.example",
        "https://",
        "https:///pasejo.example",
        "https://:443",
        "https://.",
        "https://pasejo..example",
        "https://.pasejo.example",
        "https://pasejo.example..",
        "https://user@pasejo.example",
        "https://user:@pasejo.example",
        "https://pasejo%2eexample",
        "https://pasejo.example\\a",
        "https://pasejo\t.example",
        "https://pasejo.example ",
        "https://müller.example",
        "https://pasejo.example:",
        "https://pasejo.example:0443",
        "https://pasejo.example:+443",
        "https://pasejo.example:65536",
        "https://pasejo.example:a",
        "https://pasejo.example:1:2",
        "http://127.1",
        "http://2130706433",
        "http://0x7f.1",
        "http://0x7f000001",
        "http://127.0.0.01",
        "http://127.0.0.1.",
        "http://1.2.3.256",
        "http://pasejo.1",
        "http://pasejo.0x",
        "https://[::ffff:127.0.0.1]",
        "https://[::ffff:7f00:1]",
        "https://[fe80::1%25en0]",
        "https://[::1",
        "https://::1",
        "https://[]",
        "https://[::1]a",
        "https://[::1]a:443",
        "https://a[::1]",
        too_long.as_str(),
        long_label.as_str(),
    ] {
        assert!(Origin::of_url(url).is_err(), "{url}");
    }
}
