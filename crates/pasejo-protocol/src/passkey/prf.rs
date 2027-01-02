// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! WebAuthn's pseudo-random function extension (`prf`, WebAuthn Level 3
//! §10.1.4) for stored passkeys.
//!
//! pasejo is no CTAP authenticator, so it evaluates the function the way
//! the specification describes it for other authenticators: the client's
//! inputs are hashed into salts, and an output is HMAC-SHA-256 of the
//! passkey's secret over a salt. That equals what a CTAP authenticator
//! returns through `hmac-secret` for the same secret, so a secret that
//! moves between the two keeps a site's encrypted data readable.

use std::collections::BTreeMap;
use std::fmt;

use hkdf::hmac::{Hmac, Mac as _};
use serde::ser::SerializeStruct as _;
use serde::{Deserialize, Serialize, Serializer};
use sha2::{Digest as _, Sha256};
use zeroize::Zeroizing;

use crate::encoding::{Bytes, b64, unb64};

/// The salt of one input: SHA-256 of `WebAuthn PRF`, a zero byte and the
/// input.
///
/// The prefix keeps a site from choosing a salt freely, which other
/// users of the same secret, such as an operating system, rely on.
#[must_use]
pub fn salt(input: &[u8]) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(b"WebAuthn PRF\0");
    hash.update(input);
    hash.finalize().into()
}

/// The inputs of one evaluation.
#[derive(Clone, PartialEq, Eq, Deserialize)]
#[serde(from = "EncodedValues")]
pub struct Values {
    pub first: Vec<u8>,
    pub second: Option<Vec<u8>>,
}

/// [`Values`] in WebAuthn's JSON form, both inputs base64url.
#[derive(Deserialize)]
struct EncodedValues {
    first: Bytes,
    #[serde(default)]
    second: Option<Bytes>,
}

impl From<EncodedValues> for Values {
    fn from(encoded: EncodedValues) -> Self {
        Self {
            first: encoded.first.0,
            second: encoded.second.map(|second| second.0),
        }
    }
}

/// Leaves out the inputs, which belong to the site and its user.
impl fmt::Debug for Values {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_struct("Values").finish_non_exhaustive()
    }
}

/// The extension's client input, read from WebAuthn's JSON form.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Request {
    #[serde(default)]
    pub eval: Option<Values>,
    /// The inputs per credential identifier, base64url.
    #[serde(default)]
    pub eval_by_credential: BTreeMap<String, Values>,
}

/// The ceremony a request belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ceremony {
    Create,
    Get,
}

/// Why a request is refused, named after the exception WebAuthn has the
/// client throw.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum InputError {
    #[error("evalByCredential needs an assertion with allowCredentials")]
    NotSupported,
    #[error("evalByCredential names a credential that allowCredentials does not list")]
    Syntax,
}

/// The inputs `request` has evaluated with the credential `credential_id`,
/// after the checks WebAuthn has the client make.
///
/// A creation evaluates nothing: pasejo answers only that the function is
/// enabled. An assertion takes the inputs named for its credential and falls
/// back to `eval`. Credential identifiers are base64url and compared decoded.
///
/// # Errors
///
/// [`InputError::NotSupported`] for `evalByCredential` in a creation or in
/// an assertion without `allow_credentials`, and [`InputError::Syntax`] when
/// one of its keys is empty, is not base64url or is not among
/// `allow_credentials`.
pub fn choose<'a>(
    request: &'a Request,
    ceremony: Ceremony,
    allow_credentials: &[String],
    credential_id: &str,
) -> Result<Option<&'a Values>, InputError> {
    let by_credential = &request.eval_by_credential;
    if ceremony == Ceremony::Create {
        return if by_credential.is_empty() {
            Ok(None)
        } else {
            Err(InputError::NotSupported)
        };
    }
    if by_credential.is_empty() {
        return Ok(request.eval.as_ref());
    }
    if allow_credentials.is_empty() {
        return Err(InputError::NotSupported);
    }
    let allowed: Vec<Vec<u8>> = allow_credentials
        .iter()
        .filter_map(|id| unb64(id).ok())
        .collect();
    let asserted = unb64(credential_id).ok();
    let mut chosen = None;
    for (key, values) in by_credential {
        let id = unb64(key).map_err(|_| InputError::Syntax)?;
        if id.is_empty() || !allowed.contains(&id) {
            return Err(InputError::Syntax);
        }
        if asserted.as_ref() == Some(&id) {
            chosen = Some(values);
        }
    }
    Ok(chosen.or(request.eval.as_ref()))
}

/// The outputs of one evaluation, scrubbed when dropped. They serialize as
/// the extension's `results` in WebAuthn's JSON form.
#[derive(Clone, PartialEq, Eq)]
pub struct Outputs {
    pub first: Zeroizing<[u8; 32]>,
    pub second: Option<Zeroizing<[u8; 32]>>,
}

impl fmt::Debug for Outputs {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_struct("Outputs").finish_non_exhaustive()
    }
}

impl Serialize for Outputs {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let fields = 1 + usize::from(self.second.is_some());
        let mut results = serializer.serialize_struct("Outputs", fields)?;
        results.serialize_field("first", &*Zeroizing::new(b64(&*self.first)))?;
        if let Some(second) = &self.second {
            results.serialize_field("second", &*Zeroizing::new(b64(&**second)))?;
        }
        results.end()
    }
}

/// HMAC-SHA-256 of `secret` over the salt of `input`.
fn output(secret: &[u8; 32], input: &[u8]) -> Option<Zeroizing<[u8; 32]>> {
    let mut mac = Hmac::<Sha256>::new_from_slice(secret).ok()?;
    mac.update(&salt(input));
    Some(Zeroizing::new(mac.finalize().into_bytes().into()))
}

/// The outputs of `values` under `secret`.
pub(super) fn evaluate(secret: &[u8; 32], values: &Values) -> Option<Outputs> {
    let second = match &values.second {
        Some(input) => Some(output(secret, input)?),
        None => None,
    };
    Some(Outputs {
        first: output(secret, &values.first)?,
        second,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|index| u8::from_str_radix(&text[index..index + 2], 16).unwrap())
            .collect()
    }

    fn values(first: &[u8], second: Option<&[u8]>) -> Values {
        Values {
            first: first.to_vec(),
            second: second.map(<[u8]>::to_vec),
        }
    }

    /// WebAuthn Level 3 §16.17.1.2.
    #[test]
    fn outputs_are_those_of_the_specification_s_test_vectors() {
        let secret: [u8; 32] =
            hex("437e065e723a98b2f08f39d8baf7c53ecb3c363c5e5104bdaaf5d5ca2e028154")
                .try_into()
                .unwrap();
        let first = b"WebAuthn PRF test vectors\x02";
        let second = b"WebAuthn PRF test vectors\x03";
        assert_eq!(
            salt(first).to_vec(),
            hex("527413ebb48293772df30f031c5ac4650c7de14bf9498671ae163447b6a772b3")
        );
        assert_eq!(
            salt(second).to_vec(),
            hex("d68ac03329a10ee5e0ec834492bb9a96a0e547baf563bf78ccbe8789b22e776b")
        );
        let outputs = evaluate(&secret, &values(first, Some(second))).unwrap();
        assert_eq!(
            outputs.first.to_vec(),
            hex("3c33e07d202c3b029cc21f1722767021bf27d595933b3d2b6a1b9d5dddc77fae")
        );
        assert_eq!(
            outputs.second.unwrap().to_vec(),
            hex("a62a8773b19cda90d7ed4ef72a80a804320dbd3997e2f663805ad1fd3293d50b")
        );
    }

    #[test]
    fn equal_inputs_give_equal_outputs() {
        let outputs = evaluate(&[7; 32], &values(b"same", Some(b"same"))).unwrap();
        assert_eq!(Some(&outputs.first), outputs.second.as_ref());
        assert_eq!(
            evaluate(&[7; 32], &values(b"same", None)).unwrap().second,
            None
        );
        assert_ne!(
            evaluate(&[8; 32], &values(b"same", None)).unwrap().first,
            outputs.first
        );
    }

    #[test]
    fn requests_read_webauthn_s_json_form() {
        let request: Request = serde_json::from_str(
            r#"{"eval":{"first":"AQ","second":"Ag"},"evalByCredential":{"BQ":{"first":""}}}"#,
        )
        .unwrap();
        assert_eq!(request.eval, Some(values(&[1], Some(&[2]))));
        assert_eq!(request.eval_by_credential["BQ"], values(&[], None));
        assert_eq!(
            serde_json::from_str::<Request>("{}").unwrap(),
            Request::default()
        );
        for refused in [r#"{"eval":{}}"#, r#"{"eval":{"first":"a+b="}}"#] {
            assert!(
                serde_json::from_str::<Request>(refused).is_err(),
                "{refused}"
            );
        }
    }

    fn by_credential(entries: &[(&str, u8)]) -> Request {
        Request {
            eval: Some(values(&[0], None)),
            eval_by_credential: entries
                .iter()
                .map(|(id, input)| ((*id).to_owned(), values(&[*input], None)))
                .collect(),
        }
    }

    #[test]
    fn a_creation_evaluates_nothing_and_refuses_inputs_by_credential() {
        let eval = by_credential(&[]);
        assert_eq!(choose(&eval, Ceremony::Create, &[], ""), Ok(None));
        assert_eq!(
            choose(&by_credential(&[("AQ", 1)]), Ceremony::Create, &[], ""),
            Err(InputError::NotSupported)
        );
    }

    #[test]
    fn an_assertion_prefers_its_credential_s_inputs_over_eval() {
        let allow = ["AQ".to_owned(), "Ag".to_owned()];
        let request = by_credential(&[("AQ", 1)]);
        let chosen = |id| {
            choose(&request, Ceremony::Get, &allow, id)
                .unwrap()
                .cloned()
        };
        assert_eq!(chosen("AQ"), Some(values(&[1], None)));
        assert_eq!(chosen("Ag"), Some(values(&[0], None)));
        let without_eval = Request {
            eval: None,
            ..request.clone()
        };
        assert_eq!(choose(&without_eval, Ceremony::Get, &allow, "Ag"), Ok(None));
        assert_eq!(
            choose(&Request::default(), Ceremony::Get, &[], "AQ"),
            Ok(None)
        );
        assert_eq!(
            choose(&by_credential(&[]), Ceremony::Get, &[], "AQ"),
            Ok(Some(&values(&[0], None)))
        );
    }

    #[test]
    fn an_assertion_refuses_inputs_for_credentials_it_does_not_allow() {
        assert_eq!(
            choose(&by_credential(&[("AQ", 1)]), Ceremony::Get, &[], "AQ"),
            Err(InputError::NotSupported)
        );
        let allow = ["AQ".to_owned()];
        for key in ["", "Ag", "not base64!"] {
            assert_eq!(
                choose(
                    &by_credential(&[("AQ", 1), (key, 2)]),
                    Ceremony::Get,
                    &allow,
                    "AQ"
                ),
                Err(InputError::Syntax),
                "{key}"
            );
        }
    }

    #[test]
    fn outputs_serialize_as_results_and_debug_shows_neither_inputs_nor_outputs() {
        let inputs = values(&[201, 202], None);
        let outputs = evaluate(&[7; 32], &inputs).unwrap();
        let json = serde_json::to_value(&outputs).unwrap();
        assert_eq!(json, serde_json::json!({"first": b64(&*outputs.first)}));
        let both = evaluate(&[7; 32], &values(&[1], Some(&[2]))).unwrap();
        assert!(serde_json::to_value(&both).unwrap()["second"].is_string());
        assert_eq!(format!("{outputs:?}"), "Outputs { .. }");
        assert_eq!(format!("{inputs:?}"), "Values { .. }");
    }
}
