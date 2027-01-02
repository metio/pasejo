// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

use pasejo_match::matcher::has_url_scheme;
use pasejo_match::passkey::PasskeyMatch;
use pasejo_protocol::passkey::prf;
use serde::{Deserialize, Serialize};

use crate::browser::matcher::{Credential, Match, find_lookalikes, find_matches};
use crate::browser::verification::Requirement;
use crate::models::password_store::PasswordStore;

/// Wire-format version emitted in `ListStoresResponse::protocol_version`.
/// The extension refuses to operate against any host whose value it
/// does not list as supported, so raising this number is the single
/// mechanism we have for signalling a change to the request or response
/// shapes. Version 2 is the two-phase shape: `query`
/// answers with metadata only and `reveal` releases one credential.
/// Version 3 adds the `policy_forbidden` error, which an extension of
/// version 2 would not know. Version 4 replaces the bare host of `query`
/// and `reveal` with the page's origin, so the matcher can refuse a
/// credential stored for `https` on a page served over `http`.
///
/// Actions and error kinds that only answer a new action leave the version
/// alone, because an extension that never sends the action never sees them;
/// such additions are announced in [`FEATURES`] instead.
pub const PROTOCOL_VERSION: u32 = 4;

/// Optional parts of the protocol this host serves, listed in
/// `ListStoresResponse::features`. `passkeys` stands for the
/// `passkey_query`, `passkey_get` and `passkey_create` actions and their
/// error kinds. `passkeys-ml-dsa` says `passkey_create` creates ML-DSA-87
/// and ML-DSA-65 passkeys for relying parties that offer them, and
/// `passkey_get` signs with them; a host without it creates ES256 only.
/// `passkeys-prf` says both actions serve WebAuthn's `prf` extension; an
/// assertion releases outputs only after user verification, so the
/// extension needs [`USER_VERIFICATION`] beside it before it sends one.
/// [`USER_VERIFICATION`] joins them while this host can verify the person on
/// this machine.
pub const FEATURES: &[&str] = &["passkeys", "passkeys-ml-dsa", "passkeys-prf"];

/// The feature a host lists while its passkey actions can verify the person
/// (`user_verification`), so the extension can send it requests that
/// require verification. Older hosts ignore the field and would sign
/// without the UV flag, so the extension must see this feature first.
pub const USER_VERIFICATION: &str = "passkeys-user-verification";

#[derive(Debug, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum Request {
    Query {
        origin: PageOrigin,
        #[serde(default)]
        store: Option<String>,
    },
    /// Releases the credential of one secret, after the host re-runs the
    /// matcher and finds `name` among the matches for `origin`. `store` is
    /// mandatory so a default store that changed since the query cannot
    /// redirect the reveal to a different secret of the same name.
    Reveal {
        store: String,
        name: String,
        origin: PageOrigin,
    },
    ListStores,
    /// Lists the passkeys of `rp_id` a page on `origin` may use, as
    /// metadata only.
    PasskeyQuery {
        origin: String,
        rp_id: String,
        #[serde(default)]
        store: Option<String>,
        /// Credential identifiers from the relying party's
        /// `allowCredentials`; empty for discoverable credentials.
        #[serde(default)]
        allow_credentials: Vec<String>,
    },
    /// Signs an assertion with the passkey `name`, after the host re-runs
    /// the passkey query for `rp_id` and `origin` and finds it. `store` is
    /// mandatory for the reason it is in `reveal`.
    PasskeyGet(PasskeyGetRequest),
    /// Creates a passkey under `name` and answers its registration.
    PasskeyCreate(PasskeyCreateRequest),
}

/// An assertion request.
#[derive(Debug, Deserialize)]
pub struct PasskeyGetRequest {
    pub store: String,
    pub name: String,
    pub origin: String,
    pub rp_id: String,
    pub client_data_hash: ClientDataHash,
    /// The relying party's `userVerification`.
    #[serde(default)]
    pub user_verification: Requirement,
    /// Credential identifiers from the relying party's `allowCredentials`;
    /// empty for discoverable credentials.
    #[serde(default)]
    pub allow_credentials: Vec<String>,
    /// The `prf` extension's input, when the page asked for it.
    #[serde(default)]
    pub prf: Option<prf::Request>,
}

/// A registration request. Attestation is `none`, which signs nothing, so
/// the client data hash is not needed.
#[derive(Debug, Deserialize)]
pub struct PasskeyCreateRequest {
    pub store: String,
    pub name: String,
    pub origin: String,
    pub rp_id: String,
    /// The user handle the relying party sent, base64url.
    pub user_handle: String,
    #[serde(default)]
    pub user_name: String,
    #[serde(default)]
    pub user_display_name: String,
    /// The COSE algorithms of `pubKeyCredParams`, in the relying party's
    /// order of preference.
    pub algorithms: Vec<i64>,
    /// Credential identifiers from `excludeCredentials`.
    #[serde(default)]
    pub exclude_credentials: Vec<String>,
    /// The relying party's `authenticatorSelection.userVerification`.
    #[serde(default)]
    pub user_verification: Requirement,
    /// The `prf` extension's input, when the page asked for it. The new
    /// passkey then gets a PRF secret, which no later request can add.
    #[serde(default)]
    pub prf: Option<prf::Request>,
}

/// The origin of the page a `query` or `reveal` is for
/// (`https://example.com`). It must name its scheme: the matcher reads a
/// bare host as a page whose scheme nobody knows and applies no downgrade
/// check to it, which the browser, knowing the scheme, never needs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PageOrigin(String);

impl PageOrigin {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl<'de> Deserialize<'de> for PageOrigin {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        if has_url_scheme(text.trim()) {
            Ok(Self(text))
        } else {
            Err(serde::de::Error::custom(
                "origin does not start with a URL scheme",
            ))
        }
    }
}

/// The SHA-256 of the client data JSON the extension built, sent as
/// base64url without padding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClientDataHash(pub [u8; 32]);

impl<'de> Deserialize<'de> for ClientDataHash {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        pasejo_protocol::encoding::unb64(&text)
            .ok()
            .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
            .map(Self)
            .ok_or_else(|| {
                serde::de::Error::custom("client_data_hash is not 32 bytes of base64url")
            })
    }
}

/// Request envelope: pulls the optional `request_id` out of the JSON
/// payload before the action-specific deserialization. The field is
/// optional purely for defensive parsing — if a malformed payload
/// fails to deserialize as a full envelope, we still try to recover
/// the top-level `request_id` so the error reply can be correlated to
/// the request that triggered it. The extension always sends a
/// `request_id`; a host that sees `None` here is parsing a payload it
/// could not otherwise route.
#[derive(Debug, Deserialize)]
pub struct RequestEnvelope {
    #[serde(default)]
    pub request_id: Option<u64>,
    #[serde(flatten)]
    pub action: Request,
}

/// Response envelope: echoes the request's `request_id` verbatim
/// alongside the action-specific payload. `skip_serializing_if`
/// drops the field entirely when the inbound request had no
/// `request_id` (the defensive-parse path described above), so the
/// caller never sees a stray `null`. `untagged` on `ResponsePayload`
/// keeps the payload fields at the top level of the JSON object —
/// the wire shape is `{request_id?, ...payload}`, with no extra
/// nesting tag.
#[derive(Debug, Serialize)]
pub struct ResponseEnvelope<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request_id: Option<u64>,
    #[serde(flatten)]
    pub payload: &'a ResponsePayload,
}

#[derive(Debug, Serialize)]
#[serde(untagged)]
pub enum ResponsePayload {
    Query(QueryResponse),
    Reveal(RevealResponse),
    ListStores(ListStoresResponse),
    PasskeyQuery(PasskeyQueryResponse),
    PasskeyGet(PasskeyGetResponse),
    PasskeyCreate(PasskeyCreateResponse),
    Error(ErrorResponse),
}

#[derive(Debug, Serialize)]
pub struct PasskeyQueryResponse {
    pub passkeys: Vec<PasskeyMatch>,
    /// Stored relying parties that resemble the origin's host, present only
    /// when `passkeys` is empty.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub lookalikes: Vec<String>,
}

impl PasskeyQueryResponse {
    /// The answer to a passkey query against one decrypted store.
    pub fn search(
        store: &PasswordStore,
        store_name: &str,
        rp_id: &str,
        origin: &str,
        allow_credentials: &[String],
    ) -> Self {
        let passkeys = pasejo_match::passkey::find_passkeys(
            &store.passkeys,
            &store.secrets,
            store_name,
            rp_id,
            origin,
            allow_credentials,
        );
        let lookalikes = if passkeys.is_empty() {
            pasejo_match::passkey::find_lookalikes(&store.passkeys, &store.secrets, origin)
        } else {
            vec![]
        };
        Self {
            passkeys,
            lookalikes,
        }
    }
}

/// What the extension needs for `AuthenticatorAssertionResponse`, every
/// binary value as base64url without padding.
#[derive(Debug, Serialize)]
pub struct PasskeyGetResponse {
    pub assertion: PasskeyAssertion,
}

#[derive(Debug, Serialize)]
pub struct PasskeyAssertion {
    pub name: String,
    pub store: String,
    pub credential_id: String,
    pub authenticator_data: String,
    pub signature: String,
    pub user_handle: String,
    /// The `prf` extension's output, for a request that asked for it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub prf: Option<PrfAssertion>,
}

/// The `prf` extension's output of an assertion: empty for a passkey
/// without a PRF secret and for a request without inputs for it.
#[derive(Debug, Serialize)]
pub struct PrfAssertion {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub results: Option<prf::Outputs>,
}

/// The `prf` extension's output of a registration.
#[derive(Debug, Serialize)]
pub struct PrfRegistration {
    pub enabled: bool,
}

/// What the extension needs for `AuthenticatorAttestationResponse`, every
/// binary value as base64url without padding.
#[derive(Debug, Serialize)]
pub struct PasskeyCreateResponse {
    pub registration: PasskeyRegistration,
}

#[derive(Debug, Serialize)]
pub struct PasskeyRegistration {
    pub name: String,
    pub store: String,
    pub credential_id: String,
    pub attestation_object: String,
    pub authenticator_data: String,
    /// DER `SubjectPublicKeyInfo`, for `getPublicKey()`.
    pub public_key: String,
    /// The COSE algorithm, for `getPublicKeyAlgorithm()`.
    pub public_key_algorithm: i64,
    /// The `prf` extension's output, for a request that asked for it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub prf: Option<PrfRegistration>,
}

#[derive(Debug, Serialize)]
pub struct QueryResponse {
    pub results: Vec<Match>,
    /// Registrable domains of stored URLs that resemble the queried domain,
    /// present only when `results` is empty: the page may be imitating a
    /// site the user has an account for.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub lookalikes: Vec<String>,
}

impl QueryResponse {
    /// The answer to a query for `domain` (a page origin or a bare host,
    /// see [`find_matches`]) against one decrypted store.
    pub fn search(
        store: &PasswordStore,
        store_name: &str,
        domain: &str,
        uri_keys: &[String],
        username_keys: &[String],
    ) -> Self {
        let results = find_matches(store, store_name, domain, uri_keys, username_keys);
        let lookalikes = if results.is_empty() {
            find_lookalikes(store, domain, uri_keys, username_keys)
        } else {
            vec![]
        };
        Self {
            results,
            lookalikes,
        }
    }
}

#[derive(Debug, Serialize)]
pub struct RevealResponse {
    pub credential: Credential,
}

#[derive(Debug, Serialize)]
pub struct ListStoresResponse {
    pub protocol_version: u32,
    /// See [`FEATURES`].
    pub features: Vec<&'static str>,
    pub stores: Vec<StoreEntry>,
}

#[derive(Debug, Serialize)]
pub struct StoreEntry {
    pub name: String,
    pub default: bool,
}

#[derive(Debug, Serialize)]
pub struct ErrorResponse {
    pub error: ErrorKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub store: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hint: Option<String>,
    /// The policy behind a `policy_forbidden` error.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub policy: Option<Box<PolicyRefusal>>,
}

/// Which organization policy refused a request, why, and who set it, so
/// the extension can word the refusal in its own language.
#[derive(Debug, Serialize, Clone, PartialEq, Eq)]
pub struct PolicyRefusal {
    /// The policy's key, such as `min_client_version`.
    pub key: String,
    /// `forbidden`, `limit`, `unsupported`, `outdated`, `protection`,
    /// `not_compared`, or `server` when the server refused the request.
    pub reason: &'static str,
    /// `organization`, `device` or `operator`; absent when unknown.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<&'static str>,
    /// The release an `outdated` refusal requires.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub minimum: Option<String>,
    /// The level a `protection` refusal requires: `verified` or `hardware`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub required: Option<&'static str>,
}

impl PolicyRefusal {
    #[must_use]
    pub fn from_denial(denial: &pasejo_protocol::policy::Denial) -> Self {
        use pasejo_protocol::policy::{DenialReason, Source};
        let (reason, minimum, required) = match denial.reason {
            DenialReason::Forbidden => ("forbidden", None, None),
            DenialReason::Limit(_) => ("limit", None, None),
            DenialReason::Unsupported => ("unsupported", None, None),
            DenialReason::Outdated(minimum) => ("outdated", Some(minimum.to_string()), None),
            DenialReason::Protection(level) => ("protection", None, Some(level.as_str())),
            DenialReason::NotCompared => ("not_compared", None, None),
        };
        Self {
            key: denial.key.clone(),
            reason,
            source: denial.source.map(|source| match source {
                Source::Organization { .. } => "organization",
                Source::Device => "device",
                Source::Operator => "operator",
            }),
            minimum,
            required,
        }
    }

    /// A refusal the server answered under `key`.
    #[must_use]
    pub const fn server(key: String) -> Self {
        Self {
            key,
            reason: "server",
            source: None,
            minimum: None,
            required: None,
        }
    }
}

#[derive(Debug, Serialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ErrorKind {
    UnknownStore,
    // Reserved for the day the host distinguishes a known-but-unsupported
    // action (e.g. a future `create` action sent against an older host).
    // Today, every serde deserialization failure — including unknown
    // variant names — surfaces as `DecodeError` with the parser message in
    // `hint`.
    #[allow(dead_code)]
    UnknownAction,
    DecodeError,
    /// The identities could not be read, or none of them decrypts the
    /// store: only passphrase-protected identities (the host cannot prompt
    /// for a passphrase, so it skips them), "no identity files configured",
    /// "identities don't match recipients", or a failing age plugin.
    IdentityLocked,
    /// A pull or push hook command returned non-zero or could not be spawned.
    /// The hint carries the underlying anyhow chain so the extension can
    /// surface which hook went wrong.
    HookFailed,
    /// The store file itself could not be opened or locked (missing file,
    /// permissions, or a lock another operation held for longer than the
    /// host waits). Distinct from `IdentityLocked` because the fix is
    /// filesystem-side, not identity-side.
    StoreUnreachable,
    NoStoreConfigured,
    /// The serialized reply would exceed the browser's 1 MiB
    /// host→browser native-messaging limit. Writing it anyway would get
    /// the whole connection killed by the browser, failing every
    /// in-flight request — so the host downgrades the oversized reply
    /// to this per-request error instead.
    ResponseTooLarge,
    /// A `reveal` named a secret that is not among the matches for the
    /// requested domain, or a secret that does not exist; the two are
    /// indistinguishable so the reply cannot probe for secret names.
    NotMatched,
    /// A `reveal` matched, but its release could not be recorded in the
    /// local release log, so the credential was withheld.
    ReleaseLogFailed,
    /// The browser started this host for an extension that is not among
    /// the host's `--allowed-caller` values. Every request is answered with
    /// this kind and nothing else, so an unknown extension learns neither
    /// store names nor credentials.
    CallerNotAllowed,
    /// An organization policy refused the request; `policy` names it.
    PolicyForbidden,
    /// A passkey request whose origin is no secure origin, or whose RP ID
    /// is neither the origin's host nor a registrable suffix of it.
    OriginMismatch,
    /// A `passkey_create` offering no algorithm pasejo creates passkeys
    /// for (ES256).
    AlgorithmUnsupported,
    /// The store holds a passkey of the relying party whose credential
    /// identifier `excludeCredentials` lists.
    CredentialExcluded,
    /// The store already holds a passkey under the requested name.
    PasskeyExists,
    /// The store refuses new passkeys, by its setting or because more than
    /// one person reads it.
    PasskeysRefused,
    /// A passkey request required user verification and this host has no
    /// verifier on this machine.
    UserVerificationUnavailable,
    /// The person dismissed the verification dialog; nothing was signed or
    /// written.
    UserVerificationCancelled,
    /// The person did not pass the verification; nothing was signed or
    /// written.
    UserVerificationFailed,
    /// The `prf` input carries `evalByCredential` in a creation or in an
    /// assertion without `allowCredentials`; WebAuthn has the client throw
    /// a `NotSupportedError`.
    PrfNotSupported,
    /// The `prf` input's `evalByCredential` names a credential that
    /// `allowCredentials` does not list; WebAuthn has the client throw a
    /// `SyntaxError`.
    PrfSyntaxError,
}

#[cfg(test)]
mod tests {
    use pasejo_match::matcher::MatchKind;
    use serde_json::Value;

    use super::*;
    use crate::cli::constants::{default_uri_keys, default_username_keys};

    fn sample_match() -> Match {
        Match {
            name: "alice".into(),
            store: "personal".into(),
            username: "alice@example.com".into(),
            url: Some("https://example.com".into()),
            match_kind: MatchKind::UrlField,
            score: 1.0,
            confirm: false,
            exact_host: true,
        }
    }

    #[test]
    fn caller_not_allowed_serializes_in_snake_case() {
        let response = ErrorResponse {
            error: ErrorKind::CallerNotAllowed,
            store: None,
            hint: Some("refused".into()),
            policy: None,
        };
        assert_eq!(
            serde_json::to_string(&response).unwrap(),
            r#"{"error":"caller_not_allowed","hint":"refused"}"#
        );
    }

    #[test]
    fn query_response_serializes_to_expected_shape() {
        let response = QueryResponse {
            results: vec![sample_match()],
            lookalikes: vec![],
        };
        let json = serde_json::to_string(&response).unwrap();
        let parsed: Value = serde_json::from_str(&json).unwrap();
        let results = parsed.get("results").unwrap().as_array().unwrap();
        assert_eq!(results.len(), 1);
        let first = &results[0];
        assert_eq!(first.get("name").and_then(Value::as_str), Some("alice"));
        assert_eq!(first.get("store").and_then(Value::as_str), Some("personal"));
        assert_eq!(
            first.get("username").and_then(Value::as_str),
            Some("alice@example.com")
        );
        assert_eq!(
            first.get("url").and_then(Value::as_str),
            Some("https://example.com")
        );
        assert_eq!(
            first.get("match_kind").and_then(Value::as_str),
            Some("url_field")
        );
        assert_eq!(first.get("score").and_then(Value::as_f64), Some(1.0));
        assert_eq!(first.get("confirm").and_then(Value::as_bool), Some(false));
        for absent in ["password", "fields", "otp", "exact_host"] {
            assert!(first.get(absent).is_none(), "{absent} leaked: {json}");
        }
    }

    fn store_with(secrets: &[(&str, &str)]) -> PasswordStore {
        let mut store = PasswordStore::default();
        for (name, value) in secrets {
            store
                .secrets
                .insert((*name).to_owned(), (*value).to_owned());
        }
        store
    }

    fn search(store: &PasswordStore, domain: &str) -> QueryResponse {
        QueryResponse::search(
            store,
            "personal",
            domain,
            &default_uri_keys(),
            &default_username_keys(),
        )
    }

    #[test]
    fn query_response_without_lookalikes_omits_the_field() {
        let response = QueryResponse {
            results: vec![],
            lookalikes: vec![],
        };
        assert_eq!(
            serde_json::to_string(&response).unwrap(),
            r#"{"results":[]}"#
        );
    }

    #[test]
    fn query_response_lists_its_lookalikes_after_the_results() {
        let response = QueryResponse {
            results: vec![],
            lookalikes: vec!["example.com".into(), "example.net".into()],
        };
        assert_eq!(
            serde_json::to_string(&response).unwrap(),
            r#"{"results":[],"lookalikes":["example.com","example.net"]}"#
        );
    }

    #[test]
    fn search_names_lookalikes_when_nothing_matches() {
        let store = store_with(&[("alice", "hunter2\nurl: https://example.com")]);
        let response = search(&store, "examp1e.com");
        assert!(response.results.is_empty());
        assert_eq!(response.lookalikes, ["example.com"]);
    }

    #[test]
    fn search_names_no_lookalikes_next_to_a_match() {
        let store = store_with(&[
            ("sites/example.com/alice", "hunter2"),
            ("bob", "hunter3\nurl: https://example.net"),
        ]);
        let response = search(&store, "example.com");
        assert_eq!(response.results.len(), 1);
        assert!(response.lookalikes.is_empty());
    }

    #[test]
    fn reveal_response_nests_the_credential() {
        let payload = ResponsePayload::Reveal(RevealResponse {
            credential: Credential {
                name: "alice".into(),
                store: "personal".into(),
                username: "alice@example.com".into(),
                password: "hunter2".into(),
                otp: Some("123456".into()),
            },
        });
        let envelope = ResponseEnvelope {
            request_id: Some(9),
            payload: &payload,
        };
        let parsed: Value = serde_json::to_value(&envelope).unwrap();
        assert_eq!(
            parsed,
            serde_json::json!({
                "request_id": 9,
                "credential": {
                    "name": "alice",
                    "store": "personal",
                    "username": "alice@example.com",
                    "password": "hunter2",
                    "otp": "123456",
                },
            })
        );
    }

    #[test]
    fn not_matched_serializes_as_snake_case() {
        assert_eq!(
            serde_json::to_string(&ErrorKind::NotMatched).unwrap(),
            "\"not_matched\""
        );
    }

    #[test]
    fn release_log_failed_serializes_as_snake_case() {
        assert_eq!(
            serde_json::to_string(&ErrorKind::ReleaseLogFailed).unwrap(),
            "\"release_log_failed\""
        );
    }

    #[test]
    fn request_reveal_round_trips() {
        let raw = r#"{"action": "reveal", "store": "work", "name": "alice", "origin": "https://example.com"}"#;
        let request: Request = serde_json::from_str(raw).unwrap();
        match request {
            Request::Reveal {
                store,
                name,
                origin,
            } => {
                assert_eq!(store, "work");
                assert_eq!(name, "alice");
                assert_eq!(origin.as_str(), "https://example.com");
            }
            other => panic!("expected Reveal variant, got {other:?}"),
        }
    }

    #[test]
    fn request_reveal_requires_store_name_and_origin() {
        for raw in [
            r#"{"action": "reveal", "name": "alice", "origin": "https://example.com"}"#,
            r#"{"action": "reveal", "store": "work", "origin": "https://example.com"}"#,
            r#"{"action": "reveal", "store": "work", "name": "alice"}"#,
        ] {
            assert!(serde_json::from_str::<Request>(raw).is_err(), "{raw}");
        }
    }

    #[test]
    fn match_kind_serializes_as_snake_case() {
        assert_eq!(
            serde_json::to_string(&MatchKind::UrlField).unwrap(),
            "\"url_field\""
        );
        assert_eq!(serde_json::to_string(&MatchKind::Name).unwrap(), "\"name\"");
    }

    #[test]
    fn list_stores_response_marks_default() {
        let response = ListStoresResponse {
            protocol_version: PROTOCOL_VERSION,
            features: FEATURES.to_vec(),
            stores: vec![
                StoreEntry {
                    name: "personal".into(),
                    default: true,
                },
                StoreEntry {
                    name: "work".into(),
                    default: false,
                },
            ],
        };
        let json = serde_json::to_string(&response).unwrap();
        let parsed: Value = serde_json::from_str(&json).unwrap();
        let stores = parsed.get("stores").unwrap().as_array().unwrap();
        assert_eq!(stores.len(), 2);
        assert_eq!(
            stores[0].get("default").and_then(Value::as_bool),
            Some(true)
        );
        assert_eq!(
            stores[1].get("default").and_then(Value::as_bool),
            Some(false)
        );
    }

    #[test]
    fn list_stores_response_includes_protocol_version() {
        let response = ListStoresResponse {
            protocol_version: PROTOCOL_VERSION,
            features: FEATURES.to_vec(),
            stores: vec![],
        };
        let json = serde_json::to_string(&response).unwrap();
        let parsed: Value = serde_json::from_str(&json).unwrap();
        assert_eq!(
            parsed.get("protocol_version").and_then(Value::as_u64),
            Some(u64::from(PROTOCOL_VERSION))
        );
    }

    #[test]
    fn error_response_omits_absent_fields() {
        let response = ErrorResponse {
            error: ErrorKind::UnknownStore,
            store: Some("wrok".into()),
            hint: None,
            policy: None,
        };
        let json = serde_json::to_string(&response).unwrap();
        let parsed: Value = serde_json::from_str(&json).unwrap();
        assert_eq!(
            parsed.get("error").and_then(Value::as_str),
            Some("unknown_store")
        );
        assert_eq!(parsed.get("store").and_then(Value::as_str), Some("wrok"));
        assert!(parsed.get("hint").is_none());
    }

    #[test]
    fn request_query_with_store_field_round_trips() {
        let raw = r#"{"action": "query", "origin": "https://example.com", "store": "work"}"#;
        let request: Request = serde_json::from_str(raw).unwrap();
        match request {
            Request::Query { origin, store } => {
                assert_eq!(origin.as_str(), "https://example.com");
                assert_eq!(store.as_deref(), Some("work"));
            }
            other => panic!("expected Query variant, got {other:?}"),
        }
    }

    #[test]
    fn request_query_without_store_field_defaults_to_none() {
        let raw = r#"{"action": "query", "origin": "https://example.com"}"#;
        let request: Request = serde_json::from_str(raw).unwrap();
        match request {
            Request::Query { store, .. } => assert!(store.is_none()),
            other => panic!("expected Query variant, got {other:?}"),
        }
    }

    #[test]
    fn query_and_reveal_refuse_a_page_without_a_scheme() {
        for raw in [
            r#"{"action": "query", "origin": "example.com"}"#,
            r#"{"action": "query", "domain": "example.com"}"#,
            r#"{"action": "reveal", "store": "work", "name": "alice", "origin": "example.com"}"#,
            r#"{"action": "reveal", "store": "work", "name": "alice", "domain": "example.com"}"#,
        ] {
            assert!(serde_json::from_str::<Request>(raw).is_err(), "{raw}");
        }
    }

    #[test]
    fn request_list_stores_round_trips() {
        let raw = r#"{"action": "list_stores"}"#;
        let request: Request = serde_json::from_str(raw).unwrap();
        assert!(matches!(request, Request::ListStores));
    }

    #[test]
    fn a_policy_refusal_names_the_policy_and_who_set_it() {
        use pasejo_protocol::policy::{CalVer, Denial, DenialReason, KeyProtection, Source};
        let outdated = PolicyRefusal::from_denial(&Denial {
            key: "min_client_version".into(),
            reason: DenialReason::Outdated(CalVer(2026, 12, 7)),
            source: Some(Source::Operator),
        });
        assert_eq!(
            serde_json::to_value(&outdated).unwrap(),
            serde_json::json!({
                "key": "min_client_version",
                "reason": "outdated",
                "source": "operator",
                "minimum": "2026.12.7",
            })
        );
        let short = PolicyRefusal::from_denial(&Denial {
            key: "key_protection".into(),
            reason: DenialReason::Protection(KeyProtection::Hardware),
            source: None,
        });
        assert_eq!(
            serde_json::to_value(&short).unwrap(),
            serde_json::json!({"key": "key_protection", "reason": "protection", "required": "hardware"})
        );
    }
}
