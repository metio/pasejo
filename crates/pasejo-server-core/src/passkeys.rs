// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Passkey sign-up and sign-in.
//!
//! This holds the relying party's WebAuthn ceremonies, the sealed tokens
//! that carry a ceremony's state through the browser so that issuing a
//! challenge writes nothing, recovery codes and the hash chain of an
//! account's own events.
//!
//! WebAuthn verification is `webauthn_rp`'s. Its ceremony states also
//! enforce their own five-minute timeout, against the time the caller passes
//! from the server's clock, as the expiry of the sealed tokens does.

use std::fmt::Write as _;
use std::time::{Duration, SystemTime};

use hmac::{Hmac, Mac};
use pasejo_protocol::api::ErrorCode;
use pasejo_protocol::encoding::{b64, random, sha256, unb64};
use pasejo_protocol::passkey::AppOrigin;
pub use pasejo_protocol::passkey::post_quantum;
use pasejo_protocol::{Hash, Id, Millis};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use webauthn_rp::bin::{Decode, Encode};
use webauthn_rp::request::auth::AuthenticationVerificationOptions;
use webauthn_rp::request::register::{
    CoseAlgorithmIdentifier, CoseAlgorithmIdentifiers, Nickname, PublicKeyCredentialUserEntity,
    RegistrationVerificationOptions, UserHandle, Username,
};
use webauthn_rp::request::{AsciiDomain, PublicKeyCredentialDescriptor, RpId};
use webauthn_rp::response::auth::ser_relaxed::AuthenticationRelaxed;
use webauthn_rp::response::register::ser_relaxed::RegistrationRelaxed;
use webauthn_rp::response::register::{DynamicState, StaticState};
use webauthn_rp::response::{AuthTransports, CredentialId};
use webauthn_rp::{
    AuthenticatedCredential, DiscoverableAuthentication16, DiscoverableAuthenticationServerState,
    DiscoverableCredentialRequestOptions, PublicKeyCredentialCreationOptions, Registration,
    RegistrationServerState,
};

use crate::error::{ApiError, ApiResult};

/// How long a ceremony's token, and the account grant a ceremony ends
/// with, stay valid.
pub const CEREMONY_LIFETIME: Millis = 300_000;
/// How many recovery codes an account holds after sign-up.
pub const RECOVERY_CODES: usize = 10;
/// The longest display name and passkey label.
pub const MAX_NAME: usize = 64;

/// Who may create an account with a passkey.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RegistrationPolicy {
    /// Anyone who reaches the sign-up page.
    Anyone,
    /// People holding an invitation.
    Invited,
    /// Nobody: the server signs in existing accounts only.
    #[default]
    Nobody,
}

impl RegistrationPolicy {
    /// Whether the policy admits a sign-up, given whether it carries a
    /// redeemable invitation.
    #[must_use]
    pub const fn admits(self, invited: bool) -> bool {
        match self {
            Self::Anyone => true,
            Self::Invited => invited,
            Self::Nobody => false,
        }
    }
}

/// How far a server requires post-quantum passkeys.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RequirePostQuantum {
    /// New passkeys must be post-quantum; stored classic ones keep signing
    /// in.
    Register,
}

/// The algorithms a registration offers and accepts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Accepted {
    /// Every algorithm the server verifies.
    Any,
    /// ML-DSA-87 and ML-DSA-65.
    PostQuantum,
}

impl Accepted {
    /// What a server set to `required` accepts for an account that refuses
    /// classic passkeys when `refuses_classic` is set. A registration has to
    /// satisfy both.
    #[must_use]
    pub const fn under(required: Option<RequirePostQuantum>, refuses_classic: bool) -> Self {
        match (required, refuses_classic) {
            (Some(RequirePostQuantum::Register), _) | (None, true) => Self::PostQuantum,
            (None, false) => Self::Any,
        }
    }

    /// The algorithms creation options offer.
    const fn offered(self) -> CoseAlgorithmIdentifiers {
        let any = CoseAlgorithmIdentifiers::ALL.remove(CoseAlgorithmIdentifier::Es384);
        match self {
            Self::Any => any,
            Self::PostQuantum => any
                .remove(CoseAlgorithmIdentifier::Eddsa)
                .remove(CoseAlgorithmIdentifier::Es256)
                .remove(CoseAlgorithmIdentifier::Rs256),
        }
    }

    /// Whether a key of COSE `algorithm` may be registered. A key whose
    /// algorithm is unknown counts as classic.
    #[must_use]
    pub fn admits(self, algorithm: Option<i64>) -> bool {
        self == Self::Any || algorithm.is_some_and(post_quantum)
    }
}

fn classic_passkey(message: &str) -> ApiError {
    ApiError::new(ErrorCode::ClassicPasskey, message)
}

/// The relying party: the domain passkeys are scoped to, the origins whose
/// pages may run its ceremonies, and the native apps that may run them as
/// their own WebAuthn clients.
#[derive(Debug, Clone)]
pub struct RelyingParty {
    id: RpId,
    origins: Vec<String>,
}

impl RelyingParty {
    /// A relying party for `rp_id` whose ceremonies run on `origins`.
    ///
    /// # Errors
    ///
    /// Fails when `rp_id` is not a domain or `origins` is empty.
    pub fn new(rp_id: &str, origins: Vec<String>) -> anyhow::Result<Self> {
        let domain = AsciiDomain::try_from(rp_id.to_owned())
            .map_err(|error| anyhow::anyhow!("rp_id {rp_id} is not a domain: {error}"))?;
        if origins.is_empty() {
            anyhow::bail!("a relying party needs at least one origin");
        }
        Ok(Self {
            id: RpId::Domain(domain),
            origins,
        })
    }

    /// Also accepts ceremonies whose client data names one of `app_origins`,
    /// the origins of apps that are their own WebAuthn clients. Each must be
    /// an [`AppOrigin`] in its canonical spelling, so no web origin and no
    /// pattern enters this way.
    ///
    /// # Errors
    ///
    /// Fails for an entry that is not an app origin.
    pub fn with_app_origins(mut self, app_origins: &[String]) -> anyhow::Result<Self> {
        for origin in app_origins {
            if AppOrigin::parse(origin).is_none() {
                anyhow::bail!("{origin} is not an app origin such as android:apk-key-hash:<hash>");
            }
            if !self.origins.contains(origin) {
                self.origins.push(origin.clone());
            }
        }
        Ok(self)
    }

    /// The origins whose pages may run the relying party's ceremonies.
    #[must_use]
    pub fn origins(&self) -> &[String] {
        &self.origins
    }

    #[must_use]
    pub fn id(&self) -> &str {
        match &self.id {
            RpId::Domain(domain) => domain.as_ref(),
            RpId::Url(url) => url.as_ref(),
        }
    }
}

/// The user handle of an account: its identifier's 16 bytes.
fn handle(user: Id) -> UserHandle<16> {
    match UserHandle::<16>::decode(*user.as_bytes()) {
        Ok(handle) => handle,
        Err(never) => match never {},
    }
}

/// `now` as the time `webauthn_rp` starts and verifies a ceremony at.
fn at(now: Millis) -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_millis(now)
}

fn refused(message: impl Into<String>) -> ApiError {
    ApiError::unauthorized(message)
}

/// Creation options and the encoded state that verifies their answer.
#[derive(Debug, Clone)]
pub struct Started {
    /// `CredentialCreationOptions` or `CredentialRequestOptions` as JSON,
    /// for `PublicKeyCredential.parse…OptionsFromJSON` in the browser.
    pub options: serde_json::Value,
    pub state: Vec<u8>,
}

/// Starts registering a passkey for `user`, named `name`.
///
/// The passkey must be none of `exclude`. The options require a discoverable
/// credential and user verification, offer the algorithms of `accepted`, and
/// ask for no attestation.
///
/// # Errors
///
/// Fails with `bad_request` for an unusable name.
pub fn start_registration(
    party: &RelyingParty,
    user: Id,
    name: &str,
    exclude: &[Vec<u8>],
    accepted: Accepted,
    now: Millis,
) -> ApiResult<Started> {
    let user_handle = handle(user);
    let user_name = Username::try_from(name)
        .map_err(|_| ApiError::bad_request("the display name is not usable"))?;
    let display_name = Nickname::try_from(name)
        .map_err(|_| ApiError::bad_request("the display name is not usable"))?;
    let exclude = exclude
        .iter()
        .filter_map(|id| CredentialId::<Vec<u8>>::decode(id.clone()).ok())
        .filter_map(|id| {
            Some(PublicKeyCredentialDescriptor {
                id,
                transports: AuthTransports::decode(0).ok()?,
            })
        })
        .collect();
    let mut options = PublicKeyCredentialCreationOptions::passkey(
        &party.id,
        PublicKeyCredentialUserEntity {
            name: user_name,
            id: &user_handle,
            display_name: Some(display_name),
        },
        exclude,
    );
    options.pub_key_cred_params = accepted.offered();
    let (server, client) = options.start_ceremony(at(now)).map_err(|error| {
        tracing::error!(%error, "passkey creation options");
        ApiError::internal()
    })?;
    let options = serde_json::to_value(&client).map_err(|_| ApiError::internal())?;
    let state = server.encode().map_err(|_| ApiError::internal())?;
    Ok(Started { options, state })
}

/// A passkey a registration created.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewCredential {
    pub id: Vec<u8>,
    pub user: Id,
    /// The encoded public key and extensions, which never change.
    pub static_state: Vec<u8>,
    /// The encoded sign count, backup and verification flags.
    pub dynamic_state: Vec<u8>,
    /// The authenticator's transports as `webauthn_rp` encodes them.
    pub transports: u8,
}

/// The challenge a client answered, as it names it.
fn registration_challenge(response: &Registration) -> ApiResult<Vec<u8>> {
    response
        .challenge_relaxed()
        .map(|challenge| challenge.0.to_be_bytes().to_vec())
        .map_err(|_| ApiError::bad_request("the registration names no challenge"))
}

/// Verifies a client's `PublicKeyCredential.toJSON()` of a registration.
///
/// The registration was started with `state`. This checks origin, relying
/// party, challenge, user presence and verification, and the algorithm. Fields
/// a newer client adds are ignored. `state` carries the algorithms offered at
/// the start, so the key is also checked against `accepted`, the rule in force
/// now. Answers the credential and the challenge it answered, which the caller
/// spends.
///
/// # Errors
///
/// Fails with `bad_request` for an answer that does not parse, `unauthorized`
/// for one that does not verify and `classic_passkey` for a key `accepted` does
/// not admit.
pub fn finish_registration(
    party: &RelyingParty,
    state: &[u8],
    response: &[u8],
    accepted: Accepted,
    now: Millis,
) -> ApiResult<(NewCredential, Vec<u8>)> {
    let server = RegistrationServerState::<16>::decode(state)
        .map_err(|_| ApiError::bad_request("malformed ceremony"))?;
    let RegistrationRelaxed(response) = serde_json::from_slice(response)
        .map_err(|_| ApiError::bad_request("the registration does not parse"))?;
    let challenge = registration_challenge(&response)?;
    let origins: Vec<&str> = party.origins.iter().map(String::as_str).collect();
    let options = RegistrationVerificationOptions::<&str, &str> {
        allowed_origins: &origins,
        error_on_unsolicited_extensions: false,
        ..RegistrationVerificationOptions::default()
    };
    let credential = server
        .verify(&party.id, &response, &options, at(now))
        .map_err(|error| refused(format!("the registration does not verify: {error}")))?;
    let user = Id(credential
        .user_id()
        .encode()
        .map_err(|_| ApiError::internal())?);
    let static_state = credential
        .static_state()
        .encode()
        .map_err(|_| ApiError::internal())?;
    if !accepted.admits(cose_algorithm(&static_state)) {
        return Err(classic_passkey(
            "only post-quantum passkeys are registered here",
        ));
    }
    let dynamic_state = credential
        .dynamic_state()
        .encode()
        .map_err(|_| ApiError::internal())?
        .to_vec();
    let transports = credential
        .transports()
        .encode()
        .map_err(|_| ApiError::internal())?;
    Ok((
        NewCredential {
            id: credential.id().as_ref().to_vec(),
            user,
            static_state,
            dynamic_state,
            transports,
        },
        challenge,
    ))
}

/// Starts a sign-in with a discoverable credential that requires user
/// verification.
///
/// # Errors
///
/// Fails with `internal` when the options cannot be built.
pub fn start_assertion(party: &RelyingParty, now: Millis) -> ApiResult<Started> {
    let (server, client) = DiscoverableCredentialRequestOptions::passkey(&party.id)
        .start_ceremony(at(now))
        .map_err(|error| {
            tracing::error!(%error, "passkey request options");
            ApiError::internal()
        })?;
    let options = serde_json::to_value(&client).map_err(|_| ApiError::internal())?;
    let state = server.encode().map_err(|_| ApiError::internal())?;
    Ok(Started { options, state })
}

/// A parsed sign-in answer, before it is verified.
pub struct Assertion(DiscoverableAuthentication16);

impl Assertion {
    /// Parses a client's `PublicKeyCredential.toJSON()` of an assertion,
    /// ignoring fields a newer client adds.
    ///
    /// # Errors
    ///
    /// Fails with `bad_request`.
    pub fn parse(response: &[u8]) -> ApiResult<Self> {
        serde_json::from_slice::<AuthenticationRelaxed<16, true>>(response)
            .map(|relaxed| Self(relaxed.0))
            .map_err(|_| ApiError::bad_request("the assertion does not parse"))
    }

    /// The credential the assertion names.
    #[must_use]
    pub fn credential_id(&self) -> Vec<u8> {
        self.0.raw_id().as_ref().to_vec()
    }

    /// The account the authenticator says the credential belongs to.
    #[must_use]
    pub fn user(&self) -> Id {
        match self.0.response().user_handle().encode() {
            Ok(bytes) => Id(bytes),
            Err(never) => match never {},
        }
    }

    /// The challenge the assertion answers.
    ///
    /// # Errors
    ///
    /// Fails with `bad_request` when the client data names none.
    pub fn challenge(&self) -> ApiResult<Vec<u8>> {
        self.0
            .challenge_relaxed()
            .map(|challenge| challenge.0.to_be_bytes().to_vec())
            .map_err(|_| ApiError::bad_request("the assertion names no challenge"))
    }
}

/// A stored passkey, as a sign-in verifies against it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredCredential {
    pub id: Vec<u8>,
    pub user: Id,
    pub static_state: Vec<u8>,
    pub dynamic_state: Vec<u8>,
}

/// Verifies `assertion` against the credential stored for it, which
/// belongs to `stored.user`. Answers the new dynamic state when it
/// changed, such as an authenticator's advanced sign count.
///
/// # Errors
///
/// Fails with `unauthorized` when the assertion names another account
/// than the credential belongs to, or does not verify: origin, relying
/// party, challenge, user presence and verification, signature, and a sign
/// count that did not move backwards.
pub fn finish_assertion(
    party: &RelyingParty,
    state: &[u8],
    assertion: &Assertion,
    stored: &StoredCredential,
    now: Millis,
) -> ApiResult<Option<Vec<u8>>> {
    if assertion.user() != stored.user || assertion.credential_id() != stored.id {
        return Err(refused("the passkey belongs to another account"));
    }
    let server = DiscoverableAuthenticationServerState::decode(state)
        .map_err(|_| ApiError::bad_request("malformed ceremony"))?;
    let user_handle = handle(stored.user);
    let static_state = StaticState::decode(stored.static_state.as_slice()).map_err(|_| {
        tracing::error!("a stored passkey's public key does not decode");
        ApiError::internal()
    })?;
    let dynamic: [u8; 7] = stored
        .dynamic_state
        .as_slice()
        .try_into()
        .map_err(|_| ApiError::internal())?;
    let dynamic_state = DynamicState::decode(dynamic).map_err(|_| ApiError::internal())?;
    let id =
        CredentialId::<&[u8]>::decode(stored.id.as_slice()).map_err(|_| ApiError::internal())?;
    let mut credential =
        AuthenticatedCredential::new(id, &user_handle, static_state, dynamic_state)
            .map_err(|_| ApiError::internal())?;
    let origins: Vec<&str> = party.origins.iter().map(String::as_str).collect();
    let options = AuthenticationVerificationOptions::<&str, &str> {
        allowed_origins: &origins,
        error_on_unsolicited_extensions: false,
        ..AuthenticationVerificationOptions::default()
    };
    let changed = server
        .verify(&party.id, &assertion.0, &mut credential, &options, at(now))
        .map_err(|error| refused(format!("the passkey does not verify: {error}")))?;
    if changed {
        Ok(Some(
            credential
                .dynamic_state()
                .encode()
                .map_err(|_| ApiError::internal())?
                .to_vec(),
        ))
    } else {
        Ok(None)
    }
}

/// What an account grant proves about the person holding it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Authority<'a> {
    /// The grant names a passkey of the account.
    Passkey {
        /// The base64url credential identifier.
        credential: &'a str,
        /// Whether that passkey signed the sign-in the grant comes from. One
        /// that was only registered has proved nothing yet.
        signed: bool,
    },
    /// A recovery code signed the account in.
    Recovery,
}

/// A passkey an account holds, as the rules of an account change read it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeldPasskey {
    pub id: Vec<u8>,
    /// The COSE algorithm of its key, `None` when the key does not decode.
    pub algorithm: Option<i64>,
}

impl HeldPasskey {
    fn is_post_quantum(&self) -> bool {
        self.algorithm.is_some_and(post_quantum)
    }
}

/// Why an account change is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccountRefusal {
    /// The passkey is registered already.
    Registered,
    /// The account holds no such passkey.
    UnknownPasskey,
    /// The account's only passkey stays.
    LastPasskey,
    /// The account refuses classic passkeys, and this is the only passkey it
    /// still accepts.
    LastPostQuantum,
    /// The account refuses classic passkeys, and the new one is classic.
    ClassicKey,
    /// The account refuses classic passkeys, and one signed the grant in.
    ClassicGrant,
    /// The passkey that signed the grant in was removed since.
    StaleGrant,
    /// Only a sign-in with a post-quantum passkey may make the change.
    NeedsPostQuantumSignIn,
}

impl From<AccountRefusal> for ApiError {
    fn from(refusal: AccountRefusal) -> Self {
        let conflict = |message: &str| Self::new(ErrorCode::Conflict, message);
        match refusal {
            AccountRefusal::Registered => conflict("this passkey is registered already"),
            AccountRefusal::LastPasskey => conflict("the account's last passkey stays"),
            AccountRefusal::LastPostQuantum => {
                conflict("the last passkey the account accepts stays")
            }
            AccountRefusal::UnknownPasskey => Self::not_found("no such passkey"),
            AccountRefusal::ClassicKey => {
                classic_passkey("this account registers post-quantum passkeys only")
            }
            AccountRefusal::ClassicGrant => {
                classic_passkey("this account refuses the classic passkey that signed in")
            }
            AccountRefusal::StaleGrant => {
                Self::unauthorized("the passkey that signed in was removed")
            }
            AccountRefusal::NeedsPostQuantumSignIn => {
                Self::forbidden("sign in with a post-quantum passkey first")
            }
        }
    }
}

/// The passkeys of an account and whether it refuses classic ones: what the
/// rules of every account change decide on.
///
/// A storage backend reads it and applies the rule in the transaction that
/// makes the change, so concurrent changes see each other. While the account
/// refuses classic passkeys, a grant is worth no more than a new sign-in with
/// its passkey would be; otherwise grants are not looked at beyond what a
/// change itself needs.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AccountKeys {
    pub refuses_classic: bool,
    /// Oldest first.
    pub held: Vec<HeldPasskey>,
}

impl AccountKeys {
    fn named(&self, credential: &str) -> Option<&HeldPasskey> {
        self.held.iter().find(|held| b64(&held.id) == credential)
    }

    /// Whether `by` still opens the account's routes.
    ///
    /// # Errors
    ///
    /// While the account refuses classic passkeys: `StaleGrant` for a grant
    /// whose passkey is gone, `ClassicGrant` for one of a classic passkey.
    pub fn admit(&self, by: Authority<'_>) -> Result<(), AccountRefusal> {
        let Authority::Passkey { credential, .. } = by else {
            return Ok(());
        };
        if !self.refuses_classic {
            return Ok(());
        }
        match self.named(credential) {
            None => Err(AccountRefusal::StaleGrant),
            Some(held) if held.is_post_quantum() => Ok(()),
            Some(_) => Err(AccountRefusal::ClassicGrant),
        }
    }

    /// Whether `by` may add a passkey of COSE `algorithm`.
    ///
    /// # Errors
    ///
    /// As [`Self::admit`], and `ClassicKey`.
    pub fn may_add(&self, by: Authority<'_>, algorithm: Option<i64>) -> Result<(), AccountRefusal> {
        self.admit(by)?;
        if Accepted::under(None, self.refuses_classic).admits(algorithm) {
            Ok(())
        } else {
            Err(AccountRefusal::ClassicKey)
        }
    }

    /// Whether `by` may remove passkey `id`, which has to leave the account
    /// a passkey it accepts.
    ///
    /// # Errors
    ///
    /// As [`Self::admit`], and `UnknownPasskey`, `LastPasskey` and
    /// `LastPostQuantum`.
    pub fn may_remove(&self, by: Authority<'_>, id: &[u8]) -> Result<(), AccountRefusal> {
        self.admit(by)?;
        if !self.held.iter().any(|held| held.id == id) {
            return Err(AccountRefusal::UnknownPasskey);
        }
        let mut left = self.held.iter().filter(|held| held.id != id).peekable();
        if left.peek().is_none() {
            return Err(AccountRefusal::LastPasskey);
        }
        if self.refuses_classic && !left.any(HeldPasskey::is_post_quantum) {
            return Err(AccountRefusal::LastPostQuantum);
        }
        Ok(())
    }

    /// Whether `by` may replace the recovery codes.
    ///
    /// # Errors
    ///
    /// As [`Self::admit`].
    pub fn may_replace_codes(&self, by: Authority<'_>) -> Result<(), AccountRefusal> {
        self.admit(by)
    }

    /// Whether `by` may make the account refuse classic passkeys: a
    /// post-quantum passkey the account still holds has to have signed in, so
    /// that the account keeps a passkey known to work.
    ///
    /// # Errors
    ///
    /// `StaleGrant`, `ClassicGrant` and `NeedsPostQuantumSignIn`.
    pub fn may_refuse_classic(&self, by: Authority<'_>) -> Result<(), AccountRefusal> {
        self.admit(by)?;
        let Authority::Passkey { credential, signed } = by else {
            return Err(AccountRefusal::NeedsPostQuantumSignIn);
        };
        match self.named(credential) {
            None => Err(AccountRefusal::StaleGrant),
            Some(held) if signed && held.is_post_quantum() => Ok(()),
            Some(_) => Err(AccountRefusal::NeedsPostQuantumSignIn),
        }
    }

    /// Whether `by` may make the account accept classic passkeys again. A
    /// recovery code may as well: it already takes the account over, and
    /// without it a person who cannot create a post-quantum passkey would be
    /// locked out.
    ///
    /// # Errors
    ///
    /// As [`Self::may_refuse_classic`].
    pub fn may_accept_classic(&self, by: Authority<'_>) -> Result<(), AccountRefusal> {
        match by {
            Authority::Recovery => Ok(()),
            Authority::Passkey { .. } => self.may_refuse_classic(by),
        }
    }

    /// Whether `by` may set the refusal of classic passkeys to `refuse`.
    ///
    /// # Errors
    ///
    /// As [`Self::may_refuse_classic`] and [`Self::may_accept_classic`].
    pub fn may_set_refusal(&self, by: Authority<'_>, refuse: bool) -> Result<(), AccountRefusal> {
        if refuse {
            self.may_refuse_classic(by)
        } else {
            self.may_accept_classic(by)
        }
    }

    /// Whether the account lets a passkey of COSE `algorithm` sign in.
    ///
    /// # Errors
    ///
    /// Fails with `classic_passkey` for a classic one it refuses.
    pub fn admit_sign_in(&self, algorithm: Option<i64>) -> ApiResult<()> {
        if Accepted::under(None, self.refuses_classic).admits(algorithm) {
            Ok(())
        } else {
            Err(classic_passkey("this account refuses classic passkeys"))
        }
    }
}

/// The JSON the passkey page's module exchanges with the server.
pub mod page {
    use serde::Serialize;
    use serde_json::Value;

    /// Options for `navigator.credentials` and the sealed ceremony that
    /// verifies their answer.
    #[derive(Debug, Serialize)]
    pub struct Options {
        pub options: Value,
        pub token: String,
    }

    /// Where a page continues after a ceremony.
    #[derive(Debug, Serialize, PartialEq, Eq)]
    #[serde(rename_all = "kebab-case")]
    pub enum Step {
        /// Shows the device grant's decision.
        Approve {
            name: String,
            label: String,
            fingerprint: String,
            approval: String,
        },
        /// Navigates to `location`.
        Redirect { location: String },
        /// Shows the account: its name, passkeys and unspent recovery codes.
        Account(AccountView),
        /// Registers a new passkey before anything else, after a recovery
        /// code signed the account in.
        NewPasskey(Box<OptionsView>),
    }

    #[derive(Debug, Serialize, PartialEq, Eq)]
    pub struct OptionsView {
        pub options: Value,
        pub token: String,
        /// Whether the account refuses classic passkeys.
        pub refuses_classic: bool,
    }

    #[derive(Debug, Serialize, PartialEq, Eq)]
    pub struct AccountView {
        pub name: String,
        pub passkeys: Vec<PasskeyView>,
        pub recovery_codes_left: u64,
        /// Whether the account refuses classic passkeys.
        pub refuses_classic: bool,
        /// Whether the current account sign-in may change that.
        pub can_change_classic: bool,
    }

    #[derive(Debug, Serialize, PartialEq, Eq)]
    pub struct PasskeyView {
        /// The base64url credential identifier.
        pub id: String,
        /// The COSE algorithm, absent when the stored key does not decode.
        #[serde(skip_serializing_if = "Option::is_none")]
        pub algorithm: Option<i64>,
        pub post_quantum: bool,
        /// Whether this passkey signed the current account sign-in.
        pub current: bool,
        pub label: String,
        pub created: u64,
        #[serde(skip_serializing_if = "Option::is_none")]
        pub last_used: Option<u64>,
    }

    /// The answer to a finished ceremony.
    #[derive(Debug, Serialize)]
    pub struct Finished {
        /// The recovery codes, shown once, after a sign-up or a replacement.
        #[serde(skip_serializing_if = "Option::is_none")]
        pub recovery_codes: Option<Vec<String>>,
        pub next: Step,
    }
}

/// What a sealed token is for. Each purpose keys its MAC differently, so a
/// token of one purpose never opens as another.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Purpose {
    /// A ceremony in progress.
    Ceremony,
    /// The account grant a finished ceremony leaves in a cookie.
    Account,
    /// A browser sign-in the hosted service carries in the page instead of
    /// a stored flow.
    Flow,
    /// A device grant's approval, which the decision page posts back.
    Approval,
}

impl Purpose {
    const fn label(self) -> &'static [u8] {
        match self {
            Self::Ceremony => b"pasejo-server passkey ceremony v1",
            Self::Account => b"pasejo-server passkey account v1",
            Self::Flow => b"pasejo-server sign-in flow v1",
            Self::Approval => b"pasejo-server device approval v1",
        }
    }
}

fn mac(key: &[u8; 32], purpose: Purpose, payload: &[u8]) -> Hmac<Sha256> {
    // HMAC takes keys of any length.
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key)
        .unwrap_or_else(|_| unreachable!("HMAC accepts 32-byte keys"));
    mac.update(purpose.label());
    mac.update(&[0]);
    mac.update(payload);
    mac
}

/// Seals `value` for `purpose`: base64url JSON, a dot, and its HMAC.
#[must_use]
pub fn seal<T: Serialize>(key: &[u8; 32], purpose: Purpose, value: &T) -> String {
    let payload = serde_json::to_vec(value).unwrap_or_default();
    let tag = mac(key, purpose, &payload).finalize().into_bytes();
    format!("{}.{}", b64(&payload), b64(&tag))
}

/// Opens a token [`seal`] made for `purpose`.
///
/// # Errors
///
/// Fails with `unauthorized` for a token that is malformed, forged or
/// sealed for another purpose.
pub fn open<T: DeserializeOwned>(key: &[u8; 32], purpose: Purpose, token: &str) -> ApiResult<T> {
    let invalid = || refused("the sign-in token is invalid");
    let (payload, tag) = token.split_once('.').ok_or_else(invalid)?;
    let payload = unb64(payload).map_err(|_| invalid())?;
    let tag = unb64(tag).map_err(|_| invalid())?;
    mac(key, purpose, &payload)
        .verify_slice(&tag)
        .map_err(|_| invalid())?;
    serde_json::from_slice(&payload).map_err(|_| invalid())
}

/// What a ceremony registers or verifies.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CeremonyKind {
    /// Creates an account with its first passkey.
    SignUp,
    /// Signs an account in.
    SignIn,
    /// Adds a passkey to an account that holds an account grant.
    AddPasskey,
}

/// A ceremony in progress, sealed into the token the page hands back.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ceremony {
    pub kind: CeremonyKind,
    pub expires: Millis,
    /// The account a sign-up creates or a passkey is added to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<Id>,
    /// The display name of a sign-up.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// The browser sign-in the ceremony continues.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flow: Option<String>,
    /// The invitation token a sign-up redeems.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub invitation: Option<String>,
    /// The encoded `webauthn_rp` server state.
    pub state: String,
}

impl Ceremony {
    /// The encoded server state of a ceremony of `kind` that is live at
    /// `now`.
    ///
    /// # Errors
    ///
    /// Fails with `unauthorized` for another kind or an expired ceremony,
    /// and `bad_request` for a malformed state.
    pub fn state(&self, kind: CeremonyKind, now: Millis) -> ApiResult<Vec<u8>> {
        if self.kind != kind {
            return Err(refused("the sign-in token is for another step"));
        }
        if self.expires <= now {
            return Err(refused("the sign-in took too long"));
        }
        unb64(&self.state).map_err(|_| ApiError::bad_request("malformed ceremony"))
    }
}

/// What a finished ceremony lets the browser do next with the account.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountGrant {
    pub user: Id,
    pub expires: Millis,
    /// The browser sign-in to continue once the account holds a new
    /// passkey.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flow: Option<String>,
    /// Set after a recovery code signed the account in: only adding a
    /// passkey is allowed, and it continues the sign-in.
    #[serde(default)]
    pub recovering: bool,
    /// The base64url credential identifier of the passkey that signed
    /// the account in or was registered with it, which it may not remove;
    /// `None` after a recovery code.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential: Option<String>,
    /// Whether `credential` signed the sign-in the grant comes from, rather
    /// than only being registered in it. A grant sealed without the field
    /// proves no signature.
    #[serde(default)]
    pub signed: bool,
}

impl AccountGrant {
    /// What the grant proves. One that names no passkey although no recovery
    /// code opened it names one no account holds.
    #[must_use]
    pub fn authority(&self) -> Authority<'_> {
        if self.recovering {
            Authority::Recovery
        } else {
            Authority::Passkey {
                credential: self.credential.as_deref().unwrap_or_default(),
                signed: self.signed,
            }
        }
    }

    /// Checks that the grant is live at `now`.
    ///
    /// # Errors
    ///
    /// Fails with `unauthorized` once it expired.
    pub fn check(&self, now: Millis) -> ApiResult<()> {
        if self.expires <= now {
            Err(ApiError::new(
                ErrorCode::Unauthorized,
                "the account sign-in expired",
            ))
        } else {
            Ok(())
        }
    }
}

/// A trimmed display name or passkey label, when it is 1 to [`MAX_NAME`]
/// characters without control characters.
#[must_use]
pub fn clean_name(name: &str) -> Option<String> {
    let name = name.trim();
    (!name.is_empty() && name.chars().count() <= MAX_NAME && !name.chars().any(char::is_control))
        .then(|| name.to_owned())
}

/// Ten fresh recovery codes: 128 random bits each, written as eight groups
/// of four hex digits.
#[must_use]
pub fn recovery_codes() -> Vec<String> {
    (0..RECOVERY_CODES)
        .map(|_| {
            let bytes = random::<16>();
            let mut code = String::with_capacity(39);
            for (index, pair) in bytes.chunks(2).enumerate() {
                if index > 0 {
                    code.push('-');
                }
                for byte in pair {
                    let _ = write!(code, "{byte:02x}");
                }
            }
            code
        })
        .collect()
}

/// The stored form of a typed recovery code: the SHA-256 of its 16 bytes.
/// Spaces, dashes and case do not matter; a code without 32 hex digits
/// has none.
#[must_use]
pub fn recovery_code_hash(code: &str) -> Option<[u8; 32]> {
    let digits: Vec<u8> = code
        .chars()
        .filter(|character| !matches!(character, '-' | ' '))
        .map(|character| {
            character
                .to_digit(16)
                .and_then(|digit| u8::try_from(digit).ok())
        })
        .collect::<Option<_>>()?;
    if digits.len() != 32 {
        return None;
    }
    let bytes: Vec<u8> = digits
        .chunks(2)
        .map(|pair| (pair[0] << 4) | pair[1])
        .collect();
    Some(sha256(&bytes))
}

/// The actions of an account's chain.
pub mod action {
    pub const CREATE: &str = "account.create";
    pub const SIGN_IN: &str = "account.sign-in";
    pub const RECOVER: &str = "account.recover";
    pub const PASSKEY_ADD: &str = "account.passkey.add";
    pub const PASSKEY_REMOVE: &str = "account.passkey.remove";
    /// The account refuses classic passkeys from here on.
    pub const REFUSE_CLASSIC: &str = "account.passkey.refuse-classic";
    /// The account accepts classic passkeys again.
    pub const ACCEPT_CLASSIC: &str = "account.passkey.accept-classic";
    pub const RECOVERY_CODES: &str = "account.recovery-codes";
    /// A session started for the account, such as through a device grant.
    pub const SESSION: &str = "account.session";
    /// A session the account ended.
    pub const LOGOUT: &str = "account.logout";
    /// Other sessions the account ended from its list of sessions.
    pub const SESSION_END: &str = "account.session.end";
    /// A device grant the account approved.
    pub const DEVICE_APPROVE: &str = "account.device.approve";
    /// A device grant the account denied.
    pub const DEVICE_DENY: &str = "account.device.deny";
}

/// An event before the chain gives it its place.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountEventDraft {
    pub time: Millis,
    pub action: &'static str,
    /// The passkey the event concerns, base64url.
    pub credential: Option<String>,
}

/// One event of an account's hash chain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountEvent {
    pub seq: u64,
    pub time: Millis,
    pub action: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential: Option<String>,
    pub prev_hash: Hash,
    pub hash: Hash,
}

impl AccountEvent {
    /// The event that follows `previous`, or starts the chain.
    #[must_use]
    pub fn next(user: Id, previous: Option<&Self>, draft: &AccountEventDraft) -> Self {
        let mut event = Self {
            seq: previous.map_or(1, |previous| previous.seq + 1),
            time: draft.time,
            action: draft.action.to_owned(),
            credential: draft.credential.clone(),
            prev_hash: previous.map_or_else(Hash::default, |previous| previous.hash),
            hash: Hash::default(),
        };
        event.hash = event.compute_hash(user);
        event
    }

    /// The hash over the event's fields, its account and its predecessor's
    /// hash, each length-prefixed.
    #[must_use]
    pub fn compute_hash(&self, user: Id) -> Hash {
        let mut digest = Sha256::new();
        digest.update(b"pasejo-server account event v1");
        digest.update(user.as_bytes());
        digest.update(self.seq.to_be_bytes());
        digest.update(self.time.to_be_bytes());
        for field in [Some(self.action.as_str()), self.credential.as_deref()] {
            match field {
                Some(text) => {
                    digest.update([1]);
                    digest.update((text.len() as u64).to_be_bytes());
                    digest.update(text.as_bytes());
                }
                None => digest.update([0]),
            }
        }
        digest.update(self.prev_hash.0);
        Hash(digest.finalize().into())
    }
}

/// Whether `events` form `user`'s unbroken chain from its first event.
#[must_use]
pub fn verify_chain(user: Id, events: &[AccountEvent]) -> bool {
    let mut previous: Option<&AccountEvent> = None;
    for event in events {
        let expected_seq = previous.map_or(1, |previous| previous.seq + 1);
        let expected_prev = previous.map_or_else(Hash::default, |previous| previous.hash);
        if event.seq != expected_seq
            || event.prev_hash != expected_prev
            || event.hash != event.compute_hash(user)
        {
            return false;
        }
        previous = Some(event);
    }
    true
}

/// The COSE algorithm of the passkey whose stored static state is
/// `static_state`, or `None` when it does not decode.
#[must_use]
pub fn cose_algorithm(static_state: &[u8]) -> Option<i64> {
    use webauthn_rp::response::register::{CompressedPubKey, MlDsaParam};
    type Stored = StaticState<CompressedPubKey<[u8; 32], [u8; 32], [u8; 48], Vec<u8>>>;
    let state = Stored::decode(static_state).ok()?;
    Some(match state.credential_public_key {
        CompressedPubKey::Ed25519(_) => -8,
        CompressedPubKey::P256(_) => -7,
        CompressedPubKey::P384(_) => -35,
        CompressedPubKey::Rsa(_) => -257,
        CompressedPubKey::MlDsa(key) => match key.param() {
            MlDsaParam::MlDsa65 => -49,
            MlDsaParam::MlDsa87 => -50,
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: [u8; 32] = [9; 32];

    #[test]
    fn registration_policies_admit_as_named() {
        assert!(RegistrationPolicy::Anyone.admits(false));
        assert!(!RegistrationPolicy::Invited.admits(false));
        assert!(RegistrationPolicy::Invited.admits(true));
        assert!(!RegistrationPolicy::Nobody.admits(true));
        assert_eq!(RegistrationPolicy::default(), RegistrationPolicy::Nobody);
    }

    #[test]
    fn sealed_tokens_open_only_for_their_purpose_and_key() {
        let grant = AccountGrant {
            user: Id::random(),
            expires: 5,
            flow: Some("f".into()),
            recovering: true,
            credential: None,
            signed: false,
        };
        let token = seal(&KEY, Purpose::Account, &grant);
        assert_eq!(
            open::<AccountGrant>(&KEY, Purpose::Account, &token).unwrap(),
            grant
        );
        assert!(open::<AccountGrant>(&KEY, Purpose::Ceremony, &token).is_err());
        assert!(open::<AccountGrant>(&[8; 32], Purpose::Account, &token).is_err());
        let (payload, tag) = token.split_once('.').unwrap();
        let mut forged = unb64(payload).unwrap();
        forged[2] ^= 1;
        assert!(
            open::<AccountGrant>(&KEY, Purpose::Account, &format!("{}.{tag}", b64(&forged)))
                .is_err()
        );
        assert!(open::<AccountGrant>(&KEY, Purpose::Account, "garbage").is_err());
    }

    #[test]
    fn ceremonies_answer_their_state_only_for_their_kind_while_live() {
        let ceremony = Ceremony {
            kind: CeremonyKind::SignIn,
            expires: 100,
            user: None,
            name: None,
            flow: None,
            invitation: None,
            state: b64(b"state"),
        };
        assert_eq!(ceremony.state(CeremonyKind::SignIn, 99).unwrap(), b"state");
        assert!(ceremony.state(CeremonyKind::SignUp, 99).is_err());
        assert!(ceremony.state(CeremonyKind::SignIn, 100).is_err());
        let grant = AccountGrant {
            user: Id::random(),
            expires: 10,
            flow: None,
            recovering: false,
            credential: None,
            signed: false,
        };
        assert!(grant.check(9).is_ok());
        assert!(grant.check(10).is_err());
    }

    #[test]
    fn a_grant_sealed_without_the_field_proves_no_signature() {
        let token = seal(
            &KEY,
            Purpose::Account,
            &serde_json::json!({"user": Id::random(), "expires": 5, "credential": "cA"}),
        );
        let grant: AccountGrant = open(&KEY, Purpose::Account, &token).unwrap();
        assert_eq!(
            grant.authority(),
            Authority::Passkey {
                credential: "cA",
                signed: false
            }
        );
        let recovering = AccountGrant {
            recovering: true,
            credential: None,
            ..grant.clone()
        };
        assert_eq!(recovering.authority(), Authority::Recovery);
        let unnamed = AccountGrant {
            credential: None,
            ..grant
        };
        let mut keys = keys(true, &[(b"q", Some(-50))]);
        assert_eq!(
            keys.admit(unnamed.authority()),
            Err(AccountRefusal::StaleGrant)
        );
        keys.refuses_classic = false;
        assert_eq!(keys.admit(unnamed.authority()), Ok(()));
    }

    fn keys(refuses_classic: bool, held: &[(&[u8], Option<i64>)]) -> AccountKeys {
        AccountKeys {
            refuses_classic,
            held: held
                .iter()
                .map(|(id, algorithm)| HeldPasskey {
                    id: id.to_vec(),
                    algorithm: *algorithm,
                })
                .collect(),
        }
    }

    /// Every rule under every authority, with an account that holds one
    /// post-quantum passkey `q`, one classic passkey `c` and one whose key
    /// does not decode, `x`.
    #[test]
    fn account_changes_follow_the_grant_and_the_refusal() {
        use AccountRefusal::{ClassicGrant, NeedsPostQuantumSignIn, StaleGrant};
        let ids = [b64(b"q"), b64(b"c"), b64(b"x"), b64(b"gone")];
        let by = |index: usize, signed| Authority::Passkey {
            credential: &ids[index],
            signed,
        };
        let held: [(&[u8], Option<i64>); 3] = [(b"q", Some(-49)), (b"c", Some(-7)), (b"x", None)];
        let needs = Err(NeedsPostQuantumSignIn);
        // The authority, then what it may do with the flag off (change the
        // flag) and on (open a route, refuse, accept).
        let table = [
            (by(0, true), Ok(()), Ok(()), Ok(()), Ok(())),
            (by(0, false), needs, Ok(()), needs, needs),
            (
                by(1, true),
                needs,
                Err(ClassicGrant),
                Err(ClassicGrant),
                Err(ClassicGrant),
            ),
            (
                by(1, false),
                needs,
                Err(ClassicGrant),
                Err(ClassicGrant),
                Err(ClassicGrant),
            ),
            (
                by(2, true),
                needs,
                Err(ClassicGrant),
                Err(ClassicGrant),
                Err(ClassicGrant),
            ),
            (
                by(3, true),
                Err(StaleGrant),
                Err(StaleGrant),
                Err(StaleGrant),
                Err(StaleGrant),
            ),
            (Authority::Recovery, needs, Ok(()), needs, Ok(())),
        ];
        for (by, off, open, refuse, accept) in table {
            let accepting = keys(false, &held);
            assert_eq!(accepting.admit(by), Ok(()), "{by:?}");
            assert_eq!(accepting.may_replace_codes(by), Ok(()), "{by:?}");
            assert_eq!(accepting.may_add(by, Some(-7)), Ok(()), "{by:?}");
            assert_eq!(accepting.may_add(by, None), Ok(()), "{by:?}");
            assert_eq!(accepting.may_remove(by, b"q"), Ok(()), "{by:?}");
            assert_eq!(accepting.may_set_refusal(by, true), off, "{by:?}");
            let refusing = keys(true, &held);
            assert_eq!(refusing.admit(by), open, "{by:?}");
            assert_eq!(refusing.may_replace_codes(by), open, "{by:?}");
            assert_eq!(refusing.may_add(by, Some(-50)), open, "{by:?}");
            assert_eq!(refusing.may_remove(by, b"c"), open, "{by:?}");
            assert_eq!(refusing.may_set_refusal(by, true), refuse, "{by:?}");
            assert_eq!(refusing.may_set_refusal(by, false), accept, "{by:?}");
            for classic in [Some(-7), Some(-8), Some(-257), None] {
                assert_eq!(
                    refusing.may_add(by, classic),
                    open.and(Err(AccountRefusal::ClassicKey)),
                    "{by:?}"
                );
            }
        }
    }

    #[test]
    fn a_removal_leaves_a_passkey_the_account_accepts() {
        let q = b64(b"q");
        let by = Authority::Passkey {
            credential: &q,
            signed: true,
        };
        for refuses in [false, true] {
            let one = keys(refuses, &[(b"q", Some(-50))]);
            assert_eq!(one.may_remove(by, b"q"), Err(AccountRefusal::LastPasskey));
            assert_eq!(
                one.may_remove(by, b"z"),
                Err(AccountRefusal::UnknownPasskey)
            );
            let two = keys(refuses, &[(b"q", Some(-50)), (b"r", Some(-49))]);
            assert_eq!(two.may_remove(by, b"q"), Ok(()));
        }
        let mut mixed = keys(true, &[(b"q", Some(-50)), (b"c", Some(-7)), (b"x", None)]);
        assert_eq!(
            mixed.may_remove(by, b"q"),
            Err(AccountRefusal::LastPostQuantum)
        );
        mixed.refuses_classic = false;
        assert_eq!(mixed.may_remove(by, b"q"), Ok(()));
    }

    #[test]
    fn only_an_account_that_refuses_classic_passkeys_turns_one_away() {
        for algorithm in [Some(-7), Some(-8), Some(-257), None] {
            assert!(keys(false, &[]).admit_sign_in(algorithm).is_ok());
            assert_eq!(
                keys(true, &[]).admit_sign_in(algorithm).unwrap_err().code,
                ErrorCode::ClassicPasskey
            );
        }
        assert!(keys(true, &[]).admit_sign_in(Some(-50)).is_ok());
    }

    #[test]
    fn account_refusals_answer_the_code_a_client_can_act_on() {
        for (refusal, code) in [
            (AccountRefusal::Registered, ErrorCode::Conflict),
            (AccountRefusal::LastPasskey, ErrorCode::Conflict),
            (AccountRefusal::LastPostQuantum, ErrorCode::Conflict),
            (AccountRefusal::UnknownPasskey, ErrorCode::NotFound),
            (AccountRefusal::ClassicKey, ErrorCode::ClassicPasskey),
            (AccountRefusal::ClassicGrant, ErrorCode::ClassicPasskey),
            (AccountRefusal::StaleGrant, ErrorCode::Unauthorized),
            (AccountRefusal::NeedsPostQuantumSignIn, ErrorCode::Forbidden),
        ] {
            assert_eq!(ApiError::from(refusal).code, code, "{refusal:?}");
        }
    }

    #[test]
    fn names_are_trimmed_and_bounded() {
        assert_eq!(clean_name("  Alice "), Some("Alice".into()));
        assert_eq!(clean_name(" "), None);
        assert_eq!(clean_name("a\u{7}b"), None);
        assert_eq!(
            clean_name(&"x".repeat(MAX_NAME)),
            Some("x".repeat(MAX_NAME))
        );
        assert_eq!(clean_name(&"x".repeat(MAX_NAME + 1)), None);
    }

    #[test]
    fn recovery_codes_hash_however_they_are_typed() {
        let codes = recovery_codes();
        assert_eq!(codes.len(), RECOVERY_CODES);
        let first = &codes[0];
        assert_eq!(first.len(), 39);
        assert_eq!(first.split('-').count(), 8);
        let hash = recovery_code_hash(first).unwrap();
        assert_eq!(
            recovery_code_hash(&first.to_uppercase().replace('-', " ")),
            Some(hash)
        );
        assert_ne!(recovery_code_hash(&codes[1]), Some(hash));
        assert_eq!(recovery_code_hash("abcd"), None);
        assert_eq!(recovery_code_hash(&"g".repeat(32)), None);
    }

    #[test]
    fn account_chains_link_and_verify() {
        let user = Id::random();
        let first = AccountEvent::next(
            user,
            None,
            &AccountEventDraft {
                time: 1,
                action: action::CREATE,
                credential: Some("c1".into()),
            },
        );
        let second = AccountEvent::next(
            user,
            Some(&first),
            &AccountEventDraft {
                time: 2,
                action: action::RECOVER,
                credential: None,
            },
        );
        assert_eq!((first.seq, second.seq), (1, 2));
        assert_eq!(second.prev_hash, first.hash);
        assert!(verify_chain(user, &[first.clone(), second.clone()]));
        assert!(!verify_chain(
            Id::random(),
            &[first.clone(), second.clone()]
        ));
        assert!(!verify_chain(user, &[second.clone()]));
        let mut altered = second;
        altered.action = action::SIGN_IN.into();
        assert!(!verify_chain(user, &[first, altered]));
    }
}
