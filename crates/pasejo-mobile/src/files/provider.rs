// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! The passkey calls of the platform's credential provider (Android's
//! Credential Manager) over the open store files: which passkeys a relying
//! party may be offered, an assertion with one of them, a new passkey from
//! creation options, and the stores that take new passkeys.
//!
//! The provider answers two kinds of callers. A browser the app trusts
//! builds the client data itself and hands the provider its hash, together
//! with the page's web origin, which [`pasejo_match::passkey`] checks
//! against the relying party as the browser host does. An app hands over
//! the request alone; the core builds the client data with the app's
//! `android:apk-key-hash:` origin, and the provider app checks the relying
//! party's Digital Asset Links before it asks, as Credential Manager's
//! guidance leaves to the provider.
//!
//! The private key never leaves the core. A query answers metadata only,
//! and an assertion signs only with a passkey the same query offers. A new
//! passkey's registration is released only once the store file holding it
//! is written, so a relying party never registers a credential the store
//! lost.

use pasejo_match::passkey::{Caller, find_passkeys_for, origin_host, rp_id_permitted, select_for};
use pasejo_protocol::passkey::{AppOrigin, prf};
use serde_json::Value;

use super::{FileStores, OpenFile, SaveOutcome, file};
use crate::authenticator::{self, ClientData, Creation};
use crate::device::StoreView;
use crate::error::{MobileError, PasskeyRefusal};

/// A passkey a relying party may be offered, without its key or user
/// handle.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PasskeyOffer {
    /// The store file holding it.
    pub store: String,
    pub name: String,
    pub rp_id: String,
    pub user_name: String,
    pub user_display_name: String,
    /// The credential identifier, base64url.
    pub credential_id: String,
    /// The login's `pasejo-confirm` policy asks the app to confirm with
    /// the person before it signs.
    pub confirm: bool,
}

/// Who asks the provider for a passkey.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum PasskeyCaller {
    /// A browser on the app's list of browsers, which built the client
    /// data itself. `origin` is the page's web origin as Credential Manager
    /// reports it for that browser (`CallingAppInfo.getOrigin`), and
    /// `client_data_hash` the SHA-256 of the client data it built.
    Browser {
        origin: String,
        client_data_hash: Vec<u8>,
    },
    /// An app, by its origin `android:apk-key-hash:<hash>`. The provider
    /// app has checked the relying party's Digital Asset Links for it.
    App { origin: String },
}

/// A caller checked against the relying party it asks for.
enum Checked {
    Browser { origin: String, hash: [u8; 32] },
    App(AppOrigin),
}

impl Checked {
    fn new(caller: PasskeyCaller, rp_id: &str) -> Result<Self, MobileError> {
        match caller {
            PasskeyCaller::Browser {
                origin,
                client_data_hash,
            } => {
                let hash: [u8; 32] = client_data_hash
                    .try_into()
                    .map_err(|_| MobileError::verification("a client data hash has 32 bytes"))?;
                if !rp_id_permitted(rp_id, &origin) {
                    return Err(PasskeyRefusal::OriginMismatch.into());
                }
                Ok(Self::Browser { origin, hash })
            }
            PasskeyCaller::App { origin } => Ok(Self::App(authenticator::app_origin(&origin)?)),
        }
    }

    fn matcher(&self) -> Caller<'_> {
        match self {
            Self::Browser { origin, .. } => Caller::Web(origin),
            Self::App(_) => Caller::App,
        }
    }
}

/// The caller an origin names: an app origin, or else a web origin.
fn caller_of(origin: &str) -> Caller<'_> {
    if AppOrigin::parse(origin).is_some() {
        Caller::App
    } else {
        Caller::Web(origin)
    }
}

/// The relying party a request names; a browser's request may leave it
/// out, and then it is the page's host, as WebAuthn defaults it.
fn request_rp_id(options: &Value, caller: &PasskeyCaller) -> Option<String> {
    let options = options.get("publicKey").unwrap_or(options);
    options
        .get("rpId")
        .and_then(Value::as_str)
        .map(ToOwned::to_owned)
        .or_else(|| match caller {
            PasskeyCaller::Browser { origin, .. } => origin_host(origin),
            PasskeyCaller::App { .. } => None,
        })
}

fn parse(json: &str) -> Result<Value, MobileError> {
    serde_json::from_str(json)
        .map_err(|_| MobileError::verification("the passkey request does not parse"))
}

/// Whether `opened` takes a new passkey: writable by this device and
/// accepting passkeys.
fn takes_passkeys(opened: &OpenFile) -> bool {
    super::unwritable(&opened.store, &opened.device).is_none() && opened.store.accepts_passkeys()
}

/// A registration waiting for the save of its passkey to be written.
pub(super) struct Created {
    credential_id: String,
    registration: String,
}

impl FileStores {
    /// Whether any open store holds a passkey of `creation`'s relying
    /// party that the relying party lists as already registered.
    fn excluded(&self, creation: &Creation) -> bool {
        self.lock_files().values().any(|opened| {
            opened.store.passkeys.values().any(|passkey| {
                passkey.rp_id == creation.rp_id && creation.exclude.contains(&passkey.credential_id)
            })
        })
    }
}

#[uniffi::export]
#[allow(clippy::needless_pass_by_value, clippy::significant_drop_tightening)]
impl FileStores {
    /// The open stores a new passkey may go to: writable by this device
    /// and accepting passkeys, which a store more than one recipient reads
    /// does only when its setting allows them. Empty while the
    /// organization's policy forbids file stores.
    #[must_use]
    pub fn passkey_stores(&self) -> Vec<StoreView> {
        if self.require_allowed().is_err() {
            return Vec::new();
        }
        self.lock_files()
            .iter()
            .filter(|(_, opened)| takes_passkeys(opened))
            .map(|(id, opened)| opened.view(id))
            .collect()
    }

    /// The passkeys of `rp_id` over the open stores that the caller at
    /// `origin` may be offered, by store and name, without key material.
    ///
    /// `origin` is a browser page's web origin, which must be allowed to
    /// use `rp_id`, or an app's `android:apk-key-hash:` origin. A
    /// non-empty `allow_credentials` keeps the passkeys whose credential
    /// identifier it lists. A login's `pasejo-fill: never` hides its
    /// passkey, and `exact-host` offers it only to a page on the relying
    /// party's own host, never to an app.
    ///
    /// # Errors
    ///
    /// `Locked` while no store is open, so the provider offers to unlock;
    /// `Policy` while the organization's policy forbids file stores.
    pub fn query_passkeys(
        &self,
        rp_id: String,
        origin: String,
        allow_credentials: Vec<String>,
    ) -> Result<Vec<PasskeyOffer>, MobileError> {
        self.require_allowed()?;
        let files = self.lock_files();
        if files.is_empty() {
            return Err(MobileError::Locked);
        }
        let caller = caller_of(&origin);
        Ok(files
            .iter()
            .flat_map(|(id, opened)| {
                find_passkeys_for(
                    &opened.store.passkeys,
                    &opened.store.secrets,
                    id,
                    &rp_id,
                    caller,
                    &allow_credentials,
                )
                .into_iter()
                .map(|found| PasskeyOffer {
                    user_display_name: opened
                        .store
                        .passkeys
                        .get(&found.name)
                        .map_or_default(|passkey| passkey.user_display_name.clone()),
                    store: found.store,
                    name: found.name,
                    rp_id: found.rp_id,
                    user_name: found.user_name,
                    credential_id: found.credential_id,
                    confirm: found.confirm,
                })
            })
            .collect())
    }

    /// Signs in with passkey `name` of store `store` for the request
    /// options `request` (the JSON of `PublicKeyCredentialRequestOptions`),
    /// answering `PublicKeyCredential.toJSON()` of the assertion.
    ///
    /// A browser's answer signs its client data hash and carries an empty
    /// `clientDataJSON`, which the browser fills with its own; an app's
    /// answer carries the client data the core built with the app's origin
    /// and the request's challenge. `user_verified` says whether the app
    /// verified the person for this assertion, which sets the UV flag.
    ///
    /// A request with the `prf` extension is answered with the results of
    /// the passkey's pseudo-random function, for which the person has to be
    /// verified whatever the request's `userVerification` says. A passkey
    /// without a PRF secret answers none.
    ///
    /// # Errors
    ///
    /// `Passkey` with `OriginMismatch` for a browser origin that may not use
    /// the relying party, `AppOrigin` for an app origin the core does not
    /// know, and `NotOffered` for a passkey [`Self::query_passkeys`] would
    /// not offer this request; `VerificationRequired` for a request whose
    /// `userVerification` is `required`, or that evaluates the passkey's
    /// pseudo-random function, without `user_verified`; `PrfNotSupported`
    /// and `PrfSyntax` for a `prf` input WebAuthn refuses;
    /// `Verification` for a request that does not parse or a hash that is
    /// not 32 bytes.
    pub fn assert_passkey(
        &self,
        store: String,
        name: String,
        request: String,
        caller: PasskeyCaller,
        user_verified: bool,
    ) -> Result<String, MobileError> {
        self.require_allowed()?;
        let mut options = parse(&request)?;
        let rp_id = request_rp_id(&options, &caller).ok_or_else(|| {
            MobileError::verification("the passkey request names no relying party")
        })?;
        if let Some(object) = options.as_object_mut() {
            let target = if object.contains_key("publicKey") {
                object.get_mut("publicKey").and_then(Value::as_object_mut)
            } else {
                Some(object)
            };
            if let Some(target) = target {
                target
                    .entry("rpId")
                    .or_insert_with(|| Value::String(rp_id.clone()));
            }
        }
        let request = authenticator::request(&options)?;
        if request.verification_required && !user_verified {
            return Err(PasskeyRefusal::VerificationRequired.into());
        }
        let checked = Checked::new(caller, &rp_id)?;
        let passkey = {
            let mut files = self.lock_files();
            let opened = file(&mut files, &store)?;
            select_for(
                &opened.store.passkeys,
                &opened.store.secrets,
                &rp_id,
                checked.matcher(),
                &name,
            )
            .filter(|passkey| {
                request.allow.is_empty() || request.allow.contains(&passkey.credential_id)
            })
            .cloned()
            .ok_or(PasskeyRefusal::NotOffered)?
        };
        let values = match &request.prf {
            Some(input) => prf::choose(
                input,
                prf::Ceremony::Get,
                &request.allow,
                &passkey.credential_id,
            )
            .map_err(PasskeyRefusal::from)?
            .filter(|_| passkey.prf.is_some()),
            None => None,
        };
        if values.is_some() && !user_verified {
            return Err(PasskeyRefusal::VerificationRequired.into());
        }
        let outputs = values.and_then(|values| passkey.evaluate_prf(values, user_verified));
        let extensions =
            authenticator::assertion_extensions(request.prf.is_some(), outputs.as_ref());
        let data;
        let client_data = match &checked {
            Checked::Browser { hash, .. } => ClientData::Hash(hash),
            Checked::App(origin) => {
                data = authenticator::client_data("webauthn.get", &request.challenge, *origin);
                ClientData::Json(&data)
            }
        };
        let answer = authenticator::assertion(&passkey, client_data, user_verified, &extensions)?;
        Ok(answer.to_string())
    }

    /// Creates a passkey for the creation options `options` (the JSON of
    /// `PublicKeyCredentialCreationOptions`) as `name` in store `store`, and
    /// saves the store as [`Self::save`] does with `current` and
    /// `identity`.
    ///
    /// The app writes the save's bytes, reports them with
    /// [`Self::committed`], then answers the caller with
    /// [`Self::passkey_registration`]. A save other than
    /// [`SaveOutcome::Write`] takes the passkey back out and creates
    /// nothing. `user_verified` says whether the app verified the person,
    /// which sets the UV flag. Options with the `prf` extension give the
    /// passkey a PRF secret, and its registration says the extension is
    /// enabled.
    ///
    /// # Errors
    ///
    /// `Passkey` with `OriginMismatch` or `AppOrigin` for a caller as in
    /// [`Self::assert_passkey`], `Algorithm` for options offering no
    /// algorithm the core creates, `VerificationRequired` for options
    /// requiring user verification without `user_verified`,
    /// `PrfNotSupported` for a `prf` input naming credentials, `Excluded`
    /// when an open store holds a
    /// credential the options exclude, and `StoreRefuses` for a store that
    /// takes no passkeys; `File` for a name that is empty or taken and a
    /// store this device cannot write. Nothing stays in the store on
    /// failure.
    #[allow(clippy::too_many_arguments)]
    pub fn create_passkey(
        &self,
        store: String,
        name: String,
        options: String,
        caller: PasskeyCaller,
        user_verified: bool,
        current: Vec<u8>,
        identity: Option<std::sync::Arc<crate::keys::DecryptionIdentity>>,
    ) -> Result<SaveOutcome, MobileError> {
        self.require_allowed()?;
        let creation = authenticator::creation(&parse(&options)?)?;
        if creation.verification_required && !user_verified {
            return Err(PasskeyRefusal::VerificationRequired.into());
        }
        if let Some(input) = &creation.prf {
            prf::choose(input, prf::Ceremony::Create, &[], "").map_err(PasskeyRefusal::from)?;
        }
        let checked = Checked::new(caller, &creation.rp_id)?;
        if self.excluded(&creation) {
            return Err(PasskeyRefusal::Excluded.into());
        }
        let now = crate::otp::now_seconds().saturating_mul(1000);
        let mut passkey = authenticator::generate(&creation, now)?;
        if creation.prf.is_some() {
            passkey = passkey.with_new_prf();
        }
        let registration = match &checked {
            Checked::Browser { hash, .. } => {
                authenticator::registration(&passkey, ClientData::Hash(hash), user_verified)?
            }
            Checked::App(origin) => {
                let data =
                    authenticator::client_data("webauthn.create", &creation.challenge, *origin);
                authenticator::registration(&passkey, ClientData::Json(&data), user_verified)?
            }
        };
        let credential_id = passkey.credential_id.clone();
        let edited = self.add_passkey(&store, &name, passkey)?;
        match self.save(store.clone(), current, identity) {
            Ok(save @ SaveOutcome::Write { .. }) => {
                self.lock_created().insert(
                    (store, name),
                    Created {
                        credential_id,
                        registration: registration.to_string(),
                    },
                );
                Ok(save)
            }
            other => {
                self.discard_passkey(&store, &name, edited);
                other
            }
        }
    }

    /// The registration of the passkey [`Self::create_passkey`] created as
    /// `name` in store `store`, as `PublicKeyCredential.toJSON()` writes it,
    /// once the store file holding it is written. Each registration is
    /// answered once.
    ///
    /// # Errors
    ///
    /// `NotFound` when no passkey of that name waits for its registration;
    /// `Passkey` with `NotSaved` while the file last read or written does not
    /// hold it, because the save was not reported with
    /// [`Self::committed`] yet or the file was replaced since.
    pub fn passkey_registration(&self, store: String, name: String) -> Result<String, MobileError> {
        let key = (store, name);
        let credential_id = self
            .lock_created()
            .get(&key)
            .map(|created| created.credential_id.clone())
            .ok_or(MobileError::NotFound)?;
        if self.saved_passkey(&key.0, &key.1)?.as_deref() != Some(credential_id.as_str()) {
            return Err(PasskeyRefusal::NotSaved.into());
        }
        self.lock_created()
            .remove(&key)
            .map(|created| created.registration)
            .ok_or(MobileError::NotFound)
    }
}

#[cfg(test)]
mod tests;
