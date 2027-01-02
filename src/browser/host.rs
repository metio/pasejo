// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

use std::io::{IsTerminal, Read, Write};
use std::path::Path;
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use pasejo_protocol::encoding::b64;
use pasejo_protocol::passkey::{Passkey, prf};
use zeroize::Zeroizing;

use crate::browser::matcher::reveal;
use crate::browser::protocol::{
    ErrorKind, ErrorResponse, FEATURES, ListStoresResponse, PROTOCOL_VERSION, PasskeyAssertion,
    PasskeyCreateRequest, PasskeyCreateResponse, PasskeyGetRequest, PasskeyGetResponse,
    PasskeyQueryResponse, PasskeyRegistration, PolicyRefusal, PrfAssertion, PrfRegistration,
    QueryResponse, Request, RequestEnvelope, ResponseEnvelope, ResponsePayload, RevealResponse,
    StoreEntry, USER_VERIFICATION,
};
use crate::browser::release_log::{Release, ReleaseLog};
use crate::browser::verification::{self, Platform, Refusal, Requirement, UserVerifier};
use crate::cli::i18n;
use crate::commands::store_op::try_acquire_store_lock;
use crate::hooks::executor::HookExecutor;
use crate::integrity::{self, PinFile};
use crate::models::cli::HostArgs;
use crate::models::configuration::{
    Configuration, StoreRegistration, decrypt_store_bytes, encrypt_store,
};
use crate::models::password_store::PasswordStore;
use crate::remote::errors::Localize;
use crate::remote::funnel::{self, Fetch};
use crate::secrets;

// Chrome's documented native-messaging maximum is 1 MiB per direction.
// Rejecting larger length prefixes prevents a malformed peer from driving
// the host into multi-gigabyte allocations.
pub const MAX_MESSAGE_LEN: usize = 1024 * 1024;

// Bounded worker pool. The workload is I/O-bound (file I/O, hook
// subprocesses, age plugin stdio, sometimes a YubiKey touch), not CPU-bound,
// so the pool size doesn't track `available_parallelism()`. 16 covers
// the realistic upper bound of concurrent stores a real user has
// configured (typical: 1–10, aggressive deployments: ~20) with
// headroom. Adding more workers wouldn't help — they'd all be waiting
// on the same single physical YubiKey.
const HOST_WORKER_THREADS: usize = 16;

// Bounded request queue. Without it, a misbehaving caller pipelining
// thousands of requests could swap "thousands of OS threads" for
// "thousands of queued request payloads" — each up to MAX_MESSAGE_LEN
// (1 MiB), so an unbounded queue would cap at gigabytes of pending
// bytes. With a depth of 32 (≈2× the pool) the stdin read loop
// back-pressures cleanly when the queue is full: `send` blocks until
// a worker drains a slot, and the caller has to slow down rather
// than the host having to drop work.
const HOST_WORKER_QUEUE_DEPTH: usize = 32;

// `secret edit` holds the store lock for a whole editor session. A query
// that cannot get the lock within this window answers `store_unreachable`
// instead of pinning a worker until the editor closes and running into the
// extension's own request timeout.
const STORE_LOCK_WAIT: Duration = Duration::from_secs(5);

/// Borrowed by every request handler. Owns its keys (rather than
/// borrowing from `HostArgs`) so the same value can ride an `Arc` into
/// detached worker threads without lifetime gymnastics.
#[derive(Debug, Default)]
pub struct HostContext {
    pub uri_keys: Vec<String>,
    pub username_keys: Vec<String>,
    /// The extension the browser started this host for, as far as the
    /// browser's arguments name it.
    pub caller: Option<String>,
    /// The callers `--allowed-caller` admits. Empty admits every caller.
    pub allowed_callers: Vec<String>,
    /// Every released credential is recorded here before it is sent.
    /// `None` only in tests that do not exercise the log.
    pub release_log: Option<ReleaseLog>,
    /// Verifies the person before a passkey operation that asks for it.
    /// `None` has no verifier, as in tests that do not exercise one.
    pub verifier: Option<Arc<dyn UserVerifier>>,
}

impl HostContext {
    pub fn from_args(args: &HostArgs, release_log: ReleaseLog) -> Self {
        Self {
            uri_keys: args.uri_keys.clone(),
            username_keys: args.username_keys.clone(),
            caller: caller_from_browser_args(&args.browser_args),
            allowed_callers: args.allowed_callers.clone(),
            release_log: Some(release_log),
            verifier: Some(Arc::new(Platform)),
        }
    }

    /// The reply every request gets when allowed callers are configured and
    /// the browser named a different extension, or none at all. The
    /// comparison is exact because the browser passes the identity in the
    /// same form the native-messaging manifest lists it.
    pub fn caller_refusal(&self) -> Option<ErrorResponse> {
        if self.allowed_callers.is_empty() {
            return None;
        }
        let hint = match self.caller.as_deref() {
            Some(caller) if self.allowed_callers.iter().any(|allowed| allowed == caller) => {
                return None;
            }
            Some(caller) => i18n::error_browser_caller_not_allowed(caller),
            None => i18n::error_browser_caller_unnamed(),
        };
        Some(ErrorResponse {
            error: ErrorKind::CallerNotAllowed,
            store: None,
            hint: Some(hint),
            policy: None,
        })
    }
}

/// Chromium-family browsers pass the calling extension's origin
/// (`chrome-extension://<id>/`) as the first argument, followed on Windows by
/// `--parent-window=<handle>`; Firefox passes the manifest path followed by
/// the add-on id on every OS. Anything else leaves the caller unknown.
fn caller_from_browser_args(args: &[String]) -> Option<String> {
    match args {
        [origin, ..] if origin.starts_with("chrome-extension://") => Some(origin.clone()),
        [manifest, add_on_id, ..]
            if Path::new(manifest)
                .extension()
                .is_some_and(|extension| extension.eq_ignore_ascii_case("json")) =>
        {
            Some(add_on_id.clone())
        }
        _ => None,
    }
}

pub fn handle_request(
    request: &Request,
    configuration: &Configuration,
    context: &HostContext,
    offline: bool,
) -> ResponsePayload {
    match request {
        Request::Query { origin, store } => handle_query(
            configuration,
            context,
            store.as_deref(),
            origin.as_str(),
            offline,
        ),
        Request::Reveal {
            store,
            name,
            origin,
        } => handle_reveal(
            configuration,
            context,
            store,
            name,
            origin.as_str(),
            offline,
        ),
        Request::ListStores => {
            ResponsePayload::ListStores(list_stores_response(configuration, context))
        }
        Request::PasskeyQuery {
            origin,
            rp_id,
            store,
            allow_credentials,
        } => handle_passkey_query(
            configuration,
            store.as_deref(),
            origin,
            rp_id,
            allow_credentials,
            offline,
        ),
        Request::PasskeyGet(request) => {
            handle_passkey_get(configuration, context, request, offline)
        }
        Request::PasskeyCreate(request) => {
            handle_passkey_create(configuration, context, request, offline)
        }
    }
}

/// The reply to a passkey operation whose verification the person did not
/// pass or the host could not run. The extension words it by kind.
fn verification_refusal(refused: Refusal, store: Option<&str>) -> ResponsePayload {
    let error = match refused {
        Refusal::Unavailable => ErrorKind::UserVerificationUnavailable,
        Refusal::Cancelled => ErrorKind::UserVerificationCancelled,
        Refusal::Failed => ErrorKind::UserVerificationFailed,
    };
    refusal(error, store, None)
}

fn refusal(error: ErrorKind, store: Option<&str>, hint: Option<String>) -> ResponsePayload {
    ResponsePayload::Error(ErrorResponse {
        error,
        store: store.map(str::to_owned),
        hint,
        policy: None,
    })
}

/// The reply to a `prf` input WebAuthn has the client refuse.
fn prf_refusal(error: prf::InputError) -> ResponsePayload {
    let kind = match error {
        prf::InputError::NotSupported => ErrorKind::PrfNotSupported,
        prf::InputError::Syntax => ErrorKind::PrfSyntaxError,
    };
    refusal(kind, None, None)
}

/// Lists metadata only, from the lookup object of a remote store. The
/// origin check runs before the store is opened, so a foreign origin
/// learns nothing about it.
fn handle_passkey_query(
    configuration: &Configuration,
    requested_store: Option<&str>,
    origin: &str,
    rp_id: &str,
    allow_credentials: &[String],
    offline: bool,
) -> ResponsePayload {
    if !pasejo_match::passkey::rp_id_permitted(rp_id, origin) {
        return refusal(ErrorKind::OriginMismatch, requested_store, None);
    }
    let registration = match resolve_store(configuration, requested_store) {
        Ok(reg) => reg,
        Err(err) => return ResponsePayload::Error(err),
    };
    let store = match open_store_for_read(configuration, registration, offline, &Fetch::Lookup) {
        Ok(store) => store,
        Err((kind, err)) => return error_response(kind, configuration, registration, &err),
    };
    ResponsePayload::PasskeyQuery(PasskeyQueryResponse::search(
        &store,
        &registration.name,
        rp_id,
        origin,
        allow_credentials,
    ))
}

/// Opens the store again and re-runs the passkey query for the request's
/// relying party and origin, as `reveal` does, so the host signs only with
/// a passkey the query would offer on that page. The private key never
/// leaves the host: the reply carries the signature. UV is set only when the
/// operating system verified the person for this assertion, which happens
/// after the passkey is chosen so the dialog names the relying party it
/// signs for; a dismissed or failed dialog signs nothing. A request that
/// evaluates the passkey's pseudo-random function requires that
/// verification whatever the relying party's `userVerification` says, as
/// WebAuthn prescribes. Each assertion is recorded in the release log before
/// the reply is sent.
fn handle_passkey_get(
    configuration: &Configuration,
    context: &HostContext,
    request: &PasskeyGetRequest,
    offline: bool,
) -> ResponsePayload {
    if !pasejo_match::passkey::rp_id_permitted(&request.rp_id, &request.origin) {
        return refusal(ErrorKind::OriginMismatch, Some(&request.store), None);
    }
    let registration = match resolve_store(configuration, Some(&request.store)) {
        Ok(reg) => reg,
        Err(err) => return ResponsePayload::Error(err),
    };
    let fetch = Fetch::LookupWithPasskey(request.name.clone());
    let store = match open_store_for_read(configuration, registration, offline, &fetch) {
        Ok(store) => store,
        Err((kind, err)) => return error_response(kind, configuration, registration, &err),
    };
    let Some(passkey) = pasejo_match::passkey::select(
        &store.passkeys,
        &store.secrets,
        &request.rp_id,
        &request.origin,
        &request.name,
    )
    .filter(|passkey| {
        request.allow_credentials.is_empty()
            || request.allow_credentials.contains(&passkey.credential_id)
    }) else {
        return refusal(ErrorKind::NotMatched, Some(&registration.name), None);
    };
    let values = match prf_values(request, passkey) {
        Ok(values) => values,
        Err(err) => return prf_refusal(err),
    };
    let requirement = if values.is_some() {
        Requirement::Required
    } else {
        request.user_verification
    };
    let user_verified = match verification::verify(requirement, context.verifier.as_deref(), || {
        i18n::prompt_passkey_verify_sign_in(&request.rp_id, &request.name)
    }) {
        Ok(verified) => verified,
        Err(refused) => return verification_refusal(refused, Some(&registration.name)),
    };
    let assertion = match passkey.assert(&request.client_data_hash.0, user_verified) {
        Ok(assertion) => assertion,
        Err(err) => {
            return refusal(
                ErrorKind::StoreUnreachable,
                Some(&registration.name),
                Some(crate::commands::passkeys::invalid(&request.name, &err)),
            );
        }
    };
    let results = values.and_then(|values| passkey.evaluate_prf(values, user_verified));
    if let Some(log) = &context.release_log {
        let release = Release::passkey_now(
            &request.rp_id,
            &request.origin,
            &registration.name,
            &request.name,
            context.caller.as_deref(),
            results.is_some(),
        );
        if let Err(err) = log.append(&release) {
            eprintln!("pasejo browser host: {err:#}");
            return refusal(
                ErrorKind::ReleaseLogFailed,
                Some(&registration.name),
                Some(i18n::error_browser_release_log_failed()),
            );
        }
    }
    ResponsePayload::PasskeyGet(PasskeyGetResponse {
        assertion: PasskeyAssertion {
            name: request.name.clone(),
            store: registration.name.clone(),
            credential_id: passkey.credential_id.clone(),
            authenticator_data: b64(&assertion.authenticator_data),
            signature: b64(&assertion.signature),
            user_handle: passkey.user_handle.clone(),
            prf: request.prf.as_ref().map(|_| PrfAssertion { results }),
        },
    })
}

/// The inputs `request` evaluates with `passkey`: none without a `prf`
/// input or for a passkey without a PRF secret, which answers no results and
/// never gets a secret afterwards. The input is checked either way.
fn prf_values<'a>(
    request: &'a PasskeyGetRequest,
    passkey: &Passkey,
) -> Result<Option<&'a prf::Values>, prf::InputError> {
    let Some(input) = &request.prf else {
        return Ok(None);
    };
    let values = prf::choose(
        input,
        prf::Ceremony::Get,
        &request.allow_credentials,
        &passkey.credential_id,
    )?;
    Ok(values.filter(|_| passkey.prf.is_some()))
}

/// Creates a passkey of the first algorithm the relying party offers that
/// pasejo creates ([`pasejo_protocol::passkey::select`]) and writes it to the
/// store before answering its registration, so the relying party never holds a
/// credential the store lacks. A store that refuses passkeys, a name already
/// taken and a credential `excludeCredentials` lists write nothing. The person
/// is verified, when the request asks for it, before the store is opened, so
/// no store lock is held while the dialog waits. A request with a `prf`
/// input gives the passkey a PRF secret; creating one evaluates nothing, so
/// it asks for no verification of its own.
fn handle_passkey_create(
    configuration: &Configuration,
    context: &HostContext,
    request: &PasskeyCreateRequest,
    offline: bool,
) -> ResponsePayload {
    let store_name = Some(request.store.as_str());
    if !pasejo_match::passkey::rp_id_permitted(&request.rp_id, &request.origin) {
        return refusal(ErrorKind::OriginMismatch, store_name, None);
    }
    let Some(algorithm) = pasejo_protocol::passkey::select(&request.algorithms) else {
        return refusal(ErrorKind::AlgorithmUnsupported, store_name, None);
    };
    if let Some(Err(err)) = request
        .prf
        .as_ref()
        .map(|input| prf::choose(input, prf::Ceremony::Create, &[], ""))
    {
        return prf_refusal(err);
    }
    if request.name.trim().is_empty() {
        return refusal(
            ErrorKind::DecodeError,
            store_name,
            Some("name must not be empty".to_owned()),
        );
    }
    let user_verified = match verification::verify(
        request.user_verification,
        context.verifier.as_deref(),
        || i18n::prompt_passkey_verify_create(&request.rp_id),
    ) {
        Ok(verified) => verified,
        Err(refused) => return verification_refusal(refused, store_name),
    };
    let generated = new_passkey(request, algorithm)
        .and_then(|passkey| Ok((registration_of(&passkey, request, user_verified)?, passkey)));
    let (registration_reply, passkey) = match generated {
        Ok(generated) => generated,
        Err(err) => {
            return refusal(
                ErrorKind::DecodeError,
                store_name,
                Some(crate::commands::passkeys::invalid(&request.name, &err)),
            );
        }
    };
    let registration = match resolve_store(configuration, store_name) {
        Ok(reg) => reg,
        Err(err) => return ResponsePayload::Error(err),
    };
    let admit = |store: &mut PasswordStore, stored: &[(String, String)], readers: usize| {
        admit_passkey(store, stored, readers, request, passkey.clone())
    };
    let written = registration.remote.as_ref().map_or_else(
        || create_in_file_store(configuration, registration, offline, admit),
        |location| create_in_remote_store(configuration, registration, location, admit),
    );
    match written {
        Ok(()) => ResponsePayload::PasskeyCreate(PasskeyCreateResponse {
            registration: PasskeyRegistration {
                store: registration.name.clone(),
                ..registration_reply
            },
        }),
        Err(payload) => *payload,
    }
}

/// The passkey `request` asks for, created now.
fn new_passkey(
    request: &PasskeyCreateRequest,
    algorithm: i64,
) -> Result<Passkey, pasejo_protocol::passkey::PasskeyError> {
    let created = std::time::SystemTime::now()
        .duration_since(std::time::SystemTime::UNIX_EPOCH)
        .map_or(0, |elapsed| {
            u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX)
        });
    let passkey = Passkey::generate(
        &request.rp_id,
        &request.user_handle,
        &request.user_name,
        &request.user_display_name,
        algorithm,
        created,
    )?;
    Ok(if request.prf.is_some() {
        passkey.with_new_prf()
    } else {
        passkey
    })
}

/// Everything the registration reply carries, computed before the store is
/// written so a failure writes nothing.
fn registration_of(
    passkey: &Passkey,
    request: &PasskeyCreateRequest,
    user_verified: bool,
) -> Result<PasskeyRegistration, pasejo_protocol::passkey::PasskeyError> {
    Ok(PasskeyRegistration {
        name: request.name.clone(),
        store: request.store.clone(),
        credential_id: passkey.credential_id.clone(),
        attestation_object: b64(&passkey.attestation_object(user_verified)?),
        authenticator_data: b64(&passkey.registration_authenticator_data(user_verified)?),
        public_key: b64(&passkey.public_key_der()?),
        public_key_algorithm: passkey.algorithm,
        prf: request.prf.as_ref().map(|_| PrfRegistration {
            enabled: passkey.prf.is_some(),
        }),
    })
}

/// Adds `passkey` to `store` unless `stored` (relying party and credential
/// identifier of every passkey in the store) holds an excluded credential,
/// the name is taken, or the store refuses passkeys with `readers` readers.
fn admit_passkey(
    store: &mut PasswordStore,
    stored: &[(String, String)],
    readers: usize,
    request: &PasskeyCreateRequest,
    passkey: Passkey,
) -> Result<(), Box<ResponsePayload>> {
    let excluded = stored.iter().any(|(rp_id, credential_id)| {
        *rp_id == request.rp_id && request.exclude_credentials.contains(credential_id)
    });
    if excluded {
        return Err(Box::new(refusal(
            ErrorKind::CredentialExcluded,
            Some(&request.store),
            None,
        )));
    }
    if store.passkeys.contains_key(&request.name) {
        return Err(Box::new(refusal(
            ErrorKind::PasskeyExists,
            Some(&request.store),
            None,
        )));
    }
    if !pasejo_protocol::passkey::allowed(store.settings.passkeys, readers) {
        return Err(Box::new(refusal(
            ErrorKind::PasskeysRefused,
            Some(&request.store),
            Some(i18n::error_passkeys_refused(&request.name)),
        )));
    }
    store.passkeys.insert(request.name.clone(), passkey);
    Ok(())
}

/// The write counterpart of [`open_store_for_read`] for a store file: the
/// store stays locked from the pull through the encryption, so the store
/// is decrypted under the lock and a plugin identity waiting for a touch
/// holds it that long. Push hooks run after the lock is released; their
/// failure is reported on stderr only, since the passkey is already in the
/// store and the next write pushes it.
fn create_in_file_store(
    configuration: &Configuration,
    registration: &StoreRegistration,
    offline: bool,
    admit: impl FnOnce(
        &mut PasswordStore,
        &[(String, String)],
        usize,
    ) -> Result<(), Box<ResponsePayload>>,
) -> Result<(), Box<ResponsePayload>> {
    let fail = |kind: ErrorKind, err: &anyhow::Error| {
        Box::new(error_response(kind, configuration, registration, err))
    };
    crate::remote::policy::allow_file_store(configuration).map_err(|err| {
        let kind = if policy_refusal(&err).is_some() {
            ErrorKind::PolicyForbidden
        } else {
            ErrorKind::StoreUnreachable
        };
        fail(kind, &err)
    })?;
    let lock = try_acquire_store_lock(registration.path(), STORE_LOCK_WAIT)
        .map_err(|err| fail(ErrorKind::StoreUnreachable, &err))?;
    let hooks = HookExecutor::new(configuration, registration, offline);
    hooks
        .execute_pull_commands()
        .map_err(|err| fail(ErrorKind::HookFailed, &err))?;
    let file = read_store_file(registration).map_err(|(kind, err)| fail(kind, &err))?;
    let mut store = decrypt_with_host_identities(configuration, registration, &file)
        .map_err(|(kind, err)| fail(kind, &err))?;
    let stored: Vec<(String, String)> = store
        .passkeys
        .values()
        .map(|passkey| (passkey.rp_id.clone(), passkey.credential_id.clone()))
        .collect();
    let readers = store.recipients.len();
    admit(&mut store, &stored, readers)?;
    encrypt_store(registration, &store)
        .context(i18n::error_cannot_encrypt_store())
        .map_err(|err| fail(ErrorKind::StoreUnreachable, &err))?;
    drop(lock);
    if let Err(err) = hooks.execute_push_commands() {
        eprintln!("pasejo browser host: {err:#}");
    }
    Ok(())
}

/// The write counterpart of [`open_store_for_read`] for a remote store:
/// names only, the lookup object for the passkeys already stored, and one
/// commit. The client refuses the commit for a store that refuses
/// passkeys as well.
fn create_in_remote_store(
    configuration: &Configuration,
    registration: &StoreRegistration,
    location: &crate::models::configuration::RemoteLocation,
    admit: impl FnOnce(
        &mut PasswordStore,
        &[(String, String)],
        usize,
    ) -> Result<(), Box<ResponsePayload>>,
) -> Result<(), Box<ResponsePayload>> {
    let fail = |(kind, err): (ErrorKind, anyhow::Error)| {
        Box::new(error_response(kind, configuration, registration, &err))
    };
    let _lock = try_acquire_store_lock(registration.path(), STORE_LOCK_WAIT)
        .map_err(|err| fail((ErrorKind::StoreUnreachable, err)))?;
    let (identities, protected) = host_identities(configuration, registration).map_err(fail)?;
    let (mut opened, mut store) = funnel::open_with(
        configuration,
        registration,
        location,
        identities,
        &Fetch::Names,
        pasejo_protocol::api::ClientKind::BrowserHost,
        None,
    )
    .map_err(|err| fail(classify_remote(err, protected)))?;
    let lookup = opened
        .remote
        .client
        .lookup(&opened.log, &opened.ring, &opened.snapshot)
        .localized()
        .map_err(|err| fail(classify_remote(err, protected)))?;
    let stored: Vec<(String, String)> = lookup
        .passkeys
        .values()
        .map(|passkey| (passkey.rp_id.clone(), passkey.credential_id.clone()))
        .collect();
    let readers = crate::commands::passkeys::remote_readers(&opened);
    admit(&mut store, &stored, readers)?;
    opened
        .save(&store)
        .map_err(|err| fail(classify_remote(err, protected)))?;
    Ok(())
}

fn handle_query(
    configuration: &Configuration,
    context: &HostContext,
    requested_store: Option<&str>,
    origin: &str,
    offline: bool,
) -> ResponsePayload {
    let registration = match resolve_store(configuration, requested_store) {
        Ok(reg) => reg,
        Err(err) => return ResponsePayload::Error(err),
    };
    let store_name = registration.name.clone();

    let store = match open_store_for_read(configuration, registration, offline, &Fetch::Lookup) {
        Ok(store) => store,
        Err((kind, err)) => return error_response(kind, configuration, registration, &err),
    };

    ResponsePayload::Query(QueryResponse::search(
        &store,
        &store_name,
        origin,
        &context.uri_keys,
        &context.username_keys,
    ))
}

/// Decrypts the store again rather than trusting an earlier query, so the
/// origin check runs against the store as it is at the moment of the reveal.
/// A credential is sent only after its release is recorded in the release
/// log; when that fails, the reply is `release_log_failed` instead.
fn handle_reveal(
    configuration: &Configuration,
    context: &HostContext,
    requested_store: &str,
    secret_name: &str,
    origin: &str,
    offline: bool,
) -> ResponsePayload {
    let registration = match resolve_store(configuration, Some(requested_store)) {
        Ok(reg) => reg,
        Err(err) => return ResponsePayload::Error(err),
    };

    let fetch = Fetch::secrets([secret_name]);
    let store = match open_store_for_read(configuration, registration, offline, &fetch) {
        Ok(store) => store,
        Err((kind, err)) => return error_response(kind, configuration, registration, &err),
    };

    reveal(
        &store,
        &registration.name,
        origin,
        secret_name,
        &context.uri_keys,
        &context.username_keys,
    )
    .map_or_else(
        || {
            ResponsePayload::Error(ErrorResponse {
                error: ErrorKind::NotMatched,
                store: Some(registration.name.clone()),
                hint: None,
                policy: None,
            })
        },
        |credential| {
            if let Some(log) = &context.release_log {
                let release = Release::password_now(
                    origin,
                    &credential.store,
                    &credential.name,
                    context.caller.as_deref(),
                );
                if let Err(err) = log.append(&release) {
                    eprintln!("pasejo browser host: {err:#}");
                    return ResponsePayload::Error(ErrorResponse {
                        error: ErrorKind::ReleaseLogFailed,
                        store: Some(registration.name.clone()),
                        hint: Some(i18n::error_browser_release_log_failed()),
                        policy: None,
                    });
                }
            }
            ResponsePayload::Reveal(RevealResponse { credential })
        },
    )
}

/// Hand-rolled equivalent of the read-only prefix of `store_op::with_store_for`
/// (minus the encrypt + push tail, which a read-only operation never
/// needs). The store lock is acquired, pull hooks fire (throttled), the
/// store file is read and the lock released, then the identities are read
/// and the store decrypted. Each step's failure is classified into a
/// distinct `ErrorKind` so the extension can surface the right fix — the funnel
/// itself returns `anyhow::Error`, which would collapse those into a single
/// chain and leave the user guessing.
///
/// A store registered in the config but with no file on disk yet is
/// mapped to `StoreUnreachable`; the browser host is never the right
/// entry point for bootstrapping.
///
/// A remote store is read from its server: `fetch` names what a query or a
/// reveal needs, so a query reads the lookup object and a reveal one secret.
/// It takes no lock, because nothing is written but the pin, which is
/// replaced atomically.
fn open_store_for_read(
    configuration: &Configuration,
    registration: &StoreRegistration,
    offline: bool,
    fetch: &Fetch,
) -> std::result::Result<PasswordStore, (ErrorKind, anyhow::Error)> {
    if let Some(location) = &registration.remote {
        let (identities, protected) = host_identities(configuration, registration)?;
        return funnel::open_with(
            configuration,
            registration,
            location,
            identities,
            fetch,
            pasejo_protocol::api::ClientKind::BrowserHost,
            Some(pasejo_protocol::policy::Action::Fill),
        )
        .map(|(_, store)| store)
        .map_err(|err| classify_remote(err, protected));
    }
    let lock = try_acquire_store_lock(registration.path(), STORE_LOCK_WAIT)
        .map_err(|err| (ErrorKind::StoreUnreachable, err))?;

    let hooks = HookExecutor::new(configuration, registration, offline);
    hooks
        .execute_pull_commands()
        .map_err(|err| (ErrorKind::HookFailed, err))?;

    // A plugin identity may wait for a touch or a PIN for as long as its
    // dialog stays open, so only the read happens under the lock: CLI edits
    // and other requests for this store need not wait for the user.
    let file = read_store_file(registration)?;
    drop(lock);

    decrypt_with_host_identities(configuration, registration, &file)
}

/// A store file as it was read under the store lock, with this device's pin
/// at that time.
struct StoreFile {
    encrypted: Vec<u8>,
    pin: Option<PinFile>,
}

/// The encrypted store file. A missing file is unreachable: the host never
/// creates stores.
fn read_store_file(
    registration: &StoreRegistration,
) -> std::result::Result<StoreFile, (ErrorKind, anyhow::Error)> {
    if !registration.path().exists() {
        return Err((
            ErrorKind::StoreUnreachable,
            anyhow::anyhow!(i18n::error_browser_store_file_missing(
                &registration.path().display().to_string()
            )),
        ));
    }
    let unreachable = |err| (ErrorKind::StoreUnreachable, err);
    Ok(StoreFile {
        pin: integrity::load(registration.path()).map_err(unreachable)?,
        encrypted: secrets::read_encrypted(registration.path()).map_err(unreachable)?,
    })
}

fn decrypt_with_host_identities(
    configuration: &Configuration,
    registration: &StoreRegistration,
    file: &StoreFile,
) -> std::result::Result<PasswordStore, (ErrorKind, anyhow::Error)> {
    let (identities, protected) = host_identities(configuration, registration)?;
    let store = decrypt_store_bytes(&file.encrypted, &identities).map_err(|err| {
        let kind = decrypt_error_kind(&err);
        with_passphrase_hint(kind, err, protected)
    })?;
    // A store that changed against this device's pin is neither read nor
    // filled from until its person acknowledges the change in the CLI.
    integrity::verify_seen(
        &registration.name,
        registration.path(),
        file.pin.as_ref(),
        &store,
    )
    .map_err(|err| (ErrorKind::StoreUnreachable, err))?;
    Ok(store)
}

/// Names the passphrase-protected identities the host left out when no
/// other identity opened the store.
fn with_passphrase_hint(
    kind: ErrorKind,
    err: anyhow::Error,
    protected: bool,
) -> (ErrorKind, anyhow::Error) {
    if kind == ErrorKind::IdentityLocked && protected {
        (
            kind,
            err.context(i18n::error_browser_identity_passphrase_protected()),
        )
    } else {
        (kind, err)
    }
}

fn classify_remote(err: anyhow::Error, protected: bool) -> (ErrorKind, anyhow::Error) {
    let kind = remote_error_kind(&err);
    with_passphrase_hint(kind, err, protected)
}

/// The identities the host decrypts with, and whether passphrase-protected
/// ones were left out.
type HostIdentities = (Vec<Box<dyn age::Identity>>, bool);

/// The host has no terminal: it decrypts with the identities that need no
/// passphrase, lets plugins ask for a PIN or a confirmation through pinentry
/// only, and reports `IdentityLocked` when that is not enough. The flag says
/// whether passphrase-protected identities were left out.
fn host_identities(
    configuration: &Configuration,
    registration: &StoreRegistration,
) -> std::result::Result<HostIdentities, (ErrorKind, anyhow::Error)> {
    let (usable, protected) = configuration.identity_files_without_passphrase(registration);
    if usable.is_empty() && protected {
        return Err((
            ErrorKind::IdentityLocked,
            anyhow::anyhow!(i18n::error_browser_identity_passphrase_protected()),
        ));
    }
    let identities = configuration
        .read_identity_files_without_terminal(usable)
        .map_err(|err| (ErrorKind::IdentityLocked, err))?;
    Ok((identities, protected))
}

/// A remote store fails on the identity side when no identity unwraps this
/// device's wrapping of the store's keys; every other failure (the server,
/// the network, a missing grant, verification) leaves the store unreachable.
fn remote_error_kind(err: &anyhow::Error) -> ErrorKind {
    if policy_refusal(err).is_some() {
        return ErrorKind::PolicyForbidden;
    }
    match err.downcast_ref::<pasejo_client::Error>() {
        Some(pasejo_client::Error::Protocol(pasejo_protocol::Error::Age(_))) => {
            ErrorKind::IdentityLocked
        }
        Some(pasejo_client::Error::Unavailable(pasejo_client::Unavailable::PasskeysRefused(_))) => {
            ErrorKind::PasskeysRefused
        }
        _ => ErrorKind::StoreUnreachable,
    }
}

/// The policy behind `err`, when an organization policy refused the
/// request: decided here, or answered by the server.
fn policy_refusal(err: &anyhow::Error) -> Option<PolicyRefusal> {
    if let Some(refused) = err.downcast_ref::<crate::remote::policy::Refused>() {
        return Some(PolicyRefusal::from_denial(&refused.denial));
    }
    match err.downcast_ref::<pasejo_client::Error>() {
        Some(pasejo_client::Error::Api {
            code: Some(pasejo_protocol::api::ErrorCode::Policy),
            policy,
            ..
        }) => Some(PolicyRefusal::server(policy.clone().unwrap_or_default())),
        _ => None,
    }
}

/// Decryption fails on the identity side when none of the identities
/// unwraps the file key; every other failure (an unreadable file, a broken
/// age header or payload, a plaintext that is not a store) lies with the
/// store file.
fn decrypt_error_kind(err: &anyhow::Error) -> ErrorKind {
    match err.downcast_ref::<age::DecryptError>() {
        Some(
            age::DecryptError::NoMatchingKeys
            | age::DecryptError::KeyDecryptionFailed
            | age::DecryptError::Plugin(_)
            | age::DecryptError::PluginResolve(_),
        ) => ErrorKind::IdentityLocked,
        _ => ErrorKind::StoreUnreachable,
    }
}

/// Placeholder substituted for the store file's absolute path in the
/// outgoing error `hint`. Chosen to be cross-platform (no leading `~/`
/// since that only renders meaningfully on Unix-shaped shells) and
/// distinctive enough that a reader scanning a screenshot can see
/// what was removed.
const STORE_PATH_PLACEHOLDER: &str = "<store>";

/// Placeholder substituted for every configured age / SSH identity
/// path. Same redaction story as the store path: the local user
/// already knows where their identity files live; the popup's status
/// line should not be the surface where those paths end up on a
/// shared screen or a support-channel screenshot.
const IDENTITY_PATH_PLACEHOLDER: &str = "<identity>";

/// Builds an error payload from an anyhow chain after redacting the
/// store file path and every identity path the configuration knows
/// about. The `Path::display()` form is the canonical surface — that
/// is what every anyhow context in this module formats with — so the
/// redaction is exact-string-substitution against that form rather
/// than an attempt to normalise canonicalisation across the chain.
/// Paths that leak through a different formatter (e.g. `{:?}` which
/// adds quotes) keep their original shape; this is an acceptable
/// limitation for a defence-in-depth measure rather than a security
/// boundary.
fn error_response(
    kind: ErrorKind,
    configuration: &Configuration,
    registration: &StoreRegistration,
    err: &anyhow::Error,
) -> ResponsePayload {
    let identity_files = configuration.all_identity_files(registration);
    let mut pairs: Vec<(&Path, &str)> = Vec::with_capacity(identity_files.len().saturating_add(1));
    pairs.push((registration.path(), STORE_PATH_PLACEHOLDER));
    for file in &identity_files {
        pairs.push((file.as_path(), IDENTITY_PATH_PLACEHOLDER));
    }
    let raw = format!("{err:#}");
    let hint = redact_sensitive_paths(&raw, &pairs);
    ResponsePayload::Error(ErrorResponse {
        error: kind,
        store: Some(registration.name.clone()),
        hint: Some(hint),
        policy: (kind == ErrorKind::PolicyForbidden)
            .then(|| policy_refusal(err).map(Box::new))
            .flatten(),
    })
}

/// Substitutes the `display()` form of every supplied path in `input`
/// with the matching placeholder, longest-first so an identity path
/// nested inside a store path's directory can't fragment the longer
/// match before it gets a chance to fire. Empty paths are dropped
/// silently — a `StoreRegistration::default()` value carries an empty
/// `PathBuf`, and an empty needle would match between every byte of
/// the input.
fn redact_sensitive_paths(input: &str, pairs: &[(&Path, &str)]) -> String {
    let mut needles: Vec<(String, &str)> = pairs
        .iter()
        .map(|(path, placeholder)| (path.display().to_string(), *placeholder))
        .filter(|(needle, _)| !needle.is_empty())
        .collect();
    // Descending length so a path nested inside another (e.g. an
    // identity file living inside the store's directory) replaces the
    // outer match first; reversed comparison via `Reverse` keeps
    // clippy happy without flipping operands.
    needles.sort_by_key(|(needle, _)| std::cmp::Reverse(needle.len()));
    let mut out = input.to_owned();
    for (needle, placeholder) in &needles {
        if out.contains(needle.as_str()) {
            out = out.replace(needle.as_str(), placeholder);
        }
    }
    out
}

pub fn resolve_store<'a>(
    configuration: &'a Configuration,
    requested: Option<&str>,
) -> std::result::Result<&'a StoreRegistration, ErrorResponse> {
    let owned = requested.map(String::from);
    configuration.select_store(owned.as_ref()).ok_or_else(|| {
        configuration
            .missing_store_name(owned.as_ref())
            .map_or_else(no_store_configured_error, |name| unknown_store_error(&name))
    })
}

fn unknown_store_error(name: &str) -> ErrorResponse {
    ErrorResponse {
        error: ErrorKind::UnknownStore,
        store: Some(name.to_owned()),
        hint: None,
        policy: None,
    }
}

const fn no_store_configured_error() -> ErrorResponse {
    ErrorResponse {
        error: ErrorKind::NoStoreConfigured,
        store: None,
        hint: None,
        policy: None,
    }
}

/// The stores and what this host serves. User verification is listed only
/// while the verifier can ask the person on this machine, so the extension
/// sends requests requiring it only to a host that can answer them.
pub fn list_stores_response(
    configuration: &Configuration,
    context: &HostContext,
) -> ListStoresResponse {
    let default_name = configuration.select_store(None).map(|r| r.name.as_str());
    let mut features = FEATURES.to_vec();
    if context
        .verifier
        .as_ref()
        .is_some_and(|verifier| verifier.available())
    {
        features.push(USER_VERIFICATION);
    }
    ListStoresResponse {
        protocol_version: PROTOCOL_VERSION,
        features,
        stores: configuration
            .stores
            .iter()
            .map(|reg| StoreEntry {
                name: reg.name.clone(),
                default: default_name == Some(reg.name.as_str()),
            })
            .collect(),
    }
}

// Browsers frame native messages with a 32-bit length in native byte order.
pub fn read_message<R: Read>(reader: &mut R) -> Result<Option<Vec<u8>>> {
    let mut len_buf = [0u8; 4];
    match reader.read_exact(&mut len_buf) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e.into()),
    }
    let len = u32::from_ne_bytes(len_buf) as usize;
    if len > MAX_MESSAGE_LEN {
        bail!(i18n::error_browser_message_too_large(
            &len.to_string(),
            &MAX_MESSAGE_LEN.to_string()
        ));
    }
    let mut buf = vec![0u8; len];
    reader.read_exact(&mut buf)?;
    Ok(Some(buf))
}

pub fn write_message<W: Write>(writer: &mut W, bytes: &[u8]) -> Result<()> {
    let len = u32::try_from(bytes.len())?;
    writer.write_all(&len.to_ne_bytes())?;
    writer.write_all(bytes)?;
    writer.flush()?;
    Ok(())
}

pub fn run(configuration: &Configuration, args: &HostArgs, offline: bool) -> Result<()> {
    if std::io::stdin().is_terminal() {
        bail!(i18n::error_browser_host_requires_pipe());
    }

    let release_log =
        ReleaseLog::in_data_dir().context(i18n::error_browser_release_log_no_data_dir())?;
    let configuration = Arc::new(configuration.clone());
    let context = Arc::new(HostContext::from_args(args, release_log));
    if let Some(refusal) = context.caller_refusal()
        && let Some(hint) = &refusal.hint
    {
        eprintln!("pasejo browser host: {hint}");
    }
    let stdout = Arc::new(Mutex::new(std::io::stdout()));
    let stdin = std::io::stdin();
    let mut input = stdin.lock();

    // Fixed-size worker pool: the main thread reads one request at a
    // time and hands the raw bytes off through a bounded channel; the
    // workers race to take the next slot. The previous per-request
    // `thread::spawn` had no cap, so a misbehaving caller pipelining
    // thousands of requests could exhaust the process's thread budget.
    // With this pool the worst case is HOST_WORKER_THREADS concurrent
    // threads regardless of how fast the caller writes, and the
    // bounded queue back-pressures the stdin reader when full instead
    // of buffering unbounded request bytes in memory.
    //
    // Workers run detached: when stdin closes, the `while let`
    // returns, we drop the sender, and idle workers exit when
    // `recv()` returns `Err`. Workers still inside `decrypt_store`
    // (e.g. blocked on a YubiKey touch) keep running until the
    // process itself exits, at which point the OS reaps them. Every
    // step is read-only on the store file — OS releases the lock on
    // fd close, hooks are restartable, age plugins exit on stdin
    // EOF — so this is safe.
    let (tx, rx) = mpsc::sync_channel::<Vec<u8>>(HOST_WORKER_QUEUE_DEPTH);
    let rx = Arc::new(Mutex::new(rx));
    for _ in 0..HOST_WORKER_THREADS {
        let configuration = Arc::clone(&configuration);
        let context = Arc::clone(&context);
        let stdout = Arc::clone(&stdout);
        let rx = Arc::clone(&rx);
        thread::spawn(move || worker_loop(&rx, &configuration, &context, offline, &stdout));
    }

    while let Some(bytes) = read_message(&mut input)? {
        // A full queue blocks here until a worker drains a slot —
        // that's the load-bearing back-pressure: the caller can't
        // outrun us into memory exhaustion. A `send` failure means
        // every worker has dropped its receiver clone, which only
        // happens after `rx` itself is dropped; that can't happen
        // while we still hold a clone in the loop above, so this
        // branch is genuinely unreachable in normal operation. The
        // `if` keeps it from looking like an unwrap.
        if tx.send(bytes).is_err() {
            break;
        }
    }
    drop(tx);
    Ok(())
}

// Worker body: pulls one request at a time off the shared receiver.
// The Mutex around `Receiver` is held only across the `recv()` call
// itself — once a message lands the guard drops before the worker
// runs `handle_one_message`, so two workers process requests
// concurrently rather than serially. When the sender drops and the
// queue empties, `recv()` returns `Err` and the worker exits.
fn worker_loop(
    rx: &Mutex<mpsc::Receiver<Vec<u8>>>,
    configuration: &Configuration,
    context: &HostContext,
    offline: bool,
    stdout: &Mutex<std::io::Stdout>,
) {
    loop {
        let bytes = {
            let Ok(guard) = rx.lock() else {
                return;
            };
            match guard.recv() {
                Ok(bytes) => bytes,
                Err(_) => return,
            }
        };
        handle_one_message(&bytes, configuration, context, offline, stdout);
    }
}

/// Per-worker entry point: parse, dispatch, serialize, and write. Any
/// I/O error on the final stdout write is logged to stderr (the only
/// channel still available) and silently dropped — the worker has
/// nowhere else to report it, and the extension's per-request timeout
/// will surface a transport error to the user anyway.
fn handle_one_message(
    bytes: &[u8],
    configuration: &Configuration,
    context: &HostContext,
    offline: bool,
    stdout: &Mutex<std::io::Stdout>,
) {
    let (request_id, payload) = process_message(bytes, configuration, context, offline);
    let Some(response_bytes) = serialize_capped(request_id, &payload) else {
        return;
    };
    let mut out = match stdout.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    };
    if let Err(err) = write_message(&mut *out, &response_bytes) {
        eprintln!("pasejo browser host: failed to write response: {err}");
    }
}

/// Serializes the response envelope and enforces the browser's
/// host→browser message limit on the OUTBOUND side. Chrome kills the
/// native-messaging port when the host writes a message larger than
/// 1 MiB — which would fail every in-flight request on the
/// connection, not just the oversized one. A reply that exceeds
/// `MAX_MESSAGE_LEN` (a store whose matches carry very large secret
/// bodies, for instance) is therefore downgraded to a small
/// per-request error envelope that keeps the connection alive and
/// tells the extension which request could not be answered. The
/// replacement envelope is a fixed shape whose size does not depend
/// on any user data, so it cannot itself exceed the limit. The bytes are
/// scrubbed when dropped, since they may carry a password or PRF outputs.
fn serialize_capped(
    request_id: Option<u64>,
    payload: &ResponsePayload,
) -> Option<Zeroizing<Vec<u8>>> {
    let envelope = ResponseEnvelope {
        request_id,
        payload,
    };
    let response_bytes = match serde_json::to_vec(&envelope) {
        Ok(bytes) => Zeroizing::new(bytes),
        Err(err) => {
            eprintln!("pasejo browser host: failed to serialize response: {err}");
            return None;
        }
    };
    if response_bytes.len() <= MAX_MESSAGE_LEN {
        return Some(response_bytes);
    }
    let too_large = ResponsePayload::Error(ErrorResponse {
        error: ErrorKind::ResponseTooLarge,
        store: None,
        hint: Some(i18n::error_browser_response_too_large(
            &response_bytes.len().to_string(),
            &MAX_MESSAGE_LEN.to_string(),
        )),
        policy: None,
    });
    let fallback = ResponseEnvelope {
        request_id,
        payload: &too_large,
    };
    match serde_json::to_vec(&fallback) {
        Ok(bytes) => Some(Zeroizing::new(bytes)),
        Err(err) => {
            eprintln!("pasejo browser host: failed to serialize fallback response: {err}");
            None
        }
    }
}

fn process_message(
    bytes: &[u8],
    configuration: &Configuration,
    context: &HostContext,
    offline: bool,
) -> (Option<u64>, ResponsePayload) {
    if let Some(refusal) = context.caller_refusal() {
        return (
            decode_error_request_id(bytes),
            ResponsePayload::Error(refusal),
        );
    }
    match serde_json::from_slice::<RequestEnvelope>(bytes) {
        Ok(envelope) => (
            envelope.request_id,
            handle_request(&envelope.action, configuration, context, offline),
        ),
        Err(err) => (
            decode_error_request_id(bytes),
            ResponsePayload::Error(ErrorResponse {
                error: ErrorKind::DecodeError,
                store: None,
                hint: Some(err.to_string()),
                policy: None,
            }),
        ),
    }
}

/// On a malformed payload the envelope deserialization fails wholesale,
/// so we still want to echo `request_id` if the caller managed to put
/// a parseable number under that key — a multiplexing client needs to
/// match the error reply back to its request. Best-effort: returns
/// `None` for anything that doesn't yield a u64.
fn decode_error_request_id(bytes: &[u8]) -> Option<u64> {
    let value: serde_json::Value = serde_json::from_slice(bytes).ok()?;
    value.get("request_id")?.as_u64()
}

#[cfg(test)]
mod tests {
    // Classic keys stay supported next to post-quantum ones.
    #![allow(deprecated)]

    use std::io::Cursor;

    use pasejo_protocol::passkey::ES256;

    use super::*;
    use crate::browser::protocol::PageOrigin;
    use crate::cli::environment_variables::PASEJO_DEFAULT_STORE;

    fn registration(name: &str) -> StoreRegistration {
        StoreRegistration {
            name: name.to_owned(),
            ..StoreRegistration::default()
        }
    }

    fn configuration_with(stores: &[&str], default_store: Option<&str>) -> Configuration {
        Configuration {
            stores: stores.iter().map(|n| registration(n)).collect(),
            default_store: default_store.map(str::to_owned),
            ..Configuration::default()
        }
    }

    fn empty_context() -> HostContext {
        HostContext::default()
    }

    /// `Configuration::select_store(None)` consults `PASEJO_DEFAULT_STORE`
    /// before falling back to the config field; running these tests with
    /// that variable set would mask the in-process fallback. Skip rather
    /// than fail so the suite stays green on a developer's environment
    /// while still asserting behaviour everywhere else.
    fn skip_if_default_store_env_set() -> bool {
        std::env::var_os(PASEJO_DEFAULT_STORE).is_some()
    }

    // --- Framing ----------------------------------------------------------

    #[test]
    fn framing_round_trips_a_simple_payload() {
        let mut buf = Vec::new();
        write_message(&mut buf, b"hello world").unwrap();
        let mut reader = Cursor::new(buf);
        let out = read_message(&mut reader).unwrap();
        assert_eq!(out.as_deref(), Some(&b"hello world"[..]));
    }

    #[test]
    fn framing_round_trips_an_empty_payload() {
        let mut buf = Vec::new();
        write_message(&mut buf, b"").unwrap();
        let mut reader = Cursor::new(buf);
        let out = read_message(&mut reader).unwrap();
        assert_eq!(out.as_deref(), Some(&b""[..]));
    }

    #[test]
    fn write_message_prefixes_the_length_in_native_byte_order() {
        let payload = vec![b'x'; 0x0102];
        let mut buf = Vec::new();
        write_message(&mut buf, &payload).unwrap();
        assert_eq!(buf[..4], 0x0102_u32.to_ne_bytes());
        assert_eq!(buf[4..], payload[..]);
    }

    #[test]
    fn read_message_decodes_a_native_byte_order_length_prefix() {
        let mut bytes = 0x0102_u32.to_ne_bytes().to_vec();
        bytes.extend(std::iter::repeat_n(b'x', 0x0102));
        let mut reader = Cursor::new(bytes);
        let out = read_message(&mut reader).unwrap().unwrap();
        assert_eq!(out.len(), 0x0102);
    }

    #[test]
    fn read_message_returns_none_on_immediate_eof() {
        let mut reader = Cursor::new(Vec::<u8>::new());
        assert!(read_message(&mut reader).unwrap().is_none());
    }

    #[test]
    fn read_message_treats_truncated_length_prefix_as_eof() {
        // The 4-byte read fails with `UnexpectedEof` whether 0 or 1–3
        // bytes were available; the host treats both as a clean browser
        // disconnect rather than erroring on the malformed tail.
        let mut reader = Cursor::new(vec![1, 0]);
        assert!(read_message(&mut reader).unwrap().is_none());
    }

    #[test]
    fn read_message_errors_on_truncated_payload() {
        // Length prefix claims 10 bytes; only 3 follow.
        let mut bytes = (10u32).to_ne_bytes().to_vec();
        bytes.extend_from_slice(b"abc");
        let mut reader = Cursor::new(bytes);
        assert!(read_message(&mut reader).is_err());
    }

    #[test]
    fn read_message_rejects_oversized_payload() {
        crate::cli::i18n::init_for_tests();
        let oversized = u32::try_from(MAX_MESSAGE_LEN + 1).unwrap();
        let bytes = oversized.to_ne_bytes().to_vec();
        let mut reader = Cursor::new(bytes);
        let err = read_message(&mut reader).unwrap_err().to_string();
        assert!(err.contains("exceeds"));
    }

    #[test]
    fn read_message_accepts_payload_at_size_limit() {
        let max_len = u32::try_from(MAX_MESSAGE_LEN).unwrap();
        let mut bytes = max_len.to_ne_bytes().to_vec();
        bytes.extend(std::iter::repeat_n(0u8, MAX_MESSAGE_LEN));
        let mut reader = Cursor::new(bytes);
        let out = read_message(&mut reader).unwrap().unwrap();
        assert_eq!(out.len(), MAX_MESSAGE_LEN);
    }

    // --- caller -------------------------------------------------------------

    fn args(values: &[&str]) -> Vec<String> {
        values.iter().map(|v| (*v).to_owned()).collect()
    }

    #[test]
    fn caller_of_a_chromium_browser_is_the_extension_origin() {
        assert_eq!(
            caller_from_browser_args(&args(&["chrome-extension://abcdefgh/"])).as_deref(),
            Some("chrome-extension://abcdefgh/")
        );
    }

    #[test]
    fn caller_of_a_chromium_browser_on_windows_skips_the_parent_window_flag() {
        assert_eq!(
            caller_from_browser_args(&args(&[
                "chrome-extension://abcdefgh/",
                "--parent-window=0"
            ]))
            .as_deref(),
            Some("chrome-extension://abcdefgh/")
        );
    }

    #[test]
    fn caller_of_firefox_is_the_add_on_id_after_the_manifest_path() {
        assert_eq!(
            caller_from_browser_args(&args(&[
                "/home/alice/.mozilla/native-messaging-hosts/wtf.metio.pasejo.json",
                "pasejo@metio.wtf"
            ]))
            .as_deref(),
            Some("pasejo@metio.wtf")
        );
    }

    #[test]
    fn caller_is_unknown_without_browser_arguments() {
        assert_eq!(caller_from_browser_args(&[]), None);
        assert_eq!(caller_from_browser_args(&args(&["something"])), None);
    }

    #[test]
    fn caller_is_unknown_when_the_origin_is_not_the_first_argument() {
        assert_eq!(
            caller_from_browser_args(&args(&[
                "--parent-window=0",
                "chrome-extension://abcdefgh/"
            ])),
            None
        );
        assert_eq!(
            caller_from_browser_args(&args(&[
                "/home/alice/.mozilla/native-messaging-hosts/wtf.metio.pasejo.json",
                "pasejo@metio.wtf",
                "chrome-extension://abcdefgh/"
            ]))
            .as_deref(),
            Some("pasejo@metio.wtf")
        );
    }

    fn context_for(caller: Option<&str>, allowed: &[&str]) -> HostContext {
        HostContext {
            caller: caller.map(str::to_owned),
            allowed_callers: args(allowed),
            ..HostContext::default()
        }
    }

    #[test]
    fn every_caller_is_accepted_without_allowed_callers() {
        assert!(context_for(None, &[]).caller_refusal().is_none());
        assert!(
            context_for(Some("chrome-extension://abcdefgh/"), &[])
                .caller_refusal()
                .is_none()
        );
    }

    #[test]
    fn a_caller_among_the_allowed_callers_is_accepted() {
        let allowed = ["pasejo@metio.wtf", "chrome-extension://abcdefgh/"];
        assert!(
            context_for(Some("chrome-extension://abcdefgh/"), &allowed)
                .caller_refusal()
                .is_none()
        );
        assert!(
            context_for(Some("pasejo@metio.wtf"), &allowed)
                .caller_refusal()
                .is_none()
        );
    }

    #[test]
    fn a_caller_missing_from_the_allowed_callers_is_refused_by_name() {
        crate::cli::i18n::init_for_tests();
        let refusal = context_for(
            Some("chrome-extension://ponmlkji/"),
            &["chrome-extension://abcdefgh/"],
        )
        .caller_refusal()
        .unwrap();
        assert_eq!(refusal.error, ErrorKind::CallerNotAllowed);
        assert_eq!(refusal.store, None);
        let hint = refusal.hint.unwrap();
        assert!(hint.contains("chrome-extension://ponmlkji/"), "{hint}");
    }

    #[test]
    fn a_caller_is_compared_exactly() {
        crate::cli::i18n::init_for_tests();
        for caller in [
            "chrome-extension://abcdefgh",
            "CHROME-EXTENSION://ABCDEFGH/",
            "chrome-extension://abcdefgh/ ",
        ] {
            assert!(
                context_for(Some(caller), &["chrome-extension://abcdefgh/"])
                    .caller_refusal()
                    .is_some(),
                "{caller}"
            );
        }
    }

    #[test]
    fn an_unnamed_caller_is_refused_when_allowed_callers_are_set() {
        crate::cli::i18n::init_for_tests();
        let refusal = context_for(None, &["pasejo@metio.wtf"])
            .caller_refusal()
            .unwrap();
        assert_eq!(refusal.error, ErrorKind::CallerNotAllowed);
        assert!(refusal.hint.is_some());
    }

    #[test]
    fn process_message_refuses_every_request_of_a_refused_caller() {
        crate::cli::i18n::init_for_tests();
        let cfg = configuration_with(&["personal"], None);
        let context = context_for(Some("evil@example.org"), &["pasejo@metio.wtf"]);
        for (bytes, expected_id) in [
            (&br#"{"request_id":3,"action":"list_stores"}"#[..], Some(3)),
            (
                &br#"{"request_id":4,"action":"query","origin":"https://example.com"}"#[..],
                Some(4),
            ),
            (
                &br#"{"request_id":5,"action":"reveal","store":"personal","name":"a","origin":"https://example.com"}"#[..],
                Some(5),
            ),
            (&b"not json"[..], None),
        ] {
            let (request_id, response) = process_message(bytes, &cfg, &context, true);
            assert_eq!(request_id, expected_id);
            match response {
                ResponsePayload::Error(err) => {
                    assert_eq!(err.error, ErrorKind::CallerNotAllowed);
                }
                other => panic!("expected CallerNotAllowed, got {other:?}"),
            }
        }
    }

    // --- resolve_store ----------------------------------------------------

    #[test]
    fn resolve_store_with_explicit_name_finds_named_store() {
        let cfg = configuration_with(&["personal", "work"], None);
        let reg = resolve_store(&cfg, Some("work")).unwrap();
        assert_eq!(reg.name, "work");
    }

    #[test]
    fn resolve_store_with_missing_name_returns_unknown_store() {
        let cfg = configuration_with(&["personal"], None);
        let err = resolve_store(&cfg, Some("ghost")).unwrap_err();
        assert_eq!(err.error, ErrorKind::UnknownStore);
        assert_eq!(err.store.as_deref(), Some("ghost"));
    }

    #[test]
    fn resolve_store_without_name_uses_config_default() {
        let cfg = configuration_with(&["personal", "work"], Some("work"));
        let reg = resolve_store(&cfg, None).unwrap();
        assert_eq!(reg.name, "work");
    }

    #[test]
    fn resolve_store_without_name_falls_back_to_first_store() {
        if skip_if_default_store_env_set() {
            return;
        }
        let cfg = configuration_with(&["personal", "work"], None);
        let reg = resolve_store(&cfg, None).unwrap();
        assert_eq!(reg.name, "personal");
    }

    #[test]
    fn resolve_store_with_unregistered_default_returns_unknown_store() {
        if skip_if_default_store_env_set() {
            return;
        }
        let cfg = configuration_with(&["personal"], Some("work"));
        let err = resolve_store(&cfg, None).unwrap_err();
        assert_eq!(err.error, ErrorKind::UnknownStore);
        assert_eq!(err.store.as_deref(), Some("work"));
    }

    #[test]
    fn resolve_store_with_empty_configuration_returns_no_store_configured() {
        let cfg = configuration_with(&[], None);
        let err = resolve_store(&cfg, None).unwrap_err();
        assert_eq!(err.error, ErrorKind::NoStoreConfigured);
    }

    // --- list_stores_response --------------------------------------------

    #[test]
    fn list_stores_empty_configuration_returns_empty_list() {
        let cfg = configuration_with(&[], None);
        let response = list_stores_response(&cfg, &HostContext::default());
        assert!(response.stores.is_empty());
    }

    #[test]
    fn list_stores_marks_fallback_store_as_default() {
        if skip_if_default_store_env_set() {
            return;
        }
        let cfg = configuration_with(&["personal", "work"], None);
        let response = list_stores_response(&cfg, &HostContext::default());
        assert_eq!(response.stores.len(), 2);
        assert!(
            response
                .stores
                .iter()
                .find(|s| s.name == "personal")
                .unwrap()
                .default
        );
        assert!(
            !response
                .stores
                .iter()
                .find(|s| s.name == "work")
                .unwrap()
                .default
        );
    }

    #[test]
    fn list_stores_marks_config_default_store_as_default() {
        let cfg = configuration_with(&["personal", "work"], Some("work"));
        let response = list_stores_response(&cfg, &HostContext::default());
        assert!(
            response
                .stores
                .iter()
                .find(|s| s.name == "work")
                .unwrap()
                .default
        );
        assert!(
            !response
                .stores
                .iter()
                .find(|s| s.name == "personal")
                .unwrap()
                .default
        );
    }

    // --- process_message --------------------------------------------------

    #[test]
    fn process_message_emits_decode_error_for_malformed_json() {
        let cfg = configuration_with(&[], None);
        let (request_id, response) =
            process_message(b"not json at all", &cfg, &empty_context(), true);
        assert!(request_id.is_none());
        match response {
            ResponsePayload::Error(err) => {
                assert_eq!(err.error, ErrorKind::DecodeError);
                assert!(err.hint.is_some());
            }
            _ => panic!("expected DecodeError"),
        }
    }

    #[test]
    fn process_message_emits_decode_error_for_unknown_action() {
        // Serde's tag-based deserialization rejects unknown variants as a
        // parse error; the host surfaces this as DecodeError with the
        // serde message in `hint`, instead of synthesizing a distinct
        // `UnknownAction` kind. The UnknownAction variant is reserved for
        // a future two-step parse that needs to differentiate.
        let cfg = configuration_with(&[], None);
        let (_request_id, response) =
            process_message(br#"{"action":"create"}"#, &cfg, &empty_context(), true);
        match response {
            ResponsePayload::Error(err) => assert_eq!(err.error, ErrorKind::DecodeError),
            _ => panic!("expected DecodeError"),
        }
    }

    #[test]
    fn process_message_routes_list_stores_to_response() {
        let cfg = configuration_with(&["personal"], None);
        let (_request_id, response) =
            process_message(br#"{"action":"list_stores"}"#, &cfg, &empty_context(), true);
        match response {
            ResponsePayload::ListStores(payload) => {
                assert_eq!(payload.stores.len(), 1);
                assert_eq!(payload.stores[0].name, "personal");
            }
            _ => panic!("expected ListStores"),
        }
    }

    #[test]
    fn process_message_echoes_request_id_on_success() {
        let cfg = configuration_with(&["personal"], None);
        let (request_id, _response) = process_message(
            br#"{"request_id":42,"action":"list_stores"}"#,
            &cfg,
            &empty_context(),
            true,
        );
        assert_eq!(request_id, Some(42));
    }

    #[test]
    fn process_message_echoes_request_id_on_decode_error_when_recoverable() {
        // Malformed *body* but the request_id at the top level is still
        // a parseable number — a multiplexing client must be able to
        // match the error reply back to its request.
        let cfg = configuration_with(&[], None);
        let (request_id, response) = process_message(
            br#"{"request_id":7,"action":"create"}"#,
            &cfg,
            &empty_context(),
            true,
        );
        assert_eq!(request_id, Some(7));
        assert!(matches!(response, ResponsePayload::Error(_)));
    }

    #[test]
    fn process_message_returns_none_request_id_when_payload_is_not_json() {
        let cfg = configuration_with(&[], None);
        let (request_id, _response) =
            process_message(b"not json at all", &cfg, &empty_context(), true);
        assert!(request_id.is_none());
    }

    #[test]
    fn process_message_returns_none_request_id_when_field_is_non_numeric() {
        // A client that sends `"request_id": "abc"` cannot be correlated
        // — we don't invent an id and we don't echo a non-number.
        let cfg = configuration_with(&[], None);
        let (request_id, _response) = process_message(
            br#"{"request_id":"abc","action":"create"}"#,
            &cfg,
            &empty_context(),
            true,
        );
        assert!(request_id.is_none());
    }

    #[test]
    fn protocol_version_in_list_stores_is_two() {
        let cfg = configuration_with(&["personal"], None);
        let response = list_stores_response(&cfg, &HostContext::default());
        assert_eq!(response.protocol_version, PROTOCOL_VERSION);
        assert_eq!(PROTOCOL_VERSION, 4);
    }

    // --- serialize_capped (review8 item D) --------------------------------

    #[test]
    fn serialize_capped_passes_a_normal_reply_through_unchanged() {
        let payload = ResponsePayload::Error(ErrorResponse {
            error: ErrorKind::UnknownStore,
            store: Some("personal".into()),
            hint: None,
            policy: None,
        });
        let bytes = serialize_capped(Some(7), &payload).expect("must serialize");
        let text = String::from_utf8(bytes.to_vec()).expect("valid utf8");
        assert!(text.contains(r#""request_id":7"#));
        assert!(text.contains(r#""error":"unknown_store""#));
    }

    #[test]
    fn serialize_capped_downgrades_an_oversized_reply_to_response_too_large() {
        crate::cli::i18n::init_for_tests();
        // A hint just past the limit pushes the serialized envelope over
        // MAX_MESSAGE_LEN. Writing it would get the connection killed by
        // the browser; the cap converts it into a small per-request
        // error that preserves the request_id correlation.
        let payload = ResponsePayload::Error(ErrorResponse {
            error: ErrorKind::HookFailed,
            store: Some("personal".into()),
            hint: Some("x".repeat(MAX_MESSAGE_LEN + 1)),
            policy: None,
        });
        let bytes = serialize_capped(Some(42), &payload).expect("fallback must serialize");
        assert!(
            bytes.len() <= MAX_MESSAGE_LEN,
            "fallback must fit the limit, got {} bytes",
            bytes.len()
        );
        let text = String::from_utf8(bytes.to_vec()).expect("valid utf8");
        assert!(text.contains(r#""error":"response_too_large""#));
        assert!(
            text.contains(r#""request_id":42"#),
            "the oversized reply's request_id must survive the downgrade so the extension can route the error"
        );
        assert!(text.contains("native-messaging limit"));
    }

    // --- redact_sensitive_paths / error_response (item F) ----------------

    use std::path::PathBuf;

    use crate::models::configuration::Identity;

    #[test]
    fn redact_sensitive_paths_returns_input_unchanged_when_no_path_appears() {
        let store = PathBuf::from("/home/alice/.local/share/pasejo/personal.age");
        let pairs: Vec<(&Path, &str)> = vec![(store.as_path(), STORE_PATH_PLACEHOLDER)];
        let input = "decryption failed: identity does not match recipients";
        assert_eq!(redact_sensitive_paths(input, &pairs), input);
    }

    #[test]
    fn redact_sensitive_paths_replaces_the_store_path() {
        let store = PathBuf::from("/home/alice/.local/share/pasejo/personal.age");
        let pairs: Vec<(&Path, &str)> = vec![(store.as_path(), STORE_PATH_PLACEHOLDER)];
        let input = format!("store file does not exist at {}", store.display());
        let redacted = redact_sensitive_paths(&input, &pairs);
        assert_eq!(redacted, "store file does not exist at <store>");
    }

    #[test]
    fn redact_sensitive_paths_replaces_every_occurrence_of_the_same_path() {
        let store = PathBuf::from("/data/personal.age");
        let pairs: Vec<(&Path, &str)> = vec![(store.as_path(), STORE_PATH_PLACEHOLDER)];
        let input = format!(
            "failed to open {} (path: {}, retrying via {} once)",
            store.display(),
            store.display(),
            store.display(),
        );
        let redacted = redact_sensitive_paths(&input, &pairs);
        // All three occurrences are replaced — a single hint can mention
        // the same path multiple times when the anyhow chain repeats the
        // context across layers.
        assert_eq!(
            redacted,
            "failed to open <store> (path: <store>, retrying via <store> once)"
        );
    }

    #[test]
    fn redact_sensitive_paths_replaces_identity_paths_with_a_distinct_placeholder() {
        let identity_a = PathBuf::from("/home/alice/.config/pasejo/identities/key.txt");
        let identity_b = PathBuf::from("/home/alice/.ssh/id_ed25519");
        let pairs: Vec<(&Path, &str)> = vec![
            (identity_a.as_path(), IDENTITY_PATH_PLACEHOLDER),
            (identity_b.as_path(), IDENTITY_PATH_PLACEHOLDER),
        ];
        let input = format!(
            "could not decrypt with {}; also tried {}",
            identity_a.display(),
            identity_b.display()
        );
        let redacted = redact_sensitive_paths(&input, &pairs);
        assert_eq!(
            redacted,
            "could not decrypt with <identity>; also tried <identity>"
        );
    }

    #[test]
    fn redact_sensitive_paths_applies_longest_first_so_a_nested_match_does_not_fragment_the_outer()
    {
        // Identity path lives inside the store path's directory. Without
        // longest-first ordering, replacing the identity path first
        // would mangle the surrounding string and the store match would
        // never fire on the now-fragmented input.
        let outer = PathBuf::from("/data/stores/personal/store.age");
        let inner = PathBuf::from("/data/stores/personal");
        let pairs: Vec<(&Path, &str)> = vec![
            (inner.as_path(), IDENTITY_PATH_PLACEHOLDER),
            (outer.as_path(), STORE_PATH_PLACEHOLDER),
        ];
        let input = format!("store {} inside dir {}", outer.display(), inner.display());
        let redacted = redact_sensitive_paths(&input, &pairs);
        assert_eq!(redacted, "store <store> inside dir <identity>");
    }

    #[test]
    fn redact_sensitive_paths_drops_empty_paths_so_default_registrations_do_not_carpet_bomb() {
        // `StoreRegistration::default()` has an empty `PathBuf`. The
        // replacement loop must not run with an empty needle — that
        // would match between every UTF-8 boundary and turn the input
        // into a sea of placeholders. The helper filters empties out.
        let empty = PathBuf::new();
        let pairs: Vec<(&Path, &str)> = vec![(empty.as_path(), STORE_PATH_PLACEHOLDER)];
        let input = "anyhow chain text";
        assert_eq!(redact_sensitive_paths(input, &pairs), input);
    }

    #[test]
    fn error_response_redacts_the_store_path_from_the_outgoing_hint() {
        let store_path = PathBuf::from("/data/personal.age");
        let mut reg = registration("personal");
        reg.path = store_path.clone();
        reg.identities = vec![Identity {
            file: PathBuf::from("/keys/personal.key"),
        }];
        let cfg = Configuration {
            stores: vec![reg.clone()],
            ..Configuration::default()
        };
        let err = anyhow::anyhow!("store file does not exist at {}", store_path.display());
        let payload = error_response(ErrorKind::StoreUnreachable, &cfg, &reg, &err);
        let ResponsePayload::Error(response) = payload else {
            panic!("expected error payload");
        };
        let hint = response.hint.expect("hint is always populated");
        assert!(
            !hint.contains("/data/personal.age"),
            "raw store path leaked: {hint}"
        );
        assert!(
            hint.contains("<store>"),
            "store placeholder missing: {hint}"
        );
        // The structured `store` field still carries the user-chosen
        // name — names are not filesystem leaks and the popup needs
        // them for routing.
        assert_eq!(response.store.as_deref(), Some("personal"));
    }

    #[test]
    fn error_response_redacts_identity_paths_combined_from_global_and_per_store_lists() {
        let identity_global = PathBuf::from("/keys/shared.key");
        let identity_local = PathBuf::from("/keys/personal.key");
        let mut reg = registration("personal");
        reg.path = PathBuf::from("/data/personal.age");
        reg.identities = vec![Identity {
            file: identity_local.clone(),
        }];
        let cfg = Configuration {
            stores: vec![reg.clone()],
            identities: vec![Identity {
                file: identity_global.clone(),
            }],
            ..Configuration::default()
        };
        let err = anyhow::anyhow!(
            "could not decrypt with {}; also tried {}",
            identity_global.display(),
            identity_local.display()
        );
        let payload = error_response(ErrorKind::IdentityLocked, &cfg, &reg, &err);
        let ResponsePayload::Error(response) = payload else {
            panic!("expected error payload");
        };
        let hint = response.hint.expect("hint is always populated");
        assert!(
            !hint.contains("/keys/shared.key"),
            "global identity leaked: {hint}"
        );
        assert!(
            !hint.contains("/keys/personal.key"),
            "per-store identity leaked: {hint}"
        );
        assert_eq!(hint.matches("<identity>").count(), 2);
    }

    #[test]
    fn open_store_for_read_reports_store_unreachable_while_the_store_lock_is_held() {
        crate::cli::i18n::init_for_tests();
        let temp = assert_fs::TempDir::new().unwrap();
        let store_path = temp.path().join("personal.age");
        std::fs::write(&store_path, b"locked").unwrap();
        let held = crate::commands::store_op::acquire_store_lock(&store_path).unwrap();

        let mut reg = registration("personal");
        reg.path = store_path;
        let cfg = Configuration {
            stores: vec![reg.clone()],
            ..Configuration::default()
        };
        let (tx, rx) = mpsc::channel();
        thread::spawn(move || {
            let kind = open_store_for_read(&cfg, &reg, true, &Fetch::Everything)
                .err()
                .map(|(kind, _)| kind);
            let _ = tx.send(kind);
        });

        let outcome = rx.recv_timeout(STORE_LOCK_WAIT * 2);
        drop(held);
        assert_eq!(outcome, Ok(Some(ErrorKind::StoreUnreachable)));
    }

    fn configuration_with_identity(
        temp: &assert_fs::TempDir,
        store_path: PathBuf,
    ) -> Configuration {
        let identity = age::x25519::Identity::generate();
        let identity_file = temp.path().join("identity");
        std::fs::write(
            &identity_file,
            age::secrecy::ExposeSecret::expose_secret(&identity.to_string()),
        )
        .unwrap();
        let mut reg = registration("personal");
        reg.path = store_path;
        Configuration {
            stores: vec![reg],
            identities: vec![Identity {
                file: identity_file,
            }],
            ..Configuration::default()
        }
    }

    fn open_store_for_read_error_kind(cfg: &Configuration) -> Option<ErrorKind> {
        open_store_for_read(cfg, &cfg.stores[0], true, &Fetch::Everything)
            .err()
            .map(|(kind, _)| kind)
    }

    #[test]
    fn open_store_for_read_reports_an_empty_store_file_as_store_unreachable() {
        crate::cli::i18n::init_for_tests();
        let temp = assert_fs::TempDir::new().unwrap();
        let store_path = temp.path().join("personal.age");
        std::fs::write(&store_path, b"").unwrap();
        let cfg = configuration_with_identity(&temp, store_path);
        assert_eq!(
            open_store_for_read_error_kind(&cfg),
            Some(ErrorKind::StoreUnreachable)
        );
    }

    #[cfg(unix)]
    #[test]
    fn open_store_for_read_reports_a_directory_at_the_store_path_as_store_unreachable() {
        crate::cli::i18n::init_for_tests();
        let temp = assert_fs::TempDir::new().unwrap();
        let store_path = temp.path().join("personal.age");
        std::fs::create_dir(&store_path).unwrap();
        let cfg = configuration_with_identity(&temp, store_path);
        assert_eq!(
            open_store_for_read_error_kind(&cfg),
            Some(ErrorKind::StoreUnreachable)
        );
    }

    #[test]
    fn open_store_for_read_reports_a_store_for_other_recipients_as_identity_locked() {
        crate::cli::i18n::init_for_tests();
        let temp = assert_fs::TempDir::new().unwrap();
        let store_path = temp.path().join("personal.age");
        let stranger = age::x25519::Identity::generate().to_public();
        let recipients: Vec<Box<dyn age::Recipient + Send>> = vec![Box::new(stranger)];
        crate::secrets::encrypt("", &store_path, &recipients).unwrap();
        let cfg = configuration_with_identity(&temp, store_path);
        assert_eq!(
            open_store_for_read_error_kind(&cfg),
            Some(ErrorKind::IdentityLocked)
        );
    }

    #[test]
    fn open_store_for_read_reports_a_store_that_is_not_toml_as_store_unreachable() {
        crate::cli::i18n::init_for_tests();
        let temp = assert_fs::TempDir::new().unwrap();
        let store_path = temp.path().join("personal.age");
        let cfg = configuration_with_identity(&temp, store_path.clone());
        let identity_text = std::fs::read_to_string(&cfg.identities[0].file).unwrap();
        let identity: age::x25519::Identity = identity_text.trim().parse().unwrap();
        let recipients: Vec<Box<dyn age::Recipient + Send>> = vec![Box::new(identity.to_public())];
        crate::secrets::encrypt("not = [toml", &store_path, &recipients).unwrap();
        assert_eq!(
            open_store_for_read_error_kind(&cfg),
            Some(ErrorKind::StoreUnreachable)
        );
    }

    // --- reveal --------------------------------------------------------------

    fn configuration_with_encrypted_store(
        temp: &assert_fs::TempDir,
        secrets: &[(&str, &str)],
    ) -> Configuration {
        let store_path = temp.path().join("personal.age");
        let cfg = configuration_with_identity(temp, store_path.clone());
        let identity_text = std::fs::read_to_string(&cfg.identities[0].file).unwrap();
        let identity: age::x25519::Identity = identity_text.trim().parse().unwrap();
        let recipients: Vec<Box<dyn age::Recipient + Send>> = vec![Box::new(identity.to_public())];
        let mut store = PasswordStore::default();
        for (name, value) in secrets {
            store
                .secrets
                .insert((*name).to_owned(), (*value).to_owned());
        }
        let plaintext = toml::to_string(&store).unwrap();
        crate::secrets::encrypt(&plaintext, &store_path, &recipients).unwrap();
        cfg
    }

    fn uri_and_username_context() -> HostContext {
        HostContext {
            uri_keys: crate::cli::constants::default_uri_keys(),
            username_keys: crate::cli::constants::default_username_keys(),
            ..HostContext::default()
        }
    }

    fn reveal_request(store: &str, name: &str, domain: &str) -> Request {
        Request::Reveal {
            store: store.to_owned(),
            name: name.to_owned(),
            origin: https(domain),
        }
    }

    fn https(domain: &str) -> PageOrigin {
        serde_json::from_value(serde_json::Value::String(format!("https://{domain}")))
            .expect("an https origin")
    }

    #[test]
    fn reveal_returns_the_credential_of_a_secret_matching_the_domain() {
        crate::cli::i18n::init_for_tests();
        let temp = assert_fs::TempDir::new().unwrap();
        let cfg = configuration_with_encrypted_store(
            &temp,
            &[("alice", "hunter2\nurl: https://example.com\nlogin: alice")],
        );
        let response = handle_request(
            &reveal_request("personal", "alice", "example.com"),
            &cfg,
            &uri_and_username_context(),
            true,
        );
        let ResponsePayload::Reveal(reveal) = response else {
            panic!("expected a reveal response, got {response:?}");
        };
        assert_eq!(reveal.credential.name, "alice");
        assert_eq!(reveal.credential.store, "personal");
        assert_eq!(reveal.credential.username, "alice");
        assert_eq!(reveal.credential.password, "hunter2");
    }

    #[test]
    fn reveal_reports_not_matched_for_a_secret_of_another_domain() {
        crate::cli::i18n::init_for_tests();
        let temp = assert_fs::TempDir::new().unwrap();
        let cfg = configuration_with_encrypted_store(
            &temp,
            &[("alice", "hunter2\nurl: https://example.com")],
        );
        let response = handle_request(
            &reveal_request("personal", "alice", "attacker.example.org"),
            &cfg,
            &uri_and_username_context(),
            true,
        );
        let ResponsePayload::Error(err) = response else {
            panic!("expected an error response, got {response:?}");
        };
        assert_eq!(err.error, ErrorKind::NotMatched);
        assert_eq!(err.store.as_deref(), Some("personal"));
        assert!(err.hint.is_none());
    }

    #[test]
    fn reveal_reports_a_missing_secret_like_a_mismatched_one() {
        crate::cli::i18n::init_for_tests();
        let temp = assert_fs::TempDir::new().unwrap();
        let cfg = configuration_with_encrypted_store(
            &temp,
            &[("alice", "hunter2\nurl: https://example.com")],
        );
        let response = handle_request(
            &reveal_request("personal", "carol", "example.com"),
            &cfg,
            &uri_and_username_context(),
            true,
        );
        let ResponsePayload::Error(err) = response else {
            panic!("expected an error response, got {response:?}");
        };
        assert_eq!(err.error, ErrorKind::NotMatched);
    }

    #[test]
    fn reveal_reports_an_unknown_store() {
        let cfg = configuration_with(&["personal"], None);
        let response = handle_request(
            &reveal_request("ghost", "alice", "example.com"),
            &cfg,
            &empty_context(),
            true,
        );
        let ResponsePayload::Error(err) = response else {
            panic!("expected an error response, got {response:?}");
        };
        assert_eq!(err.error, ErrorKind::UnknownStore);
        assert_eq!(err.store.as_deref(), Some("ghost"));
    }

    #[test]
    fn reveal_refuses_a_secret_whose_fill_policy_is_never() {
        crate::cli::i18n::init_for_tests();
        let temp = assert_fs::TempDir::new().unwrap();
        let cfg = configuration_with_encrypted_store(
            &temp,
            &[(
                "alice",
                "hunter2\nurl: https://example.com\npasejo-fill: never",
            )],
        );
        let response = handle_request(
            &reveal_request("personal", "alice", "example.com"),
            &cfg,
            &uri_and_username_context(),
            true,
        );
        let ResponsePayload::Error(err) = response else {
            panic!("expected an error response, got {response:?}");
        };
        assert_eq!(err.error, ErrorKind::NotMatched);
    }

    #[test]
    fn reveal_refuses_a_sibling_host_under_the_exact_host_policy() {
        crate::cli::i18n::init_for_tests();
        let temp = assert_fs::TempDir::new().unwrap();
        let cfg = configuration_with_encrypted_store(
            &temp,
            &[(
                "alice",
                "hunter2\nurl: https://login.example.com\npasejo-fill: exact-host",
            )],
        );
        let context = uri_and_username_context();
        let sibling = handle_request(
            &reveal_request("personal", "alice", "www.example.com"),
            &cfg,
            &context,
            true,
        );
        assert!(
            matches!(&sibling, ResponsePayload::Error(err) if err.error == ErrorKind::NotMatched),
            "{sibling:?}"
        );
        let exact = handle_request(
            &reveal_request("personal", "alice", "login.example.com"),
            &cfg,
            &context,
            true,
        );
        assert!(matches!(exact, ResponsePayload::Reveal(_)), "{exact:?}");
    }

    #[test]
    fn query_omits_never_secrets_and_flags_confirm_secrets() {
        crate::cli::i18n::init_for_tests();
        let temp = assert_fs::TempDir::new().unwrap();
        let cfg = configuration_with_encrypted_store(
            &temp,
            &[
                (
                    "alice",
                    "hunter2\nurl: https://example.com\npasejo-confirm: always",
                ),
                (
                    "bob",
                    "hunter3\nurl: https://example.com\npasejo-fill: never",
                ),
            ],
        );
        let response = handle_request(
            &Request::Query {
                origin: https("example.com"),
                store: None,
            },
            &cfg,
            &uri_and_username_context(),
            true,
        );
        let ResponsePayload::Query(query) = response else {
            panic!("expected a query response, got {response:?}");
        };
        assert_eq!(query.results.len(), 1);
        assert_eq!(query.results[0].name, "alice");
        assert!(query.results[0].confirm);
    }

    fn logging_context(temp: &assert_fs::TempDir) -> HostContext {
        HostContext {
            caller: Some("chrome-extension://abcdefgh/".into()),
            release_log: Some(ReleaseLog::new(temp.path().join("releases.jsonl"))),
            ..uri_and_username_context()
        }
    }

    #[test]
    fn reveal_records_the_release_without_the_secret() {
        crate::cli::i18n::init_for_tests();
        let temp = assert_fs::TempDir::new().unwrap();
        let cfg = configuration_with_encrypted_store(
            &temp,
            &[("alice", "hunter2\nurl: https://example.com\nlogin: alice")],
        );
        let context = logging_context(&temp);
        let response = handle_request(
            &reveal_request("personal", "alice", "example.com"),
            &cfg,
            &context,
            true,
        );
        assert!(
            matches!(response, ResponsePayload::Reveal(_)),
            "{response:?}"
        );
        let log = context.release_log.as_ref().unwrap();
        let entries = log.read().unwrap();
        assert_eq!(entries.releases.len(), 1);
        let release = &entries.releases[0];
        assert_eq!(release.domain, "example.com");
        assert_eq!(release.origin.as_deref(), Some("https://example.com"));
        assert_eq!(release.store, "personal");
        assert_eq!(release.name, "alice");
        assert_eq!(
            release.caller.as_deref(),
            Some("chrome-extension://abcdefgh/")
        );
        let raw = std::fs::read_to_string(log.path()).unwrap();
        assert!(!raw.contains("hunter2"), "{raw}");
    }

    #[test]
    fn query_and_refused_reveal_record_nothing() {
        crate::cli::i18n::init_for_tests();
        let temp = assert_fs::TempDir::new().unwrap();
        let cfg = configuration_with_encrypted_store(
            &temp,
            &[("alice", "hunter2\nurl: https://example.com")],
        );
        let context = logging_context(&temp);
        handle_request(
            &Request::Query {
                origin: https("example.com"),
                store: None,
            },
            &cfg,
            &context,
            true,
        );
        handle_request(
            &reveal_request("personal", "alice", "example.org"),
            &cfg,
            &context,
            true,
        );
        let entries = context.release_log.as_ref().unwrap().read().unwrap();
        assert!(entries.releases.is_empty());
    }

    #[test]
    fn reveal_withholds_the_credential_when_the_release_cannot_be_recorded() {
        crate::cli::i18n::init_for_tests();
        let temp = assert_fs::TempDir::new().unwrap();
        let cfg = configuration_with_encrypted_store(
            &temp,
            &[("alice", "hunter2\nurl: https://example.com")],
        );
        let log_path = temp.path().join("releases.jsonl");
        std::fs::create_dir(&log_path).unwrap();
        let context = HostContext {
            release_log: Some(ReleaseLog::new(log_path)),
            ..uri_and_username_context()
        };
        let response = handle_request(
            &reveal_request("personal", "alice", "example.com"),
            &cfg,
            &context,
            true,
        );
        let ResponsePayload::Error(err) = response else {
            panic!("expected an error response, got {response:?}");
        };
        assert_eq!(err.error, ErrorKind::ReleaseLogFailed);
        assert_eq!(err.store.as_deref(), Some("personal"));
        let hint = err.hint.unwrap();
        assert!(hint.contains("release log"), "{hint}");
        assert!(!hint.contains(temp.path().to_str().unwrap()), "{hint}");
    }

    #[test]
    fn query_returns_metadata_without_the_password() {
        crate::cli::i18n::init_for_tests();
        let temp = assert_fs::TempDir::new().unwrap();
        let cfg = configuration_with_encrypted_store(
            &temp,
            &[("alice", "hunter2\nurl: https://example.com")],
        );
        let (_, response) = process_message(
            br#"{"action":"query","origin":"https://example.com"}"#,
            &cfg,
            &uri_and_username_context(),
            true,
        );
        let bytes = serialize_capped(None, &response).unwrap();
        let text = String::from_utf8(bytes.to_vec()).unwrap();
        assert!(text.contains(r#""name":"alice""#), "{text}");
        assert!(!text.contains("hunter2"), "{text}");
    }

    #[test]
    fn error_response_leaves_non_path_diagnostic_text_intact() {
        // The redaction is targeted at filesystem paths — error category
        // text, hook stderr, and similar diagnostic content must come
        // through unchanged so the user can act on it.
        let mut reg = registration("personal");
        reg.path = PathBuf::from("/data/personal.age");
        let cfg = Configuration {
            stores: vec![reg.clone()],
            ..Configuration::default()
        };
        let err = anyhow::anyhow!("pull hook returned exit code 42");
        let payload = error_response(ErrorKind::HookFailed, &cfg, &reg, &err);
        let ResponsePayload::Error(response) = payload else {
            panic!("expected error payload");
        };
        let hint = response.hint.expect("hint is always populated");
        assert_eq!(hint, "pull hook returned exit code 42");
    }

    // --- passkeys -----------------------------------------------------------

    const ORIGIN: &str = "https://login.example.com";

    fn new_passkey(rp_id: &str) -> Passkey {
        Passkey::generate(
            rp_id,
            &b64(&[9; 16]),
            "alice@example.com",
            "Alice",
            ES256,
            1,
        )
        .unwrap()
    }

    /// A store file encrypted to one generated identity, which is also its
    /// only recipient, holding `store`'s secrets and passkeys.
    fn configuration_with_store(
        temp: &assert_fs::TempDir,
        mut store: PasswordStore,
    ) -> Configuration {
        let cfg = configuration_with_identity(temp, temp.path().join("personal.age"));
        let identity_text = std::fs::read_to_string(&cfg.identities[0].file).unwrap();
        let identity: age::x25519::Identity = identity_text.trim().parse().unwrap();
        store
            .recipients
            .push(crate::models::password_store::Recipient {
                name: "me".into(),
                public_key: identity.to_public().to_string(),
            });
        encrypt_store(&cfg.stores[0], &store).unwrap();
        cfg
    }

    fn store_with_passkeys(passkeys: &[(&str, Passkey)], logins: &[(&str, &str)]) -> PasswordStore {
        let mut store = PasswordStore::default();
        for (name, passkey) in passkeys {
            store.passkeys.insert((*name).to_owned(), passkey.clone());
        }
        for (name, secret) in logins {
            store
                .secrets
                .insert((*name).to_owned(), (*secret).to_owned());
        }
        store
    }

    fn read_back(cfg: &Configuration) -> PasswordStore {
        let Ok(file) = read_store_file(&cfg.stores[0]) else {
            panic!("the store file does not read");
        };
        decrypt_with_host_identities(cfg, &cfg.stores[0], &file).unwrap()
    }

    fn passkey_get(name: &str, origin: &str, rp_id: &str) -> Request {
        Request::PasskeyGet(PasskeyGetRequest {
            store: "personal".into(),
            name: name.into(),
            origin: origin.into(),
            rp_id: rp_id.into(),
            client_data_hash: crate::browser::protocol::ClientDataHash(
                pasejo_protocol::encoding::sha256(b"client data"),
            ),
            user_verification: Requirement::Discouraged,
            allow_credentials: vec![],
            prf: None,
        })
    }

    fn passkey_create(name: &str) -> PasskeyCreateRequest {
        PasskeyCreateRequest {
            store: "personal".into(),
            name: name.into(),
            origin: ORIGIN.into(),
            rp_id: "example.com".into(),
            user_handle: b64(&[3; 16]),
            user_name: "alice@example.com".into(),
            user_display_name: "Alice".into(),
            algorithms: vec![-8, ES256],
            exclude_credentials: vec![],
            user_verification: Requirement::Discouraged,
            prf: None,
        }
    }

    fn error_kind(response: &ResponsePayload) -> Option<ErrorKind> {
        match response {
            ResponsePayload::Error(err) => Some(err.error),
            _ => None,
        }
    }

    #[test]
    fn passkey_query_lists_the_rp_s_passkeys_without_key_material() {
        crate::cli::i18n::init_for_tests();
        let temp = assert_fs::TempDir::new().unwrap();
        let passkey = new_passkey("example.com");
        let cfg = configuration_with_store(
            &temp,
            store_with_passkeys(
                &[
                    ("example", passkey.clone()),
                    ("other", new_passkey("example.org")),
                ],
                &[("example", "hunter2\npasejo-confirm: always")],
            ),
        );
        let (_, response) = process_message(
            br#"{"action":"passkey_query","origin":"https://login.example.com","rp_id":"example.com"}"#,
            &cfg,
            &empty_context(),
            true,
        );
        let ResponsePayload::PasskeyQuery(query) = &response else {
            panic!("expected a passkey query response, got {response:?}");
        };
        assert_eq!(query.passkeys.len(), 1);
        assert_eq!(query.passkeys[0].name, "example");
        assert_eq!(query.passkeys[0].credential_id, passkey.credential_id);
        assert!(query.passkeys[0].confirm);
        let text = String::from_utf8(serialize_capped(None, &response).unwrap().to_vec()).unwrap();
        assert!(!text.contains(&passkey.key), "{text}");
        assert!(!text.contains(&passkey.user_handle), "{text}");
        assert!(!text.contains("hunter2"), "{text}");
    }

    #[test]
    fn passkey_query_names_lookalikes_when_nothing_matches() {
        crate::cli::i18n::init_for_tests();
        let temp = assert_fs::TempDir::new().unwrap();
        let cfg = configuration_with_store(
            &temp,
            store_with_passkeys(&[("example", new_passkey("example.com"))], &[]),
        );
        let response = handle_request(
            &Request::PasskeyQuery {
                origin: "https://examp1e.com".into(),
                rp_id: "examp1e.com".into(),
                store: None,
                allow_credentials: vec![],
            },
            &cfg,
            &empty_context(),
            true,
        );
        let ResponsePayload::PasskeyQuery(query) = response else {
            panic!("expected a passkey query response, got {response:?}");
        };
        assert!(query.passkeys.is_empty());
        assert_eq!(query.lookalikes, ["example.com"]);
    }

    #[test]
    fn passkey_requests_for_an_rp_outside_the_origin_are_refused_before_the_store_opens() {
        let cfg = configuration_with(&["personal"], None);
        let query = handle_request(
            &Request::PasskeyQuery {
                origin: "https://attacker.example".into(),
                rp_id: "example.com".into(),
                store: None,
                allow_credentials: vec![],
            },
            &cfg,
            &empty_context(),
            true,
        );
        assert_eq!(error_kind(&query), Some(ErrorKind::OriginMismatch));
        let get = handle_request(
            &passkey_get("example", "http://example.com", "example.com"),
            &cfg,
            &empty_context(),
            true,
        );
        assert_eq!(error_kind(&get), Some(ErrorKind::OriginMismatch));
        let mut create = passkey_create("example");
        create.rp_id = "com".into();
        let create = handle_request(
            &Request::PasskeyCreate(create),
            &cfg,
            &empty_context(),
            true,
        );
        assert_eq!(error_kind(&create), Some(ErrorKind::OriginMismatch));
    }

    #[test]
    fn passkey_get_signs_without_the_key_and_records_the_assertion() {
        use p256::ecdsa::signature::Verifier as _;
        use p256::pkcs8::DecodePublicKey as _;
        crate::cli::i18n::init_for_tests();
        let temp = assert_fs::TempDir::new().unwrap();
        let passkey = new_passkey("example.com");
        let cfg = configuration_with_store(
            &temp,
            store_with_passkeys(&[("example", passkey.clone())], &[]),
        );
        let context = logging_context(&temp);
        let response = handle_request(
            &passkey_get("example", ORIGIN, "example.com"),
            &cfg,
            &context,
            true,
        );
        let ResponsePayload::PasskeyGet(get) = &response else {
            panic!("expected a passkey get response, got {response:?}");
        };
        let assertion = &get.assertion;
        assert_eq!(assertion.credential_id, passkey.credential_id);
        assert_eq!(assertion.user_handle, passkey.user_handle);
        let data = pasejo_protocol::encoding::unb64(&assertion.authenticator_data).unwrap();
        assert_eq!(
            data[..32],
            pasejo_protocol::encoding::sha256(b"example.com")
        );
        assert_eq!(data[32] & 0x04, 0, "UV without verification");
        let mut message = data;
        message.extend(pasejo_protocol::encoding::sha256(b"client data"));
        let signature = p256::ecdsa::Signature::from_der(
            &pasejo_protocol::encoding::unb64(&assertion.signature).unwrap(),
        )
        .unwrap();
        let public =
            p256::ecdsa::VerifyingKey::from_public_key_der(&passkey.public_key_der().unwrap())
                .unwrap();
        assert!(public.verify(&message, &signature).is_ok());
        let text = String::from_utf8(serialize_capped(None, &response).unwrap().to_vec()).unwrap();
        assert!(!text.contains(&passkey.key), "{text}");

        let log = context.release_log.as_ref().unwrap();
        let entries = log.read().unwrap();
        assert_eq!(entries.releases.len(), 1);
        let release = &entries.releases[0];
        assert_eq!(
            release.kind,
            crate::browser::release_log::ReleaseKind::Passkey
        );
        assert_eq!(release.domain, "example.com");
        assert_eq!(release.origin.as_deref(), Some(ORIGIN));
        assert_eq!(release.name, "example");
        assert_eq!(
            release.caller.as_deref(),
            Some("chrome-extension://abcdefgh/")
        );
        let raw = std::fs::read_to_string(log.path()).unwrap();
        assert!(!raw.contains(&passkey.key), "{raw}");
    }

    #[test]
    fn passkey_get_refuses_what_the_query_would_not_offer_and_records_nothing() {
        crate::cli::i18n::init_for_tests();
        let temp = assert_fs::TempDir::new().unwrap();
        let cfg = configuration_with_store(
            &temp,
            store_with_passkeys(
                &[
                    ("example", new_passkey("example.com")),
                    ("never", new_passkey("example.com")),
                    ("exact", new_passkey("example.com")),
                ],
                &[
                    ("never", "pw\npasejo-fill: never"),
                    ("exact", "pw\npasejo-fill: exact-host"),
                ],
            ),
        );
        let context = logging_context(&temp);
        for request in [
            passkey_get("example", "https://example.org", "example.org"),
            passkey_get("ghost", ORIGIN, "example.com"),
            passkey_get("never", ORIGIN, "example.com"),
            passkey_get("exact", ORIGIN, "example.com"),
        ] {
            let response = handle_request(&request, &cfg, &context, true);
            assert_eq!(
                error_kind(&response),
                Some(ErrorKind::NotMatched),
                "{request:?}"
            );
        }
        let exact = handle_request(
            &passkey_get("exact", "https://example.com", "example.com"),
            &cfg,
            &context,
            true,
        );
        assert!(matches!(exact, ResponsePayload::PasskeyGet(_)), "{exact:?}");
        let entries = context.release_log.as_ref().unwrap().read().unwrap();
        assert_eq!(entries.releases.len(), 1);
    }

    #[test]
    fn passkey_get_withholds_the_assertion_when_it_cannot_be_recorded() {
        crate::cli::i18n::init_for_tests();
        let temp = assert_fs::TempDir::new().unwrap();
        let cfg = configuration_with_store(
            &temp,
            store_with_passkeys(&[("example", new_passkey("example.com"))], &[]),
        );
        let log_path = temp.path().join("releases.jsonl");
        std::fs::create_dir(&log_path).unwrap();
        let context = HostContext {
            release_log: Some(ReleaseLog::new(log_path)),
            ..HostContext::default()
        };
        let response = handle_request(
            &passkey_get("example", ORIGIN, "example.com"),
            &cfg,
            &context,
            true,
        );
        assert_eq!(error_kind(&response), Some(ErrorKind::ReleaseLogFailed));
    }

    #[test]
    fn passkey_get_refuses_a_client_data_hash_that_is_not_32_bytes() {
        let cfg = configuration_with(&["personal"], None);
        for hash in ["", "AQID", "not base64!"] {
            let message = format!(
                r#"{{"action":"passkey_get","request_id":4,"store":"personal","name":"a","origin":"https://example.com","rp_id":"example.com","client_data_hash":"{hash}"}}"#
            );
            let (request_id, response) =
                process_message(message.as_bytes(), &cfg, &empty_context(), true);
            assert_eq!(request_id, Some(4));
            assert_eq!(
                error_kind(&response),
                Some(ErrorKind::DecodeError),
                "{hash}"
            );
        }
    }

    #[test]
    fn passkey_create_writes_the_passkey_before_answering_its_registration() {
        crate::cli::i18n::init_for_tests();
        let temp = assert_fs::TempDir::new().unwrap();
        let cfg = configuration_with_store(&temp, store_with_passkeys(&[], &[("example", "pw")]));
        let response = handle_request(
            &Request::PasskeyCreate(passkey_create("example")),
            &cfg,
            &empty_context(),
            true,
        );
        let ResponsePayload::PasskeyCreate(created) = &response else {
            panic!("expected a passkey create response, got {response:?}");
        };
        let registration = &created.registration;
        assert_eq!(registration.store, "personal");
        assert_eq!(registration.public_key_algorithm, ES256);
        let stored = read_back(&cfg);
        let passkey = &stored.passkeys["example"];
        assert_eq!(passkey.rp_id, "example.com");
        assert_eq!(passkey.user_handle, b64(&[3; 16]));
        assert_eq!(passkey.user_name, "alice@example.com");
        assert_eq!(registration.credential_id, passkey.credential_id);
        assert_eq!(
            registration.public_key,
            b64(&passkey.public_key_der().unwrap())
        );
        assert_eq!(
            registration.attestation_object,
            b64(&passkey.attestation_object(false).unwrap())
        );
        assert_eq!(stored.secrets["example"], "pw");
        let text = String::from_utf8(serialize_capped(None, &response).unwrap().to_vec()).unwrap();
        assert!(!text.contains(&passkey.key), "{text}");
    }

    #[test]
    fn passkey_create_uses_the_first_algorithm_the_relying_party_offers_that_pasejo_creates() {
        use pasejo_protocol::passkey::{ML_DSA_65, ML_DSA_87};
        crate::cli::i18n::init_for_tests();
        for (algorithms, expected) in [
            (vec![ML_DSA_87, ML_DSA_65, ES256], ML_DSA_87),
            (vec![-8, ML_DSA_65, ES256], ML_DSA_65),
            (vec![ES256, ML_DSA_87], ES256),
        ] {
            let temp = assert_fs::TempDir::new().unwrap();
            let cfg = configuration_with_store(&temp, store_with_passkeys(&[], &[]));
            let mut request = passkey_create("example");
            request.algorithms = algorithms;
            let response = handle_request(
                &Request::PasskeyCreate(request),
                &cfg,
                &empty_context(),
                true,
            );
            let ResponsePayload::PasskeyCreate(created) = &response else {
                panic!("expected a passkey create response, got {response:?}");
            };
            assert_eq!(created.registration.public_key_algorithm, expected);
            let stored = read_back(&cfg);
            let passkey = &stored.passkeys["example"];
            assert_eq!(passkey.algorithm, expected);
            assert_eq!(passkey.check(), Ok(()));
        }
    }

    #[test]
    fn passkey_create_refuses_and_writes_nothing() {
        crate::cli::i18n::init_for_tests();
        let temp = assert_fs::TempDir::new().unwrap();
        let existing = new_passkey("example.com");
        let cfg = configuration_with_store(
            &temp,
            store_with_passkeys(&[("taken", existing.clone())], &[]),
        );
        let before = std::fs::read(cfg.stores[0].path()).unwrap();
        let mut excluded = passkey_create("new");
        excluded.exclude_credentials = vec![existing.credential_id.clone()];
        let mut taken = passkey_create("taken");
        taken.exclude_credentials = vec!["AQ".into()];
        let mut rsa_only = passkey_create("new");
        rsa_only.algorithms = vec![-257];
        let mut bad_handle = passkey_create("new");
        bad_handle.user_handle = String::new();
        let unnamed = passkey_create(" ");
        for (request, kind) in [
            (excluded, ErrorKind::CredentialExcluded),
            (taken, ErrorKind::PasskeyExists),
            (rsa_only, ErrorKind::AlgorithmUnsupported),
            (bad_handle, ErrorKind::DecodeError),
            (unnamed, ErrorKind::DecodeError),
        ] {
            let response = handle_request(
                &Request::PasskeyCreate(request),
                &cfg,
                &empty_context(),
                true,
            );
            assert_eq!(error_kind(&response), Some(kind));
        }
        assert_eq!(std::fs::read(cfg.stores[0].path()).unwrap(), before);
    }

    #[test]
    fn passkey_create_respects_the_store_s_passkey_setting() {
        crate::cli::i18n::init_for_tests();
        let temp = assert_fs::TempDir::new().unwrap();
        let mut shared = PasswordStore::default();
        shared
            .recipients
            .push(crate::models::password_store::Recipient {
                name: "bob".into(),
                public_key: age::x25519::Identity::generate().to_public().to_string(),
            });
        let cfg = configuration_with_store(&temp, shared);
        let refused = handle_request(
            &Request::PasskeyCreate(passkey_create("example")),
            &cfg,
            &empty_context(),
            true,
        );
        let ResponsePayload::Error(err) = &refused else {
            panic!("expected an error response, got {refused:?}");
        };
        assert_eq!(err.error, ErrorKind::PasskeysRefused);
        assert!(
            err.hint
                .as_deref()
                .unwrap()
                .contains("passkey setting allow")
        );
        assert!(read_back(&cfg).passkeys.is_empty());

        let mut allowed = read_back(&cfg);
        allowed.settings.passkeys = Some(true);
        encrypt_store(&cfg.stores[0], &allowed).unwrap();
        let created = handle_request(
            &Request::PasskeyCreate(passkey_create("example")),
            &cfg,
            &empty_context(),
            true,
        );
        assert!(
            matches!(created, ResponsePayload::PasskeyCreate(_)),
            "{created:?}"
        );
        assert_eq!(read_back(&cfg).passkeys.len(), 1);
    }

    #[test]
    fn list_stores_announces_the_passkey_actions() {
        let cfg = configuration_with(&["personal"], None);
        let response = list_stores_response(&cfg, &HostContext::default());
        assert_eq!(
            response.features,
            ["passkeys", "passkeys-ml-dsa", "passkeys-prf"]
        );
    }

    // --- user verification --------------------------------------------------

    use crate::browser::verification::Outcome;
    use crate::browser::verification::fake::Fake;

    fn verifying_context(temp: &assert_fs::TempDir, verifier: &Arc<Fake>) -> HostContext {
        HostContext {
            verifier: Some(verifier.clone() as Arc<dyn UserVerifier>),
            ..logging_context(temp)
        }
    }

    fn uv_flag(authenticator_data: &str) -> bool {
        pasejo_protocol::encoding::unb64(authenticator_data).unwrap()[32] & 0x04 != 0
    }

    #[test]
    fn list_stores_announces_user_verification_only_while_a_verifier_is_available() {
        let cfg = configuration_with(&["personal"], None);
        for (available, features) in [
            (
                true,
                vec![
                    "passkeys",
                    "passkeys-ml-dsa",
                    "passkeys-prf",
                    USER_VERIFICATION,
                ],
            ),
            (false, vec!["passkeys", "passkeys-ml-dsa", "passkeys-prf"]),
        ] {
            let context = HostContext {
                verifier: Some(Arc::new(Fake::new(available, Outcome::Verified))),
                ..HostContext::default()
            };
            assert_eq!(list_stores_response(&cfg, &context).features, features);
        }
    }

    #[test]
    fn passkey_get_sets_uv_after_the_person_verified() {
        crate::cli::i18n::init_for_tests();
        let temp = assert_fs::TempDir::new().unwrap();
        let cfg = configuration_with_store(
            &temp,
            store_with_passkeys(&[("example", new_passkey("example.com"))], &[]),
        );
        let verifier = Arc::new(Fake::new(true, Outcome::Verified));
        let context = verifying_context(&temp, &verifier);
        let mut request = passkey_get("example", ORIGIN, "example.com");
        if let Request::PasskeyGet(request) = &mut request {
            request.user_verification = Requirement::Required;
        }
        let response = handle_request(&request, &cfg, &context, true);
        let ResponsePayload::PasskeyGet(get) = &response else {
            panic!("expected a passkey get response, got {response:?}");
        };
        assert!(uv_flag(&get.assertion.authenticator_data));
        assert_eq!(verifier.asked(), 1);
        let entries = context.release_log.as_ref().unwrap().read().unwrap();
        assert_eq!(entries.releases.len(), 1);
    }

    #[test]
    fn passkey_get_refuses_when_verification_is_cancelled_failed_or_unavailable() {
        crate::cli::i18n::init_for_tests();
        let temp = assert_fs::TempDir::new().unwrap();
        let cfg = configuration_with_store(
            &temp,
            store_with_passkeys(&[("example", new_passkey("example.com"))], &[]),
        );
        for (verifier, requirement, kind) in [
            (
                Fake::new(true, Outcome::Cancelled),
                Requirement::Required,
                ErrorKind::UserVerificationCancelled,
            ),
            (
                Fake::new(true, Outcome::Cancelled),
                Requirement::Preferred,
                ErrorKind::UserVerificationCancelled,
            ),
            (
                Fake::new(true, Outcome::Failed),
                Requirement::Required,
                ErrorKind::UserVerificationFailed,
            ),
            (
                Fake::new(false, Outcome::Verified),
                Requirement::Required,
                ErrorKind::UserVerificationUnavailable,
            ),
        ] {
            let verifier = Arc::new(verifier);
            let context = verifying_context(&temp, &verifier);
            let mut request = passkey_get("example", ORIGIN, "example.com");
            if let Request::PasskeyGet(request) = &mut request {
                request.user_verification = requirement;
            }
            let response = handle_request(&request, &cfg, &context, true);
            assert_eq!(error_kind(&response), Some(kind), "{verifier:?}");
            let entries = context.release_log.as_ref().unwrap().read().unwrap();
            assert!(entries.releases.is_empty(), "{verifier:?}");
        }
    }

    #[test]
    fn passkey_get_asks_nobody_for_a_passkey_it_would_not_sign_with() {
        crate::cli::i18n::init_for_tests();
        let temp = assert_fs::TempDir::new().unwrap();
        let cfg = configuration_with_store(
            &temp,
            store_with_passkeys(&[("example", new_passkey("example.com"))], &[]),
        );
        let verifier = Arc::new(Fake::new(true, Outcome::Verified));
        let context = verifying_context(&temp, &verifier);
        let mut request = passkey_get("ghost", ORIGIN, "example.com");
        if let Request::PasskeyGet(request) = &mut request {
            request.user_verification = Requirement::Required;
        }
        let response = handle_request(&request, &cfg, &context, true);
        assert_eq!(error_kind(&response), Some(ErrorKind::NotMatched));
        assert_eq!(verifier.asked(), 0);
    }

    #[test]
    fn passkey_get_signs_preferred_requests_without_uv_where_nobody_can_verify() {
        crate::cli::i18n::init_for_tests();
        let temp = assert_fs::TempDir::new().unwrap();
        let cfg = configuration_with_store(
            &temp,
            store_with_passkeys(&[("example", new_passkey("example.com"))], &[]),
        );
        let verifier = Arc::new(Fake::new(false, Outcome::Verified));
        let context = verifying_context(&temp, &verifier);
        let mut request = passkey_get("example", ORIGIN, "example.com");
        if let Request::PasskeyGet(request) = &mut request {
            request.user_verification = Requirement::Preferred;
        }
        let response = handle_request(&request, &cfg, &context, true);
        let ResponsePayload::PasskeyGet(get) = &response else {
            panic!("expected a passkey get response, got {response:?}");
        };
        assert!(!uv_flag(&get.assertion.authenticator_data));
        assert_eq!(verifier.asked(), 0);
    }

    fn prf_values_of(first: &[u8], second: Option<&[u8]>) -> prf::Values {
        prf::Values {
            first: first.to_vec(),
            second: second.map(<[u8]>::to_vec),
        }
    }

    /// A `passkey_get` of `example` with `input`, whose relying party
    /// discourages verification.
    fn prf_get(input: prf::Request, allow_credentials: Vec<String>) -> Request {
        let mut request = passkey_get("example", ORIGIN, "example.com");
        if let Request::PasskeyGet(request) = &mut request {
            request.prf = Some(input);
            request.allow_credentials = allow_credentials;
        }
        request
    }

    fn eval(values: prf::Values) -> prf::Request {
        prf::Request {
            eval: Some(values),
            ..prf::Request::default()
        }
    }

    #[test]
    fn passkey_get_verifies_the_person_and_releases_the_prf_outputs() {
        crate::cli::i18n::init_for_tests();
        let temp = assert_fs::TempDir::new().unwrap();
        let passkey = new_passkey("example.com").with_new_prf();
        let cfg = configuration_with_store(
            &temp,
            store_with_passkeys(&[("example", passkey.clone())], &[]),
        );
        let verifier = Arc::new(Fake::new(true, Outcome::Verified));
        let context = verifying_context(&temp, &verifier);
        let values = prf_values_of(b"one", Some(b"two"));
        let request = prf_get(eval(values.clone()), vec![passkey.credential_id.clone()]);
        let response = handle_request(&request, &cfg, &context, true);
        assert_eq!(verifier.asked(), 1);
        let json = serde_json::to_value(&response).unwrap();
        let outputs = passkey.evaluate_prf(&values, true).unwrap();
        assert_eq!(
            json["assertion"]["prf"],
            serde_json::json!({"results": {
                "first": b64(&*outputs.first),
                "second": b64(&*outputs.second.unwrap()),
            }})
        );
        assert!(uv_flag(
            json["assertion"]["authenticator_data"].as_str().unwrap()
        ));
        let entries = context.release_log.as_ref().unwrap().read().unwrap();
        assert_eq!(entries.releases.len(), 1);
        assert!(entries.releases[0].prf);
        let logged = serde_json::to_string(&entries.releases[0]).unwrap();
        assert!(!logged.contains(&b64(&*outputs.first)), "{logged}");
    }

    #[test]
    fn passkey_get_releases_no_prf_outputs_without_verification() {
        crate::cli::i18n::init_for_tests();
        let temp = assert_fs::TempDir::new().unwrap();
        let cfg = configuration_with_store(
            &temp,
            store_with_passkeys(
                &[("example", new_passkey("example.com").with_new_prf())],
                &[],
            ),
        );
        for (verifier, kind) in [
            (
                Fake::new(true, Outcome::Cancelled),
                ErrorKind::UserVerificationCancelled,
            ),
            (
                Fake::new(false, Outcome::Verified),
                ErrorKind::UserVerificationUnavailable,
            ),
        ] {
            let context = verifying_context(&temp, &Arc::new(verifier));
            let request = prf_get(eval(prf_values_of(b"one", None)), vec![]);
            let response = handle_request(&request, &cfg, &context, true);
            assert_eq!(error_kind(&response), Some(kind));
            let entries = context.release_log.as_ref().unwrap().read().unwrap();
            assert!(entries.releases.is_empty());
        }
    }

    #[test]
    fn passkey_get_answers_no_results_and_asks_nobody_without_secret_or_inputs() {
        crate::cli::i18n::init_for_tests();
        let input = eval(prf_values_of(b"one", None));
        for (passkey, input) in [
            (new_passkey("example.com"), input),
            (
                new_passkey("example.com").with_new_prf(),
                prf::Request::default(),
            ),
        ] {
            let temp = assert_fs::TempDir::new().unwrap();
            let cfg = configuration_with_store(
                &temp,
                store_with_passkeys(&[("example", passkey.clone())], &[]),
            );
            let verifier = Arc::new(Fake::new(true, Outcome::Verified));
            let context = verifying_context(&temp, &verifier);
            let response = handle_request(&prf_get(input, vec![]), &cfg, &context, true);
            let json = serde_json::to_value(&response).unwrap();
            assert_eq!(json["assertion"]["prf"], serde_json::json!({}));
            assert_eq!(verifier.asked(), 0);
            let entries = context.release_log.as_ref().unwrap().read().unwrap();
            assert!(!entries.releases[0].prf);
            // An assertion never gives a stored passkey a secret.
            assert_eq!(read_back(&cfg).passkeys["example"].prf, passkey.prf);
        }
    }

    #[test]
    fn passkey_requests_refuse_prf_inputs_webauthn_refuses_and_credentials_not_allowed() {
        crate::cli::i18n::init_for_tests();
        let temp = assert_fs::TempDir::new().unwrap();
        let passkey = new_passkey("example.com").with_new_prf();
        let cfg = configuration_with_store(
            &temp,
            store_with_passkeys(&[("example", passkey.clone())], &[]),
        );
        let verifier = Arc::new(Fake::new(true, Outcome::Verified));
        let context = verifying_context(&temp, &verifier);
        let by_credential = prf::Request {
            eval: None,
            eval_by_credential: [("AQ".to_owned(), prf_values_of(b"one", None))].into(),
        };
        let mut create = passkey_create("new");
        create.prf = Some(by_credential.clone());
        for (request, expected) in [
            (
                prf_get(by_credential.clone(), vec![]),
                serde_json::json!({"error": "prf_not_supported"}),
            ),
            (
                prf_get(by_credential, vec![passkey.credential_id.clone()]),
                serde_json::json!({"error": "prf_syntax_error"}),
            ),
            (
                Request::PasskeyCreate(create),
                serde_json::json!({"error": "prf_not_supported"}),
            ),
            (
                prf_get(prf::Request::default(), vec!["AQ".into()]),
                serde_json::json!({"error": "not_matched", "store": "personal"}),
            ),
        ] {
            let response = handle_request(&request, &cfg, &context, true);
            assert_eq!(serde_json::to_value(&response).unwrap(), expected);
        }
        assert_eq!(verifier.asked(), 0);
        assert_eq!(read_back(&cfg).passkeys.len(), 1);
    }

    #[test]
    fn passkey_create_stores_a_prf_secret_only_when_asked() {
        crate::cli::i18n::init_for_tests();
        let temp = assert_fs::TempDir::new().unwrap();
        let cfg = configuration_with_store(&temp, PasswordStore::default());
        let mut with_prf = passkey_create("with");
        with_prf.prf = Some(prf::Request::default());
        for (request, expected) in [
            (with_prf, Some(serde_json::json!({"enabled": true}))),
            (passkey_create("without"), None),
        ] {
            let name = request.name.clone();
            let response = handle_request(
                &Request::PasskeyCreate(request),
                &cfg,
                &empty_context(),
                true,
            );
            let json = serde_json::to_value(&response).unwrap();
            assert!(json["registration"]["credential_id"].is_string(), "{json}");
            assert_eq!(json["registration"].get("prf"), expected.as_ref());
            let stored = read_back(&cfg).passkeys[&name].prf.clone();
            assert_eq!(stored.is_some(), expected.is_some());
            assert!(stored.is_none_or(|prf| !json.to_string().contains(&prf.with_uv)));
        }
    }

    #[test]
    fn passkey_create_sets_uv_after_the_person_verified() {
        crate::cli::i18n::init_for_tests();
        let temp = assert_fs::TempDir::new().unwrap();
        let cfg = configuration_with_store(&temp, PasswordStore::default());
        let verifier = Arc::new(Fake::new(true, Outcome::Verified));
        let mut request = passkey_create("example");
        request.user_verification = Requirement::Required;
        let response = handle_request(
            &Request::PasskeyCreate(request),
            &cfg,
            &verifying_context(&temp, &verifier),
            true,
        );
        let ResponsePayload::PasskeyCreate(created) = &response else {
            panic!("expected a passkey create response, got {response:?}");
        };
        assert!(uv_flag(&created.registration.authenticator_data));
        let passkey = &read_back(&cfg).passkeys["example"];
        assert_eq!(
            created.registration.attestation_object,
            b64(&passkey.attestation_object(true).unwrap())
        );
        assert_eq!(verifier.asked(), 1);
    }

    #[test]
    fn passkey_create_writes_nothing_when_verification_is_not_passed() {
        crate::cli::i18n::init_for_tests();
        let temp = assert_fs::TempDir::new().unwrap();
        let cfg = configuration_with_store(&temp, PasswordStore::default());
        let before = std::fs::read(cfg.stores[0].path()).unwrap();
        for (verifier, kind) in [
            (
                Fake::new(true, Outcome::Cancelled),
                ErrorKind::UserVerificationCancelled,
            ),
            (
                Fake::new(true, Outcome::Failed),
                ErrorKind::UserVerificationFailed,
            ),
            (
                Fake::new(false, Outcome::Verified),
                ErrorKind::UserVerificationUnavailable,
            ),
        ] {
            let verifier = Arc::new(verifier);
            let mut request = passkey_create("example");
            request.user_verification = Requirement::Required;
            let response = handle_request(
                &Request::PasskeyCreate(request),
                &cfg,
                &verifying_context(&temp, &verifier),
                true,
            );
            assert_eq!(error_kind(&response), Some(kind), "{verifier:?}");
        }
        assert_eq!(std::fs::read(cfg.stores[0].path()).unwrap(), before);
    }
}
