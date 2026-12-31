// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! One installation of a pasejo app as a device of one organization.
//!
//! The device keeps the verified membership log, the session and the index
//! pins in [`Device::state`], which the app stores encrypted. Store keys are
//! opened by [`Device::unlock`] and live only in memory until
//! [`Device::lock`]. Secret values are fetched per read; while the
//! organization allows offline reads, each fetched value is also sealed to
//! the device into an offline copy, which [`Device::unlock`] opens when the
//! server cannot be reached and whose reads are reported on reconnection.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use pasejo_client::Unavailable;
use pasejo_client::keys::KeyRing;
use pasejo_client::passkey::PasskeyCeremony;
use pasejo_client::session::AppLogin;
use pasejo_client::store::{Changes, Kind, Snapshot, concurrent_change};
use pasejo_client::tls::KeyExchange;
use pasejo_client::transport::{Clock, system_clock};
use pasejo_client::{Client, DeviceIdentity, Session};
use pasejo_protocol::api::{self, EnrollmentStatus, ErrorCode, OfflineRead};
use pasejo_protocol::attestation::DeviceAttestation;
use pasejo_protocol::device::DeviceKind;
use pasejo_protocol::encoding::{Hash, b64};
use pasejo_protocol::envelope::{Envelope, PublicKey, Signer};
use pasejo_protocol::log::{OrgLog, PolicySetting, Settings, StoreRole, StoreState};
use pasejo_protocol::policy::{Action, ClientFacts, Policy, Protection};
use pasejo_protocol::store::{ObjectPlain, Pin, StoreSettings};
use pasejo_protocol::{Id, Millis};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use crate::audit::{AuditTrust, audit_error};
use crate::authenticator::{self, covers};
use crate::error::{EmergencyRefusal, InvalidReason, MobileError, PasskeyRefusal, WriteRefusal};
use crate::files::{FileStores, SaveOutcome};
use crate::fill::{self, DomainVerifier, FillCredential, FillRequest, QueryResult, Source};
use crate::founding::{Founding, FoundingRefusal, FoundingRequestState};
use crate::keys::{DecryptionIdentity, DeviceSigner, Shared};
use crate::offline::{self, Record};
use crate::otp::{TotpCode, now_seconds, totp_at, totp_text_at};
use crate::policy::{DeviceTier, PolicyEntry, PolicyView};

/// The state's format. Version 1 states hold Ed25519 signing keys, which
/// this release does not restore.
const STATE_VERSION: u32 = 2;
const TIMEOUT: Duration = Duration::from_secs(30);
/// How long a relying party that names no timeout accepts a registration,
/// in milliseconds.
const SIGN_UP_WINDOW: u64 = 300_000;
/// How often a write is tried while other writers keep moving the store.
const WRITE_ATTEMPTS: usize = 3;

/// What the server says about itself. A person can sign in when `oidc` or
/// `passkeys` is set; a server offering neither has no browser sign-in.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ServerInfo {
    pub version: String,
    /// The server's composite checkpoint key, as unpadded base64url of its
    /// bytes.
    pub checkpoint_key: String,
    /// Whether the server signs people in at an identity provider.
    pub oidc: bool,
    /// Whether the server signs people in with passkeys on its own pages.
    pub passkeys: bool,
    /// When the server's emergency window closes, in milliseconds since the
    /// Unix epoch, while one is open. Only then does
    /// [`Device::emergency_sign_in`] work.
    #[uniffi(default = None)]
    pub emergency_until: Option<u64>,
}

impl ServerInfo {
    fn new(info: api::ServerInfo, checkpoint_key: String) -> Self {
        Self {
            version: info.version,
            checkpoint_key,
            oidc: info.oidc,
            passkeys: info.passkeys,
            emergency_until: info.emergency_until,
        }
    }
}

fn no_checkpoint_key() -> MobileError {
    MobileError::verification("no checkpoint key is pinned")
}

fn foreign_checkpoint_key() -> MobileError {
    MobileError::verification("the server's checkpoint key differs from the pinned one")
}

/// How the app takes part in a passkey ceremony as its own WebAuthn client.
/// Every platform's app passes its own origin; nothing else differs.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PasskeyClient {
    /// The app's WebAuthn origin, which the server must list among its app
    /// origins: on Android `android:apk-key-hash:` and the base64url
    /// SHA-256 of the app's signing certificate.
    pub origin: String,
    /// One of the server's `[apps] redirect_uris`. The ceremony ends with a
    /// redirect to it, which the core exchanges itself; nothing opens it.
    pub redirect_uri: String,
    /// Whether the app verified the person for this ceremony, with a
    /// biometric or the device credential. The server requires it.
    pub user_verified: bool,
}

/// An account created with a passkey.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PasskeySignUp {
    /// The account's identifier, which an operator grants founding to.
    pub account: String,
    /// The recovery codes, which the server shows only this once.
    pub recovery_codes: Vec<String>,
}

/// A passkey sign-up waiting for [`Device::finish_passkey_sign_up`].
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PendingPasskeySignUp {
    /// The file store and the name the passkey is kept under.
    pub store: String,
    pub name: String,
    /// Until when the server accepts the registration, in milliseconds
    /// since the Unix epoch: the relying party's timeout after the options
    /// were fetched, five minutes on a pasejo server.
    pub expires: u64,
}

/// What [`Device::begin_passkey_sign_up`] asks the app to do: write the
/// save's bytes, report them with [`FileStores::committed`] and finish the
/// sign-up. A save other than [`SaveOutcome::Write`] starts nothing.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PasskeySignUpStart {
    pub save: SaveOutcome,
    pub pending: Option<PendingPasskeySignUp>,
}

/// Whether the organization has approved this device yet.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Record)]
pub struct Enrollment {
    pub pending: bool,
    pub active: bool,
}

/// The organization as its verified membership log describes it.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct OrgInfo {
    pub name: String,
    /// Whether this device is an active device of the organization.
    pub active: bool,
    /// Whether the organization allows offline copies of values.
    pub offline_reads: bool,
}

/// A store this device opened, with its entry names.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct StoreView {
    pub id: String,
    pub label: String,
    pub secrets: Vec<String>,
    pub otp: Vec<String>,
    /// Whether a write to the store would be attempted now: the same check
    /// every write runs before it sends anything, so a store shown as
    /// writable is refused only by the server or a concurrent change.
    pub writable: bool,
}

#[derive(Serialize, Deserialize)]
struct StoredSession {
    token: String,
    expires: Millis,
    user: Option<Id>,
}

#[derive(Serialize, Deserialize)]
struct State {
    version: u32,
    server: String,
    device: Id,
    label: String,
    signing_key: PublicKey,
    recipient: String,
    checkpoint_key: Option<String>,
    org: Option<Id>,
    genesis: Option<Hash>,
    session: Option<StoredSession>,
    log: Vec<Envelope>,
    pins: BTreeMap<Id, Pin>,
    /// Values sealed to this device while the organization allows offline
    /// reads.
    #[serde(default)]
    offline: Vec<Record>,
    /// Reads from the offline copy the server has not accepted yet.
    #[serde(default)]
    journal: BTreeMap<Id, Vec<OfflineRead>>,
    /// The sign-in in progress. It is kept with the state because the
    /// system may end the app while the browser is in front.
    #[serde(default)]
    login: Option<PendingLogin>,
    /// The passkey sign-up in progress. It is kept with the state because
    /// the system may end the app between saving the passkey and finishing
    /// the sign-up.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    sign_up: Option<PendingSignUp>,
    /// How the device keys are protected, as the device declares when it
    /// enrolls.
    #[serde(default)]
    protection: Option<Protection>,
    /// The hardware attestation of the device keys, which goes into the
    /// enrollment.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    attestation: Option<DeviceAttestation>,
    /// The server operator's policy layer, as the server last published it,
    /// so it also holds while the server cannot be reached.
    #[serde(default)]
    operator: BTreeMap<String, PolicySetting>,
    /// What the last verification of each audit chain accepted, by chain
    /// name, which the next one holds the server to. It outlives a
    /// sign-out: it holds no secret, and an account's chain is named after
    /// its user.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    audit: BTreeMap<String, AuditTrust>,
}

/// An app sign-in in progress, as [`AppLogin`] without its URL.
#[derive(Serialize, Deserialize)]
struct PendingLogin {
    verifier: String,
    state: String,
}

/// A passkey sign-up between [`Device::begin_passkey_sign_up`] and
/// [`Device::finish_passkey_sign_up`]. It holds the signed registration,
/// which carries the passkey's public key only; the private key is in the
/// store's save.
#[derive(Serialize, Deserialize)]
struct PendingSignUp {
    /// The app sign-in the ceremony ends with.
    verifier: String,
    state: String,
    /// The server's sealed ceremony.
    token: String,
    /// The registration, as JSON.
    credential: String,
    credential_id: String,
    store: String,
    name: String,
    expires: u64,
    /// The created account's recovery codes and the redirect that signs
    /// this device in, once the server accepted the registration and until
    /// the sign-in succeeds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    registered: Option<Registered>,
    /// Whether every refusal of the registration means that no account
    /// holds the passkey: set by this process's begin, and cleared by an
    /// attempt whose answer did not arrive and by a restore, after which
    /// an earlier attempt may have reached the server.
    #[serde(skip)]
    confirmed: bool,
}

#[derive(Serialize, Deserialize)]
struct Registered {
    recovery_codes: Vec<String>,
    redirect: String,
}

impl PendingSignUp {
    fn view(&self) -> PendingPasskeySignUp {
        PendingPasskeySignUp {
            store: self.store.clone(),
            name: self.name.clone(),
            expires: self.expires,
        }
    }
}

impl Drop for State {
    fn drop(&mut self) {
        if let Some(session) = &mut self.session {
            session.token.zeroize();
        }
        if let Some(login) = &mut self.login {
            login.verifier.zeroize();
        }
        if let Some(sign_up) = &mut self.sign_up {
            sign_up.verifier.zeroize();
            sign_up.token.zeroize();
            if let Some(registered) = &mut sign_up.registered {
                registered.recovery_codes.zeroize();
                registered.redirect.zeroize();
            }
        }
    }
}

struct Opened {
    ring: KeyRing,
    snapshot: Snapshot,
}

struct Inner {
    client: Client,
    state: State,
    log: Option<OrgLog>,
    stores: BTreeMap<Id, Opened>,
    /// The opened offline copy, used instead of `stores` while the server
    /// cannot be reached.
    offline: Option<offline::Opened>,
    /// The policy layer of the phone's managed configuration.
    device_layer: Policy,
    /// When the stores were last unlocked.
    unlocked_at: Option<Millis>,
    clock: Clock,
    /// The classic group the last handshake that settled on one chose.
    classic: Arc<Mutex<Option<String>>>,
}

/// A pasejo app installation.
#[derive(uniffi::Object)]
pub struct Device {
    inner: Mutex<Inner>,
}

/// Accepts `https` URLs, and `http` only for the loopback interface, which
/// tests reach through a forwarded port.
fn check_server_url(url: &str) -> Result<String, MobileError> {
    let url = url.trim().trim_end_matches('/');
    let parsed =
        ureq::http::Uri::try_from(url).map_err(|_| MobileError::invalid(InvalidReason::NotAUrl))?;
    let loopback = matches!(parsed.host(), Some("localhost" | "127.0.0.1" | "[::1]"));
    let allowed = match parsed.scheme_str() {
        Some("https") => true,
        Some("http") => loopback,
        _ => false,
    };
    if !allowed || parsed.host().is_none_or(str::is_empty) {
        return Err(MobileError::invalid(InvalidReason::ServerNotHttps));
    }
    if parsed.query().is_some() || parsed.path() != "/" && !parsed.path().is_empty() {
        return Err(MobileError::invalid(InvalidReason::ServerWithPath));
    }
    Ok(url.to_owned())
}

/// The host of the server at `url`, as [`check_server_url`] accepted it.
fn server_host(url: &str) -> String {
    ureq::http::Uri::try_from(url)
        .ok()
        .and_then(|uri| uri.host().map(ToOwned::to_owned))
        .unwrap_or_default()
}

/// A client error of a passkey ceremony. The server answers a passkey or
/// origin it does not accept as `unauthorized`, which elsewhere means an
/// ended session.
fn passkey_error(error: pasejo_client::Error) -> MobileError {
    if error.is(ErrorCode::Unauthorized) || error.is(ErrorCode::ClassicPasskey) {
        PasskeyRefusal::NotAccepted.into()
    } else {
        error.into()
    }
}

pub fn parse_id(text: &str) -> Result<Id, MobileError> {
    text.trim()
        .parse()
        .map_err(|_| MobileError::invalid(InvalidReason::NotAnIdentifier))
}

/// A certificate chain as a device attestation carries it: base64 DER.
fn encode_chain(chain: &[Vec<u8>]) -> Vec<String> {
    chain.iter().map(|der| STANDARD.encode(der)).collect()
}

/// Every key exchange, recording a classic one in `classic` for
/// [`Device::classic_key_exchange`].
fn observing(classic: &Arc<Mutex<Option<String>>>) -> KeyExchange {
    let classic = Arc::clone(classic);
    KeyExchange::Observed(Arc::new(move |group| {
        *classic
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(format!("{group:?}"));
    }))
}

fn client_for(
    state: &State,
    signer: Arc<dyn Signer>,
    roots: &[Vec<u8>],
    classic: &Arc<Mutex<Option<String>>>,
) -> Client {
    let identity = DeviceIdentity {
        id: state.device,
        signer,
        kind: DeviceKind::Age,
        recipient: state.recipient.clone(),
        label: state.label.clone(),
        protection: state.protection,
        attestation: state.attestation.clone(),
    };
    let mut client = Client::with_roots(&state.server, identity, system_clock(), TIMEOUT, roots)
        .identify_as(pasejo_protocol::api::ClientKind::Mobile)
        .key_exchange(&observing(classic));
    if let Some(session) = &state.session {
        client.set_session(Some(Session {
            token: zeroize::Zeroizing::new(session.token.clone()),
            expires: session.expires,
            user: session.user,
        }));
    }
    client
}

impl Device {
    fn lock_inner(&self) -> MutexGuard<'_, Inner> {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

impl Inner {
    /// The policy in force under `log`: the organization's, merged with the
    /// device layer and the operator's.
    fn merged(&self, log: &OrgLog) -> Policy {
        Policy::merge(&[
            Policy::from_log(log),
            self.device_layer.clone(),
            Policy::operator(&self.state.operator),
        ])
    }

    /// The policy in force: under the verified log, or the cached one while
    /// the server cannot be reached.
    fn policy(&self) -> Policy {
        self.log.as_ref().map_or_else(
            || {
                let cached = self.org().ok().and_then(|(_, genesis)| {
                    OrgLog::replay(self.state.log.clone())
                        .ok()
                        .filter(|log| log.genesis_hash() == genesis)
                });
                cached.map_or_else(
                    || {
                        Policy::merge(&[
                            self.device_layer.clone(),
                            Policy::operator(&self.state.operator),
                        ])
                    },
                    |log| self.merged(&log),
                )
            },
            |log| self.merged(log),
        )
    }

    fn facts(&self) -> ClientFacts {
        ClientFacts {
            kind: pasejo_protocol::api::ClientKind::Mobile,
            version: crate::policy::version(),
            protection: self.state.protection.unwrap_or(Protection::File),
            machine: false,
        }
    }

    /// Refuses `action` when the policy in force forbids it.
    fn decide(&self, action: Action) -> Result<(), MobileError> {
        self.policy()
            .decide(action, &self.facts())
            .map_err(|denial| MobileError::Policy {
                denial: crate::policy::denial(denial),
            })
    }

    /// Whether the stores have been open longer than `unlock_max_seconds`
    /// allows.
    fn expired(&self) -> bool {
        let now = (self.clock)();
        if let (Some(at), Some(max)) = (self.unlocked_at, self.policy().unlock_max_seconds) {
            now.saturating_sub(at) > Millis::from(max) * 1000
        } else {
            false
        }
    }

    /// Locks the stores once they have been open longer than
    /// `unlock_max_seconds` allows.
    fn expire(&mut self) -> Result<(), MobileError> {
        if self.expired() {
            self.stores.clear();
            self.offline = None;
            self.unlocked_at = None;
            return Err(MobileError::Locked);
        }
        Ok(())
    }

    /// Refuses `action` on a value while the stores are locked, after the
    /// unlock period ended, or when the policy forbids it.
    fn release(&mut self, action: Action) -> Result<(), MobileError> {
        self.expire()?;
        self.decide(action)
    }

    const fn org(&self) -> Result<(Id, Hash), MobileError> {
        match (self.state.org, self.state.genesis) {
            (Some(org), Some(genesis)) => Ok((org, genesis)),
            _ => Err(MobileError::invalid(InvalidReason::NotJoined)),
        }
    }

    /// Parses the organization and genesis to join, refusing others than
    /// the ones this device joined.
    fn joinable(&self, org: &str, genesis: &str) -> Result<(Id, Hash), MobileError> {
        let org = parse_id(org)?;
        let genesis: Hash = genesis
            .trim()
            .parse()
            .map_err(|_| MobileError::invalid(InvalidReason::NotAFingerprint))?;
        if self.state.org.is_some_and(|joined| joined != org)
            || self.state.genesis.is_some_and(|pinned| pinned != genesis)
        {
            return Err(MobileError::invalid(InvalidReason::OtherOrganization));
        }
        Ok((org, genesis))
    }

    /// Enrolls this device and pins the organization. It is pinned only
    /// once the server knows this device, because the app takes a pinned
    /// organization to mean joined and never joins again; a failed join
    /// stays retryable.
    fn enroll_and_pin(&mut self, org: Id, genesis: Hash) -> Result<Enrollment, MobileError> {
        let enrollment = self.enroll_once(org, genesis)?;
        self.state.org = Some(org);
        self.state.genesis = Some(genesis);
        Ok(enrollment)
    }

    /// This device's enrollment in `org`, neither pending nor active when
    /// the server knows none.
    fn known_enrollment(&self, org: Id) -> Result<EnrollmentStatus, MobileError> {
        match self.client.enrollment_status(org) {
            Ok(status) => Ok(status),
            Err(error) if error.is(ErrorCode::NotFound) => Ok(EnrollmentStatus {
                pending: false,
                active: false,
            }),
            Err(error) => Err(error.into()),
        }
    }

    /// Enrolls this device in `org` unless the organization already knows
    /// it, and returns its enrollment.
    fn enroll_once(&mut self, org: Id, genesis: Hash) -> Result<Enrollment, MobileError> {
        let status = self.known_enrollment(org)?;
        let status = if status.active || status.pending {
            status
        } else if self.resume(org, genesis) {
            self.client.enrollment_status(org)?
        } else {
            self.client.enroll(org)?;
            self.client.enrollment_status(org)?
        };
        Ok(Enrollment {
            pending: status.pending,
            active: status.active,
        })
    }

    /// Takes over the identifier of the active device that holds this
    /// installation's keys, as one does that forgot its server and was set
    /// up again with the same keys, and returns whether it found one. The
    /// server identifies a session by its signing key and refuses to enroll
    /// a key an active device holds, so without this such an installation
    /// could not join again. A log the server does not hand out or that
    /// does not verify against `genesis` leaves the decision to enrolling.
    fn resume(&mut self, org: Id, genesis: Hash) -> bool {
        let Some(user) = self.state.session.as_ref().and_then(|session| session.user) else {
            return false;
        };
        let Ok(log) = self.client.fetch_log(org, None, Some(genesis)) else {
            return false;
        };
        let Some(device) = log
            .state()
            .devices_of(user)
            .find(|device| {
                device.signing_key == self.state.signing_key
                    && device.recipient == self.state.recipient
            })
            .map(|device| device.id)
        else {
            return false;
        };
        self.state.device = device;
        self.client.device.id = device;
        true
    }

    /// Keeps a session the signer just claimed.
    fn remember_session(&mut self, session: &Session) {
        self.state.session = Some(StoredSession {
            token: session.token.to_string(),
            expires: session.expires,
            user: session.user,
        });
    }

    fn forget(&mut self) {
        self.stores.clear();
        self.offline = None;
        self.state.login = None;
    }

    /// Converts a client error, and drops the session and every opened key
    /// when the server no longer accepts the session, as it does once the
    /// device is revoked.
    fn checked<T>(&mut self, result: pasejo_client::Result<T>) -> Result<T, MobileError> {
        result.map_err(|error| {
            let error = MobileError::from(error);
            if error == MobileError::NotSignedIn {
                self.end_session();
            }
            error
        })
    }

    /// Drops the session and every opened key.
    fn end_session(&mut self) {
        self.forget();
        self.state.session = None;
        self.client.set_session(None);
    }

    /// Replaces the device's recipient with `identity`'s and its attestation
    /// with `attestation`, and forgets everything sealed to the old one.
    fn change_keys(
        &mut self,
        identity: &DecryptionIdentity,
        attestation: Option<DeviceAttestation>,
    ) -> Result<(), MobileError> {
        let recipient = identity.recipient();
        let mut log = self.fetch_log()?.clone();
        self.client
            .change_keys(&mut log, &recipient, attestation.clone())?;
        self.state.log = log.entries().to_vec();
        self.log = Some(log);
        self.state.recipient = recipient;
        self.state.attestation = attestation;
        self.state.offline.clear();
        self.stores.clear();
        Ok(())
    }

    fn fetch_log(&mut self) -> Result<&OrgLog, MobileError> {
        let (org, genesis) = self.org()?;
        let known = self
            .log
            .take()
            .or_else(|| OrgLog::replay(self.state.log.clone()).ok())
            .filter(|log| log.genesis_hash() == genesis);
        let fetched = self.client.fetch_log(org, known, Some(genesis));
        let log = self.checked(fetched)?;
        self.state.log = log.entries().to_vec();
        if log.state().active_device(self.state.device).is_none() {
            self.stores.clear();
            self.state.offline.clear();
        }
        if !self.merged(&log).offline_reads {
            self.state.offline.clear();
        }
        // The copy keeps only stores whose keys the log still gives this
        // device, so a store deleted or no longer granted does not open
        // from it once the server is out of reach.
        let (device, now) = (self.state.device, self.client.now());
        let state = log.state();
        self.state
            .offline
            .retain(|record| state.entitled(record.store, now).full.contains(&device));
        Ok(self.log.insert(log))
    }

    fn known_log(&mut self) -> Result<&OrgLog, MobileError> {
        if self.log.is_some() {
            return self.log.as_ref().ok_or(MobileError::Locked);
        }
        self.fetch_log()
    }

    /// Fetches the store's current index, refusing one older than the pin.
    /// The log cached since the unlock ends before the log head an index
    /// written after a later log entry names, so such an index is checked
    /// once more against the current log.
    fn fresh(&mut self, store: Id) -> Result<&Opened, MobileError> {
        let mut fetched = self.index(store)?;
        if matches!(
            fetched,
            Err(pasejo_client::Error::Protocol(
                pasejo_protocol::Error::UnknownLogHead
            ))
        ) {
            self.fetch_log()?;
            fetched = self.index(store)?;
        }
        let snapshot = self.checked(fetched)?;
        if let Some(pin) = snapshot.pin() {
            self.state.pins.insert(store, pin);
        }
        let opened = self.stores.get_mut(&store).ok_or(MobileError::NotFound)?;
        opened.snapshot = snapshot;
        Ok(opened)
    }

    fn index(&self, store: Id) -> Result<pasejo_client::Result<Snapshot>, MobileError> {
        let log = self.log.as_ref().ok_or(MobileError::Locked)?;
        let opened = self.stores.get(&store).ok_or(MobileError::NotFound)?;
        Ok(self
            .client
            .index(log, &opened.ring, self.state.pins.get(&store).copied()))
    }

    fn object(&mut self, store: Id, kind: Kind, name: &str) -> Result<ObjectPlain, MobileError> {
        self.fresh(store)?;
        let log = self.log.as_ref().ok_or(MobileError::Locked)?;
        let opened = self.stores.get(&store).ok_or(MobileError::NotFound)?;
        let known = match kind {
            Kind::Secret => opened.snapshot.plain.secrets.contains_key(name),
            Kind::Otp => opened.snapshot.plain.otp.contains_key(name),
            Kind::Passkey => opened.snapshot.plain.passkeys.contains_key(name),
        };
        if !known {
            return Err(MobileError::NotFound);
        }
        let key = (kind, name.to_owned());
        let mut values = self.client.objects(
            log,
            &opened.ring,
            &opened.snapshot,
            std::slice::from_ref(&key),
        )?;
        values.remove(&key).ok_or(MobileError::NotFound)
    }

    /// Whether the cached log, verified against the pinned genesis, lets
    /// this device read the offline copy it holds.
    fn offline_allowed(&self) -> bool {
        let Ok((_, genesis)) = self.org() else {
            return false;
        };
        !self.state.offline.is_empty()
            && OrgLog::replay(self.state.log.clone())
                .ok()
                .filter(|log| log.genesis_hash() == genesis)
                .is_some_and(|log| {
                    self.merged(&log).offline_reads
                        && log.state().active_device(self.state.device).is_some()
                })
    }

    /// Adds a value fetched from the server to the offline copy while the
    /// organization allows offline reads.
    fn remember(
        &mut self,
        store: Id,
        kind: Kind,
        name: &str,
        object: &ObjectPlain,
    ) -> Result<(), MobileError> {
        let allowed = self
            .log
            .as_ref()
            .is_some_and(|log| self.merged(log).offline_reads);
        // A passkey's key never goes into the offline copy.
        if !allowed || kind == Kind::Passkey {
            return Ok(());
        }
        let plain = &self
            .stores
            .get(&store)
            .ok_or(MobileError::NotFound)?
            .snapshot
            .plain;
        let entry = match kind {
            Kind::Secret => plain.secrets.get(name),
            Kind::Otp => plain.otp.get(name),
            Kind::Passkey => None,
        }
        .ok_or(MobileError::NotFound)?;
        let record = offline::seal(
            &self.state.recipient,
            store,
            entry.id,
            entry.version,
            &offline::Plain {
                label: plain.label.clone(),
                settings: plain.settings.clone(),
                name: name.to_owned(),
                object: object.clone(),
            },
        )?;
        offline::upsert(&mut self.state.offline, record);
        Ok(())
    }

    /// Reads one value from the server, or from the opened offline copy,
    /// journaling the read for the audit log.
    fn read(&mut self, store: Id, kind: Kind, name: &str) -> Result<ObjectPlain, MobileError> {
        if let Some(opened) = &self.offline {
            let copy = opened.stores.get(&store).ok_or(MobileError::NotFound)?;
            // The offline copy holds secrets and one-time passwords only.
            let entry = match kind {
                Kind::Secret => copy.secrets.get(name),
                Kind::Otp => copy.otp.get(name),
                Kind::Passkey => None,
            }
            .ok_or(MobileError::NotFound)?;
            let (id, version, object) = (entry.id, entry.version, opened.value(entry)?);
            let time = self.client.now();
            self.state
                .journal
                .entry(store)
                .or_default()
                .push(OfflineRead { id, version, time });
            return Ok(object);
        }
        self.known_log()?;
        let object = self.object(store, kind, name)?;
        self.remember(store, kind, name, &object)?;
        Ok(object)
    }

    /// The label and settings of an opened store, and whether it holds a
    /// one-time password named `name`.
    fn store_meta(
        &self,
        store: Id,
        name: &str,
    ) -> Result<(String, StoreSettings, bool), MobileError> {
        if let Some(opened) = &self.offline {
            let copy = opened.stores.get(&store).ok_or(MobileError::NotFound)?;
            return Ok((
                copy.label.clone(),
                copy.settings.clone(),
                copy.otp.contains_key(name),
            ));
        }
        let plain = &self
            .stores
            .get(&store)
            .ok_or(MobileError::NotFound)?
            .snapshot
            .plain;
        Ok((
            plain.label.clone(),
            plain.settings.clone(),
            plain.otp.contains_key(name),
        ))
    }

    /// The lookup texts of every opened store: from the server, where it
    /// records one lookup per store, or from the offline copy, where
    /// matching reads the text below each secret's password line as the
    /// lookup object holds it.
    fn lookups(&mut self) -> Result<Vec<Source>, MobileError> {
        if let Some(opened) = &self.offline {
            let mut sources = Vec::new();
            for (store, copy) in &opened.stores {
                let mut texts = BTreeMap::new();
                for (name, entry) in &copy.secrets {
                    if let ObjectPlain::Secret { secret } = &opened.value(entry)? {
                        texts.insert(name.clone(), fill::lookup_text(secret).to_owned());
                    }
                }
                sources.push(Source {
                    store: store.to_string(),
                    label: copy.label.clone(),
                    settings: copy.settings.clone(),
                    texts,
                });
            }
            return Ok(sources);
        }
        if self.stores.is_empty() {
            return Err(MobileError::Locked);
        }
        let stores: Vec<Id> = self.stores.keys().copied().collect();
        let mut sources = Vec::new();
        for store in stores {
            self.fresh(store)?;
            let log = self.log.as_ref().ok_or(MobileError::Locked)?;
            let opened = self.stores.get(&store).ok_or(MobileError::NotFound)?;
            let lookup = self.client.lookup(log, &opened.ring, &opened.snapshot)?;
            sources.push(Source {
                store: store.to_string(),
                label: opened.snapshot.plain.label.clone(),
                settings: opened.snapshot.plain.settings.clone(),
                texts: lookup.secrets.clone(),
            });
        }
        Ok(sources)
    }

    /// Reports the journaled offline reads. The server refuses a report
    /// as a whole when it refuses one of its reads, so a refused report is
    /// sent again one read at a time, and only the reads the server
    /// refuses, such as reads outside the periods the log allowed, are
    /// dropped. Reads that could not be sent stay.
    fn report_journal(&mut self, log: &OrgLog) {
        for (store, reads) in std::mem::take(&mut self.state.journal) {
            let unsent: Vec<OfflineRead> =
                match self.client.report_offline_reads(log, store, &reads) {
                    Ok(()) => Vec::new(),
                    Err(pasejo_client::Error::Transport(_)) => reads,
                    Err(_) if reads.len() == 1 => Vec::new(),
                    Err(_) => reads
                        .into_iter()
                        .filter(|read| {
                            matches!(
                                self.client.report_offline_reads(
                                    log,
                                    store,
                                    std::slice::from_ref(read)
                                ),
                                Err(pasejo_client::Error::Transport(_))
                            )
                        })
                        .collect(),
                };
            if !unsent.is_empty() {
                self.state.journal.insert(store, unsent);
            }
        }
    }

    /// Locks the stores once the unlock period ended, then refuses a write
    /// to `store` as [`Self::may_write`] does.
    fn writable(&mut self, store: Id) -> Result<(), MobileError> {
        self.expire()?;
        self.may_write(store)
    }

    /// Refuses a write to `store` while locked, after the unlock period
    /// ended, while the stores are open from the offline copy, from a
    /// release older than the policy requires, and unless the verified log
    /// gives the person a writer grant on the store. The server checks the
    /// grant again, so the local check only spares a request it refuses.
    /// It is the only write check, behind both every write and
    /// [`StoreView::writable`], so the two cannot disagree.
    fn may_write(&self, store: Id) -> Result<(), MobileError> {
        if self.expired() {
            return Err(MobileError::Locked);
        }
        if self.offline.is_some() {
            return Err(WriteRefusal::Offline.into());
        }
        if let Some(minimum) = self.policy().min_client_version
            && self.facts().version < minimum
        {
            let denial = pasejo_protocol::policy::Denial {
                key: "min_client_version".to_owned(),
                reason: pasejo_protocol::policy::DenialReason::Outdated(minimum),
                source: self.policy().sources.get("min_client_version").copied(),
            };
            return Err(MobileError::Policy {
                denial: crate::policy::denial(denial),
            });
        }
        if !self.stores.contains_key(&store) {
            return Err(if self.stores.is_empty() {
                MobileError::Locked
            } else {
                MobileError::NotFound
            });
        }
        self.check_role(store)
    }

    fn check_role(&self, store: Id) -> Result<(), MobileError> {
        let log = self.log.as_ref().ok_or(MobileError::Locked)?;
        let state = log.state();
        let role = state
            .active_device(self.state.device)
            .and_then(|device| state.store_role(store, device.user, self.client.now()));
        match role {
            Some(StoreRole::Writer | StoreRole::Admin) => Ok(()),
            _ => Err(WriteRefusal::ReadOnly.into()),
        }
    }

    /// The opened store's index as this device last fetched it, the base
    /// every write builds on.
    fn snapshot(&self, store: Id) -> Result<&Snapshot, MobileError> {
        Ok(&self
            .stores
            .get(&store)
            .ok_or(MobileError::NotFound)?
            .snapshot)
    }

    /// Commits `changes` on the index this device last fetched. When
    /// another writer committed in between, the log and the index are
    /// fetched again and the changes are reapplied on the new index,
    /// unless that writer changed an entry they touch. Returns the index
    /// before and after the commit.
    fn commit(
        &mut self,
        store: Id,
        changes: &Changes,
    ) -> Result<(Snapshot, Snapshot), MobileError> {
        for _ in 0..WRITE_ATTEMPTS {
            let committed = {
                let log = self.log.as_ref().ok_or(MobileError::Locked)?;
                let opened = self.stores.get(&store).ok_or(MobileError::NotFound)?;
                self.client
                    .commit(log, &opened.ring, &opened.snapshot, changes)
            };
            match committed {
                Ok(next) => {
                    if let Some(pin) = next.pin() {
                        self.state.pins.insert(store, pin);
                    }
                    let opened = self.stores.get_mut(&store).ok_or(MobileError::NotFound)?;
                    let base = std::mem::replace(&mut opened.snapshot, next.clone());
                    return Ok((base, next));
                }
                Err(error) if error.is(ErrorCode::Conflict) => self.rebase(store, changes)?,
                Err(error) if error.is(ErrorCode::Forbidden) => {
                    return Err(WriteRefusal::ReadOnly.into());
                }
                Err(error) if error.is(ErrorCode::TooLarge) => {
                    return Err(WriteRefusal::TooLarge.into());
                }
                Err(pasejo_client::Error::Unavailable(Unavailable::NameTaken(_))) => {
                    return Err(WriteRefusal::NameTaken.into());
                }
                Err(pasejo_client::Error::Unavailable(Unavailable::EpochKeys(_))) => {
                    return Err(WriteRefusal::Rekeyed.into());
                }
                Err(error) => return self.checked(Err(error)),
            }
        }
        Err(WriteRefusal::Busy.into())
    }

    /// Fetches the log and the store's index after a conflict, refusing
    /// when the person lost the writer grant, when the store's keys were
    /// rotated past the unlocked ring, or when another writer changed an
    /// entry `changes` touch.
    fn rebase(&mut self, store: Id, changes: &Changes) -> Result<(), MobileError> {
        self.fetch_log()?;
        self.check_role(store)?;
        let log = self.log.as_ref().ok_or(MobileError::Locked)?;
        let opened = self.stores.get(&store).ok_or(MobileError::NotFound)?;
        let epoch = log
            .state()
            .stores
            .get(&store)
            .and_then(StoreState::current_epoch);
        if epoch != Some(opened.ring.current) {
            return Err(WriteRefusal::Rekeyed.into());
        }
        let base = opened.snapshot.clone();
        let fetched = self.index(store)?;
        let fresh = self.checked(fetched)?;
        if let Some((_, name)) = concurrent_change(&base, &fresh, changes) {
            return Err(WriteRefusal::ConcurrentChange { name }.into());
        }
        if let Some(pin) = fresh.pin() {
            self.state.pins.insert(store, pin);
        }
        self.stores
            .get_mut(&store)
            .ok_or(MobileError::NotFound)?
            .snapshot = fresh;
        Ok(())
    }

    /// Drops the offline record of the secret `entry` of the index
    /// `base` named, whose sealed name no longer holds.
    fn forget_record(&mut self, store: Id, base: &Snapshot, name: &str) {
        self.forget_entry(store, base, Kind::Secret, name);
    }

    /// Drops the offline record of the entry of `kind` the index `base`
    /// named `name`.
    fn forget_entry(&mut self, store: Id, base: &Snapshot, kind: Kind, name: &str) {
        let entry = match kind {
            Kind::Secret => base.plain.secrets.get(name),
            Kind::Otp => base.plain.otp.get(name),
            Kind::Passkey => base.plain.passkeys.get(name),
        };
        if let Some(entry) = entry {
            self.state
                .offline
                .retain(|record| !(record.store == store && record.id == entry.id));
        }
    }

    fn views(&self) -> Vec<StoreView> {
        let mut views: Vec<StoreView> = self.offline.as_ref().map_or_else(
            || {
                self.stores
                    .iter()
                    .map(|(id, opened)| StoreView {
                        id: id.to_string(),
                        label: opened.snapshot.plain.label.clone(),
                        secrets: opened.snapshot.plain.secrets.keys().cloned().collect(),
                        otp: opened.snapshot.plain.otp.keys().cloned().collect(),
                        writable: self.may_write(*id).is_ok(),
                    })
                    .collect()
            },
            |opened| {
                opened
                    .stores
                    .iter()
                    .map(|(id, copy)| StoreView {
                        id: id.to_string(),
                        label: copy.label.clone(),
                        secrets: copy.secrets.keys().cloned().collect(),
                        otp: copy.otp.keys().cloned().collect(),
                        writable: self.may_write(*id).is_ok(),
                    })
                    .collect()
            },
        );
        views.sort_by(|a, b| a.label.cmp(&b.label).then_with(|| a.id.cmp(&b.id)));
        views
    }
}

// UniFFI passes arguments from the foreign side as owned values. Each call
// holds the device lock until it returns, so one device makes one request at
// a time and no call sees another's half-updated state.
#[allow(clippy::needless_pass_by_value, clippy::significant_drop_tightening)]
#[uniffi::export]
impl Device {
    /// A new device for the server at `server_url`, with a fresh device
    /// identifier, whose store keys are wrapped to `identity`. TLS trusts
    /// exactly the DER certificates in `trust_anchors`, the ones the phone
    /// trusts, or the bundled certificate authorities when it is empty.
    ///
    /// # Errors
    ///
    /// Fails for a URL other than `https`, for malformed keys and for a
    /// signer whose signatures do not verify.
    #[uniffi::constructor]
    pub fn create(
        server_url: String,
        label: String,
        signer: Arc<DeviceSigner>,
        identity: Arc<DecryptionIdentity>,
        trust_anchors: Vec<Vec<u8>>,
    ) -> Result<Arc<Self>, MobileError> {
        let server = check_server_url(&server_url)?;
        signer.probe()?;
        let state = State {
            version: STATE_VERSION,
            server,
            device: Id::random(),
            label,
            signing_key: Signer::public_key(&*signer),
            recipient: identity.recipient(),
            checkpoint_key: None,
            org: None,
            genesis: None,
            session: None,
            log: Vec::new(),
            pins: BTreeMap::new(),
            offline: Vec::new(),
            journal: BTreeMap::new(),
            login: None,
            sign_up: None,
            protection: None,
            attestation: None,
            operator: BTreeMap::new(),
            audit: BTreeMap::new(),
        };
        let classic = Arc::default();
        Ok(Arc::new(Self {
            inner: Mutex::new(Inner {
                client: client_for(&state, signer, &trust_anchors, &classic),
                state,
                log: None,
                stores: BTreeMap::new(),
                offline: None,
                device_layer: Policy::default(),
                unlocked_at: None,
                clock: system_clock(),
                classic,
            }),
        }))
    }

    /// A device from the state [`Device::state`] returned, trusting
    /// `trust_anchors` as [`Device::create`] does.
    ///
    /// # Errors
    ///
    /// Fails for malformed state, for state of another format version
    /// (such as one holding an Ed25519 signing key) and for a signer whose
    /// public key is not the device's.
    #[uniffi::constructor]
    pub fn restore(
        state: String,
        signer: Arc<DeviceSigner>,
        trust_anchors: Vec<Vec<u8>>,
    ) -> Result<Arc<Self>, MobileError> {
        let state: State = serde_json::from_str(&state)
            .map_err(|_| MobileError::invalid(InvalidReason::MalformedState))?;
        if state.version != STATE_VERSION {
            return Err(MobileError::invalid(InvalidReason::UnsupportedState));
        }
        check_server_url(&state.server)?;
        if Signer::public_key(&*signer) != state.signing_key {
            return Err(MobileError::key("the signing key is not this device's"));
        }
        let classic = Arc::default();
        Ok(Arc::new(Self {
            inner: Mutex::new(Inner {
                client: client_for(&state, signer, &trust_anchors, &classic),
                state,
                log: None,
                stores: BTreeMap::new(),
                offline: None,
                device_layer: Policy::default(),
                unlocked_at: None,
                clock: system_clock(),
                classic,
            }),
        }))
    }

    /// The state to store, encrypted, and pass to [`Device::restore`]. It
    /// holds the session token and the cached membership log, never keys or
    /// values.
    #[must_use]
    pub fn state(&self) -> String {
        serde_json::to_string(&self.lock_inner().state).unwrap_or_default()
    }

    #[must_use]
    pub fn device_id(&self) -> String {
        self.lock_inner().state.device.to_string()
    }

    #[must_use]
    pub fn server_url(&self) -> String {
        self.lock_inner().state.server.clone()
    }

    /// The organization this device joined.
    #[must_use]
    pub fn organization(&self) -> Option<String> {
        self.lock_inner().state.org.map(|org| org.to_string())
    }

    /// The fingerprint an approver compares before approving this device.
    #[must_use]
    pub fn fingerprint(&self) -> String {
        self.lock_inner().client.device.fingerprint()
    }

    /// Fetches the server's description and pins its checkpoint key on
    /// first use, or to `checkpoint_key` (unpadded base64url of the
    /// composite key's bytes) when managed configuration supplies one.
    ///
    /// # Errors
    ///
    /// Fails when the server cannot be reached, or its checkpoint key
    /// differs from the pinned one.
    pub fn connect(&self, checkpoint_key: Option<String>) -> Result<ServerInfo, MobileError> {
        let mut inner = self.lock_inner();
        let info = inner.client.server_info()?;
        let offered = b64(info.checkpoint_key.bytes());
        let pinned = inner
            .state
            .checkpoint_key
            .iter()
            .chain(checkpoint_key.iter());
        if pinned
            .into_iter()
            .any(|expected| expected.trim() != offered)
        {
            return Err(foreign_checkpoint_key());
        }
        inner.state.checkpoint_key = Some(offered.clone());
        inner.state.operator = info.policy.clone();
        Ok(ServerInfo::new(info, offered))
    }

    /// Starts a sign-in through the system browser and returns the URL to
    /// open. The browser returns to `redirect_uri`. The sign-in is part of
    /// [`Device::state`], which the app saves before opening the URL.
    #[must_use]
    pub fn start_sign_in(&self, redirect_uri: String) -> String {
        let mut inner = self.lock_inner();
        let login = inner.client.start_app_login(&redirect_uri);
        inner.state.login = Some(PendingLogin {
            verifier: login.verifier.to_string(),
            state: login.state.clone(),
        });
        login.url
    }

    /// Finishes the sign-in with the redirect the browser returned to.
    ///
    /// # Errors
    ///
    /// Fails without a sign-in in progress, for a redirect of another
    /// sign-in, and when the server refuses the code.
    pub fn finish_sign_in(&self, redirect: String) -> Result<(), MobileError> {
        let mut inner = self.lock_inner();
        let login = {
            let pending = inner
                .state
                .login
                .as_ref()
                .ok_or_else(|| MobileError::invalid(InvalidReason::NoSignIn))?;
            AppLogin {
                url: String::new(),
                verifier: Zeroizing::new(pending.verifier.clone()),
                state: pending.state.clone(),
            }
        };
        // The sign-in stays pending until it succeeds, so a redirect of
        // another sign-in, or one another app sent, does not end it.
        let session = inner.client.finish_app_login(&login, &redirect)?;
        inner.state.login = None;
        inner.remember_session(&session);
        Ok(())
    }

    /// Signs this device in by its key alone while the server's emergency
    /// window is open, and returns when the session ends, in milliseconds
    /// since the Unix epoch: at most an hour later, and no later than the
    /// window. Closing the window revokes the session.
    ///
    /// No identity provider verifies the person here, so the app verifies
    /// them with a biometric or the device credential first and says so in
    /// `user_verified`. A failed call keeps the session the device has.
    ///
    /// # Errors
    ///
    /// `Emergency` with `VerificationRequired`, before anything is sent,
    /// with `WindowClosed`, or with `NotAdmitted` for a device that is not
    /// active. `Invalid` with `NotJoined` before the device joined an
    /// organization, and `Verification` when [`Device::connect`] pinned no
    /// checkpoint key or the server offers another one.
    pub fn emergency_sign_in(&self, user_verified: bool) -> Result<u64, MobileError> {
        if !user_verified {
            return Err(EmergencyRefusal::VerificationRequired.into());
        }
        let mut inner = self.lock_inner();
        inner.org()?;
        let pinned = inner
            .state
            .checkpoint_key
            .clone()
            .ok_or_else(no_checkpoint_key)?;
        let info = inner.client.server_info()?;
        if pinned.trim() != b64(info.checkpoint_key.bytes()) {
            return Err(foreign_checkpoint_key());
        }
        let session = inner
            .client
            .emergency_login()
            .map_err(|error| match error {
                pasejo_client::Error::Api {
                    code: Some(ErrorCode::Forbidden),
                    ..
                } => EmergencyRefusal::WindowClosed.into(),
                pasejo_client::Error::Api {
                    code: Some(ErrorCode::Unauthorized),
                    ..
                } => EmergencyRefusal::NotAdmitted.into(),
                error => MobileError::from(error),
            })?;
        inner.remember_session(&session);
        Ok(session.expires)
    }

    /// Starts creating an account named `display_name` with a new passkey,
    /// without a browser: the core is the WebAuthn client and the
    /// authenticator. It fetches the server's registration options, keeps
    /// the passkey under `name` in the edits of the open file store
    /// `store`, signs the registration and saves the store as
    /// [`FileStores::save`] does with `current` and `identity`. No account
    /// exists yet.
    ///
    /// The app saves [`Device::state`], which now holds the sign-up, then
    /// writes the save's bytes, reports them with
    /// [`FileStores::committed`] and calls
    /// [`Device::finish_passkey_sign_up`] before
    /// [`PendingPasskeySignUp::expires`]. A save other than
    /// [`SaveOutcome::Write`] takes the passkey back out and starts
    /// nothing. A sign-up already in progress is replaced; a passkey it
    /// saved stays in the store until the app removes it.
    ///
    /// # Errors
    ///
    /// `Passkey` when the origin is no app origin, the server's relying
    /// party does not cover its host or offers no ES256, or the store does
    /// not accept passkeys; `File` for a name that is empty or taken;
    /// `Refused` when the server takes no sign-ups. Nothing stays in the
    /// store on failure.
    #[allow(clippy::too_many_arguments)]
    pub fn begin_passkey_sign_up(
        &self,
        client: PasskeyClient,
        display_name: String,
        passkeys: Arc<FileStores>,
        store: String,
        name: String,
        current: Vec<u8>,
        identity: Option<Arc<DecryptionIdentity>>,
    ) -> Result<PasskeySignUpStart, MobileError> {
        let origin = authenticator::app_origin(&client.origin)?;
        let mut inner = self.lock_inner();
        let login = inner.client.start_app_login(&client.redirect_uri);
        let ceremony = inner
            .client
            .passkey_sign_up_options(&display_name, &login, &client.redirect_uri)
            .map_err(passkey_error)?;
        let creation = authenticator::creation(&ceremony.options)?;
        if !covers(&creation.rp_id, &server_host(&inner.state.server)) {
            return Err(PasskeyRefusal::RelyingParty.into());
        }
        let now = inner.client.now();
        let passkey = authenticator::generate(&creation, now)?;
        let data = authenticator::client_data("webauthn.create", &creation.challenge, origin);
        let credential = authenticator::registration(
            &passkey,
            authenticator::ClientData::Json(&data),
            client.user_verified,
        )?;
        let credential_id = passkey.credential_id.clone();
        let edited = passkeys.add_passkey(&store, &name, passkey)?;
        let save = match passkeys.save(store.clone(), current, identity) {
            Ok(save @ SaveOutcome::Write { .. }) => save,
            other => {
                passkeys.discard_passkey(&store, &name, edited);
                return other.map(|save| PasskeySignUpStart {
                    save,
                    pending: None,
                });
            }
        };
        let pending = PendingSignUp {
            verifier: login.verifier.to_string(),
            state: login.state.clone(),
            token: ceremony.token,
            credential: credential.to_string(),
            credential_id,
            store,
            name,
            expires: now.saturating_add(creation.timeout.unwrap_or(SIGN_UP_WINDOW)),
            registered: None,
            confirmed: true,
        };
        let view = pending.view();
        inner.state.sign_up = Some(pending);
        Ok(PasskeySignUpStart {
            save,
            pending: Some(view),
        })
    }

    /// The passkey sign-up in progress, also after a restore.
    #[must_use]
    pub fn pending_passkey_sign_up(&self) -> Option<PendingPasskeySignUp> {
        self.lock_inner()
            .state
            .sign_up
            .as_ref()
            .map(PendingSignUp::view)
    }

    /// Creates the account [`Device::begin_passkey_sign_up`] started and
    /// signs this device in with it. `passkeys` must hold the sign-up's
    /// store open as last read or written, with the passkey in it: an
    /// account is created only for a passkey the file holds.
    ///
    /// The server accepts the registration for five minutes after the
    /// options were fetched. Afterwards, and after any other refusal, the
    /// sign-up is over: the server binds the passkey's user handle to the
    /// ceremony's new account, so the saved passkey cannot serve another
    /// sign-up, and [`FileStores::remove_passkey`] takes it out before the
    /// app begins again. A network failure keeps the sign-up; the app saves
    /// [`Device::state`] and calls this again.
    ///
    /// # Errors
    ///
    /// `Network` when an answer did not arrive, keeping the sign-up;
    /// `NotFound` while the store is not open, keeping the sign-up;
    /// `Passkey` with `NoSignUp` without a sign-up, `NotSaved` when the
    /// store does not hold the passkey as written, `NotAccepted` when the
    /// server refused the registration and no account holds the passkey,
    /// and `Unconfirmed` when the account may exist: the server refused a
    /// registration an earlier attempt may have delivered, or accepted it
    /// and then refused the sign-in. [`Device::sign_in_with_passkey`] then
    /// tells.
    pub fn finish_passkey_sign_up(
        &self,
        passkeys: Arc<FileStores>,
    ) -> Result<PasskeySignUp, MobileError> {
        let mut inner = self.lock_inner();
        let pending = inner
            .state
            .sign_up
            .as_ref()
            .ok_or(PasskeyRefusal::NoSignUp)?;
        let saved = passkeys.saved_passkey(&pending.store, &pending.name)?;
        if saved.as_deref() != Some(pending.credential_id.as_str()) {
            inner.state.sign_up = None;
            return Err(PasskeyRefusal::NotSaved.into());
        }
        let login = AppLogin {
            url: String::new(),
            verifier: Zeroizing::new(pending.verifier.clone()),
            state: pending.state.clone(),
        };
        let registration = pending
            .registered
            .is_none()
            .then(|| {
                serde_json::from_str::<serde_json::Value>(&pending.credential)
                    .map(|credential| {
                        let ceremony = PasskeyCeremony {
                            options: serde_json::Value::Null,
                            token: pending.token.clone(),
                        };
                        (ceremony, credential)
                    })
                    .map_err(|error| MobileError::verification(error.to_string()))
            })
            .transpose()?;
        if let Some((ceremony, credential)) = registration {
            let label = inner.state.label.clone();
            match inner
                .client
                .passkey_sign_up(&ceremony, &credential, Some(&label))
            {
                Ok(registered) => {
                    if let Some(pending) = &mut inner.state.sign_up {
                        pending.registered = Some(Registered {
                            recovery_codes: registered.recovery_codes,
                            redirect: registered.redirect,
                        });
                    }
                }
                Err(pasejo_client::Error::Transport(reason)) => {
                    if let Some(pending) = &mut inner.state.sign_up {
                        pending.confirmed = false;
                    }
                    return Err(MobileError::Network { reason });
                }
                Err(error) => {
                    let confirmed = inner
                        .state
                        .sign_up
                        .take()
                        .is_some_and(|pending| pending.confirmed);
                    return Err(match passkey_error(error) {
                        error @ (MobileError::Passkey { .. } | MobileError::Refused { .. })
                            if confirmed =>
                        {
                            error
                        }
                        _ => PasskeyRefusal::Unconfirmed.into(),
                    });
                }
            }
        }
        let redirect = inner
            .state
            .sign_up
            .as_ref()
            .and_then(|pending| pending.registered.as_ref())
            .map(|registered| registered.redirect.clone())
            .ok_or(PasskeyRefusal::NoSignUp)?;
        match inner.client.finish_app_login(&login, &redirect) {
            Ok(session) => {
                let recovery_codes = inner
                    .state
                    .sign_up
                    .take()
                    .and_then(|mut pending| pending.registered.take())
                    .map_or_default(|mut registered| {
                        std::mem::take(&mut registered.recovery_codes)
                    });
                let account = session
                    .user
                    .ok_or_else(|| MobileError::verification("the session names no account"))?;
                inner.remember_session(&session);
                Ok(PasskeySignUp {
                    account: account.to_string(),
                    recovery_codes,
                })
            }
            Err(pasejo_client::Error::Transport(reason)) => Err(MobileError::Network { reason }),
            Err(_) => {
                inner.state.sign_up = None;
                Err(PasskeyRefusal::Unconfirmed.into())
            }
        }
    }

    /// Signs this device in with the passkey `name` of the open file store
    /// `store`, without a browser, as [`Device::begin_passkey_sign_up`]
    /// created it.
    ///
    /// # Errors
    ///
    /// `Passkey` when the origin is no app origin, the server's relying
    /// party does not cover its host or is not the passkey's, or the server
    /// does not accept the assertion, because no account holds the passkey or
    /// its account refuses classic passkeys and this one is classic;
    /// `NotFound` for an unknown passkey.
    pub fn sign_in_with_passkey(
        &self,
        client: PasskeyClient,
        passkeys: Arc<FileStores>,
        store: String,
        name: String,
    ) -> Result<(), MobileError> {
        let origin = authenticator::app_origin(&client.origin)?;
        let passkey = passkeys.passkey(&store, &name)?;
        let mut inner = self.lock_inner();
        let login = inner.client.start_app_login(&client.redirect_uri);
        let ceremony = inner
            .client
            .passkey_sign_in_options(&login, &client.redirect_uri)
            .map_err(passkey_error)?;
        let request = authenticator::request(&ceremony.options)?;
        if !covers(&request.rp_id, &server_host(&inner.state.server)) {
            return Err(PasskeyRefusal::RelyingParty.into());
        }
        if passkey.rp_id != request.rp_id {
            return Err(PasskeyRefusal::OtherRelyingParty.into());
        }
        if !request.allow.is_empty() && !request.allow.contains(&passkey.credential_id) {
            return Err(PasskeyRefusal::NotAccepted.into());
        }
        let data = authenticator::client_data("webauthn.get", &request.challenge, origin);
        let credential = authenticator::assertion(
            &passkey,
            authenticator::ClientData::Json(&data),
            client.user_verified,
            &authenticator::assertion_extensions(false, None),
        )?;
        let session = inner
            .client
            .passkey_sign_in(&login, &ceremony, &credential)
            .map_err(passkey_error)?;
        inner.remember_session(&session);
        Ok(())
    }

    /// Founds the organization `name` with this device as its founder's
    /// first device, and joins it. The server decides whether the signed-in
    /// account may found one: through its `[orgs]` configuration, an
    /// operator's founding grant, or a subscription.
    ///
    /// # Errors
    ///
    /// `OtherOrganization` once this device joined one, and `Refused` when
    /// the server does not let the account found an organization.
    pub fn found_organization(&self, name: String) -> Result<OrgInfo, MobileError> {
        let mut inner = self.lock_inner();
        if inner.state.org.is_some() {
            return Err(MobileError::invalid(InvalidReason::OtherOrganization));
        }
        let org = Id::random();
        let created = inner
            .client
            .create_org(org, name.trim(), Settings::default());
        let log = inner.checked(created)?;
        inner.state.org = Some(org);
        inner.state.genesis = Some(log.genesis_hash());
        inner.state.log = log.entries().to_vec();
        let device = inner.state.device;
        let info = OrgInfo {
            name: log.state().name.clone(),
            active: log.state().active_device(device).is_some(),
            offline_reads: inner.merged(&log).offline_reads,
        };
        inner.log = Some(log);
        Ok(info)
    }

    /// What the server says about the signed-in account founding an
    /// organization: whether it may now, and where its request to the
    /// operator stands on servers that take requests.
    ///
    /// # Errors
    ///
    /// `NotSignedIn` without a session the server accepts.
    pub fn founding(&self) -> Result<Founding, MobileError> {
        let mut inner = self.lock_inner();
        let me = inner.client.me();
        let me = inner.checked(me)?;
        Ok(Founding::from(&me))
    }

    /// Asks the operator to let the signed-in account found organizations,
    /// with an optional short note, and answers where the request stands.
    /// A request that waits already, or an account granted founding since,
    /// answers its state rather than an error, so asking twice is harmless.
    ///
    /// # Errors
    ///
    /// `Founding` with `NoteTooLong` or `NoteControlCharacter` for a note
    /// the server would refuse, before anything is sent, and with
    /// `NoRequests` from a server that takes no requests.
    pub fn request_founding(
        &self,
        note: Option<String>,
    ) -> Result<FoundingRequestState, MobileError> {
        let note = api::founding_note(note.as_deref()).map_err(FoundingRefusal::from)?;
        let mut inner = self.lock_inner();
        match inner.client.request_founding(note.as_deref()) {
            Ok(status) => Ok(status.into()),
            Err(pasejo_client::Error::Api {
                code: Some(ErrorCode::Conflict),
                ..
            }) => {
                let me = inner.client.me();
                let founding = Founding::from(&inner.checked(me)?);
                founding
                    .request
                    .ok_or_else(|| FoundingRefusal::NoRequests.into())
            }
            // A server without the route answers 404 with no error body.
            Err(pasejo_client::Error::Api { status: 404, .. }) => {
                Err(FoundingRefusal::NoRequests.into())
            }
            Err(error) => inner.checked(Err(error)),
        }
    }

    #[must_use]
    pub fn signed_in(&self) -> bool {
        let inner = self.lock_inner();
        inner
            .state
            .session
            .as_ref()
            .is_some_and(|session| session.expires > inner.client.now())
    }

    /// Ends the session and locks the stores.
    ///
    /// # Errors
    ///
    /// Fails when the server cannot be told; the session is forgotten
    /// locally either way.
    pub fn sign_out(&self) -> Result<(), MobileError> {
        let mut inner = self.lock_inner();
        if !inner.state.journal.is_empty()
            && let Ok(log) = inner.fetch_log().cloned()
        {
            inner.report_journal(&log);
        }
        inner.state.offline.clear();
        inner.forget();
        let session = inner.state.session.take();
        let result = if session.is_some() {
            inner.client.logout().map_err(MobileError::from)
        } else {
            Ok(())
        };
        inner.client.set_session(None);
        result
    }

    /// Joins `org`, whose genesis must hash to `genesis`, the fingerprint
    /// an admin showed or managed configuration supplied, and enrolls this
    /// device unless the organization already knows it.
    ///
    /// # Errors
    ///
    /// Fails for malformed input, an organization other than the one this
    /// device joined, and when the server refuses.
    pub fn join(&self, org: String, genesis: String) -> Result<Enrollment, MobileError> {
        let mut inner = self.lock_inner();
        let (org, genesis) = inner.joinable(&org, &genesis)?;
        inner.enroll_and_pin(org, genesis)
    }

    /// Joins `org` as [`Device::join`] does, after redeeming `invitation`,
    /// the token an admin created for it, which asks the organization to
    /// take this device's user as a member. A device the organization
    /// already knows redeems nothing.
    ///
    /// The token works once. When enrolling fails after the server took
    /// it, the app retries with [`Device::join`]: a second attempt here
    /// is refused as `InvitationUnusable`.
    ///
    /// # Errors
    ///
    /// `Invalid` with `InvitationUnusable` for a token that is unknown,
    /// used, expired or revoked, and with `OtherOrganization` for one of
    /// another organization; `Plan` when the organization's plan takes no
    /// more members; and like [`Device::join`].
    pub fn join_with_invitation(
        &self,
        org: String,
        genesis: String,
        invitation: String,
    ) -> Result<Enrollment, MobileError> {
        let mut inner = self.lock_inner();
        let (org, genesis) = inner.joinable(&org, &genesis)?;
        let status = inner.known_enrollment(org)?;
        if !status.pending && !status.active {
            let invited = match inner.client.redeem_invitation(invitation.trim()) {
                Err(error) if error.is(ErrorCode::NotFound) => {
                    return Err(MobileError::invalid(InvalidReason::InvitationUnusable));
                }
                other => other?,
            };
            if invited != org {
                return Err(MobileError::invalid(InvalidReason::OtherOrganization));
            }
        }
        inner.enroll_and_pin(org, genesis)
    }

    /// Whether the organization approved this device yet.
    ///
    /// # Errors
    ///
    /// Fails before [`Device::join`] and when the server refuses.
    pub fn enrollment(&self) -> Result<Enrollment, MobileError> {
        let inner = self.lock_inner();
        let (org, _) = inner.org()?;
        let status = inner.client.enrollment_status(org)?;
        Ok(Enrollment {
            pending: status.pending,
            active: status.active,
        })
    }

    /// Fetches and verifies the membership log against the pinned genesis.
    ///
    /// # Errors
    ///
    /// Fails when the server refuses, and when the log does not verify.
    pub fn refresh(&self) -> Result<OrgInfo, MobileError> {
        let mut inner = self.lock_inner();
        let device = inner.state.device;
        let log = inner.fetch_log()?.clone();
        let state = log.state();
        Ok(OrgInfo {
            name: state.name.clone(),
            active: state.active_device(device).is_some(),
            offline_reads: inner.merged(&log).offline_reads,
        })
    }

    /// Makes `identity`'s recipient this device's in the organization with
    /// a `device.keys` entry the device signs itself, so a classic phone
    /// moves to a post-quantum identity without a second approval. Stores
    /// whose keys the device holds get a new epoch, wrapped to the new
    /// recipient, once an admin's client runs their pending actions; until
    /// then their current keys open only with the old identity. The offline
    /// copy, sealed to the old recipient, is cleared. The entry carries no
    /// attestation, so an organization requiring one refuses it;
    /// [`Device::change_keys_attested`] carries one.
    ///
    /// # Errors
    ///
    /// Fails when the log or the server refuses the entry, for a recipient
    /// equal to the current one, and when the organization requires
    /// post-quantum wrappings and `identity` is classic.
    pub fn change_keys(&self, identity: Arc<DecryptionIdentity>) -> Result<(), MobileError> {
        self.lock_inner().change_keys(&identity, None)
    }

    /// [`Device::change_keys`] with the attestation of the new keys:
    /// `agreement_chain` is the Android Key Attestation chain of
    /// `identity`'s X25519 key, leaf first, and the signing key keeps the
    /// chain [`Device::attest`] attached. For a split X-Wing identity the
    /// X25519 key must have been generated with the challenge
    /// [`crate::xwing_attestation_challenge`] answers.
    ///
    /// # Errors
    ///
    /// Fails before any request when the device has no attested signing key,
    /// and otherwise like [`Device::change_keys`]. The server checks both
    /// chains again, so it refuses a signing chain that expired since.
    pub fn change_keys_attested(
        &self,
        identity: Arc<DecryptionIdentity>,
        agreement_chain: Vec<Vec<u8>>,
    ) -> Result<(), MobileError> {
        let mut inner = self.lock_inner();
        let mut attestation = inner
            .state
            .attestation
            .clone()
            .ok_or_else(|| MobileError::key("the device's signing key is not attested"))?;
        attestation.agreement = encode_chain(&agreement_chain);
        inner.change_keys(&identity, Some(attestation))
    }

    /// Opens the keys of every store this device holds a wrapping for,
    /// using `identity`, and returns the stores with their entry names. The
    /// keys stay in memory until [`Device::lock`].
    ///
    /// # Errors
    ///
    /// Fails when `identity` refuses, when keys or indexes do not verify,
    /// and when the server refuses.
    pub fn unlock(&self, identity: Arc<DecryptionIdentity>) -> Result<Vec<StoreView>, MobileError> {
        self.unlock_with(identity, None)
    }

    /// [`Device::unlock`] while the device's keys move to `identity` through
    /// [`Device::change_keys`]: stores whose keys are still wrapped to the
    /// recipient `previous` holds open with `previous` until an admin's
    /// client gives them a new epoch, and [`Device::keys_moved`] says when
    /// none is left. The offline copy opens with `identity` alone, since
    /// changing the keys cleared it.
    ///
    /// # Errors
    ///
    /// Fails like [`Device::unlock`].
    pub fn unlock_moving(
        &self,
        identity: Arc<DecryptionIdentity>,
        previous: Arc<DecryptionIdentity>,
    ) -> Result<Vec<StoreView>, MobileError> {
        self.unlock_with(identity, Some(previous))
    }

    /// Whether no store this device is entitled to has its current epoch
    /// from before the device's last [`Device::change_keys`], whose keys
    /// went to the recipient it replaced, so that identity opens nothing
    /// any more. Reads the membership log as the last request left it.
    #[must_use]
    pub fn keys_moved(&self) -> bool {
        let inner = self.lock_inner();
        let device = inner.state.device;
        let Some(log) = inner
            .log
            .clone()
            .or_else(|| OrgLog::replay(inner.state.log.clone()).ok())
        else {
            return true;
        };
        let now = (inner.clock)();
        let state = log.state();
        !state.stores.iter().any(|(id, store)| {
            let entitled = state.entitled(*id, now);
            (entitled.full.contains(&device) || entitled.names_only.contains(&device))
                && store
                    .epochs
                    .last()
                    .is_some_and(|epoch| state.rekeyed_after(device, epoch.seq))
        })
    }

    fn unlock_with(
        &self,
        identity: Arc<DecryptionIdentity>,
        previous: Option<Arc<DecryptionIdentity>>,
    ) -> Result<Vec<StoreView>, MobileError> {
        let mut identities: Vec<Box<dyn age::Identity>> =
            vec![Box::new(Shared(Arc::clone(&identity)))];
        if let Some(previous) = &previous {
            identities.push(Box::new(Shared(Arc::clone(previous))));
        }
        let failure = || {
            identity.take_failure().or_else(|| {
                previous
                    .as_ref()
                    .and_then(|previous| previous.take_failure())
            })
        };
        let mut inner = self.lock_inner();
        inner.offline = None;
        let log = match inner.fetch_log().cloned() {
            Ok(log) => log,
            Err(MobileError::Network { reason }) => {
                if !inner.offline_allowed() {
                    return Err(MobileError::Network { reason });
                }
                let stores =
                    offline::Opened::open(&Shared(Arc::clone(&identity)), &inner.state.offline)
                        .map_err(|error| identity.take_failure().unwrap_or(error))?;
                inner.stores.clear();
                inner.offline = Some(stores);
                inner.unlocked_at = Some((inner.clock)());
                return Ok(inner.views());
            }
            Err(error) => return Err(error),
        };
        inner.report_journal(&log);
        if log.state().active_device(inner.state.device).is_none() {
            return Err(MobileError::invalid(InvalidReason::NotApproved));
        }
        // A hardware-backed identity accepts agreements only for a short
        // window after the person authenticated, so every wrapping is
        // fetched first and opened back to back before any index fetch.
        // Stores the verified log does not entitle this device to are left
        // out, since the server refuses their keys.
        let now = inner.client.now();
        let device = inner.state.device;
        let mut wrapped = Vec::new();
        for (store, state) in &log.state().stores {
            let entitled = log.state().entitled(*store, now);
            if state.deleted
                || !(entitled.full.contains(&device) || entitled.names_only.contains(&device))
            {
                continue;
            }
            match inner.client.wrapped_keys(&log, *store) {
                Ok(keys) => wrapped.push((*store, keys)),
                Err(pasejo_client::Error::Unavailable(_)) => {}
                Err(error) => return Err(error.into()),
            }
        }
        let mut rings = Vec::new();
        for (store, keys) in &wrapped {
            match KeyRing::open(&log, *store, device, keys, &identities) {
                Ok(ring) => rings.push((*store, ring)),
                Err(pasejo_client::Error::Unavailable(_)) => {}
                Err(error) => return Err(failure().unwrap_or_else(|| error.into())),
            }
        }
        let mut opened = BTreeMap::new();
        for (store, ring) in rings {
            let snapshot =
                inner
                    .client
                    .index(&log, &ring, inner.state.pins.get(&store).copied())?;
            if let Some(pin) = snapshot.pin() {
                inner.state.pins.insert(store, pin);
            }
            opened.insert(store, Opened { ring, snapshot });
        }
        inner.stores = opened;
        let kept: Vec<Id> = inner.stores.keys().copied().collect();
        inner
            .state
            .offline
            .retain(|record| kept.contains(&record.store));
        inner.unlocked_at = Some((inner.clock)());
        Ok(inner.views())
    }

    /// Drops every opened store key.
    pub fn lock(&self) {
        let mut inner = self.lock_inner();
        inner.stores.clear();
        inner.offline = None;
        inner.unlocked_at = None;
    }

    /// Whether the stores are open. They lock themselves once open longer
    /// than `unlock_max_seconds` allows.
    #[must_use]
    pub fn unlocked(&self) -> bool {
        let mut inner = self.lock_inner();
        inner.expire().is_ok() && (!inner.stores.is_empty() || inner.offline.is_some())
    }

    /// Declares where the device keys live. The declaration goes into the
    /// enrollment, so call it before [`Device::join`].
    pub fn declare_tier(&self, tier: DeviceTier) {
        let mut inner = self.lock_inner();
        inner.state.protection = Some(tier.protection());
        inner.client.device.protection = Some(tier.protection());
    }

    /// Attaches the Android Key Attestation chains of the device keys, each
    /// leaf first, as the key store returns them. They go into the
    /// enrollment, so call it before [`Device::join`]; an organization
    /// requiring an attestation refuses a device without one.
    pub fn attest(&self, signing_chain: Vec<Vec<u8>>, agreement_chain: Vec<Vec<u8>>) {
        let attestation = DeviceAttestation {
            platform: "android".to_owned(),
            signing: encode_chain(&signing_chain),
            agreement: encode_chain(&agreement_chain),
        };
        let mut inner = self.lock_inner();
        inner.state.attestation = Some(attestation.clone());
        inner.client.device.attestation = Some(attestation);
    }

    /// Refuses, when `required`, every server that does not agree on the
    /// hybrid post-quantum key exchange `X25519MLKEM768` over TLS 1.3, since a
    /// recorded classic session is decryptable once a quantum computer exists.
    /// Otherwise every group is accepted and [`Device::classic_key_exchange`]
    /// reports a classic one. The setting is not part of the state: set it
    /// after [`Device::create`] and [`Device::restore`].
    pub fn require_post_quantum_tls(&self, required: bool) {
        let mut inner = self.lock_inner();
        let key_exchange = if required {
            KeyExchange::PostQuantum
        } else {
            observing(&inner.classic)
        };
        inner.client.set_key_exchange(&key_exchange);
    }

    /// The classic key exchange group, such as `X25519`, the last connection
    /// that settled on one agreed on, so the app can warn that the server
    /// lacks the hybrid post-quantum group; `None` while every connection
    /// was post-quantum.
    #[must_use]
    pub fn classic_key_exchange(&self) -> Option<String> {
        let classic = Arc::clone(&self.lock_inner().classic);
        classic
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Sets the policy layer of the phone's managed configuration, which
    /// tightens the organization's policy and never loosens it. Keys this
    /// release does not know and values of the wrong type are ignored.
    pub fn set_device_policy(&self, entries: Vec<PolicyEntry>) {
        self.lock_inner().device_layer = crate::policy::device_layer(&entries);
    }

    /// The policy in force on this device.
    #[must_use]
    pub fn policy(&self) -> PolicyView {
        crate::policy::view(&self.lock_inner().policy())
    }

    /// Refuses a copy to the clipboard the policy forbids.
    ///
    /// # Errors
    ///
    /// Fails with the denial, or while locked.
    pub fn allow_copy(&self) -> Result<(), MobileError> {
        self.lock_inner().release(Action::Copy)
    }

    /// The time after which a copied value is cleared: `wanted` seconds,
    /// capped by `clipboard_clear_seconds`.
    #[must_use]
    pub fn clipboard_seconds(&self, wanted: u32) -> u32 {
        self.lock_inner().policy().clipboard_clear(wanted)
    }

    /// Whether the stores are open from the offline copy because the
    /// server could not be reached.
    #[must_use]
    pub fn offline(&self) -> bool {
        self.lock_inner().offline.is_some()
    }

    /// The opened stores, without contacting the server.
    #[must_use]
    pub fn stores(&self) -> Vec<StoreView> {
        self.lock_inner().views()
    }

    /// Fetches the text of one secret as UTF-8 bytes. The server records
    /// the read.
    ///
    /// The value arrives as bytes because a Kotlin or Swift string cannot
    /// be overwritten: the app fills the bytes with zeros once it no longer
    /// shows or uses them.
    ///
    /// # Errors
    ///
    /// Fails while locked, for unknown names, and when the value does not
    /// verify.
    pub fn reveal(&self, store: String, name: String) -> Result<Vec<u8>, MobileError> {
        let store = parse_id(&store)?;
        let mut inner = self.lock_inner();
        inner.release(Action::Reveal)?;
        match &inner.read(store, Kind::Secret, &name)? {
            ObjectPlain::Secret { secret } => Ok(secret.as_bytes().to_vec()),
            _ => Err(MobileError::verification("the object is not a secret")),
        }
    }

    /// The current TOTP code of one entry. The server records the read.
    ///
    /// # Errors
    ///
    /// Fails while locked, for unknown names and HOTP entries, and when the
    /// value does not verify.
    pub fn totp(&self, store: String, name: String) -> Result<TotpCode, MobileError> {
        let store = parse_id(&store)?;
        let mut inner = self.lock_inner();
        inner.release(Action::Reveal)?;
        match &inner.read(store, Kind::Otp, &name)? {
            ObjectPlain::Otp { otp } => totp_at(otp, now_seconds()),
            _ => Err(MobileError::verification(
                "the object is not a one-time password",
            )),
        }
    }

    /// The secrets of every opened store that match `request`, without
    /// secret material. The server records one lookup per store. For an
    /// app, the hosts of secrets naming it through `androidapp://` join the
    /// request when `verifier` accepts them; the result carries the request
    /// a fill passes on.
    ///
    /// # Errors
    ///
    /// Fails while locked and when a lookup object does not verify.
    pub fn query(
        &self,
        request: FillRequest,
        verifier: Option<Arc<dyn DomainVerifier>>,
    ) -> Result<QueryResult, MobileError> {
        let sources = {
            let mut inner = self.lock_inner();
            inner.expire()?;
            inner.lookups()?
        };
        Ok(fill::search(sources, request, verifier.as_deref()))
    }

    /// The credential of one secret, released only when the secret still
    /// matches `request`. A TOTP code is attached only when a URL field
    /// names the requested host itself. The server records each read.
    ///
    /// # Errors
    ///
    /// Fails while locked, for unknown names, for a secret that does not
    /// match the request, and when a value does not verify.
    pub fn fill(
        &self,
        request: FillRequest,
        store: String,
        name: String,
    ) -> Result<FillCredential, MobileError> {
        let store = parse_id(&store)?;
        let mut inner = self.lock_inner();
        inner.release(Action::Fill)?;
        let ObjectPlain::Secret { secret } = &inner.read(store, Kind::Secret, &name)? else {
            return Err(MobileError::verification("the object is not a secret"));
        };
        let (label, settings, has_otp) = inner.store_meta(store, &name)?;
        let secret = zeroize::Zeroizing::new(secret.clone());
        let totp = || {
            if !has_otp {
                return None;
            }
            match &inner.read(store, Kind::Otp, &name).ok()? {
                ObjectPlain::Otp { otp } => totp_text_at(otp, now_seconds())
                    .ok()
                    .map(|code| code.to_string()),
                _ => None,
            }
        };
        fill::release(&name, &secret, &label, &settings, &request, totp)
            .ok_or(MobileError::NotFound)
    }

    /// Adds the secret `name` to a server store, or replaces its text.
    ///
    /// Every write builds on the store's index as this device last fetched
    /// it, by an unlock, a read, a query or a write. When another device
    /// committed since, the write is reapplied on the new index unless that
    /// device changed, created or removed an entry the write touches; it is
    /// tried at most three times. While the organization allows offline
    /// reads, the written text replaces the offline copy of the secret, so
    /// the copy never fills a password this device replaced.
    ///
    /// # Errors
    ///
    /// Fails while locked or open from the offline copy, for an empty name,
    /// without a writer grant, when another device changed the secret, and
    /// when the server refuses.
    pub fn set_secret(
        &self,
        store: String,
        name: String,
        value: String,
    ) -> Result<(), MobileError> {
        let store = parse_id(&store)?;
        let value = Zeroizing::new(value);
        if name.trim().is_empty() {
            return Err(WriteRefusal::NameMissing.into());
        }
        let mut inner = self.lock_inner();
        inner.writable(store)?;
        let mut changes = Changes::default();
        changes
            .secrets
            .insert(name.clone(), Some(value.to_string()));
        let committed = inner.commit(store, &changes);
        changes
            .secrets
            .values_mut()
            .flatten()
            .for_each(Zeroize::zeroize);
        let (_, next) = committed?;
        let object = ObjectPlain::Secret {
            secret: value.to_string(),
        };
        // The commit stands even when sealing the copy fails, so the stale
        // record goes instead of the error.
        if inner.remember(store, Kind::Secret, &name, &object).is_err() {
            inner.forget_record(store, &next, &name);
        }
        Ok(())
    }

    /// Removes the secret `name` from a server store, and its offline copy.
    /// Conflicts are handled as [`Device::set_secret`] handles them.
    ///
    /// # Errors
    ///
    /// Fails like [`Device::set_secret`], and for an unknown name.
    pub fn remove_secret(&self, store: String, name: String) -> Result<(), MobileError> {
        let store = parse_id(&store)?;
        let mut inner = self.lock_inner();
        inner.writable(store)?;
        if !inner.snapshot(store)?.plain.secrets.contains_key(&name) {
            return Err(MobileError::NotFound);
        }
        let mut changes = Changes::default();
        changes.secrets.insert(name.clone(), None);
        let (base, _) = inner.commit(store, &changes)?;
        inner.forget_record(store, &base, &name);
        Ok(())
    }

    /// Moves the secret `from` of a server store to `to`, keeping its
    /// identifier and version, so the server records no new value. The
    /// offline copy seals the old name with the value and the device cannot
    /// reseal it without the identity, so the secret's record is dropped
    /// and the next read adds it again. A one-time password of the same
    /// name stays where it is. Conflicts are handled as
    /// [`Device::set_secret`] handles them, for both names.
    ///
    /// # Errors
    ///
    /// Fails like [`Device::set_secret`], for an unknown `from` and when
    /// `to` is taken.
    pub fn rename_secret(
        &self,
        store: String,
        from: String,
        to: String,
    ) -> Result<(), MobileError> {
        let store = parse_id(&store)?;
        if to.trim().is_empty() {
            return Err(WriteRefusal::NameMissing.into());
        }
        let mut inner = self.lock_inner();
        inner.writable(store)?;
        let secrets = &inner.snapshot(store)?.plain.secrets;
        if !secrets.contains_key(&from) {
            return Err(MobileError::NotFound);
        }
        if from == to {
            return Ok(());
        }
        if secrets.contains_key(&to) {
            return Err(WriteRefusal::NameTaken.into());
        }
        let changes = Changes {
            renames: vec![(Kind::Secret, from.clone(), to)],
            ..Changes::default()
        };
        let (base, _) = inner.commit(store, &changes)?;
        inner.forget_record(store, &base, &from);
        Ok(())
    }
}

/// The entry operations [`crate::transfer`] runs on a server store.
#[allow(clippy::significant_drop_tightening)]
impl Device {
    /// The value of one entry, released for `action`. The server records
    /// the read.
    pub(crate) fn entry_value(
        &self,
        store: Id,
        kind: Kind,
        name: &str,
        action: Action,
    ) -> Result<ObjectPlain, MobileError> {
        let mut inner = self.lock_inner();
        inner.release(action)?;
        inner.read(store, kind, name)
    }

    /// Whether the store's current index holds an entry of `kind` named
    /// `name`.
    pub(crate) fn entry_exists(
        &self,
        store: Id,
        kind: Kind,
        name: &str,
    ) -> Result<bool, MobileError> {
        let mut inner = self.lock_inner();
        inner.expire()?;
        let plain = &inner.fresh(store)?.snapshot.plain;
        Ok(match kind {
            Kind::Secret => plain.secrets.contains_key(name),
            Kind::Otp => plain.otp.contains_key(name),
            Kind::Passkey => plain.passkeys.contains_key(name),
        })
    }

    /// Refuses as every write to `store` refuses before it sends anything.
    pub(crate) fn entries_writable(&self, store: Id) -> Result<(), MobileError> {
        self.lock_inner().writable(store)
    }

    /// Writes `object` as the entry `name` of its kind, with conflicts
    /// handled as [`Device::set_secret`] handles them. While the
    /// organization allows offline reads the value replaces the entry's
    /// offline copy, or the stale copy goes.
    pub(crate) fn entry_write(
        &self,
        store: Id,
        name: &str,
        object: &ObjectPlain,
    ) -> Result<(), MobileError> {
        let mut inner = self.lock_inner();
        inner.writable(store)?;
        let mut changes = Changes::default();
        let kind = match object {
            ObjectPlain::Secret { secret } => {
                changes
                    .secrets
                    .insert(name.to_owned(), Some(secret.clone()));
                Kind::Secret
            }
            ObjectPlain::Otp { otp } => {
                changes.otp.insert(name.to_owned(), Some(otp.clone()));
                Kind::Otp
            }
            ObjectPlain::Passkey { passkey } => {
                changes
                    .passkeys
                    .insert(name.to_owned(), Some(passkey.clone()));
                Kind::Passkey
            }
        };
        let committed = inner.commit(store, &changes);
        changes
            .secrets
            .values_mut()
            .flatten()
            .for_each(Zeroize::zeroize);
        let (_, next) = committed?;
        if inner.remember(store, kind, name, object).is_err() {
            inner.forget_entry(store, &next, kind, name);
        }
        Ok(())
    }

    /// Removes the entry `name` of `kind`, and its offline copy.
    pub(crate) fn entry_remove(
        &self,
        store: Id,
        kind: Kind,
        name: &str,
    ) -> Result<(), MobileError> {
        let mut inner = self.lock_inner();
        inner.writable(store)?;
        let plain = &inner.snapshot(store)?.plain;
        let known = match kind {
            Kind::Secret => plain.secrets.contains_key(name),
            Kind::Otp => plain.otp.contains_key(name),
            Kind::Passkey => plain.passkeys.contains_key(name),
        };
        if !known {
            return Err(MobileError::NotFound);
        }
        let mut changes = Changes::default();
        match kind {
            Kind::Secret => {
                changes.secrets.insert(name.to_owned(), None);
            }
            Kind::Otp => {
                changes.otp.insert(name.to_owned(), None);
            }
            Kind::Passkey => {
                changes.passkeys.insert(name.to_owned(), None);
            }
        }
        let (base, _) = inner.commit(store, &changes)?;
        inner.forget_entry(store, &base, kind, name);
        Ok(())
    }

    /// The people with an effective grant on `store`, by the verified log,
    /// named by the server's member list: `(user id, email address or
    /// machine:NAME)`. A member the list does not name keeps their id.
    pub(crate) fn store_readers(&self, store: Id) -> Result<Vec<(String, String)>, MobileError> {
        let mut inner = self.lock_inner();
        inner.expire()?;
        let (org, _) = inner.org()?;
        let now = inner.client.now();
        let users = inner
            .log
            .as_ref()
            .ok_or(MobileError::Locked)?
            .state()
            .store_users(store, now);
        let summaries = inner.client.users(org)?;
        Ok(users
            .into_iter()
            .map(|user| {
                let label = summaries
                    .iter()
                    .find(|summary| summary.id == user)
                    .map_or_else(
                        || user.to_string(),
                        |summary| {
                            if summary.machine {
                                format!("machine:{}", summary.name)
                            } else {
                                summary.email.clone()
                            }
                        },
                    );
                (user.to_string(), label)
            })
            .collect())
    }
}

impl Device {
    /// Replaces the clock the unlock period is measured with, so tests can
    /// let time pass.
    #[doc(hidden)]
    pub fn use_clock(&self, clock: Clock) {
        self.lock_inner().clock = clock;
    }
}

impl Device {
    /// The server's checkpoint key pinned at [`Device::connect`].
    pub(crate) fn checkpoint_key(&self) -> Result<PublicKey, MobileError> {
        let pinned = self.lock_inner().state.checkpoint_key.clone();
        let pinned = pinned.ok_or_else(no_checkpoint_key)?;
        pasejo_protocol::encoding::unb64(&pinned)
            .ok()
            .and_then(|bytes| {
                PublicKey::from_parts(pasejo_protocol::composite::ALGORITHM, &bytes).ok()
            })
            .ok_or_else(|| MobileError::verification("the pinned checkpoint key is malformed"))
    }

    /// The joined organization's archive as it arrives, at most `limit`
    /// bytes of it. The reader holds no lock on this device.
    pub(crate) fn archive_reader(
        &self,
        limit: u64,
    ) -> Result<impl std::io::Read + use<>, MobileError> {
        let mut inner = self.lock_inner();
        let (org, _) = inner.org()?;
        let reader = inner.client.export_org_reader(org, limit);
        inner.checked(reader)
    }

    /// Runs `work` with the client, the freshly verified log, the policy in
    /// force and this device's facts, and keeps the log `work` leaves, so
    /// every entry the server accepted is remembered.
    pub(crate) fn administer<T>(
        &self,
        work: impl FnOnce(&Client, &mut OrgLog, &Policy, ClientFacts) -> pasejo_client::Result<T>,
    ) -> Result<T, MobileError> {
        let mut inner = self.lock_inner();
        let mut log = inner.fetch_log()?.clone();
        let policy = inner.merged(&log);
        let facts = inner.facts();
        let result = work(&inner.client, &mut log, &policy, facts);
        inner.state.log = log.entries().to_vec();
        inner.log = Some(log);
        inner.checked(result)
    }

    /// The client as it is signed in now, to make requests with while the
    /// device stays free for other calls.
    pub(crate) fn detached(&self) -> Client {
        self.lock_inner().client.clone()
    }

    /// The organization this device joined.
    pub(crate) fn joined(&self) -> Result<Id, MobileError> {
        self.lock_inner().org().map(|(org, _)| org)
    }

    /// The freshly verified log.
    pub(crate) fn verified_log(&self) -> Result<OrgLog, MobileError> {
        self.lock_inner().fetch_log().cloned()
    }

    /// Converts the outcome of audit requests `client`, a
    /// [`Device::detached`] one, made. A session the server no longer
    /// accepts ends here too, unless the device signed in again meanwhile.
    pub(crate) fn audited<T>(
        &self,
        client: &Client,
        result: pasejo_client::Result<T>,
    ) -> Result<T, MobileError> {
        result.map_err(|error| {
            let error = audit_error(error);
            if error == MobileError::NotSignedIn {
                let mut inner = self.lock_inner();
                let token = |client: &Client| client.session().map(|session| session.token.clone());
                if token(&inner.client) == token(client) {
                    inner.end_session();
                }
            }
            error
        })
    }

    /// What the last verification of `chain` accepted.
    pub(crate) fn audit_trust(&self, chain: &str) -> AuditTrust {
        self.lock_inner()
            .state
            .audit
            .get(chain)
            .cloned()
            .unwrap_or_default()
    }

    /// Keeps `reached` for `chain`, unless another verification that
    /// started from `from` as well finished first.
    pub(crate) fn advance_audit_trust(
        &self,
        chain: String,
        from: &AuditTrust,
        reached: AuditTrust,
    ) {
        let audit = &mut self.lock_inner().state.audit;
        if audit.get(&chain).cloned().unwrap_or_default() == *from {
            audit.insert(chain, reached);
        }
    }
}

mod stores;

pub use stores::{EntryKind, ExposedEntry, PurgeResult, RotationView};

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use crate::keys::{generate_ecdsa_scalar, generate_secret, software_ecdsa_signer};
    use crate::xwing::software_xwing;

    fn identity() -> Arc<DecryptionIdentity> {
        DecryptionIdentity::post_quantum(software_xwing(generate_secret()).unwrap()).unwrap()
    }

    /// A software signer over a fresh P-384 scalar and ML-DSA seed, and the
    /// two secrets.
    fn signer_with_secrets() -> (Arc<DeviceSigner>, Vec<u8>, Vec<u8>) {
        let (scalar, seed) = (generate_ecdsa_scalar(), generate_secret());
        let signer = software_signer(&scalar, &seed);
        (signer, scalar, seed)
    }

    fn software_signer(scalar: &[u8], seed: &[u8]) -> Arc<DeviceSigner> {
        DeviceSigner::new(
            software_ecdsa_signer(scalar.to_vec()).unwrap(),
            seed.to_vec(),
        )
        .unwrap()
    }

    fn signer() -> Arc<DeviceSigner> {
        signer_with_secrets().0
    }

    fn device(url: &str) -> Result<Arc<Device>, MobileError> {
        Device::create(url.into(), "phone".into(), signer(), identity(), vec![])
    }

    #[test]
    fn server_info_reports_passkeys_and_defaults_them_to_off() {
        let key = b64(&[7; 2689]);
        let parse = |passkeys: &str| {
            let json = format!(
                r#"{{"version":"1","checkpoint_key":{{"algorithm":"mldsa87-p384","key":"{key}"}},"oidc":false,{passkeys}"break_glass":false,"emergency_until":null}}"#
            );
            ServerInfo::new(serde_json::from_str(&json).unwrap(), key.clone())
        };
        let passkey_only = parse(r#""passkeys":true,"#);
        assert!(passkey_only.passkeys && !passkey_only.oidc);
        assert!(!parse("").passkeys);
    }

    #[test]
    fn server_info_reports_when_the_emergency_window_closes() {
        let key = b64(&[7; 2689]);
        for (json, until) in [("null", None), ("1700000000000", Some(1_700_000_000_000))] {
            let info = format!(
                r#"{{"version":"1","checkpoint_key":{{"algorithm":"mldsa87-p384","key":"{key}"}},"oidc":true,"break_glass":true,"emergency_until":{json}}}"#
            );
            let info = ServerInfo::new(serde_json::from_str(&info).unwrap(), key.clone());
            assert_eq!(info.emergency_until, until);
        }
    }

    #[test]
    fn a_refused_classic_passkey_is_not_accepted() {
        let refused = |status, code| {
            passkey_error(pasejo_client::Error::Api {
                status,
                code: Some(code),
                message: String::new(),
                current_version: None,
                policy: None,
            })
        };
        let not_accepted = MobileError::from(PasskeyRefusal::NotAccepted);
        assert_eq!(refused(403, ErrorCode::ClassicPasskey), not_accepted);
        assert_eq!(refused(401, ErrorCode::Unauthorized), not_accepted);
        assert_ne!(refused(403, ErrorCode::Forbidden), not_accepted);
    }

    #[test]
    fn only_https_and_loopback_http_servers_are_accepted() {
        for url in [
            "https://pasejo.example.com",
            "https://pasejo.example.com/",
            "http://127.0.0.1:8080",
            "http://localhost:1",
        ] {
            assert!(device(url).is_ok(), "{url}");
        }
        for url in [
            "http://pasejo.example.com",
            "ftp://pasejo.example.com",
            "pasejo.example.com",
            "https://",
            "https://pasejo.example.com/api",
            "https://pasejo.example.com/?x=1",
            "http://10.0.2.2:8080",
        ] {
            assert!(device(url).is_err(), "{url}");
        }
    }

    #[test]
    fn the_state_round_trips_with_the_same_signer() {
        let (signer, scalar, seed) = signer_with_secrets();
        let created = Device::create(
            "https://pasejo.example.com".into(),
            "phone".into(),
            signer,
            identity(),
            vec![],
        )
        .unwrap();
        let state = created.state();
        let restored =
            Device::restore(state.clone(), software_signer(&scalar, &seed), vec![]).unwrap();
        assert_eq!(restored.device_id(), created.device_id());
        assert_eq!(restored.fingerprint(), created.fingerprint());
        assert_eq!(restored.state(), state);
        // A state saved before the core verified audit trails has none.
        assert!(!state.contains("\"audit\""));
        assert!(!restored.signed_in());
        assert!(!restored.unlocked());
    }

    #[test]
    fn a_state_restored_with_another_signer_is_refused() {
        let (signer, scalar, seed) = signer_with_secrets();
        let created = Device::create(
            "https://pasejo.example.com".into(),
            "phone".into(),
            signer,
            identity(),
            vec![],
        )
        .unwrap();
        // Either half alone differing makes it another key.
        for other in [
            software_signer(&generate_ecdsa_scalar(), &seed),
            software_signer(&scalar, &generate_secret()),
        ] {
            let error = Device::restore(created.state(), other, vec![])
                .err()
                .unwrap();
            assert!(matches!(error, MobileError::Key { .. }), "{error}");
        }
    }

    #[test]
    fn a_state_of_another_version_is_refused() {
        let (signer, scalar, seed) = signer_with_secrets();
        let created = Device::create(
            "https://pasejo.example.com".into(),
            "phone".into(),
            signer,
            identity(),
            vec![],
        )
        .unwrap();
        let older = created
            .state()
            .replacen("\"version\":2", "\"version\":1", 1);
        assert_ne!(older, created.state());
        assert_eq!(
            Device::restore(older, software_signer(&scalar, &seed), vec![]).err(),
            Some(MobileError::invalid(InvalidReason::UnsupportedState))
        );
    }

    #[test]
    fn malformed_or_tampered_state_is_refused() {
        let signer = signer();
        assert!(Device::restore("{}".into(), Arc::clone(&signer), vec![]).is_err());
        let created = device("https://pasejo.example.com").unwrap();
        let downgraded = created
            .state()
            .replace("https://pasejo.example.com", "http://pasejo.example.com");
        assert!(Device::restore(downgraded, signer, vec![]).is_err());
    }

    #[test]
    fn the_state_holds_no_private_key() {
        let (signer, scalar, seed) = signer_with_secrets();
        let created = Device::create(
            "https://pasejo.example.com".into(),
            "phone".into(),
            signer,
            identity(),
            vec![],
        )
        .unwrap();
        let state = created.state();
        for secret in [&scalar, &seed] {
            assert!(!state.contains(&b64(secret)));
            assert!(!state.contains(&STANDARD.encode(secret)));
        }
    }

    #[test]
    fn reads_while_locked_are_refused() {
        let created = device("https://pasejo.example.com").unwrap();
        let request = FillRequest {
            domains: vec!["example.com".into()],
            web_scheme: Some("https".into()),
            app: None,
        };
        assert_eq!(
            created.query(request, None).err(),
            Some(MobileError::Locked)
        );
        assert!(created.stores().is_empty());
    }

    #[test]
    fn writes_while_locked_are_refused() {
        let created = device("https://pasejo.example.com").unwrap();
        let store = Id::random().to_string();
        assert_eq!(
            created
                .set_secret(store.clone(), "mail".into(), "pw".into())
                .err(),
            Some(MobileError::Locked)
        );
        assert_eq!(
            created.remove_secret(store.clone(), "mail".into()).err(),
            Some(MobileError::Locked)
        );
        assert_eq!(
            created
                .rename_secret(store.clone(), "mail".into(), "post".into())
                .err(),
            Some(MobileError::Locked)
        );
        assert_eq!(
            created.set_secret(store, " ".into(), "pw".into()).err(),
            Some(MobileError::Write {
                refusal: WriteRefusal::NameMissing
            })
        );
        assert_eq!(
            created
                .set_secret("short".into(), "mail".into(), "pw".into())
                .err(),
            Some(MobileError::invalid(InvalidReason::NotAnIdentifier))
        );
    }

    #[test]
    fn joining_needs_well_formed_input() {
        let created = device("https://pasejo.example.com").unwrap();
        assert_eq!(
            created.join("short".into(), b64(&[0; 32])).err(),
            Some(MobileError::invalid(InvalidReason::NotAnIdentifier))
        );
        assert_eq!(
            created
                .join(Id::random().to_string(), "not a hash".into())
                .err(),
            Some(MobileError::invalid(InvalidReason::NotAFingerprint))
        );
        assert_eq!(
            created.refresh().err(),
            Some(MobileError::invalid(InvalidReason::NotJoined))
        );
    }

    #[test]
    fn finishing_a_sign_in_that_never_started_is_refused() {
        let created = device("https://pasejo.example.com").unwrap();
        assert_eq!(
            created
                .finish_sign_in("wtf.metio.pasejo:/auth?code=x&state=y".into())
                .err(),
            Some(MobileError::invalid(InvalidReason::NoSignIn))
        );
    }
}
