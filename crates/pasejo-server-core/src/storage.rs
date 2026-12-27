// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The storage the server's rules run against.
//!
//! Each method is one atomic unit, so a backend can make each call one
//! transaction. The methods are `async fn` without a `Send` bound on their
//! futures: a backend over JavaScript values cannot offer one, and a
//! backend whose futures are `Send` keeps that property for callers that
//! name the backend's concrete type.

mod archive;
mod audit;
pub mod billing;
mod log;
mod members;
pub mod passkeys;
pub mod plans;
mod reviews;
mod scim;
mod webhooks;

use std::collections::{BTreeMap, BTreeSet};

use pasejo_protocol::api::{ChainLink, Commit, OrgSummary, UserSummary, Wrapping, WrappingUpload};
use pasejo_protocol::envelope::Envelope;
use pasejo_protocol::envelope::PublicKey;
pub use pasejo_protocol::rules::stores::{IndexVersion, StoreHead};
use pasejo_protocol::store::SealedObject;
use pasejo_protocol::{Id, Millis};

pub use self::archive::{
    ArchiveStorage, ImportOutcome, ImportPlan, ImportedCheckpoint, StoredObject, StoredWrapping,
    UserRecord,
};
pub use self::audit::{AuditHead, AuditStorage, NewCheckpoint, SealedEvent};
pub use self::log::{LogStorage, NewOrg};
pub use self::members::{MemberStorage, StoredEnrollment};
pub use self::reviews::ReviewStorage;
pub use self::scim::{ScimGroup, ScimGroupWrite, ScimStorage, ScimUser, ScimUserWrite};
pub use self::webhooks::{StoredWebhook, WebhookStorage};
use crate::auth::{SessionKind, SessionRecord, SessionSource};
use crate::error::ApiError;
use crate::flows::DeviceGrant;

/// A failure of the storage backend. Callers answer it with `internal`.
#[derive(Debug, thiserror::Error)]
#[error(transparent)]
pub struct StorageError(#[from] anyhow::Error);

pub type StorageResult<T> = Result<T, StorageError>;

impl From<StorageError> for ApiError {
    fn from(error: StorageError) -> Self {
        tracing::error!(error = %format!("{:#}", error.0), "storage error");
        Self::internal()
    }
}

#[cfg(feature = "sqlx")]
impl From<sqlx::Error> for StorageError {
    fn from(error: sqlx::Error) -> Self {
        Self(error.into())
    }
}

/// A store's current version and lookup object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoreLookup {
    pub version: u64,
    pub lookup: Option<Vec<u8>>,
}

/// A checked commit, ready to be written.
#[derive(Debug, Clone, Copy)]
pub struct CommitPlan<'a> {
    pub store: Id,
    /// The device that signed the index.
    pub device: Id,
    /// The version the commit was checked against.
    pub expected: u64,
    /// The version the commit creates.
    pub version: u64,
    pub commit: &'a Commit,
    pub now: Millis,
    /// The daily allowance the commit draws on, for a lapsed
    /// organization's replacement of one object.
    pub allowance: Option<DailyAllowance>,
}

/// How many commits an organization may make on one day. The count and
/// the commit are written together, so concurrent commits cannot exceed
/// it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DailyAllowance {
    pub org: Id,
    /// The day, counted in whole days since the Unix epoch in UTC.
    pub day: u64,
    pub limit: u64,
}

/// How a commit ended. Only `Written` changed anything.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommitOutcome {
    Written,
    /// Another commit moved the store past the expected version first.
    VersionMoved,
    /// An uploaded object does not exceed the version stored for its
    /// identifier.
    StaleObjectVersion,
    /// The commit's daily allowance is used up.
    AllowanceSpent,
}

/// The storage of one organization's stores.
#[allow(async_fn_in_trait)]
pub trait OrgStorage {
    /// The head of `store` in `org`, or `None` for an unknown store.
    async fn store_head(&self, org: Id, store: Id) -> StorageResult<Option<StoreHead>>;

    /// The version and lookup object of `store` in `org`, or `None` for an
    /// unknown store.
    async fn store_lookup(&self, org: Id, store: Id) -> StorageResult<Option<StoreLookup>>;

    /// The index envelope of `store` at `version`.
    async fn index(&self, store: Id, version: u64) -> StorageResult<Option<Envelope>>;

    /// Every index version of `store`, oldest first.
    async fn index_versions(&self, store: Id) -> StorageResult<Vec<IndexVersion>>;

    /// One version of one object.
    async fn object(&self, store: Id, id: Id, version: u64) -> StorageResult<Option<SealedObject>>;

    /// The highest stored version of an object.
    async fn latest_object_version(&self, store: Id, id: Id) -> StorageResult<Option<u64>>;

    /// The highest stored version of every object of `store`.
    async fn latest_objects(&self, store: Id) -> StorageResult<Vec<SealedObject>>;

    /// Whether some version of an object was written after `time`.
    async fn object_written_after(&self, store: Id, id: Id, time: Millis) -> StorageResult<bool>;

    /// Writes a commit atomically: moves the store from `plan.expected` to
    /// `plan.version`, stores the objects, prunes versions beyond
    /// [`crate::stores::HISTORY`] and records the index version. Writes
    /// nothing unless it answers `Written`.
    async fn commit(&self, plan: CommitPlan<'_>) -> StorageResult<CommitOutcome>;

    /// The wrappings of `store` for `device`, oldest epoch first.
    async fn wrappings(&self, store: Id, device: Id) -> StorageResult<Vec<Wrapping>>;

    /// Whether `device` holds a wrapping of `store`'s keys of `epoch`, and
    /// whether that wrapping carries the data key.
    async fn held_wrapping(&self, store: Id, epoch: u64, device: Id)
    -> StorageResult<Option<bool>>;

    /// The devices holding a wrapping of `store`'s keys of `epoch`, and
    /// whether each carries the data key.
    async fn wrapped_devices(&self, store: Id, epoch: u64) -> StorageResult<BTreeMap<Id, bool>>;

    /// Stores wrappings of one epoch atomically, replacing a device's
    /// existing wrapping only when `replace` is set. Answers how many were
    /// stored.
    async fn put_wrappings(
        &self,
        store: Id,
        epoch: u64,
        uploader: Id,
        replace: bool,
        wrappings: &[WrappingUpload],
    ) -> StorageResult<usize>;

    /// Every wrapping of `store`, of every epoch and device.
    async fn all_wrappings(&self, store: Id) -> StorageResult<Vec<Wrapping>>;

    /// Deletes the wrappings `wrappings` names by epoch and device, and every
    /// object version sealed under one of `epochs`, atomically. Answers how
    /// many wrappings and object versions it deleted.
    async fn purge_wrappings(
        &self,
        store: Id,
        wrappings: &[(u64, Id)],
        epochs: &[u64],
    ) -> StorageResult<(u64, u64)>;

    /// The epoch chain links of `store`, oldest first.
    async fn chain(&self, store: Id) -> StorageResult<Vec<ChainLink>>;

    /// The chain link of `store` into `epoch`.
    async fn chain_link(&self, store: Id, epoch: u64) -> StorageResult<Option<ChainLink>>;

    /// Stores the chain link of `store` into `link.epoch`.
    async fn put_chain_link(&self, store: Id, link: &ChainLink) -> StorageResult<()>;

    /// The objects of `store` that `user` fetched, by the organization's
    /// audit events.
    async fn objects_read_by(&self, org: Id, user: Id, store: Id) -> StorageResult<BTreeSet<Id>>;
}

/// A user to create.
#[derive(Debug, Clone, Copy)]
pub struct NewUser<'a> {
    pub id: Id,
    pub issuer: &'a str,
    pub subject: &'a str,
    pub email: &'a str,
    pub name: &'a str,
    pub machine: bool,
    pub created: Millis,
}

/// A session to create.
#[derive(Debug, Clone, Copy)]
pub struct NewSession<'a> {
    pub token_hash: &'a [u8],
    pub user: Option<Id>,
    pub signing_key: &'a PublicKey,
    pub kind: SessionKind,
    /// The sign-in route that creates it, when it is known.
    pub source: Option<SessionSource>,
    pub created: Millis,
    pub expires: Millis,
}

/// A live session as its account sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionSummary {
    pub token_hash: Vec<u8>,
    pub signing_key: PublicKey,
    pub kind: SessionKind,
    /// `None` for a session stored without its route, or with one this
    /// release does not know.
    pub source: Option<SessionSource>,
    pub created: Millis,
    pub expires: Millis,
    pub last_used: Option<Millis>,
}

/// A device grant to create, pending until a person approves or denies it.
#[derive(Debug, Clone, Copy)]
pub struct NewDeviceGrant<'a> {
    pub code_hash: &'a [u8],
    pub user_code: &'a str,
    pub signing_key: &'a PublicKey,
    pub label: &'a str,
    pub created: Millis,
    pub expires: Millis,
}

/// A pending device grant as the person approving it sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingGrant {
    pub label: String,
    pub signing_key: PublicKey,
}

/// What an app sign-in returns to: the PKCE challenge, the redirect URI and
/// the app's own state.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct AppReturn {
    pub challenge: String,
    pub redirect: String,
    pub state: String,
}

/// A browser sign-in through the identity provider, from its start until
/// its callback.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignInFlow {
    /// The OAuth state that names the flow.
    pub state: String,
    pub nonce: String,
    pub verifier: String,
    /// `device`, `web` or `app`.
    pub purpose: String,
    /// The device grant a `device` flow approves.
    pub user_code: Option<String>,
    pub created: Millis,
    /// Where an `app` flow returns to.
    pub app: Option<AppReturn>,
}

impl SignInFlow {
    /// A flow whose person signs in with a passkey on the server's own
    /// page. It has no OIDC nonce or verifier.
    #[must_use]
    pub fn passkey(
        state: String,
        purpose: &str,
        user_code: Option<String>,
        app: Option<AppReturn>,
        created: Millis,
    ) -> Self {
        Self {
            state,
            nonce: String::new(),
            verifier: String::new(),
            purpose: purpose.to_owned(),
            user_code,
            created,
            app,
        }
    }

    /// Whether the person signs in with a passkey rather than at the
    /// identity provider.
    #[must_use]
    pub const fn is_passkey(&self) -> bool {
        self.verifier.is_empty()
    }
}

/// A `device` flow whose person signed in and now decides on the grant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalFlow {
    pub state: String,
    pub user: Option<Id>,
    pub user_code: Option<String>,
    pub created: Millis,
}

/// A console sign-in waiting for the console to claim its session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WebLogin {
    pub user: Id,
    pub expires: Millis,
}

/// An app sign-in waiting for the app to exchange its code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppLogin {
    pub challenge: String,
    pub user: Id,
    pub expires: Millis,
}

/// What [`AccountStorage::prune_expired`] deletes: rows that expired, or for
/// flows were created, before each cutoff.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExpiryCutoffs {
    pub nonces: Millis,
    pub device_grants: Millis,
    pub flows: Millis,
    pub web_logins: Millis,
    pub app_logins: Millis,
    pub sessions: Millis,
}

impl ExpiryCutoffs {
    /// The cutoffs at `now`: device grants and flows are kept an hour past
    /// their end, sessions a day.
    #[must_use]
    pub const fn at(now: Millis) -> Self {
        Self {
            nonces: now,
            device_grants: now.saturating_sub(3_600_000),
            flows: now.saturating_sub(3_600_000),
            web_logins: now,
            app_logins: now,
            sessions: now.saturating_sub(86_400_000),
        }
    }
}

/// The storage of accounts: users, sessions, request nonces and the state
/// of sign-ins in progress.
#[allow(async_fn_in_trait)]
pub trait AccountStorage {
    /// The user an identity provider's `issuer` and `subject` name.
    async fn user_by_identity(&self, issuer: &str, subject: &str) -> StorageResult<Option<Id>>;

    /// The oldest user of `issuer` with `email`.
    async fn user_by_email(&self, issuer: &str, email: &str) -> StorageResult<Option<Id>>;

    async fn insert_user(&self, user: NewUser<'_>) -> StorageResult<()>;

    /// Sets a user's email and display name.
    async fn update_user(&self, user: Id, email: &str, name: &str) -> StorageResult<()>;

    /// Links a user of `from_issuer` to the identity `issuer` and `subject`,
    /// and sets its display name. Changes nothing when the user's issuer is
    /// no longer `from_issuer`.
    async fn link_user(
        &self,
        user: Id,
        from_issuer: &str,
        issuer: &str,
        subject: &str,
        name: &str,
    ) -> StorageResult<()>;

    /// Whether `user` belongs to `issuer`.
    async fn user_has_issuer(&self, user: Id, issuer: &str) -> StorageResult<bool>;

    /// Sets whether a user may sign in; answers whether the user exists.
    async fn set_user_active(&self, user: Id, active: bool) -> StorageResult<bool>;

    async fn user_summary(&self, user: Id) -> StorageResult<Option<UserSummary>>;

    /// Every user, oldest first.
    async fn user_summaries(&self) -> StorageResult<Vec<UserSummary>>;

    async fn insert_session(&self, session: NewSession<'_>) -> StorageResult<()>;

    /// The session with the SHA-256 `token_hash` of its token.
    async fn session(&self, token_hash: &[u8]) -> StorageResult<Option<SessionRecord>>;

    /// Records that the session was used at `now`.
    async fn touch_session(&self, token_hash: &[u8], now: Millis) -> StorageResult<()>;

    /// The sessions of `user` that are neither revoked nor expired at
    /// `now`, newest first.
    async fn sessions_of_user(&self, user: Id, now: Millis) -> StorageResult<Vec<SessionSummary>>;

    async fn revoke_session(&self, token_hash: &[u8]) -> StorageResult<()>;

    /// Revokes the sessions of `user` that are live at `now`, except the
    /// one with the token hash `keep`; answers how many.
    async fn revoke_other_sessions(&self, user: Id, keep: &[u8], now: Millis)
    -> StorageResult<u64>;

    /// Revokes the live sessions of `user`; answers how many.
    async fn revoke_sessions_of_user(&self, user: Id) -> StorageResult<u64>;

    /// Revokes the live sessions bound to `signing_key`; answers how many.
    async fn revoke_sessions_of_key(&self, signing_key: &PublicKey) -> StorageResult<u64>;

    /// Revokes the live sessions of `kind`; answers how many.
    async fn revoke_sessions_of_kind(&self, kind: SessionKind) -> StorageResult<u64>;

    /// Records a request nonce until `expires`; answers `false` when the
    /// nonce is already recorded.
    async fn remember_nonce(&self, nonce: &str, expires: Millis) -> StorageResult<bool>;

    /// Whether a device grant holds `user_code`.
    async fn user_code_taken(&self, user_code: &str) -> StorageResult<bool>;

    async fn insert_device_grant(&self, grant: NewDeviceGrant<'_>) -> StorageResult<()>;

    /// The device grant with the SHA-256 `code_hash` of its device code.
    async fn device_grant(&self, code_hash: &[u8]) -> StorageResult<Option<DeviceGrant>>;

    /// Records a poll of a device grant at `time`.
    async fn record_grant_poll(&self, code_hash: &[u8], time: Millis) -> StorageResult<()>;

    /// Marks an approved device grant consumed; answers `false` when it was
    /// not approved, so each grant yields one session.
    async fn consume_device_grant(&self, code_hash: &[u8]) -> StorageResult<bool>;

    /// The pending device grant with `user_code` that is live at `now`.
    async fn pending_grant(
        &self,
        user_code: &str,
        now: Millis,
    ) -> StorageResult<Option<PendingGrant>>;

    /// Approves or denies the pending device grant with `user_code` for
    /// `user`, when it is live at `now`; answers whether it was.
    async fn decide_device_grant(
        &self,
        user_code: &str,
        user: Id,
        approved: bool,
        now: Millis,
    ) -> StorageResult<bool>;

    async fn insert_flow(&self, flow: &SignInFlow) -> StorageResult<()>;

    /// The flow with the OAuth `state` whose person has not signed in yet.
    async fn unclaimed_flow(&self, state: &str) -> StorageResult<Option<SignInFlow>>;

    /// Records the person who signed in through a flow and the approval
    /// token of its decision page.
    async fn claim_flow(&self, state: &str, user: Id, approval: &str) -> StorageResult<()>;

    /// The flow whose decision page carries `approval`.
    async fn flow_by_approval(&self, approval: &str) -> StorageResult<Option<ApprovalFlow>>;

    async fn delete_flow(&self, state: &str) -> StorageResult<()>;

    async fn insert_web_login(
        &self,
        cookie_hash: &[u8],
        user: Id,
        expires: Millis,
    ) -> StorageResult<()>;

    /// Removes and answers the console sign-in with the SHA-256
    /// `cookie_hash` of its cookie.
    async fn take_web_login(&self, cookie_hash: &[u8]) -> StorageResult<Option<WebLogin>>;

    async fn insert_app_login(
        &self,
        code_hash: &[u8],
        challenge: &str,
        user: Id,
        expires: Millis,
    ) -> StorageResult<()>;

    /// Removes and answers the app sign-in with the SHA-256 `code_hash` of
    /// its code.
    async fn take_app_login(&self, code_hash: &[u8]) -> StorageResult<Option<AppLogin>>;

    /// Deletes what expired before the cutoffs.
    async fn prune_expired(&self, cutoffs: ExpiryCutoffs) -> StorageResult<()>;
}

/// The storage shared by every organization: which organizations exist,
/// and server-wide settings.
///
/// Which organizations an account belongs to each backend answers its own
/// way: the self-hosted server from its enrollments and logs, a hosted
/// account object from its memberships.
#[allow(async_fn_in_trait)]
pub trait Directory {
    /// Every organization, oldest first.
    async fn orgs(&self) -> StorageResult<Vec<OrgSummary>>;

    async fn org_exists(&self, org: Id) -> StorageResult<bool>;

    /// When the emergency window closes, as the operator last set it; zero
    /// or a past time when it is closed.
    async fn emergency_until(&self) -> StorageResult<Option<Millis>>;

    async fn set_emergency_until(&self, until: Millis) -> StorageResult<()>;

    /// Whether the operator let `account` found organizations.
    async fn founding_granted(&self, account: Id) -> StorageResult<bool>;

    /// Lets `account` found organizations from `now` on; answers `false`
    /// when it already could.
    async fn grant_founding(&self, account: Id, now: Millis) -> StorageResult<bool>;

    /// Takes the founding grant of `account` back; answers `false` when it
    /// had none.
    async fn revoke_founding(&self, account: Id) -> StorageResult<bool>;

    /// Every account the operator let found organizations, oldest grant
    /// first.
    async fn founding_grants(&self) -> StorageResult<Vec<FoundingGrant>>;
}

/// Accounts' requests to found organizations. A backend that takes such
/// requests keeps them beside the founding grants.
#[allow(async_fn_in_trait)]
pub trait FoundingRequestStorage {
    /// The request of `account`, decided or not.
    async fn founding_request(
        &self,
        account: Id,
    ) -> StorageResult<Option<crate::founding::FoundingRequest>>;

    /// Stores a waiting request of `account`, replacing a decided one.
    /// Answers `false`, storing nothing, when a request of the account
    /// still waits.
    async fn put_founding_request(
        &self,
        account: Id,
        note: Option<&str>,
        now: Millis,
    ) -> StorageResult<bool>;

    /// Every request, oldest first.
    async fn founding_requests(&self) -> StorageResult<Vec<crate::founding::FoundingRequest>>;

    /// Records `decision` on the waiting request of `account`. Answers
    /// `false`, recording nothing, when the account has no waiting request.
    async fn decide_founding_request(
        &self,
        account: Id,
        decision: crate::founding::Decision,
        now: Millis,
    ) -> StorageResult<bool>;
}

/// An account the operator let found organizations, and since when.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FoundingGrant {
    pub account: Id,
    pub granted: Millis,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn grants_and_flows_outlive_their_end_by_an_hour_and_sessions_by_a_day() {
        let now = 100_000_000;
        assert_eq!(
            ExpiryCutoffs::at(now),
            ExpiryCutoffs {
                nonces: now,
                device_grants: now - 3_600_000,
                flows: now - 3_600_000,
                web_logins: now,
                app_logins: now,
                sessions: now - 86_400_000,
            }
        );
        assert_eq!(ExpiryCutoffs::at(0).sessions, 0);
    }
}
