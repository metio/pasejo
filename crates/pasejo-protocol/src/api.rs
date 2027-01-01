// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! Request and response bodies of the HTTP API under `/v1`.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::Millis;
use crate::checkpoint::{AuditEvent, Checkpoint};
use crate::device::{DeviceKind, DeviceRecord};
use crate::encoding::{Bytes, Hash, Id};
use crate::envelope::{Envelope, PublicKey};
use crate::log::{Principal, StoreRole};
use crate::store::SealedObject;

/// The release of this protocol code. `dev/set-version.sh` sets it to the
/// release's calendar version, so every program built from one release
/// reports the same version.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// The kind of program that talks to a server.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientKind {
    Cli,
    BrowserHost,
    Mobile,
    Bridge,
    Console,
}

impl ClientKind {
    /// The kind as it appears in [`user_agent`].
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Cli => "cli",
            Self::BrowserHost => "browser-host",
            Self::Mobile => "mobile",
            Self::Bridge => "bridge",
            Self::Console => "console",
        }
    }
}

/// The `User-Agent` a program of `kind` sends: `pasejo/<version> (<kind>)`.
/// It is unsigned, since a client that lies about its version could sign
/// the lie as well.
#[must_use]
pub fn user_agent(kind: ClientKind) -> String {
    format!("pasejo/{VERSION} ({})", kind.as_str())
}

/// Stable error codes. Clients translate them; the message is English
/// diagnostics for logs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    BadRequest,
    Unauthorized,
    InvalidProof,
    Forbidden,
    PendingDevice,
    NotFound,
    UnknownOrg,
    UnknownStore,
    Conflict,
    Rejected,
    RateLimited,
    Locked,
    TooLarge,
    AuthorizationPending,
    SlowDown,
    ExpiredToken,
    AccessDenied,
    Unavailable,
    Internal,
    /// An organization policy forbids the request; `ErrorBody::policy`
    /// names the key.
    Policy,
    /// The organization's plan does not allow more: seats, devices,
    /// stores, storage or organizations.
    PlanLimit,
    /// The organization's subscription lapsed: it is read-only except for
    /// writes that protect what it holds.
    PlanLapsed,
    /// The organization is disabled until its subscription is paid again.
    PlanDisabled,
    /// The organization's subscription lapsed and it replaced as many
    /// existing objects today as a lapsed organization may.
    PlanLapsedLimit,
    /// Only post-quantum account passkeys are accepted here, and this one's
    /// key is classic.
    ClassicPasskey,
}

impl ErrorCode {
    #[must_use]
    pub const fn status(self) -> u16 {
        match self {
            Self::BadRequest
            | Self::Rejected
            | Self::AuthorizationPending
            | Self::SlowDown
            | Self::ExpiredToken
            | Self::AccessDenied => 400,
            Self::Unauthorized | Self::InvalidProof => 401,
            Self::Forbidden | Self::PendingDevice | Self::Policy | Self::ClassicPasskey => 403,
            Self::NotFound | Self::UnknownOrg | Self::UnknownStore => 404,
            Self::PlanLimit | Self::PlanLapsed | Self::PlanDisabled | Self::PlanLapsedLimit => 402,
            Self::Conflict => 409,
            Self::TooLarge => 413,
            Self::Locked => 423,
            Self::RateLimited => 429,
            Self::Unavailable => 503,
            Self::Internal => 500,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErrorBody {
    pub code: ErrorCode,
    pub message: String,
    /// The store's current index version, on `conflict`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_version: Option<u64>,
    /// The policy key that forbids the request, on `policy`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy: Option<String>,
}

/// `GET /v1/server`: what a server says about itself. Each flag names a
/// feature of its own, so they stay separate fields.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerInfo {
    pub version: String,
    pub checkpoint_key: PublicKey,
    pub oidc: bool,
    /// Whether people sign in with passkeys on the server's own pages.
    #[serde(default)]
    pub passkeys: bool,
    pub break_glass: bool,
    pub emergency_until: Option<Millis>,
    /// The operator's policy layer, which every organization on this
    /// server is held to.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub policy: BTreeMap<String, crate::log::PolicySetting>,
    /// Whether the server sells organizations: its `/checkout` page takes
    /// an account identifier as `?account=` and opens the payment
    /// provider's checkout for that account.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub checkout: bool,
    /// Whether the server opens the payment provider's customer portal
    /// for an organization's admins at
    /// `POST /v1/orgs/{org}/billing/portal`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub billing_portal: bool,
    /// Whether the server takes an epoch with its wrappings in one request
    /// ([`EpochStart`]). Clients start no epoch on a server without it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub epoch_start: bool,
    /// Whether the server takes post-quantum wrappings only, whatever an
    /// organization's `pq_wrappings` setting says.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub require_pq_wrappings: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceAuthorizationRequest {
    pub signing_key: PublicKey,
    pub label: String,
}

/// RFC 8628 device authorization response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceAuthorization {
    pub device_code: String,
    pub user_code: String,
    pub verification_uri: String,
    pub verification_uri_complete: String,
    pub expires_in: u64,
    pub interval: u64,
}

/// A `token/v1` envelope over a [`crate::envelope::TokenClaim`]. The
/// envelope's device field is unused for claims, which name their key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenRequest {
    pub claim: Envelope,
    /// The workload JWT, for `workload` claims.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jwt: Option<String>,
    /// The PKCE code verifier, for `app` claims.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verifier: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenResponse {
    pub token: String,
    pub expires: Millis,
    pub user: Option<Id>,
    /// The only organization the session reaches, when a binding in its log
    /// started the session. A client that named an organization refuses an
    /// answer without it: a server that does not know the field may have
    /// started a session that reaches every organization.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub org: Option<Id>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrgSummary {
    pub id: Id,
    pub name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Me {
    pub user: Id,
    pub name: String,
    pub email: String,
    pub machine: bool,
    pub orgs: Vec<OrgSummary>,
    /// Whether the account may found an organization now. Absent from
    /// servers that do not answer it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub org_creation: Option<OrgCreation>,
    /// Where the account's request to found organizations stands. Absent
    /// from servers that take no such requests.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub founding_request: Option<FoundingRequestStatus>,
    /// Whether founding is by invitation only: the operator admits only the
    /// accounts it granted founding, and sells no organization.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub invite_only: bool,
}

/// A live session of the signed-in account, as `GET /v1/me/sessions` lists
/// it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountSession {
    /// Names the session to its account. It is derived one way from the
    /// session token's hash and grants nothing.
    pub id: String,
    /// What the session may do: `person`, `machine`, `workload`,
    /// `emergency` or `paper`.
    pub kind: String,
    /// The sign-in route that created the session. Absent for sessions
    /// whose route was not recorded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    /// The device key the session's requests are signed with.
    pub signing_key: PublicKey,
    pub created: Millis,
    pub expires: Millis,
    /// When the session last made a request, to about a minute. Absent
    /// before its first one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_used: Option<Millis>,
    /// Whether this is the session that asked.
    pub current: bool,
}

/// The answer to `GET /v1/me/sessions`: the session that asked first, then
/// the most recently used.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountSessions {
    pub sessions: Vec<AccountSession>,
}

/// The answer to `POST /v1/me/sessions/revoke-others`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionsEnded {
    pub ended: u64,
}

/// Where an account's request to found organizations stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FoundingRequestStatus {
    /// The account asked nothing.
    None,
    /// The operator has not decided yet.
    Pending,
    Declined,
    /// The operator granted the account founding.
    Granted,
}

/// `POST /v1/founding/request`: an account asks the operator to let it
/// found organizations, with an optional short note.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FoundingRequestBody {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// The most characters a founding request's note holds.
pub const MAX_FOUNDING_NOTE_CHARS: usize = 280;

/// Why a founding request's note is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoteProblem {
    /// The note holds more than [`MAX_FOUNDING_NOTE_CHARS`] characters.
    TooLong,
    /// The note holds a control character, such as a line break.
    ControlCharacter,
}

/// The note of a founding request as the server stores it: trimmed, or
/// `None` for an empty one.
///
/// Servers and clients share this rule, so a client refuses a note before
/// sending it exactly when the server would.
///
/// # Errors
///
/// Names the [`NoteProblem`] of a note the server refuses.
pub fn founding_note(note: Option<&str>) -> Result<Option<String>, NoteProblem> {
    let Some(note) = note.map(str::trim).filter(|note| !note.is_empty()) else {
        return Ok(None);
    };
    if note.chars().count() > MAX_FOUNDING_NOTE_CHARS {
        return Err(NoteProblem::TooLong);
    }
    if note.chars().any(char::is_control) {
        return Err(NoteProblem::ControlCharacter);
    }
    Ok(Some(note.to_owned()))
}

/// The server's answer to whether an account may found an organization.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OrgCreation {
    Allowed,
    /// The operator does not let this account found organizations.
    Forbidden,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateOrg {
    pub genesis: Envelope,
}

/// Creates a machine user of an organization: 1 to 64 of `a-z`, `0-9`, `.`,
/// `-` and `_`, starting with a letter or digit. A name the organization
/// used before answers the same user.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateMachine {
    pub name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogPage {
    pub entries: Vec<Envelope>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Append {
    pub entry: Envelope,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Appended {
    pub seq: u64,
    pub head: Hash,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Proposal {
    pub id: Id,
    pub entry: Envelope,
    pub created: Millis,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Proposals {
    pub proposals: Vec<Proposal>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Cosign {
    pub signature: crate::envelope::Signature,
}

/// What a device asks to be enrolled as. The server fills in the user from
/// the session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnrollmentRequest {
    pub id: Id,
    pub kind: DeviceKind,
    pub recipient: String,
    pub label: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protection: Option<crate::policy::Protection>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attestation: Option<crate::attestation::DeviceAttestation>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Enrollment {
    pub device: DeviceRecord,
    pub fingerprint: String,
    pub requested: Millis,
    pub user_name: String,
    pub user_email: String,
    /// Whether the enrolling user is a machine. A server that does not say
    /// so leaves it out, which reads as a person.
    #[serde(default)]
    pub user_machine: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Enrollments {
    pub enrollments: Vec<Enrollment>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserSummary {
    pub id: Id,
    pub name: String,
    pub email: String,
    pub machine: bool,
    pub active: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Users {
    pub users: Vec<UserSummary>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoreSummary {
    pub id: Id,
    pub epoch: Option<u64>,
    pub version: u64,
    pub role: Option<StoreRole>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Stores {
    pub stores: Vec<StoreSummary>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Wrapping {
    pub epoch: u64,
    pub device: Id,
    pub full: bool,
    pub ciphertext: Bytes,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChainLink {
    pub epoch: u64,
    pub prev_names: Bytes,
    pub prev_data: Bytes,
}

/// One store as the recovery export carries it: the recovery recipient's
/// wrappings, the epoch chain, the current index and the latest version of
/// every object.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryStore {
    pub id: Id,
    pub keys: Keys,
    pub index: Option<Envelope>,
    pub objects: Vec<crate::store::SealedObject>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryExport {
    pub stores: Vec<RecoveryStore>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Keys {
    pub wrappings: Vec<Wrapping>,
    pub chain: Vec<ChainLink>,
    /// Whether the server still holds a wrapping of the store's keys, for
    /// any device and epoch, that a classic key opens. A purge deletes them.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub classic: bool,
}

/// What a purge of classic wrappings deleted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Purged {
    pub wrappings: u64,
    pub objects: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WrappingUpload {
    pub device: Id,
    /// Whether the wrapping carries the data key.
    pub full: bool,
    pub ciphertext: Bytes,
}

/// `POST /v1/orgs/{org}/stores/{store}/epochs`: the `store.epoch` entry that
/// starts an epoch together with what opens it. A server stores all of it
/// or nothing, so no epoch is current that nobody can open.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EpochStart {
    pub entry: Envelope,
    /// The link into this epoch; `None` for a store's first epoch.
    pub chain: Option<ChainLink>,
    /// One wrapping for every device the entry names.
    pub wrappings: Vec<WrappingUpload>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WrappingsUpload {
    pub epoch: u64,
    pub wrappings: Vec<WrappingUpload>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndexResponse {
    pub index: Option<Envelope>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LookupResponse {
    pub version: u64,
    pub lookup: Option<Bytes>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObjectRef {
    pub id: Id,
    pub version: u64,
}

/// Reads a device made from its offline copy while the organization allowed
/// offline reads, reported when it reconnects.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OfflineReadsRequest {
    pub reads: Vec<OfflineRead>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct OfflineRead {
    pub id: Id,
    pub version: u64,
    /// When the device read the value, by its own clock.
    pub time: Millis,
}

/// Objects to fetch.
///
/// A machine that serves several tenants, such as the Kubernetes bridge,
/// names the tenant it fetches for; the server records
/// the label with every read. The label is part of the signed request body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObjectsRequest {
    pub objects: Vec<ObjectRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant: Option<String>,
}

/// The longest tenant label.
pub const MAX_TENANT_LEN: usize = 128;

/// Whether `label` may name a tenant: 1 to [`MAX_TENANT_LEN`] ASCII
/// letters, digits, `-`, `.`, `_` or `/`, enough for Kubernetes namespace
/// and object names.
#[must_use]
pub fn valid_tenant(label: &str) -> bool {
    !label.is_empty()
        && label.len() <= MAX_TENANT_LEN
        && label
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-._/".contains(&byte))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObjectsResponse {
    pub objects: Vec<SealedObject>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Commit {
    pub index: Envelope,
    pub lookup: Option<Bytes>,
    pub objects: Vec<SealedObject>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Committed {
    pub version: u64,
}

/// One pending action; see the design's "Pending actions".
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "kebab-case")]
pub enum Action {
    ApproveDevice {
        enrollment: Box<Enrollment>,
    },
    JoinMember {
        user: Id,
        name: String,
        email: String,
    },
    RemoveMember {
        user: Id,
    },
    SyncTeam {
        team: Id,
        name: String,
        exists: bool,
        add: Vec<Id>,
        remove: Vec<Id>,
    },
    RotateEpoch {
        store: Id,
        epoch: u64,
    },
    WrapKeys {
        store: Id,
        epoch: u64,
        devices: Vec<Id>,
    },
    RevokeExpired {
        store: Id,
        principal: Principal,
    },
    RevokeGrant {
        store: Id,
        principal: Principal,
        review: Id,
    },
    CosignCheckpoint {
        seq: u64,
    },
    /// A device to replace with a new one: its protection falls short of
    /// `key_protection`, and it holds no keys of new epochs until an admin
    /// revokes it and its owner enrolls one that meets the policy, or it
    /// was added longer ago than `attestation_max_age_seconds` allows.
    ReplaceDevice {
        device: Id,
        user: Id,
        /// Absent from servers that list only `key_protection`.
        #[serde(default)]
        reason: ReplaceReason,
    },
}

/// Why a device is listed for replacement.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ReplaceReason {
    #[default]
    KeyProtection,
    AttestationAge,
}

impl ReplaceReason {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::KeyProtection => "key-protection",
            Self::AttestationAge => "attestation-age",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Actions {
    pub actions: Vec<Action>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RotationItem {
    pub id: Id,
    pub fetched: bool,
    pub rewritten: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rotation {
    pub user: Id,
    /// When the user's access ended, or `None` while it lasts.
    pub ended: Option<Millis>,
    pub items: Vec<RotationItem>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditPage {
    pub events: Vec<AuditEvent>,
    pub next: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckpointEntry {
    pub seq: u64,
    pub checkpoint: Checkpoint,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Checkpoints {
    pub checkpoints: Vec<CheckpointEntry>,
}

/// The latest audit tree head and the inclusion proof of one chain's leaf
/// in it. `head` is `None` while the server has signed no tree head, and
/// `proof` while the chain is younger than the latest one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditAnchor {
    pub head: Option<crate::tree::TreeHead>,
    pub proof: Option<crate::tree::InclusionProof>,
}

/// Signed audit tree heads, oldest first. `next` names the sequence number
/// to continue after when more follow.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TreeHeads {
    pub heads: Vec<crate::tree::TreeHead>,
    pub next: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReviewRequest {
    pub store: Id,
    pub reviewers: Vec<Id>,
    pub due: Millis,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Decision {
    Keep,
    Revoke,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReviewItem {
    pub principal: Principal,
    pub role: StoreRole,
    pub decision: Option<Decision>,
    pub decided_by: Option<Id>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Review {
    pub id: Id,
    pub store: Id,
    pub reviewers: Vec<Id>,
    pub due: Millis,
    pub created: Millis,
    pub created_by: Id,
    pub items: Vec<ReviewItem>,
    pub complete: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Reviews {
    pub reviews: Vec<Review>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReviewDecision {
    pub principal: Principal,
    pub decision: Decision,
}

/// A new invitation; its token is shown only here.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InvitationCreated {
    pub id: Id,
    pub token: String,
    pub expires: Millis,
}

/// An invitation as an organization admin sees it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InvitationInfo {
    pub id: Id,
    pub created_by: Id,
    pub created: Millis,
    pub expires: Millis,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub used: Option<Millis>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub used_by: Option<Id>,
    #[serde(default)]
    pub revoked: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Invitations {
    pub invitations: Vec<InvitationInfo>,
}

/// `POST /v1/invitations/redeem`
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedeemInvitation {
    pub token: String,
}

/// The organization a redeemed invitation asks to join.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Redeemed {
    pub org: Id,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScimTokenCreated {
    pub id: Id,
    pub token: String,
}

/// A live SCIM token, without its secret.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScimTokenInfo {
    pub id: Id,
    pub created: Millis,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScimTokens {
    pub tokens: Vec<ScimTokenInfo>,
}

/// The body of `PUT /v1/orgs/{org}/webhook`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebhookTarget {
    pub url: String,
}

/// `POST /v1/orgs/{org}/billing/portal`: links into the customer portal.
///
/// They lead to the payment provider's portal for the subscription that
/// pays for the organization. The links sign the customer in and expire
/// soon, so a client opens one right away and keeps none.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BillingPortal {
    /// The portal's overview: invoices, payment methods and every
    /// subscription of the customer.
    pub overview: String,
    /// Links that open the organization's subscription with a form
    /// already open, when the provider gives them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subscription: Option<SubscriptionLinks>,
}

/// Links into the customer portal for one subscription.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubscriptionLinks {
    pub view: String,
    pub update_payment_method: String,
    pub cancel: String,
}

/// `GET /v1/orgs/{org}/plan`: where an organization stands under its plan.
///
/// An organization without a plan record is active and unlimited; its
/// `plan`, `status` and `updated` are `None`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanView {
    /// The name of the plan in the operator's catalog.
    #[serde(default)]
    pub plan: Option<String>,
    #[serde(default)]
    pub status: Option<PlanStatus>,
    /// Whether the operator's catalog lacks the plan, which allows nothing
    /// to grow: every limit is then zero.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub unknown_plan: bool,
    /// When the plan record last changed.
    #[serde(default)]
    pub updated: Option<Millis>,
    pub phase: PlanPhase,
    /// When the subscription lapsed; `None` unless `status` is `lapsed`,
    /// like the two times below.
    #[serde(default)]
    pub lapsed_at: Option<Millis>,
    /// When the lapsed organization becomes, or became, disabled.
    #[serde(default)]
    pub disabled_from: Option<Millis>,
    /// From when the lapsed organization's data may be deleted. Whether the
    /// server deletes it is the operator's choice.
    #[serde(default)]
    pub deletable_from: Option<Millis>,
    pub limits: PlanLimits,
    pub usage: PlanUsage,
}

/// The status of the subscription behind a plan.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PlanStatus {
    Active,
    /// A renewal payment failed and the payment provider is still retrying.
    PastDue,
    Lapsed,
}

/// What an organization's plan lets it do now.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PlanPhase {
    Active,
    PastDue,
    /// Read-only, except for writes that protect what the organization
    /// holds.
    Lapsed,
    /// Every request is refused except the data export and the ones that
    /// lead back to a paid plan.
    Disabled,
}

/// The limits a plan sets; `None` is unlimited.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PlanLimits {
    /// Members with a role who are not machine users.
    pub seats: Option<u64>,
    /// Active devices of one user.
    pub devices_per_person: Option<u64>,
    /// Stores that are not deleted.
    pub stores: Option<u64>,
    /// Bytes of stored objects, every kept version included. The objects of a
    /// deleted store stay stored and count, so deleting a store frees none.
    pub storage_bytes: Option<u64>,
}

/// What an organization uses of each of its [`PlanLimits`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanUsage {
    pub seats: u64,
    pub stores: u64,
    pub storage_bytes: u64,
    pub devices_per_person: DeviceUsage,
}

/// How close users come to the limit of devices per person. Machine users
/// count too, since the limit holds for them as well.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceUsage {
    /// The most active devices one user holds.
    pub most: u64,
    /// The users with active devices who cannot add another, in ascending
    /// order; empty without a limit.
    pub at_limit: Vec<Id>,
}

/// An organization's webhook, without its secret.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebhookInfo {
    pub url: String,
    pub created: Millis,
    /// When the signing secret was last generated.
    pub rotated: Millis,
}

/// The answer to setting a webhook or rotating its secret. `secret` is
/// present when the server generated one, and it is never answered again.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebhookSecret {
    pub url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BreakGlassLogin {
    pub username: String,
    pub password: String,
    pub totp: String,
    pub signing_key: PublicKey,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EmergencyWindow {
    /// Milliseconds the window stays open, at most 24 hours; 0 closes it.
    pub duration: Millis,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EmergencyState {
    pub until: Option<Millis>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrgList {
    pub orgs: Vec<OrgSummary>,
}

/// Purposes of a [`crate::envelope::TokenClaim`].
pub mod purpose {
    pub const DEVICE: &str = "device";
    pub const WEB: &str = "web";
    pub const APP: &str = "app";
    pub const WORKLOAD: &str = "workload";
    pub const EMERGENCY: &str = "emergency";
    pub const BREAK_GLASS: &str = "break-glass";
    /// A paper device's sign-in; the claim's value is the server's
    /// challenge.
    pub const PAPER: &str = "paper";
}

/// A challenge a paper device signs to sign in: it is valid until
/// `expires` and answers once.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PaperChallenge {
    pub challenge: String,
    pub expires: Millis,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnrollmentStatus {
    pub pending: bool,
    pub active: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BreakGlassToken {
    pub token: String,
    pub expires: Millis,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_codes_serialize_snake_case_and_map_to_statuses() {
        assert_eq!(
            serde_json::to_string(&ErrorCode::UnknownStore).unwrap(),
            "\"unknown_store\""
        );
        assert_eq!(ErrorCode::Conflict.status(), 409);
        assert_eq!(ErrorCode::InvalidProof.status(), 401);
        assert_eq!(ErrorCode::PendingDevice.status(), 403);
        assert_eq!(ErrorCode::RateLimited.status(), 429);
        assert_eq!(
            serde_json::to_string(&ErrorCode::ClassicPasskey).unwrap(),
            "\"classic_passkey\""
        );
        assert_eq!(ErrorCode::ClassicPasskey.status(), 403);
    }

    #[test]
    fn an_enrollment_without_the_machine_flag_is_a_persons() {
        let mut enrollment = serde_json::json!({
            "device": {
                "id": Id([1; 16]),
                "user": Id([2; 16]),
                "kind": "age",
                "recipient": "age1",
                "signing_key": crate::envelope::Signer::public_key(
                    &crate::composite::CompositeKey::generate(),
                ),
                "label": "laptop",
            },
            "fingerprint": "",
            "requested": 0,
            "user_name": "Alice",
            "user_email": "",
        });
        let read = |value: &serde_json::Value| {
            serde_json::from_value::<Enrollment>(value.clone()).unwrap()
        };
        assert!(!read(&enrollment).user_machine);
        enrollment["user_machine"] = true.into();
        assert!(read(&enrollment).user_machine);
    }

    #[test]
    fn plan_refusals_answer_402_in_snake_case() {
        for (code, text) in [
            (ErrorCode::PlanLimit, "plan_limit"),
            (ErrorCode::PlanLapsed, "plan_lapsed"),
            (ErrorCode::PlanDisabled, "plan_disabled"),
            (ErrorCode::PlanLapsedLimit, "plan_lapsed_limit"),
        ] {
            assert_eq!(code.status(), 402);
            assert_eq!(serde_json::to_value(code).unwrap(), text);
        }
    }

    fn plan_view() -> PlanView {
        PlanView {
            plan: Some("team".into()),
            status: Some(PlanStatus::PastDue),
            unknown_plan: false,
            updated: Some(5),
            phase: PlanPhase::PastDue,
            lapsed_at: None,
            disabled_from: None,
            deletable_from: None,
            limits: PlanLimits {
                seats: Some(3),
                ..PlanLimits::default()
            },
            usage: PlanUsage {
                seats: 2,
                stores: 1,
                storage_bytes: 90,
                devices_per_person: DeviceUsage {
                    most: 2,
                    at_limit: vec![Id([1; 16])],
                },
            },
        }
    }

    #[test]
    fn plan_views_round_trip_and_name_an_unknown_plan_only_when_it_is_one() {
        let view = plan_view();
        let json = serde_json::to_value(&view).unwrap();
        assert_eq!(json["status"], "past_due");
        assert_eq!(json["phase"], "past_due");
        assert!(json.get("unknown_plan").is_none());
        assert_eq!(serde_json::from_value::<PlanView>(json).unwrap(), view);
        let unknown = PlanView {
            unknown_plan: true,
            ..view
        };
        let json = serde_json::to_value(&unknown).unwrap();
        assert_eq!(json["unknown_plan"], true);
        assert_eq!(serde_json::from_value::<PlanView>(json).unwrap(), unknown);
    }

    #[test]
    fn plan_views_read_past_limits_they_do_not_know() {
        let mut json = serde_json::to_value(plan_view()).unwrap();
        json["limits"]["teams"] = 4.into();
        json["usage"]["teams"] = 1.into();
        assert_eq!(
            serde_json::from_value::<PlanView>(json).unwrap(),
            plan_view()
        );
    }

    #[test]
    fn actions_are_tagged_in_kebab_case() {
        let action = Action::RotateEpoch {
            store: Id([0; 16]),
            epoch: 2,
        };
        let json = serde_json::to_value(&action).unwrap();
        assert_eq!(json["action"], "rotate-epoch");
        assert_eq!(serde_json::from_value::<Action>(json).unwrap(), action);
    }

    #[test]
    fn policy_refusals_name_their_key_and_answer_403() {
        let body = ErrorBody {
            code: ErrorCode::Policy,
            message: "x".into(),
            current_version: None,
            policy: Some("export_allowed".into()),
        };
        let json = serde_json::to_value(&body).unwrap();
        assert_eq!(json["code"], "policy");
        assert_eq!(json["policy"], "export_allowed");
        assert_eq!(ErrorCode::Policy.status(), 403);
        assert_eq!(serde_json::from_value::<ErrorBody>(json).unwrap(), body);
    }

    #[test]
    fn conflict_bodies_carry_the_current_version_only_when_set() {
        let body = ErrorBody {
            code: ErrorCode::Conflict,
            message: "x".into(),
            current_version: None,
            policy: None,
        };
        assert!(
            !serde_json::to_string(&body)
                .unwrap()
                .contains("current_version")
        );
        assert!(!serde_json::to_string(&body).unwrap().contains("policy"));
    }
}
