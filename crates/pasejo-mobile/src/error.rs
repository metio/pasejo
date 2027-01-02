// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

use pasejo_protocol::api::ErrorCode;
use pasejo_protocol::audit::FailureKind;

/// Why a call failed. `Verification` means something the server returned
/// did not verify and must never be retried silently or shown as an outage.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, uniffi::Error)]
pub enum MobileError {
    #[error("cannot reach the server: {reason}")]
    Network { reason: String },
    #[error("the server refused: {reason}")]
    Refused { reason: String },
    #[error("verification failed: {reason}")]
    Verification { reason: String },
    #[error("not signed in")]
    NotSignedIn,
    #[error("the stores are locked")]
    Locked,
    #[error("not found")]
    NotFound,
    /// A store file that is not encrypted to this device's key.
    #[error("the store file is not encrypted to this device")]
    NotARecipient,
    /// A store file refused a read or an edit; the app words the reason.
    #[error("the store file refused: {refusal:?}")]
    File { refusal: FileRefusal },
    /// The password options produce no password; the app words the reason.
    #[error("the password options refused: {refusal:?}")]
    Password { refusal: PasswordRefusal },
    #[error("the device key failed: {reason}")]
    Key { reason: String },
    /// The organization's log holds entries of a kind this release does
    /// not know; the app asks the person to upgrade.
    #[error("the organization uses a newer pasejo")]
    Outdated,
    /// The server cannot store an epoch of a store's keys together with its
    /// wrappings; its operator has to upgrade it. Nothing was changed.
    #[error("the server is too old to change a store's keys")]
    ServerOutdated,
    /// An organization, device or operator policy refused the request; the
    /// app words the denial.
    #[error("the policy {key} forbids this", key = denial.key)]
    Policy { denial: crate::policy::PolicyDenial },
    /// A request the core refused before doing anything; the app words the
    /// reason.
    #[error("refused: {reason:?}")]
    Invalid { reason: InvalidReason },
    /// A write to a server store that the core or the server refused; the
    /// app words the reason.
    #[error("the write was refused: {refusal:?}")]
    Write { refusal: WriteRefusal },
    /// The organization's plan refused the request; the app words the
    /// reason.
    #[error("the organization's plan refused: {refusal:?}")]
    Plan { refusal: PlanRefusal },
    /// A file to import does not read; the app words the reason.
    #[error("the file does not import: {refusal:?}")]
    Import { refusal: ImportRefusal },
    /// The account passkey could not be created or used; the app words the
    /// reason.
    #[error("the passkey was refused: {refusal:?}")]
    Passkey { refusal: PasskeyRefusal },
    /// A copy or move between two stores the core refused, or a move that
    /// left the entry in both stores; the app words the reason.
    #[error("the transfer was refused: {refusal:?}")]
    Transfer { refusal: TransferRefusal },
    /// A founding, or a request to be let found organizations, that the
    /// core or the server refused; the app words the reason.
    #[error("the founding was refused: {refusal:?}")]
    Founding {
        refusal: crate::founding::FoundingRefusal,
    },
    /// A change of the organization that the core refused before signing
    /// it; the app words the reason.
    #[error("the change was refused: {refusal:?}")]
    Admin { refusal: crate::admin::AdminRefusal },
    /// The organization's archive was not exported; the app words the
    /// reason.
    #[error("the export failed: {refusal:?}")]
    Export { refusal: ExportRefusal },
    /// The server serves this person no audit trail; the app words the
    /// reason.
    #[error("the audit trail was refused: {refusal:?}")]
    Audit { refusal: AuditRefusal },
    /// An audit trail failed verification, which must be shown and never
    /// be taken for an outage. `reason` is an English diagnostic.
    #[error("the audit trail failed verification: {reason}")]
    AuditFailed {
        failure: AuditFailure,
        reason: String,
    },
    /// An emergency sign-in the core or the server refused; the app words
    /// the reason.
    #[error("the emergency sign-in was refused: {refusal:?}")]
    Emergency { refusal: EmergencyRefusal },
    /// Recovering the organization was refused before anything was fetched;
    /// the app words the reason.
    #[error("the recovery was refused: {refusal:?}")]
    Recovery { refusal: RecoveryRefusal },
}

/// Why an emergency sign-in was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum EmergencyRefusal {
    /// The app did not verify the person for this sign-in.
    VerificationRequired,
    /// The server has no emergency window open.
    WindowClosed,
    /// No active device of an organization on the server holds this
    /// device's key, or its user is suspended.
    NotAdmitted,
}

impl From<EmergencyRefusal> for MobileError {
    fn from(refusal: EmergencyRefusal) -> Self {
        Self::Emergency { refusal }
    }
}

/// Why the organization was not recovered.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum RecoveryRefusal {
    /// The organization names no recovery recipient.
    NoRecipient,
    /// The person is no admin of the organization.
    NotAdmin,
    /// The identity is no age X25519 or post-quantum key: a plugin or SSH
    /// key, a passphrase-protected file or something else.
    UnsupportedIdentity,
    /// The identity does not belong to the organization's recovery
    /// recipient.
    WrongIdentity,
}

impl From<RecoveryRefusal> for MobileError {
    fn from(refusal: RecoveryRefusal) -> Self {
        Self::Recovery { refusal }
    }
}

/// Why the organization's archive was not exported. `reason` is an English
/// diagnostic for logs.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum ExportRefusal {
    /// The server answered no archive this release knows; the sink
    /// received nothing.
    NotAnArchive,
    /// The archive names another server key than the pinned one; the sink
    /// received nothing.
    OtherKey,
    /// The download broke off; the sink may hold a part of the archive.
    Download { reason: String },
    /// The sink failed; it may hold a part of the archive.
    Write { reason: String },
}

/// Why the server serves no audit trail.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum AuditRefusal {
    /// The person is neither an admin nor an auditor of the organization.
    NotPermitted,
    /// The server offers no audit trails.
    NotOffered,
}

/// Which check an audit trail failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum AuditFailure {
    /// A checkpoint is not the server's, is about something else, or
    /// contradicts the events.
    Checkpoint,
    /// A co-signature of a checkpoint is not by a device of the
    /// organization.
    Cosignature,
    /// Events are missing, altered or out of order.
    Chain,
    /// The server's audit tree contradicts the trail or what this device
    /// saw of it before.
    Tree,
}

impl From<FailureKind> for AuditFailure {
    fn from(kind: FailureKind) -> Self {
        match kind {
            FailureKind::Checkpoint => Self::Checkpoint,
            FailureKind::Cosignature => Self::Cosignature,
            FailureKind::Chain => Self::Chain,
            FailureKind::Tree => Self::Tree,
        }
    }
}

/// Why the account passkey could not be created or used.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum PasskeyRefusal {
    /// The app passed an origin that is no app origin of a platform the
    /// core knows, such as `android:apk-key-hash:<hash>`.
    AppOrigin,
    /// The server's relying party is neither its own host nor a domain
    /// above it.
    RelyingParty,
    /// The server offers no algorithm the core creates keys for (ML-DSA-87,
    /// ML-DSA-65 or ES256).
    Algorithm,
    /// The store does not accept passkeys, because more than one person
    /// reads it and its setting does not allow them.
    StoreRefuses,
    /// The passkey belongs to another relying party than the server's.
    OtherRelyingParty,
    /// The server does not accept the passkey or the app's origin. After
    /// [`crate::Device::finish_passkey_sign_up`] this also means that no
    /// account holds the passkey. After
    /// [`crate::Device::sign_in_with_passkey`] either no account holds it, or
    /// the account holding it refuses classic passkeys and this one is
    /// classic; such an account always holds a post-quantum passkey as well.
    NotAccepted,
    /// The server refused the registration of a sign-up whose earlier
    /// answer may have been lost, or that continued in a restored state:
    /// the account may exist. Signing in with the passkey tells; when that
    /// answers `NotAccepted`, no account holds it or its account refuses
    /// this classic passkey, and removing it locks nobody out.
    Unconfirmed,
    /// No passkey sign-up is in progress.
    NoSignUp,
    /// The store does not hold the sign-up's passkey as written, so the
    /// save was never written or the file was replaced since. The sign-up
    /// is over and no account exists.
    NotSaved,
    /// A browser's origin may not use the relying party it names: the
    /// relying party is neither the origin's host nor a registrable domain
    /// above it.
    OriginMismatch,
    /// An open store holds a passkey the relying party lists in
    /// `excludeCredentials`: the account has a passkey here already.
    Excluded,
    /// The passkey is not among those a query offers this request: another
    /// relying party, missing from `allowCredentials`, or hidden by its
    /// login's `pasejo-fill` policy.
    NotOffered,
    /// The relying party requires user verification and the app did not
    /// verify the person for this operation: the prompt was cancelled or
    /// failed, or the app did not show one. Nothing was signed or created.
    /// An assertion that would release results of the `prf` extension
    /// requires it whatever the relying party's `userVerification` says.
    VerificationRequired,
    /// The `prf` extension's input carries `evalByCredential` in a creation
    /// or in a request without `allowCredentials`. WebAuthn answers the
    /// caller with a `NotSupportedError`.
    PrfNotSupported,
    /// The `prf` extension's `evalByCredential` names a credential that
    /// `allowCredentials` does not list. WebAuthn answers the caller with a
    /// `SyntaxError`.
    PrfSyntax,
}

impl From<pasejo_protocol::passkey::prf::InputError> for PasskeyRefusal {
    fn from(error: pasejo_protocol::passkey::prf::InputError) -> Self {
        use pasejo_protocol::passkey::prf::InputError;
        match error {
            InputError::NotSupported => Self::PrfNotSupported,
            InputError::Syntax => Self::PrfSyntax,
        }
    }
}

impl From<PasskeyRefusal> for MobileError {
    fn from(refusal: PasskeyRefusal) -> Self {
        Self::Passkey { refusal }
    }
}

/// Why a copy or move of an entry between two stores was refused, or did
/// not finish.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum TransferRefusal {
    /// Source and target are the same store; renaming covers that.
    SameStore,
    /// The target holds an entry of that kind under the name, and the
    /// request does not overwrite it.
    TargetTaken,
    /// The entry needs a name in the target.
    NameMissing,
    /// A transfer naming a server store went to `FileStores`, which holds
    /// only store files; `Device` runs it.
    NeedsDevice,
    /// A move into a store file was finished before the target's save
    /// holding the entry was reported as written.
    TargetNotSaved,
    /// The target holds the entry, but removing it from the source failed:
    /// the entry is in both stores.
    SourceKept { reason: String },
}

/// Why a write to a server store was refused.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum WriteRefusal {
    /// The person holds no writer grant on the store, or the server says
    /// so.
    ReadOnly,
    /// The stores are open from the offline copy; writes need the server.
    Offline,
    /// A secret needs a name.
    NameMissing,
    /// The new name is taken.
    NameTaken,
    /// A username or password saved from autofill spans several lines,
    /// which would add fields to the secret.
    MultilineValue,
    /// Another device changed, created or removed `name` since this device
    /// last fetched the store's index; nothing was written.
    ConcurrentChange { name: String },
    /// The store kept changing while the write was retried; nothing was
    /// written.
    Busy,
    /// The store's keys were rotated since the unlock; unlocking again
    /// opens the new keys.
    Rekeyed,
    /// The server refused the commit as too large.
    TooLarge,
}

/// Why the organization's plan refused a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum PlanRefusal {
    /// The plan allows no more seats, devices, stores or storage.
    Limit,
    /// The subscription lapsed; the organization is read-only, apart from
    /// revoking and removing access and updating existing entries one at
    /// a time.
    Lapsed,
    /// The subscription lapsed and the organization updated as many
    /// existing entries today as a lapsed organization may.
    LapsedLimit,
    /// The organization is disabled until its subscription is paid again.
    Disabled,
    /// A plan answer this release does not know.
    Other,
}

impl PlanRefusal {
    /// The refusal of a `402` answer carrying `code`; `Other` for an answer
    /// without a plan code this release knows.
    const fn of(code: Option<ErrorCode>) -> Self {
        match code {
            Some(ErrorCode::PlanLimit) => Self::Limit,
            Some(ErrorCode::PlanLapsed) => Self::Lapsed,
            Some(ErrorCode::PlanLapsedLimit) => Self::LapsedLimit,
            Some(ErrorCode::PlanDisabled) => Self::Disabled,
            _ => Self::Other,
        }
    }
}

impl From<WriteRefusal> for MobileError {
    fn from(refusal: WriteRefusal) -> Self {
        Self::Write { refusal }
    }
}

/// Why a file to import does not read.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum ImportRefusal {
    /// The file is not UTF-8 CSV; carries the parser's message.
    NotCsv { reason: String },
    /// The header lacks a column the format requires.
    MissingColumn { column: String },
    /// The header names a required column twice.
    DuplicateColumn { column: String },
}

/// Why the core refused a request before doing anything.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum InvalidReason {
    /// The server address is not a URL.
    NotAUrl,
    /// The server address does not use https.
    ServerNotHttps,
    /// The server address carries a path.
    ServerWithPath,
    /// The organization is not an identifier.
    NotAnIdentifier,
    /// The organization fingerprint is malformed.
    NotAFingerprint,
    /// The organization on the server is not the one the given fingerprint
    /// names, or the fingerprint is not that of the joined organization.
    FingerprintMismatch,
    /// The device joined another organization.
    OtherOrganization,
    /// The organization's name is empty or longer than 200 bytes.
    OrganizationName,
    /// The device has not joined an organization.
    NotJoined,
    /// The organization has not approved this device.
    NotApproved,
    /// The invitation is unknown, used, expired or revoked; the server
    /// does not tell which.
    InvitationUnusable,
    /// The invitation was for another organization than the one to join. It
    /// is spent, and that organization now holds a request to join.
    InvitationForOtherOrganization,
    /// No sign-in waits for its redirect.
    NoSignIn,
    /// The saved device state does not parse.
    MalformedState,
    /// The saved device state has a version this core does not read.
    UnsupportedState,
    /// Only TOTP codes are shown on this device.
    OnlyTotp,
    /// The one-time password's algorithm, secret or parameters do not produce a
    /// code.
    InvalidOneTimePassword,
    /// The store has no keys yet.
    StoreWithoutKeys,
    /// The store's keys are not wrapped to this device.
    NotShared,
    /// This device holds no keys of an epoch the store needs.
    EpochKeys,
    /// An app's Digital Asset Links statements cannot be read.
    AppLinks,
    /// The text is not a host name.
    NotAHostName,
    /// The recovery recipient is no public key.
    NotARecipientKey,
    /// A request this core never makes, such as a server action for another
    /// kind of device.
    Unsupported,
}

/// Why a store file refused a read or an edit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FileRefusal {
    /// The last save is not written yet.
    SaveNotWritten,
    /// The store lists a recipient this device cannot encrypt to, which
    /// `FileStores::unwritable` names, so its entries cannot be edited.
    ReadOnly,
    /// A secret or recipient needs a name.
    NameMissing,
    /// The new name is taken or empty.
    NameTaken,
    /// The one-time password is not a HOTP entry.
    NotHotp,
    /// The save of the HOTP counter's advance is not written, so its code
    /// stays held back.
    HotpNotWritten,
    /// The HOTP entry was not advanced since the store was opened, or a
    /// merge wrote a higher counter another device advanced to, whose code
    /// this device must not show.
    HotpNotAdvanced,
    /// The one-time password's secret or parameters do not produce a code.
    OneTimePasswordInvalid,
    /// The text is not a public key.
    NotAKey,
    /// This device cannot encrypt to the recipient.
    RecipientUnsupported,
    /// The recipient is already listed.
    RecipientListed,
    /// This device's own recipient stays in the store.
    DeviceRecipient,
    /// The store lists classic recipients besides this device, which age
    /// cannot combine with the post-quantum recipient the device moves to.
    ClassicRecipients,
    /// The bytes reported as written are not the last save's.
    NotLastSave,
    /// The file decrypts but holds no store.
    NotAStoreFile,
    /// Encrypting the store failed.
    EncryptionFailed,
    /// The file of a pinned store changed in ways no save of this device
    /// accounts for; `FileStores::open_pinned` says how.
    StoreChanged,
    /// The pin the app passed does not parse.
    PinUnreadable,
}

/// Why the password options produce no password.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum PasswordRefusal {
    /// The length is 0.
    LengthZero,
    /// Strict options require more kinds of character than the length holds.
    LengthTooShort,
    /// No kind of character is enabled.
    NoCharacterKinds,
    /// The generator refused the options for another reason.
    Refused,
}

impl From<PasswordRefusal> for MobileError {
    fn from(refusal: PasswordRefusal) -> Self {
        Self::Password { refusal }
    }
}

impl From<TransferRefusal> for MobileError {
    fn from(refusal: TransferRefusal) -> Self {
        Self::Transfer { refusal }
    }
}

impl From<FileRefusal> for MobileError {
    fn from(refusal: FileRefusal) -> Self {
        Self::File { refusal }
    }
}

impl MobileError {
    pub(crate) const fn invalid(reason: InvalidReason) -> Self {
        Self::Invalid { reason }
    }

    pub(crate) fn verification(reason: impl Into<String>) -> Self {
        Self::Verification {
            reason: reason.into(),
        }
    }

    pub(crate) fn key(reason: impl Into<String>) -> Self {
        Self::Key {
            reason: reason.into(),
        }
    }
}

impl From<pasejo_client::Error> for MobileError {
    fn from(error: pasejo_client::Error) -> Self {
        use pasejo_client::Error;
        match error {
            Error::Transport(reason) => Self::Network { reason },
            Error::Api {
                code: Some(ErrorCode::Unauthorized),
                ..
            }
            | Error::NoSession => Self::NotSignedIn,
            Error::Api {
                code: Some(ErrorCode::NotFound),
                ..
            } => Self::NotFound,
            Error::Api {
                code: Some(ErrorCode::Policy),
                ref policy,
                ..
            } => Self::Policy {
                denial: crate::policy::PolicyDenial {
                    key: policy.clone().unwrap_or_default(),
                    reason: crate::policy::PolicyReason::Server,
                    source: None,
                },
            },
            Error::Api {
                status: 402, code, ..
            } => Self::Plan {
                refusal: PlanRefusal::of(code),
            },
            Error::Declined(pasejo_admin::Refusal::Policy(denial)) => Self::Policy {
                denial: crate::policy::denial(denial),
            },
            Error::Declined(refusal) => Self::Admin {
                refusal: refusal.into(),
            },
            Error::PurgePending(_) => Self::Admin {
                refusal: crate::admin::AdminRefusal::PurgePending,
            },
            Error::Refused(ref rejection) => crate::admin::AdminRefusal::of_rejection(rejection)
                .map_or_else(
                    || Self::Refused {
                        reason: error.to_string(),
                    },
                    Self::from,
                ),
            Error::Api { .. } | Error::NeedsSecondAdmin | Error::FileStore(_) => Self::Refused {
                reason: error.to_string(),
            },
            Error::Protocol(pasejo_protocol::Error::Signing(reason)) => Self::Key { reason },
            Error::Verification(_) | Error::Protocol(_) => Self::verification(error.to_string()),
            Error::Audit(failure) => Self::AuditFailed {
                failure: failure.kind.into(),
                reason: failure.message,
            },
            Error::Unavailable(missing) => missing.into(),
            Error::Outdated(_) => Self::Outdated,
            Error::ServerOutdated => Self::ServerOutdated,
            Error::ConcurrentChange(name) => WriteRefusal::ConcurrentChange { name }.into(),
            Error::Renewal(reason) => Self::Refused {
                reason: reason.to_string(),
            },
        }
    }
}

impl From<pasejo_client::Unavailable> for MobileError {
    fn from(missing: pasejo_client::Unavailable) -> Self {
        use pasejo_client::Unavailable;
        match missing {
            Unavailable::StoreWithoutKeys => Self::invalid(InvalidReason::StoreWithoutKeys),
            Unavailable::NoWrapping => Self::invalid(InvalidReason::NotShared),
            Unavailable::EpochKeys(_) => Self::invalid(InvalidReason::EpochKeys),
            Unavailable::DeviceNotActive(_) => Self::invalid(InvalidReason::NotApproved),
            Unavailable::NoSuchEntry(_) => Self::NotFound,
            Unavailable::RotatingDevice(_) => crate::admin::AdminRefusal::RotatingDevice.into(),
            Unavailable::RecoveryRecipient(_) => {
                crate::admin::AdminRefusal::RecoveryRecipient.into()
            }
            Unavailable::AgePlugin(_)
            | Unavailable::UnsupportedRecipient(_)
            | Unavailable::OnlyAgeDevices
            | Unavailable::CheckpointGone(_)
            | Unavailable::ValueToRewrite(_)
            | Unavailable::NameTaken(_)
            | Unavailable::CurrentEpochKeys
            | Unavailable::DeviceNotEntitled(_)
            | Unavailable::NamesOnlyKeys
            | Unavailable::NoRecoveryRecipient
            | Unavailable::PasskeysRefused(_)
            | Unavailable::InvalidPasskey(..)
            | Unavailable::ClassicWrapping
            | Unavailable::NothingWaiting(_) => Self::invalid(InvalidReason::Unsupported),
        }
    }
}

impl From<pasejo_protocol::Error> for MobileError {
    fn from(error: pasejo_protocol::Error) -> Self {
        pasejo_client::Error::from(error).into()
    }
}

/// A foreign implementation of a key trait threw something other than a
/// `MobileError`.
impl From<uniffi::UnexpectedUniFFICallbackError> for MobileError {
    fn from(error: uniffi::UnexpectedUniFFICallbackError) -> Self {
        Self::key(error.reason)
    }
}

#[cfg(test)]
mod tests {
    use pasejo_client::Unavailable;
    use pasejo_protocol::Id;
    use pasejo_protocol::api::ErrorCode;

    use super::{InvalidReason, MobileError, PlanRefusal};

    fn answer(status: u16, code: Option<ErrorCode>) -> MobileError {
        pasejo_client::Error::Api {
            status,
            code,
            message: "the plan allows 3 stores".into(),
            current_version: None,
            policy: None,
        }
        .into()
    }

    #[test]
    fn plan_answers_reach_the_app_as_a_refusal_it_words() {
        for (code, refusal) in [
            (ErrorCode::PlanLimit, PlanRefusal::Limit),
            (ErrorCode::PlanLapsed, PlanRefusal::Lapsed),
            (ErrorCode::PlanLapsedLimit, PlanRefusal::LapsedLimit),
            (ErrorCode::PlanDisabled, PlanRefusal::Disabled),
        ] {
            assert_eq!(
                answer(402, Some(code)),
                MobileError::Plan { refusal },
                "{code:?}"
            );
        }
        // A 402 whose body names no code this release parses.
        assert_eq!(
            answer(402, None),
            MobileError::Plan {
                refusal: PlanRefusal::Other
            }
        );
        assert!(matches!(
            answer(400, Some(ErrorCode::BadRequest)),
            MobileError::Refused { .. }
        ));
    }

    #[test]
    fn a_log_of_a_newer_release_asks_the_app_for_an_upgrade() {
        let error: MobileError = pasejo_client::Error::from(
            pasejo_protocol::Rejection::UnknownKind("org.future".into()),
        )
        .into();
        assert_eq!(error, MobileError::Outdated);
    }

    #[test]
    fn an_epoch_that_cannot_start_reaches_the_app_as_its_reason() {
        use crate::AdminRefusal;
        for (error, expected) in [
            (
                pasejo_client::Error::ServerOutdated,
                MobileError::ServerOutdated,
            ),
            (
                Unavailable::RotatingDevice("x".into()).into(),
                AdminRefusal::RotatingDevice.into(),
            ),
            (
                Unavailable::RecoveryRecipient("x".into()).into(),
                AdminRefusal::RecoveryRecipient.into(),
            ),
        ] {
            assert_eq!(MobileError::from(error), expected);
        }
    }

    #[test]
    fn what_a_store_lacks_reaches_the_app_as_a_reason_it_words() {
        let cases = [
            (
                Unavailable::StoreWithoutKeys,
                MobileError::invalid(InvalidReason::StoreWithoutKeys),
            ),
            (
                Unavailable::NoWrapping,
                MobileError::invalid(InvalidReason::NotShared),
            ),
            (
                Unavailable::EpochKeys(3),
                MobileError::invalid(InvalidReason::EpochKeys),
            ),
            (
                Unavailable::DeviceNotActive(Id::random()),
                MobileError::invalid(InvalidReason::NotApproved),
            ),
            (
                Unavailable::NoSuchEntry("mail".into()),
                MobileError::NotFound,
            ),
            (
                Unavailable::OnlyAgeDevices,
                MobileError::invalid(InvalidReason::Unsupported),
            ),
        ];
        for (missing, expected) in cases {
            assert_eq!(
                MobileError::from(pasejo_client::Error::Unavailable(missing)),
                expected
            );
        }
    }
}
