// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! Errors a client call can end with.

use pasejo_protocol::api::ErrorCode;

use crate::files::Refusal;

/// What a caller's [`Renewal`](crate::transport::Renewal) failed with.
pub type RenewalError = Box<dyn std::error::Error + Send + Sync>;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The server refused the request.
    #[error("the server answered {status}: {message}")]
    Api {
        status: u16,
        code: Option<ErrorCode>,
        message: String,
        current_version: Option<u64>,
        /// The policy key that forbids the request, on `policy`.
        policy: Option<String>,
    },
    /// The request did not reach the server or its answer did not arrive.
    #[error("cannot reach the server: {0}")]
    Transport(String),
    /// Something the server returned failed verification.
    #[error("verification failed: {0}")]
    Verification(String),
    /// An audit chain, its checkpoints or its place in the audit tree
    /// failed verification.
    #[error("verification failed: {0}")]
    Audit(pasejo_protocol::audit::Failure),
    /// A protocol operation failed.
    #[error(transparent)]
    Protocol(#[from] pasejo_protocol::Error),
    /// The call needs a session and the client has none.
    #[error("not signed in")]
    NoSession,
    /// The server refused the session and signing in again failed. The
    /// request was not carried out. What the sign-in failed with stays
    /// apart from an answer to the request, so nobody takes its code for
    /// one.
    #[error("the session ended and could not be renewed: {0}")]
    Renewal(RenewalError),
    /// The call needs something this device does not hold.
    #[error(transparent)]
    Unavailable(#[from] Unavailable),
    /// The membership log holds an entry of a kind this release does not
    /// know, so the organization uses a newer pasejo.
    #[error("the organization uses a newer pasejo: this release does not know {0} entries")]
    Outdated(String),
    /// The server cannot store an epoch together with its wrappings.
    #[error("the server is too old to start an epoch of a store's keys: upgrade it")]
    ServerOutdated,
    /// The change needs a second admin's signature; propose it instead.
    #[error("this change needs a second admin's signature")]
    NeedsSecondAdmin,
    /// The membership log does not allow this device's own change.
    #[error("the membership log does not allow this change: {0}")]
    Refused(pasejo_protocol::Rejection),
    /// A check of a management operation refused it before it was signed:
    /// the policy, or a rule the operation adds to the log's.
    #[error(transparent)]
    Declined(pasejo_admin::Refusal),
    /// The server refused to purge a store: its current epoch still has
    /// classic wrappings, or entries remain under an older one.
    #[error("the store cannot be purged yet: {0}")]
    PurgePending(String),
    /// Another writer changed the named entry after this device read it, and
    /// writing now would undo that change.
    #[error("{0} changed in the store since it was read")]
    ConcurrentChange(String),
    /// A store kept as files does not open, or takes no write.
    #[error(transparent)]
    FileStore(Box<Refusal>),
}

impl Error {
    /// The server's error code, when the server answered with one.
    #[must_use]
    pub const fn code(&self) -> Option<ErrorCode> {
        match self {
            Self::Api { code, .. } => *code,
            _ => None,
        }
    }

    /// Whether the server answered with `code`.
    #[must_use]
    pub fn is(&self, code: ErrorCode) -> bool {
        self.code() == Some(code)
    }

    /// Whether the server may have carried out the change although the call
    /// failed: no usable answer arrived, a proxy answered in its place, or
    /// the server failed, which it can do after storing the change.
    #[must_use]
    pub const fn outcome_unknown(&self) -> bool {
        match self {
            Self::Transport(_) | Self::Verification(_) => true,
            Self::Api { status, code, .. } => *status >= 500 || code.is_none(),
            _ => false,
        }
    }

    pub(crate) fn verification(message: impl Into<String>) -> Self {
        Self::Verification(message.into())
    }

    /// The error for a change of this device's own that the log rejects:
    /// one needing a second admin is proposed instead.
    pub(crate) fn refused(rejection: pasejo_protocol::Rejection) -> Self {
        if rejection == pasejo_protocol::Rejection::SecondAdminRequired {
            Self::NeedsSecondAdmin
        } else {
            Self::Refused(rejection)
        }
    }
}

impl From<pasejo_protocol::audit::Failure> for Error {
    fn from(failure: pasejo_protocol::audit::Failure) -> Self {
        Self::Audit(failure)
    }
}

/// A rejection while replaying what the server returned.
impl From<pasejo_protocol::Rejection> for Error {
    fn from(rejection: pasejo_protocol::Rejection) -> Self {
        match rejection {
            pasejo_protocol::Rejection::UnknownKind(kind) => Self::Outdated(kind),
            rejection => Self::Verification(format!("the membership log is invalid: {rejection}")),
        }
    }
}

pub type Result<T, E = Error> = std::result::Result<T, E>;

/// What a call needed that this device, the store or the log does not hold.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Unavailable {
    /// An age plugin recipient failed to load.
    #[error("age plugin: {0}")]
    AgePlugin(String),
    /// A recipient that is neither an age, an SSH nor a plugin recipient.
    #[error("unsupported recipient {0}")]
    UnsupportedRecipient(String),
    /// The key ring holds no keys of this epoch.
    #[error("no keys for epoch {0}")]
    EpochKeys(u64),
    /// The store has no epoch yet.
    #[error("the store has no keys yet")]
    StoreWithoutKeys,
    /// No wrapping of the store's keys names this device.
    #[error("this device holds no wrapping of the store's keys")]
    NoWrapping,
    /// Only age devices unwrap keys through this client.
    #[error("only age devices open keys here")]
    OnlyAgeDevices,
    /// The checkpoint to co-sign is no longer on the server.
    #[error("checkpoint {0} is gone")]
    CheckpointGone(u64),
    /// A rewrite needs a value that was not fetched.
    #[error("no value of {0} to rewrite")]
    ValueToRewrite(String),
    /// A rename's target is taken.
    #[error("{0} already exists")]
    NameTaken(String),
    /// The named entry does not exist.
    #[error("{0} does not exist")]
    NoSuchEntry(String),
    /// The device is not active in the log.
    #[error("device {0} is not active")]
    DeviceNotActive(pasejo_protocol::Id),
    /// A rotation needs the current epoch's keys.
    #[error("the current epoch's keys are needed")]
    CurrentEpochKeys,
    /// The log entitles the device to no keys of the store.
    #[error("device {0} is not entitled")]
    DeviceNotEntitled(pasejo_protocol::Id),
    /// An epoch would leave out the device that starts it, for the reason
    /// given.
    #[error("this device cannot open the keys it would start: {0}")]
    RotatingDevice(String),
    /// An epoch would leave out the organization's recovery recipient, for
    /// the reason given.
    #[error("the recovery recipient cannot receive keys: {0}")]
    RecoveryRecipient(String),
    /// Full keys cannot be wrapped from names-only keys.
    #[error("this device holds names-only keys")]
    NamesOnlyKeys,
    /// The organization has set no recovery recipient.
    #[error("the organization has no recovery recipient")]
    NoRecoveryRecipient,
    /// The changes add a passkey to a store that refuses passkeys.
    #[error("the store refuses passkeys, so {0} cannot be added")]
    PasskeysRefused(String),
    /// The changes write a passkey whose fields do not check.
    #[error("the passkey {0} is unusable: {1}")]
    InvalidPasskey(String, pasejo_protocol::passkey::PasskeyError),
    /// The organization or its server requires post-quantum wrappings and a
    /// recipient is classic.
    #[error("the recipient is classic and post-quantum wrappings are required")]
    ClassicWrapping,
    /// The store keeps its versions in order, so none waits to be adopted.
    #[error("the store has no version {0} that waits")]
    NothingWaiting(pasejo_protocol::Hash),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_missing_or_failed_answer_leaves_the_outcome_unknown() {
        let api = |status, code| Error::Api {
            status,
            code,
            message: "detail".into(),
            current_version: None,
            policy: None,
        };
        for error in [
            Error::Transport("reset".into()),
            Error::Verification("no JSON".into()),
            api(502, None),
            api(413, None),
            api(500, Some(ErrorCode::Internal)),
            api(503, Some(ErrorCode::Unavailable)),
        ] {
            assert!(error.outcome_unknown(), "{error}");
        }
        for error in [
            api(403, Some(ErrorCode::Policy)),
            api(409, Some(ErrorCode::Conflict)),
            Error::Audit(pasejo_protocol::audit::Failure {
                kind: pasejo_protocol::audit::FailureKind::Chain,
                message: "broken".into(),
            }),
            Error::Protocol(pasejo_protocol::Error::Encoding("hash")),
            Error::NoSession,
            Error::Renewal("no token".into()),
            Error::Unavailable(Unavailable::NoWrapping),
            Error::Outdated("org.future".into()),
            Error::ServerOutdated,
            Error::NeedsSecondAdmin,
            Error::Refused(pasejo_protocol::Rejection::SecondAdminRequired),
            Error::Declined(pasejo_admin::Refusal::Unchanged),
            Error::PurgePending("older entries".into()),
            Error::ConcurrentChange("db".into()),
            crate::files::Refusal::NotAStore.into(),
        ] {
            assert!(!error.outcome_unknown(), "{error}");
        }
    }
}
