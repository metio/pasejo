// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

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
    /// An organization, device or operator policy refused the request; the
    /// app words the denial.
    #[error("the policy {key} forbids this", key = denial.key)]
    Policy { denial: crate::policy::PolicyDenial },
    /// A request the core refused before doing anything; the app words the
    /// reason.
    #[error("refused: {reason:?}")]
    Invalid { reason: InvalidReason },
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
    /// The device joined another organization.
    OtherOrganization,
    /// The device has not joined an organization.
    NotJoined,
    /// The organization has not approved this device.
    NotApproved,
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
    /// A request this core never makes, such as a server action for another
    /// kind of device.
    Unsupported,
}

/// Why a store file refused a read or an edit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FileRefusal {
    /// The last save is not written yet.
    SaveNotWritten,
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
    /// The bytes reported as written are not the last save's.
    NotLastSave,
    /// The file decrypts but holds no store.
    NotAStoreFile,
    /// Encrypting the store failed.
    EncryptionFailed,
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
        use pasejo_protocol::api::ErrorCode;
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
            Error::Api { .. } | Error::NeedsSecondAdmin | Error::Refused(_) => Self::Refused {
                reason: error.to_string(),
            },
            Error::Protocol(pasejo_protocol::Error::Signing(reason)) => Self::Key { reason },
            Error::Verification(_) | Error::Protocol(_) => Self::verification(error.to_string()),
            Error::Unavailable(missing) => missing.into(),
            Error::Outdated(_) => Self::Outdated,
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
            Unavailable::AgePlugin(_)
            | Unavailable::UnsupportedRecipient(_)
            | Unavailable::OnlyAgeDevices
            | Unavailable::CheckpointGone(_)
            | Unavailable::ValueToRewrite(_)
            | Unavailable::NameTaken(_)
            | Unavailable::CurrentEpochKeys
            | Unavailable::DeviceNotEntitled(_)
            | Unavailable::NamesOnlyKeys
            | Unavailable::NoRecoveryRecipient => Self::invalid(InvalidReason::Unsupported),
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

    use super::{InvalidReason, MobileError};

    #[test]
    fn a_log_of_a_newer_release_asks_the_app_for_an_upgrade() {
        let error: MobileError = pasejo_client::Error::from(
            pasejo_protocol::Rejection::UnknownKind("org.future".into()),
        )
        .into();
        assert_eq!(error, MobileError::Outdated);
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
