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
    #[error("{reason}")]
    Invalid { reason: String },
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
    pub(crate) fn invalid(reason: impl Into<String>) -> Self {
        Self::Invalid {
            reason: reason.into(),
        }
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
            Error::Api { .. } | Error::NeedsSecondAdmin | Error::Refused(_) => Self::Refused {
                reason: error.to_string(),
            },
            Error::Protocol(pasejo_protocol::Error::Signing(reason)) => Self::Key { reason },
            Error::Verification(_) | Error::Protocol(_) => Self::verification(error.to_string()),
            Error::Unavailable(reason) => Self::Invalid { reason },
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
