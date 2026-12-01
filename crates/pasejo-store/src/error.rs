// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

/// Everything that can go wrong while reading, writing or using a store.
///
/// The variants wrapping another library's error display that error
/// unchanged and keep it reachable through [`std::error::Error::source`],
/// so callers can classify a failure (for example a
/// [`age::DecryptError::NoMatchingKeys`]) by downcasting.
///
/// The enum is exhaustive on purpose: the CLI maps every variant to a
/// localized message, and a new variant has to fail its build until it does.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The HOTP counter is at `u64::MAX`, so no further code can be issued.
    #[error("the HOTP counter is exhausted")]
    HotpCounterExhausted,
    /// The one-time password's secret is not valid base32. The secret itself
    /// is never part of the error.
    #[error("the one-time password secret is not valid base32")]
    InvalidOneTimePasswordSecret,
    /// A one-time password parameter (digits, period) is out of range.
    #[error(transparent)]
    InvalidOneTimePasswordParameter(Box<dyn std::error::Error + Send + Sync>),
    /// The store could not be encrypted to its recipients.
    #[error(transparent)]
    Encrypt(#[from] age::EncryptError),
    /// The store could not be decrypted, either because no identity unwraps
    /// its file key or because the file is not a valid age file.
    #[error(transparent)]
    Decrypt(#[from] age::DecryptError),
    /// Reading the plaintext or writing the ciphertext failed.
    #[error(transparent)]
    Io(#[from] std::io::Error),
    /// The decrypted plaintext is not UTF-8.
    #[error(transparent)]
    Utf8(#[from] std::str::Utf8Error),
    /// The decrypted plaintext is not a store.
    #[error(transparent)]
    Deserialize(#[from] toml::de::Error),
    /// The plaintext names a store format this crate does not know, or its
    /// content contradicts the format it names.
    #[error("the store's format is unknown or contradicts its content")]
    Format,
    /// The store could not be serialized.
    #[error(transparent)]
    Serialize(#[from] toml::ser::Error),
}
