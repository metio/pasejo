// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

pub use pasejo_store::{
    OneTimePassword, OneTimePasswordAlgorithm, OneTimePasswordType, PasswordStore, Recipient,
    StoreSettings,
};

use crate::cli::i18n;

/// Turns an error of the store format into the CLI's error. The errors that
/// are ours carry a localized message; errors of age, TOML, I/O and otp-std
/// are passed on as themselves, so callers can still downcast them (the
/// browser host classifies `age::DecryptError`s).
pub fn localize(error: pasejo_store::Error) -> anyhow::Error {
    use pasejo_store::Error;
    match error {
        Error::HotpCounterExhausted => anyhow::anyhow!(i18n::error_hotp_counter_exhausted()),
        Error::InvalidOneTimePasswordSecret => {
            anyhow::anyhow!(i18n::error_invalid_one_time_password_secret())
        }
        Error::InvalidOneTimePasswordParameter(error) => anyhow::Error::from_boxed(error),
        Error::Encrypt(error) => error.into(),
        Error::Decrypt(error) => error.into(),
        Error::Io(error) => error.into(),
        Error::Utf8(error) => error.into(),
        Error::Deserialize(error) => error.into(),
        Error::Serialize(error) => error.into(),
        Error::Format => anyhow::anyhow!(i18n::error_store_format()),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    fn totp(secret: &str) -> OneTimePassword {
        OneTimePassword {
            secret: String::from(secret),
            otp_type: OneTimePasswordType::Totp,
            algorithm: OneTimePasswordAlgorithm::Sha1,
            digits: 6,
            period: 30,
            counter: 0,
            skew: 0,
        }
    }

    #[test]
    fn undecodable_secret_has_the_localized_message_without_the_secret() {
        i18n::init_for_tests();
        let err = localize(totp("JBSWY3DPEHPK3PX0").generate().unwrap_err());
        assert!(!format!("{err:?}").contains("JBSWY3DPEHPK3PX0"), "{err:?}");
        assert!(
            err.to_string().contains("base32"),
            "expected the localized secret error, got: {err}"
        );
    }

    #[test]
    fn exhausted_hotp_counter_has_the_localized_message() {
        i18n::init_for_tests();
        let mut otp = totp("JBSWY3DPEHPK3PXP");
        otp.otp_type = OneTimePasswordType::Hotp;
        otp.counter = u64::MAX;
        let err = localize(otp.generate().unwrap_err());
        assert_eq!(err.to_string(), i18n::error_hotp_counter_exhausted());
    }

    #[test]
    fn decrypt_errors_stay_downcastable() {
        let err = localize(pasejo_store::Error::Decrypt(
            age::DecryptError::NoMatchingKeys,
        ));
        assert!(matches!(
            err.downcast_ref::<age::DecryptError>(),
            Some(age::DecryptError::NoMatchingKeys)
        ));
    }
}
