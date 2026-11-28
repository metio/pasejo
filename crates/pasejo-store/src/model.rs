// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

use std::collections::BTreeMap;

use otp_std::{Algorithm, Base, Counter, Digits, Hotp, Period, Secret, Skew, Totp};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::Error;

#[derive(Debug, Serialize, Deserialize, Default, Clone)]
pub struct PasswordStore {
    /// Recipients used in this store
    pub recipients: Vec<Recipient>,

    /// Secrets available in this store
    pub secrets: BTreeMap<String, String>,

    /// One-time passwords available in this store
    pub otp: BTreeMap<String, OneTimePassword>,
}

impl Zeroize for PasswordStore {
    fn zeroize(&mut self) {
        self.recipients.zeroize();

        self.secrets
            .values_mut()
            .for_each(zeroize::Zeroize::zeroize);
        self.secrets.clear();

        self.otp.values_mut().for_each(zeroize::Zeroize::zeroize);
        self.otp.clear();
    }
}

impl Drop for PasswordStore {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for PasswordStore {}

impl PasswordStore {
    #[must_use]
    pub fn secret_names_as_list(&self) -> Vec<String> {
        self.secrets.keys().cloned().collect()
    }

    #[must_use]
    pub fn otp_names_as_list(&self) -> Vec<String> {
        self.otp.keys().cloned().collect()
    }

    /// Reads a store from its TOML plaintext.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Deserialize`] when `plaintext` is not a store.
    pub fn from_toml(plaintext: &str) -> Result<Self, Error> {
        Ok(toml::from_str(plaintext)?)
    }

    /// Writes the store as the TOML plaintext of a store file. The result is
    /// the whole store in the clear, so it is scrubbed when dropped.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Serialize`] when the store cannot be serialized.
    pub fn to_toml(&self) -> Result<Zeroizing<String>, Error> {
        Ok(Zeroizing::new(toml::to_string_pretty(self)?))
    }
}

#[derive(Debug, Serialize, Deserialize, Default, Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct Recipient {
    pub name: String,
    pub public_key: String,
}

#[derive(Debug, Serialize, Deserialize, Default, Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct OneTimePassword {
    pub secret: String,
    #[zeroize(skip)]
    pub otp_type: OneTimePasswordType,
    #[zeroize(skip)]
    pub algorithm: OneTimePasswordAlgorithm,
    pub digits: u8,
    pub period: u64,
    /// HOTP counter for the next code to emit. `generate_hotp` emits the
    /// code at this value and then increments it, matching the RFC 4226
    /// convention. Ignored for TOTP.
    pub counter: u64,
    pub skew: u64,
}

impl OneTimePassword {
    /// Generates the current code. A HOTP entry emits the code at its
    /// counter and then increments the counter.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidOneTimePasswordSecret`] for a secret that is
    /// not base32, [`Error::InvalidOneTimePasswordParameter`] for digits or a
    /// period out of range, and [`Error::HotpCounterExhausted`] for a HOTP
    /// counter at its maximum, which is left unchanged.
    pub fn generate(&mut self) -> Result<u32, Error> {
        match &self.otp_type {
            OneTimePasswordType::Totp => self.generate_totp(),
            OneTimePasswordType::Hotp => self.generate_hotp(),
        }
    }

    fn generate_totp(&self) -> Result<u32, Error> {
        let code = Totp::builder()
            .base(self.base()?)
            .period(Period::new(self.period).map_err(parameter)?)
            .skew(Skew::new(self.skew))
            .build()
            .generate();

        Ok(code)
    }

    fn generate_hotp(&mut self) -> Result<u32, Error> {
        let Some(next_counter) = self.counter.checked_add(1) else {
            return Err(Error::HotpCounterExhausted);
        };
        let code = Hotp::builder()
            .base(self.base()?)
            .counter(Counter::new(self.counter))
            .build()
            .generate();
        self.counter = next_counter;
        Ok(code)
    }

    /// Renders the entry as an `otpauth://` URI labelled `label`. Every
    /// byte outside the RFC 3986 unreserved set is percent-encoded, so a
    /// `:` in the label cannot be read as an issuer prefix. The skew is
    /// left out because it only widens verification windows and has no
    /// effect on the codes a generator produces.
    #[must_use]
    pub fn otpauth_url(&self, label: &str) -> String {
        let (otp_type, moving_factor) = match self.otp_type {
            OneTimePasswordType::Totp => ("totp", format!("period={}", self.period)),
            OneTimePasswordType::Hotp => ("hotp", format!("counter={}", self.counter)),
        };
        let algorithm = match self.algorithm {
            OneTimePasswordAlgorithm::Sha1 => "SHA1",
            OneTimePasswordAlgorithm::Sha256 => "SHA256",
            OneTimePasswordAlgorithm::Sha512 => "SHA512",
        };
        format!(
            "otpauth://{otp_type}/{}?secret={}&algorithm={algorithm}&digits={}&{moving_factor}",
            percent_encode(label),
            percent_encode(&self.secret),
            self.digits,
        )
    }

    fn base(&self) -> Result<Base<'_>, Error> {
        // otp-std's decode error embeds the secret, so it is replaced rather
        // than wrapped.
        let secret =
            Secret::decode(&self.secret).map_err(|_| Error::InvalidOneTimePasswordSecret)?;
        let base = Base::builder()
            .secret(secret)
            .digits(Digits::new(self.digits).map_err(parameter)?)
            .algorithm(self.algorithm.clone().into())
            .build();
        Ok(base)
    }
}

fn parameter(error: impl std::error::Error + Send + Sync + 'static) -> Error {
    Error::InvalidOneTimePasswordParameter(Box::new(error))
}

fn percent_encode(value: &str) -> String {
    value
        .bytes()
        .map(|byte| {
            if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
                char::from(byte).to_string()
            } else {
                format!("%{byte:02X}")
            }
        })
        .collect()
}

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq, Default, Clone)]
#[cfg_attr(feature = "clap", derive(clap::ValueEnum))]
pub enum OneTimePasswordType {
    #[default]
    Totp,
    Hotp,
}

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq, Default, Clone)]
#[cfg_attr(feature = "clap", derive(clap::ValueEnum))]
pub enum OneTimePasswordAlgorithm {
    #[default]
    Sha1,
    Sha256,
    Sha512,
}

impl From<OneTimePasswordAlgorithm> for Algorithm {
    fn from(value: OneTimePasswordAlgorithm) -> Self {
        match value {
            OneTimePasswordAlgorithm::Sha1 => Self::Sha1,
            OneTimePasswordAlgorithm::Sha256 => Self::Sha256,
            OneTimePasswordAlgorithm::Sha512 => Self::Sha512,
        }
    }
}

impl From<Algorithm> for OneTimePasswordAlgorithm {
    fn from(value: Algorithm) -> Self {
        match value {
            Algorithm::Sha1 => Self::Sha1,
            Algorithm::Sha256 => Self::Sha256,
            Algorithm::Sha512 => Self::Sha512,
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    fn sample_otp() -> OneTimePassword {
        OneTimePassword {
            secret: String::from("JBSWY3DPEHPK3PXP"),
            otp_type: OneTimePasswordType::Totp,
            algorithm: OneTimePasswordAlgorithm::Sha1,
            digits: 6,
            period: 30,
            counter: 0,
            skew: 0,
        }
    }

    fn populated_store() -> PasswordStore {
        let mut store = PasswordStore::default();
        store.recipients.push(Recipient {
            name: String::from("alice"),
            public_key: String::from("age1xyz"),
        });
        store
            .secrets
            .insert(String::from("aaa"), String::from("hunter2"));
        store
            .secrets
            .insert(String::from("bbb"), String::from("hunter3"));
        store.otp.insert(String::from("github"), sample_otp());
        store
    }

    #[test]
    fn secret_names_as_list_returns_keys_in_btree_order() {
        let store = populated_store();
        assert_eq!(
            store.secret_names_as_list(),
            vec![String::from("aaa"), String::from("bbb")]
        );
    }

    #[test]
    fn secret_names_as_list_is_empty_for_default_store() {
        assert!(PasswordStore::default().secret_names_as_list().is_empty());
    }

    #[test]
    fn otp_names_as_list_returns_keys() {
        let store = populated_store();
        assert_eq!(store.otp_names_as_list(), vec![String::from("github")]);
    }

    #[test]
    fn otp_names_as_list_is_empty_for_default_store() {
        assert!(PasswordStore::default().otp_names_as_list().is_empty());
    }

    #[test]
    #[allow(drop_bounds)]
    fn password_store_scrubs_itself_on_drop() {
        fn assert_drop<T: Drop>() {}
        assert_drop::<PasswordStore>();
    }

    #[test]
    fn zeroize_clears_recipients_secrets_and_otp() {
        let mut store = populated_store();
        store.zeroize();
        assert!(store.recipients.is_empty());
        assert!(store.secrets.is_empty());
        assert!(store.otp.is_empty());
    }

    #[test]
    fn algorithm_round_trips_through_otp_std_algorithm() {
        for original in [
            OneTimePasswordAlgorithm::Sha1,
            OneTimePasswordAlgorithm::Sha256,
            OneTimePasswordAlgorithm::Sha512,
        ] {
            let converted: Algorithm = original.clone().into();
            let back: OneTimePasswordAlgorithm = converted.into();
            assert_eq!(original, back);
        }
    }

    fn rfc4226_hotp(counter: u64) -> OneTimePassword {
        // RFC 4226 Appendix D test vectors use the ASCII secret
        // "12345678901234567890", which is the base32 string below.
        OneTimePassword {
            secret: String::from("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"),
            otp_type: OneTimePasswordType::Hotp,
            algorithm: OneTimePasswordAlgorithm::Sha1,
            digits: 6,
            period: 30,
            counter,
            skew: 0,
        }
    }

    #[test]
    fn generate_hotp_increments_counter_each_call() {
        let mut otp = rfc4226_hotp(0);
        otp.generate().unwrap();
        assert_eq!(otp.counter, 1);
        otp.generate().unwrap();
        assert_eq!(otp.counter, 2);
    }

    #[test]
    fn generate_hotp_emits_code_at_current_counter_then_increments() {
        let mut otp = rfc4226_hotp(0);
        // RFC 4226 Appendix D: HOTP(secret, 0) = 755224
        assert_eq!(otp.generate().unwrap(), 755_224);
        assert_eq!(otp.counter, 1);
        // RFC 4226 Appendix D: HOTP(secret, 1) = 287082
        assert_eq!(otp.generate().unwrap(), 287_082);
        assert_eq!(otp.counter, 2);
    }

    #[test]
    fn generate_hotp_starting_from_non_zero_counter_uses_that_counter() {
        let mut otp = rfc4226_hotp(5);
        // RFC 4226 Appendix D: HOTP(secret, 5) = 254676
        assert_eq!(otp.generate().unwrap(), 254_676);
        assert_eq!(otp.counter, 6);
    }

    #[test]
    fn generate_totp_does_not_change_counter() {
        let mut otp = sample_otp();
        let initial_counter = otp.counter;
        otp.generate().unwrap();
        assert_eq!(otp.counter, initial_counter);
    }

    #[test]
    fn generate_totp_returns_value_within_digit_range() {
        let mut otp = sample_otp();
        let code = otp.generate().unwrap();
        assert!(
            code < 10u32.pow(u32::from(otp.digits)),
            "code {code} exceeds {} digits",
            otp.digits
        );
    }

    #[test]
    fn generate_hotp_returns_value_within_digit_range() {
        let mut otp = OneTimePassword {
            secret: String::from("JBSWY3DPEHPK3PXP"),
            otp_type: OneTimePasswordType::Hotp,
            algorithm: OneTimePasswordAlgorithm::Sha1,
            digits: 6,
            period: 30,
            counter: 0,
            skew: 0,
        };
        let code = otp.generate().unwrap();
        assert!(code < 10u32.pow(u32::from(otp.digits)));
    }

    #[test]
    fn generate_with_undecodable_secret_does_not_reveal_the_secret() {
        let mut otp = sample_otp();
        otp.secret = String::from("JBSWY3DPEHPK3PX0");
        let err = otp.generate().unwrap_err();
        assert!(!format!("{err:?}").contains("JBSWY3DPEHPK3PX0"), "{err:?}");
        assert!(
            matches!(err, Error::InvalidOneTimePasswordSecret),
            "expected the secret error, got: {err:?}"
        );
    }

    #[test]
    fn generate_hotp_at_the_maximum_counter_fails_and_keeps_the_counter() {
        let mut otp = sample_otp();
        otp.otp_type = OneTimePasswordType::Hotp;
        otp.counter = u64::MAX;
        assert!(matches!(otp.generate(), Err(Error::HotpCounterExhausted)));
        assert_eq!(otp.counter, u64::MAX);
    }

    #[test]
    fn generate_with_out_of_range_digits_reports_the_parameter() {
        let mut otp = sample_otp();
        otp.digits = 2;
        assert!(matches!(
            otp.generate(),
            Err(Error::InvalidOneTimePasswordParameter(_))
        ));
    }

    #[test]
    fn toml_form_of_a_store_is_stable() {
        let mut store = populated_store();
        store.otp.clear();
        assert_eq!(
            store.to_toml().unwrap().as_str(),
            "[[recipients]]\n\
             name = \"alice\"\n\
             public_key = \"age1xyz\"\n\
             \n\
             [secrets]\n\
             aaa = \"hunter2\"\n\
             bbb = \"hunter3\"\n\
             \n\
             [otp]\n"
        );
    }

    #[test]
    fn toml_round_trips_a_store() {
        let store = populated_store();
        let parsed = PasswordStore::from_toml(&store.to_toml().unwrap()).unwrap();
        assert_eq!(parsed.recipients, store.recipients);
        assert_eq!(parsed.secrets, store.secrets);
        assert_eq!(parsed.otp, store.otp);
    }

    #[test]
    fn from_toml_rejects_a_plaintext_that_is_not_a_store() {
        assert!(matches!(
            PasswordStore::from_toml("not = [toml"),
            Err(Error::Deserialize(_))
        ));
    }

    #[test]
    fn otpauth_url_of_totp_carries_period() {
        assert_eq!(
            sample_otp().otpauth_url("github"),
            "otpauth://totp/github?secret=JBSWY3DPEHPK3PXP&algorithm=SHA1&digits=6&period=30"
        );
    }

    #[test]
    fn otpauth_url_of_hotp_carries_counter() {
        let mut otp = sample_otp();
        otp.otp_type = OneTimePasswordType::Hotp;
        otp.algorithm = OneTimePasswordAlgorithm::Sha512;
        otp.digits = 8;
        otp.counter = 7;
        assert_eq!(
            otp.otpauth_url("bank"),
            "otpauth://hotp/bank?secret=JBSWY3DPEHPK3PXP&algorithm=SHA512&digits=8&counter=7"
        );
    }

    #[test]
    fn otpauth_url_percent_encodes_label_separators() {
        let url = sample_otp().otpauth_url("work/Example: alice");
        assert!(url.starts_with("otpauth://totp/work%2FExample%3A%20alice?"));
    }

    #[test]
    fn default_otp_type_is_totp() {
        assert_eq!(OneTimePasswordType::default(), OneTimePasswordType::Totp);
    }

    #[test]
    fn default_algorithm_is_sha1() {
        assert_eq!(
            OneTimePasswordAlgorithm::default(),
            OneTimePasswordAlgorithm::Sha1
        );
    }
}
