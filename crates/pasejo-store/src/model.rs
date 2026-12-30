// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

use std::collections::BTreeMap;

use otp_std::{Algorithm, Base, Counter, Digits, Hotp, Period, Secret, Skew, Totp};
use pasejo_protocol::passkey::Passkey;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::Error;
use crate::integrity::StoreKey;
use crate::secret_service::ItemMeta;

#[derive(Debug, Serialize, Deserialize, Default, Clone)]
pub struct PasswordStore {
    /// The random key that lets a device tell this store from one written by
    /// somebody who knows only the recipients' public keys (see
    /// [`crate::integrity`]). Read and kept, never created here.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub store_key: Option<StoreKey>,

    /// How many writes the store has seen, so a device can tell an older
    /// version of the store from the one it saw last. Read and kept, never
    /// incremented here.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub generation: u64,

    /// Recipients used in this store
    pub recipients: Vec<Recipient>,

    /// Secrets available in this store
    pub secrets: BTreeMap<String, String>,

    /// One-time passwords available in this store
    pub otp: BTreeMap<String, OneTimePassword>,

    /// Passkeys available in this store, named like the login they belong to
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub passkeys: BTreeMap<String, Passkey>,

    /// What the Secret Service keeps about secrets it stored: label,
    /// attributes, content type and timestamps, keyed by secret name
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub secret_service: BTreeMap<String, ItemMeta>,

    /// Settings of this store
    #[serde(default, skip_serializing_if = "StoreSettings::is_default")]
    pub settings: StoreSettings,
}

/// Settings every recipient's client must agree on.
#[derive(Debug, Serialize, Deserialize, Default, Clone, Copy, PartialEq, Eq)]
pub struct StoreSettings {
    /// Whether the store accepts passkeys; without a value,
    /// [`pasejo_protocol::passkey::allowed`] decides by the number of
    /// recipients.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub passkeys: Option<bool>,
}

impl StoreSettings {
    #[must_use]
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }
}

/// The first line of the plaintext of a store in format 2.
///
/// A store holding passkeys, the passkey setting or Secret Service metadata
/// is written in format 2. Clients that predate it ignore TOML tables they
/// do not know and would rewrite such a store without them; the line is no
/// TOML, so they fail to read the store and refuse it instead. Other stores
/// stay in format 1, plain TOML, which those clients still read.
const FORMAT_2: &str = "pasejo-store v2\n";

/// The first line of the plaintext of a store in format 3.
///
/// A store holding a passkey with a PRF secret is written in format 3.
/// Clients that know format 2 only would drop the secret when they rewrite
/// the store, and with it whatever a site encrypted under its outputs; they
/// refuse a format they do not know.
const FORMAT_3: &str = "pasejo-store v3\n";

/// The start of any format line.
const FORMAT_PREFIX: &str = "pasejo-store v";

// serde's skip_serializing_if passes a reference.
#[allow(clippy::trivially_copy_pass_by_ref)]
const fn is_zero(value: &u64) -> bool {
    *value == 0
}

impl Zeroize for PasswordStore {
    fn zeroize(&mut self) {
        self.store_key.zeroize();
        self.generation = 0;
        self.recipients.zeroize();

        self.secrets
            .values_mut()
            .for_each(zeroize::Zeroize::zeroize);
        self.secrets.clear();

        self.otp.values_mut().for_each(zeroize::Zeroize::zeroize);
        self.otp.clear();

        self.passkeys
            .values_mut()
            .for_each(zeroize::Zeroize::zeroize);
        self.passkeys.clear();

        self.secret_service.clear();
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

    #[must_use]
    pub fn passkey_names_as_list(&self) -> Vec<String> {
        self.passkeys.keys().cloned().collect()
    }

    /// The format the store is written in: 3 when a passkey holds a PRF
    /// secret, otherwise 2 when the store holds passkeys, the passkey
    /// setting or Secret Service metadata, 1 otherwise.
    #[must_use]
    pub fn format(&self) -> u32 {
        if self.holds_prf_passkey() {
            3
        } else if self.passkeys.is_empty()
            && self.settings.passkeys.is_none()
            && self.secret_service.is_empty()
        {
            1
        } else {
            2
        }
    }

    /// Whether any passkey of the store holds a PRF secret.
    #[must_use]
    pub fn holds_prf_passkey(&self) -> bool {
        self.passkeys.values().any(|passkey| passkey.prf.is_some())
    }

    /// Whether the store accepts passkeys, by its setting and else by its
    /// number of recipients.
    #[must_use]
    pub const fn accepts_passkeys(&self) -> bool {
        pasejo_protocol::passkey::allowed(self.settings.passkeys, self.recipients.len())
    }

    /// Reads a store from its plaintext: TOML, after the format line from
    /// format 2 on.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Deserialize`] when `plaintext` is not a store, and
    /// [`Error::Format`] for a format this crate does not know or one its
    /// content contradicts.
    pub fn from_toml(plaintext: &str) -> Result<Self, Error> {
        let (format, toml) = if let Some(toml) = plaintext.strip_prefix(FORMAT_2) {
            (2, toml)
        } else if let Some(toml) = plaintext.strip_prefix(FORMAT_3) {
            (3, toml)
        } else if plaintext.starts_with(FORMAT_PREFIX) {
            return Err(Error::Format);
        } else {
            (1, plaintext)
        };
        let store: Self = toml::from_str(toml)?;
        // Format 2 may also announce a store whose only format-2 content is
        // its integrity fields, so a later writer can keep clients that
        // predate those fields from rewriting it without them.
        let content = store.format();
        let consistent = content == format
            || (format == 2
                && content == 1
                && (store.store_key.is_some() || store.generation != 0));
        if !consistent {
            return Err(Error::Format);
        }
        Ok(store)
    }

    /// Writes the store as the plaintext of a store file, in its
    /// [`Self::format`]. The result is the whole store in the clear, so it
    /// is scrubbed when dropped.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Serialize`] when the store cannot be serialized.
    pub fn to_toml(&self) -> Result<Zeroizing<String>, Error> {
        let toml = Zeroizing::new(toml::to_string_pretty(self)?);
        let line = match self.format() {
            1 => return Ok(toml),
            2 => FORMAT_2,
            _ => FORMAT_3,
        };
        let mut plaintext = Zeroizing::new(String::with_capacity(line.len() + toml.len()));
        plaintext.push_str(line);
        plaintext.push_str(&toml);
        Ok(plaintext)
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

    fn passkey() -> Passkey {
        let mut passkey = Passkey::default();
        passkey.rp_id = String::from("example.com");
        passkey.credential_id = String::from("AQID");
        passkey.user_handle = String::from("BAUG");
        passkey.algorithm = pasejo_protocol::passkey::ES256;
        passkey.key = String::from("a2V5");
        passkey
    }

    #[test]
    fn stores_without_passkeys_stay_in_format_1_plain_toml() {
        let store = populated_store();
        assert_eq!(store.format(), 1);
        let plaintext = store.to_toml().unwrap();
        assert!(!plaintext.contains("pasejo-store"));
        assert!(!plaintext.contains("passkeys") && !plaintext.contains("settings"));
    }

    #[test]
    fn passkeys_or_the_passkey_setting_write_format_2() {
        let mut with_passkey = populated_store();
        with_passkey
            .passkeys
            .insert(String::from("example"), passkey());
        let mut with_setting = populated_store();
        with_setting.settings.passkeys = Some(false);
        for store in [with_passkey, with_setting] {
            assert_eq!(store.format(), 2);
            let plaintext = store.to_toml().unwrap();
            assert!(plaintext.starts_with("pasejo-store v2\n"));
            let parsed = PasswordStore::from_toml(&plaintext).unwrap();
            assert_eq!(parsed.passkeys, store.passkeys);
            assert_eq!(parsed.settings, store.settings);
            assert_eq!(parsed.secrets, store.secrets);
        }
    }

    #[test]
    fn a_format_2_store_is_no_toml_for_clients_that_predate_it() {
        let mut store = populated_store();
        store.passkeys.insert(String::from("example"), passkey());
        let plaintext = store.to_toml().unwrap();
        assert!(toml::from_str::<toml::Table>(&plaintext).is_err());
    }

    #[test]
    fn unknown_formats_and_contradicting_content_are_refused() {
        assert!(matches!(
            PasswordStore::from_toml("pasejo-store v4\nsecrets = {}\notp = {}\nrecipients = []\n"),
            Err(Error::Format)
        ));
        assert!(matches!(
            PasswordStore::from_toml("pasejo-store v2\nsecrets = {}\notp = {}\nrecipients = []\n"),
            Err(Error::Format)
        ));
        let mut store = populated_store();
        store.passkeys.insert(String::from("example"), passkey());
        let plaintext = store.to_toml().unwrap();
        let without_line = plaintext.strip_prefix("pasejo-store v2\n").unwrap();
        assert!(matches!(
            PasswordStore::from_toml(without_line),
            Err(Error::Format)
        ));
    }

    fn with_prf_passkey() -> PasswordStore {
        let mut store = populated_store();
        store
            .passkeys
            .insert(String::from("example"), passkey().with_new_prf());
        store.passkeys.insert(String::from("plain"), passkey());
        store
    }

    #[test]
    fn a_passkey_with_a_prf_secret_writes_format_3_and_reads_back() {
        let mut store = with_prf_passkey();
        store.generation = 7;
        assert_eq!(store.format(), 3);
        let plaintext = store.to_toml().unwrap();
        assert!(plaintext.starts_with("pasejo-store v3\n"));
        assert!(toml::from_str::<toml::Table>(&plaintext).is_err());
        let parsed = PasswordStore::from_toml(&plaintext).unwrap();
        assert_eq!(parsed.passkeys, store.passkeys);
        assert_eq!(parsed.generation, 7);
        store.passkeys.remove("example");
        assert_eq!(store.format(), 2);
    }

    #[test]
    fn a_format_line_and_prf_secrets_that_contradict_each_other_are_refused() {
        let mut with_prf = with_prf_passkey();
        // Integrity fields excuse a format 2 line only for format 1 content.
        with_prf.generation = 1;
        let plaintext = with_prf.to_toml().unwrap();
        let toml = plaintext.strip_prefix(FORMAT_3).unwrap();
        let mut without_prf = populated_store();
        without_prf
            .passkeys
            .insert(String::from("example"), passkey());
        without_prf.generation = 1;
        let format_2 = without_prf.to_toml().unwrap();
        for contradicting in [
            toml.to_owned(),
            format!("{FORMAT_2}{toml}"),
            format!("{FORMAT_3}{}", format_2.strip_prefix(FORMAT_2).unwrap()),
        ] {
            assert!(matches!(
                PasswordStore::from_toml(&contradicting),
                Err(Error::Format)
            ));
        }
    }

    fn with_integrity_fields() -> PasswordStore {
        let mut store = populated_store();
        store.store_key = Some(StoreKey::from_bytes([9; crate::integrity::STORE_KEY_LEN]));
        store.generation = 42;
        store
    }

    #[test]
    fn integrity_fields_round_trip_in_format_1() {
        let store = with_integrity_fields();
        assert_eq!(store.format(), 1);
        let plaintext = store.to_toml().unwrap();
        assert!(plaintext.starts_with(
            "store_key = \"CQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQk=\"\ngeneration = 42\n"
        ));
        let parsed = PasswordStore::from_toml(&plaintext).unwrap();
        assert_eq!(parsed.store_key, store.store_key);
        assert_eq!(parsed.generation, 42);
        assert_eq!(parsed.secrets, store.secrets);
        assert_eq!(parsed.recipients, store.recipients);
    }

    #[test]
    fn integrity_fields_round_trip_beside_format_2_content() {
        let mut store = with_integrity_fields();
        store.passkeys.insert(String::from("example"), passkey());
        let plaintext = store.to_toml().unwrap();
        assert!(plaintext.starts_with("pasejo-store v2\n"));
        let parsed = PasswordStore::from_toml(&plaintext).unwrap();
        assert_eq!(parsed.store_key, store.store_key);
        assert_eq!(parsed.generation, 42);
        assert_eq!(parsed.passkeys, store.passkeys);
    }

    #[test]
    fn a_format_2_header_may_announce_only_integrity_fields() {
        let store = with_integrity_fields();
        let plaintext = format!("pasejo-store v2\n{}", store.to_toml().unwrap().as_str());
        let parsed = PasswordStore::from_toml(&plaintext).unwrap();
        assert_eq!(parsed.store_key, store.store_key);
        assert_eq!(parsed.generation, 42);
        let generation_only =
            "pasejo-store v2\ngeneration = 1\nsecrets = {}\notp = {}\nrecipients = []\n";
        assert_eq!(
            PasswordStore::from_toml(generation_only)
                .unwrap()
                .generation,
            1
        );
    }

    #[test]
    fn stores_without_integrity_fields_write_neither() {
        let plaintext = populated_store().to_toml().unwrap();
        assert!(!plaintext.contains("store_key") && !plaintext.contains("generation"));
        let parsed = PasswordStore::from_toml(&plaintext).unwrap();
        assert!(parsed.store_key.is_none());
        assert_eq!(parsed.generation, 0);
    }

    #[test]
    fn a_malformed_store_key_is_refused() {
        let plaintext = "store_key = \"AQID\"\nsecrets = {}\notp = {}\nrecipients = []\n";
        assert!(matches!(
            PasswordStore::from_toml(plaintext),
            Err(Error::Deserialize(_))
        ));
    }

    #[test]
    fn zeroize_clears_the_integrity_fields() {
        let mut store = with_integrity_fields();
        store.zeroize();
        assert!(store.store_key.is_none());
        assert_eq!(store.generation, 0);
    }

    #[test]
    fn secret_service_metadata_writes_format_2_and_reads_back() {
        let mut store = PasswordStore::default();
        store
            .secrets
            .insert(String::from("generic/token-000001"), String::from("value"));
        let mut meta = ItemMeta {
            label: String::from("Token"),
            created: 1,
            modified: 2,
            ..ItemMeta::default()
        };
        meta.attributes
            .insert(String::from("xdg:schema"), String::from("org.git.Password"));
        store
            .secret_service
            .insert(String::from("generic/token-000001"), meta.clone());
        assert_eq!(store.format(), 2);
        let plaintext = store.to_toml().unwrap();
        assert!(plaintext.starts_with(FORMAT_2));
        let parsed = PasswordStore::from_toml(&plaintext).unwrap();
        assert_eq!(
            parsed.secret_service.get("generic/token-000001"),
            Some(&meta)
        );
    }

    #[test]
    fn stores_accept_passkeys_by_setting_else_with_one_recipient() {
        let mut store = populated_store();
        assert!(store.accepts_passkeys());
        store.recipients.push(Recipient {
            name: String::from("bob"),
            public_key: String::from("age1abc"),
        });
        assert!(!store.accepts_passkeys());
        store.settings.passkeys = Some(true);
        assert!(store.accepts_passkeys());
        store.settings.passkeys = Some(false);
        store.recipients.truncate(1);
        assert!(!store.accepts_passkeys());
    }

    #[test]
    fn zeroize_clears_passkeys() {
        let mut store = populated_store();
        store.passkeys.insert(String::from("example"), passkey());
        store.zeroize();
        assert!(store.passkeys.is_empty());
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
