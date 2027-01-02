// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! Converting between the entries of a store file and the objects of a
//! remote store.

use pasejo_protocol::store::{ObjectPlain, OtpParams, StoreSettings};

use crate::{
    OneTimePassword, OneTimePasswordAlgorithm, OneTimePasswordType, PasswordStore, Recipient,
    StoreSettings as FileSettings,
};

/// The name of the only recipient of a recovered store.
const RECOVERY: &str = "recovery";

/// One-time password parameters of a type or algorithm this release does
/// not know.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("unknown one-time password type '{otp_type}' or algorithm '{algorithm}'")]
pub struct UnknownOneTimePassword {
    pub otp_type: String,
    pub algorithm: String,
}

/// An object that has no form in a store file.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("the one-time password '{name}' is of an unknown type or algorithm")]
pub struct ObjectError {
    /// The entry's name.
    pub name: String,
}

impl OneTimePassword {
    /// The wire form of this one-time password.
    #[must_use]
    pub fn to_params(&self) -> OtpParams {
        OtpParams {
            secret: self.secret.clone(),
            otp_type: match self.otp_type {
                OneTimePasswordType::Totp => "totp",
                OneTimePasswordType::Hotp => "hotp",
            }
            .to_owned(),
            algorithm: match self.algorithm {
                OneTimePasswordAlgorithm::Sha1 => "sha1",
                OneTimePasswordAlgorithm::Sha256 => "sha256",
                OneTimePasswordAlgorithm::Sha512 => "sha512",
            }
            .to_owned(),
            digits: self.digits,
            period: self.period,
            counter: self.counter,
            skew: self.skew,
        }
    }

    /// A one-time password from its wire form.
    ///
    /// # Errors
    ///
    /// Fails for unknown types and algorithms.
    pub fn from_params(params: &OtpParams) -> Result<Self, UnknownOneTimePassword> {
        let unknown = || UnknownOneTimePassword {
            otp_type: params.otp_type.clone(),
            algorithm: params.algorithm.clone(),
        };
        Ok(Self {
            secret: params.secret.clone(),
            otp_type: match params.otp_type.as_str() {
                "totp" => OneTimePasswordType::Totp,
                "hotp" => OneTimePasswordType::Hotp,
                _ => return Err(unknown()),
            },
            algorithm: match params.algorithm.as_str() {
                "sha1" => OneTimePasswordAlgorithm::Sha1,
                "sha256" => OneTimePasswordAlgorithm::Sha256,
                "sha512" => OneTimePasswordAlgorithm::Sha512,
                _ => return Err(unknown()),
            },
            digits: params.digits,
            period: params.period,
            counter: params.counter,
            skew: params.skew,
        })
    }
}

/// The store file of a remote store recovered with the organization's
/// recovery identity: `values` by name, the store's passkey setting, and
/// `recipient` as the only recipient.
///
/// # Errors
///
/// Names the first one-time password of an unknown type or algorithm.
pub fn recovery_store<'a>(
    recipient: &str,
    settings: &StoreSettings,
    values: impl IntoIterator<Item = (&'a str, &'a ObjectPlain)>,
) -> Result<PasswordStore, ObjectError> {
    let mut store = PasswordStore::default();
    store.recipients.push(Recipient {
        name: RECOVERY.to_owned(),
        public_key: recipient.to_owned(),
    });
    store.settings = FileSettings {
        passkeys: settings.passkeys,
    };
    for (name, value) in values {
        match value {
            ObjectPlain::Secret { secret } => {
                store.secrets.insert(name.to_owned(), secret.clone());
            }
            ObjectPlain::Otp { otp } => {
                let otp = OneTimePassword::from_params(otp).map_err(|_| ObjectError {
                    name: name.to_owned(),
                })?;
                store.otp.insert(name.to_owned(), otp);
            }
            ObjectPlain::Passkey { passkey } => {
                store.passkeys.insert(name.to_owned(), passkey.clone());
            }
        }
    }
    Ok(store)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use pasejo_protocol::passkey::{ES256, Passkey};

    use super::*;
    use crate::recipient::encryption_recipients;
    use crate::{decrypt_store, encrypt_store};

    fn otp(otp_type: OneTimePasswordType, algorithm: OneTimePasswordAlgorithm) -> OneTimePassword {
        OneTimePassword {
            secret: "JBSWY3DPEHPK3PXP".into(),
            otp_type,
            algorithm,
            digits: 8,
            period: 60,
            counter: 7,
            skew: 1,
        }
    }

    fn totp() -> OneTimePassword {
        otp(OneTimePasswordType::Totp, OneTimePasswordAlgorithm::Sha1)
    }

    #[test]
    fn one_time_passwords_round_trip_through_their_wire_form() {
        for otp_type in [OneTimePasswordType::Totp, OneTimePasswordType::Hotp] {
            for algorithm in [
                OneTimePasswordAlgorithm::Sha1,
                OneTimePasswordAlgorithm::Sha256,
                OneTimePasswordAlgorithm::Sha512,
            ] {
                let otp = otp(otp_type.clone(), algorithm);
                assert_eq!(OneTimePassword::from_params(&otp.to_params()), Ok(otp));
            }
        }
    }

    #[test]
    fn unknown_types_and_algorithms_are_refused() {
        let known = totp().to_params();
        for (otp_type, algorithm) in [("steam", "sha1"), ("totp", "md5"), ("TOTP", "sha1")] {
            let mut params = known.clone();
            params.otp_type = otp_type.into();
            params.algorithm = algorithm.into();
            assert_eq!(
                OneTimePassword::from_params(&params),
                Err(UnknownOneTimePassword {
                    otp_type: otp_type.into(),
                    algorithm: algorithm.into(),
                })
            );
        }
    }

    #[test]
    fn a_recovered_store_opens_with_the_recovery_identity() {
        let identity = age::pq::Identity::generate();
        let recipient = identity.to_public().to_string();
        let passkey =
            Passkey::generate("example.com", "AQID", "alice", "Alice", ES256, 1_000).unwrap();
        let secret = ObjectPlain::Secret {
            secret: "hunter2\nuser: alice".into(),
        };
        let otp = ObjectPlain::Otp {
            otp: totp().to_params(),
        };
        let object = ObjectPlain::Passkey {
            passkey: passkey.clone(),
        };
        let settings = StoreSettings {
            passkeys: Some(true),
            ..StoreSettings::default()
        };
        // A secret, a one-time password and a passkey may share a name.
        let store = recovery_store(
            &recipient,
            &settings,
            [("web", &secret), ("web", &otp), ("web", &object)],
        )
        .unwrap();
        assert_eq!(store.format(), 2);

        let bytes =
            encrypt_store(&store, &encryption_recipients(&store.recipients).unwrap()).unwrap();
        let opened = decrypt_store(&bytes, &[Box::new(identity)]).unwrap();
        assert_eq!(
            opened.recipients,
            [Recipient {
                name: "recovery".into(),
                public_key: recipient,
            }]
        );
        assert_eq!(opened.secrets["web"], "hunter2\nuser: alice");
        assert_eq!(opened.otp["web"], totp());
        assert_eq!(opened.passkeys["web"], passkey);
        assert_eq!(opened.settings.passkeys, Some(true));
    }

    #[test]
    fn an_unknown_one_time_password_names_its_entry() {
        let mut params = totp().to_params();
        params.algorithm = "md5".into();
        let object = ObjectPlain::Otp { otp: params };
        let error =
            recovery_store("age1", &StoreSettings::default(), [("mail", &object)]).unwrap_err();
        assert_eq!(
            error,
            ObjectError {
                name: "mail".into()
            }
        );
    }
}
