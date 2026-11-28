// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! Recipients this crate can encrypt to without outside help: age X25519
//! keys and SSH keys.
//!
//! A plugin recipient needs its plugin binary to wrap a
//! file key, so it is reported as unsupported; callers that can run plugins
//! build those recipients themselves and pass them to [`crate::encrypt`].

use std::fmt;
use std::str::FromStr;

use age::ssh::ParseRecipientKeyError;

use crate::Recipient;

/// The `age1` prefix every native and plugin age recipient starts with; a
/// plugin recipient's Bech32 human-readable part is this prefix followed by
/// the plugin's name.
const AGE_RECIPIENT_PREFIX: &str = "age1";

/// A recipient string read by [`parse_recipient`].
pub enum ParsedRecipient {
    /// A recipient [`crate::encrypt`] can wrap the file key to.
    Supported(Box<dyn age::Recipient + Send>),
    /// A well-formed recipient this crate cannot encrypt to.
    Unsupported(UnsupportedRecipient),
}

impl fmt::Debug for ParsedRecipient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Supported(_) => f.write_str("Supported(..)"),
            Self::Unsupported(recipient) => f.debug_tuple("Unsupported").field(recipient).finish(),
        }
    }
}

/// A recipient that is well-formed but cannot be encrypted to here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnsupportedRecipient {
    /// The recipient as stored.
    pub public_key: String,
    /// Why it cannot be encrypted to.
    pub reason: UnsupportedReason,
}

/// A recipient that cannot be used for encryption.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RecipientError {
    /// The string is neither an age X25519 key, an SSH public key nor an
    /// age plugin recipient.
    #[error("'{public_key}' is not a recipient")]
    Invalid { public_key: String },
    /// The recipient is well-formed but cannot be encrypted to here.
    #[error("cannot encrypt to the recipient '{}'", .0.public_key)]
    Unsupported(UnsupportedRecipient),
}

/// Why a recipient cannot be encrypted to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UnsupportedReason {
    /// An age plugin recipient, such as `age1fido2-hmac1…`, which needs
    /// the plugin `age-plugin-<name>` to wrap a file key. `age1yubikey1…`
    /// recipients are encrypted to natively.
    Plugin { name: String },
    /// An SSH key of a type age does not encrypt to, such as an `ecdsa-…`
    /// or `sk-ssh-ed25519@openssh.com` key.
    SshKeyType { key_type: String },
    /// An `ssh-rsa` key whose modulus is smaller than 2048 bits.
    RsaModulusTooSmall,
    /// An `ssh-rsa` key whose modulus is larger than age supports.
    RsaModulusTooLarge,
}

/// Reads one recipient string: an age X25519 key (`age1…`), an SSH public
/// key (`ssh-ed25519 …`, `ssh-rsa …`) or an age plugin recipient
/// (`age1<plugin>1…`), which comes back as
/// [`ParsedRecipient::Unsupported`].
///
/// # Errors
///
/// Returns [`RecipientError::Invalid`] for a string that is none of these.
pub fn parse_recipient(public_key: &str) -> Result<ParsedRecipient, RecipientError> {
    if let Ok(recipient) = age::x25519::Recipient::from_str(public_key) {
        return Ok(ParsedRecipient::Supported(Box::new(recipient)));
    }
    let unsupported = |reason| {
        Ok(ParsedRecipient::Unsupported(UnsupportedRecipient {
            public_key: public_key.to_owned(),
            reason,
        }))
    };
    match age::ssh::Recipient::from_str(public_key) {
        Ok(recipient) => return Ok(ParsedRecipient::Supported(Box::new(recipient))),
        Err(ParseRecipientKeyError::Unsupported(key_type)) => {
            return unsupported(UnsupportedReason::SshKeyType { key_type });
        }
        Err(ParseRecipientKeyError::RsaModulusTooSmall) => {
            return unsupported(UnsupportedReason::RsaModulusTooSmall);
        }
        Err(ParseRecipientKeyError::RsaModulusTooLarge) => {
            return unsupported(UnsupportedReason::RsaModulusTooLarge);
        }
        Err(_) => {}
    }
    // age-plugin-yubikey's recipients wrap with the recipient's public key
    // alone, so they are encrypted to without the plugin.
    if let Some(recipient) = crate::yubikey::YubiKeyRecipient::parse(public_key) {
        return Ok(ParsedRecipient::Supported(Box::new(recipient)));
    }
    if let Some(name) = plugin_name(public_key) {
        return unsupported(UnsupportedReason::Plugin { name });
    }
    Err(RecipientError::Invalid {
        public_key: public_key.to_owned(),
    })
}

/// Builds every recipient of a store, for encrypting it with
/// [`crate::encrypt_store`].
///
/// # Errors
///
/// Returns [`RecipientError::Unsupported`] naming the first recipient this
/// crate cannot encrypt to, and [`RecipientError::Invalid`] for a recipient
/// that does not parse.
pub fn encryption_recipients(
    recipients: &[Recipient],
) -> Result<Vec<Box<dyn age::Recipient + Send>>, RecipientError> {
    recipients
        .iter()
        .map(|recipient| match parse_recipient(&recipient.public_key)? {
            ParsedRecipient::Supported(recipient) => Ok(recipient),
            ParsedRecipient::Unsupported(unsupported) => {
                Err(RecipientError::Unsupported(unsupported))
            }
        })
        .collect()
}

/// The plugin name of an age plugin recipient, read the way age reads it:
/// a valid Bech32 string whose human-readable part is `age1` followed by a
/// name of ASCII letters, digits and `+ - . _`.
fn plugin_name(public_key: &str) -> Option<String> {
    age_core::primitives::bech32_decode(
        public_key,
        |_| (),
        |hrp| {
            (hrp.len() > AGE_RECIPIENT_PREFIX.len()
                && hrp.as_str().starts_with(AGE_RECIPIENT_PREFIX))
            .then_some(())
            .ok_or(())
        },
        |hrp, _| {
            let name = hrp.as_str()[AGE_RECIPIENT_PREFIX.len()..].to_owned();
            name.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.' | b'_'))
                .then_some(name)
                .ok_or(())
        },
    )
    .ok()
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use age_core::primitives::bech32_encode;

    use super::*;

    fn plugin_recipient(name: &str) -> String {
        let hrp = bech32::Hrp::parse(&format!("{AGE_RECIPIENT_PREFIX}{name}")).unwrap();
        bech32_encode(hrp, &[2; 33])
    }

    fn corrupt_checksum(public: &str) -> String {
        let (head, last) = public.split_at(public.len() - 1);
        format!("{head}{}", if last == "q" { "p" } else { "q" })
    }

    #[test]
    fn x25519_recipient_is_supported() {
        let public = age::x25519::Identity::generate().to_public().to_string();
        assert!(matches!(
            parse_recipient(&public).unwrap(),
            ParsedRecipient::Supported(_)
        ));
    }

    #[test]
    fn ssh_ed25519_recipient_is_supported() {
        use ssh_key::rand_core::OsRng;
        use ssh_key::{Algorithm, PrivateKey};

        let key = PrivateKey::random(&mut OsRng, Algorithm::Ed25519).unwrap();
        let public = key.public_key().to_openssh().unwrap();
        assert!(matches!(
            parse_recipient(&public).unwrap(),
            ParsedRecipient::Supported(_)
        ));
    }

    #[test]
    fn plugin_recipient_is_reported_as_unsupported_with_its_name() {
        let public = plugin_recipient("fido2-hmac");
        assert!(public.starts_with("age1fido2-hmac1"), "{public}");
        let ParsedRecipient::Unsupported(unsupported) = parse_recipient(&public).unwrap() else {
            panic!("a plugin recipient is unsupported");
        };
        assert_eq!(
            unsupported,
            UnsupportedRecipient {
                public_key: public,
                reason: UnsupportedReason::Plugin {
                    name: String::from("fido2-hmac")
                },
            }
        );
    }

    #[test]
    fn yubikey_recipient_is_supported() {
        use p256::SecretKey;
        use p256::elliptic_curve::rand_core::OsRng;

        let public = crate::yubikey::YubiKeyRecipient::from_public_key(
            SecretKey::random(&mut OsRng).public_key(),
        )
        .to_string();
        assert!(matches!(
            parse_recipient(&public).unwrap(),
            ParsedRecipient::Supported(_)
        ));
    }

    #[test]
    fn ssh_key_of_a_type_age_does_not_encrypt_to_is_unsupported() {
        use ssh_key::rand_core::OsRng;
        use ssh_key::{Algorithm, EcdsaCurve, PrivateKey};

        let key = PrivateKey::random(
            &mut OsRng,
            Algorithm::Ecdsa {
                curve: EcdsaCurve::NistP256,
            },
        )
        .unwrap();
        let public = key.public_key().to_openssh().unwrap();
        let ParsedRecipient::Unsupported(unsupported) = parse_recipient(&public).unwrap() else {
            panic!("an ecdsa key is unsupported");
        };
        assert!(matches!(
            unsupported.reason,
            UnsupportedReason::SshKeyType { .. }
        ));
    }

    #[test]
    fn malformed_recipient_is_invalid() {
        for public in [
            "",
            "age1notakey",
            "ssh-ed25519 AAAA",
            &corrupt_checksum(&plugin_recipient("fido2-hmac")),
        ] {
            assert!(
                matches!(parse_recipient(public), Err(RecipientError::Invalid { .. })),
                "{public}"
            );
        }
    }

    #[test]
    fn encryption_recipients_names_the_first_unsupported_recipient() {
        let native = age::x25519::Identity::generate().to_public().to_string();
        let plugin = plugin_recipient("fido2-hmac");
        let recipients = [
            Recipient {
                name: String::from("laptop"),
                public_key: native,
            },
            Recipient {
                name: String::from("token"),
                public_key: plugin.clone(),
            },
        ];
        match encryption_recipients(&recipients) {
            Err(RecipientError::Unsupported(unsupported)) => {
                assert_eq!(unsupported.public_key, plugin);
            }
            Err(other) => panic!("expected an unsupported recipient, got {other:?}"),
            Ok(_) => panic!("expected an unsupported recipient"),
        }
        assert_eq!(encryption_recipients(&recipients[..1]).unwrap().len(), 1);
    }
}
