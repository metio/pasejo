// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! Recipients this crate can encrypt to without outside help.
//!
//! These are age's hybrid post-quantum keys (`age1pq1…`), age X25519 keys,
//! SSH keys, the tagged recipients of hardware plugins (`age1tag1…`,
//! `age1tagpq1…`) and `age-plugin-yubikey` recipients.
//!
//! Any other plugin recipient needs its plugin binary to wrap a file key, so
//! it is reported as unsupported; callers that can run plugins build those
//! recipients themselves and pass them to [`crate::encrypt`].
//!
//! age refuses to encrypt one file to post-quantum and classic recipients
//! together, because whoever breaks a classic stanza recovers the file key
//! the post-quantum stanzas protect. [`protection`] tells the two apart, so
//! callers can name the conflict before age refuses it.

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
    /// The recipients mix post-quantum and classic keys, which age refuses
    /// to combine in one file.
    #[error(
        "cannot encrypt to the post-quantum recipient '{post_quantum}' together with the classic recipient '{classic}'"
    )]
    MixedProtection {
        /// The first post-quantum recipient.
        post_quantum: String,
        /// The first classic recipient.
        classic: String,
    },
}

/// Whether a recipient's stanza resists a quantum computer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Protection {
    /// A hybrid post-quantum recipient: `age1pq1…` or `age1tagpq1…`.
    PostQuantum,
    /// A recipient a quantum computer could break: an age X25519 key, an SSH
    /// key, an `age1tag1…` or an `age1yubikey1…` recipient.
    Classic,
}

/// The protection of a recipient string, or `None` for a plugin recipient
/// this crate does not know (its plugin decides) and for a string that is
/// no recipient at all.
#[must_use]
pub fn protection(public_key: &str) -> Option<Protection> {
    if public_key.parse::<age::pq::Recipient>().is_ok()
        || crate::tag::TagPqRecipient::parse(public_key).is_some()
    {
        return Some(Protection::PostQuantum);
    }
    #[allow(deprecated)] // Existing classic recipients stay readable.
    let classic = public_key.parse::<age::x25519::Recipient>().is_ok()
        || public_key.parse::<age::ssh::Recipient>().is_ok()
        || crate::yubikey::YubiKeyRecipient::parse(public_key).is_some()
        || crate::tag::TagRecipient::parse(public_key).is_some();
    classic.then_some(Protection::Classic)
}

/// The first post-quantum and the first classic recipient when
/// `public_keys` holds both, which age refuses to encrypt to together.
#[must_use]
pub fn mixed_protection<'a>(
    public_keys: impl IntoIterator<Item = &'a str>,
) -> Option<(&'a str, &'a str)> {
    let mut post_quantum = None;
    let mut classic = None;
    for public_key in public_keys {
        match protection(public_key) {
            Some(Protection::PostQuantum) => {
                post_quantum.get_or_insert(public_key);
            }
            Some(Protection::Classic) => {
                classic.get_or_insert(public_key);
            }
            None => {}
        }
    }
    post_quantum.zip(classic)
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

/// Reads one recipient string.
///
/// It is an age post-quantum key (`age1pq1…`), an age X25519 key (`age1…`),
/// an SSH public key (`ssh-ed25519 …`, `ssh-rsa …`), a tagged recipient
/// (`age1tag1…`, `age1tagpq1…`), an `age1yubikey1…` recipient or another
/// age plugin recipient (`age1<plugin>1…`), which comes back as
/// [`ParsedRecipient::Unsupported`].
///
/// # Errors
///
/// Returns [`RecipientError::Invalid`] for a string that is none of these.
#[allow(deprecated)] // Existing classic recipients stay writable.
pub fn parse_recipient(public_key: &str) -> Result<ParsedRecipient, RecipientError> {
    if let Ok(recipient) = age::pq::Recipient::from_str(public_key) {
        return Ok(ParsedRecipient::Supported(Box::new(recipient)));
    }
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
    // Tagged recipients are written with the first version of their
    // stanzas, which every plugin that reads tagged stanzas decrypts.
    if let Some(recipient) = crate::tag::TagPqRecipient::parse(public_key) {
        return Ok(ParsedRecipient::Supported(Box::new(recipient)));
    }
    if let Some(recipient) = crate::tag::TagRecipient::parse(public_key) {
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
/// crate cannot encrypt to, [`RecipientError::Invalid`] for a recipient
/// that does not parse, and [`RecipientError::MixedProtection`] when the
/// recipients mix post-quantum and classic keys.
pub fn encryption_recipients(
    recipients: &[Recipient],
) -> Result<Vec<Box<dyn age::Recipient + Send>>, RecipientError> {
    if let Some((post_quantum, classic)) =
        mixed_protection(recipients.iter().map(|r| r.public_key.as_str()))
    {
        return Err(RecipientError::MixedProtection {
            post_quantum: post_quantum.to_owned(),
            classic: classic.to_owned(),
        });
    }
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
    // Classic keys stay supported next to post-quantum ones.
    #![allow(deprecated)]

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

    fn pq_recipient() -> String {
        age::pq::Identity::generate().to_public().to_string()
    }

    fn named(public_key: String) -> Recipient {
        Recipient {
            name: String::new(),
            public_key,
        }
    }

    #[test]
    fn post_quantum_recipient_is_supported() {
        let public = pq_recipient();
        assert!(public.starts_with("age1pq1"), "{public}");
        assert!(matches!(
            parse_recipient(&public).unwrap(),
            ParsedRecipient::Supported(_)
        ));
    }

    #[test]
    fn tagged_recipients_are_supported() {
        let tag = "age1tag1qt8lw0ual6avlwmwatk888yqnmdamm7xfd0wak53ut6elz5c4swx2yqdj4e";
        assert!(matches!(
            parse_recipient(tag).unwrap(),
            ParsedRecipient::Supported(_)
        ));
    }

    #[test]
    fn protection_tells_post_quantum_from_classic_recipients() {
        assert_eq!(protection(&pq_recipient()), Some(Protection::PostQuantum));
        assert_eq!(
            protection(&age::x25519::Identity::generate().to_public().to_string()),
            Some(Protection::Classic)
        );
        assert_eq!(
            protection("age1tag1qt8lw0ual6avlwmwatk888yqnmdamm7xfd0wak53ut6elz5c4swx2yqdj4e"),
            Some(Protection::Classic)
        );
        assert_eq!(protection(&plugin_recipient("fido2-hmac")), None);
        assert_eq!(protection("not a recipient"), None);
    }

    #[test]
    fn encryption_recipients_refuses_to_mix_post_quantum_and_classic_recipients() {
        let post_quantum = pq_recipient();
        let classic = age::x25519::Identity::generate().to_public().to_string();
        let recipients = [named(classic.clone()), named(post_quantum.clone())];
        match encryption_recipients(&recipients) {
            Err(RecipientError::MixedProtection {
                post_quantum: named_post_quantum,
                classic: named_classic,
            }) => {
                assert_eq!(named_post_quantum, post_quantum);
                assert_eq!(named_classic, classic);
            }
            Err(other) => panic!("expected mixed protection, got {other:?}"),
            Ok(_) => panic!("expected mixed protection"),
        }
    }

    #[test]
    fn a_store_encrypted_to_post_quantum_recipients_opens_with_each_identity() {
        let first = age::pq::Identity::generate();
        let second = age::pq::Identity::generate();
        let recipients = encryption_recipients(&[
            named(first.to_public().to_string()),
            named(second.to_public().to_string()),
        ])
        .unwrap();
        let encrypted = crate::encrypt("hunter2", &recipients).unwrap();
        for identity in [first, second] {
            let identities: Vec<Box<dyn age::Identity>> = vec![Box::new(identity)];
            assert_eq!(
                crate::decrypt_bytes(&encrypted, &identities)
                    .unwrap()
                    .as_str(),
                "hunter2"
            );
        }
    }

    #[test]
    fn a_store_encrypted_to_classic_recipients_of_every_kind_opens() {
        let x25519 = age::x25519::Identity::generate();
        let recipients = encryption_recipients(&[
            named(x25519.to_public().to_string()),
            named(String::from(
                "age1tag1qt8lw0ual6avlwmwatk888yqnmdamm7xfd0wak53ut6elz5c4swx2yqdj4e",
            )),
        ])
        .unwrap();
        let encrypted = crate::encrypt("hunter2", &recipients).unwrap();
        let identities: Vec<Box<dyn age::Identity>> = vec![Box::new(x25519)];
        assert_eq!(
            crate::decrypt_bytes(&encrypted, &identities)
                .unwrap()
                .as_str(),
            "hunter2"
        );
    }
}
