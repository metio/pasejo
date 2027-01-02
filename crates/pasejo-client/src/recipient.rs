// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! Turning a device's recipient string into an age recipient.

use pasejo_store::recipient::{ParsedRecipient, UnsupportedReason, parse_recipient};

use crate::error::{Error, Result, Unavailable};

/// Answers no plugin prompt: wrapping keys never needs one, and a client
/// running unattended must not wait for input.
#[derive(Clone, Copy)]
struct Silent;

impl age::Callbacks for Silent {
    fn display_message(&self, _message: &str) {}

    fn confirm(&self, _message: &str, _yes: &str, _no: Option<&str>) -> Option<bool> {
        None
    }

    fn request_public_string(&self, _description: &str) -> Option<String> {
        None
    }

    fn request_passphrase(&self, _description: &str) -> Option<age::secrecy::SecretString> {
        None
    }
}

/// Parses a recipient: every kind `pasejo-store` encrypts to by itself, and
/// those of other age plugins, whose plugin does the encrypting.
///
/// # Errors
///
/// Fails for anything else, or when a plugin recipient's plugin is missing.
pub fn parse(text: &str) -> Result<Box<dyn age::Recipient>> {
    let plugin = match parse_recipient(text) {
        Ok(ParsedRecipient::Supported(recipient)) => return Ok(recipient),
        Ok(ParsedRecipient::Unsupported(unsupported)) => {
            matches!(unsupported.reason, UnsupportedReason::Plugin { .. })
        }
        Err(_) => false,
    };
    if plugin && let Ok(recipient) = text.parse::<age::plugin::Recipient>() {
        let plugin = age::plugin::RecipientPluginV1::new(
            recipient.plugin(),
            std::slice::from_ref(&recipient),
            &[],
            Silent,
        )
        .map_err(|error| Error::from(Unavailable::AgePlugin(error.to_string())))?;
        return Ok(Box::new(plugin));
    }
    Err(Unavailable::UnsupportedRecipient(text.to_owned()).into())
}

#[cfg(test)]
mod tests {
    // Classic keys stay supported next to post-quantum ones.
    #![allow(deprecated)]

    use super::*;

    #[test]
    fn post_quantum_recipients_parse_without_a_plugin() {
        let identity = age::pq::Identity::generate();
        assert!(parse(&identity.to_public().to_string()).is_ok());
    }

    fn stanzas(recipient: &str) -> Vec<String> {
        let keys = pasejo_protocol::crypto::EpochKeys::generate();
        let wrapped = pasejo_protocol::wrapping::wrap_age(
            pasejo_protocol::Id([1; 16]),
            0,
            &keys,
            parse(recipient).unwrap().as_ref(),
        )
        .unwrap();
        pasejo_protocol::wrapping::age_stanza_types(&wrapped).unwrap()
    }

    #[test]
    fn hardware_recipients_wrap_without_a_plugin() {
        // The C2SP age specification's example recipient. Plugins that read
        // the second version of its stanza read the first as well.
        let tagged = "age1tag1qt8lw0ual6avlwmwatk888yqnmdamm7xfd0wak53ut6elz5c4swx2yqdj4e";
        assert!(stanzas(tagged).contains(&"p256tag".to_owned()));
        let yubikey = "age1yubikey1qwsty007m06gpd0cky5ccern8v5tmg8m3n5ec7c64s9n8hzlaqrv6u3njvu";
        assert!(stanzas(yubikey).contains(&"piv-p256".to_owned()));
    }

    #[test]
    fn what_no_plugin_reads_is_unsupported() {
        for text in ["nonsense", "age1qqqq", "ssh-ed25519 AAAA"] {
            assert!(
                matches!(
                    parse(text),
                    Err(Error::Unavailable(Unavailable::UnsupportedRecipient(_)))
                ),
                "{text}"
            );
        }
    }

    #[test]
    fn x25519_and_ssh_recipients_parse() {
        let identity = age::x25519::Identity::generate();
        assert!(parse(&identity.to_public().to_string()).is_ok());
        assert!(
            parse(
                "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHsKLqeplhpW+uObz5dvMgjz1OxfM/XXUB+VHtZ6isGN"
            )
            .is_ok()
        );
        assert!(parse("nonsense").is_err());
        assert!(parse("age1nonexistentplugin1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqq").is_err());
    }
}
