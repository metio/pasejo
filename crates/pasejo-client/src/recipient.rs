// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! Turning a device's recipient string into an age recipient.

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

/// Parses a post-quantum, tagged, X25519, SSH or plugin recipient.
///
/// Tagged recipients (`age1tagpq1…`, `age1tag1…`) belong to hardware
/// plugins such as age-plugin-yubikey 0.6, which name no `age-plugin-tag`
/// binary to encrypt with, so they are encrypted to natively.
///
/// # Errors
///
/// Fails for anything else, or when a plugin recipient's plugin is missing.
#[allow(deprecated)] // Classic device recipients stay supported.
pub fn parse(text: &str) -> Result<Box<dyn age::Recipient>> {
    if let Ok(recipient) = text.parse::<age::pq::Recipient>() {
        return Ok(Box::new(recipient));
    }
    if let Ok(recipient) = text.parse::<age::tagpq::Recipient>() {
        return Ok(Box::new(recipient));
    }
    if let Ok(recipient) = text.parse::<age::tag::Recipient>() {
        return Ok(Box::new(recipient));
    }
    if let Ok(recipient) = text.parse::<age::x25519::Recipient>() {
        return Ok(Box::new(recipient));
    }
    if let Ok(recipient) = text.parse::<age::ssh::Recipient>() {
        return Ok(Box::new(recipient));
    }
    if let Ok(recipient) = text.parse::<age::plugin::Recipient>() {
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

    #[test]
    fn tagged_recipients_parse_without_a_plugin() {
        // The C2SP age specification's example recipient.
        assert!(
            parse("age1tag1qt8lw0ual6avlwmwatk888yqnmdamm7xfd0wak53ut6elz5c4swx2yqdj4e").is_ok()
        );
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
