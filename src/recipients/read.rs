// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

use age::Recipient;
use age::cli_common::StdinGuard;
use pasejo_store::recipient::mixed_protection;
use pasejo_store::tag::{TagPqRecipient, TagRecipient};

use crate::cli::i18n;

/// Builds the age recipients of a store.
///
/// Tagged recipients (`age1tag1…`, `age1tagpq1…`) are built by
/// `pasejo-store`, which writes the first version of their stanzas: the age
/// crate writes the second, which hardware plugins released before it
/// ignore, so their users could no longer open the store. Everything else
/// goes through age's own reader, which runs plugins.
///
/// # Errors
///
/// Fails when the recipients mix post-quantum and classic keys, which age
/// refuses to encrypt to together, and when age cannot read a recipient.
pub fn read_recipients(
    recipients: &[crate::models::password_store::Recipient],
) -> anyhow::Result<Vec<Box<dyn Recipient + Send>>> {
    if let Some((post_quantum, classic)) =
        mixed_protection(recipients.iter().map(|r| r.public_key.as_str()))
    {
        let label = |public_key: &str| {
            recipients
                .iter()
                .find(|recipient| recipient.public_key == public_key)
                .filter(|recipient| !recipient.name.is_empty())
                .map_or_else(
                    || abbreviate(public_key),
                    |recipient| recipient.name.clone(),
                )
        };
        anyhow::bail!(i18n::error_recipients_mix_post_quantum_and_classic(
            &label(post_quantum),
            &label(classic)
        ));
    }
    let mut built: Vec<Box<dyn Recipient + Send>> = vec![];
    let mut others = vec![];
    for recipient in recipients {
        if let Some(tagged) = TagPqRecipient::parse(&recipient.public_key) {
            built.push(Box::new(tagged));
        } else if let Some(tagged) = TagRecipient::parse(&recipient.public_key) {
            built.push(Box::new(tagged));
        } else {
            others.push(recipient.public_key.clone());
        }
    }
    if !others.is_empty() {
        built.extend(age::cli_common::read_recipients(
            others,
            vec![],
            vec![],
            None,
            &mut StdinGuard::new(true),
        )?);
    }
    Ok(built)
}

/// Shortens a recipient for a message: hybrid post-quantum recipients run
/// to about two thousand characters.
pub fn abbreviate(public_key: &str) -> String {
    const HEAD: usize = 20;
    const TAIL: usize = 8;
    let characters: Vec<char> = public_key.chars().collect();
    if characters.len() <= HEAD + TAIL + 1 {
        return public_key.to_owned();
    }
    let head: String = characters[..HEAD].iter().collect();
    let tail: String = characters[characters.len() - TAIL..].iter().collect();
    format!("{head}…{tail}")
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    // Classic keys stay supported next to post-quantum ones.
    #![allow(deprecated)]

    use super::*;
    use crate::models::password_store::Recipient as StoreRecipient;

    fn recipient(name: &str, public_key: String) -> StoreRecipient {
        StoreRecipient {
            name: name.to_owned(),
            public_key,
        }
    }

    #[test]
    fn post_quantum_and_classic_recipients_build_on_their_own() {
        let post_quantum = age::pq::Identity::generate().to_public().to_string();
        let classic = age::x25519::Identity::generate().to_public().to_string();
        let tagged =
            String::from("age1tag1qt8lw0ual6avlwmwatk888yqnmdamm7xfd0wak53ut6elz5c4swx2yqdj4e");
        assert_eq!(
            read_recipients(&[recipient("", post_quantum)])
                .unwrap()
                .len(),
            1
        );
        assert_eq!(
            read_recipients(&[recipient("", classic), recipient("", tagged)])
                .unwrap()
                .len(),
            2
        );
    }

    #[test]
    fn tagged_recipients_get_first_version_stanzas_hardware_plugins_read() {
        let tagged = [
            recipient(
                "",
                String::from("age1tag1qt8lw0ual6avlwmwatk888yqnmdamm7xfd0wak53ut6elz5c4swx2yqdj4e"),
            ),
            recipient(
                "",
                age::x25519::Identity::generate().to_public().to_string(),
            ),
        ];
        let encrypted =
            pasejo_store::encrypt("hunter2", &read_recipients(&tagged).unwrap()).unwrap();
        let decryptor = age::Decryptor::new_buffered(encrypted.as_slice()).unwrap();
        assert_eq!(decryptor.has_recipient_stanza_tag("p256tag"), Some(true));
        assert_eq!(decryptor.has_recipient_stanza_tag("p256tagv2"), Some(false));
    }

    #[test]
    fn mixed_recipients_are_refused_naming_both() {
        crate::cli::i18n::init_for_tests();
        let post_quantum = age::pq::Identity::generate().to_public().to_string();
        let classic = age::x25519::Identity::generate().to_public().to_string();
        let error = read_recipients(&[
            recipient("laptop", classic),
            recipient("", post_quantum.clone()),
        ])
        .err()
        .unwrap()
        .to_string();
        assert!(error.contains("laptop"), "{error}");
        assert!(error.contains(&abbreviate(&post_quantum)), "{error}");
        assert!(!error.contains(&post_quantum), "{error}");
    }

    #[test]
    fn long_recipients_are_abbreviated() {
        assert_eq!(abbreviate("age1short"), "age1short");
        assert_eq!(
            abbreviate("age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p"),
            "age1ql3z7hjy54pw3hyw…aqmcac8p"
        );
    }
}
