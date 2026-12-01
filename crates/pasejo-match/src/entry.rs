// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! The credential that moves between pasejo and another password manager.
//!
//! A reader in [`crate::formats`] turns a file into entries and
//! [`crate::import::secrets`] turns entries into secrets; [`from_secrets`]
//! turns secrets into entries for a writer.

use pasejo_protocol::passkey::Passkey;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::parser::parse_secret;

/// One credential, independent of any file format.
#[derive(Debug, Default, Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct Entry {
    /// Where the entry starts in its source, for error messages: the line
    /// for line-based formats, the position of the item otherwise, and 0
    /// for an entry made from a secret.
    #[zeroize(skip)]
    pub position: u64,
    /// The name the source gives the entry; empty when it has none.
    pub name: String,
    pub password: String,
    pub username: String,
    /// The URLs of the entry, most significant first.
    pub urls: Vec<String>,
    /// Free text; one line per line.
    pub notes: String,
    /// An `otpauth://` URL, for sources that store a one-time password with
    /// the credential.
    pub otp: Option<String>,
    /// A passkey, for sources that store one with the credential.
    pub passkey: Option<Passkey>,
}

/// Secrets left out of [`from_secrets`] because they have no password, by
/// name.
pub type WithoutPassword = Vec<String>;

/// Turns secrets, given as name and body, into entries.
///
/// The username is the
/// field named by the first of `username_keys` the secret has, the URLs
/// every line of the field named by the first of `uri_keys` it has, in the
/// order of the secret, and every other
/// field becomes a `key: value` line of the notes, ahead of the secret's
/// remaining lines; importing the entry again reads those lines back as
/// fields. A secret without a password yields no entry.
pub fn from_secrets<'a>(
    secrets: impl IntoIterator<Item = (&'a str, &'a str)>,
    username_keys: &[String],
    uri_keys: &[String],
) -> (Vec<Entry>, WithoutPassword) {
    let mut entries = vec![];
    let mut without_password = vec![];
    for (name, body) in secrets {
        let parsed = parse_secret(body, username_keys, uri_keys);
        let Some(password) = parsed.password.as_deref() else {
            without_password.push(name.to_owned());
            continue;
        };
        let username_key = username_keys
            .iter()
            .find(|key| parsed.fields.contains_key(*key));
        let uri_key = uri_keys.iter().find(|key| parsed.fields.contains_key(*key));
        let mut notes = Zeroizing::new(String::new());
        for (key, value) in &parsed.fields {
            if Some(key) == username_key || Some(key) == uri_key {
                continue;
            }
            push_line(&mut notes, &Zeroizing::new(format!("{key}: {value}")));
        }
        for line in &parsed.notes {
            push_line(&mut notes, line);
        }
        entries.push(Entry {
            position: 0,
            name: name.to_owned(),
            password: password.to_owned(),
            username: username_key.map_or_else(String::new, |key| parsed.fields[key].clone()),
            urls: uri_key.map_or_else(Vec::new, |key| {
                parsed
                    .uris
                    .iter()
                    .filter(|(uri, _)| uri == key)
                    .map(|(_, value)| value.clone())
                    .collect()
            }),
            notes: notes.to_string(),
            otp: None,
            passkey: None,
        });
    }
    (entries, without_password)
}

fn push_line(text: &mut String, line: &str) {
    if !text.is_empty() {
        text.push('\n');
    }
    text.push_str(line);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keys(keys: &[&str]) -> Vec<String> {
        keys.iter().map(|key| (*key).to_owned()).collect()
    }

    fn entries(secrets: &[(&str, &str)]) -> (Vec<Entry>, WithoutPassword) {
        from_secrets(
            secrets.iter().copied(),
            &keys(&["login", "email", "username"]),
            &keys(&["uri", "url", "link", "site"]),
        )
    }

    #[test]
    fn takes_the_first_username_and_uri_key_and_moves_other_fields_to_the_notes() {
        let (entries, _) = entries(&[(
            "a",
            "pw\nusername: third\nemail: second\nlogin: first\nsite: s\nuri: u\npasejo-fill: never\nfree text",
        )]);
        assert_eq!(
            entries,
            [Entry {
                position: 0,
                name: String::from("a"),
                password: String::from("pw"),
                username: String::from("first"),
                urls: vec![String::from("u")],
                notes: String::from(
                    "email: second\npasejo-fill: never\nsite: s\nusername: third\nfree text"
                ),
                otp: None,
                passkey: None,
            }]
        );
    }

    #[test]
    fn keeps_every_line_of_the_uri_key_in_order() {
        let (entries, _) = entries(&[(
            "a",
            "pw\nurl: https://example.com\nsite: s\nurl: androidapp://com.example.mail",
        )]);
        assert_eq!(
            entries[0].urls,
            ["https://example.com", "androidapp://com.example.mail"]
        );
        assert_eq!(entries[0].notes, "site: s");
    }

    #[test]
    fn leaves_out_secrets_without_a_password() {
        let (entries, without_password) = entries(&[("empty", "  \n"), ("ok", "pw")]);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].name, "ok");
        assert_eq!(without_password, ["empty"]);
    }
}
