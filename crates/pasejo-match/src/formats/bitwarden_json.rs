// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! The unencrypted JSON export of Bitwarden.
//!
//! The shape follows the export types of Bitwarden's clients
//! (`libs/tools/export-vault-core/src/types/bitwarden-json-export-types.ts`
//! and `libs/common/src/models/export/` in `bitwarden/clients`): an object
//! with `encrypted: false`, `items` and either `folders` (a personal vault)
//! or `collections` (an organization vault). An item carries `type`, `name`,
//! `notes`, `folderId`, custom `fields` and, for logins (`type` 1), a `login`
//! with `username`, `password`, `uris` and `totp`. Account-encrypted and
//! password-protected exports carry `encrypted: true` and are refused.
//!
//! [`read`] turns every login with a password into an entry. Items of other
//! types (secure notes, cards, identities, SSH keys and the rest) and logins
//! without a password have no secret to put on the first line; they are
//! returned as [`LeftOut`] instead.

use std::collections::BTreeMap;

use serde::Deserialize;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::entry::Entry;

const LOGIN_TYPE: u8 = 1;
const LINKED_FIELD_TYPE: u8 = 3;

/// Why a file cannot be read.
#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    /// The file is not JSON of the export's shape; carries the parser's
    /// message.
    Unreadable(String),
    /// The export is account-encrypted or password-protected.
    Encrypted,
}

/// Why an item is not imported.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reason {
    /// The item is a secure note, card, identity or another type that is not
    /// a login.
    NotALogin,
    /// The login has no password.
    NoPassword,
}

/// An item [`read`] does not turn into an entry.
#[derive(Debug, PartialEq, Eq)]
pub struct LeftOut {
    /// The item's position in `items`, counted from 1.
    pub position: u64,
    /// The item's name, with its folder as for an entry.
    pub name: String,
    pub reason: Reason,
}

/// What [`read`] finds in an export.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Export {
    pub entries: Vec<Entry>,
    pub left_out: Vec<LeftOut>,
}

#[derive(Deserialize)]
struct File {
    #[serde(default)]
    encrypted: bool,
    #[serde(default)]
    folders: Vec<Folder>,
    #[serde(default)]
    items: Vec<Item>,
}

#[derive(Deserialize)]
struct Folder {
    id: Option<String>,
    name: Option<String>,
}

#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(rename_all = "camelCase")]
struct Item {
    #[serde(rename = "type")]
    #[zeroize(skip)]
    kind: u8,
    folder_id: Option<String>,
    name: Option<String>,
    notes: Option<String>,
    #[serde(default)]
    fields: Option<Vec<Field>>,
    login: Option<Login>,
}

#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
struct Field {
    name: Option<String>,
    value: Option<String>,
    #[serde(rename = "type", default)]
    #[zeroize(skip)]
    kind: u8,
}

#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
struct Login {
    username: Option<String>,
    password: Option<String>,
    uris: Option<Vec<Uri>>,
    totp: Option<String>,
}

#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
struct Uri {
    uri: Option<String>,
}

/// Reads the logins of an unencrypted export.
///
/// An entry's position is the item's position in `items`, counted from 1. Its
/// name is the item's name, below the name of its folder when the item has
/// one and the name does not already start with `<folder>/`; an organization
/// export has no folders, and its collections are not part of the name. Every
/// custom field with a value becomes a `<name>: <value>` line of the notes,
/// ahead of the item's notes; linked fields carry no value of their own and
/// are left out. A `totp` that is no URL is a bare TOTP secret, which
/// Bitwarden reads with the default parameters, and becomes an `otpauth://`
/// URL with that secret.
///
/// # Errors
///
/// [`Error`] when the file is not an export or is encrypted.
pub fn read(json: &[u8]) -> Result<Export, Error> {
    // serde_json copies escaped strings through a scratch buffer of its own,
    // which cannot be scrubbed; the deserialized values are.
    let file: File =
        serde_json::from_slice(json).map_err(|error| Error::Unreadable(error.to_string()))?;
    if file.encrypted {
        return Err(Error::Encrypted);
    }
    let folders: BTreeMap<&str, &str> = file
        .folders
        .iter()
        .filter_map(|folder| Some((folder.id.as_deref()?, folder.name.as_deref()?)))
        .collect();

    let mut export = Export::default();
    for (index, item) in file.items.iter().enumerate() {
        let position = index as u64 + 1;
        let name = item_name(item, &folders);
        let password = item
            .login
            .as_ref()
            .and_then(|login| login.password.as_deref())
            .unwrap_or_default();
        let reason = if item.kind != LOGIN_TYPE {
            Some(Reason::NotALogin)
        } else if password.is_empty() {
            Some(Reason::NoPassword)
        } else {
            None
        };
        if let Some(reason) = reason {
            export.left_out.push(LeftOut {
                position,
                name,
                reason,
            });
            continue;
        }
        let login = item.login.as_ref();
        let mut notes = String::new();
        for field in item.fields.iter().flatten() {
            let (Some(field_name), Some(value)) = (field.name.as_deref(), field.value.as_deref())
            else {
                continue;
            };
            if field.kind == LINKED_FIELD_TYPE || field_name.is_empty() {
                continue;
            }
            push_line(&mut notes, &format!("{field_name}: {value}"));
        }
        if let Some(item_notes) = item.notes.as_deref().filter(|notes| !notes.is_empty()) {
            push_line(&mut notes, item_notes);
        }
        export.entries.push(Entry {
            position,
            otp: login
                .and_then(|login| login.totp.as_deref())
                .map(str::trim)
                .filter(|totp| !totp.is_empty())
                .map(|totp| otpauth_url(&name, totp)),
            name,
            password: password.to_owned(),
            username: login
                .and_then(|login| login.username.clone())
                .unwrap_or_default(),
            urls: login
                .and_then(|login| login.uris.as_ref())
                .into_iter()
                .flatten()
                .filter_map(|uri| uri.uri.clone())
                .filter(|uri| !uri.trim().is_empty())
                .collect(),
            notes,
        });
    }
    Ok(export)
}

fn item_name(item: &Item, folders: &BTreeMap<&str, &str>) -> String {
    let name = item.name.as_deref().unwrap_or_default();
    let folder = item
        .folder_id
        .as_deref()
        .and_then(|id| folders.get(id))
        .filter(|folder| !folder.is_empty());
    match folder {
        Some(folder)
            if !name
                .strip_prefix(folder)
                .is_some_and(|rest| rest.starts_with('/')) =>
        {
            format!("{folder}/{name}")
        }
        _ => name.to_owned(),
    }
}

/// An `otpauth://` URL for the `totp` value of a login. A value with a scheme
/// is kept as it is; anything else is a base32 secret, whose spaces are
/// dropped.
fn otpauth_url(name: &str, totp: &str) -> String {
    if totp.contains("://") {
        return totp.to_owned();
    }
    let secret: String = totp.chars().filter(|c| !c.is_whitespace()).collect();
    let label: String = url::form_urlencoded::byte_serialize(name.as_bytes()).collect();
    format!("otpauth://totp/{label}?secret={secret}")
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

    fn read_str(json: &str) -> Result<Export, Error> {
        read(json.as_bytes())
    }

    #[test]
    fn reads_a_login_with_folder_uris_fields_notes_and_totp() {
        let export = read_str(
            r#"{
              "encrypted": false,
              "folders": [{"id": "f1", "name": "work"}],
              "items": [{
                "id": "i1", "organizationId": null, "folderId": "f1", "type": 1,
                "reprompt": 0, "name": "Example", "notes": "first\nsecond",
                "favorite": false,
                "fields": [
                  {"name": "email", "value": "a@b.c", "type": 0, "linkedId": null},
                  {"name": "pin", "value": "1234", "type": 1, "linkedId": null},
                  {"name": "user", "value": null, "type": 3, "linkedId": 100}
                ],
                "login": {
                  "fido2Credentials": [],
                  "uris": [{"match": null, "uri": "https://example.com/"},
                           {"match": 1, "uri": "https://login.example.com/"}],
                  "username": "alice", "password": "hunter2",
                  "totp": "otpauth://totp/Example?secret=JBSWY3DPEHPK3PXP"
                },
                "collectionIds": null
              }]
            }"#,
        )
        .unwrap();
        assert!(export.left_out.is_empty());
        assert_eq!(
            export.entries,
            [Entry {
                position: 1,
                name: String::from("work/Example"),
                password: String::from("hunter2"),
                username: String::from("alice"),
                urls: vec![
                    String::from("https://example.com/"),
                    String::from("https://login.example.com/")
                ],
                notes: String::from("email: a@b.c\npin: 1234\nfirst\nsecond"),
                otp: Some(String::from(
                    "otpauth://totp/Example?secret=JBSWY3DPEHPK3PXP"
                )),
            }]
        );
    }

    #[test]
    fn keeps_a_name_that_already_starts_with_its_folder() {
        let export = read_str(
            r#"{"folders": [{"id": "f", "name": "work"}],
                "items": [{"type": 1, "folderId": "f", "name": "work/mail",
                           "login": {"password": "pw"}}]}"#,
        )
        .unwrap();
        assert_eq!(export.entries[0].name, "work/mail");
    }

    #[test]
    fn turns_a_bare_totp_secret_into_an_otpauth_url() {
        let export = read_str(
            r#"{"items": [{"type": 1, "name": "a b", "login":
                {"password": "pw", "totp": " JBSW Y3DP EHPK 3PXP "}}]}"#,
        )
        .unwrap();
        assert_eq!(
            export.entries[0].otp.as_deref(),
            Some("otpauth://totp/a+b?secret=JBSWY3DPEHPK3PXP")
        );
    }

    #[test]
    fn leaves_out_items_that_are_not_logins_and_logins_without_a_password() {
        let export = read_str(
            r#"{"encrypted": false, "collections": [], "items": [
                {"type": 2, "name": "note", "notes": "text", "secureNote": {"type": 0}},
                {"type": 1, "name": "passkey", "login": {"username": "u", "password": null}},
                {"type": 1, "name": "ok", "login": {"password": "pw"}},
                {"type": 3, "name": "card", "card": {}}
            ]}"#,
        )
        .unwrap();
        assert_eq!(
            export
                .entries
                .iter()
                .map(|e| e.position)
                .collect::<Vec<_>>(),
            [3]
        );
        assert_eq!(
            export.left_out,
            [
                LeftOut {
                    position: 1,
                    name: String::from("note"),
                    reason: Reason::NotALogin
                },
                LeftOut {
                    position: 2,
                    name: String::from("passkey"),
                    reason: Reason::NoPassword
                },
                LeftOut {
                    position: 4,
                    name: String::from("card"),
                    reason: Reason::NotALogin
                },
            ]
        );
    }

    #[test]
    fn refuses_encrypted_exports() {
        assert_eq!(
            read_str(
                r#"{"encrypted": true, "encKeyValidation_DO_NOT_EDIT": "2.x", "folders": [], "items": []}"#
            ),
            Err(Error::Encrypted)
        );
        assert_eq!(
            read_str(
                r#"{"encrypted": true, "passwordProtected": true, "salt": "s", "kdfIterations": 1, "kdfType": 0, "encKeyValidation_DO_NOT_EDIT": "x", "data": "y"}"#
            ),
            Err(Error::Encrypted)
        );
    }

    #[test]
    fn refuses_a_file_that_is_not_an_export() {
        assert!(matches!(read_str("name,url"), Err(Error::Unreadable(_))));
        assert!(matches!(
            read_str(r#"{"items": [{"name": "no type"}]}"#),
            Err(Error::Unreadable(_))
        ));
    }
}
