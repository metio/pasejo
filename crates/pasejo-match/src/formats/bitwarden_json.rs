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
//! A login's `fido2Credentials` hold its passkey (Bitwarden keeps one per
//! login): `credentialId` as a GUID or as `b64.` and base64url,
//! `keyAlgorithm` `ECDSA` with `keyCurve` `P-256`, `keyValue` the base64url
//! PKCS#8 private key, `rpId`, `userHandle` (base64url), `userName`,
//! `userDisplayName`, `counter` and `creationDate` (ISO 8601). The counter is
//! dropped: pasejo's passkeys always sign with counter 0.
//!
//! [`read`] turns every login with a password or a passkey into an entry.
//! Items of other types (secure notes, cards, identities, SSH keys and the
//! rest) and logins with neither have nothing to store; they are returned as
//! [`LeftOut`] instead.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use pasejo_protocol::encoding::{b64, unb64};
use pasejo_protocol::passkey::{ES256, Passkey};
use serde::Deserialize;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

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
    /// The login has neither a password nor a passkey.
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
    /// Logins imported without their passkeys, by name: their passkey is not
    /// an ES256 key pasejo can use, or they carry more than one.
    pub unreadable_passkeys: Vec<String>,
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
    #[serde(rename = "fido2Credentials", default)]
    fido2_credentials: Option<Vec<Fido2Credential>>,
}

#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(rename_all = "camelCase")]
struct Fido2Credential {
    credential_id: Option<String>,
    key_algorithm: Option<String>,
    key_curve: Option<String>,
    key_value: Option<String>,
    rp_id: Option<String>,
    user_handle: Option<String>,
    user_name: Option<String>,
    user_display_name: Option<String>,
    creation_date: Option<String>,
}

impl Fido2Credential {
    /// The passkey, when it is one pasejo can use.
    fn passkey(&self) -> Option<Passkey> {
        let algorithm = self.key_algorithm.as_deref()?;
        let curve = self.key_curve.as_deref().unwrap_or("P-256");
        if !algorithm.eq_ignore_ascii_case("ECDSA") || curve != "P-256" {
            return None;
        }
        let key = Zeroizing::new(base64url(self.key_value.as_deref()?)?);
        let mut passkey = Passkey::default();
        passkey.rp_id = self.rp_id.clone()?;
        passkey.credential_id = b64(&credential_id_bytes(self.credential_id.as_deref()?)?);
        passkey.user_handle = base64url(self.user_handle.as_deref()?)?;
        passkey.user_name = self.user_name.clone().unwrap_or_default();
        passkey.user_display_name = self.user_display_name.clone().unwrap_or_default();
        passkey.algorithm = ES256;
        passkey.key.clone_from(&key);
        passkey.created = self
            .creation_date
            .as_deref()
            .and_then(parse_rfc3339)
            .unwrap_or_default();
        passkey.check().ok()?;
        Some(passkey)
    }
}

/// The bytes of a Bitwarden credential identifier: `b64.` and base64url, or
/// a GUID whose 16 bytes are the identifier.
#[must_use]
pub fn credential_id_bytes(value: &str) -> Option<Vec<u8>> {
    if let Some(encoded) = value.strip_prefix("b64.") {
        return unb64(encoded).ok();
    }
    let hex: String = value.chars().filter(|c| *c != '-').collect();
    if hex.len() != 32 || value.len() != 36 {
        return None;
    }
    (0..16)
        .map(|index| u8::from_str_radix(hex.get(index * 2..index * 2 + 2)?, 16).ok())
        .collect()
}

/// A credential identifier as Bitwarden writes it: a GUID for 16 bytes,
/// `b64.` and base64url otherwise.
#[must_use]
pub fn bitwarden_credential_id(bytes: &[u8]) -> String {
    if bytes.len() != 16 {
        return format!("b64.{}", b64(bytes));
    }
    let hex = bytes.iter().fold(String::new(), |mut hex, byte| {
        let _ = write!(hex, "{byte:02x}");
        hex
    });
    format!(
        "{}-{}-{}-{}-{}",
        &hex[0..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..32]
    )
}

/// Re-encodes base64 of either alphabet, padded or not, as base64url
/// without padding.
fn base64url(value: &str) -> Option<String> {
    let normalized: String = value
        .trim()
        .trim_end_matches('=')
        .chars()
        .map(|c| match c {
            '+' => '-',
            '/' => '_',
            other => other,
        })
        .collect();
    unb64(&normalized)
        .ok()
        .map(|bytes| b64(&Zeroizing::new(bytes)))
}

/// Milliseconds since the Unix epoch of an RFC 3339 time in UTC, such as
/// `2026-11-01T10:00:00.000Z`.
#[must_use]
pub fn parse_rfc3339(value: &str) -> Option<u64> {
    let value = value.strip_suffix('Z')?;
    let (date, time) = value.split_once('T')?;
    let mut date = date.splitn(3, '-').map(str::parse::<i64>);
    let (year, month, day) = (date.next()?.ok()?, date.next()?.ok()?, date.next()?.ok()?);
    let (time, fraction) = time.split_once('.').unwrap_or((time, ""));
    let mut time = time.splitn(3, ':').map(str::parse::<i64>);
    let (hour, minute, second) = (time.next()?.ok()?, time.next()?.ok()?, time.next()?.ok()?);
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || minute > 59
        || second > 60
    {
        return None;
    }
    let millis: i64 = format!("{fraction:0<3}").get(..3)?.parse().ok()?;
    // Days since 1970-01-01 of a proleptic Gregorian date (Howard Hinnant's
    // days_from_civil).
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let year_of_era = year - era * 400;
    let day_of_year = (153 * (month + if month > 2 { -3 } else { 9 }) + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    let days = era * 146_097 + day_of_era - 719_468;
    let total = ((days * 24 + hour) * 60 + minute) * 60 + second;
    u64::try_from(total * 1000 + millis).ok()
}

/// The RFC 3339 time in UTC with milliseconds, such as
/// `2026-11-01T10:00:00.000Z`, of `millis` since the Unix epoch.
#[must_use]
pub fn format_rfc3339(millis: u64) -> String {
    let seconds = millis / 1000;
    let days = i64::try_from(seconds / 86_400).unwrap_or_default();
    let rest = seconds % 86_400;
    // Howard Hinnant's civil_from_days.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let day_of_era = z - era * 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let mp = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = year_of_era + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{:03}Z",
        rest / 3600,
        rest % 3600 / 60,
        rest % 60,
        millis % 1000
    )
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
        let credentials = item
            .login
            .as_ref()
            .and_then(|login| login.fido2_credentials.as_deref())
            .unwrap_or_default();
        let passkey = match credentials {
            [credential] => credential.passkey(),
            _ => None,
        };
        if item.kind == LOGIN_TYPE && !credentials.is_empty() && passkey.is_none() {
            export.unreadable_passkeys.push(name.clone());
        }
        let reason = if item.kind != LOGIN_TYPE {
            Some(Reason::NotALogin)
        } else if password.is_empty() && passkey.is_none() {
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
            passkey,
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
                passkey: None,
            }]
        );
    }

    /// A P-256 PKCS#8 key made for these tests only.
    const KEY: &str = "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgRllVrZ50oWVex6JD86t6fJ7Y0_kr0zzUyCUDVzfNr-KhRANCAAQLKc0fZi9LfN5Mt_29jAfMj1TBgV--JVptZRe_F47t2V3eKvaav5hkJEDKvrCRWt5Y8Q9NmFz5gXLhJX9rIg-7";

    fn login_with(credentials: &str, password: &str) -> String {
        format!(
            r#"{{"items": [{{"type": 1, "name": "Example",
                 "login": {{"password": {password}, "username": "alice",
                           "fido2Credentials": [{credentials}]}}}}]}}"#
        )
    }

    fn credential(algorithm: &str) -> String {
        format!(
            r#"{{"credentialId": "0f8e6c3a-1b2d-4e5f-8a9b-0c1d2e3f4a5b",
                "keyType": "public-key", "keyAlgorithm": "{algorithm}",
                "keyCurve": "P-256", "keyValue": "{KEY}",
                "rpId": "example.com", "userHandle": "dXNlcg",
                "userName": "alice@example.com", "counter": "7",
                "rpName": "Example", "userDisplayName": "Alice",
                "discoverable": "true",
                "creationDate": "2026-11-01T10:00:00.250Z"}}"#
        )
    }

    #[test]
    fn reads_the_passkey_of_a_login() {
        let export = read_str(&login_with(&credential("ECDSA"), r#""pw""#)).unwrap();
        let passkey = export.entries[0].passkey.as_ref().unwrap();
        assert_eq!(passkey.rp_id, "example.com");
        assert_eq!(
            passkey.credential_id,
            b64(&credential_id_bytes("0f8e6c3a-1b2d-4e5f-8a9b-0c1d2e3f4a5b").unwrap())
        );
        assert_eq!(passkey.user_handle, "dXNlcg");
        assert_eq!(passkey.user_name, "alice@example.com");
        assert_eq!(passkey.user_display_name, "Alice");
        assert_eq!(passkey.algorithm, ES256);
        assert_eq!(passkey.key, KEY);
        assert_eq!(passkey.created, 1_793_527_200_250);
        assert!(export.unreadable_passkeys.is_empty());
    }

    #[test]
    fn a_login_with_a_passkey_and_no_password_is_an_entry() {
        let export = read_str(&login_with(&credential("ECDSA"), "null")).unwrap();
        assert!(export.left_out.is_empty());
        assert!(export.entries[0].password.is_empty());
        assert!(export.entries[0].passkey.is_some());
    }

    #[test]
    fn unusable_or_several_passkeys_are_named_and_left_out() {
        let several = format!("{},{}", credential("ECDSA"), credential("ECDSA"));
        for credentials in [credential("RSA"), several] {
            let export = read_str(&login_with(&credentials, r#""pw""#)).unwrap();
            assert_eq!(export.unreadable_passkeys, ["Example"]);
            assert!(export.entries[0].passkey.is_none());
            let export = read_str(&login_with(&credentials, "null")).unwrap();
            assert_eq!(export.left_out[0].reason, Reason::NoPassword);
        }
    }

    #[test]
    fn credential_identifiers_round_trip_as_guids_and_b64() {
        let guid = "0f8e6c3a-1b2d-4e5f-8a9b-0c1d2e3f4a5b";
        let bytes = credential_id_bytes(guid).unwrap();
        assert_eq!(bytes.len(), 16);
        assert_eq!(bitwarden_credential_id(&bytes), guid);
        let long = [7_u8; 20];
        let encoded = bitwarden_credential_id(&long);
        assert!(encoded.starts_with("b64."));
        assert_eq!(credential_id_bytes(&encoded).unwrap(), long);
        assert_eq!(credential_id_bytes("not-a-guid"), None);
    }

    #[test]
    fn milliseconds_format_as_rfc3339_and_back() {
        for millis in [0, 951_868_800_500, 1_793_527_200_250, 4_102_444_799_999] {
            assert_eq!(parse_rfc3339(&format_rfc3339(millis)), Some(millis));
        }
        assert_eq!(
            format_rfc3339(1_793_527_200_250),
            "2026-11-01T10:00:00.250Z"
        );
    }

    #[test]
    fn rfc3339_times_become_milliseconds() {
        assert_eq!(parse_rfc3339("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(
            parse_rfc3339("2000-03-01T00:00:00.5Z"),
            Some(951_868_800_500)
        );
        assert_eq!(
            parse_rfc3339("2026-11-01T10:00:00.000Z"),
            Some(1_793_527_200_000)
        );
        assert_eq!(parse_rfc3339("2026-13-01T10:00:00Z"), None);
        assert_eq!(parse_rfc3339("2026-11-01 10:00:00"), None);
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
