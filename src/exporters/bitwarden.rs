// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

use std::collections::{BTreeMap, BTreeSet};

use pasejo_match::formats::bitwarden_json::{bitwarden_credential_id, format_rfc3339};
use pasejo_protocol::encoding::unb64;
use pasejo_protocol::passkey::{ES256, Passkey};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::cli::constants::APPLICATION_NAME;
use crate::exporters::parser::{ParsedSecret, parse_secret};
use crate::models::password_store::{OneTimePasswordType, PasswordStore};

const LOGIN_ITEM_TYPE: u8 = 1;
const TEXT_FIELD_TYPE: u8 = 0;

/// The export as JSON. With `passkeys`, every ES256 passkey joins the
/// login of the same name, private key included, and a passkey without a
/// secret of its name becomes a login of its own.
#[allow(clippy::too_many_arguments)]
pub fn json(
    store: &PasswordStore,
    organization_id: Option<&String>,
    collection_id: Option<&String>,
    collection_name: Option<&String>,
    username_keys: &[String],
    uri_keys: &[String],
    pretty: bool,
    passkeys: bool,
) -> anyhow::Result<String> {
    let options = Options {
        username_keys,
        uri_keys,
        passkeys,
    };
    organization_id.map_or_else(
        || {
            let payload = build_individual(store, &options);
            serialize(&payload, pretty)
        },
        |organization_id| {
            let payload = build_organization(
                store,
                organization_id,
                collection_id,
                collection_name,
                &options,
            );
            serialize(&payload, pretty)
        },
    )
}

struct Options<'a> {
    username_keys: &'a [String],
    uri_keys: &'a [String],
    passkeys: bool,
}

/// Passkeys the export leaves out, by name: all of them unless asked for,
/// and those Bitwarden cannot hold, whose algorithm is not ES256.
/// `prf_secrets` names the passkeys the export carries without their PRF
/// secret, which Bitwarden's format has no field for.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct OmittedPasskeys {
    pub not_requested: Vec<String>,
    pub unsupported: Vec<String>,
    pub prf_secrets: Vec<String>,
}

pub fn omitted_passkeys(store: &PasswordStore, passkeys: bool) -> OmittedPasskeys {
    let mut omitted = OmittedPasskeys::default();
    for (name, passkey) in &store.passkeys {
        if !passkeys {
            omitted.not_requested.push(name.clone());
        } else if passkey.algorithm == ES256 {
            if passkey.prf.is_some() {
                omitted.prf_secrets.push(name.clone());
            }
        } else {
            omitted.unsupported.push(name.clone());
        }
    }
    omitted
}

/// The names the export writes a login for, in order: every secret, and
/// with `passkeys` every exportable passkey.
fn login_names<'a>(store: &'a PasswordStore, options: &Options<'_>) -> BTreeSet<&'a String> {
    store
        .secrets
        .keys()
        .chain(
            store
                .passkeys
                .iter()
                .filter(|(_, passkey)| options.passkeys && passkey.algorithm == ES256)
                .map(|(name, _)| name),
        )
        .collect()
}

fn item_for(store: &PasswordStore, name: &str, options: &Options<'_>) -> BitwardenItem {
    let passkey = store
        .passkeys
        .get(name)
        .filter(|passkey| options.passkeys && passkey.algorithm == ES256);
    let mut item = store.secrets.get(name).map_or_else(
        || BitwardenItem::from_passkey_only(name, passkey),
        |secret| BitwardenItem::from_secret(name, secret, options.username_keys, options.uri_keys),
    );
    item.login.totp = totp_url_for(store, name);
    item.login.fido2_credentials = passkey
        .map(BitwardenFido2Credential::from)
        .into_iter()
        .collect();
    item
}

/// One-time passwords the export leaves out, by name. Bitwarden stores
/// only TOTP, so every HOTP entry is omitted; a TOTP entry is attached to
/// the login of the same name and omitted when no such secret exists.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct OmittedOneTimePasswords {
    pub hotp: Vec<String>,
    pub orphaned: Vec<String>,
}

pub fn omitted_one_time_passwords(store: &PasswordStore) -> OmittedOneTimePasswords {
    let mut omitted = OmittedOneTimePasswords::default();
    for (name, otp) in &store.otp {
        if otp.otp_type == OneTimePasswordType::Hotp {
            omitted.hotp.push(name.clone());
        } else if !store.secrets.contains_key(name) {
            omitted.orphaned.push(name.clone());
        }
    }
    omitted
}

fn totp_url_for(store: &PasswordStore, name: &str) -> Option<String> {
    store
        .otp
        .get(name)
        .filter(|otp| otp.otp_type == OneTimePasswordType::Totp)
        .map(|otp| otp.otpauth_url(name))
}

fn build_organization(
    store: &PasswordStore,
    organization_id: &str,
    collection_id: Option<&String>,
    collection_name: Option<&String>,
    options: &Options<'_>,
) -> BitwardenOrganization {
    let collection = BitwardenCollection {
        id: collection_id
            .cloned()
            .unwrap_or_else(|| Uuid::now_v7().to_string()),
        organization_id: organization_id.to_owned(),
        name: collection_name
            .cloned()
            .unwrap_or_else(|| String::from(APPLICATION_NAME)),
        external_id: None,
    };
    let items = login_names(store, options)
        .into_iter()
        .map(|name| {
            let mut item = item_for(store, name, options);
            item.organization_id = Some(organization_id.to_owned());
            item.collection_ids = vec![collection.id.clone()];
            item
        })
        .collect();
    BitwardenOrganization {
        collections: vec![collection],
        items,
    }
}

fn build_individual(store: &PasswordStore, options: &Options<'_>) -> BitwardenIndividual {
    let mut folders: BTreeMap<String, BitwardenFolder> = BTreeMap::new();
    let items = login_names(store, options)
        .into_iter()
        .map(|name| {
            let mut item = item_for(store, name, options);
            item.folder_id = folder_id_for(name, &mut folders);
            item
        })
        .collect();
    BitwardenIndividual {
        folders: folders.into_values().collect(),
        items,
    }
}

fn folder_id_for(
    secret_name: &str,
    folders: &mut BTreeMap<String, BitwardenFolder>,
) -> Option<String> {
    let (folder_name, _) = secret_name.rsplit_once('/')?;
    let entry = folders
        .entry(folder_name.to_owned())
        .or_insert_with(|| BitwardenFolder {
            id: Uuid::now_v7().to_string(),
            name: folder_name.to_owned(),
        });
    Some(entry.id.clone())
}

fn serialize<T: Serialize>(value: &T, pretty: bool) -> anyhow::Result<String> {
    let output = if pretty {
        serde_json::to_string_pretty(value)?
    } else {
        serde_json::to_string(value)?
    };
    Ok(output)
}

impl BitwardenItem {
    fn from_secret(
        name: &str,
        secret: &str,
        username_keys: &[String],
        uri_keys: &[String],
    ) -> Self {
        let parsed = parse_secret(secret, username_keys, uri_keys);
        let (username, uris, fields) = extract_fields(&parsed, username_keys, uri_keys);
        Self {
            id: Uuid::now_v7().to_string(),
            folder_id: None,
            organization_id: None,
            collection_ids: vec![],
            name: name.to_owned(),
            notes: parsed.notes.join("\n"),
            fields,
            login: BitwardenLogin {
                username,
                password: parsed.password.unwrap_or_default(),
                uris,
                totp: None,
                fido2_credentials: vec![],
            },
            item_type: LOGIN_ITEM_TYPE,
        }
    }

    /// A login holding a passkey and no password, named for the passkey's
    /// user at its relying party.
    fn from_passkey_only(name: &str, passkey: Option<&Passkey>) -> Self {
        Self {
            id: Uuid::now_v7().to_string(),
            folder_id: None,
            organization_id: None,
            collection_ids: vec![],
            name: name.to_owned(),
            notes: String::new(),
            fields: vec![],
            login: BitwardenLogin {
                username: passkey.map_or_default(|passkey| passkey.user_name.clone()),
                password: String::new(),
                uris: passkey
                    .map(|passkey| BitwardenUri {
                        uri_match: None,
                        uri: format!("https://{}", passkey.rp_id),
                    })
                    .into_iter()
                    .collect(),
                totp: None,
                fido2_credentials: vec![],
            },
            item_type: LOGIN_ITEM_TYPE,
        }
    }
}

impl From<&Passkey> for BitwardenFido2Credential {
    fn from(passkey: &Passkey) -> Self {
        let credential_id = unb64(&passkey.credential_id).map_or_else(
            |_| format!("b64.{}", passkey.credential_id),
            |bytes| bitwarden_credential_id(&bytes),
        );
        Self {
            credential_id,
            key_type: String::from("public-key"),
            key_algorithm: String::from("ECDSA"),
            key_curve: String::from("P-256"),
            key_value: passkey.key.clone(),
            rp_id: passkey.rp_id.clone(),
            user_handle: passkey.user_handle.clone(),
            user_name: passkey.user_name.clone(),
            counter: String::from("0"),
            rp_name: passkey.rp_id.clone(),
            user_display_name: passkey.user_display_name.clone(),
            discoverable: String::from("true"),
            creation_date: format_rfc3339(passkey.created),
        }
    }
}

fn extract_fields(
    parsed: &ParsedSecret,
    username_keys: &[String],
    uri_keys: &[String],
) -> (String, Vec<BitwardenUri>, Vec<BitwardenField>) {
    let mut username: Option<(&String, &String)> = None;
    // A Bitwarden login holds a list of URIs, so every URL line of the
    // secret becomes one, in the order of the secret.
    let uris: Vec<BitwardenUri> = parsed
        .uris
        .iter()
        .filter(|(key, _)| !username_keys.contains(key))
        .map(|(_, value)| BitwardenUri {
            uri_match: None,
            uri: value.clone(),
        })
        .collect();
    let mut fields: Vec<BitwardenField> = vec![];
    for (key, value) in &parsed.fields {
        if username_keys.contains(key) {
            if let Some((displaced_key, displaced_value)) = username.replace((key, value)) {
                fields.push(BitwardenField {
                    name: displaced_key.clone(),
                    value: displaced_value.clone(),
                    field_type: TEXT_FIELD_TYPE,
                });
            }
        } else if !uri_keys.contains(key) {
            fields.push(BitwardenField {
                name: key.clone(),
                value: value.clone(),
                field_type: TEXT_FIELD_TYPE,
            });
        }
    }

    let username = username.map_or_default(|(_, value)| value.clone());
    (username, uris, fields)
}

#[derive(Debug, Serialize, Deserialize, Default, Clone)]
pub struct BitwardenIndividual {
    pub folders: Vec<BitwardenFolder>,
    pub items: Vec<BitwardenItem>,
}

#[derive(Debug, Serialize, Deserialize, Default, Clone)]
pub struct BitwardenOrganization {
    pub collections: Vec<BitwardenCollection>,
    pub items: Vec<BitwardenItem>,
}

#[derive(Debug, Serialize, Deserialize, Default, Clone)]
pub struct BitwardenFolder {
    pub id: String,
    pub name: String,
}

#[derive(Debug, Serialize, Deserialize, Default, Clone)]
#[serde(rename_all = "camelCase")]
pub struct BitwardenCollection {
    pub id: String,
    pub name: String,
    pub organization_id: String,
    pub external_id: Option<String>,
}

#[derive(Debug, Serialize, Deserialize, Default, Clone)]
#[serde(rename_all = "camelCase")]
pub struct BitwardenItem {
    pub id: String,
    pub folder_id: Option<String>,
    pub organization_id: Option<String>,
    pub collection_ids: Vec<String>,
    pub name: String,
    pub notes: String,
    pub fields: Vec<BitwardenField>,
    pub login: BitwardenLogin,
    #[serde(rename = "type")]
    pub item_type: u8,
}

#[derive(Debug, Serialize, Deserialize, Default, Clone)]
pub struct BitwardenField {
    pub name: String,
    pub value: String,
    #[serde(rename = "type")]
    pub field_type: u8,
}

#[derive(Debug, Serialize, Deserialize, Default, Clone)]
pub struct BitwardenLogin {
    pub username: String,
    pub password: String,
    pub uris: Vec<BitwardenUri>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub totp: Option<String>,
    #[serde(
        rename = "fido2Credentials",
        default,
        skip_serializing_if = "Vec::is_empty"
    )]
    pub fido2_credentials: Vec<BitwardenFido2Credential>,
}

/// A passkey as Bitwarden exports it, every value a string.
#[derive(Debug, Serialize, Deserialize, Default, Clone, Zeroize, ZeroizeOnDrop)]
#[serde(rename_all = "camelCase")]
pub struct BitwardenFido2Credential {
    pub credential_id: String,
    pub key_type: String,
    pub key_algorithm: String,
    pub key_curve: String,
    pub key_value: String,
    pub rp_id: String,
    pub user_handle: String,
    pub user_name: String,
    pub counter: String,
    pub rp_name: String,
    pub user_display_name: String,
    pub discoverable: String,
    pub creation_date: String,
}

#[derive(Debug, Serialize, Deserialize, Default, Clone)]
pub struct BitwardenUri {
    #[serde(rename = "match")]
    pub uri_match: Option<String>,
    pub uri: String,
}

#[cfg(test)]
mod tests {
    use serde_json::Value;

    use super::*;
    use crate::models::password_store::{
        OneTimePassword, OneTimePasswordAlgorithm, OneTimePasswordType,
    };

    fn totp(secret: &str) -> OneTimePassword {
        OneTimePassword {
            secret: secret.to_owned(),
            otp_type: OneTimePasswordType::Totp,
            algorithm: OneTimePasswordAlgorithm::Sha256,
            digits: 8,
            period: 60,
            counter: 0,
            skew: 1,
        }
    }

    fn store_with(secrets: &[(&str, &str)]) -> PasswordStore {
        let mut store = PasswordStore::default();
        for (name, value) in secrets {
            store
                .secrets
                .insert((*name).to_string(), (*value).to_string());
        }
        store
    }

    #[test]
    fn individual_export_is_valid_json() {
        let store = store_with(&[("login", "hunter2\nuser: alice")]);

        let output = json(&store, None, None, None, &[], &[], false, false).unwrap();

        let parsed: Value = serde_json::from_str(&output).unwrap();
        assert!(parsed.get("items").is_some());
        assert!(parsed.get("folders").is_some());
        assert!(parsed.get("collections").is_none());
    }

    #[test]
    fn organization_export_emits_collection() {
        let store = store_with(&[("login", "hunter2")]);
        let org_id = String::from("org-123");
        let collection_id = String::from("coll-456");
        let collection_name = String::from("MyTeam");

        let output = json(
            &store,
            Some(&org_id),
            Some(&collection_id),
            Some(&collection_name),
            &[],
            &[],
            false,
            false,
        )
        .unwrap();

        let parsed: Value = serde_json::from_str(&output).unwrap();
        let collections = parsed.get("collections").unwrap().as_array().unwrap();
        assert_eq!(collections.len(), 1);
        assert_eq!(collections[0]["id"], "coll-456");
        assert_eq!(collections[0]["organizationId"], "org-123");
        assert_eq!(collections[0]["name"], "MyTeam");
    }

    #[test]
    fn nested_secret_path_creates_folder_in_individual_export() {
        let store = store_with(&[("work/email", "hunter2")]);

        let output = json(&store, None, None, None, &[], &[], false, false).unwrap();

        let parsed: Value = serde_json::from_str(&output).unwrap();
        let folders = parsed.get("folders").unwrap().as_array().unwrap();
        assert_eq!(folders.len(), 1);
        assert_eq!(folders[0]["name"], "work");
        let items = parsed.get("items").unwrap().as_array().unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0]["name"], "work/email");
    }

    #[test]
    fn multiple_secrets_in_same_folder_produce_one_folder() {
        let store = store_with(&[
            ("work/email", "hunter2"),
            ("work/calendar", "hunter3"),
            ("work/ssh", "hunter4"),
        ]);

        let output = json(&store, None, None, None, &[], &[], false, false).unwrap();

        let parsed: Value = serde_json::from_str(&output).unwrap();
        let folders = parsed.get("folders").unwrap().as_array().unwrap();
        assert_eq!(folders.len(), 1);
        assert_eq!(folders[0]["name"], "work");
    }

    #[test]
    fn multiple_secrets_in_same_folder_share_folder_id() {
        let store = store_with(&[("work/email", "hunter2"), ("work/calendar", "hunter3")]);

        let output = json(&store, None, None, None, &[], &[], false, false).unwrap();

        let parsed: Value = serde_json::from_str(&output).unwrap();
        let folder_id = parsed["folders"][0]["id"].clone();
        let items = parsed.get("items").unwrap().as_array().unwrap();
        assert_eq!(items.len(), 2);
        assert_eq!(items[0]["folderId"], folder_id);
        assert_eq!(items[1]["folderId"], folder_id);
    }

    #[test]
    fn secrets_in_different_folders_produce_distinct_folders() {
        let store = store_with(&[
            ("work/email", "hunter2"),
            ("personal/email", "hunter3"),
            ("work/calendar", "hunter4"),
            ("personal/banking", "hunter5"),
        ]);

        let output = json(&store, None, None, None, &[], &[], false, false).unwrap();

        let parsed: Value = serde_json::from_str(&output).unwrap();
        let folders = parsed.get("folders").unwrap().as_array().unwrap();
        assert_eq!(folders.len(), 2);
        let folder_names: Vec<&str> = folders
            .iter()
            .map(|f| f["name"].as_str().unwrap())
            .collect();
        assert!(folder_names.contains(&"work"));
        assert!(folder_names.contains(&"personal"));
        let work_id = folders.iter().find(|f| f["name"] == "work").unwrap()["id"].clone();
        let personal_id = folders.iter().find(|f| f["name"] == "personal").unwrap()["id"].clone();
        assert_ne!(work_id, personal_id);
    }

    #[test]
    fn nested_path_uses_immediate_parent_as_folder() {
        let store = store_with(&[("work/dev/api-key", "hunter2"), ("work/dev/db", "hunter3")]);

        let output = json(&store, None, None, None, &[], &[], false, false).unwrap();

        let parsed: Value = serde_json::from_str(&output).unwrap();
        let folders = parsed.get("folders").unwrap().as_array().unwrap();
        assert_eq!(folders.len(), 1);
        assert_eq!(folders[0]["name"], "work/dev");
    }

    #[test]
    fn mix_of_flat_and_nested_secrets() {
        let store = store_with(&[
            ("root-secret", "hunter1"),
            ("work/email", "hunter2"),
            ("work/calendar", "hunter3"),
            ("another-root", "hunter4"),
        ]);

        let output = json(&store, None, None, None, &[], &[], false, false).unwrap();

        let parsed: Value = serde_json::from_str(&output).unwrap();
        let folders = parsed.get("folders").unwrap().as_array().unwrap();
        assert_eq!(folders.len(), 1);
        assert_eq!(folders[0]["name"], "work");

        let items = parsed.get("items").unwrap().as_array().unwrap();
        let work_folder_id = folders[0]["id"].clone();
        let mut flat_count = 0;
        let mut nested_count = 0;
        for item in items {
            if item["folderId"].is_null() {
                flat_count += 1;
            } else {
                assert_eq!(item["folderId"], work_folder_id);
                nested_count += 1;
            }
        }
        assert_eq!(flat_count, 2);
        assert_eq!(nested_count, 2);
    }

    #[test]
    fn flat_secret_has_no_folder_id() {
        let store = store_with(&[("simple", "hunter2")]);

        let output = json(&store, None, None, None, &[], &[], false, false).unwrap();

        let parsed: Value = serde_json::from_str(&output).unwrap();
        let items = parsed.get("items").unwrap().as_array().unwrap();
        assert_eq!(items[0]["folderId"], Value::Null);
    }

    #[test]
    fn username_keys_promote_field_to_login_username() {
        let store = store_with(&[("login", "hunter2\nuser: alice")]);
        let username_keys = vec![String::from("user")];

        let output = json(&store, None, None, None, &username_keys, &[], false, false).unwrap();

        let parsed: Value = serde_json::from_str(&output).unwrap();
        let item = &parsed["items"][0];
        assert_eq!(item["login"]["username"], "alice");
        // The user field must not also be in the generic fields list.
        let fields = item["fields"].as_array().unwrap();
        assert!(fields.iter().all(|f| f["name"] != "user"));
    }

    #[test]
    fn aligned_username_and_uri_values_are_trimmed_but_password_and_fields_are_not() {
        let store = store_with(&[(
            "login",
            " hunter2 \nuser:    alice\t\nurl:   https://example.com  \nnote:   padded  ",
        )]);
        let username_keys = vec![String::from("user")];
        let uri_keys = vec![String::from("url")];

        let payload = build_individual(&store, &options(&username_keys, &uri_keys));

        let item = &payload.items[0];
        assert_eq!(item.login.username, "alice");
        assert_eq!(item.login.uris[0].uri, "https://example.com");
        assert_eq!(item.login.password, " hunter2 ");
        assert_eq!(item.fields[0].name, "note");
        assert_eq!(item.fields[0].value, "  padded  ");
    }

    #[test]
    fn same_named_totp_entry_becomes_login_totp_uri() {
        let mut store = store_with(&[("work/github", "hunter2"), ("plain", "hunter3")]);
        store.otp.insert(
            String::from("work/github"),
            totp("JEQDYMZAN5YGK3RAONXXK4TDMU"),
        );

        let output = json(&store, None, None, None, &[], &[], false, false).unwrap();

        let parsed: Value = serde_json::from_str(&output).unwrap();
        let items = parsed["items"].as_array().unwrap();
        let github = items.iter().find(|i| i["name"] == "work/github").unwrap();
        assert_eq!(
            github["login"]["totp"],
            "otpauth://totp/work%2Fgithub?secret=JEQDYMZAN5YGK3RAONXXK4TDMU&algorithm=SHA256&digits=8&period=60"
        );
        let plain = items.iter().find(|i| i["name"] == "plain").unwrap();
        assert!(plain["login"].get("totp").is_none());
    }

    #[test]
    fn organization_export_attaches_same_named_totp() {
        let mut store = store_with(&[("github", "hunter2")]);
        store
            .otp
            .insert(String::from("github"), totp("JEQDYMZAN5YGK3RAONXXK4TDMU"));

        let payload = build_organization(&store, "org-123", None, None, &options(&[], &[]));

        assert!(
            payload.items[0]
                .login
                .totp
                .as_deref()
                .is_some_and(|url| url.starts_with("otpauth://totp/github?"))
        );
    }

    #[test]
    fn hotp_entries_are_not_attached_and_reported_as_omitted() {
        let mut store = store_with(&[("bank", "hunter2"), ("github", "hunter3")]);
        let mut hotp = totp("JEQDYMZAN5YGK3RAONXXK4TDMU");
        hotp.otp_type = OneTimePasswordType::Hotp;
        store.otp.insert(String::from("bank"), hotp);
        store
            .otp
            .insert(String::from("github"), totp("JEQDYMZAN5YGK3RAONXXK4TDMU"));
        store
            .otp
            .insert(String::from("orphan"), totp("JEQDYMZAN5YGK3RAONXXK4TDMU"));

        let payload = build_individual(&store, &options(&[], &[]));
        let omitted = omitted_one_time_passwords(&store);

        let bank = payload.items.iter().find(|i| i.name == "bank").unwrap();
        assert!(bank.login.totp.is_none());
        assert_eq!(payload.items.len(), 2);
        assert_eq!(
            omitted,
            OmittedOneTimePasswords {
                hotp: vec![String::from("bank")],
                orphaned: vec![String::from("orphan")],
            }
        );
    }

    #[test]
    fn store_without_otp_entries_omits_nothing() {
        let store = store_with(&[("github", "hunter2")]);

        assert_eq!(
            omitted_one_time_passwords(&store),
            OmittedOneTimePasswords::default()
        );
    }

    #[test]
    fn uri_keys_promote_field_to_login_uri() {
        let store = store_with(&[("login", "hunter2\nurl: https://example.com")]);
        let uri_keys = vec![String::from("url")];

        let output = json(&store, None, None, None, &[], &uri_keys, false, false).unwrap();

        let parsed: Value = serde_json::from_str(&output).unwrap();
        let uris = parsed["items"][0]["login"]["uris"].as_array().unwrap();
        assert_eq!(uris.len(), 1);
        assert_eq!(uris[0]["uri"], "https://example.com");
    }

    #[test]
    fn other_fields_become_generic_fields() {
        let store = store_with(&[("login", "hunter2\nnote: something\nother: value")]);

        let output = json(&store, None, None, None, &[], &[], false, false).unwrap();

        let parsed: Value = serde_json::from_str(&output).unwrap();
        let fields = parsed["items"][0]["fields"].as_array().unwrap();
        assert_eq!(fields.len(), 2);
        // Fields come from a BTreeMap so they are sorted by key.
        assert_eq!(fields[0]["name"], "note");
        assert_eq!(fields[0]["value"], "something");
        assert_eq!(fields[1]["name"], "other");
        assert_eq!(fields[1]["value"], "value");
    }

    #[test]
    fn browser_policy_fields_are_exported_as_custom_fields_unchanged() {
        let store = store_with(&[(
            "login",
            "hunter2\npasejo-confirm: always\npasejo-fill: exact-host",
        )]);

        let output = json(&store, None, None, None, &[], &[], false, false).unwrap();

        let parsed: Value = serde_json::from_str(&output).unwrap();
        let fields = parsed["items"][0]["fields"].as_array().unwrap();
        assert_eq!(fields.len(), 2);
        assert_eq!(fields[0]["name"], "pasejo-confirm");
        assert_eq!(fields[0]["value"], "always");
        assert_eq!(fields[1]["name"], "pasejo-fill");
        assert_eq!(fields[1]["value"], "exact-host");
    }

    #[test]
    fn notes_are_joined_with_newlines() {
        let store = store_with(&[("login", "hunter2\nfirst note\nsecond note")]);

        let output = json(&store, None, None, None, &[], &[], false, false).unwrap();

        let parsed: Value = serde_json::from_str(&output).unwrap();
        assert_eq!(parsed["items"][0]["notes"], "first note\nsecond note");
    }

    #[test]
    fn pretty_flag_produces_indented_output() {
        let store = store_with(&[("a", "b")]);

        let compact = json(&store, None, None, None, &[], &[], false, false).unwrap();
        let pretty = json(&store, None, None, None, &[], &[], true, false).unwrap();

        assert!(!compact.contains('\n'));
        assert!(pretty.contains('\n'));
    }

    #[test]
    fn empty_store_produces_empty_items() {
        let store = PasswordStore::default();

        let output = json(&store, None, None, None, &[], &[], false, false).unwrap();

        let parsed: Value = serde_json::from_str(&output).unwrap();
        assert_eq!(parsed["items"].as_array().unwrap().len(), 0);
        assert_eq!(parsed["folders"].as_array().unwrap().len(), 0);
    }

    #[test]
    fn organization_export_uses_default_collection_name_when_not_specified() {
        let store = PasswordStore::default();
        let org_id = String::from("org-123");

        let output = json(&store, Some(&org_id), None, None, &[], &[], false, false).unwrap();

        let parsed: Value = serde_json::from_str(&output).unwrap();
        let collections = parsed["collections"].as_array().unwrap();
        assert_eq!(collections[0]["name"], env!("CARGO_PKG_NAME"));
    }

    #[test]
    fn organization_export_auto_generates_collection_id_when_not_specified() {
        let store = PasswordStore::default();
        let org_id = String::from("org-123");

        let payload = build_organization(&store, &org_id, None, None, &options(&[], &[]));

        // A v7 UUID is 36 chars in canonical form.
        assert_eq!(payload.collections[0].id.len(), 36);
        Uuid::parse_str(&payload.collections[0].id).unwrap();
    }

    #[test]
    fn organization_export_items_have_no_folder_id_even_with_nested_names() {
        let store = store_with(&[("work/email", "hunter2"), ("flat", "hunter3")]);
        let org_id = String::from("org-123");

        let payload = build_organization(&store, &org_id, None, None, &options(&[], &[]));

        for item in &payload.items {
            assert!(item.folder_id.is_none());
            assert_eq!(item.organization_id.as_deref(), Some("org-123"));
            assert_eq!(item.collection_ids, vec![payload.collections[0].id.clone()]);
        }
        // Nested names are preserved (no folder splitting in org mode).
        let names: Vec<&str> = payload.items.iter().map(|i| i.name.as_str()).collect();
        assert!(names.contains(&"work/email"));
        assert!(names.contains(&"flat"));
    }

    #[test]
    fn pretty_false_produces_compact_output() {
        let store = store_with(&[("a", "b")]);

        let output = json(&store, None, None, None, &[], &[], false, false).unwrap();

        assert!(!output.contains('\n'));
    }

    #[test]
    fn empty_secret_yields_empty_password_and_no_fields() {
        let store = store_with(&[("login", "")]);

        let payload = build_individual(&store, &options(&[], &[]));

        assert_eq!(payload.items.len(), 1);
        let item = &payload.items[0];
        assert_eq!(item.login.password, "");
        assert!(item.login.username.is_empty());
        assert!(item.login.uris.is_empty());
        assert!(item.fields.is_empty());
        assert_eq!(item.notes, "");
    }

    #[test]
    fn key_matching_both_username_and_uri_lists_becomes_username() {
        // The else-if order means a key in both lists is treated as username.
        let store = store_with(&[("login", "hunter2\nuser: alice")]);
        let username_keys = vec![String::from("user")];
        let uri_keys = vec![String::from("user")];

        let payload = build_individual(&store, &options(&username_keys, &uri_keys));

        let item = &payload.items[0];
        assert_eq!(item.login.username, "alice");
        assert!(item.login.uris.is_empty());
    }

    #[test]
    fn multiple_uri_keys_produce_multiple_uris() {
        let store = store_with(&[(
            "login",
            "hunter2\nurl: https://example.com\nbackup: https://backup.example.com",
        )]);
        let uri_keys = vec![String::from("url"), String::from("backup")];

        let payload = build_individual(&store, &options(&[], &uri_keys));

        let uris = &payload.items[0].login.uris;
        assert_eq!(uris.len(), 2);
        let uri_values: Vec<&str> = uris.iter().map(|u| u.uri.as_str()).collect();
        assert!(uri_values.contains(&"https://example.com"));
        assert!(uri_values.contains(&"https://backup.example.com"));
    }

    #[test]
    fn every_line_of_a_repeated_uri_key_becomes_a_uri_in_order() {
        let store = store_with(&[(
            "login",
            "hunter2\nurl: https://example.com\nurl: androidapp://com.example.mail",
        )]);
        let uri_keys = vec![String::from("url")];

        let payload = build_individual(&store, &options(&[], &uri_keys));

        let uri_values: Vec<&str> = payload.items[0]
            .login
            .uris
            .iter()
            .map(|u| u.uri.as_str())
            .collect();
        assert_eq!(
            uri_values,
            ["https://example.com", "androidapp://com.example.mail"]
        );
        assert!(payload.items[0].fields.is_empty());
    }

    #[test]
    fn item_uses_login_type_constant() {
        let store = store_with(&[("a", "b")]);

        let payload = build_individual(&store, &options(&[], &[]));

        assert_eq!(payload.items[0].item_type, LOGIN_ITEM_TYPE);
    }

    #[test]
    fn generic_field_uses_text_field_type_constant() {
        let store = store_with(&[("login", "hunter2\nnote: something")]);

        let payload = build_individual(&store, &options(&[], &[]));

        assert_eq!(payload.items[0].fields[0].field_type, TEXT_FIELD_TYPE);
    }

    #[test]
    fn item_ids_are_unique_across_export() {
        let store = store_with(&[("a", "h1"), ("b", "h2"), ("work/c", "h3"), ("work/d", "h4")]);

        let payload = build_individual(&store, &options(&[], &[]));

        let ids: std::collections::HashSet<&str> =
            payload.items.iter().map(|i| i.id.as_str()).collect();
        assert_eq!(ids.len(), payload.items.len());
    }

    #[test]
    fn folder_id_for_returns_none_for_flat_name() {
        let mut folders = BTreeMap::new();
        let result = folder_id_for("flat-secret", &mut folders);
        assert!(result.is_none());
        assert!(folders.is_empty());
    }

    #[test]
    fn folder_id_for_inserts_on_first_call() {
        let mut folders = BTreeMap::new();
        let id = folder_id_for("work/email", &mut folders).unwrap();
        assert_eq!(folders.len(), 1);
        assert_eq!(folders["work"].id, id);
        assert_eq!(folders["work"].name, "work");
    }

    #[test]
    fn folder_id_for_reuses_id_on_second_call_for_same_folder() {
        let mut folders = BTreeMap::new();
        let first = folder_id_for("work/email", &mut folders).unwrap();
        let second = folder_id_for("work/calendar", &mut folders).unwrap();
        assert_eq!(first, second);
        assert_eq!(folders.len(), 1);
    }

    #[test]
    fn folder_id_for_creates_distinct_ids_for_distinct_folders() {
        let mut folders = BTreeMap::new();
        let work = folder_id_for("work/email", &mut folders).unwrap();
        let personal = folder_id_for("personal/email", &mut folders).unwrap();
        assert_ne!(work, personal);
        assert_eq!(folders.len(), 2);
    }

    #[test]
    fn folder_id_for_uses_full_parent_path_as_folder_name() {
        let mut folders = BTreeMap::new();
        folder_id_for("work/dev/api-key", &mut folders);
        assert_eq!(folders.len(), 1);
        assert!(folders.contains_key("work/dev"));
    }

    #[test]
    fn from_secret_sets_defaults_for_org_specific_fields() {
        let item = BitwardenItem::from_secret("name", "password", &[], &[]);

        assert!(item.folder_id.is_none());
        assert!(item.organization_id.is_none());
        assert!(item.collection_ids.is_empty());
        assert_eq!(item.name, "name");
        assert_eq!(item.login.password, "password");
        assert_eq!(item.item_type, LOGIN_ITEM_TYPE);
    }

    #[test]
    fn individual_export_links_items_to_folders_with_bitwarden_keys() {
        let store = store_with(&[("work/email", "hunter2")]);

        let output = json(&store, None, None, None, &[], &[], false, false).unwrap();

        let parsed: Value = serde_json::from_str(&output).unwrap();
        let item = &parsed["items"][0];
        assert_eq!(item["folderId"], parsed["folders"][0]["id"]);
        assert!(item.get("folder_id").is_none());
    }

    #[test]
    fn organization_export_links_items_to_collections_with_bitwarden_keys() {
        let store = store_with(&[("login", "hunter2")]);
        let org_id = String::from("org-123");

        let output = json(&store, Some(&org_id), None, None, &[], &[], false, false).unwrap();

        let parsed: Value = serde_json::from_str(&output).unwrap();
        let collection = &parsed["collections"][0];
        let item = &parsed["items"][0];
        assert_eq!(collection["organizationId"], "org-123");
        assert!(collection.get("externalId").is_some());
        assert_eq!(item["organizationId"], "org-123");
        assert_eq!(item["collectionIds"][0], collection["id"]);
    }

    #[test]
    fn second_username_key_is_kept_as_a_field() {
        let store = store_with(&[("login", "pw\nlogin: alice\nemail: alice@example.com")]);
        let username_keys = vec![String::from("login"), String::from("email")];

        let payload = build_individual(&store, &options(&username_keys, &[]));

        let item = &payload.items[0];
        assert_eq!(item.login.username, "alice");
        assert_eq!(item.fields.len(), 1);
        assert_eq!(item.fields[0].name, "email");
        assert_eq!(item.fields[0].value, "alice@example.com");
    }

    #[test]
    fn serialize_pretty_inserts_indentation() {
        let folder = BitwardenFolder {
            id: String::from("id"),
            name: String::from("n"),
        };
        let compact = serialize(&folder, false).unwrap();
        let pretty = serialize(&folder, true).unwrap();
        assert!(!compact.contains('\n'));
        assert!(pretty.contains('\n'));
        assert!(pretty.contains("  "));
    }

    fn options<'a>(username_keys: &'a [String], uri_keys: &'a [String]) -> Options<'a> {
        Options {
            username_keys,
            uri_keys,
            passkeys: false,
        }
    }

    /// A P-256 PKCS#8 key made for these tests only.
    const KEY: &str = "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgRllVrZ50oWVex6JD86t6fJ7Y0_kr0zzUyCUDVzfNr-KhRANCAAQLKc0fZi9LfN5Mt_29jAfMj1TBgV--JVptZRe_F47t2V3eKvaav5hkJEDKvrCRWt5Y8Q9NmFz5gXLhJX9rIg-7";

    fn passkey(rp_id: &str, algorithm: i64) -> Passkey {
        let mut passkey = Passkey::default();
        passkey.rp_id = rp_id.to_owned();
        passkey.credential_id = pasejo_protocol::encoding::b64(&[7; 16]);
        passkey.user_handle = String::from("dXNlcg");
        passkey.user_name = String::from("alice");
        passkey.algorithm = algorithm;
        passkey.key = String::from(KEY);
        passkey.created = 1_793_527_200_250;
        passkey
    }

    fn store_with_passkeys() -> PasswordStore {
        let mut store = store_with(&[("mail", "hunter2")]);
        store
            .passkeys
            .insert(String::from("mail"), passkey("mail.example", ES256));
        store
            .passkeys
            .insert(String::from("bank"), passkey("bank.example", ES256));
        store.passkeys.insert(
            String::from("edward"),
            passkey("ed.example", pasejo_protocol::passkey::EDDSA),
        );
        store
    }

    #[test]
    fn passkeys_stay_out_of_an_export_that_does_not_ask_for_them() {
        let store = store_with_passkeys();
        let output = json(&store, None, None, None, &[], &[], false, false).unwrap();
        assert!(!output.contains(KEY));
        assert!(!output.contains("fido2Credentials"));
        assert_eq!(
            omitted_passkeys(&store, false).not_requested,
            ["bank", "edward", "mail"]
        );
    }

    #[test]
    fn asked_for_passkeys_join_their_login_or_become_one() {
        let store = store_with_passkeys();
        let output = json(&store, None, None, None, &[], &[], false, true).unwrap();
        let parsed: Value = serde_json::from_str(&output).unwrap();
        let items = parsed["items"].as_array().unwrap();
        let names: Vec<&str> = items
            .iter()
            .map(|item| item["name"].as_str().unwrap())
            .collect();
        assert_eq!(names, ["bank", "mail"]);
        let bank = &items[0]["login"];
        assert_eq!(bank["password"], "");
        assert_eq!(bank["username"], "alice");
        assert_eq!(bank["uris"][0]["uri"], "https://bank.example");
        let mail = &items[1]["login"];
        assert_eq!(mail["password"], "hunter2");
        let credential = &mail["fido2Credentials"][0];
        assert_eq!(
            credential["credentialId"],
            "07070707-0707-0707-0707-070707070707"
        );
        assert_eq!(credential["keyValue"], KEY);
        assert_eq!(credential["counter"], "0");
        assert_eq!(credential["creationDate"], "2026-11-01T10:00:00.250Z");
        let omitted = omitted_passkeys(&store, true);
        assert_eq!(omitted.unsupported, ["edward"]);
        assert!(omitted.prf_secrets.is_empty());
    }

    #[test]
    fn an_exported_passkey_leaves_its_prf_secret_behind_and_is_named() {
        let mut store = store_with_passkeys();
        let mail = passkey("mail.example", ES256).with_new_prf();
        let secret = mail.prf.as_ref().unwrap().with_uv.clone();
        store.passkeys.insert(String::from("mail"), mail);
        assert_eq!(omitted_passkeys(&store, true).prf_secrets, ["mail"]);
        assert!(omitted_passkeys(&store, false).prf_secrets.is_empty());
        let output = json(&store, None, None, None, &[], &[], false, true).unwrap();
        assert!(output.contains(KEY));
        assert!(!output.contains(&secret));
    }

    #[test]
    fn exported_passkeys_import_back_unchanged() {
        let store = store_with_passkeys();
        let output = json(&store, None, None, None, &[], &[], false, true).unwrap();
        let export = pasejo_match::formats::bitwarden_json::read(output.as_bytes()).unwrap();
        for entry in &export.entries {
            assert_eq!(entry.passkey.as_ref(), store.passkeys.get(&entry.name));
        }
        assert_eq!(export.entries.len(), 2);
    }
}
