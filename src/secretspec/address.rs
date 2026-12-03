// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! How a secretspec provider URI and secretspec's addresses name pasejo
//! secrets. Everything here is pure, so the mapping is tested without a
//! store or a protocol session.

// The template's placeholders, such as `{key}`, look like format arguments
// to clippy.
#![allow(clippy::literal_string_with_formatting_args)]

use secretspec_ipc::protocol::provider::{Address, Coordinates};

use crate::models::environment::SecretReference;
use crate::secrets::selection::Selection;

/// Where a convention address `{project, profile, key}` lives unless the
/// URI's `template` says otherwise. secretspec's `pass` and `gopass`
/// providers use the same layout.
pub const DEFAULT_TEMPLATE: &str = "secretspec/{project}/{profile}/{key}";

/// The prefix of a `field` coordinate that selects a line instead of a
/// field: `line:2` is the second line, `line:-1` the last one.
const LINE_PREFIX: &str = "line:";

/// What a provider URI configures for its session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settings {
    /// The store convention addresses use, and native addresses without a
    /// `vault`. `None` selects pasejo's default store.
    pub store: Option<String>,
    /// The secret path of a convention address, with `{project}`,
    /// `{profile}` and `{key}` replaced.
    pub template: String,
    /// Skip the stores' pull hooks.
    pub offline: bool,
}

/// Why a provider URI or an address was refused. secretspec only learns
/// that the parameters were invalid, so the variants exist for the tests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Invalid {
    /// The URI does not start with `<scheme>://`.
    Scheme,
    /// The store part holds a `/`, or a `%` that starts no valid escape.
    Store,
    /// A query option this provider does not know, or one given twice.
    Option(String),
    /// `offline` is neither `true` nor `false`.
    Offline,
    /// The template lacks `{key}`, so every key would name one secret.
    Template,
    /// A `field` coordinate starting with `line:` names no line.
    Line,
}

/// Parses `<scheme>://[STORE][?template=…&offline=true|false]`. The store
/// and the option values are percent-decoded, so `pasejo://my%20store`
/// names the store `my store`.
pub fn parse_uri(scheme: &str, uri: &str) -> Result<Settings, Invalid> {
    let rest = uri
        .strip_prefix(scheme)
        .and_then(|rest| rest.strip_prefix("://"))
        .ok_or(Invalid::Scheme)?;
    let (store, query) = rest.split_once('?').unwrap_or((rest, ""));
    if store.contains('/') || store.contains('#') {
        return Err(Invalid::Store);
    }
    let store = decode(store).ok_or(Invalid::Store)?;
    let mut settings = Settings {
        store: (!store.is_empty()).then_some(store),
        template: DEFAULT_TEMPLATE.to_owned(),
        offline: false,
    };
    let mut seen = Vec::new();
    for pair in query.split('&').filter(|pair| !pair.is_empty()) {
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        let key = decode(key).ok_or_else(|| Invalid::Option(key.to_owned()))?;
        let value = decode(value).ok_or_else(|| Invalid::Option(key.clone()))?;
        if seen.contains(&key) {
            return Err(Invalid::Option(key));
        }
        match key.as_str() {
            "template" => settings.template = value,
            "offline" => {
                settings.offline = match value.as_str() {
                    "true" => true,
                    "false" => false,
                    _ => return Err(Invalid::Offline),
                }
            }
            _ => return Err(Invalid::Option(key)),
        }
        seen.push(key);
    }
    if !settings.template.contains("{key}") {
        return Err(Invalid::Template);
    }
    Ok(settings)
}

/// The native coordinates every operation on `address` uses. A convention
/// address becomes the template's path in the URI's store; a native
/// address keeps its coordinates once its `field` is known to be valid.
pub fn coordinates(settings: &Settings, address: &Address) -> Result<Coordinates, Invalid> {
    match address {
        Address::Convention {
            project,
            profile,
            key,
        } => Ok(Coordinates {
            item: settings
                .template
                .replace("{project}", project)
                .replace("{profile}", profile)
                .replace("{key}", key),
            field: None,
            vault: None,
            section: None,
            version: None,
        }),
        Address::Native { coordinates } => {
            selection(coordinates.field.as_deref())?;
            Ok(coordinates.clone())
        }
    }
}

/// The pasejo secret behind `coordinates`: `item` is the secret's path,
/// `vault` the store (else the URI's), and `field` what to read of it.
pub fn reference(
    settings: &Settings,
    coordinates: &Coordinates,
) -> Result<SecretReference, Invalid> {
    Ok(SecretReference {
        store: coordinates.vault.clone().or_else(|| settings.store.clone()),
        secret: coordinates.item.clone(),
        selection: selection(coordinates.field.as_deref())?,
    })
}

/// No field reads the first line, where pasejo keeps the password; `line:N`
/// reads line N, counted from the end when negative; any other value reads
/// the field of that key.
fn selection(field: Option<&str>) -> Result<Selection, Invalid> {
    let Some(field) = field else {
        return Ok(Selection::Line(1));
    };
    let Some(line) = field.strip_prefix(LINE_PREFIX) else {
        return Ok(Selection::Field(field.to_owned()));
    };
    match line.parse::<isize>() {
        Ok(0) | Err(_) => Err(Invalid::Line),
        Ok(line) => Ok(Selection::Line(line)),
    }
}

/// Percent-decodes `text`, or `None` when an escape is malformed or the
/// result is not UTF-8.
fn decode(text: &str) -> Option<String> {
    let bytes = text.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' {
            let hex = text.get(index + 1..index + 3)?;
            decoded.push(u8::from_str_radix(hex, 16).ok()?);
            index += 3;
        } else {
            decoded.push(bytes[index]);
            index += 1;
        }
    }
    String::from_utf8(decoded).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn settings(store: Option<&str>) -> Settings {
        Settings {
            store: store.map(str::to_owned),
            template: DEFAULT_TEMPLATE.to_owned(),
            offline: false,
        }
    }

    fn native(item: &str, field: Option<&str>, vault: Option<&str>) -> Coordinates {
        Coordinates {
            item: item.to_owned(),
            field: field.map(str::to_owned),
            vault: vault.map(str::to_owned),
            section: None,
            version: None,
        }
    }

    #[test]
    fn a_bare_uri_selects_the_default_store_and_layout() {
        assert_eq!(parse_uri("pasejo", "pasejo://"), Ok(settings(None)));
    }

    #[test]
    fn the_authority_names_the_store_percent_decoded() {
        assert_eq!(
            parse_uri("pasejo", "pasejo://my%20store").map(|s| s.store),
            Ok(Some("my store".to_owned()))
        );
    }

    #[test]
    fn options_set_the_template_and_offline() {
        assert_eq!(
            parse_uri(
                "pasejo",
                "pasejo://work?template=apps/%7Bprofile%7D/{key}&offline=true"
            ),
            Ok(Settings {
                store: Some("work".to_owned()),
                template: "apps/{profile}/{key}".to_owned(),
                offline: true,
            })
        );
    }

    #[test]
    fn the_registered_scheme_is_the_one_accepted() {
        assert!(parse_uri("pasejo-work", "pasejo-work://").is_ok());
        assert_eq!(parse_uri("pasejo", "other://"), Err(Invalid::Scheme));
        assert_eq!(parse_uri("pasejo", "pasejo:work"), Err(Invalid::Scheme));
    }

    #[test]
    fn malformed_uris_are_refused() {
        assert_eq!(parse_uri("pasejo", "pasejo://a/b"), Err(Invalid::Store));
        assert_eq!(parse_uri("pasejo", "pasejo://a%2"), Err(Invalid::Store));
        assert_eq!(parse_uri("pasejo", "pasejo://a%ff"), Err(Invalid::Store));
        assert_eq!(
            parse_uri("pasejo", "pasejo://?path=x"),
            Err(Invalid::Option("path".to_owned()))
        );
        assert_eq!(
            parse_uri("pasejo", "pasejo://?offline=true&offline=false"),
            Err(Invalid::Option("offline".to_owned()))
        );
        assert_eq!(
            parse_uri("pasejo", "pasejo://?offline=yes"),
            Err(Invalid::Offline)
        );
        assert_eq!(
            parse_uri("pasejo", "pasejo://?template=shared/{profile}"),
            Err(Invalid::Template)
        );
    }

    #[test]
    fn a_convention_address_follows_the_template_in_the_uri_store() {
        let settings = settings(Some("work"));
        let address = Address::Convention {
            project: "payments".to_owned(),
            profile: "production".to_owned(),
            key: "DATABASE_PASSWORD".to_owned(),
        };
        let coordinates = coordinates(&settings, &address).unwrap();
        assert_eq!(
            coordinates,
            native(
                "secretspec/payments/production/DATABASE_PASSWORD",
                None,
                None
            )
        );
        assert_eq!(
            reference(&settings, &coordinates),
            Ok(SecretReference {
                store: Some("work".to_owned()),
                secret: "secretspec/payments/production/DATABASE_PASSWORD".to_owned(),
                selection: Selection::Line(1),
            })
        );
    }

    #[test]
    fn a_native_address_keeps_its_coordinates() {
        let given = native("db/prod", Some("username"), Some("team"));
        let address = Address::Native {
            coordinates: given.clone(),
        };
        assert_eq!(coordinates(&settings(None), &address), Ok(given));
    }

    #[test]
    fn vault_names_the_store_and_field_what_to_read() {
        let settings = settings(Some("work"));
        assert_eq!(
            reference(
                &settings,
                &native("db/prod", Some("username"), Some("team"))
            ),
            Ok(SecretReference {
                store: Some("team".to_owned()),
                secret: "db/prod".to_owned(),
                selection: Selection::Field("username".to_owned()),
            })
        );
        assert_eq!(
            reference(&settings, &native("db/prod", None, None)).map(|r| r.store),
            Ok(Some("work".to_owned()))
        );
    }

    #[test]
    fn a_line_field_selects_a_line() {
        let settings = settings(None);
        assert_eq!(
            reference(&settings, &native("ssh", Some("line:-1"), None)).map(|r| r.selection),
            Ok(Selection::Line(-1))
        );
        assert_eq!(
            reference(&settings, &native("ssh", Some("line:3"), None)).map(|r| r.selection),
            Ok(Selection::Line(3))
        );
        for invalid in ["line:0", "line:", "line:x"] {
            assert_eq!(
                reference(&settings, &native("ssh", Some(invalid), None)),
                Err(Invalid::Line),
                "{invalid}"
            );
            assert_eq!(
                coordinates(
                    &settings,
                    &Address::Native {
                        coordinates: native("ssh", Some(invalid), None)
                    }
                ),
                Err(Invalid::Line),
                "{invalid}"
            );
        }
    }
}
