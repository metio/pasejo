// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! Attribute matching, names for new items and object paths.

use std::collections::BTreeMap;

use sha2::{Digest, Sha256};

/// The attribute libsecret stores the schema name in.
pub const SCHEMA_ATTRIBUTE: &str = "xdg:schema";

/// The schema of items stored without one.
pub const GENERIC_SCHEMA: &str = "org.freedesktop.Secret.Generic";

/// The root of every object the service exports.
pub const ROOT: &str = "/org/freedesktop/secrets";

/// Whether an item's `attributes` satisfy a search for `query`.
///
/// Every queried attribute must be present with exactly the queried value. An
/// item without a schema counts as one of the generic schema, so a search for
/// [`GENERIC_SCHEMA`] finds secrets written by hand.
#[must_use]
pub fn matches(attributes: &BTreeMap<String, String>, query: &BTreeMap<String, String>) -> bool {
    query.iter().all(|(key, value)| {
        attributes.get(key).map_or_else(
            || key == SCHEMA_ATTRIBUTE && value == GENERIC_SCHEMA,
            |stored| stored == value,
        )
    })
}

/// The secret name for a new item.
///
/// It reads `<prefix><schema>/<label slug>-<suffix in hex>`. Lookups go by
/// attributes, so the name only has to be readable and unlikely to collide;
/// the random `suffix` keeps items with equal labels apart.
#[must_use]
pub fn new_item_name(prefix: &str, schema: Option<&str>, label: &str, suffix: [u8; 3]) -> String {
    let schema = schema
        .map(|schema| {
            schema
                .chars()
                .map(|c| {
                    if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                        c
                    } else {
                        '_'
                    }
                })
                .collect::<String>()
        })
        .filter(|schema| !schema.is_empty())
        .unwrap_or_else(|| String::from("generic"));
    format!(
        "{prefix}{schema}/{}-{}",
        label_slug(label),
        hex::encode(suffix)
    )
}

const MAX_SLUG_LEN: usize = 40;

/// Lowercase ASCII letters and digits of `label`, every other run of
/// characters a single `-`, at most [`MAX_SLUG_LEN`] long; `item` when
/// nothing is left.
fn label_slug(label: &str) -> String {
    let mut slug = String::new();
    for c in label.chars() {
        if c.is_ascii_alphanumeric() {
            slug.push(c.to_ascii_lowercase());
        } else if !slug.is_empty() && !slug.ends_with('-') {
            slug.push('-');
        }
        if slug.len() >= MAX_SLUG_LEN {
            break;
        }
    }
    let slug = slug.trim_end_matches('-');
    if slug.is_empty() {
        String::from("item")
    } else {
        slug.to_owned()
    }
}

/// The path element of a collection for `name`.
///
/// It keeps ASCII letters, digits and underscores and turns every other
/// character into an underscore. A name that is
/// empty, already taken, or changed by that mapping gets the first eight
/// hex digits of its SHA-256 appended, so two names never share a path.
#[must_use]
pub fn collection_element(name: &str, taken: &[String]) -> String {
    let mapped: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    if !mapped.is_empty() && mapped == name && !taken.contains(&mapped) {
        return mapped;
    }
    let digest = hex::encode(Sha256::digest(name.as_bytes()));
    format!("{mapped}_{}", &digest[..8])
}

/// The path element of the item `name` in the store `store`.
///
/// It is `i` and the first 16 hex digits of
/// SHA-256(store ‖ 0x00 ‖ name). It stays the same across restarts and
/// unlocks and changes when the secret is renamed.
#[must_use]
pub fn item_element(store: &str, name: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(store.as_bytes());
    hasher.update([0]);
    hasher.update(name.as_bytes());
    format!("i{}", &hex::encode(hasher.finalize())[..16])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn attributes(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect()
    }

    #[test]
    fn a_search_matches_items_holding_every_queried_attribute() {
        let item = attributes(&[
            ("xdg:schema", "org.git.Password"),
            ("server", "example.com"),
            ("user", "alice"),
        ]);
        assert!(matches(&item, &attributes(&[])));
        assert!(matches(&item, &attributes(&[("server", "example.com")])));
        assert!(matches(
            &item,
            &attributes(&[("server", "example.com"), ("user", "alice")])
        ));
        assert!(!matches(&item, &attributes(&[("server", "Example.com")])));
        assert!(!matches(&item, &attributes(&[("protocol", "https")])));
    }

    #[test]
    fn items_without_a_schema_match_the_generic_schema() {
        let hand_written = attributes(&[]);
        assert!(matches(
            &hand_written,
            &attributes(&[(SCHEMA_ATTRIBUTE, GENERIC_SCHEMA)])
        ));
        assert!(!matches(
            &hand_written,
            &attributes(&[(SCHEMA_ATTRIBUTE, "org.git.Password")])
        ));
        let git = attributes(&[(SCHEMA_ATTRIBUTE, "org.git.Password")]);
        assert!(!matches(
            &git,
            &attributes(&[(SCHEMA_ATTRIBUTE, GENERIC_SCHEMA)])
        ));
    }

    #[test]
    fn new_item_names_carry_prefix_schema_slug_and_suffix() {
        assert_eq!(
            new_item_name(
                "apps/",
                Some("org.gnome.OnlineAccounts"),
                "Google Account: alice@example.com",
                [0x3f, 0x9a, 0x1c]
            ),
            "apps/org.gnome.OnlineAccounts/google-account-alice-example-com-3f9a1c"
        );
        assert_eq!(
            new_item_name("", None, "", [0, 0, 1]),
            "generic/item-000001"
        );
        assert_eq!(
            new_item_name("", Some("a b/c"), "!!", [1, 2, 3]),
            "a_b_c/item-010203"
        );
        let long = new_item_name("", None, &"x".repeat(100), [0; 3]);
        assert_eq!(long, format!("generic/{}-000000", "x".repeat(MAX_SLUG_LEN)));
    }

    #[test]
    fn collection_elements_are_valid_and_distinct() {
        assert_eq!(collection_element("desktop", &[]), "desktop");
        let mapped = collection_element("work-desktop", &[]);
        assert!(mapped.starts_with("work_desktop_"));
        assert_eq!(mapped.len(), "work_desktop_".len() + 8);
        assert_ne!(collection_element("work_desktop", &[]), mapped);
        let taken = collection_element("session", &[String::from("session")]);
        assert!(taken.starts_with("session_"));
        assert!(collection_element("", &[]).starts_with('_'));
        for element in [mapped, taken] {
            assert!(
                element
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '_')
            );
        }
    }

    #[test]
    fn item_elements_are_stable_and_depend_on_store_and_name() {
        let element = item_element("desktop", "generic/item-000001");
        assert_eq!(element, item_element("desktop", "generic/item-000001"));
        assert_eq!(element.len(), 17);
        assert!(element.starts_with('i'));
        assert_ne!(element, item_element("other", "generic/item-000001"));
        assert_ne!(element, item_element("desktop", "generic/item-000002"));
        assert_ne!(item_element("a", "bc"), item_element("ab", "c"));
    }
}
