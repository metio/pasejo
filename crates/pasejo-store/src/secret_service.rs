// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! What the Secret Service keeps about a secret besides its value.
//!
//! That is its label, lookup attributes, content type and timestamps. The table
//! lives in the encrypted store, keyed by secret name, so attributes are as
//! private as the names they sit next to.

use std::collections::BTreeMap;

use base64::Engine;
use base64::prelude::BASE64_STANDARD;
use serde::{Deserialize, Serialize};

/// One secret's entry in the `secret_service` table.
#[derive(Debug, Serialize, Deserialize, Default, Clone, PartialEq, Eq)]
pub struct ItemMeta {
    pub label: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub attributes: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub content_type: String,
    /// Seconds since the Unix epoch.
    #[serde(default)]
    pub created: u64,
    /// Seconds since the Unix epoch.
    #[serde(default)]
    pub modified: u64,
    /// Whether the secret holds the value base64-encoded because it is not
    /// UTF-8.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub base64: bool,
}

impl ItemMeta {
    /// Stores `value` as a secret: the text itself when it is UTF-8, else
    /// its base64 encoding, which [`Self::base64`] then records.
    #[must_use]
    pub fn encode_value(&mut self, value: &[u8]) -> String {
        if let Ok(text) = std::str::from_utf8(value) {
            self.base64 = false;
            text.to_owned()
        } else {
            self.base64 = true;
            BASE64_STANDARD.encode(value)
        }
    }

    /// The bytes [`Self::encode_value`] stored as `secret`. A secret marked
    /// base64 that does not decode is returned as written.
    #[must_use]
    pub fn decode_value(meta: Option<&Self>, secret: &str) -> Vec<u8> {
        if meta.is_some_and(|meta| meta.base64)
            && let Ok(bytes) = BASE64_STANDARD.decode(secret)
        {
            return bytes;
        }
        secret.as_bytes().to_vec()
    }
}

/// Three-way merge of the `secret_service` tables.
///
/// Entries follow their secrets: an entry whose secret the merged store lacks
/// is dropped. Where both versions changed an entry differently, the one
/// modified later wins, and where one version removed it and the other changed
/// it, the change wins; a conflict on the value itself surfaces as a secret
/// conflict.
#[must_use]
pub fn merge_item_meta(
    common_ancestor: &BTreeMap<String, ItemMeta>,
    current_version: &BTreeMap<String, ItemMeta>,
    other_version: &BTreeMap<String, ItemMeta>,
    merged_secrets: &BTreeMap<String, String>,
) -> BTreeMap<String, ItemMeta> {
    let mut merged = BTreeMap::new();
    for name in merged_secrets.keys() {
        let ancestor = common_ancestor.get(name);
        let current = current_version.get(name);
        let other = other_version.get(name);
        let chosen = if current == ancestor {
            other
        } else if other == ancestor {
            current
        } else {
            match (current, other) {
                (Some(current), Some(other)) => Some(if other.modified > current.modified {
                    other
                } else {
                    current
                }),
                (current, other) => current.or(other),
            }
        };
        if let Some(meta) = chosen {
            merged.insert(name.clone(), meta.clone());
        }
    }
    merged
}

#[cfg(test)]
mod tests {
    use super::*;

    fn meta(label: &str, modified: u64) -> ItemMeta {
        ItemMeta {
            label: label.to_owned(),
            modified,
            ..ItemMeta::default()
        }
    }

    fn table(entries: &[(&str, ItemMeta)]) -> BTreeMap<String, ItemMeta> {
        entries
            .iter()
            .map(|(name, meta)| ((*name).to_owned(), meta.clone()))
            .collect()
    }

    fn secrets(names: &[&str]) -> BTreeMap<String, String> {
        names
            .iter()
            .map(|name| ((*name).to_owned(), String::new()))
            .collect()
    }

    #[test]
    fn utf8_values_are_stored_as_text_and_others_as_base64() {
        let mut item = ItemMeta::default();
        assert_eq!(item.encode_value(b"hunter2"), "hunter2");
        assert!(!item.base64);
        assert_eq!(ItemMeta::decode_value(Some(&item), "hunter2"), b"hunter2");
        let binary = [0xff, 0x00, 0x10];
        let stored = item.encode_value(&binary);
        assert!(item.base64);
        assert_eq!(ItemMeta::decode_value(Some(&item), &stored), binary);
        assert_eq!(ItemMeta::decode_value(None, "plain"), b"plain");
    }

    #[test]
    fn the_merge_takes_one_sided_changes_and_follows_the_secrets() {
        let ancestor = table(&[("a", meta("A", 1)), ("b", meta("B", 1))]);
        let current = table(&[("a", meta("A2", 2)), ("b", meta("B", 1))]);
        let other = table(&[
            ("a", meta("A", 1)),
            ("b", meta("B", 1)),
            ("c", meta("C", 3)),
        ]);
        let merged = merge_item_meta(&ancestor, &current, &other, &secrets(&["a", "c"]));
        assert_eq!(merged, table(&[("a", meta("A2", 2)), ("c", meta("C", 3))]));
    }

    #[test]
    fn the_later_change_wins_when_both_sides_changed_an_entry() {
        let ancestor = table(&[("a", meta("A", 1))]);
        let current = table(&[("a", meta("current", 5))]);
        let other = table(&[("a", meta("other", 7))]);
        let merged = merge_item_meta(&ancestor, &current, &other, &secrets(&["a"]));
        assert_eq!(merged["a"].label, "other");
        let merged = merge_item_meta(&ancestor, &other, &current, &secrets(&["a"]));
        assert_eq!(merged["a"].label, "other");
    }

    #[test]
    fn a_change_wins_over_a_removal() {
        let ancestor = table(&[("a", meta("A", 1))]);
        let current = table(&[]);
        let other = table(&[("a", meta("changed", 2))]);
        let merged = merge_item_meta(&ancestor, &current, &other, &secrets(&["a"]));
        assert_eq!(merged["a"].label, "changed");
    }
}
