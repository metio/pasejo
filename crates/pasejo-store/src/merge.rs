// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! The three-way merge of two versions of a store against their common
//! ancestor.
//!
//! A clean merge returns the merged entries; otherwise every conflicting
//! entry comes back as a [`Conflict`], in the order recipients, secrets,
//! one-time passwords, passkeys, and within each kind in the order found.
//! Settings never conflict: where both versions changed one, the more
//! restrictive value wins. Secret Service metadata never conflicts either;
//! it follows the merged secrets (see
//! [`crate::secret_service::merge_item_meta`]). The integrity fields never
//! conflict: see [`crate::integrity::merge_store_key`] and
//! [`crate::integrity::merge_generation`].

use std::collections::BTreeMap;

use crate::{
    OneTimePassword, OneTimePasswordType, Passkey, PasswordStore, Recipient, StoreSettings,
};

/// One entry both versions changed in ways the merge cannot reconcile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Conflict {
    /// The kind of entry.
    pub kind: EntryKind,
    /// The secret's or one-time password's name, or the recipient's public
    /// key.
    pub name: String,
    /// How the two versions diverged.
    pub reason: ConflictReason,
}

impl Conflict {
    fn new(kind: EntryKind, name: &str, reason: ConflictReason) -> Self {
        Self {
            kind,
            name: name.to_owned(),
            reason,
        }
    }
}

/// The kind of a store entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EntryKind {
    Recipient,
    Secret,
    OneTimePassword,
    Passkey,
}

/// One of the two versions being merged.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Side {
    /// The version the merge result replaces.
    Current,
    /// The version merged into it.
    Other,
}

/// How the two versions of an entry diverged.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConflictReason {
    /// Both versions changed the entry, to different values.
    ModifiedOnBothSides,
    /// Both versions added the entry, with different values.
    AddedOnBothSides,
    /// One version removed the entry and the other modified it.
    RemovedAndModified { removed_in: Side },
    /// The versions give one recipient different names, either both renamed
    /// it or both added it.
    RecipientNamesDiffer {
        current_name: String,
        other_name: String,
    },
    /// One version removed a recipient and the other renamed it to
    /// `new_name`.
    RecipientRemovedAndRenamed { removed_in: Side, new_name: String },
}

/// Merges two versions of a store against their common ancestor.
///
/// # Errors
///
/// Returns every conflict across recipients, secrets and one-time passwords
/// when any entry conflicts.
pub fn merge_stores(
    common_ancestor: &PasswordStore,
    current_version: &PasswordStore,
    other_version: &PasswordStore,
) -> Result<PasswordStore, Vec<Conflict>> {
    let mut conflicts = vec![];
    let mut merged = PasswordStore::default();
    match merge_recipients(
        &common_ancestor.recipients,
        &current_version.recipients,
        &other_version.recipients,
    ) {
        Ok(recipients) => merged.recipients = recipients,
        Err(found) => conflicts.extend(found),
    }
    match merge_secrets(
        &common_ancestor.secrets,
        &current_version.secrets,
        &other_version.secrets,
    ) {
        Ok(secrets) => merged.secrets = secrets,
        Err(found) => conflicts.extend(found),
    }
    match merge_one_time_passwords(
        &common_ancestor.otp,
        &current_version.otp,
        &other_version.otp,
    ) {
        Ok(otp) => merged.otp = otp,
        Err(found) => conflicts.extend(found),
    }
    match merge_passkeys(
        &common_ancestor.passkeys,
        &current_version.passkeys,
        &other_version.passkeys,
    ) {
        Ok(passkeys) => merged.passkeys = passkeys,
        Err(found) => conflicts.extend(found),
    }
    merged.secret_service = crate::secret_service::merge_item_meta(
        &common_ancestor.secret_service,
        &current_version.secret_service,
        &other_version.secret_service,
        &merged.secrets,
    );
    merged.settings = merge_settings(
        common_ancestor.settings,
        current_version.settings,
        other_version.settings,
    );
    merged.store_key = crate::integrity::merge_store_key(
        common_ancestor.store_key.as_ref(),
        current_version.store_key.as_ref(),
        other_version.store_key.as_ref(),
    );
    merged.generation =
        crate::integrity::merge_generation(current_version.generation, other_version.generation);
    if conflicts.is_empty() {
        Ok(merged)
    } else {
        Err(conflicts)
    }
}

/// Merges the recipients, matched by public key. A recipient renamed in one
/// version takes the new name.
///
/// # Errors
///
/// Returns the conflicting recipients.
pub fn merge_recipients(
    common_ancestor_recipients: &[Recipient],
    current_version_recipients: &[Recipient],
    other_version_recipients: &[Recipient],
) -> Result<Vec<Recipient>, Vec<Conflict>> {
    let mut resulting_recipients = vec![];
    let mut conflicts = vec![];
    let mut conflict = |public_key: &str, reason| {
        conflicts.push(Conflict::new(EntryKind::Recipient, public_key, reason));
    };
    for recipient in common_ancestor_recipients {
        let current_has_exact_match = current_version_recipients.contains(recipient);
        let other_has_exact_match = other_version_recipients.contains(recipient);
        let current_recipient = current_version_recipients
            .iter()
            .find(|item| item.public_key == recipient.public_key);
        let other_recipient = other_version_recipients
            .iter()
            .find(|item| item.public_key == recipient.public_key);

        if current_has_exact_match && other_has_exact_match {
            // If both current and other versions have the recipient, keep it
            resulting_recipients.push(recipient.clone());
        } else if current_has_exact_match {
            // current has recipient, but other might have changed it
            if let Some(other_recipient) = other_recipient {
                // other has recipient with the same public key but different
                // name
                resulting_recipients.push(other_recipient.clone());
            }
        } else if other_has_exact_match {
            // other has recipient, but current might have changed it
            if let Some(current_recipient) = current_recipient {
                // current has recipient with the same public key but different
                // name
                resulting_recipients.push(current_recipient.clone());
            }
        } else {
            // both current and other might have changed or removed the
            // recipient
            match (current_recipient, other_recipient) {
                (Some(current_recipient), Some(other_recipient)) => {
                    // both have a recipient with the same public key
                    if current_recipient.name == other_recipient.name {
                        // If names are the same, we can keep either one
                        resulting_recipients.push(current_recipient.clone());
                    } else {
                        // If names are different, we got a merge conflict
                        conflict(
                            &recipient.public_key,
                            ConflictReason::RecipientNamesDiffer {
                                current_name: current_recipient.name.clone(),
                                other_name: other_recipient.name.clone(),
                            },
                        );
                    }
                }
                (Some(current_recipient), None) => {
                    // current has recipient, but other removed it
                    conflict(
                        &recipient.public_key,
                        ConflictReason::RecipientRemovedAndRenamed {
                            removed_in: Side::Other,
                            new_name: current_recipient.name.clone(),
                        },
                    );
                }
                (None, Some(other_recipient)) => {
                    // other has recipient, but current removed it
                    conflict(
                        &recipient.public_key,
                        ConflictReason::RecipientRemovedAndRenamed {
                            removed_in: Side::Current,
                            new_name: other_recipient.name.clone(),
                        },
                    );
                }
                (None, None) => {
                    // both removed the recipient — drop from result
                }
            }
        }
    }

    for recipient in current_version_recipients {
        if !common_ancestor_recipients
            .iter()
            .any(|item| item.public_key == recipient.public_key)
        {
            // If the recipient is not in the common ancestor, it was added in
            // the current version
            resulting_recipients.push(recipient.clone());
        }
    }

    for recipient in other_version_recipients {
        if !common_ancestor_recipients
            .iter()
            .any(|item| item.public_key == recipient.public_key)
        {
            // If the recipient is not in the common ancestor, it was added in
            // the other version Check if we already have this recipient in the
            // resulting recipients
            let already_added_recipient = resulting_recipients
                .iter()
                .find(|item| item.public_key == recipient.public_key);

            if let Some(already_added_recipient) = already_added_recipient {
                if already_added_recipient.name != recipient.name {
                    // If the recipient is already added but with a different
                    // name, we have a conflict
                    conflict(
                        &recipient.public_key,
                        ConflictReason::RecipientNamesDiffer {
                            current_name: already_added_recipient.name.clone(),
                            other_name: recipient.name.clone(),
                        },
                    );
                }
            } else {
                // we have not added this recipient yet
                resulting_recipients.push(recipient.clone());
            }
        }
    }

    if conflicts.is_empty() {
        Ok(resulting_recipients)
    } else {
        Err(conflicts)
    }
}

/// Merges the secrets by name.
///
/// # Errors
///
/// Returns the conflicting secrets.
pub fn merge_secrets(
    common_ancestor_secrets: &BTreeMap<String, String>,
    current_version_secrets: &BTreeMap<String, String>,
    other_version_secrets: &BTreeMap<String, String>,
) -> Result<BTreeMap<String, String>, Vec<Conflict>> {
    three_way_merge_map(
        common_ancestor_secrets,
        current_version_secrets,
        other_version_secrets,
        EntryKind::Secret,
    )
}

/// Three-way merge of the passkey maps.
///
/// # Errors
///
/// Returns the conflicting passkeys.
pub fn merge_passkeys(
    common_ancestor_passkeys: &BTreeMap<String, Passkey>,
    current_version_passkeys: &BTreeMap<String, Passkey>,
    other_version_passkeys: &BTreeMap<String, Passkey>,
) -> Result<BTreeMap<String, Passkey>, Vec<Conflict>> {
    three_way_merge_map(
        common_ancestor_passkeys,
        current_version_passkeys,
        other_version_passkeys,
        EntryKind::Passkey,
    )
}

/// Merges the settings.
///
/// A setting only one version changed takes that
/// version's value; where both changed it differently, the more restrictive
/// value wins, so a merge never opens a store to passkeys that either
/// version refused.
#[must_use]
pub fn merge_settings(
    common_ancestor: StoreSettings,
    current_version: StoreSettings,
    other_version: StoreSettings,
) -> StoreSettings {
    let passkeys = if current_version.passkeys == common_ancestor.passkeys {
        other_version.passkeys
    } else if other_version.passkeys == common_ancestor.passkeys {
        current_version.passkeys
    } else {
        let restriction = |setting: Option<bool>| match setting {
            Some(false) => 2,
            None => 1,
            Some(true) => 0,
        };
        if restriction(current_version.passkeys) >= restriction(other_version.passkeys) {
            current_version.passkeys
        } else {
            other_version.passkeys
        }
    };
    StoreSettings { passkeys }
}

/// Three-way merge of the OTP maps.
///
/// A HOTP entry whose counter both sides advanced past the ancestor's, with
/// every other field unchanged, merges to the higher counter: emitting a lower
/// counter again would replay codes the server has already consumed.
///
/// # Errors
///
/// Returns the conflicting one-time passwords.
pub fn merge_one_time_passwords(
    common_ancestor_one_time_passwords: &BTreeMap<String, OneTimePassword>,
    current_version_one_time_passwords: &BTreeMap<String, OneTimePassword>,
    other_version_one_time_passwords: &BTreeMap<String, OneTimePassword>,
) -> Result<BTreeMap<String, OneTimePassword>, Vec<Conflict>> {
    let mut current = current_version_one_time_passwords.clone();
    let mut other = other_version_one_time_passwords.clone();
    for (key, ancestor) in common_ancestor_one_time_passwords {
        if let (Some(current_value), Some(other_value)) = (current.get_mut(key), other.get_mut(key))
            && both_advanced_only_the_hotp_counter(ancestor, current_value, other_value)
        {
            let counter = current_value.counter.max(other_value.counter);
            current_value.counter = counter;
            other_value.counter = counter;
        }
    }
    three_way_merge_map(
        common_ancestor_one_time_passwords,
        &current,
        &other,
        EntryKind::OneTimePassword,
    )
}

fn both_advanced_only_the_hotp_counter(
    ancestor: &OneTimePassword,
    current: &OneTimePassword,
    other: &OneTimePassword,
) -> bool {
    let without_counter = |otp: &OneTimePassword| {
        let mut otp = otp.clone();
        otp.counter = 0;
        otp
    };
    ancestor.otp_type == OneTimePasswordType::Hotp
        && current.counter > ancestor.counter
        && other.counter > ancestor.counter
        && without_counter(current) == without_counter(ancestor)
        && without_counter(other) == without_counter(ancestor)
}

fn three_way_merge_map<T>(
    common_ancestor: &BTreeMap<String, T>,
    current_version: &BTreeMap<String, T>,
    other_version: &BTreeMap<String, T>,
    kind: EntryKind,
) -> Result<BTreeMap<String, T>, Vec<Conflict>>
where
    T: Clone + PartialEq,
{
    let mut merged_map = BTreeMap::new();
    let mut conflicts = vec![];
    let mut conflict = |key: &str, reason| conflicts.push(Conflict::new(kind, key, reason));

    for (key, value) in common_ancestor {
        let current_value = current_version.get(key);
        let other_value = other_version.get(key);

        if let (Some(current_value), Some(other_value)) = (current_value, other_value) {
            if current_value == other_value {
                merged_map.insert(key.clone(), current_value.clone());
            } else if current_value == value {
                merged_map.insert(key.clone(), other_value.clone());
            } else if other_value == value {
                merged_map.insert(key.clone(), current_value.clone());
            } else {
                conflict(key, ConflictReason::ModifiedOnBothSides);
            }
        } else if let Some(current_value) = current_value {
            if value != current_value {
                conflict(
                    key,
                    ConflictReason::RemovedAndModified {
                        removed_in: Side::Other,
                    },
                );
            }
        } else if let Some(other_value) = other_value
            && value != other_value
        {
            conflict(
                key,
                ConflictReason::RemovedAndModified {
                    removed_in: Side::Current,
                },
            );
        }
    }

    for (key, value) in current_version {
        if !common_ancestor.contains_key(key) {
            merged_map.insert(key.clone(), value.clone());
        }
    }

    for (key, value) in other_version {
        if !common_ancestor.contains_key(key) {
            let already_added_value = merged_map.get(key);

            if let Some(already_added_value) = already_added_value {
                if already_added_value != value {
                    conflict(key, ConflictReason::AddedOnBothSides);
                }
            } else {
                merged_map.insert(key.clone(), value.clone());
            }
        }
    }

    if conflicts.is_empty() {
        Ok(merged_map)
    } else {
        Err(conflicts)
    }
}

#[cfg(test)]
// Tests build symmetric triples of cloned values to mirror the merge
// signatures; removing only the last clone in each test breaks that visual
// symmetry without any runtime payoff.
#[allow(clippy::redundant_clone, clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::OneTimePasswordAlgorithm;

    mod engine {
        use super::*;

        fn map(pairs: &[(&str, i32)]) -> BTreeMap<String, i32> {
            pairs
                .iter()
                .map(|(key, value)| ((*key).to_string(), *value))
                .collect()
        }

        /// Run the three-way merge over `i32` maps so the engine is exercised
        /// directly, independent of the secret/OTP/recipient value types that
        /// otherwise re-prove the same matrix three times.
        fn merge(
            ancestor: &[(&str, i32)],
            current: &[(&str, i32)],
            other: &[(&str, i32)],
        ) -> Result<BTreeMap<String, i32>, Vec<Conflict>> {
            three_way_merge_map(
                &map(ancestor),
                &map(current),
                &map(other),
                EntryKind::Secret,
            )
        }

        #[test]
        fn unchanged_on_both_sides_is_kept() {
            let merged = merge(&[("a", 1)], &[("a", 1)], &[("a", 1)]).unwrap();
            assert_eq!(merged, map(&[("a", 1)]));
        }

        #[test]
        fn change_on_one_side_only_takes_that_change() {
            // current edits, other leaves it at the ancestor value → current
            // wins.
            assert_eq!(
                merge(&[("a", 1)], &[("a", 2)], &[("a", 1)]).unwrap(),
                map(&[("a", 2)])
            );
            // symmetric: other edits, current unchanged → other wins.
            assert_eq!(
                merge(&[("a", 1)], &[("a", 1)], &[("a", 3)]).unwrap(),
                map(&[("a", 3)])
            );
        }

        #[test]
        fn same_change_on_both_sides_converges() {
            assert_eq!(
                merge(&[("a", 1)], &[("a", 2)], &[("a", 2)]).unwrap(),
                map(&[("a", 2)])
            );
        }

        #[test]
        fn divergent_change_on_both_sides_is_a_conflict() {
            assert!(merge(&[("a", 1)], &[("a", 2)], &[("a", 3)]).is_err());
        }

        #[test]
        fn removed_on_one_side_and_unchanged_on_the_other_is_removed() {
            assert!(merge(&[("a", 1)], &[], &[("a", 1)]).unwrap().is_empty());
        }

        #[test]
        fn removed_on_one_side_and_modified_on_the_other_is_a_conflict() {
            assert!(merge(&[("a", 1)], &[], &[("a", 2)]).is_err());
        }

        #[test]
        fn added_on_one_side_only_is_included() {
            assert_eq!(merge(&[], &[("new", 9)], &[]).unwrap(), map(&[("new", 9)]));
        }

        #[test]
        fn added_on_both_sides_with_the_same_value_is_included_once() {
            assert_eq!(
                merge(&[], &[("new", 9)], &[("new", 9)]).unwrap(),
                map(&[("new", 9)])
            );
        }

        #[test]
        fn added_on_both_sides_with_different_values_is_a_conflict() {
            assert!(merge(&[], &[("new", 9)], &[("new", 8)]).is_err());
        }

        #[test]
        fn independent_additions_on_each_side_are_unioned() {
            assert_eq!(
                merge(&[], &[("x", 1)], &[("y", 2)]).unwrap(),
                map(&[("x", 1), ("y", 2)])
            );
        }
    }

    mod recipients {
        use super::*;

        #[test]
        fn merge_recipients_with_empty_vectors() {
            let common_ancestor = vec![];
            let current_version = vec![];
            let other_version = vec![];
            let result = merge_recipients(&common_ancestor, &current_version, &other_version);
            assert!(result.is_ok());
            assert_eq!(result.unwrap(), vec![]);
        }

        #[test]
        fn merge_recipients_without_change() {
            let recipient = Recipient {
                name: "Alice".to_string(),
                public_key: "123".to_string(),
            };
            let common_ancestor = vec![recipient.clone()];
            let current_version = vec![recipient.clone()];
            let other_version = vec![recipient.clone()];
            let result = merge_recipients(&common_ancestor, &current_version, &other_version);
            assert!(result.is_ok());
            assert_eq!(result.unwrap(), vec![recipient.clone()]);
        }

        #[test]
        fn merge_recipients_removed_in_current() {
            let recipient = Recipient {
                name: "Alice".to_string(),
                public_key: "123".to_string(),
            };
            let common_ancestor = vec![recipient.clone()];
            let current_version = vec![];
            let other_version = vec![recipient.clone()];
            let result = merge_recipients(&common_ancestor, &current_version, &other_version);
            assert!(result.is_ok());
            assert_eq!(result.unwrap(), vec![]);
        }

        #[test]
        fn merge_recipients_removed_in_other() {
            let recipient = Recipient {
                name: "Alice".to_string(),
                public_key: "123".to_string(),
            };
            let common_ancestor = vec![recipient.clone()];
            let current_version = vec![recipient.clone()];
            let other_version = vec![];
            let result = merge_recipients(&common_ancestor, &current_version, &other_version);
            assert!(result.is_ok());
            assert_eq!(result.unwrap(), vec![]);
        }

        #[test]
        fn merge_recipients_removed_in_both() {
            let recipient = Recipient {
                name: "Alice".to_string(),
                public_key: "123".to_string(),
            };
            let common_ancestor = vec![recipient.clone()];
            let current_version = vec![];
            let other_version = vec![];
            let result = merge_recipients(&common_ancestor, &current_version, &other_version);
            assert!(result.is_ok());
            assert_eq!(result.unwrap(), vec![]);
        }

        #[test]
        fn merge_recipients_renamed_in_current() {
            let recipient = Recipient {
                name: "Alice".to_string(),
                public_key: "123".to_string(),
            };
            let updated_recipient = Recipient {
                name: "Bob".to_string(),
                public_key: "123".to_string(),
            };
            let common_ancestor = vec![recipient.clone()];
            let current_version = vec![updated_recipient.clone()];
            let other_version = vec![recipient.clone()];
            let result = merge_recipients(&common_ancestor, &current_version, &other_version);
            assert!(result.is_ok());
            assert_eq!(result.unwrap(), vec![updated_recipient.clone()]);
        }

        #[test]
        fn merge_recipients_renamed_in_other() {
            let recipient = Recipient {
                name: "Alice".to_string(),
                public_key: "123".to_string(),
            };
            let updated_recipient = Recipient {
                name: "Bob".to_string(),
                public_key: "123".to_string(),
            };
            let common_ancestor = vec![recipient.clone()];
            let current_version = vec![recipient.clone()];
            let other_version = vec![updated_recipient.clone()];
            let result = merge_recipients(&common_ancestor, &current_version, &other_version);
            assert!(result.is_ok());
            assert_eq!(result.unwrap(), vec![updated_recipient.clone()]);
        }

        #[test]
        fn merge_recipients_renamed_in_both() {
            let recipient = Recipient {
                name: "Alice".to_string(),
                public_key: "123".to_string(),
            };
            let updated_recipient = Recipient {
                name: "Bob".to_string(),
                public_key: "123".to_string(),
            };
            let common_ancestor = vec![recipient.clone()];
            let current_version = vec![updated_recipient.clone()];
            let other_version = vec![updated_recipient.clone()];
            let result = merge_recipients(&common_ancestor, &current_version, &other_version);
            assert!(result.is_ok());
            assert_eq!(result.unwrap(), vec![updated_recipient.clone()]);
        }

        #[test]
        fn merge_recipients_renamed_with_conflict() {
            let recipient = Recipient {
                name: "Alice".to_string(),
                public_key: "123".to_string(),
            };
            let current_recipient = Recipient {
                name: "Bob".to_string(),
                public_key: "123".to_string(),
            };
            let other_recipient = Recipient {
                name: "Eve".to_string(),
                public_key: "123".to_string(),
            };
            let common_ancestor = vec![recipient.clone()];
            let current_version = vec![current_recipient.clone()];
            let other_version = vec![other_recipient.clone()];
            let result = merge_recipients(&common_ancestor, &current_version, &other_version);
            assert!(result.is_err());
        }

        #[test]
        fn merge_recipients_renamed_in_current_removed_in_other() {
            let recipient = Recipient {
                name: "Alice".to_string(),
                public_key: "123".to_string(),
            };
            let current_recipient = Recipient {
                name: "Bob".to_string(),
                public_key: "123".to_string(),
            };
            let common_ancestor = vec![recipient.clone()];
            let current_version = vec![current_recipient.clone()];
            let other_version = vec![];
            let result = merge_recipients(&common_ancestor, &current_version, &other_version);
            assert!(result.is_err());
        }

        #[test]
        fn merge_recipients_renamed_in_other_removed_in_current() {
            let recipient = Recipient {
                name: "Alice".to_string(),
                public_key: "123".to_string(),
            };
            let other_recipient = Recipient {
                name: "Bob".to_string(),
                public_key: "123".to_string(),
            };
            let common_ancestor = vec![recipient.clone()];
            let current_version = vec![];
            let other_version = vec![other_recipient.clone()];
            let result = merge_recipients(&common_ancestor, &current_version, &other_version);
            assert!(result.is_err());
        }

        #[test]
        fn merge_recipients_added_in_current() {
            let recipient = Recipient {
                name: "Alice".to_string(),
                public_key: "123".to_string(),
            };
            let added_recipient = Recipient {
                name: "Bob".to_string(),
                public_key: "456".to_string(),
            };
            let common_ancestor = vec![recipient.clone()];
            let current_version = vec![recipient.clone(), added_recipient.clone()];
            let other_version = vec![recipient.clone()];
            let result = merge_recipients(&common_ancestor, &current_version, &other_version);
            assert!(result.is_ok());
            assert_eq!(
                result.unwrap(),
                vec![recipient.clone(), added_recipient.clone()]
            );
        }

        #[test]
        fn merge_recipients_added_in_other() {
            let recipient = Recipient {
                name: "Alice".to_string(),
                public_key: "123".to_string(),
            };
            let added_recipient = Recipient {
                name: "Bob".to_string(),
                public_key: "456".to_string(),
            };
            let common_ancestor = vec![recipient.clone()];
            let current_version = vec![recipient.clone()];
            let other_version = vec![recipient.clone(), added_recipient.clone()];
            let result = merge_recipients(&common_ancestor, &current_version, &other_version);
            assert!(result.is_ok());
            assert_eq!(
                result.unwrap(),
                vec![recipient.clone(), added_recipient.clone()]
            );
        }

        #[test]
        fn merge_recipients_added_in_both() {
            let recipient = Recipient {
                name: "Alice".to_string(),
                public_key: "123".to_string(),
            };
            let added_recipient = Recipient {
                name: "Bob".to_string(),
                public_key: "456".to_string(),
            };
            let common_ancestor = vec![recipient.clone()];
            let current_version = vec![recipient.clone(), added_recipient.clone()];
            let other_version = vec![recipient.clone(), added_recipient.clone()];
            let result = merge_recipients(&common_ancestor, &current_version, &other_version);
            assert!(result.is_ok());
            assert_eq!(
                result.unwrap(),
                vec![recipient.clone(), added_recipient.clone()]
            );
        }

        #[test]
        fn merge_recipients_added_in_both_with_different_names() {
            let recipient = Recipient {
                name: "Alice".to_string(),
                public_key: "123".to_string(),
            };
            let current_recipient = Recipient {
                name: "Bob".to_string(),
                public_key: "456".to_string(),
            };
            let other_recipient = Recipient {
                name: "Eve".to_string(),
                public_key: "456".to_string(),
            };
            let common_ancestor = vec![recipient.clone()];
            let current_version = vec![recipient.clone(), current_recipient.clone()];
            let other_version = vec![recipient.clone(), other_recipient.clone()];
            let result = merge_recipients(&common_ancestor, &current_version, &other_version);
            assert!(result.is_err());
        }
    }

    mod secrets {
        use super::*;

        #[test]
        fn merge_secrets_with_empty_maps() {
            let common_ancestor = BTreeMap::new();
            let current_version = BTreeMap::new();
            let other_version = BTreeMap::new();
            let result = merge_secrets(&common_ancestor, &current_version, &other_version);
            assert!(result.is_ok());
            assert_eq!(result.unwrap(), BTreeMap::new());
        }

        #[test]
        fn merge_secrets_without_change() {
            let common_ancestor = BTreeMap::from([("key1".to_string(), "value1".to_string())]);
            let current_version = BTreeMap::from([("key1".to_string(), "value1".to_string())]);
            let other_version = BTreeMap::from([("key1".to_string(), "value1".to_string())]);
            let result = merge_secrets(&common_ancestor, &current_version, &other_version);
            assert!(result.is_ok());
            assert_eq!(
                result.unwrap(),
                BTreeMap::from([("key1".to_string(), "value1".to_string())])
            );
        }

        #[test]
        fn merge_secrets_removed_in_current() {
            let common_ancestor = BTreeMap::from([("key1".to_string(), "value1".to_string())]);
            let current_version = BTreeMap::from([]);
            let other_version = BTreeMap::from([("key1".to_string(), "value1".to_string())]);
            let result = merge_secrets(&common_ancestor, &current_version, &other_version);
            assert!(result.is_ok());
            assert_eq!(result.unwrap(), BTreeMap::from([]));
        }

        #[test]
        fn merge_secrets_removed_in_other() {
            let common_ancestor = BTreeMap::from([("key1".to_string(), "value1".to_string())]);
            let current_version = BTreeMap::from([("key1".to_string(), "value1".to_string())]);
            let other_version = BTreeMap::from([]);
            let result = merge_secrets(&common_ancestor, &current_version, &other_version);
            assert!(result.is_ok());
            assert_eq!(result.unwrap(), BTreeMap::from([]));
        }

        #[test]
        fn merge_secrets_changed_in_current() {
            let common_ancestor = BTreeMap::from([("key1".to_string(), "value1".to_string())]);
            let current_version = BTreeMap::from([("key1".to_string(), "value2".to_string())]);
            let other_version = BTreeMap::from([("key1".to_string(), "value1".to_string())]);
            let result = merge_secrets(&common_ancestor, &current_version, &other_version);
            assert!(result.is_ok());
            assert_eq!(
                result.unwrap(),
                BTreeMap::from([("key1".to_string(), "value2".to_string())])
            );
        }

        #[test]
        fn merge_secrets_changed_in_other() {
            let common_ancestor = BTreeMap::from([("key1".to_string(), "value1".to_string())]);
            let current_version = BTreeMap::from([("key1".to_string(), "value1".to_string())]);
            let other_version = BTreeMap::from([("key1".to_string(), "value2".to_string())]);
            let result = merge_secrets(&common_ancestor, &current_version, &other_version);
            assert!(result.is_ok());
            assert_eq!(
                result.unwrap(),
                BTreeMap::from([("key1".to_string(), "value2".to_string())])
            );
        }

        #[test]
        fn merge_secrets_changed_in_both() {
            let common_ancestor = BTreeMap::from([("key1".to_string(), "value1".to_string())]);
            let current_version = BTreeMap::from([("key1".to_string(), "value2".to_string())]);
            let other_version = BTreeMap::from([("key1".to_string(), "value3".to_string())]);
            let result = merge_secrets(&common_ancestor, &current_version, &other_version);
            assert!(result.is_err());
        }

        #[test]
        fn merge_secrets_changed_in_current_removed_in_other() {
            let common_ancestor = BTreeMap::from([("key1".to_string(), "value1".to_string())]);
            let current_version = BTreeMap::from([("key1".to_string(), "value2".to_string())]);
            let other_version = BTreeMap::from([]);
            let result = merge_secrets(&common_ancestor, &current_version, &other_version);
            assert!(result.is_err());
        }

        #[test]
        fn merge_secrets_changed_in_other_removed_in_current() {
            let common_ancestor = BTreeMap::from([("key1".to_string(), "value1".to_string())]);
            let current_version = BTreeMap::from([]);
            let other_version = BTreeMap::from([("key1".to_string(), "value2".to_string())]);
            let result = merge_secrets(&common_ancestor, &current_version, &other_version);
            assert!(result.is_err());
        }

        #[test]
        fn merge_secrets_added_in_current() {
            let common_ancestor = BTreeMap::from([("key1".to_string(), "value1".to_string())]);
            let current_version = BTreeMap::from([
                ("key1".to_string(), "value1".to_string()),
                ("key2".to_string(), "value2".to_string()),
            ]);
            let other_version = BTreeMap::from([("key1".to_string(), "value1".to_string())]);
            let result = merge_secrets(&common_ancestor, &current_version, &other_version);
            assert!(result.is_ok());
            assert_eq!(
                result.unwrap(),
                BTreeMap::from([
                    ("key1".to_string(), "value1".to_string()),
                    ("key2".to_string(), "value2".to_string())
                ])
            );
        }

        #[test]
        fn merge_secrets_added_in_other() {
            let common_ancestor = BTreeMap::from([("key1".to_string(), "value1".to_string())]);
            let current_version = BTreeMap::from([("key1".to_string(), "value1".to_string())]);
            let other_version = BTreeMap::from([
                ("key1".to_string(), "value1".to_string()),
                ("key2".to_string(), "value2".to_string()),
            ]);
            let result = merge_secrets(&common_ancestor, &current_version, &other_version);
            assert!(result.is_ok());
            assert_eq!(
                result.unwrap(),
                BTreeMap::from([
                    ("key1".to_string(), "value1".to_string()),
                    ("key2".to_string(), "value2".to_string())
                ])
            );
        }

        #[test]
        fn merge_secrets_added_in_both() {
            let common_ancestor = BTreeMap::from([("key1".to_string(), "value1".to_string())]);
            let current_version = BTreeMap::from([
                ("key1".to_string(), "value1".to_string()),
                ("key2".to_string(), "value2".to_string()),
            ]);
            let other_version = BTreeMap::from([
                ("key1".to_string(), "value1".to_string()),
                ("key2".to_string(), "value2".to_string()),
            ]);
            let result = merge_secrets(&common_ancestor, &current_version, &other_version);
            assert!(result.is_ok());
            assert_eq!(
                result.unwrap(),
                BTreeMap::from([
                    ("key1".to_string(), "value1".to_string()),
                    ("key2".to_string(), "value2".to_string())
                ])
            );
        }

        #[test]
        fn merge_secrets_added_in_both_with_different_values() {
            let common_ancestor = BTreeMap::from([("key1".to_string(), "value1".to_string())]);
            let current_version = BTreeMap::from([
                ("key1".to_string(), "value1".to_string()),
                ("key2".to_string(), "value2a".to_string()),
            ]);
            let other_version = BTreeMap::from([
                ("key1".to_string(), "value1".to_string()),
                ("key2".to_string(), "value2b".to_string()),
            ]);
            let result = merge_secrets(&common_ancestor, &current_version, &other_version);
            assert!(result.is_err());
        }
    }

    mod one_time_passwords {
        use super::*;

        fn sample_otp(secret: &str) -> OneTimePassword {
            OneTimePassword {
                secret: secret.to_string(),
                otp_type: OneTimePasswordType::Totp,
                algorithm: OneTimePasswordAlgorithm::Sha1,
                digits: 6,
                period: 30,
                counter: 0,
                skew: 0,
            }
        }

        #[test]
        fn merge_one_time_passwords_with_empty_maps() {
            let common_ancestor = BTreeMap::new();
            let current_version = BTreeMap::new();
            let other_version = BTreeMap::new();
            let result =
                merge_one_time_passwords(&common_ancestor, &current_version, &other_version);
            assert!(result.is_ok());
            assert_eq!(result.unwrap(), BTreeMap::new());
        }

        #[test]
        fn merge_without_change() {
            let otp = sample_otp("AAAA");
            let common = BTreeMap::from([("github".to_string(), otp.clone())]);
            let result =
                merge_one_time_passwords(&common, &common.clone(), &common.clone()).unwrap();
            assert_eq!(result, common);
        }

        #[test]
        fn merge_preserves_change_made_only_in_current() {
            let original = sample_otp("AAAA");
            let updated = sample_otp("BBBB");
            let common = BTreeMap::from([("github".to_string(), original.clone())]);
            let current = BTreeMap::from([("github".to_string(), updated.clone())]);
            let other = BTreeMap::from([("github".to_string(), original)]);

            let result = merge_one_time_passwords(&common, &current, &other).unwrap();
            assert_eq!(result.get("github"), Some(&updated));
        }

        #[test]
        fn merge_preserves_change_made_only_in_other() {
            let original = sample_otp("AAAA");
            let updated = sample_otp("BBBB");
            let common = BTreeMap::from([("github".to_string(), original.clone())]);
            let current = BTreeMap::from([("github".to_string(), original)]);
            let other = BTreeMap::from([("github".to_string(), updated.clone())]);

            let result = merge_one_time_passwords(&common, &current, &other).unwrap();
            assert_eq!(result.get("github"), Some(&updated));
        }

        #[test]
        fn merge_reports_conflict_when_both_sides_change() {
            let original = sample_otp("AAAA");
            let from_current = sample_otp("BBBB");
            let from_other = sample_otp("CCCC");
            let common = BTreeMap::from([("github".to_string(), original)]);
            let current = BTreeMap::from([("github".to_string(), from_current)]);
            let other = BTreeMap::from([("github".to_string(), from_other)]);

            assert!(merge_one_time_passwords(&common, &current, &other).is_err());
        }

        #[test]
        fn merge_drops_entry_removed_in_one_side_when_unchanged_in_other() {
            let original = sample_otp("AAAA");
            let common = BTreeMap::from([("github".to_string(), original.clone())]);
            let current: BTreeMap<String, OneTimePassword> = BTreeMap::new();
            let other = BTreeMap::from([("github".to_string(), original)]);

            let result = merge_one_time_passwords(&common, &current, &other).unwrap();
            assert!(result.is_empty());
        }

        #[test]
        fn merge_keeps_addition_made_in_either_side() {
            let added = sample_otp("AAAA");
            let common: BTreeMap<String, OneTimePassword> = BTreeMap::new();
            let current = BTreeMap::from([("github".to_string(), added.clone())]);
            let other: BTreeMap<String, OneTimePassword> = BTreeMap::new();

            let result = merge_one_time_passwords(&common, &current, &other).unwrap();
            assert_eq!(result.get("github"), Some(&added));
        }

        fn hotp_with_counter(counter: u64) -> OneTimePassword {
            let mut otp = sample_otp("AAAA");
            otp.otp_type = OneTimePasswordType::Hotp;
            otp.period = 0;
            otp.counter = counter;
            otp
        }

        #[test]
        fn merge_takes_higher_counter_when_both_sides_advanced_a_hotp_counter() {
            let common = BTreeMap::from([("bank".to_string(), hotp_with_counter(5))]);
            let current = BTreeMap::from([("bank".to_string(), hotp_with_counter(6))]);
            let other = BTreeMap::from([("bank".to_string(), hotp_with_counter(7))]);

            let result = merge_one_time_passwords(&common, &current, &other).unwrap();
            assert_eq!(result.get("bank"), Some(&hotp_with_counter(7)));

            let result = merge_one_time_passwords(&common, &other, &current).unwrap();
            assert_eq!(result.get("bank"), Some(&hotp_with_counter(7)));
        }

        #[test]
        fn merge_reports_conflict_when_a_hotp_counter_advanced_and_another_field_changed() {
            let mut changed_secret = hotp_with_counter(7);
            changed_secret.secret = String::from("BBBB");
            let common = BTreeMap::from([("bank".to_string(), hotp_with_counter(5))]);
            let current = BTreeMap::from([("bank".to_string(), hotp_with_counter(6))]);
            let other = BTreeMap::from([("bank".to_string(), changed_secret)]);

            assert!(merge_one_time_passwords(&common, &current, &other).is_err());
        }

        #[test]
        fn merge_reports_conflict_when_one_side_lowered_a_hotp_counter() {
            let common = BTreeMap::from([("bank".to_string(), hotp_with_counter(5))]);
            let current = BTreeMap::from([("bank".to_string(), hotp_with_counter(2))]);
            let other = BTreeMap::from([("bank".to_string(), hotp_with_counter(7))]);

            assert!(merge_one_time_passwords(&common, &current, &other).is_err());
        }

        #[test]
        fn merge_reports_conflict_when_both_sides_add_diverging_entries() {
            let from_current = sample_otp("AAAA");
            let from_other = sample_otp("BBBB");
            let common: BTreeMap<String, OneTimePassword> = BTreeMap::new();
            let current = BTreeMap::from([("github".to_string(), from_current)]);
            let other = BTreeMap::from([("github".to_string(), from_other)]);

            assert!(merge_one_time_passwords(&common, &current, &other).is_err());
        }
    }

    mod stores {
        use super::*;

        fn recipient(name: &str, public_key: &str) -> Recipient {
            Recipient {
                name: name.to_owned(),
                public_key: public_key.to_owned(),
            }
        }

        fn totp(secret: &str) -> OneTimePassword {
            let mut otp = OneTimePassword::default();
            otp.secret = secret.to_owned();
            otp
        }

        fn store(recipients: &[Recipient], secrets: &[(&str, &str)]) -> PasswordStore {
            PasswordStore {
                recipients: recipients.to_vec(),
                secrets: secrets
                    .iter()
                    .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
                    .collect(),
                otp: BTreeMap::new(),
                passkeys: BTreeMap::new(),
                secret_service: BTreeMap::new(),
                settings: StoreSettings::default(),
                store_key: None,
                generation: 0,
            }
        }

        #[test]
        fn clean_merge_combines_both_versions() {
            let ancestor = store(&[recipient("", "age1a")], &[("mail", "1")]);
            let current = store(&[recipient("", "age1a")], &[("mail", "2")]);
            let other = store(
                &[recipient("", "age1a"), recipient("phone", "age1b")],
                &[("mail", "1"), ("bank", "3")],
            );
            let merged = merge_stores(&ancestor, &current, &other).unwrap();
            assert_eq!(
                merged.recipients,
                vec![recipient("", "age1a"), recipient("phone", "age1b")]
            );
            assert_eq!(
                merged.secrets,
                BTreeMap::from([
                    (String::from("bank"), String::from("3")),
                    (String::from("mail"), String::from("2")),
                ])
            );
        }

        #[test]
        fn conflicts_name_each_entry_its_kind_and_what_happened() {
            let mut ancestor = store(
                &[recipient("old", "age1a")],
                &[("mail", "1"), ("wifi", "1")],
            );
            ancestor.otp.insert(String::from("github"), totp("AAAA"));
            let mut current = store(&[recipient("new", "age1a")], &[("mail", "2")]);
            current.otp.insert(String::from("github"), totp("BBBB"));
            let mut other = store(&[], &[("mail", "3"), ("wifi", "2")]);
            other.otp.insert(String::from("github"), totp("CCCC"));

            let conflicts = merge_stores(&ancestor, &current, &other).unwrap_err();
            assert_eq!(
                conflicts,
                vec![
                    Conflict {
                        kind: EntryKind::Recipient,
                        name: String::from("age1a"),
                        reason: ConflictReason::RecipientRemovedAndRenamed {
                            removed_in: Side::Other,
                            new_name: String::from("new"),
                        },
                    },
                    Conflict {
                        kind: EntryKind::Secret,
                        name: String::from("mail"),
                        reason: ConflictReason::ModifiedOnBothSides,
                    },
                    Conflict {
                        kind: EntryKind::Secret,
                        name: String::from("wifi"),
                        reason: ConflictReason::RemovedAndModified {
                            removed_in: Side::Current,
                        },
                    },
                    Conflict {
                        kind: EntryKind::OneTimePassword,
                        name: String::from("github"),
                        reason: ConflictReason::ModifiedOnBothSides,
                    },
                ]
            );
        }

        #[test]
        fn recipient_added_on_both_sides_under_different_names_is_a_conflict() {
            let ancestor = store(&[], &[]);
            let current = store(&[recipient("someone", "age1b")], &[]);
            let other = store(&[recipient("different", "age1b")], &[]);
            assert_eq!(
                merge_stores(&ancestor, &current, &other).unwrap_err(),
                vec![Conflict {
                    kind: EntryKind::Recipient,
                    name: String::from("age1b"),
                    reason: ConflictReason::RecipientNamesDiffer {
                        current_name: String::from("someone"),
                        other_name: String::from("different"),
                    },
                }]
            );
        }

        #[test]
        fn secret_added_on_both_sides_with_different_values_is_a_conflict() {
            let ancestor = store(&[], &[]);
            let current = store(&[], &[("new", "a")]);
            let other = store(&[], &[("new", "b")]);
            assert_eq!(
                merge_stores(&ancestor, &current, &other).unwrap_err(),
                vec![Conflict {
                    kind: EntryKind::Secret,
                    name: String::from("new"),
                    reason: ConflictReason::AddedOnBothSides,
                }]
            );
        }

        fn keyed(byte: u8, generation: u64, secrets: &[(&str, &str)]) -> PasswordStore {
            let mut keyed = store(&[recipient("", "age1a")], secrets);
            keyed.store_key = Some(crate::StoreKey::from_bytes([byte; 32]));
            keyed.generation = generation;
            keyed
        }

        #[test]
        fn merge_keeps_the_store_key_and_the_larger_generation() {
            let ancestor = keyed(1, 4, &[("mail", "1")]);
            let current = keyed(1, 5, &[("mail", "1"), ("bank", "2")]);
            let other = keyed(1, 7, &[("mail", "3")]);
            let merged = merge_stores(&ancestor, &current, &other).unwrap();
            assert_eq!(merged.store_key, ancestor.store_key);
            assert_eq!(merged.generation, 7);
            assert_eq!(merged.secrets["mail"], "3");
            assert_eq!(merged.secrets["bank"], "2");
        }

        #[test]
        fn merge_takes_the_store_key_one_side_rotated() {
            let ancestor = keyed(1, 4, &[]);
            let rotated = keyed(2, 5, &[]);
            let merged = merge_stores(&ancestor, &ancestor, &rotated).unwrap();
            assert_eq!(merged.store_key, rotated.store_key);
            let merged = merge_stores(&ancestor, &rotated, &ancestor).unwrap();
            assert_eq!(merged.store_key, rotated.store_key);
        }

        #[test]
        fn merge_of_two_different_rotations_carries_no_store_key() {
            let ancestor = keyed(1, 4, &[]);
            let merged = merge_stores(&ancestor, &keyed(2, 5, &[]), &keyed(3, 5, &[])).unwrap();
            assert!(merged.store_key.is_none());
            assert_eq!(merged.generation, 5);
        }

        #[test]
        fn merge_of_stores_without_integrity_fields_adds_none() {
            let ancestor = store(&[], &[("mail", "1")]);
            let merged = merge_stores(&ancestor, &ancestor, &store(&[], &[])).unwrap();
            assert!(merged.store_key.is_none());
            assert_eq!(merged.generation, 0);
        }
    }

    mod passkeys_and_settings {
        use super::*;

        fn passkey(rp_id: &str) -> Passkey {
            let mut passkey = Passkey::default();
            passkey.rp_id = rp_id.to_owned();
            passkey.credential_id = String::from("AQID");
            passkey.user_handle = String::from("BAUG");
            passkey.algorithm = pasejo_protocol::passkey::ES256;
            passkey.key = String::from("key");
            passkey
        }

        fn store(passkeys: &[(&str, &str)], setting: Option<bool>) -> PasswordStore {
            let mut store = PasswordStore::default();
            for (name, rp_id) in passkeys {
                store.passkeys.insert((*name).to_owned(), passkey(rp_id));
            }
            store.settings.passkeys = setting;
            store
        }

        #[test]
        fn merge_keeps_passkeys_added_and_removed_on_either_side() {
            let ancestor = store(&[("a", "a.example"), ("b", "b.example")], None);
            let current = store(
                &[("a", "a.example"), ("b", "b.example"), ("c", "c.example")],
                None,
            );
            let other = store(&[("a", "a.example")], None);
            let merged = merge_stores(&ancestor, &current, &other).unwrap();
            assert_eq!(merged.passkey_names_as_list(), ["a", "c"]);
        }

        #[test]
        fn merge_keeps_the_prf_secret_of_a_passkey_added_on_one_side() {
            let ancestor = store(&[("a", "a.example")], None);
            let mut added = store(&[("a", "a.example")], None);
            added
                .passkeys
                .insert(String::from("b"), passkey("b.example").with_new_prf());
            let other = store(&[("a", "a.example"), ("c", "c.example")], None);
            for merged in [
                merge_stores(&ancestor, &added, &other).unwrap(),
                merge_stores(&ancestor, &other, &added).unwrap(),
            ] {
                assert_eq!(merged.passkey_names_as_list(), ["a", "b", "c"]);
                assert_eq!(merged.passkeys["b"], added.passkeys["b"]);
                assert_eq!(merged.format(), 3);
            }
        }

        #[test]
        fn merge_reports_passkeys_changed_on_both_sides() {
            let ancestor = store(&[("a", "a.example")], None);
            let current = store(&[("a", "b.example")], None);
            let other = store(&[("a", "c.example")], None);
            let conflicts = merge_stores(&ancestor, &current, &other).unwrap_err();
            assert_eq!(
                conflicts,
                [Conflict::new(
                    EntryKind::Passkey,
                    "a",
                    ConflictReason::ModifiedOnBothSides
                )]
            );
        }

        #[test]
        fn a_setting_changed_on_one_side_takes_that_value() {
            let ancestor = StoreSettings { passkeys: None };
            let refused = StoreSettings {
                passkeys: Some(false),
            };
            let allowed = StoreSettings {
                passkeys: Some(true),
            };
            assert_eq!(merge_settings(ancestor, refused, ancestor), refused);
            assert_eq!(merge_settings(ancestor, ancestor, allowed), allowed);
            assert_eq!(merge_settings(refused, refused, ancestor), ancestor);
        }

        #[test]
        fn a_setting_changed_on_both_sides_takes_the_more_restrictive_value() {
            let unset = StoreSettings { passkeys: None };
            let refused = StoreSettings {
                passkeys: Some(false),
            };
            let allowed = StoreSettings {
                passkeys: Some(true),
            };
            assert_eq!(merge_settings(unset, allowed, refused), refused);
            assert_eq!(merge_settings(unset, refused, allowed), refused);
            assert_eq!(merge_settings(refused, allowed, unset), unset);
            assert_eq!(merge_settings(allowed, unset, refused), refused);
        }
    }
}
