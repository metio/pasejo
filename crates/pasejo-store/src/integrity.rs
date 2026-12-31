// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! The fields of a store that let a device recognise a store file it did not
//! write: a random store key carried inside the encrypted plaintext and a
//! generation counter.
//!
//! A writer who knows only the recipients' public keys can produce a valid
//! store file, but cannot know the store key of the store it replaces. A
//! device that remembers a commitment to the store key, a hash of the
//! recipients and the generation it last saw can therefore tell a forged or
//! rolled-back file from an honest one.
//!
//! Every writer calls [`prepare_write`] before it encrypts a store, which
//! creates the store key when the store has none and advances the
//! generation, and remembers the [`Pin`] of what it wrote. Every reader and
//! writer calls [`check`] on a store it decrypted against the pin it holds,
//! and refuses a store that fails until its person acknowledges the
//! [`Changes`]. A writer that removes a recipient calls [`rotate_store_key`],
//! so the removed recipient no longer knows the key of the next version.

use std::fmt;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde::de::{self, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::{PasswordStore, Recipient};

/// The number of bytes in a store key.
pub const STORE_KEY_LEN: usize = 32;

/// The random key inside a store's plaintext, written as standard base64 of
/// exactly [`STORE_KEY_LEN`] bytes.
///
/// It is secret: anybody who knows it could write a store that a device
/// pinning it accepts. Its `Debug` form never shows the bytes.
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct StoreKey([u8; STORE_KEY_LEN]);

impl StoreKey {
    /// A store key holding `bytes`.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; STORE_KEY_LEN]) -> Self {
        Self(bytes)
    }

    /// The key's bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; STORE_KEY_LEN] {
        &self.0
    }
}

impl fmt::Debug for StoreKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("StoreKey(..)")
    }
}

impl Serialize for StoreKey {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let encoded = Zeroizing::new(STANDARD.encode(self.0));
        serializer.serialize_str(&encoded)
    }
}

impl<'de> Deserialize<'de> for StoreKey {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_str(StoreKeyVisitor)
    }
}

struct StoreKeyVisitor;

impl Visitor<'_> for StoreKeyVisitor {
    type Value = StoreKey;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{STORE_KEY_LEN} bytes in standard base64")
    }

    fn visit_str<E: de::Error>(self, value: &str) -> Result<StoreKey, E> {
        let decoded = Zeroizing::new(
            STANDARD
                .decode(value)
                .map_err(|_| E::custom("the store key is not standard base64"))?,
        );
        let bytes: [u8; STORE_KEY_LEN] = decoded
            .as_slice()
            .try_into()
            .map_err(|_| E::invalid_length(decoded.len(), &self))?;
        Ok(StoreKey(bytes))
    }
}

impl StoreKey {
    /// A fresh store key from the operating system's random number
    /// generator.
    #[must_use]
    pub fn generate() -> Self {
        Self(rand::random())
    }

    /// The commitment a device pins in place of the key: SHA-256 over a
    /// fixed label and the key, so the pin reveals nothing about the key.
    #[must_use]
    pub fn commitment(&self) -> Commitment {
        let mut hasher = Sha256::new();
        hasher.update(b"pasejo store key commitment v1\0");
        hasher.update(self.0);
        Commitment(hasher.finalize().into())
    }
}

/// A SHA-256 commitment to a store key, written as standard base64.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Commitment([u8; 32]);

impl fmt::Debug for Commitment {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "Commitment({})", STANDARD.encode(self.0))
    }
}

impl Serialize for Commitment {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&STANDARD.encode(self.0))
    }
}

impl<'de> Deserialize<'de> for Commitment {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        let decoded = STANDARD
            .decode(&text)
            .map_err(|_| de::Error::custom("the commitment is not standard base64"))?;
        let bytes: [u8; 32] = decoded
            .as_slice()
            .try_into()
            .map_err(|_| de::Error::invalid_length(decoded.len(), &"32 bytes"))?;
        Ok(Self(bytes))
    }
}

/// What a device remembers about a store it read or wrote.
///
/// It holds the recipients' public keys (sorted, without names, so renaming
/// a recipient changes nothing), the commitment to the store key, and the
/// generation.
/// The public keys are kept rather than a hash of them so that a refusal can
/// name the keys that were added and removed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pin {
    pub recipients: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub store_key: Option<Commitment>,
    #[serde(default)]
    pub generation: u64,
}

impl Pin {
    /// The pin of `store` as it is now.
    #[must_use]
    pub fn of(store: &PasswordStore) -> Self {
        Self {
            recipients: public_keys(&store.recipients),
            store_key: store.store_key.as_ref().map(StoreKey::commitment),
            generation: store.generation,
        }
    }
}

fn public_keys(recipients: &[Recipient]) -> Vec<String> {
    let mut keys: Vec<String> = recipients
        .iter()
        .map(|recipient| recipient.public_key.clone())
        .collect();
    keys.sort();
    keys.dedup();
    keys
}

/// How the store key of a store differs from the pinned one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StoreKeyChange {
    /// The store carries no store key although the pin names one: a client
    /// that does not keep the key rewrote the store, or somebody wrote it
    /// from scratch.
    Missing,
    /// The store carries a different store key: somebody who never read the
    /// pinned version wrote the store, or a writer rotated the key.
    Replaced,
}

/// Everything a store changed against a pin that no writer this device
/// trusts accounts for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Changes {
    /// Recipients the store lists that the pin does not, with their names.
    pub added: Vec<Recipient>,
    /// Public keys the pin lists that the store does not.
    pub removed: Vec<String>,
    /// How the store key changed, if it did.
    pub store_key: Option<StoreKeyChange>,
    /// The pinned and the found generation, when the store is older than
    /// the pinned one.
    pub rolled_back: Option<(u64, u64)>,
}

/// Checks `store` against the `pin` of the version this device saw last.
///
/// The store passes when it lists the same public keys, carries the pinned
/// store key, and is not older than the pinned generation. A pin without a
/// store key (taken before any writer created one) accepts any store key.
///
/// # Errors
///
/// Returns every change no writer this device trusts accounts for.
pub fn check(pin: &Pin, store: &PasswordStore) -> Result<(), Changes> {
    compare(pin, &Pin::of(store), &store.recipients)
}

/// [`check`] for a version known by its pin `found` alone, whose
/// `recipients` give the added keys their names.
///
/// # Errors
///
/// The changes of [`check`].
pub fn compare(pin: &Pin, found: &Pin, recipients: &[Recipient]) -> Result<(), Changes> {
    let mut added: Vec<Recipient> = vec![];
    for recipient in recipients {
        if !pin.recipients.contains(&recipient.public_key)
            && !added
                .iter()
                .any(|known| known.public_key == recipient.public_key)
        {
            added.push(recipient.clone());
        }
    }
    let removed: Vec<String> = pin
        .recipients
        .iter()
        .filter(|key| !found.recipients.contains(key))
        .cloned()
        .collect();
    let store_key = pin.store_key.and_then(|pinned| match found.store_key {
        None => Some(StoreKeyChange::Missing),
        Some(found) if found != pinned => Some(StoreKeyChange::Replaced),
        Some(_) => None,
    });
    let rolled_back =
        (found.generation < pin.generation).then_some((pin.generation, found.generation));
    if added.is_empty() && removed.is_empty() && store_key.is_none() && rolled_back.is_none() {
        Ok(())
    } else {
        Err(Changes {
            added,
            removed,
            store_key,
            rolled_back,
        })
    }
}

/// Checks `side`, one of the two versions a three-way merge combines,
/// against the `pin`.
///
/// Another device that wrote while this one did has not seen this device's
/// writes, so its version may be older than the pin and lack a recipient this
/// device added. Such a version passes when it keeps the recipients of the
/// `ancestor`, adds none but pinned ones and those in `trusted`, and is not
/// older than the ancestor, provided the ancestor carries the
/// pinned store key. Without that key anybody who knows the public keys could
/// have written the ancestor, and only the pin counts.
///
/// A device that removed a recipient holds a rotated key, so a version written
/// before the others learned of the removal fails: the removed recipient could
/// have written it as well.
///
/// `trusted` holds public keys this device pinned before a run of merges. A
/// rebase replays this device's own commits one at a time, so the pin of an
/// intermediate result lacks the recipients that a later commit adds.
///
/// # Errors
///
/// The changes of [`check`].
pub fn check_in_merge(
    pin: &Pin,
    trusted: &[String],
    ancestor: &PasswordStore,
    side: &PasswordStore,
) -> Result<(), Changes> {
    let Err(changes) = check(pin, side) else {
        return Ok(());
    };
    let base = Pin::of(ancestor);
    if pin.store_key.is_none() || base.store_key != pin.store_key {
        return Err(changes);
    }
    let found = Pin::of(side).recipients;
    let known = |key: &String| {
        base.recipients.contains(key) || pin.recipients.contains(key) || trusted.contains(key)
    };
    let recipients =
        if base.recipients.iter().all(|key| found.contains(key)) && found.iter().all(known) {
            found
        } else {
            pin.recipients.clone()
        };
    check(
        &Pin {
            recipients,
            store_key: pin.store_key,
            generation: base.generation.min(pin.generation),
        },
        side,
    )
}

/// Readies `store` to be written by a device whose pin holds
/// `pinned_generation`.
///
/// It creates a store key when the store has none, and sets the generation
/// one above both the store's and the pinned one, so a version this device
/// writes is never older than one it saw.
pub fn prepare_write(store: &mut PasswordStore, pinned_generation: u64) {
    if store.store_key.is_none() {
        store.store_key = Some(StoreKey::generate());
    }
    store.generation = store.generation.max(pinned_generation).saturating_add(1);
}

/// Drops the store key, so the next [`prepare_write`] creates a fresh one
/// that a recipient removed in the same write never sees.
pub fn rotate_store_key(store: &mut PasswordStore) {
    store.store_key = None;
}

/// Merges the store keys of two versions of a store against their common
/// ancestor: the version that changed the key wins, and when both changed it
/// to different keys the merge carries none.
///
/// A device that pinned either key then finds the key missing and asks its
/// person before it writes, and the next writer that creates keys draws a
/// fresh one. Keeping either side's key would hand it to recipients the
/// other side removed, since each side's key was encrypted to that side's
/// recipients.
#[must_use]
pub fn merge_store_key(
    common_ancestor: Option<&StoreKey>,
    current_version: Option<&StoreKey>,
    other_version: Option<&StoreKey>,
) -> Option<StoreKey> {
    if current_version == other_version || other_version == common_ancestor {
        current_version.cloned()
    } else if current_version == common_ancestor {
        other_version.cloned()
    } else {
        None
    }
}

/// Merges the generations of two versions of a store: the larger one, so the
/// result is never older than either version.
#[must_use]
pub fn merge_generation(current_version: u64, other_version: u64) -> u64 {
    current_version.max(other_version)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(byte: u8) -> StoreKey {
        StoreKey::from_bytes([byte; STORE_KEY_LEN])
    }

    #[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
    struct Holder {
        store_key: StoreKey,
    }

    #[test]
    fn a_store_key_is_written_as_standard_base64_and_read_back() {
        let holder = Holder { store_key: key(1) };
        let toml = toml::to_string(&holder).unwrap();
        assert_eq!(
            toml,
            "store_key = \"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=\"\n"
        );
        assert_eq!(toml::from_str::<Holder>(&toml).unwrap(), holder);
    }

    #[test]
    fn store_keys_of_the_wrong_length_or_encoding_are_refused() {
        for value in [
            "AQID",
            "not base64!",
            "",
            "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEB",
        ] {
            let toml = format!("store_key = \"{value}\"\n");
            assert!(toml::from_str::<Holder>(&toml).is_err(), "{value}");
        }
        assert!(toml::from_str::<Holder>("store_key = 7\n").is_err());
    }

    #[test]
    fn the_debug_form_hides_the_key() {
        assert_eq!(format!("{:?}", key(7)), "StoreKey(..)");
    }

    #[test]
    fn the_side_that_changed_the_store_key_wins() {
        let (base, rotated) = (key(1), key(2));
        assert_eq!(
            merge_store_key(Some(&base), Some(&base), Some(&rotated)),
            Some(rotated.clone())
        );
        assert_eq!(
            merge_store_key(Some(&base), Some(&rotated), Some(&base)),
            Some(rotated.clone())
        );
        assert_eq!(
            merge_store_key(Some(&base), Some(&base), Some(&base)),
            Some(base.clone())
        );
        assert_eq!(
            merge_store_key(None, None, Some(&rotated)),
            Some(rotated.clone())
        );
        assert_eq!(merge_store_key(None, Some(&rotated), None), Some(rotated));
        assert_eq!(merge_store_key(None, None, None), None);
    }

    #[test]
    fn the_same_change_on_both_sides_is_kept() {
        let (base, rotated) = (key(1), key(2));
        assert_eq!(
            merge_store_key(Some(&base), Some(&rotated), Some(&rotated)),
            Some(rotated)
        );
    }

    #[test]
    fn different_changes_on_both_sides_leave_no_store_key() {
        let base = key(1);
        assert_eq!(
            merge_store_key(Some(&base), Some(&key(2)), Some(&key(3))),
            None
        );
        assert_eq!(merge_store_key(None, Some(&key(2)), Some(&key(3))), None);
        assert_eq!(merge_store_key(Some(&base), None, Some(&key(3))), None);
    }

    fn recipient(name: &str, public_key: &str) -> Recipient {
        Recipient {
            name: name.to_owned(),
            public_key: public_key.to_owned(),
        }
    }

    fn keyed_store(byte: u8, generation: u64, keys: &[&str]) -> PasswordStore {
        let mut store = PasswordStore::default();
        store.recipients = keys.iter().map(|key| recipient("someone", key)).collect();
        store.store_key = Some(key(byte));
        store.generation = generation;
        store
    }

    #[test]
    fn a_store_passes_the_pin_taken_of_it() {
        let store = keyed_store(1, 3, &["age1b", "age1a"]);
        let pin = Pin::of(&store);
        assert_eq!(pin.recipients, ["age1a", "age1b"]);
        assert_eq!(pin.generation, 3);
        assert_eq!(check(&pin, &store), Ok(()));
    }

    #[test]
    fn renaming_and_reordering_recipients_and_newer_generations_pass() {
        let pin = Pin::of(&keyed_store(1, 3, &["age1a", "age1b"]));
        let mut store = keyed_store(1, 9, &["age1b", "age1a"]);
        store.recipients[0].name = String::from("renamed");
        assert_eq!(check(&pin, &store), Ok(()));
    }

    #[test]
    fn an_added_recipient_fails_and_is_named() {
        let pin = Pin::of(&keyed_store(1, 3, &["age1a"]));
        let mut store = keyed_store(1, 3, &["age1a"]);
        store.recipients.push(recipient("mallory", "age1m"));
        let changes = check(&pin, &store).unwrap_err();
        assert_eq!(changes.added, [recipient("mallory", "age1m")]);
        assert!(changes.removed.is_empty());
        assert_eq!(changes.store_key, None);
        assert_eq!(changes.rolled_back, None);
    }

    #[test]
    fn a_removed_recipient_fails_and_is_named() {
        let pin = Pin::of(&keyed_store(1, 3, &["age1a", "age1b"]));
        let changes = check(&pin, &keyed_store(1, 3, &["age1a"])).unwrap_err();
        assert_eq!(changes.removed, ["age1b"]);
        assert!(changes.added.is_empty());
    }

    #[test]
    fn a_replaced_or_missing_store_key_fails() {
        let pin = Pin::of(&keyed_store(1, 3, &["age1a"]));
        let replaced = check(&pin, &keyed_store(2, 3, &["age1a"])).unwrap_err();
        assert_eq!(replaced.store_key, Some(StoreKeyChange::Replaced));
        let mut stripped = keyed_store(1, 3, &["age1a"]);
        stripped.store_key = None;
        let missing = check(&pin, &stripped).unwrap_err();
        assert_eq!(missing.store_key, Some(StoreKeyChange::Missing));
    }

    #[test]
    fn an_older_generation_fails_with_both_generations() {
        let pin = Pin::of(&keyed_store(1, 7, &["age1a"]));
        let changes = check(&pin, &keyed_store(1, 6, &["age1a"])).unwrap_err();
        assert_eq!(changes.rolled_back, Some((7, 6)));
    }

    #[test]
    fn a_pin_without_a_store_key_accepts_any_store_key() {
        let mut unkeyed = keyed_store(1, 0, &["age1a"]);
        unkeyed.store_key = None;
        let pin = Pin::of(&unkeyed);
        assert_eq!(pin.store_key, None);
        assert_eq!(check(&pin, &keyed_store(5, 1, &["age1a"])), Ok(()));
    }

    #[test]
    fn a_repeated_added_recipient_is_named_once() {
        let pin = Pin::of(&keyed_store(1, 3, &["age1a"]));
        let changes = check(&pin, &keyed_store(1, 3, &["age1m", "age1a", "age1m"])).unwrap_err();
        assert_eq!(changes.added.len(), 1);
    }

    #[test]
    fn a_merge_accepts_what_another_device_wrote_meanwhile() {
        let ancestor = keyed_store(1, 3, &["age1a", "age1b"]);
        // This device wrote twice since and added a recipient.
        let pin = Pin::of(&keyed_store(1, 5, &["age1a", "age1b", "age1c"]));
        let other = keyed_store(1, 4, &["age1a", "age1b"]);
        assert!(check(&pin, &other).is_err());
        assert_eq!(check_in_merge(&pin, &[], &ancestor, &other), Ok(()));
    }

    #[test]
    fn a_merge_refuses_a_side_that_changed_the_recipients_or_went_back() {
        let ancestor = keyed_store(1, 3, &["age1a"]);
        let pin = Pin::of(&keyed_store(1, 5, &["age1a"]));
        let injected = check_in_merge(
            &pin,
            &[],
            &ancestor,
            &keyed_store(1, 4, &["age1a", "age1m"]),
        )
        .unwrap_err();
        assert_eq!(injected.added, [recipient("someone", "age1m")]);
        assert_eq!(injected.rolled_back, None);
        let older =
            check_in_merge(&pin, &[], &ancestor, &keyed_store(1, 2, &["age1a"])).unwrap_err();
        assert_eq!(older.rolled_back, Some((3, 2)));
    }

    #[test]
    fn a_merge_accepts_recipients_this_device_trusted_before_it() {
        let ancestor = keyed_store(1, 3, &["age1a"]);
        let pin = Pin::of(&keyed_store(1, 6, &["age1a"]));
        let trusted = [String::from("age1b"), String::from("age1c")];
        let adds_one = keyed_store(1, 4, &["age1a", "age1b"]);
        assert_eq!(check_in_merge(&pin, &trusted, &ancestor, &adds_one), Ok(()));
        assert!(check_in_merge(&pin, &[], &ancestor, &adds_one).is_err());
        for refused in [
            keyed_store(1, 4, &["age1a", "age1b", "age1m"]),
            keyed_store(2, 4, &["age1a", "age1b"]),
            keyed_store(1, 4, &["age1b"]),
        ] {
            assert!(check_in_merge(&pin, &trusted, &ancestor, &refused).is_err());
        }
    }

    #[test]
    fn a_merge_trusts_no_ancestor_without_the_pinned_store_key() {
        let pin = Pin::of(&keyed_store(1, 5, &["age1a"]));
        let forged_ancestor = keyed_store(2, 0, &["age1a", "age1m"]);
        for side in [
            keyed_store(2, 9, &["age1a", "age1m"]),
            keyed_store(1, 4, &["age1a"]),
        ] {
            assert!(check_in_merge(&pin, &[], &forged_ancestor, &side).is_err());
        }
    }

    #[test]
    fn a_merge_after_this_device_removed_a_recipient_refuses_the_old_store_key() {
        let ancestor = keyed_store(1, 3, &["age1a", "age1b"]);
        let pin = Pin::of(&keyed_store(2, 4, &["age1a"]));
        let changes = check_in_merge(
            &pin,
            &[],
            &ancestor,
            &keyed_store(1, 4, &["age1a", "age1b"]),
        )
        .unwrap_err();
        assert_eq!(changes.store_key, Some(StoreKeyChange::Replaced));
        assert_eq!(changes.added, [recipient("someone", "age1b")]);
    }

    #[test]
    fn prepare_write_creates_a_key_and_advances_past_the_pin() {
        let mut store = PasswordStore::default();
        prepare_write(&mut store, 0);
        let created = store.store_key.clone();
        assert!(created.is_some());
        assert_eq!(store.generation, 1);
        prepare_write(&mut store, 5);
        assert_eq!(store.store_key, created);
        assert_eq!(store.generation, 6);
        prepare_write(&mut store, 2);
        assert_eq!(store.generation, 7);
    }

    #[test]
    fn rotation_makes_the_next_write_draw_a_fresh_key() {
        let mut store = keyed_store(1, 3, &["age1a"]);
        rotate_store_key(&mut store);
        prepare_write(&mut store, 3);
        assert_ne!(store.store_key, Some(key(1)));
        assert!(store.store_key.is_some());
    }

    #[test]
    fn generated_keys_differ_and_commitments_hide_them() {
        let (a, b) = (StoreKey::generate(), StoreKey::generate());
        assert_ne!(a, b);
        assert_ne!(a.commitment(), b.commitment());
        assert_eq!(a.commitment(), a.commitment());
        assert_ne!(a.commitment().0, *a.as_bytes());
    }

    #[test]
    fn a_pin_round_trips_through_toml() {
        let pin = Pin::of(&keyed_store(1, 3, &["age1a"]));
        let toml = toml::to_string(&pin).unwrap();
        assert_eq!(toml::from_str::<Pin>(&toml).unwrap(), pin);
        let legacy = Pin {
            recipients: vec![String::from("age1a")],
            store_key: None,
            generation: 0,
        };
        let toml = toml::to_string(&legacy).unwrap();
        assert!(!toml.contains("store_key"));
        assert_eq!(toml::from_str::<Pin>(&toml).unwrap(), legacy);
    }

    #[test]
    fn the_merged_generation_is_the_larger_one() {
        assert_eq!(merge_generation(3, 5), 5);
        assert_eq!(merge_generation(5, 3), 5);
        assert_eq!(merge_generation(0, 0), 0);
    }
}
