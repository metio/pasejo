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
//! This crate reads and writes both fields and keeps them through every
//! rewrite and merge, so a store that carries them never loses them to a
//! client that does not act on them.

use std::fmt;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde::de::{self, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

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

    #[test]
    fn the_merged_generation_is_the_larger_one() {
        assert_eq!(merge_generation(3, 5), 5);
        assert_eq!(merge_generation(5, 3), 5);
        assert_eq!(merge_generation(0, 0), 0);
    }
}
