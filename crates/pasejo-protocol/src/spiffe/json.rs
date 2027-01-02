// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! Strict reading of the JSON objects of tokens and bundles.
//!
//! A derived `Deserialize` also reads a struct from an array and ignores a
//! repeated member it does not know. Two readers may then see two different
//! documents in the same signed bytes, so both are refused here.

use std::collections::BTreeSet;
use std::fmt;

use serde::de::{DeserializeOwned, Error as _, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer};

/// Reads `text`, a JSON object without a repeated member at any depth.
pub(super) fn object<T: DeserializeOwned>(text: &[u8]) -> Option<T> {
    serde_json::from_slice::<UniqueObject>(text).ok()?;
    serde_json::from_slice(text).ok()
}

/// Reads an optional member that has to have a value when it is there, so
/// `null` is refused. Used with `#[serde(default)]`.
pub(super) fn present<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(deserializer).map(Some)
}

/// An object whose members, and those of every object in it, are unique.
struct UniqueObject;

impl<'de> Deserialize<'de> for UniqueObject {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct ObjectVisitor;

        impl<'de> Visitor<'de> for ObjectVisitor {
            type Value = UniqueObject;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("an object")
            }

            fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Self::Value, A::Error> {
                walk(map).map(|()| UniqueObject)
            }
        }

        deserializer.deserialize_map(ObjectVisitor)
    }
}

/// Any value in which every object has unique members.
struct UniqueValue;

impl<'de> Deserialize<'de> for UniqueValue {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct ValueVisitor;

        impl<'de> Visitor<'de> for ValueVisitor {
            type Value = UniqueValue;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a JSON value")
            }

            fn visit_bool<E>(self, _: bool) -> Result<Self::Value, E> {
                Ok(UniqueValue)
            }

            fn visit_i64<E>(self, _: i64) -> Result<Self::Value, E> {
                Ok(UniqueValue)
            }

            fn visit_u64<E>(self, _: u64) -> Result<Self::Value, E> {
                Ok(UniqueValue)
            }

            fn visit_f64<E>(self, _: f64) -> Result<Self::Value, E> {
                Ok(UniqueValue)
            }

            fn visit_str<E>(self, _: &str) -> Result<Self::Value, E> {
                Ok(UniqueValue)
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(UniqueValue)
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                while seq.next_element::<UniqueValue>()?.is_some() {}
                Ok(UniqueValue)
            }

            fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Self::Value, A::Error> {
                walk(map).map(|()| UniqueValue)
            }
        }

        deserializer.deserialize_any(ValueVisitor)
    }
}

fn walk<'de, A: MapAccess<'de>>(mut map: A) -> Result<(), A::Error> {
    let mut members = BTreeSet::new();
    while let Some(member) = map.next_key::<String>()? {
        if !members.insert(member) {
            return Err(A::Error::custom("repeated member"));
        }
        map.next_value::<UniqueValue>()?;
    }
    Ok(())
}
