// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! The collection behind the `session` alias: kept in memory, always
//! unlocked, and gone when the service exits.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use zeroize::Zeroizing;

use crate::backend::{
    Collection, CollectionSettings, Error, ItemInfo, ItemUpdate, NewItem, Prompter, SecretValue,
};

struct Stored {
    info: ItemInfo,
    value: Zeroizing<Vec<u8>>,
}

/// A collection nobody writes to disk.
pub struct MemoryCollection {
    id: String,
    label: String,
    items: Mutex<BTreeMap<String, Stored>>,
}

impl MemoryCollection {
    #[must_use]
    pub fn new(id: &str, label: &str) -> Self {
        Self {
            id: id.to_owned(),
            label: label.to_owned(),
            items: Mutex::new(BTreeMap::new()),
        }
    }

    fn items_guard(&self) -> MutexGuard<'_, BTreeMap<String, Stored>> {
        self.items.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Collection for MemoryCollection {
    fn id(&self) -> &str {
        &self.id
    }

    fn label(&self) -> String {
        self.label.clone()
    }

    fn prefix(&self) -> &'static str {
        ""
    }

    fn settings(&self) -> CollectionSettings {
        CollectionSettings {
            unlock_at_start: false,
            lock_after: None,
            lock_on_screen_lock: false,
            unlock_on_search: false,
        }
    }

    fn is_unlocked(&self) -> bool {
        true
    }

    fn unlock(&self, _prompter: Arc<dyn Prompter>) -> Result<(), Error> {
        Ok(())
    }

    fn lock(&self) {}

    fn items(&self) -> Result<Vec<ItemInfo>, Error> {
        Ok(self
            .items_guard()
            .values()
            .map(|stored| stored.info.clone())
            .collect())
    }

    fn read(&self, name: &str) -> Result<SecretValue, Error> {
        self.items_guard()
            .get(name)
            .map(|stored| SecretValue {
                value: stored.value.clone(),
                content_type: stored.info.content_type.clone(),
            })
            .ok_or(Error::NoSuchItem)
    }

    fn create(&self, name: &str, item: NewItem, now: u64) -> Result<(), Error> {
        let mut items = self.items_guard();
        if items.contains_key(name) {
            return Err(Error::Exists);
        }
        items.insert(
            name.to_owned(),
            Stored {
                info: ItemInfo {
                    name: name.to_owned(),
                    label: item.label,
                    attributes: item.attributes,
                    content_type: item.value.content_type,
                    created: now,
                    modified: now,
                },
                value: item.value.value,
            },
        );
        drop(items);
        Ok(())
    }

    fn update(&self, name: &str, update: ItemUpdate, now: u64) -> Result<(), Error> {
        let mut items = self.items_guard();
        let stored = items.get_mut(name).ok_or(Error::NoSuchItem)?;
        if let Some(label) = update.label {
            stored.info.label = label;
        }
        if let Some(attributes) = update.attributes {
            stored.info.attributes = attributes;
        }
        if let Some(value) = update.value {
            stored.info.content_type = value.content_type;
            stored.value = value.value;
        }
        stored.info.modified = now;
        drop(items);
        Ok(())
    }

    fn delete(&self, name: &str) -> Result<(), Error> {
        self.items_guard()
            .remove(name)
            .map(|_| ())
            .ok_or(Error::NoSuchItem)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn value(bytes: &[u8]) -> SecretValue {
        SecretValue {
            value: Zeroizing::new(bytes.to_vec()),
            content_type: String::from("text/plain"),
        }
    }

    #[test]
    fn items_are_created_updated_read_and_deleted() {
        let collection = MemoryCollection::new("session", "Session");
        collection
            .create(
                "a",
                NewItem {
                    label: String::from("A"),
                    attributes: BTreeMap::from([(String::from("k"), String::from("v"))]),
                    value: value(b"one"),
                },
                10,
            )
            .unwrap();
        assert_eq!(
            collection
                .create(
                    "a",
                    NewItem {
                        label: String::new(),
                        attributes: BTreeMap::new(),
                        value: value(b"")
                    },
                    11
                )
                .err(),
            Some(Error::Exists)
        );
        collection
            .update(
                "a",
                ItemUpdate {
                    value: Some(value(b"two")),
                    ..ItemUpdate::default()
                },
                12,
            )
            .unwrap();
        let items = collection.items().unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(
            (items[0].label.as_str(), items[0].created, items[0].modified),
            ("A", 10, 12)
        );
        assert_eq!(collection.read("a").unwrap().value.as_slice(), b"two");
        collection.delete("a").unwrap();
        assert_eq!(collection.read("a").err().map(|_| ()), Some(()));
        assert_eq!(collection.delete("a"), Err(Error::NoSuchItem));
    }
}
