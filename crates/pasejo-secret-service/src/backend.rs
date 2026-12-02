// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! The seams between the protocol layer and whoever hosts it.
//!
//! A [`Collection`] per exported store, a [`Prompter`] through which an
//! identity asks the user, and [`Events`] that record accesses and report
//! what the service did.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use zeroize::Zeroizing;

/// The content type of items stored without one.
pub const DEFAULT_CONTENT_TYPE: &str = "text/plain";

/// What a collection says about one item; no secret value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ItemInfo {
    /// The secret's name in the store.
    pub name: String,
    pub label: String,
    pub attributes: BTreeMap<String, String>,
    pub content_type: String,
    /// Seconds since the Unix epoch.
    pub created: u64,
    /// Seconds since the Unix epoch.
    pub modified: u64,
}

/// An item's value with its content type.
pub struct SecretValue {
    pub value: Zeroizing<Vec<u8>>,
    pub content_type: String,
}

/// A new item.
pub struct NewItem {
    pub label: String,
    pub attributes: BTreeMap<String, String>,
    pub value: SecretValue,
}

/// A change to an existing item; `None` keeps the field.
#[derive(Default)]
pub struct ItemUpdate {
    pub label: Option<String>,
    pub attributes: Option<BTreeMap<String, String>>,
    pub value: Option<SecretValue>,
}

/// How a collection behaves while the service runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CollectionSettings {
    /// Unlock when the service starts.
    pub unlock_at_start: bool,
    /// Lock after this long without use; `None` never locks on idle.
    pub lock_after: Option<Duration>,
    /// Lock when the session's screen locks or the system goes to sleep.
    pub lock_on_screen_lock: bool,
    /// Unlock a locked collection while a search waits, instead of
    /// answering that nothing matched.
    pub unlock_on_search: bool,
}

impl Default for CollectionSettings {
    fn default() -> Self {
        Self {
            unlock_at_start: false,
            lock_after: Some(Duration::from_mins(15)),
            lock_on_screen_lock: true,
            unlock_on_search: true,
        }
    }
}

/// Why a collection refused an operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// The collection is locked.
    Locked,
    /// No item has this name.
    NoSuchItem,
    /// An item with this name exists already.
    Exists,
    /// The operation failed; the message is for the user, already
    /// localized by the host.
    Failed(String),
}

/// Asks the user on behalf of an identity, the way age plugins ask for a
/// PIN or a confirmation. Every method answers `None` when it cannot ask,
/// which refuses the identity's request.
pub trait Prompter: Send + Sync {
    /// Asks a yes/no question; `Some(true)` for yes.
    fn confirm(&self, message: &str, yes: &str, no: Option<&str>) -> Option<bool>;
    /// Asks for a secret such as a PIN.
    fn secret(&self, description: &str) -> Option<Zeroizing<String>>;
    /// Shows a message that needs no answer, such as "touch your key".
    fn message(&self, message: &str);
}

/// One exported store. Every method may block: the service calls them off
/// its executor.
pub trait Collection: Send + Sync {
    /// A stable identifier of the store, part of every item path.
    fn id(&self) -> &str;
    fn label(&self) -> String;
    /// The prefix of every item's name; new items are named under it.
    fn prefix(&self) -> &str;
    fn settings(&self) -> CollectionSettings;
    /// Seconds since the Unix epoch, or 0 when unknown.
    fn created(&self) -> u64 {
        0
    }
    fn is_unlocked(&self) -> bool;
    /// Decrypts the store; an identity that asks the user goes through
    /// `prompter`.
    ///
    /// # Errors
    ///
    /// Fails when no identity could open the store.
    fn unlock(&self, prompter: Arc<dyn Prompter>) -> Result<(), Error>;
    /// Drops what the unlock decrypted and finishes pending work.
    fn lock(&self);
    /// The items while unlocked.
    ///
    /// # Errors
    ///
    /// [`Error::Locked`] while locked.
    fn items(&self) -> Result<Vec<ItemInfo>, Error>;
    /// # Errors
    ///
    /// [`Error::Locked`] while locked, [`Error::NoSuchItem`] for an unknown
    /// name.
    fn read(&self, name: &str) -> Result<SecretValue, Error>;
    /// Adds the item `name` at `now` (seconds since the Unix epoch).
    ///
    /// # Errors
    ///
    /// [`Error::Locked`] while locked, [`Error::Exists`] when `name` is
    /// taken.
    fn create(&self, name: &str, item: NewItem, now: u64) -> Result<(), Error>;
    /// # Errors
    ///
    /// [`Error::Locked`] while locked, [`Error::NoSuchItem`] for an unknown
    /// name.
    fn update(&self, name: &str, update: ItemUpdate, now: u64) -> Result<(), Error>;
    /// # Errors
    ///
    /// [`Error::Locked`] while locked, [`Error::NoSuchItem`] for an unknown
    /// name.
    fn delete(&self, name: &str) -> Result<(), Error>;
    /// Finishes pending work before the service exits.
    fn shutdown(&self) {}
}

/// The client behind a request.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Caller {
    /// The client's unique bus name.
    pub bus_name: String,
    pub pid: Option<u32>,
    pub executable: Option<String>,
}

/// What a client did with an item.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccessKind {
    Read,
    Create,
    Write,
    Delete,
}

/// One access, recorded before its result reaches the client.
#[derive(Debug, Clone, Copy)]
pub struct Access<'a> {
    pub kind: AccessKind,
    /// The collection's label.
    pub collection: &'a str,
    /// The item's secret name.
    pub item: &'a str,
    pub label: &'a str,
    pub caller: &'a Caller,
}

/// Why a collection was locked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LockReason {
    /// A client called `Lock`.
    Requested,
    Idle,
    ScreenLock,
    Sleep,
    Shutdown,
}

/// Records accesses and reports what the service did, for the host to log
/// in its own words.
pub trait Events: Send + Sync {
    /// Records an access. A value is released or a change confirmed only
    /// once this succeeded.
    ///
    /// # Errors
    ///
    /// A failed record refuses the access with this error.
    fn record(&self, access: &Access<'_>) -> Result<(), Error>;
    fn serving(&self) {}
    fn unlocked(&self, _collection: &str) {}
    fn unlock_failed(&self, _collection: &str, _error: &Error) {}
    fn locked(&self, _collection: &str, _reason: LockReason) {}
}
