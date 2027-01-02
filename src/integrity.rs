// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! The pinned state of each file store on this device: what the device saw
//! when it last read or wrote the store (see [`pasejo_store::integrity`]).
//!
//! Every file store flow checks the store it decrypted against the pin
//! ([`verify`]) and refuses a store that changed in ways no writer this device
//! trusts accounts for, until the person acknowledges the change with `store
//! ack`. A flow that decrypts after it released the store lock reads the pin
//! together with the file ([`load`]) and checks against that ([`verify_seen`]),
//! so a write in between neither fails it nor is undone by it. Every write
//! readies the store ([`prepare`]) and pins what it wrote ([`record`]). A store
//! this device never pinned is pinned as found, except one `store add`
//! registered from an existing file: its recipients wait for the person's
//! confirmation ([`mark_first_contact`]).
//!
//! The pins live in the local data directory (`pins/<SHA-256 of the store
//! path>.toml`), which is never synchronised with the store. Changes to a pin
//! file run under its own lock, because not every reader holds the store lock.
//! Without a local data directory nothing is pinned or checked.

use std::fmt::{self, Write as _};
use std::fs::File;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use pasejo_store::integrity::{self, Changes, Pin, StoreKeyChange};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::cli::{atomic_write, i18n};
use crate::models::password_store::{PasswordStore, Recipient};
use crate::recipients::read::abbreviate;

/// What this device keeps about one store.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PinFile {
    /// The store's path, so a person reading the file knows what it is
    /// about.
    #[serde(default)]
    pub path: String,
    /// Set by `store add` of an existing file until the person confirmed
    /// its recipients.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub first_contact: bool,
    /// The state the device last read or wrote.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pin: Option<Pin>,
    /// The state of a version a merge refused that the person acknowledged
    /// since: the next `store merge` accepts it as the other version.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accepted_other: Option<Pin>,
    /// The state of the last version a merge refused, which `store ack`
    /// offers when the store file itself still matches the pin.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refused_other: Option<RefusedVersion>,
    /// Recipients pinned before a run of merges that the merged store lacks.
    /// A rebase replays this device's commits one at a time, and a later one
    /// may still add them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub trusted_before_merge: Vec<String>,
}

/// A refused version of a store: its pin and its recipients with their
/// names, for `store ack` to show.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RefusedVersion {
    pub pin: Pin,
    #[serde(default)]
    pub recipients: Vec<RecipientEntry>,
}

/// A recipient as a pin file keeps it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecipientEntry {
    pub name: String,
    pub public_key: String,
}

/// A store changed in ways this device did not make. Its `Display` form is
/// the localized explanation, one line per change.
#[derive(Debug)]
pub struct StoreChanged {
    pub store: String,
    pub changes: Changes,
    /// Whether the change was found in the other version of a merge.
    pub in_merge: bool,
}

impl fmt::Display for StoreChanged {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut lines = vec![if self.in_merge {
            i18n::error_store_changed_in_merge(&self.store)
        } else {
            i18n::error_store_changed(&self.store)
        }];
        lines.extend(change_lines(&self.changes));
        lines.push(i18n::error_store_changed_hint(&self.store));
        formatter.write_str(&lines.join("\n"))
    }
}

impl std::error::Error for StoreChanged {}

/// A store `store add` registered from an existing file whose recipients
/// nobody confirmed yet.
#[derive(Debug)]
pub struct StoreUnconfirmed {
    pub store: String,
}

impl fmt::Display for StoreUnconfirmed {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&i18n::error_store_unconfirmed(&self.store))
    }
}

impl std::error::Error for StoreUnconfirmed {}

/// The localized lines describing `changes`, one per change, indented below
/// the line that introduces them.
pub fn change_lines(changes: &Changes) -> Vec<String> {
    let mut lines = vec![];
    for recipient in &changes.added {
        lines.push(i18n::store_changed_recipient_added(&describe(recipient)));
    }
    for public_key in &changes.removed {
        lines.push(i18n::store_changed_recipient_removed(&abbreviate(
            public_key,
        )));
    }
    match changes.store_key {
        Some(StoreKeyChange::Missing) => lines.push(i18n::store_changed_store_key_missing()),
        Some(StoreKeyChange::Replaced) => lines.push(i18n::store_changed_store_key_replaced()),
        None => {}
    }
    if let Some((pinned, found)) = changes.rolled_back {
        lines.push(i18n::store_changed_rolled_back(
            &pinned.to_string(),
            &found.to_string(),
        ));
    }
    lines.into_iter().map(|line| format!("  {line}")).collect()
}

/// A recipient as messages name it: its name and abbreviated key.
pub fn describe(recipient: &Recipient) -> String {
    let key = abbreviate(&recipient.public_key);
    if recipient.name.is_empty() {
        key
    } else {
        format!("{} ({key})", recipient.name)
    }
}

/// The directory holding the pins.
fn pins_dir() -> Option<PathBuf> {
    #[cfg(test)]
    {
        Some(std::env::temp_dir().join(format!("pasejo-unit-pins-{}", std::process::id())))
    }
    #[cfg(not(test))]
    {
        crate::cli::data_dir::local_data_dir().map(|dir| dir.join("pins"))
    }
}

/// The pin file of the store at `store_path`.
fn pin_path(store_path: &Path) -> Option<PathBuf> {
    let digest = Sha256::digest(store_path.as_os_str().as_encoded_bytes());
    let name = digest.iter().fold(String::new(), |mut name, byte| {
        let _ = write!(name, "{byte:02x}");
        name
    });
    pins_dir().map(|dir| dir.join(format!("{name}.toml")))
}

/// The pin file of the store at `store_path`, if this device keeps one.
///
/// # Errors
///
/// Fails when the file exists but cannot be read or parsed.
pub fn load(store_path: &Path) -> Result<Option<PinFile>> {
    let Some(path) = pin_path(store_path) else {
        return Ok(None);
    };
    match std::fs::read_to_string(&path) {
        Ok(text) => toml::from_str(&text)
            .map(Some)
            .with_context(|| i18n::error_pin_unreadable(&path.display().to_string())),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => {
            Err(error).with_context(|| i18n::error_pin_unreadable(&path.display().to_string()))
        }
    }
}

/// Replaces the pin file of the store at `store_path` with what `change`
/// makes of it, under the pin file's lock. `None` leaves it as it is.
fn update(
    store_path: &Path,
    change: impl FnOnce(Option<PinFile>) -> Option<PinFile>,
) -> Result<()> {
    let Some(path) = pin_path(store_path) else {
        return Ok(());
    };
    let unwritable = || i18n::error_pin_unwritable(&path.display().to_string());
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).with_context(unwritable)?;
    }
    let lock = File::options()
        .create(true)
        .truncate(false)
        .write(true)
        .open(path.with_extension("lock"))
        .with_context(unwritable)?;
    lock.lock().with_context(unwritable)?;
    if let Some(file) = change(load(store_path)?) {
        let text = toml::to_string(&file).with_context(unwritable)?;
        atomic_write::write(&path, text.as_bytes()).with_context(unwritable)?;
    }
    Ok(())
}

/// Checks `store`, decrypted from the store `name` at `store_path`, against
/// its pin. A store this device never pinned is pinned as found. The caller
/// holds the store lock since before it read the file.
///
/// # Errors
///
/// Returns [`StoreChanged`] for a store that changed against its pin,
/// [`StoreUnconfirmed`] for a store whose first contact nobody confirmed,
/// and an error when the pin cannot be read or written.
pub fn verify(name: &str, store_path: &Path, store: &PasswordStore) -> Result<()> {
    verify_seen(name, store_path, load(store_path)?.as_ref(), store)
}

/// [`verify`] against `seen`, the pin file as it was when the store file was
/// read. The pin moves to the state found only while it still is `seen`: a
/// write that finished meanwhile pinned a newer state.
///
/// # Errors
///
/// The errors of [`verify`].
pub fn verify_seen(
    name: &str,
    store_path: &Path,
    seen: Option<&PinFile>,
    store: &PasswordStore,
) -> Result<()> {
    if seen.is_some_and(|file| file.first_contact) {
        return Err(StoreUnconfirmed {
            store: name.to_owned(),
        }
        .into());
    }
    let found = Pin::of(store);
    if let Some(pin) = seen.and_then(|file| file.pin.as_ref()) {
        if let Err(changes) = integrity::check(pin, store) {
            return Err(StoreChanged {
                store: name.to_owned(),
                changes,
                in_merge: false,
            }
            .into());
        }
        if *pin == found {
            return Ok(());
        }
    }
    update(store_path, |current| {
        (current.as_ref() == seen).then(|| PinFile {
            path: store_path.display().to_string(),
            pin: Some(found),
            ..current.unwrap_or_default()
        })
    })
}

/// Checks the two versions a merge of the store `name` at `store_path`
/// combines, against the pin and their common `ancestor`
/// ([`integrity::check_in_merge`]), or against a refused version the person
/// acknowledged since. Both are checked, because git hands its merge driver
/// this device's commit as the other version during a rebase. A refusal is
/// remembered for `store ack`.
///
/// # Errors
///
/// Returns [`StoreChanged`] when a version changed in ways none of them
/// accounts for, and [`StoreUnconfirmed`] for a store whose first contact
/// nobody confirmed.
pub fn verify_merge(
    name: &str,
    store_path: &Path,
    ancestor: &PasswordStore,
    current: &PasswordStore,
    other: &PasswordStore,
) -> Result<()> {
    let Some(file) = load(store_path)? else {
        return Ok(());
    };
    if file.first_contact {
        return Err(StoreUnconfirmed {
            store: name.to_owned(),
        }
        .into());
    }
    let Some(pin) = &file.pin else {
        return Ok(());
    };
    for (version, in_merge) in [(current, false), (other, true)] {
        let Err(changes) =
            integrity::check_in_merge(pin, &file.trusted_before_merge, ancestor, version)
        else {
            continue;
        };
        if file
            .accepted_other
            .as_ref()
            .is_some_and(|accepted| integrity::check(accepted, version).is_ok())
        {
            continue;
        }
        update(store_path, |current| {
            Some(PinFile {
                refused_other: Some(RefusedVersion {
                    pin: Pin::of(version),
                    recipients: entries(&version.recipients),
                }),
                ..current.unwrap_or_default()
            })
        })?;
        return Err(StoreChanged {
            store: name.to_owned(),
            changes,
            in_merge,
        }
        .into());
    }
    Ok(())
}

fn entries(recipients: &[Recipient]) -> Vec<RecipientEntry> {
    recipients
        .iter()
        .map(|recipient| RecipientEntry {
            name: recipient.name.clone(),
            public_key: recipient.public_key.clone(),
        })
        .collect()
}

/// A copy of `store` ready to be written to `store_path`: with a store key,
/// and a generation above both the store's and the pinned one.
///
/// # Errors
///
/// Fails when the pin cannot be read.
pub fn prepare(store_path: &Path, store: &PasswordStore) -> Result<PasswordStore> {
    let pinned = load(store_path)?
        .and_then(|file| file.pin)
        .map_or(0, |pin| pin.generation);
    let mut prepared = store.clone();
    integrity::prepare_write(&mut prepared, pinned);
    Ok(prepared)
}

/// Pins `store` as the state of the store at `store_path`, which this device
/// just wrote. An acknowledged version stays accepted for the merge that is
/// still to come.
///
/// # Errors
///
/// Fails when the pin cannot be written.
pub fn record(store_path: &Path, store: &PasswordStore) -> Result<()> {
    update(store_path, |current| {
        Some(PinFile {
            path: store_path.display().to_string(),
            first_contact: false,
            pin: Some(Pin::of(store)),
            trusted_before_merge: vec![],
            ..current.unwrap_or_default()
        })
    })
}

/// Pins `store`, which this device just merged. The merge used up what the
/// person accepted for it. Recipients the pin listed and `store` lacks stay
/// known until the next ordinary write.
///
/// # Errors
///
/// Fails when the pin cannot be written.
pub fn record_merge(store_path: &Path, store: &PasswordStore) -> Result<()> {
    update(store_path, |current| {
        let merged = Pin::of(store);
        let file = current.unwrap_or_default();
        let mut trusted = file.trusted_before_merge;
        trusted.extend(file.pin.into_iter().flat_map(|pin| pin.recipients));
        trusted.retain(|key| !merged.recipients.contains(key));
        trusted.sort();
        trusted.dedup();
        Some(PinFile {
            path: store_path.display().to_string(),
            pin: Some(merged),
            trusted_before_merge: trusted,
            ..PinFile::default()
        })
    })
}

/// Pins `store` as the only state this device trusts, forgetting what the
/// pin file holds about merges: the person who acknowledged a store file saw
/// nothing else.
///
/// # Errors
///
/// Fails when the pin cannot be written.
pub fn replace(store_path: &Path, store: &PasswordStore) -> Result<()> {
    update(store_path, |_| {
        Some(PinFile {
            path: store_path.display().to_string(),
            pin: Some(Pin::of(store)),
            ..PinFile::default()
        })
    })
}

/// Marks the store at `store_path` as registered from an existing file, so
/// every flow refuses it until the person confirms its recipients. Answers
/// whether it waits for that: a store this device has pinned already keeps
/// its pin.
///
/// # Errors
///
/// Fails when the pin cannot be read or written.
pub fn mark_first_contact(store_path: &Path) -> Result<bool> {
    let mut waits = false;
    update(store_path, |current| {
        waits = current.as_ref().is_none_or(|file| file.pin.is_none());
        waits.then(|| PinFile {
            path: store_path.display().to_string(),
            first_contact: true,
            ..PinFile::default()
        })
    })?;
    Ok(waits)
}

/// Forgets the pin of the store at `store_path`, for `store remove`.
pub fn forget(store_path: &Path) {
    if let Some(path) = pin_path(store_path) {
        drop(std::fs::remove_file(path));
    }
}

/// What `store ack` would adopt for the store at `store_path`, whose file
/// decrypted to `store`.
#[derive(Debug)]
pub enum Pending {
    /// Nothing differs from the pin.
    Nothing,
    /// The store has never been confirmed: every recipient is new.
    FirstContact,
    /// The store file changed against the pin.
    Changed(Changes),
    /// The store file matches the pin, but a merge refused another version
    /// of it, whose state this names.
    RefusedOther(Changes, Pin),
}

/// What `store ack` would adopt.
///
/// # Errors
///
/// Fails when the pin cannot be read.
pub fn pending(store_path: &Path, store: &PasswordStore) -> Result<Pending> {
    let Some(file) = load(store_path)? else {
        return Ok(Pending::Nothing);
    };
    if file.first_contact {
        return Ok(Pending::FirstContact);
    }
    let Some(pin) = &file.pin else {
        return Ok(Pending::Nothing);
    };
    if let Err(changes) = integrity::check(pin, store) {
        return Ok(Pending::Changed(changes));
    }
    if let Some(refused) = file.refused_other {
        let recipients: Vec<Recipient> = refused
            .recipients
            .iter()
            .map(|entry| Recipient {
                name: entry.name.clone(),
                public_key: entry.public_key.clone(),
            })
            .collect();
        if let Err(changes) = integrity::compare(pin, &refused.pin, &recipients) {
            return Ok(Pending::RefusedOther(changes, refused.pin));
        }
    }
    Ok(Pending::Nothing)
}

/// Adopts `pending`, which the person saw: pins `store` as found, or accepts
/// the refused other version for the next merge.
///
/// # Errors
///
/// Fails when the pin cannot be read or written.
pub fn acknowledge(store_path: &Path, store: &PasswordStore, pending: Pending) -> Result<()> {
    match pending {
        Pending::Nothing => Ok(()),
        Pending::FirstContact | Pending::Changed(_) => replace(store_path, store),
        Pending::RefusedOther(_, accepted) => update(store_path, |current| {
            Some(PinFile {
                accepted_other: Some(accepted),
                refused_other: None,
                ..current.unwrap_or_default()
            })
        }),
    }
}

#[cfg(test)]
mod tests {
    use pasejo_store::StoreKey;

    use super::*;

    fn store(key: u8, generation: u64, recipients: &[&str]) -> PasswordStore {
        let mut store = PasswordStore::default();
        store.recipients = recipients
            .iter()
            .map(|key| Recipient {
                name: String::from("someone"),
                public_key: (*key).to_owned(),
            })
            .collect();
        store.store_key = Some(StoreKey::from_bytes([key; 32]));
        store.generation = generation;
        store
    }

    fn pinned_generation(path: &Path) -> u64 {
        load(path).unwrap().unwrap().pin.unwrap().generation
    }

    #[test]
    fn a_reader_that_decrypts_late_neither_fails_nor_undoes_a_write() {
        let path = Path::new("/unit/late-reader");
        record(path, &store(1, 5, &["age1a"])).unwrap();
        let seen = load(path).unwrap();
        // Another process removes a recipient while the reader waits for a
        // touch.
        record(path, &store(2, 7, &[])).unwrap();

        verify_seen("s", path, seen.as_ref(), &store(1, 6, &["age1a"])).unwrap();

        assert_eq!(pinned_generation(path), 7);
        assert!(verify("s", path, &store(1, 6, &["age1a"])).is_err());
    }

    #[test]
    fn a_newer_version_moves_the_pin_and_an_older_one_fails() {
        let path = Path::new("/unit/advance");
        verify("s", path, &store(1, 5, &["age1a"])).unwrap();
        verify("s", path, &store(1, 8, &["age1a"])).unwrap();
        assert_eq!(pinned_generation(path), 8);
        assert!(verify("s", path, &store(1, 7, &["age1a"])).is_err());
    }

    #[test]
    fn a_pinned_store_added_again_keeps_its_pin() {
        let path = Path::new("/unit/added-twice");
        assert!(mark_first_contact(path).unwrap());
        assert!(mark_first_contact(path).unwrap());
        replace(path, &store(1, 1, &["age1a"])).unwrap();
        assert!(!mark_first_contact(path).unwrap());
        assert_eq!(pinned_generation(path), 1);
    }

    #[test]
    fn acknowledging_a_changed_file_does_not_accept_a_refused_other_version() {
        let path = Path::new("/unit/refused-stays-refused");
        let ancestor = store(1, 1, &["age1a"]);
        let forged = store(9, 2, &["age1a", "age1m"]);
        replace(path, &ancestor).unwrap();
        verify_merge("s", path, &ancestor, &ancestor, &forged).unwrap_err();

        let changed = store(3, 4, &["age1a"]);
        let shown = pending(path, &changed).unwrap();
        assert!(matches!(shown, Pending::Changed(_)));
        acknowledge(path, &changed, shown).unwrap();

        verify("s", path, &changed).unwrap();
        verify_merge("s", path, &ancestor, &changed, &forged).unwrap_err();
    }

    #[test]
    fn an_accepted_other_version_outlasts_a_write_and_ends_with_the_merge() {
        let path = Path::new("/unit/accepted");
        let ancestor = store(1, 1, &["age1a"]);
        let other = store(1, 2, &["age1a", "age1b"]);
        replace(path, &ancestor).unwrap();
        verify_merge("s", path, &ancestor, &ancestor, &other).unwrap_err();
        let shown = pending(path, &ancestor).unwrap();
        assert!(matches!(shown, Pending::RefusedOther(..)));
        acknowledge(path, &ancestor, shown).unwrap();
        assert!(matches!(
            pending(path, &ancestor).unwrap(),
            Pending::Nothing
        ));

        let mine = store(1, 2, &["age1a"]);
        record(path, &mine).unwrap();
        verify_merge("s", path, &ancestor, &mine, &other).unwrap();
        record_merge(path, &mine).unwrap();
        verify_merge("s", path, &ancestor, &mine, &other).unwrap_err();
    }

    #[test]
    fn recipients_pinned_before_a_run_of_merges_stay_known_until_a_write() {
        let path = Path::new("/unit/replayed-commits");
        let base = store(1, 1, &["age1a"]);
        let adds_b = store(1, 2, &["age1a", "age1b"]);
        record(path, &store(1, 3, &["age1a", "age1b", "age1c"])).unwrap();
        let upstream = store(1, 4, &["age1a"]);
        record_merge(path, &upstream).unwrap();
        verify_merge("s", path, &base, &upstream, &adds_b).unwrap();
        record_merge(path, &store(1, 5, &["age1a", "age1b"])).unwrap();
        assert_eq!(load(path).unwrap().unwrap().trusted_before_merge, ["age1c"]);

        record(path, &upstream).unwrap();
        verify_merge("s", path, &base, &upstream, &adds_b).unwrap_err();
    }

    #[test]
    fn a_merge_waits_for_an_unconfirmed_store() {
        let path = Path::new("/unit/merge-unconfirmed");
        mark_first_contact(path).unwrap();
        let version = store(1, 1, &["age1a"]);
        assert!(
            verify_merge("s", path, &version, &version, &version)
                .unwrap_err()
                .is::<StoreUnconfirmed>()
        );
    }
}
