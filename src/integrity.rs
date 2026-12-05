// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! The pinned state of each file store on this device: what the device saw
//! when it last read or wrote the store (see [`pasejo_store::integrity`]).
//!
//! Every file store flow checks the store it decrypted against the pin
//! ([`verify`]) and refuses a store that changed in ways no writer this device
//! trusts accounts for, until the person acknowledges the change with `store
//! ack`. Every write readies the store ([`prepare`]) and pins what it wrote
//! ([`record`]). A store this device never pinned is pinned as found, except
//! one `store add` registered from an existing file: its recipients wait for
//! the person's confirmation ([`mark_first_contact`]).
//!
//! The pins live in the local data directory (`pins/<SHA-256 of the store
//! path>.toml`), which is never synchronised with the store. Without a local
//! data directory nothing is pinned or checked.

use std::fmt::{self, Write as _};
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

fn save(store_path: &Path, file: &PinFile) -> Result<()> {
    let Some(path) = pin_path(store_path) else {
        return Ok(());
    };
    let display = path.display().to_string();
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).with_context(|| i18n::error_pin_unwritable(&display))?;
    }
    let text = toml::to_string(file).with_context(|| i18n::error_pin_unwritable(&display))?;
    atomic_write::write(&path, text.as_bytes())
        .with_context(|| i18n::error_pin_unwritable(&display))
}

/// Checks `store`, decrypted from the store `name` at `store_path`, against
/// its pin. A store this device never pinned is pinned as found.
///
/// # Errors
///
/// Returns [`StoreChanged`] for a store that changed against its pin,
/// [`StoreUnconfirmed`] for a store whose first contact nobody confirmed,
/// and an error when the pin cannot be read or written.
pub fn verify(name: &str, store_path: &Path, store: &PasswordStore) -> Result<()> {
    match load(store_path)? {
        None => record(store_path, store),
        Some(file) => match &file.pin {
            _ if file.first_contact => Err(StoreUnconfirmed {
                store: name.to_owned(),
            }
            .into()),
            None => record(store_path, store),
            Some(pin) => match integrity::check(pin, store) {
                Ok(()) => advance(store_path, file.clone(), store),
                Err(changes) => Err(StoreChanged {
                    store: name.to_owned(),
                    changes,
                    in_merge: false,
                }
                .into()),
            },
        },
    }
}

/// Moves the pin of a store that passed its check to the state found, so a
/// later version older than this one fails, keeping what the pin file holds
/// about merges.
fn advance(store_path: &Path, mut file: PinFile, store: &PasswordStore) -> Result<()> {
    let found = Pin::of(store);
    if file.pin.as_ref() == Some(&found) {
        return Ok(());
    }
    file.pin = Some(found);
    save(store_path, &file)
}

/// Checks `other`, the version a merge of the store `name` at `store_path`
/// takes in, against the pin, or against a refused version the person
/// acknowledged since. A refusal is remembered for `store ack`.
///
/// # Errors
///
/// Returns [`StoreChanged`] when `other` changed in ways neither accounts
/// for.
pub fn verify_other(name: &str, store_path: &Path, other: &PasswordStore) -> Result<()> {
    let Some(mut file) = load(store_path)? else {
        return Ok(());
    };
    let Some(pin) = file.pin.clone() else {
        return Ok(());
    };
    let accepted = file
        .accepted_other
        .as_ref()
        .is_some_and(|accepted| integrity::check(accepted, other).is_ok());
    match integrity::check(&pin, other) {
        Ok(()) => Ok(()),
        Err(_) if accepted => Ok(()),
        Err(changes) => {
            file.refused_other = Some(RefusedVersion {
                pin: Pin::of(other),
                recipients: entries(&other.recipients),
            });
            save(store_path, &file)?;
            Err(StoreChanged {
                store: name.to_owned(),
                changes,
                in_merge: true,
            }
            .into())
        }
    }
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
/// just wrote or the person just trusted.
///
/// # Errors
///
/// Fails when the pin cannot be written.
pub fn record(store_path: &Path, store: &PasswordStore) -> Result<()> {
    save(
        store_path,
        &PinFile {
            path: store_path.display().to_string(),
            first_contact: false,
            pin: Some(Pin::of(store)),
            accepted_other: None,
            refused_other: None,
        },
    )
}

/// Marks the store at `store_path` as registered from an existing file, so
/// every flow refuses it until the person confirms its recipients.
///
/// # Errors
///
/// Fails when the pin cannot be written.
pub fn mark_first_contact(store_path: &Path) -> Result<()> {
    save(
        store_path,
        &PinFile {
            path: store_path.display().to_string(),
            first_contact: true,
            ..PinFile::default()
        },
    )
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
    /// of it.
    RefusedOther(Changes),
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
    if let Some(refused) = &file.refused_other {
        let mut other = PasswordStore::default();
        other.recipients = refused
            .recipients
            .iter()
            .map(|entry| Recipient {
                name: entry.name.clone(),
                public_key: entry.public_key.clone(),
            })
            .collect();
        let mut changes = integrity::check(pin, &other).err().unwrap_or(Changes {
            added: vec![],
            removed: vec![],
            store_key: None,
            rolled_back: None,
        });
        changes.store_key = match (pin.store_key, refused.pin.store_key) {
            (Some(pinned), Some(found)) if pinned != found => Some(StoreKeyChange::Replaced),
            (Some(_), None) => Some(StoreKeyChange::Missing),
            _ => None,
        };
        changes.rolled_back = (refused.pin.generation < pin.generation)
            .then_some((pin.generation, refused.pin.generation));
        return Ok(Pending::RefusedOther(changes));
    }
    Ok(Pending::Nothing)
}

/// Adopts what [`pending`] found: pins `store` as found, and accepts a
/// refused other version for the next merge.
///
/// # Errors
///
/// Fails when the pin cannot be read or written.
pub fn acknowledge(store_path: &Path, store: &PasswordStore) -> Result<()> {
    let refused = load(store_path)?.and_then(|file| file.refused_other);
    record(store_path, store)?;
    if let Some(refused) = refused
        && let Some(mut file) = load(store_path)?
    {
        file.accepted_other = Some(refused.pin);
        save(store_path, &file)?;
    }
    Ok(())
}
