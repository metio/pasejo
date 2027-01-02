// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! Store files the app reads and writes without a server: the age-encrypted
//! store file of the CLI, opened through the platform's document picker.
//!
//! The app passes the file's bytes in and writes the bytes a save returns;
//! the core never touches the file. Each open store keeps the bytes it last
//! read or wrote (the base). A save of a file that still holds the base
//! encrypts the edited store to its recipients, which needs no private key.
//! A file that changed meanwhile is decrypted and merged three ways against
//! the base, which needs the device's key; conflicts write nothing.
//!
//! A store opened with [`FileStores::open_pinned`] or made by
//! [`FileStores::create`] is checked against the pinned store state the app
//! keeps for it ([`pasejo_store::integrity`]): a file whose recipients,
//! store key or generation changed in ways no save of this device accounts
//! for is neither opened, refreshed nor merged until the person
//! acknowledges it ([`FileStores::acknowledge`]).

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard};

use pasejo_client::store::Kind;
use pasejo_protocol::passkey::{self, Passkey};
use pasejo_protocol::store::{ObjectPlain, StoreSettings};
use pasejo_store::integrity::{self, Changes, Pin, StoreKeyChange};
use pasejo_store::merge::{Conflict, EntryKind, merge_stores};
use pasejo_store::recipient::{
    ParsedRecipient, Protection, RecipientError, encryption_recipients, mixed_protection,
    parse_recipient, protection,
};
use pasejo_store::{OneTimePassword, OneTimePasswordType, PasswordStore};
use zeroize::Zeroizing;

use crate::device::StoreView;
use crate::error::{FileRefusal, MobileError, PasskeyRefusal};
use crate::fill::{
    self, DomainVerifier, FillCredential, FillRequest, HotpFill, QueryResult, Source,
};
use crate::google::{self, CsvExport, CsvImportOutcome, CsvImportPreview};
use crate::keys::{DecryptionIdentity, Shared};
use crate::otp::{TotpCode, now_seconds, totp_at, totp_text_at};

mod provider;

pub use provider::{PasskeyCaller, PasskeyOffer};

/// An entry both the file and this device changed differently since the
/// device last read it.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FileConflict {
    /// `recipient`, `secret` or `otp`.
    pub kind: String,
    /// The entry's name, or the recipient's public key.
    pub name: String,
}

/// What a save asks the app to do.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum SaveOutcome {
    /// Nothing changed since the last read or write.
    Unchanged,
    /// Write these bytes to the file, then report them with
    /// [`FileStores::committed`].
    Write { bytes: Vec<u8> },
    /// The file changed since the device read it; merging needs the
    /// device's key, so save again with an identity.
    NeedsIdentity,
    /// The file and the device changed these entries differently. Nothing
    /// is written.
    Conflicts { conflicts: Vec<FileConflict> },
    /// The store lists a recipient this device cannot encrypt to, such as
    /// a plugin other than age-plugin-yubikey. Nothing is written.
    Unwritable { recipient: String },
    /// The file of a pinned store changed in ways no save of this device
    /// accounts for. Nothing is written; [`FileStores::acknowledge`] trusts
    /// the file as it is.
    StoreChanged { change: StoreChange },
}

/// How the file of a pinned store differs from its pin.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct StoreChange {
    /// Recipients the file lists that the pin does not.
    pub added: Vec<ChangedRecipient>,
    /// Public keys the pin lists that the file does not.
    pub removed: Vec<String>,
    /// The file carries no store key although the pin names one.
    pub store_key_missing: bool,
    /// The file carries another store key than the pinned one.
    pub store_key_replaced: bool,
    /// The pinned generation, when the file is older than it.
    pub rolled_back_from: Option<u64>,
    /// The file's generation, when it is older than the pinned one.
    pub rolled_back_to: Option<u64>,
}

/// A recipient a changed file added.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ChangedRecipient {
    pub name: String,
    pub public_key: String,
}

fn parse_pin(pin: &str) -> Result<Pin, FileRefusal> {
    serde_json::from_str(pin).map_err(|_| FileRefusal::PinUnreadable)
}

impl From<Changes> for StoreChange {
    fn from(changes: Changes) -> Self {
        Self {
            added: changes
                .added
                .iter()
                .map(|recipient| ChangedRecipient {
                    name: recipient.name.clone(),
                    public_key: recipient.public_key.clone(),
                })
                .collect(),
            removed: changes.removed,
            store_key_missing: changes.store_key == Some(StoreKeyChange::Missing),
            store_key_replaced: changes.store_key == Some(StoreKeyChange::Replaced),
            rolled_back_from: changes.rolled_back.map(|(pinned, _)| pinned),
            rolled_back_to: changes.rolled_back.map(|(_, found)| found),
        }
    }
}

/// What [`FileStores::open_pinned`] found.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum PinnedOpen {
    /// The file passed its pin and is open.
    Opened { view: StoreView },
    /// The app holds no pin for the file: show these recipients and call
    /// [`FileStores::acknowledge`] once the person trusts them. Nothing is
    /// open.
    FirstContact { recipients: Vec<ChangedRecipient> },
    /// The file changed against its pin: show the change and call
    /// [`FileStores::acknowledge`] once the person trusts it. Nothing is
    /// open.
    Changed { change: StoreChange },
}

struct OpenFile {
    label: String,
    /// The bytes last read from or written to the file.
    base_bytes: Vec<u8>,
    /// The store those bytes hold.
    base: PasswordStore,
    /// The store with this device's edits.
    store: PasswordStore,
    edited: bool,
    /// The bytes and store of a save the app has not reported as written.
    pending: Option<(Vec<u8>, PasswordStore)>,
    /// The HOTP codes of counters advanced in the edits, by entry name,
    /// held back until a save of the advanced counters is written.
    held: BTreeMap<String, Zeroizing<String>>,
    /// The HOTP codes whose advanced counters are written.
    released: BTreeMap<String, Zeroizing<String>>,
    /// This device's own recipient, which stays in the store so the device
    /// can read what it writes.
    device: String,
    /// The pinned store state, for a store whose integrity is checked.
    pin: Option<Pin>,
}

impl OpenFile {
    fn view(&self, id: &str) -> StoreView {
        StoreView {
            id: id.to_owned(),
            label: self.label.clone(),
            secrets: self.store.secrets.keys().cloned().collect(),
            otp: self.store.otp.keys().cloned().collect(),
            writable: unwritable(&self.store, &self.device).is_none(),
        }
    }

    /// The store for an edit of its entries, refused while it lists a
    /// recipient this device cannot encrypt to: no save of the edit could
    /// be written. [`StoreView::writable`] reads the same check. Recipient
    /// edits go through [`Self::edit`] alone, since removing the
    /// unsupported recipient is what makes the store writable again.
    fn edit_entries(&mut self) -> Result<&mut PasswordStore, MobileError> {
        if unwritable(&self.store, &self.device).is_some() {
            return Err(FileRefusal::ReadOnly.into());
        }
        self.edit()
    }

    fn edit(&mut self) -> Result<&mut PasswordStore, MobileError> {
        if self.pending.is_some() {
            return Err(FileRefusal::SaveNotWritten.into());
        }
        self.edited = true;
        Ok(&mut self.store)
    }

    /// Advances HOTP entry `name`'s counter in the edits and holds back the
    /// code at the counter it leaves.
    fn advance_hotp(&mut self, name: &str) -> Result<(), MobileError> {
        let current = self.otp(name)?;
        if current.otp_type != OneTimePasswordType::Hotp {
            return Err(FileRefusal::NotHotp.into());
        }
        let mut next = current.clone();
        let code = next
            .generate()
            .map_err(|_| MobileError::from(FileRefusal::OneTimePasswordInvalid))?;
        let digits = usize::from(next.digits);
        self.edit_entries()?.otp.insert(name.to_owned(), next);
        self.released.remove(name);
        self.held
            .insert(name.to_owned(), Zeroizing::new(format!("{code:0digits$}")));
        Ok(())
    }

    fn secret(&self, name: &str) -> Result<&String, MobileError> {
        self.store.secrets.get(name).ok_or(MobileError::NotFound)
    }

    fn otp(&self, name: &str) -> Result<&OneTimePassword, MobileError> {
        self.store.otp.get(name).ok_or(MobileError::NotFound)
    }
}

/// A passkey of a store file, as a list may show it.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FilePasskey {
    pub name: String,
    /// The relying party the passkey signs in to, a domain.
    pub rp_id: String,
    pub user_name: String,
    pub user_display_name: String,
    /// The credential identifier, base64url, which relying parties list in
    /// `allowCredentials` and `excludeCredentials`.
    pub credential_id: String,
    /// The COSE identifier of the algorithm the passkey signs with.
    pub algorithm: i64,
    /// Whether that algorithm resists a quantum adversary.
    pub post_quantum: bool,
}

/// A recipient of a store file.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FileRecipient {
    pub name: String,
    pub public_key: String,
    /// Whether this is the device's own recipient.
    pub device: bool,
    /// Whether this device can encrypt to it.
    pub supported: bool,
}

/// The store files this device has open. Every call runs alone.
#[derive(uniffi::Object)]
pub struct FileStores {
    files: Mutex<BTreeMap<String, OpenFile>>,
    /// Whether the policy of the organization this device is signed in to
    /// allows file stores; `true` while it is signed in to none.
    allowed: Mutex<bool>,
    /// Whether that policy allows exports; `true` while it is signed in to
    /// none.
    exports: Mutex<bool>,
    /// Registrations of passkeys created for a relying party, by store and
    /// name, released once the save holding the passkey is written.
    created: Mutex<BTreeMap<(String, String), provider::Created>>,
}

impl FileStores {
    /// Keeps store `id` open with `written` pending on top of `base`.
    fn keep_pending(
        &self,
        id: String,
        label: String,
        base: Vec<u8>,
        written: Vec<u8>,
        identity: &Arc<DecryptionIdentity>,
        pin: Option<Pin>,
    ) -> Result<StoreView, MobileError> {
        let base_store = decrypt(&base, identity)?;
        let store = decrypt(&written, identity)?;
        if let Some(pin) = &pin {
            integrity::check(pin, &base_store).map_err(|_| FileRefusal::StoreChanged)?;
        }
        let opened = OpenFile {
            label,
            base_bytes: base,
            pin: pin.map(|_| Pin::of(&base_store)),
            base: base_store,
            store: store.clone(),
            edited: true,
            pending: Some((written, store)),
            held: BTreeMap::new(),
            released: BTreeMap::new(),
            device: identity.recipient(),
        };
        let view = opened.view(&id);
        self.lock_files().insert(id, opened);
        Ok(view)
    }

    fn keep(
        &self,
        id: String,
        label: String,
        bytes: Vec<u8>,
        store: PasswordStore,
        device: String,
        pin: Option<Pin>,
    ) -> StoreView {
        let opened = OpenFile {
            label,
            base_bytes: bytes,
            base: store.clone(),
            store,
            edited: false,
            pending: None,
            held: BTreeMap::new(),
            released: BTreeMap::new(),
            device,
            pin,
        };
        let view = opened.view(&id);
        self.lock_files().insert(id, opened);
        view
    }

    /// Adds `passkey` to the edits of store `id` under `name`. The store must
    /// accept passkeys, which a store more than one recipient reads does
    /// only when its setting allows them. Answers whether the store held
    /// edits before, for [`Self::discard_passkey`].
    pub(crate) fn add_passkey(
        &self,
        id: &str,
        name: &str,
        passkey: Passkey,
    ) -> Result<bool, MobileError> {
        self.require_allowed()?;
        if name.trim().is_empty() {
            return Err(FileRefusal::NameMissing.into());
        }
        let mut files = self.lock_files();
        let opened = file(&mut files, id)?;
        if opened.store.passkeys.contains_key(name) {
            return Err(FileRefusal::NameTaken.into());
        }
        if !opened.store.accepts_passkeys() {
            return Err(PasskeyRefusal::StoreRefuses.into());
        }
        let edited = opened.edited;
        opened
            .edit_entries()?
            .passkeys
            .insert(name.to_owned(), passkey);
        drop(files);
        Ok(edited)
    }

    /// Takes the passkey [`Self::add_passkey`] added back out of the edits,
    /// when the account it was created for did not come about. `edited`
    /// is what [`Self::add_passkey`] answered.
    pub(crate) fn discard_passkey(&self, id: &str, name: &str, edited: bool) {
        let mut files = self.lock_files();
        if let Ok(opened) = file(&mut files, id)
            && opened.pending.is_none()
        {
            opened.store.passkeys.remove(name);
            opened.edited = edited;
        }
    }

    /// The credential identifier of the passkey `name` in what store `id`
    /// last read or wrote, which edits and unwritten saves do not change.
    pub(crate) fn saved_passkey(
        &self,
        id: &str,
        name: &str,
    ) -> Result<Option<String>, MobileError> {
        self.require_allowed()?;
        let mut files = self.lock_files();
        Ok(file(&mut files, id)?
            .base
            .passkeys
            .get(name)
            .map(|passkey| passkey.credential_id.clone()))
    }

    /// The passkey `name` of store `id`.
    pub(crate) fn passkey(&self, id: &str, name: &str) -> Result<Passkey, MobileError> {
        self.require_allowed()?;
        let mut files = self.lock_files();
        file(&mut files, id)?
            .store
            .passkeys
            .get(name)
            .cloned()
            .ok_or(MobileError::NotFound)
    }

    /// Refuses while the organization's policy forbids file stores.
    fn require_allowed(&self) -> Result<(), MobileError> {
        if *self
            .allowed
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
        {
            Ok(())
        } else {
            Err(MobileError::Policy {
                denial: crate::policy::PolicyDenial {
                    key: "file_stores_allowed".into(),
                    reason: crate::policy::PolicyReason::Forbidden,
                    source: None,
                },
            })
        }
    }

    fn lock_files(&self) -> MutexGuard<'_, BTreeMap<String, OpenFile>> {
        self.files
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn lock_created(&self) -> MutexGuard<'_, BTreeMap<(String, String), provider::Created>> {
        self.created
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

/// The open file `id`; `Locked` when nothing is open.
fn file<'a>(
    files: &'a mut BTreeMap<String, OpenFile>,
    id: &str,
) -> Result<&'a mut OpenFile, MobileError> {
    if files.is_empty() {
        return Err(MobileError::Locked);
    }
    files.get_mut(id).ok_or(MobileError::NotFound)
}

fn decrypt(bytes: &[u8], identity: &Arc<DecryptionIdentity>) -> Result<PasswordStore, MobileError> {
    let identities: Vec<Box<dyn age::Identity>> = vec![Box::new(Shared(Arc::clone(identity)))];
    pasejo_store::decrypt_store(bytes, &identities).map_err(|error| {
        identity.take_failure().unwrap_or_else(|| match error {
            pasejo_store::Error::Decrypt(age::DecryptError::NoMatchingKeys) => {
                MobileError::NotARecipient
            }
            _ => FileRefusal::NotAStoreFile.into(),
        })
    })
}

fn conflict(conflict: Conflict) -> FileConflict {
    let kind = match conflict.kind {
        EntryKind::Recipient => "recipient",
        EntryKind::Secret => "secret",
        EntryKind::OneTimePassword => "otp",
        EntryKind::Passkey => "passkey",
    };
    FileConflict {
        kind: kind.to_owned(),
        name: conflict.name,
    }
}

/// The value of the entry of `kind` named `name` in `store`.
fn object_in(store: &PasswordStore, kind: Kind, name: &str) -> Option<ObjectPlain> {
    match kind {
        Kind::Secret => store.secrets.get(name).map(|secret| ObjectPlain::Secret {
            secret: secret.clone(),
        }),
        Kind::Otp => store.otp.get(name).map(|otp| ObjectPlain::Otp {
            otp: otp.to_params(),
        }),
        Kind::Passkey => store
            .passkeys
            .get(name)
            .map(|passkey| ObjectPlain::Passkey {
                passkey: passkey.clone(),
            }),
    }
}

/// The first recipient of `store` this device, whose own recipient is
/// `device`, cannot encrypt to.
fn unwritable(store: &PasswordStore, device: &str) -> Option<String> {
    match encryption_recipients(&store.recipients) {
        Ok(_) => None,
        Err(RecipientError::Unsupported(unsupported)) => Some(unsupported.public_key),
        Err(RecipientError::Invalid { public_key }) => Some(public_key),
        // age refuses to combine post-quantum and classic keys, so the
        // recipient of the other kind than the device's own is the one it
        // cannot encrypt to alongside it.
        Err(RecipientError::MixedProtection {
            post_quantum,
            classic,
        }) => Some(if protection(device) == Some(Protection::PostQuantum) {
            classic
        } else {
            post_quantum
        }),
    }
}

/// The entry operations [`crate::transfer`] runs on a store file. They
/// change the edits, which the app saves as it saves every other edit.
#[allow(clippy::significant_drop_tightening)]
impl FileStores {
    pub(crate) fn entry_value(
        &self,
        id: &str,
        kind: Kind,
        name: &str,
    ) -> Result<ObjectPlain, MobileError> {
        let mut files = self.lock_files();
        object_in(&file(&mut files, id)?.store, kind, name).ok_or(MobileError::NotFound)
    }

    pub(crate) fn entry_exists(
        &self,
        id: &str,
        kind: Kind,
        name: &str,
    ) -> Result<bool, MobileError> {
        let mut files = self.lock_files();
        Ok(object_in(&file(&mut files, id)?.store, kind, name).is_some())
    }

    /// Refuses as every edit of the store's entries refuses, without
    /// editing anything.
    pub(crate) fn entries_writable(&self, id: &str) -> Result<(), MobileError> {
        let mut files = self.lock_files();
        let opened = file(&mut files, id)?;
        if unwritable(&opened.store, &opened.device).is_some() {
            return Err(FileRefusal::ReadOnly.into());
        }
        if opened.pending.is_some() {
            return Err(FileRefusal::SaveNotWritten.into());
        }
        Ok(())
    }

    pub(crate) fn entry_write(
        &self,
        id: &str,
        name: &str,
        object: &ObjectPlain,
    ) -> Result<(), MobileError> {
        let mut files = self.lock_files();
        let opened = file(&mut files, id)?;
        match object {
            ObjectPlain::Secret { secret } => {
                opened
                    .edit_entries()?
                    .secrets
                    .insert(name.to_owned(), secret.clone());
            }
            ObjectPlain::Otp { otp } => {
                let otp = OneTimePassword::from_params(otp)
                    .map_err(|_| FileRefusal::OneTimePasswordInvalid)?;
                opened.edit_entries()?.otp.insert(name.to_owned(), otp);
                opened.held.remove(name);
                opened.released.remove(name);
            }
            ObjectPlain::Passkey { passkey } => {
                opened
                    .edit_entries()?
                    .passkeys
                    .insert(name.to_owned(), passkey.clone());
            }
        }
        Ok(())
    }

    pub(crate) fn entry_remove(&self, id: &str, kind: Kind, name: &str) -> Result<(), MobileError> {
        let mut files = self.lock_files();
        let opened = file(&mut files, id)?;
        if object_in(&opened.store, kind, name).is_none() {
            return Err(MobileError::NotFound);
        }
        let store = opened.edit_entries()?;
        match kind {
            Kind::Secret => drop(store.secrets.remove(name).map(Zeroizing::new)),
            Kind::Otp => drop(store.otp.remove(name)),
            Kind::Passkey => drop(store.passkeys.remove(name)),
        }
        Ok(())
    }

    /// Whether the file as last written holds `object` as the entry
    /// `name`: the base, which only [`Self::committed`] advances.
    pub(crate) fn entry_written(
        &self,
        id: &str,
        name: &str,
        object: &ObjectPlain,
    ) -> Result<bool, MobileError> {
        let kind = match object {
            ObjectPlain::Secret { .. } => Kind::Secret,
            ObjectPlain::Otp { .. } => Kind::Otp,
            ObjectPlain::Passkey { .. } => Kind::Passkey,
        };
        let mut files = self.lock_files();
        Ok(object_in(&file(&mut files, id)?.base, kind, name).as_ref() == Some(object))
    }

    /// The store's recipients as `(public key, name)`.
    pub(crate) fn store_readers(&self, id: &str) -> Result<Vec<(String, String)>, MobileError> {
        let mut files = self.lock_files();
        Ok(file(&mut files, id)?
            .store
            .recipients
            .iter()
            .map(|entry| (entry.public_key.clone(), entry.name.clone()))
            .collect())
    }
}

#[uniffi::export]
#[allow(clippy::needless_pass_by_value, clippy::significant_drop_tightening)]
impl FileStores {
    #[uniffi::constructor]
    #[must_use]
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            files: Mutex::new(BTreeMap::new()),
            allowed: Mutex::new(true),
            exports: Mutex::new(true),
            created: Mutex::new(BTreeMap::new()),
        })
    }

    /// Follows the effective policy of the organization this device is
    /// signed in to, as [`crate::Device::policy`] returns it, or none. While
    /// it forbids file stores, `open`, `create` and `save` are refused and
    /// the stores already open are locked; while it forbids exports,
    /// `export_google_csv` is refused.
    pub fn set_policy(&self, organization: Option<crate::policy::PolicyView>) {
        *self
            .exports
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = organization
            .as_ref()
            .is_none_or(|policy| policy.export_allowed);
        let allowed = organization.is_none_or(|policy| policy.file_stores_allowed);
        *self
            .allowed
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = allowed;
        if !allowed {
            self.lock();
        }
    }

    /// Decrypts the file's `bytes` with the device's key and keeps the store
    /// open under `id` until [`Self::lock`], replacing what `id` held.
    ///
    /// # Errors
    ///
    /// `NotARecipient` when the file is not encrypted to this device, a key
    /// error when `identity` refuses, and `Invalid` for bytes that are not a
    /// store file.
    pub fn open(
        &self,
        id: String,
        label: String,
        bytes: Vec<u8>,
        identity: Arc<DecryptionIdentity>,
    ) -> Result<StoreView, MobileError> {
        self.require_allowed()?;
        let device = identity.recipient();
        let store = decrypt(&bytes, &identity)?;
        Ok(self.keep(id, label, bytes, store, device, None))
    }

    /// [`Self::open`] for a store whose integrity is checked: `pin` is what
    /// [`Self::pin`] returned when the app last saw the store, or none on
    /// the first open. A file that passes is kept open and its pin moves to
    /// the file's state; otherwise nothing is open and the answer says what
    /// to show before [`Self::acknowledge`].
    ///
    /// # Errors
    ///
    /// The errors of [`Self::open`], and [`FileRefusal::PinUnreadable`] for
    /// a pin that does not parse.
    pub fn open_pinned(
        &self,
        id: String,
        label: String,
        bytes: Vec<u8>,
        identity: Arc<DecryptionIdentity>,
        pin: Option<String>,
    ) -> Result<PinnedOpen, MobileError> {
        self.require_allowed()?;
        let device = identity.recipient();
        let store = decrypt(&bytes, &identity)?;
        let Some(pin) = pin else {
            return Ok(PinnedOpen::FirstContact {
                recipients: store
                    .recipients
                    .iter()
                    .map(|recipient| ChangedRecipient {
                        name: recipient.name.clone(),
                        public_key: recipient.public_key.clone(),
                    })
                    .collect(),
            });
        };
        let pin = parse_pin(&pin)?;
        if let Err(changes) = integrity::check(&pin, &store) {
            return Ok(PinnedOpen::Changed {
                change: changes.into(),
            });
        }
        let found = Pin::of(&store);
        Ok(PinnedOpen::Opened {
            view: self.keep(id, label, bytes, store, device, Some(found)),
        })
    }

    /// Opens the file's `bytes` as store `id` and pins them as found, once
    /// the person trusted what [`Self::open_pinned`] showed.
    ///
    /// # Errors
    ///
    /// The errors of [`Self::open`].
    pub fn acknowledge(
        &self,
        id: String,
        label: String,
        bytes: Vec<u8>,
        identity: Arc<DecryptionIdentity>,
    ) -> Result<StoreView, MobileError> {
        self.require_allowed()?;
        let device = identity.recipient();
        let store = decrypt(&bytes, &identity)?;
        let pin = Pin::of(&store);
        Ok(self.keep(id, label, bytes, store, device, Some(pin)))
    }

    /// The pin of store `id` as JSON, for the app to keep and pass to
    /// [`Self::open_pinned`] next time; none for a store whose integrity is
    /// not checked. It changes when a file is opened, refreshed or reported
    /// written, so the app reads it after each of those.
    ///
    /// # Errors
    ///
    /// Fails while locked and for an unknown store.
    pub fn pin(&self, id: String) -> Result<Option<String>, MobileError> {
        let mut files = self.lock_files();
        let opened = file(&mut files, &id)?;
        Ok(opened
            .pin
            .as_ref()
            .map(|pin| serde_json::to_string(pin).unwrap_or_default()))
    }

    /// Creates an empty store encrypted to this device alone, named
    /// `device_name` among its recipients, and keeps it open under `id`.
    /// Returns the bytes for the app to write to the new file; a write that
    /// fails is followed by [`Self::close`].
    ///
    /// # Errors
    ///
    /// Fails when the device's recipient does not parse.
    pub fn create(
        &self,
        id: String,
        label: String,
        device_name: String,
        identity: Arc<DecryptionIdentity>,
    ) -> Result<Vec<u8>, MobileError> {
        self.require_allowed()?;
        let device = identity.recipient();
        let mut store = PasswordStore::default();
        store.recipients.push(pasejo_store::Recipient {
            name: device_name,
            public_key: device.clone(),
        });
        integrity::prepare_write(&mut store, 0);
        let recipients = encryption_recipients(&store.recipients)
            .map_err(|_| MobileError::key("the device's recipient does not parse"))?;
        let bytes = pasejo_store::encrypt_store(&store, &recipients)
            .map_err(|_| MobileError::from(FileRefusal::EncryptionFailed))?;
        let pin = Pin::of(&store);
        self.keep(id, label, bytes.clone(), store, device, Some(pin));
        Ok(bytes)
    }

    /// The recipients of store `id`, in the store's order.
    ///
    /// # Errors
    ///
    /// Fails while locked and for an unknown store.
    pub fn recipients(&self, id: String) -> Result<Vec<FileRecipient>, MobileError> {
        let mut files = self.lock_files();
        let opened = file(&mut files, &id)?;
        Ok(opened
            .store
            .recipients
            .iter()
            .map(|entry| FileRecipient {
                name: entry.name.clone(),
                public_key: entry.public_key.clone(),
                device: entry.public_key == opened.device,
                supported: matches!(
                    parse_recipient(&entry.public_key),
                    Ok(ParsedRecipient::Supported(_))
                ),
            })
            .collect())
    }

    /// Adds a recipient, which the next save encrypts to. Only recipients
    /// this device can encrypt to are accepted, so adding one never makes
    /// the store read-only.
    ///
    /// # Errors
    ///
    /// Fails while locked, for an unknown store, for a key that does not
    /// parse or that this device cannot encrypt to (a post-quantum key next
    /// to classic ones counts, since age refuses to combine them), for a key
    /// already listed and while a save is not written.
    pub fn add_recipient(
        &self,
        id: String,
        name: String,
        public_key: String,
    ) -> Result<(), MobileError> {
        let public_key = public_key.trim().to_owned();
        match parse_recipient(&public_key) {
            Ok(ParsedRecipient::Supported(_)) => {}
            Ok(ParsedRecipient::Unsupported(_)) => {
                return Err(FileRefusal::RecipientUnsupported.into());
            }
            Err(_) => return Err(FileRefusal::NotAKey.into()),
        }
        if name.trim().is_empty() {
            return Err(FileRefusal::NameMissing.into());
        }
        let mut files = self.lock_files();
        let opened = file(&mut files, &id)?;
        if opened
            .store
            .recipients
            .iter()
            .any(|entry| entry.public_key == public_key)
        {
            return Err(FileRefusal::RecipientListed.into());
        }
        // age encrypts a file to post-quantum or to classic recipients, never
        // to both, so a recipient that would mix them cannot be written to.
        if mixed_protection(
            opened
                .store
                .recipients
                .iter()
                .map(|entry| entry.public_key.as_str())
                .chain(std::iter::once(public_key.as_str())),
        )
        .is_some()
        {
            return Err(FileRefusal::RecipientUnsupported.into());
        }
        opened
            .edit()?
            .recipients
            .push(pasejo_store::Recipient { name, public_key });
        Ok(())
    }

    /// Removes a recipient; the next save no longer encrypts to it. Earlier
    /// versions of the file, such as copies and git history, stay readable
    /// with its key.
    ///
    /// # Errors
    ///
    /// Fails while locked, for an unknown store or recipient, for this
    /// device's own recipient and while a save is not written.
    pub fn remove_recipient(&self, id: String, public_key: String) -> Result<(), MobileError> {
        let mut files = self.lock_files();
        let opened = file(&mut files, &id)?;
        if public_key == opened.device {
            return Err(FileRefusal::DeviceRecipient.into());
        }
        if !opened
            .store
            .recipients
            .iter()
            .any(|entry| entry.public_key == public_key)
        {
            return Err(MobileError::NotFound);
        }
        let store = opened.edit()?;
        store
            .recipients
            .retain(|entry| entry.public_key != public_key);
        // The removed recipient knows the current store key; the next
        // version carries a fresh one.
        integrity::rotate_store_key(store);
        Ok(())
    }

    /// Replaces this device's own recipient with `identity`'s, keeping its
    /// name, so the next save encrypts to the new recipient instead of the
    /// old one and the device reads what it writes with `identity`. The app
    /// moves its store files this way when the device's keys move to a new
    /// identity. Until that save is written the file stays encrypted to the
    /// old recipient, so a save that has to merge what another device wrote
    /// meanwhile decrypts it with the identity the store was opened with.
    ///
    /// # Errors
    ///
    /// Fails while locked, for an unknown store, for a store that does not
    /// list this device, for a recipient this device cannot encrypt to,
    /// with [`FileRefusal::ClassicRecipients`] when the new recipient is
    /// post-quantum and the store lists classic recipients besides this
    /// device (age encrypts a file to one kind only), and while a save is
    /// not written.
    pub fn move_device(
        &self,
        id: String,
        identity: Arc<DecryptionIdentity>,
    ) -> Result<(), MobileError> {
        let public_key = identity.recipient();
        match parse_recipient(&public_key) {
            Ok(ParsedRecipient::Supported(_)) => {}
            _ => return Err(FileRefusal::RecipientUnsupported.into()),
        }
        let mut files = self.lock_files();
        let opened = file(&mut files, &id)?;
        if public_key == opened.device {
            return Ok(());
        }
        let old = opened.device.clone();
        if !opened
            .store
            .recipients
            .iter()
            .any(|entry| entry.public_key == old)
        {
            return Err(MobileError::NotFound);
        }
        if mixed_protection(
            opened
                .store
                .recipients
                .iter()
                .map(|entry| entry.public_key.as_str())
                .filter(|key| *key != old)
                .chain(std::iter::once(public_key.as_str())),
        )
        .is_some()
        {
            return Err(FileRefusal::ClassicRecipients.into());
        }
        let store = opened.edit()?;
        // A store that lists the new recipient already keeps that entry.
        if store
            .recipients
            .iter()
            .any(|entry| entry.public_key == public_key)
        {
            store.recipients.retain(|entry| entry.public_key != old);
        } else if let Some(entry) = store
            .recipients
            .iter_mut()
            .find(|entry| entry.public_key == old)
        {
            entry.public_key.clone_from(&public_key);
        }
        // Whoever holds the old identity knows the current store key.
        integrity::rotate_store_key(store);
        opened.device = public_key;
        Ok(())
    }

    /// Forgets every open store, with edits that were not saved.
    pub fn lock(&self) {
        self.lock_files().clear();
        self.lock_created().clear();
    }

    /// Forgets one open store.
    pub fn close(&self, id: String) {
        self.lock_files().remove(&id);
        self.lock_created().retain(|(store, _), _| *store != id);
    }

    #[must_use]
    pub fn unlocked(&self) -> bool {
        !self.lock_files().is_empty()
    }

    #[must_use]
    pub fn stores(&self) -> Vec<StoreView> {
        self.lock_files()
            .iter()
            .map(|(id, opened)| opened.view(id))
            .collect()
    }

    /// The first recipient of store `id` this device cannot encrypt to, so
    /// the app can say why the store is read-only; `None` when it is
    /// writable.
    ///
    /// # Errors
    ///
    /// Fails while locked and for an unknown store.
    pub fn unwritable(&self, id: String) -> Result<Option<String>, MobileError> {
        let mut files = self.lock_files();
        let opened = file(&mut files, &id)?;
        Ok(unwritable(&opened.store, &opened.device))
    }

    /// Whether store `id` holds edits that are not written.
    ///
    /// # Errors
    ///
    /// Fails while locked and for an unknown store.
    pub fn edited(&self, id: String) -> Result<bool, MobileError> {
        let mut files = self.lock_files();
        Ok(file(&mut files, &id)?.edited)
    }

    /// The bytes of store `id`'s last [`SaveOutcome::Write`] that are not
    /// reported as written. A git-backed store compares them with a commit
    /// that waits for a push.
    ///
    /// # Errors
    ///
    /// Fails while locked and for an unknown store.
    pub fn pending(&self, id: String) -> Result<Option<Vec<u8>>, MobileError> {
        let mut files = self.lock_files();
        Ok(file(&mut files, &id)?
            .pending
            .as_ref()
            .map(|(bytes, _)| bytes.clone()))
    }

    /// Opens store `id` with a save that was encrypted but not reported as
    /// written, such as a commit that waits for a push: `base` is the file
    /// the save started from and `written` the save's bytes, which stay
    /// pending until [`Self::committed`]. A later save against a file that
    /// moved on merges `written` as this device's edits. The store's
    /// integrity is not checked; see [`Self::restore_pinned`].
    ///
    /// # Errors
    ///
    /// The errors of [`Self::open`], for either file.
    pub fn restore(
        &self,
        id: String,
        label: String,
        base: Vec<u8>,
        written: Vec<u8>,
        identity: Arc<DecryptionIdentity>,
    ) -> Result<StoreView, MobileError> {
        self.keep_pending(id, label, base, written, &identity, None)
    }

    /// [`Self::restore`] for a store whose integrity is checked: `pin` is
    /// what [`Self::pin`] returned when the app last saw the store.
    ///
    /// # Errors
    ///
    /// The errors of [`Self::restore`], [`FileRefusal::StoreChanged`] for a
    /// base that changed against the pin, and
    /// [`FileRefusal::PinUnreadable`] for a pin that does not parse.
    pub fn restore_pinned(
        &self,
        id: String,
        label: String,
        base: Vec<u8>,
        written: Vec<u8>,
        identity: Arc<DecryptionIdentity>,
        pin: String,
    ) -> Result<StoreView, MobileError> {
        self.keep_pending(id, label, base, written, &identity, Some(parse_pin(&pin)?))
    }

    /// Reads `current` as store `id`'s file when the store holds no edits
    /// and no pending save; otherwise the edits stay and the next save
    /// merges `current`.
    ///
    /// # Errors
    ///
    /// Fails while locked, for an unknown store, and with the errors of
    /// [`Self::open`] for a changed file.
    pub fn refresh(
        &self,
        id: String,
        current: Vec<u8>,
        identity: Arc<DecryptionIdentity>,
    ) -> Result<StoreView, MobileError> {
        let mut files = self.lock_files();
        let opened = file(&mut files, &id)?;
        if !opened.edited && opened.pending.is_none() && opened.base_bytes != current {
            let store = decrypt(&current, &identity)?;
            if let Some(pin) = &opened.pin {
                integrity::check(pin, &store).map_err(|_| FileRefusal::StoreChanged)?;
                opened.pin = Some(Pin::of(&store));
            }
            opened.base_bytes = current;
            opened.base = store.clone();
            opened.store = store;
        }
        Ok(opened.view(&id))
    }

    /// The text of secret `name` as UTF-8 bytes, which the app fills with
    /// zeros once it no longer shows or uses them.
    ///
    /// # Errors
    ///
    /// Fails while locked and for unknown names.
    pub fn reveal(&self, id: String, name: String) -> Result<Vec<u8>, MobileError> {
        let mut files = self.lock_files();
        Ok(file(&mut files, &id)?.secret(&name)?.as_bytes().to_vec())
    }

    /// # Errors
    ///
    /// Fails while locked, for unknown names and for HOTP entries.
    pub fn totp(&self, id: String, name: String) -> Result<TotpCode, MobileError> {
        let mut files = self.lock_files();
        totp_at(
            &file(&mut files, &id)?.otp(&name)?.to_params(),
            now_seconds(),
        )
    }

    /// Whether one-time password `name` is a HOTP entry, whose code
    /// [`Self::advance_hotp`] advances, rather than a TOTP entry for
    /// [`Self::totp`].
    ///
    /// # Errors
    ///
    /// Fails while locked and for unknown names.
    pub fn is_hotp(&self, id: String, name: String) -> Result<bool, MobileError> {
        let mut files = self.lock_files();
        Ok(file(&mut files, &id)?.otp(&name)?.otp_type == OneTimePasswordType::Hotp)
    }

    /// Advances HOTP entry `name`'s counter in the edits and holds back the
    /// code at the counter it leaves. [`Self::hotp_code`] releases the code
    /// once a save of the advanced counter is written, so the same code is
    /// never handed out twice.
    ///
    /// # Errors
    ///
    /// Fails while locked, for unknown names, for TOTP entries, for a
    /// counter at its maximum, while a save is not written and while the
    /// store lists a recipient this device cannot encrypt to.
    pub fn advance_hotp(&self, id: String, name: String) -> Result<(), MobileError> {
        let mut files = self.lock_files();
        file(&mut files, &id)?.advance_hotp(&name)
    }

    /// The code of HOTP entry `name`'s last advance as ASCII digits, once
    /// its save is written.
    ///
    /// # Errors
    ///
    /// Fails while locked, with `HotpNotWritten` while the save of the
    /// advance is not written, and with `HotpNotAdvanced` when the entry
    /// was not advanced since the store was opened or a merge overtook the
    /// advance with another device's higher counter.
    pub fn hotp_code(&self, id: String, name: String) -> Result<Vec<u8>, MobileError> {
        let mut files = self.lock_files();
        let opened = file(&mut files, &id)?;
        if let Some(code) = opened.released.get(&name) {
            return Ok(code.as_bytes().to_vec());
        }
        if opened.held.contains_key(&name) {
            return Err(FileRefusal::HotpNotWritten.into());
        }
        Err(FileRefusal::HotpNotAdvanced.into())
    }

    /// The passkeys of store `id`, without their keys.
    ///
    /// # Errors
    ///
    /// Fails while locked and for an unknown store.
    pub fn passkeys(&self, id: String) -> Result<Vec<FilePasskey>, MobileError> {
        let mut files = self.lock_files();
        Ok(file(&mut files, &id)?
            .store
            .passkeys
            .iter()
            .map(|(name, stored)| FilePasskey {
                name: name.clone(),
                rp_id: stored.rp_id.clone(),
                user_name: stored.user_name.clone(),
                user_display_name: stored.user_display_name.clone(),
                credential_id: stored.credential_id.clone(),
                algorithm: stored.algorithm,
                post_quantum: passkey::post_quantum(stored.algorithm),
            })
            .collect())
    }

    /// Removes the passkey `name`; the next save no longer holds it. A
    /// passkey whose account did not come about, as
    /// [`crate::Device::finish_passkey_sign_up`] reports, goes this way.
    ///
    /// # Errors
    ///
    /// Fails while locked, for unknown names, while a save is not written
    /// and while the store lists a recipient this device cannot encrypt to.
    pub fn remove_passkey(&self, id: String, name: String) -> Result<(), MobileError> {
        let mut files = self.lock_files();
        let opened = file(&mut files, &id)?;
        if !opened.store.passkeys.contains_key(&name) {
            return Err(MobileError::NotFound);
        }
        opened.edit_entries()?.passkeys.remove(&name);
        Ok(())
    }

    /// Adds or replaces a secret.
    ///
    /// # Errors
    ///
    /// Fails while locked, while a save is not written and while the store
    /// lists a recipient this device cannot encrypt to.
    pub fn set_secret(&self, id: String, name: String, value: String) -> Result<(), MobileError> {
        if name.trim().is_empty() {
            return Err(FileRefusal::NameMissing.into());
        }
        let mut files = self.lock_files();
        file(&mut files, &id)?
            .edit_entries()?
            .secrets
            .insert(name, value);
        Ok(())
    }

    /// # Errors
    ///
    /// Fails while locked, for unknown names, while a save is not written
    /// and while the store lists a recipient this device cannot encrypt to.
    pub fn remove_secret(&self, id: String, name: String) -> Result<(), MobileError> {
        let mut files = self.lock_files();
        let opened = file(&mut files, &id)?;
        opened.secret(&name)?;
        opened.edit_entries()?.secrets.remove(&name);
        Ok(())
    }

    /// # Errors
    ///
    /// Fails while locked, for unknown names, when `to` exists, while a
    /// save is not written and while the store lists a recipient this
    /// device cannot encrypt to.
    pub fn rename_secret(&self, id: String, from: String, to: String) -> Result<(), MobileError> {
        let mut files = self.lock_files();
        let opened = file(&mut files, &id)?;
        opened.secret(&from)?;
        if opened.store.secrets.contains_key(&to) || to.trim().is_empty() {
            return Err(FileRefusal::NameTaken.into());
        }
        let store = opened.edit_entries()?;
        if let Some(value) = store.secrets.remove(&from) {
            store.secrets.insert(to, value);
        }
        Ok(())
    }

    /// Encrypts the edits of store `id` for writing. `current` is what the
    /// file holds now; when it differs from what this device last read or
    /// wrote, it is decrypted with `identity` and merged.
    ///
    /// # Errors
    ///
    /// Fails while locked, for an unknown store, when `identity` refuses and
    /// for a changed file that does not decrypt.
    pub fn save(
        &self,
        id: String,
        current: Vec<u8>,
        identity: Option<Arc<DecryptionIdentity>>,
    ) -> Result<SaveOutcome, MobileError> {
        self.require_allowed()?;
        let mut files = self.lock_files();
        let opened = file(&mut files, &id)?;
        opened.pending = None;
        if !opened.edited {
            return Ok(SaveOutcome::Unchanged);
        }
        let mut target = if current == opened.base_bytes {
            opened.store.clone()
        } else {
            let Some(identity) = identity else {
                return Ok(SaveOutcome::NeedsIdentity);
            };
            let theirs = decrypt(&current, &identity)?;
            if let Some(pin) = &opened.pin
                && let Err(changes) = integrity::check(pin, &theirs)
            {
                return Ok(SaveOutcome::StoreChanged {
                    change: changes.into(),
                });
            }
            match merge_stores(&opened.base, &opened.store, &theirs) {
                Ok(merged) => {
                    // A held code belongs to the counter below the edits'.
                    // A file whose counter reached the edits' was written by
                    // a device that showed every code below its counter,
                    // that one included, so the code is never released.
                    let edits = &opened.store.otp;
                    opened
                        .held
                        .retain(|name, _| match (theirs.otp.get(name), edits.get(name)) {
                            (Some(theirs), Some(ours)) => theirs.counter < ours.counter,
                            _ => true,
                        });
                    merged
                }
                Err(conflicts) => {
                    return Ok(SaveOutcome::Conflicts {
                        conflicts: conflicts.into_iter().map(conflict).collect(),
                    });
                }
            }
        };
        let recipients = match encryption_recipients(&target.recipients) {
            Ok(recipients) => recipients,
            Err(RecipientError::Unsupported(unsupported)) => {
                return Ok(SaveOutcome::Unwritable {
                    recipient: unsupported.public_key,
                });
            }
            Err(RecipientError::Invalid { public_key }) => {
                return Ok(SaveOutcome::Unwritable {
                    recipient: public_key,
                });
            }
            Err(RecipientError::MixedProtection { post_quantum, .. }) => {
                return Ok(SaveOutcome::Unwritable {
                    recipient: post_quantum,
                });
            }
        };
        // Every save carries the store key and the next generation, so the
        // other devices recognise it, also one of a store this app does not
        // check itself.
        integrity::prepare_write(
            &mut target,
            opened.pin.as_ref().map_or(0, |pin| pin.generation),
        );
        let bytes = pasejo_store::encrypt_store(&target, &recipients)
            .map_err(|_| MobileError::from(FileRefusal::EncryptionFailed))?;
        opened.pending = Some((bytes.clone(), target));
        Ok(SaveOutcome::Write { bytes })
    }

    /// Records that the file now holds `bytes`, the last
    /// [`SaveOutcome::Write`] of store `id`.
    ///
    /// # Errors
    ///
    /// Fails while locked, for an unknown store, and for bytes that are not
    /// the last save's.
    pub fn committed(&self, id: String, bytes: Vec<u8>) -> Result<(), MobileError> {
        let mut files = self.lock_files();
        let opened = file(&mut files, &id)?;
        match opened.pending.take() {
            Some((written, store)) if written == bytes => {
                if opened.pin.is_some() {
                    opened.pin = Some(Pin::of(&store));
                }
                opened.released.append(&mut opened.held);
                opened.base_bytes = written;
                opened.base = store.clone();
                opened.store = store;
                opened.edited = false;
                Ok(())
            }
            other => {
                opened.pending = other;
                Err(FileRefusal::NotLastSave.into())
            }
        }
    }

    /// What importing `csv`, a file Google Password Manager exported, into
    /// store `id` would do. Nothing changes.
    ///
    /// # Errors
    ///
    /// Fails while locked, for an unknown store, and with `Import` for a
    /// file that does not read as Google's CSV.
    pub fn preview_google_csv(
        &self,
        id: String,
        csv: Vec<u8>,
    ) -> Result<CsvImportPreview, MobileError> {
        let csv = Zeroizing::new(csv);
        let mut files = self.lock_files();
        let opened = file(&mut files, &id)?;
        let prepared = google::prepare(&csv)?;
        Ok(google::preview(&prepared, |name| {
            opened.store.secrets.contains_key(name)
        }))
    }

    /// Adds the logins of `csv`, a file Google Password Manager exported, to
    /// the edits of store `id`; entries the store format cannot hold stay
    /// out. A secret of the same name is replaced when `replace` is set and
    /// kept otherwise. The app saves the edits as any other.
    ///
    /// # Errors
    ///
    /// Fails while locked, for an unknown store, while a save is not
    /// written, and with `Import` for a file that does not read as Google's
    /// CSV.
    pub fn import_google_csv(
        &self,
        id: String,
        csv: Vec<u8>,
        replace: bool,
    ) -> Result<CsvImportOutcome, MobileError> {
        let csv = Zeroizing::new(csv);
        let mut files = self.lock_files();
        let opened = file(&mut files, &id)?;
        let prepared = google::prepare(&csv)?;
        Ok(google::import_into(prepared, opened.edit()?, replace))
    }

    /// Store `id` with its edits as Google Password Manager's CSV, in the
    /// clear.
    ///
    /// # Errors
    ///
    /// Fails while locked, for an unknown store, and while the
    /// organization's policy forbids exports.
    pub fn export_google_csv(&self, id: String) -> Result<CsvExport, MobileError> {
        if !*self
            .exports
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
        {
            return Err(MobileError::Policy {
                denial: crate::policy::PolicyDenial {
                    key: "export_allowed".into(),
                    reason: crate::policy::PolicyReason::Forbidden,
                    source: None,
                },
            });
        }
        let mut files = self.lock_files();
        Ok(google::export(&file(&mut files, &id)?.store))
    }

    /// The secrets of every open store that match `request`, without
    /// secret material.
    #[must_use]
    pub fn query(
        &self,
        request: FillRequest,
        verifier: Option<Arc<dyn DomainVerifier>>,
    ) -> QueryResult {
        let sources = self
            .lock_files()
            .iter()
            .map(|(id, opened)| Source {
                store: id.clone(),
                label: opened.label.clone(),
                settings: StoreSettings::default(),
                texts: opened
                    .store
                    .secrets
                    .iter()
                    .map(|(name, secret)| (name.clone(), fill::lookup_text(secret).to_owned()))
                    .collect(),
            })
            .collect();
        fill::search(sources, request, verifier.as_deref())
    }

    /// The credential of one secret, released only when it still matches
    /// `request`. When a URL field names the requested host itself, the
    /// one-time password of the same name gives a code: a TOTP entry's
    /// current code is attached, and a HOTP entry's counter advances in the
    /// edits as [`Self::advance_hotp`] does, which
    /// [`FillCredential::hotp`] reports. Its code comes from
    /// [`Self::hotp_code`] once a save of the advance is written; a store
    /// this device cannot write, a save not yet written or a counter at its
    /// maximum leaves the counter as it is, and the refusal says so.
    ///
    /// # Errors
    ///
    /// Fails while locked, for unknown names and for a secret that does not
    /// match the request.
    pub fn fill(
        &self,
        request: FillRequest,
        store: String,
        name: String,
    ) -> Result<FillCredential, MobileError> {
        let mut files = self.lock_files();
        let opened = file(&mut files, &store)?;
        let secret = Zeroizing::new(opened.secret(&name)?.clone());
        let label = opened.label.clone();
        let mut hotp = None;
        let code = || {
            let otp = opened.store.otp.get(&name)?;
            if otp.otp_type == OneTimePasswordType::Hotp {
                hotp = Some(match opened.advance_hotp(&name) {
                    Ok(()) => HotpFill::Advanced,
                    Err(MobileError::File { refusal }) => HotpFill::Refused { refusal },
                    Err(_) => HotpFill::Refused {
                        refusal: FileRefusal::OneTimePasswordInvalid,
                    },
                });
                return None;
            }
            totp_text_at(&otp.to_params(), now_seconds())
                .ok()
                .map(|code| code.to_string())
        };
        let mut credential = fill::release(
            &name,
            &secret,
            &label,
            &StoreSettings::default(),
            &request,
            code,
        )
        .ok_or(MobileError::NotFound)?;
        credential.hotp = hotp;
        Ok(credential)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    // Classic keys stay supported next to post-quantum ones.
    #![allow(deprecated)]

    use pasejo_store::OneTimePasswordAlgorithm;
    use pasejo_store::Recipient;

    use super::*;
    use crate::fill::FillRequest;
    use crate::keys::{generate_secret, software_agreement};
    use crate::xwing::software_xwing;

    struct Phone {
        key: Arc<DecryptionIdentity>,
        recipient: String,
    }

    /// A phone enrolled before post-quantum keys, with a classic X25519
    /// identity.
    fn phone() -> Phone {
        let key =
            DecryptionIdentity::classic(software_agreement(generate_secret()).unwrap()).unwrap();
        let recipient = key.recipient();
        Phone { key, recipient }
    }

    fn post_quantum_phone() -> Phone {
        let key =
            DecryptionIdentity::post_quantum(software_xwing(generate_secret()).unwrap()).unwrap();
        let recipient = key.recipient();
        Phone { key, recipient }
    }

    fn store(recipients: &[&str], secrets: &[(&str, &str)]) -> PasswordStore {
        PasswordStore {
            recipients: recipients
                .iter()
                .map(|key| Recipient {
                    name: String::from("someone"),
                    public_key: (*key).to_owned(),
                })
                .collect(),
            secrets: secrets
                .iter()
                .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
                .collect(),
            otp: BTreeMap::new(),
            passkeys: BTreeMap::new(),
            secret_service: BTreeMap::new(),
            settings: pasejo_store::StoreSettings::default(),
            store_key: None,
            generation: 0,
        }
    }

    fn encrypt(store: &PasswordStore) -> Vec<u8> {
        pasejo_store::encrypt_store(store, &encryption_recipients(&store.recipients).unwrap())
            .unwrap()
    }

    fn decrypted(phone: &Phone, bytes: &[u8]) -> PasswordStore {
        decrypt(bytes, &phone.key).unwrap()
    }

    fn opened(phone: &Phone, store: &PasswordStore) -> (Arc<FileStores>, Vec<u8>) {
        let files = FileStores::new();
        let bytes = encrypt(store);
        files
            .open(
                "f".into(),
                "personal".into(),
                bytes.clone(),
                Arc::clone(&phone.key),
            )
            .unwrap();
        (files, bytes)
    }

    fn written(outcome: SaveOutcome) -> Vec<u8> {
        match outcome {
            SaveOutcome::Write { bytes } => bytes,
            other => panic!("expected bytes to write, got {other:?}"),
        }
    }

    #[test]
    fn an_opened_file_lists_and_reveals_its_secrets() {
        let phone = phone();
        let (files, _) = opened(&phone, &store(&[&phone.recipient], &[("mail", "hunter2")]));
        let views = files.stores();
        assert_eq!(views[0].label, "personal");
        assert_eq!(views[0].secrets, vec!["mail"]);
        assert_eq!(files.reveal("f".into(), "mail".into()).unwrap(), b"hunter2");
        assert_eq!(
            files.reveal("f".into(), "bank".into()),
            Err(MobileError::NotFound)
        );
    }

    #[test]
    fn a_post_quantum_phone_creates_a_post_quantum_store() {
        let phone = post_quantum_phone();
        let files = FileStores::new();
        let bytes = files
            .create(
                "f".into(),
                "personal".into(),
                "phone".into(),
                Arc::clone(&phone.key),
            )
            .unwrap();
        assert_eq!(
            decrypted(&phone, &bytes).recipients[0].public_key,
            phone.recipient
        );
        let other = age::pq::Identity::generate().to_public().to_string();
        files
            .add_recipient("f".into(), "laptop".into(), other)
            .unwrap();
        let (_, classic) = laptop();
        assert_eq!(
            files.add_recipient("f".into(), "old laptop".into(), classic),
            Err(FileRefusal::RecipientUnsupported.into())
        );
        assert_eq!(files.unwritable("f".into()).unwrap(), None);
    }

    #[test]
    fn a_file_for_other_recipients_is_not_opened() {
        let phone = phone();
        let other = age::x25519::Identity::generate().to_public().to_string();
        let bytes = encrypt(&store(&[&other], &[("mail", "hunter2")]));
        let files = FileStores::new();
        assert_eq!(
            files.open("f".into(), "p".into(), bytes, Arc::clone(&phone.key)),
            Err(MobileError::NotARecipient)
        );
        assert!(!files.unlocked());
    }

    #[test]
    fn a_locked_device_has_no_stores() {
        let phone = phone();
        let (files, _) = opened(&phone, &store(&[&phone.recipient], &[("mail", "x")]));
        files.lock();
        assert_eq!(
            files.reveal("f".into(), "mail".into()),
            Err(MobileError::Locked)
        );
        assert_eq!(files.stores(), Vec::<StoreView>::new());
    }

    #[test]
    fn a_save_without_edits_writes_nothing() {
        let phone = phone();
        let (files, bytes) = opened(&phone, &store(&[&phone.recipient], &[]));
        assert_eq!(
            files.save("f".into(), bytes, None).unwrap(),
            SaveOutcome::Unchanged
        );
    }

    #[test]
    fn an_unchanged_file_is_written_without_the_key() {
        let phone = phone();
        let (files, bytes) = opened(&phone, &store(&[&phone.recipient], &[("mail", "old")]));
        files
            .set_secret("f".into(), "mail".into(), "new".into())
            .unwrap();
        assert!(files.edited("f".into()).unwrap());
        let next = written(files.save("f".into(), bytes, None).unwrap());
        assert_eq!(decrypted(&phone, &next).secrets["mail"], "new");
        files.committed("f".into(), next.clone()).unwrap();
        assert!(!files.edited("f".into()).unwrap());
        assert_eq!(
            files.save("f".into(), next, None).unwrap(),
            SaveOutcome::Unchanged
        );
    }

    #[test]
    fn a_changed_file_needs_the_key_and_is_merged() {
        let phone = phone();
        let base = store(&[&phone.recipient], &[("mail", "x")]);
        let (files, _) = opened(&phone, &base);
        let mut theirs = base;
        theirs
            .secrets
            .insert("bank".into(), "from the laptop".into());
        let theirs = encrypt(&theirs);
        files
            .set_secret("f".into(), "shop".into(), "from the phone".into())
            .unwrap();
        assert_eq!(
            files.save("f".into(), theirs.clone(), None).unwrap(),
            SaveOutcome::NeedsIdentity
        );
        let next = written(
            files
                .save("f".into(), theirs, Some(Arc::clone(&phone.key)))
                .unwrap(),
        );
        let merged = decrypted(&phone, &next);
        assert_eq!(
            merged.secrets.keys().collect::<Vec<_>>(),
            vec!["bank", "mail", "shop"]
        );
    }

    fn with_integrity_fields(mut store: PasswordStore, byte: u8, generation: u64) -> PasswordStore {
        store.store_key = Some(pasejo_store::StoreKey::from_bytes([byte; 32]));
        store.generation = generation;
        store
    }

    #[test]
    fn saves_keep_the_store_key_and_advance_the_generation() {
        let phone = phone();
        let base = with_integrity_fields(store(&[&phone.recipient], &[("mail", "x")]), 1, 4);
        let (files, bytes) = opened(&phone, &base);
        files
            .set_secret("f".into(), "shop".into(), "from the phone".into())
            .unwrap();
        let next = decrypted(
            &phone,
            &written(files.save("f".into(), bytes, None).unwrap()),
        );
        assert_eq!(next.store_key, base.store_key);
        assert_eq!(next.generation, 5);

        let mut theirs = base.clone();
        theirs
            .secrets
            .insert("bank".into(), "from the laptop".into());
        theirs.generation = 6;
        let merged = decrypted(
            &phone,
            &written(
                files
                    .save("f".into(), encrypt(&theirs), Some(Arc::clone(&phone.key)))
                    .unwrap(),
            ),
        );
        assert_eq!(merged.store_key, base.store_key);
        assert_eq!(merged.generation, 7);
        assert_eq!(
            merged.secrets.keys().collect::<Vec<_>>(),
            vec!["bank", "mail", "shop"]
        );
    }

    /// A store this phone pinned: opened once, trusted, and its pin read
    /// back, as the app does on first contact.
    fn pinned(phone: &Phone, store: &PasswordStore) -> (Arc<FileStores>, Vec<u8>, String) {
        let files = FileStores::new();
        let bytes = encrypt(store);
        let first = files
            .open_pinned(
                "f".into(),
                "personal".into(),
                bytes.clone(),
                Arc::clone(&phone.key),
                None,
            )
            .unwrap();
        assert!(
            matches!(first, PinnedOpen::FirstContact { ref recipients } if recipients.len() == store.recipients.len())
        );
        assert!(files.stores().is_empty());
        files
            .acknowledge(
                "f".into(),
                "personal".into(),
                bytes.clone(),
                Arc::clone(&phone.key),
            )
            .unwrap();
        let pin = files.pin("f".into()).unwrap().unwrap();
        (files, bytes, pin)
    }

    #[test]
    fn a_save_of_a_pinned_store_refuses_a_file_with_an_injected_recipient() {
        let phone = phone();
        let (files, _, _) = pinned(&phone, &store(&[&phone.recipient], &[("mail", "x")]));
        let (_, mallory_key) = laptop();
        let forged = encrypt(&store(&[&phone.recipient, &mallory_key], &[]));
        files
            .set_secret("f".into(), "new".into(), "s3cret".into())
            .unwrap();
        let outcome = files
            .save("f".into(), forged, Some(Arc::clone(&phone.key)))
            .unwrap();
        let SaveOutcome::StoreChanged { change } = outcome else {
            panic!("expected a refusal, got {outcome:?}");
        };
        assert_eq!(change.added[0].public_key, mallory_key);
        assert!(!change.store_key_missing, "the pin predates any store key");
        assert!(files.pending("f".into()).unwrap().is_none());
    }

    #[test]
    fn saves_of_a_pinned_store_create_the_store_key_and_advance_the_generation() {
        let phone = phone();
        let (files, bytes, _) = pinned(&phone, &store(&[&phone.recipient], &[("mail", "x")]));
        files
            .set_secret("f".into(), "new".into(), "1".into())
            .unwrap();
        let first = written(files.save("f".into(), bytes, None).unwrap());
        files.committed("f".into(), first.clone()).unwrap();
        let written_store = decrypted(&phone, &first);
        assert!(written_store.store_key.is_some());
        assert_eq!(written_store.generation, 1);
        let pin: Pin = serde_json::from_str(&files.pin("f".into()).unwrap().unwrap()).unwrap();
        assert_eq!(pin, Pin::of(&written_store));

        // The same recipients without the store key: somebody wrote the file
        // from public keys alone.
        let forged = encrypt(&store(&[&phone.recipient], &[("mail", "forged")]));
        files
            .set_secret("f".into(), "other".into(), "2".into())
            .unwrap();
        let outcome = files
            .save("f".into(), forged, Some(Arc::clone(&phone.key)))
            .unwrap();
        assert!(matches!(
            outcome,
            SaveOutcome::StoreChanged { ref change } if change.store_key_missing
        ));
    }

    #[test]
    fn a_pinned_store_whose_file_changed_opens_only_after_acknowledgement() {
        let phone = phone();
        let (files, _, pin) = pinned(&phone, &store(&[&phone.recipient], &[("mail", "x")]));
        let (_, other) = laptop();
        let changed = encrypt(&store(&[&phone.recipient, &other], &[("mail", "x")]));
        let reopened = files
            .open_pinned(
                "f".into(),
                "personal".into(),
                changed.clone(),
                Arc::clone(&phone.key),
                Some(pin),
            )
            .unwrap();
        assert!(matches!(
            reopened,
            PinnedOpen::Changed { ref change } if change.added.len() == 1
        ));
        files
            .acknowledge(
                "f".into(),
                "personal".into(),
                changed,
                Arc::clone(&phone.key),
            )
            .unwrap();
        assert_eq!(files.recipients("f".into()).unwrap().len(), 2);
    }

    #[test]
    fn refreshing_an_unedited_pinned_store_refuses_a_changed_file() {
        let phone = phone();
        let (files, _, _) = pinned(&phone, &store(&[&phone.recipient], &[("mail", "x")]));
        let (_, other) = laptop();
        let changed = encrypt(&store(&[&phone.recipient, &other], &[("mail", "x")]));
        assert_eq!(
            files
                .refresh("f".into(), changed, Arc::clone(&phone.key))
                .map(|_| ()),
            Err(FileRefusal::StoreChanged.into())
        );
    }

    #[test]
    fn removing_a_recipient_of_a_pinned_store_rotates_its_store_key() {
        let phone = phone();
        let (_, other) = laptop();
        let (files, bytes, _) = pinned(&phone, &store(&[&phone.recipient, &other], &[]));
        files
            .set_secret("f".into(), "new".into(), "1".into())
            .unwrap();
        let first = written(files.save("f".into(), bytes, None).unwrap());
        files.committed("f".into(), first.clone()).unwrap();
        let key = decrypted(&phone, &first).store_key.clone();
        files.remove_recipient("f".into(), other).unwrap();
        let second = written(files.save("f".into(), first, None).unwrap());
        let rotated = decrypted(&phone, &second);
        assert!(rotated.store_key.is_some());
        assert_ne!(rotated.store_key, key);
        assert_eq!(rotated.generation, 2);
    }

    #[test]
    fn a_restored_save_keeps_checking_a_pinned_store() {
        let phone = phone();
        let (files, base, pin) = pinned(&phone, &store(&[&phone.recipient], &[("mail", "x")]));
        files
            .set_secret("f".into(), "new".into(), "1".into())
            .unwrap();
        let pending = written(files.save("f".into(), base.clone(), None).unwrap());

        // The app ends before the save is written.
        let restored = FileStores::new();
        let restore = |base: Vec<u8>, pin: String| {
            restored.restore_pinned(
                "f".into(),
                "personal".into(),
                base,
                pending.clone(),
                Arc::clone(&phone.key),
                pin,
            )
        };
        restore(base.clone(), pin.clone()).unwrap();
        let (_, mallory_key) = laptop();
        let forged = encrypt(&store(&[&phone.recipient, &mallory_key], &[("mail", "x")]));
        assert!(matches!(
            restored
                .save("f".into(), forged.clone(), Some(Arc::clone(&phone.key)))
                .unwrap(),
            SaveOutcome::StoreChanged { .. }
        ));
        assert_eq!(
            restore(forged, pin).map(|_| ()),
            Err(FileRefusal::StoreChanged.into())
        );
        assert_eq!(
            restore(base, "{".into()).map(|_| ()),
            Err(FileRefusal::PinUnreadable.into())
        );
    }

    #[test]
    fn moving_the_device_rotates_the_store_key() {
        let old = phone();
        let new = phone();
        let (files, bytes, _) = pinned(&old, &store(&[&old.recipient], &[("mail", "x")]));
        files
            .set_secret("f".into(), "new".into(), "1".into())
            .unwrap();
        let first = written(files.save("f".into(), bytes, None).unwrap());
        files.committed("f".into(), first.clone()).unwrap();
        let key = decrypted(&old, &first).store_key.clone();
        files.move_device("f".into(), Arc::clone(&new.key)).unwrap();
        let moved = written(files.save("f".into(), first, None).unwrap());
        let rotated = decrypted(&new, &moved);
        assert!(rotated.store_key.is_some());
        assert_ne!(rotated.store_key, key);
    }

    #[test]
    fn a_created_store_is_pinned_with_a_store_key() {
        let phone = phone();
        let files = FileStores::new();
        let bytes = files
            .create(
                "f".into(),
                "personal".into(),
                "phone".into(),
                Arc::clone(&phone.key),
            )
            .unwrap();
        let created = decrypted(&phone, &bytes);
        assert!(created.store_key.is_some());
        let pin: Pin = serde_json::from_str(&files.pin("f".into()).unwrap().unwrap()).unwrap();
        assert_eq!(pin, Pin::of(&created));
    }

    #[test]
    fn stores_opened_without_a_pin_are_not_checked() {
        let phone = phone();
        let (files, _) = opened(&phone, &store(&[&phone.recipient], &[]));
        assert_eq!(files.pin("f".into()).unwrap(), None);
    }

    #[test]
    fn conflicting_edits_write_nothing_and_name_the_entry() {
        let phone = phone();
        let base = store(&[&phone.recipient], &[("mail", "x")]);
        let (files, _) = opened(&phone, &base);
        let mut theirs = base;
        theirs.secrets.insert("mail".into(), "laptop".into());
        files
            .set_secret("f".into(), "mail".into(), "phone".into())
            .unwrap();
        let outcome = files
            .save("f".into(), encrypt(&theirs), Some(Arc::clone(&phone.key)))
            .unwrap();
        assert_eq!(
            outcome,
            SaveOutcome::Conflicts {
                conflicts: vec![FileConflict {
                    kind: "secret".into(),
                    name: "mail".into()
                }]
            }
        );
        assert!(files.edited("f".into()).unwrap());
    }

    #[test]
    fn a_store_with_an_unsupported_plugin_recipient_is_read_only() {
        let phone = phone();
        let hrp = bech32::Hrp::parse("age1fido2-hmac").unwrap();
        let plugin = bech32::encode::<bech32::Bech32>(hrp, &[7; 32]).unwrap();
        let mut file = store(&[&phone.recipient], &[("mail", "x")]);
        let (files, bytes) = opened(&phone, &file);
        // The CLI wrote the plugin's stanza; only the recipient list matters
        // here.
        file.recipients.push(Recipient {
            name: "token".into(),
            public_key: plugin.clone(),
        });
        assert!(files.stores()[0].writable);
        files
            .set_secret("f".into(), "mail".into(), "y".into())
            .unwrap();
        files.lock_files().get_mut("f").unwrap().store.recipients = file.recipients.clone();
        assert_eq!(files.unwritable("f".into()).unwrap(), Some(plugin.clone()));
        assert!(!files.stores()[0].writable);
        assert_eq!(
            files.save("f".into(), bytes, None).unwrap(),
            SaveOutcome::Unwritable {
                recipient: plugin.clone()
            }
        );
        let refused = Err(MobileError::from(FileRefusal::ReadOnly));
        assert_eq!(
            files.set_secret("f".into(), "mail".into(), "z".into()),
            refused
        );
        assert_eq!(files.remove_secret("f".into(), "mail".into()), refused);
        assert_eq!(
            files.rename_secret("f".into(), "mail".into(), "post".into()),
            refused
        );
        files.remove_recipient("f".into(), plugin).unwrap();
        assert!(files.stores()[0].writable);
        files
            .set_secret("f".into(), "mail".into(), "z".into())
            .unwrap();
    }

    #[test]
    fn a_store_with_a_yubikey_recipient_is_written_for_it() {
        let phone = phone();
        let token = p256::SecretKey::random(&mut rand_core::OsRng);
        let yubikey = pasejo_store::yubikey::YubiKeyRecipient::from_public_key(token.public_key())
            .to_string();
        assert!(matches!(
            parse_recipient(&yubikey).unwrap(),
            pasejo_store::recipient::ParsedRecipient::Supported(_)
        ));
        let (files, bytes) = opened(&phone, &store(&[&phone.recipient, &yubikey], &[]));
        assert_eq!(files.unwritable("f".into()).unwrap(), None);
        files
            .set_secret("f".into(), "mail".into(), "y".into())
            .unwrap();
        let next = written(files.save("f".into(), bytes, None).unwrap());
        let header = String::from_utf8_lossy(&next[..next.len().min(400)]).to_string();
        assert!(header.contains("-> piv-p256 "), "{header}");
        assert!(header.contains("-> X25519 "), "{header}");
    }

    #[test]
    fn edits_wait_for_the_last_save_to_be_written() {
        let phone = phone();
        let (files, bytes) = opened(&phone, &store(&[&phone.recipient], &[]));
        files
            .set_secret("f".into(), "a".into(), "1".into())
            .unwrap();
        let next = written(files.save("f".into(), bytes, None).unwrap());
        assert!(
            files
                .set_secret("f".into(), "b".into(), "2".into())
                .is_err()
        );
        assert!(files.committed("f".into(), b"other".to_vec()).is_err());
        files.committed("f".into(), next).unwrap();
        files
            .set_secret("f".into(), "b".into(), "2".into())
            .unwrap();
    }

    #[test]
    fn hotp_codes_advance_the_counter() {
        let phone = phone();
        let mut file = store(&[&phone.recipient], &[]);
        file.otp.insert(
            "bank".into(),
            OneTimePassword {
                // RFC 4226's test secret, "12345678901234567890".
                secret: "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ".into(),
                otp_type: OneTimePasswordType::Hotp,
                algorithm: OneTimePasswordAlgorithm::Sha1,
                digits: 6,
                period: 30,
                counter: 0,
                skew: 0,
            },
        );
        let (files, bytes) = opened(&phone, &file);
        assert!(files.is_hotp("f".into(), "bank".into()).unwrap());
        assert_eq!(
            files.is_hotp("f".into(), "shop".into()),
            Err(MobileError::NotFound)
        );
        assert!(files.totp("f".into(), "bank".into()).is_err());
        assert_eq!(
            files.hotp_code("f".into(), "bank".into()),
            Err(FileRefusal::HotpNotAdvanced.into())
        );
        files.advance_hotp("f".into(), "bank".into()).unwrap();
        assert_eq!(
            files.hotp_code("f".into(), "bank".into()),
            Err(FileRefusal::HotpNotWritten.into())
        );
        let next = written(files.save("f".into(), bytes, None).unwrap());
        assert_eq!(decrypted(&phone, &next).otp["bank"].counter, 1);
        assert_eq!(
            files.hotp_code("f".into(), "bank".into()),
            Err(FileRefusal::HotpNotWritten.into())
        );
        files.committed("f".into(), next.clone()).unwrap();
        assert_eq!(
            files.hotp_code("f".into(), "bank".into()).unwrap(),
            b"755224"
        );
        files.advance_hotp("f".into(), "bank".into()).unwrap();
        assert_eq!(
            files.hotp_code("f".into(), "bank".into()),
            Err(FileRefusal::HotpNotWritten.into())
        );
        let next = written(files.save("f".into(), next, None).unwrap());
        files.committed("f".into(), next).unwrap();
        assert_eq!(
            files.hotp_code("f".into(), "bank".into()).unwrap(),
            b"287082"
        );
    }

    #[test]
    fn autofill_lists_metadata_and_releases_a_matching_secret() {
        let phone = phone();
        let (files, _) = opened(
            &phone,
            &store(
                &[&phone.recipient],
                &[
                    ("bank", "hunter2\nusername: me\nurl: https://bank.example"),
                    ("shop", "pw\nurl: https://shop.example"),
                ],
            ),
        );
        let request = FillRequest {
            domains: vec!["bank.example".into()],
            web_scheme: Some("https".into()),
            app: None,
        };
        let found = files.query(request.clone(), None);
        assert_eq!(found.matches.len(), 1);
        assert_eq!(found.matches[0].name, "bank");
        assert_eq!(found.matches[0].username, "me");
        assert!(!format!("{found:?}").contains("hunter2"));
        let credential = files
            .fill(request.clone(), "f".into(), "bank".into())
            .unwrap();
        assert_eq!(credential.password, b"hunter2");
        assert_eq!(
            files.fill(request, "f".into(), "shop".into()),
            Err(MobileError::NotFound)
        );
    }

    fn laptop() -> (age::x25519::Identity, String) {
        let identity = age::x25519::Identity::generate();
        let public = identity.to_public().to_string();
        (identity, public)
    }

    fn opens_with(identity: age::x25519::Identity, bytes: &[u8]) -> bool {
        let identities: Vec<Box<dyn age::Identity>> = vec![Box::new(identity)];
        pasejo_store::decrypt_store(bytes, &identities).is_ok()
    }

    #[test]
    fn a_created_store_is_encrypted_to_the_device_alone() {
        let phone = phone();
        let files = FileStores::new();
        let bytes = files
            .create(
                "f".into(),
                "new".into(),
                "Pixel".into(),
                Arc::clone(&phone.key),
            )
            .unwrap();
        let store = decrypted(&phone, &bytes);
        assert_eq!(store.recipients.len(), 1);
        assert_eq!(store.recipients[0].public_key, phone.recipient);
        assert_eq!(files.stores()[0].label, "new");
        assert_eq!(
            files.recipients("f".into()).unwrap(),
            vec![FileRecipient {
                name: "Pixel".into(),
                public_key: phone.recipient,
                device: true,
                supported: true,
            }]
        );
        assert_eq!(
            files.save("f".into(), bytes, None).unwrap(),
            SaveOutcome::Unchanged
        );
    }

    #[test]
    fn an_added_recipient_reads_the_next_save() {
        let phone = phone();
        let files = FileStores::new();
        let bytes = files
            .create(
                "f".into(),
                "new".into(),
                "Pixel".into(),
                Arc::clone(&phone.key),
            )
            .unwrap();
        let (identity, public) = laptop();
        files
            .add_recipient("f".into(), "laptop".into(), format!(" {public}\n"))
            .unwrap();
        let next = written(files.save("f".into(), bytes, None).unwrap());
        assert!(opens_with(identity, &next));
        assert_eq!(decrypted(&phone, &next).recipients.len(), 2);
    }

    #[test]
    fn recipients_this_device_cannot_encrypt_to_are_refused() {
        let phone = phone();
        let (files, _) = opened(&phone, &store(&[&phone.recipient], &[]));
        let hrp = bech32::Hrp::parse("age1fido2-hmac").unwrap();
        let plugin = bech32::encode::<bech32::Bech32>(hrp, &[7; 32]).unwrap();
        let (_, public) = laptop();
        let post_quantum = age::pq::Identity::generate().to_public().to_string();
        for (name, key, refusal) in [
            ("token", plugin.as_str(), FileRefusal::RecipientUnsupported),
            (
                "post-quantum next to the device's classic key",
                post_quantum.as_str(),
                FileRefusal::RecipientUnsupported,
            ),
            ("junk", "not a key", FileRefusal::NotAKey),
            ("me", phone.recipient.as_str(), FileRefusal::RecipientListed),
            ("", public.as_str(), FileRefusal::NameMissing),
        ] {
            assert_eq!(
                files.add_recipient("f".into(), name.into(), key.into()),
                Err(refusal.into()),
                "{name}"
            );
        }
        assert!(!files.edited("f".into()).unwrap());
    }

    #[test]
    fn a_moved_device_reads_the_next_save_with_its_new_identity_alone() {
        let old = phone();
        let new = post_quantum_phone();
        let (files, bytes) = opened(&old, &store(&[&old.recipient], &[("mail", "hunter2")]));
        files.move_device("f".into(), Arc::clone(&new.key)).unwrap();
        let listed = files.recipients("f".into()).unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].public_key, new.recipient);
        assert_eq!(listed[0].name, "someone");
        assert!(listed[0].device);
        let next = written(files.save("f".into(), bytes, None).unwrap());
        assert_eq!(decrypted(&new, &next).secrets["mail"], "hunter2");
        assert!(decrypt(&next, &old.key).is_err());
        files.committed("f".into(), next.clone()).unwrap();
        let reopened = FileStores::new();
        reopened
            .open("f".into(), "personal".into(), next, Arc::clone(&new.key))
            .unwrap();
        assert_eq!(
            reopened.reveal("f".into(), "mail".into()).unwrap(),
            b"hunter2"
        );
    }

    #[test]
    fn a_move_merges_what_another_device_wrote_meanwhile() {
        let old = phone();
        let new = post_quantum_phone();
        let (files, _) = opened(&old, &store(&[&old.recipient], &[("mail", "hunter2")]));
        files.move_device("f".into(), Arc::clone(&new.key)).unwrap();
        let theirs = encrypt(&store(
            &[&old.recipient],
            &[("mail", "hunter2"), ("bank", "1234")],
        ));
        let next = written(
            files
                .save("f".into(), theirs, Some(Arc::clone(&old.key)))
                .unwrap(),
        );
        let merged = decrypted(&new, &next);
        assert_eq!(merged.secrets["bank"], "1234");
        assert_eq!(merged.recipients.len(), 1);
        assert_eq!(merged.recipients[0].public_key, new.recipient);
    }

    #[test]
    fn a_move_to_post_quantum_keys_is_refused_beside_classic_recipients() {
        let old = phone();
        let new = post_quantum_phone();
        let (_, laptop) = laptop();
        let (files, _) = opened(&old, &store(&[&old.recipient, &laptop], &[]));
        assert_eq!(
            files.move_device("f".into(), Arc::clone(&new.key)),
            Err(FileRefusal::ClassicRecipients.into())
        );
        assert!(!files.edited("f".into()).unwrap());
    }

    #[test]
    fn a_move_beside_post_quantum_recipients_keeps_them() {
        let old = phone();
        let new = post_quantum_phone();
        let other = age::pq::Identity::generate().to_public().to_string();
        let (files, bytes) = opened(&old, &store(&[&old.recipient], &[]));
        files.move_device("f".into(), Arc::clone(&new.key)).unwrap();
        files
            .add_recipient("f".into(), "laptop".into(), other.clone())
            .unwrap();
        let next = written(files.save("f".into(), bytes, None).unwrap());
        let keys: Vec<_> = decrypted(&new, &next)
            .recipients
            .iter()
            .map(|entry| entry.public_key.clone())
            .collect();
        assert_eq!(keys, vec![new.recipient, other]);
    }

    #[test]
    fn a_move_to_a_listed_recipient_drops_the_old_entry_and_a_repeat_changes_nothing() {
        let old = phone();
        let new = phone();
        let (files, bytes) = opened(&old, &store(&[&old.recipient, &new.recipient], &[]));
        files.move_device("f".into(), Arc::clone(&new.key)).unwrap();
        files.move_device("f".into(), Arc::clone(&new.key)).unwrap();
        let next = written(files.save("f".into(), bytes, None).unwrap());
        let keys: Vec<_> = decrypted(&new, &next)
            .recipients
            .iter()
            .map(|entry| entry.public_key.clone())
            .collect();
        assert_eq!(keys, vec![new.recipient]);
    }

    #[test]
    fn a_device_missing_from_its_store_cannot_move_and_a_locked_store_refuses() {
        let old = phone();
        let new = post_quantum_phone();
        let files = FileStores::new();
        assert_eq!(
            files.move_device("f".into(), Arc::clone(&new.key)),
            Err(MobileError::Locked)
        );
        let (files, _) = opened(&old, &store(&[&old.recipient], &[]));
        files.lock_files().get_mut("f").unwrap().device = "age1nobody".into();
        assert_eq!(
            files.move_device("f".into(), Arc::clone(&new.key)),
            Err(MobileError::NotFound)
        );
    }

    fn passkey_of(algorithm: i64) -> Passkey {
        Passkey::generate("app.pasejo.org", "BQUFBQ", "Alice", "Alice", algorithm, 1).unwrap()
    }

    fn account_passkey() -> Passkey {
        passkey_of(passkey::ES256)
    }

    #[test]
    fn listed_passkeys_name_their_algorithm_and_whether_it_is_post_quantum() {
        let phone = phone();
        // EdDSA passkeys come only from imports, and listing reads no key.
        let mut imported = account_passkey();
        imported.algorithm = passkey::EDDSA;
        let mut held = store(&[&phone.recipient], &[]);
        held.passkeys = [
            ("eddsa", imported),
            ("es256", account_passkey()),
            ("ml-dsa-65", passkey_of(passkey::ML_DSA_65)),
            ("ml-dsa-87", passkey_of(passkey::ML_DSA_87)),
        ]
        .into_iter()
        .map(|(name, stored)| (name.to_owned(), stored))
        .collect();
        let (files, _) = opened(&phone, &held);
        let listed: Vec<_> = files
            .passkeys("f".into())
            .unwrap()
            .into_iter()
            .map(|listed| (listed.name, listed.algorithm, listed.post_quantum))
            .collect();
        assert_eq!(
            listed,
            [
                ("eddsa".to_owned(), passkey::EDDSA, false),
                ("es256".to_owned(), passkey::ES256, false),
                ("ml-dsa-65".to_owned(), passkey::ML_DSA_65, true),
                ("ml-dsa-87".to_owned(), passkey::ML_DSA_87, true),
            ]
        );
    }

    #[test]
    fn a_passkey_added_to_a_store_one_person_reads_is_written_and_reads_back() {
        let phone = phone();
        let (files, bytes) = opened(&phone, &store(&[&phone.recipient], &[]));
        let passkey = account_passkey();
        assert!(!files.add_passkey("f", "account", passkey.clone()).unwrap());
        assert_eq!(
            files.add_passkey("f", "account", account_passkey()),
            Err(FileRefusal::NameTaken.into())
        );
        assert_eq!(
            files.add_passkey("f", " ", account_passkey()),
            Err(FileRefusal::NameMissing.into())
        );
        let listed = files.passkeys("f".into()).unwrap();
        assert_eq!(
            listed,
            vec![FilePasskey {
                name: "account".into(),
                rp_id: "app.pasejo.org".into(),
                user_name: "Alice".into(),
                user_display_name: "Alice".into(),
                credential_id: passkey.credential_id.clone(),
                algorithm: passkey::ES256,
                post_quantum: false,
            }]
        );
        let written = written(files.save("f".into(), bytes, None).unwrap());
        assert_eq!(decrypted(&phone, &written).passkeys["account"], passkey);
        assert_eq!(files.passkey("f", "account").unwrap(), passkey);
        assert_eq!(files.passkey("f", "other"), Err(MobileError::NotFound));
    }

    #[test]
    fn a_store_two_people_read_refuses_the_passkey_unless_its_setting_allows() {
        let phone = phone();
        let (_, laptop) = laptop();
        let shared = store(&[&phone.recipient, &laptop], &[]);
        let (files, _) = opened(&phone, &shared);
        assert_eq!(
            files.add_passkey("f", "account", account_passkey()),
            Err(PasskeyRefusal::StoreRefuses.into())
        );
        let mut allowing = shared;
        allowing.settings.passkeys = Some(true);
        let (files, _) = opened(&phone, &allowing);
        assert!(files.add_passkey("f", "account", account_passkey()).is_ok());
    }

    #[test]
    fn a_discarded_passkey_leaves_the_store_as_it_was() {
        let phone = phone();
        let (files, bytes) = opened(&phone, &store(&[&phone.recipient], &[]));
        let edited = files
            .add_passkey("f", "account", account_passkey())
            .unwrap();
        files.discard_passkey("f", "account", edited);
        assert!(files.passkeys("f".into()).unwrap().is_empty());
        assert_eq!(
            files.save("f".into(), bytes.clone(), None).unwrap(),
            SaveOutcome::Unchanged
        );
        files
            .set_secret("f".into(), "mail".into(), "hunter2".into())
            .unwrap();
        let edited = files
            .add_passkey("f", "account", account_passkey())
            .unwrap();
        assert!(edited);
        files.discard_passkey("f", "account", edited);
        let written = written(files.save("f".into(), bytes, None).unwrap());
        let saved = decrypted(&phone, &written);
        assert!(saved.passkeys.is_empty());
        assert_eq!(saved.secrets["mail"], "hunter2");
    }

    #[test]
    fn a_store_mixing_post_quantum_and_classic_recipients_is_read_only() {
        let phone = phone();
        let post_quantum = age::pq::Identity::generate().to_public().to_string();
        // age writes no such file, but another tool may list recipients the
        // file is not encrypted to.
        let listed = store(&[&phone.recipient, &post_quantum], &[]);
        let bytes = pasejo_store::encrypt_store(
            &listed,
            &encryption_recipients(&listed.recipients[..1]).unwrap(),
        )
        .unwrap();
        let files = FileStores::new();
        files
            .open(
                "f".into(),
                "personal".into(),
                bytes.clone(),
                Arc::clone(&phone.key),
            )
            .unwrap();
        let recipients = files.recipients("f".into()).unwrap();
        assert!(recipients.iter().all(|recipient| recipient.supported));
        assert_eq!(
            files.save("f".into(), bytes, None),
            Ok(SaveOutcome::Unchanged)
        );
        assert_eq!(
            files.unwritable("f".into()).unwrap(),
            Some(post_quantum.clone())
        );
    }

    #[test]
    fn a_removed_recipient_cannot_read_the_next_save() {
        let phone = phone();
        let (identity, public) = laptop();
        let (files, bytes) = opened(&phone, &store(&[&phone.recipient, &public], &[]));
        assert_eq!(
            files.remove_recipient("f".into(), phone.recipient.clone()),
            Err(FileRefusal::DeviceRecipient.into())
        );
        files.remove_recipient("f".into(), public).unwrap();
        let next = written(files.save("f".into(), bytes, None).unwrap());
        assert!(!opens_with(identity, &next));
        assert_eq!(decrypted(&phone, &next).recipients.len(), 1);
    }

    #[test]
    fn listed_plugin_recipients_are_marked_unsupported() {
        let phone = phone();
        let hrp = bech32::Hrp::parse("age1fido2-hmac").unwrap();
        let plugin = bech32::encode::<bech32::Bech32>(hrp, &[7; 32]).unwrap();
        let (files, _) = opened(&phone, &store(&[&phone.recipient], &[]));
        files
            .lock_files()
            .get_mut("f")
            .unwrap()
            .store
            .recipients
            .push(Recipient {
                name: "token".into(),
                public_key: plugin,
            });
        let listed = files.recipients("f".into()).unwrap();
        assert!(listed[0].device && listed[0].supported);
        assert!(!listed[1].device && !listed[1].supported);
    }

    #[test]
    fn totp_entries_are_not_hotp() {
        let phone = phone();
        let mut file = store(&[&phone.recipient], &[]);
        file.otp.insert(
            "mail".into(),
            OneTimePassword {
                secret: "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ".into(),
                otp_type: OneTimePasswordType::Totp,
                algorithm: OneTimePasswordAlgorithm::Sha1,
                digits: 6,
                period: 30,
                counter: 0,
                skew: 0,
            },
        );
        let (files, _) = opened(&phone, &file);
        assert!(!files.is_hotp("f".into(), "mail".into()).unwrap());
        assert_eq!(
            files.advance_hotp("f".into(), "mail".into()),
            Err(FileRefusal::NotHotp.into())
        );
    }

    fn hotp_store(phone: &Phone) -> PasswordStore {
        let mut file = store(&[&phone.recipient], &[("mail", "x")]);
        file.otp.insert(
            "bank".into(),
            OneTimePassword {
                secret: "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ".into(),
                otp_type: OneTimePasswordType::Hotp,
                algorithm: OneTimePasswordAlgorithm::Sha1,
                digits: 6,
                period: 30,
                counter: 0,
                skew: 0,
            },
        );
        file
    }

    #[test]
    fn a_hotp_code_stays_held_when_its_save_conflicts() {
        let phone = phone();
        let file = hotp_store(&phone);
        let (files, _) = opened(&phone, &file);
        files.advance_hotp("f".into(), "bank".into()).unwrap();
        let mut theirs = file;
        theirs.otp.get_mut("bank").unwrap().digits = 8;
        let outcome = files
            .save("f".into(), encrypt(&theirs), Some(Arc::clone(&phone.key)))
            .unwrap();
        assert!(
            matches!(outcome, SaveOutcome::Conflicts { .. }),
            "{outcome:?}"
        );
        assert_eq!(
            files.hotp_code("f".into(), "bank".into()),
            Err(FileRefusal::HotpNotWritten.into())
        );
    }

    #[test]
    fn a_hotp_code_another_device_overtook_is_never_released() {
        let phone = phone();
        let file = hotp_store(&phone);
        let (files, _) = opened(&phone, &file);
        files.advance_hotp("f".into(), "bank".into()).unwrap();
        let mut theirs = file;
        theirs.otp.get_mut("bank").unwrap().counter = 5;
        let next = written(
            files
                .save("f".into(), encrypt(&theirs), Some(Arc::clone(&phone.key)))
                .unwrap(),
        );
        assert_eq!(decrypted(&phone, &next).otp["bank"].counter, 5);
        files.committed("f".into(), next).unwrap();
        assert_eq!(
            files.hotp_code("f".into(), "bank".into()),
            Err(FileRefusal::HotpNotAdvanced.into())
        );
        files.advance_hotp("f".into(), "bank".into()).unwrap();
        assert_eq!(
            files.hotp_code("f".into(), "bank".into()),
            Err(FileRefusal::HotpNotWritten.into())
        );
    }

    #[test]
    fn a_hotp_code_another_device_showed_from_the_same_counter_is_never_released() {
        let phone = phone();
        let file = hotp_store(&phone);
        let (files, _) = opened(&phone, &file);
        files.advance_hotp("f".into(), "bank".into()).unwrap();
        // The other device showed the code at counter 0 and wrote counter 1,
        // the counter this device's advance leaves too.
        let mut theirs = file;
        theirs.otp.get_mut("bank").unwrap().counter = 1;
        let next = written(
            files
                .save("f".into(), encrypt(&theirs), Some(Arc::clone(&phone.key)))
                .unwrap(),
        );
        assert_eq!(decrypted(&phone, &next).otp["bank"].counter, 1);
        files.committed("f".into(), next).unwrap();
        assert_eq!(
            files.hotp_code("f".into(), "bank".into()),
            Err(FileRefusal::HotpNotAdvanced.into())
        );
    }

    fn hotp_login(phone: &Phone) -> PasswordStore {
        let mut file = hotp_store(phone);
        file.secrets
            .insert("bank".into(), "pw\nurl: https://bank.example".into());
        file
    }

    fn web(domain: &str) -> FillRequest {
        FillRequest {
            domains: vec![domain.into()],
            web_scheme: Some("https".into()),
            app: None,
        }
    }

    #[test]
    fn a_page_on_plain_text_neither_finds_nor_fills_a_credential_stored_for_https() {
        let phone = phone();
        let (files, _) = opened(&phone, &hotp_login(&phone));
        let plain = FillRequest {
            domains: vec!["bank.example".into()],
            web_scheme: Some("http".into()),
            app: None,
        };
        assert_eq!(files.query(plain.clone(), None).matches, Vec::new());
        assert_eq!(
            files.fill(plain, "f".into(), "bank".into()).err(),
            Some(MobileError::NotFound)
        );
        assert!(!files.edited("f".into()).unwrap(), "no HOTP advance");
        let unknown = FillRequest {
            web_scheme: None,
            ..web("bank.example")
        };
        assert_eq!(files.query(unknown, None).matches.len(), 1);
    }

    #[test]
    fn an_exact_fill_advances_the_hotp_counter_and_the_code_follows_the_write() {
        let phone = phone();
        let (files, bytes) = opened(&phone, &hotp_login(&phone));
        let credential = files
            .fill(web("bank.example"), "f".into(), "bank".into())
            .unwrap();
        assert_eq!(credential.password, b"pw");
        assert_eq!(credential.totp, None);
        assert_eq!(credential.hotp, Some(HotpFill::Advanced));
        assert_eq!(
            files.hotp_code("f".into(), "bank".into()),
            Err(FileRefusal::HotpNotWritten.into())
        );
        let next = written(files.save("f".into(), bytes, None).unwrap());
        assert_eq!(decrypted(&phone, &next).otp["bank"].counter, 1);
        assert_eq!(
            files.hotp_code("f".into(), "bank".into()),
            Err(FileRefusal::HotpNotWritten.into())
        );
        files.committed("f".into(), next).unwrap();
        assert_eq!(
            files.hotp_code("f".into(), "bank".into()).unwrap(),
            b"755224"
        );
    }

    #[test]
    fn a_fill_without_an_exact_host_leaves_the_hotp_counter() {
        let phone = phone();
        let (files, _) = opened(&phone, &hotp_login(&phone));
        let credential = files
            .fill(web("www.bank.example"), "f".into(), "bank".into())
            .unwrap();
        assert_eq!(credential.password, b"pw");
        assert_eq!(credential.hotp, None);
        assert!(!files.edited("f".into()).unwrap());
        assert_eq!(
            files.hotp_code("f".into(), "bank".into()),
            Err(FileRefusal::HotpNotAdvanced.into())
        );
    }

    #[test]
    fn a_fill_for_several_domains_advances_the_hotp_counter_when_one_is_exact() {
        let phone = phone();
        let (files, _) = opened(&phone, &hotp_login(&phone));
        let request = FillRequest {
            domains: vec![
                "example".into(),
                "www.bank.example".into(),
                "bank.example".into(),
            ],
            web_scheme: Some("https".into()),
            app: None,
        };
        assert!(files.query(request.clone(), None).matches[0].exact);
        let credential = files.fill(request, "f".into(), "bank".into()).unwrap();
        assert_eq!(credential.hotp, Some(HotpFill::Advanced));
    }

    #[test]
    fn a_fill_while_a_save_is_not_written_says_why_it_carries_no_hotp_code() {
        let phone = phone();
        let (files, bytes) = opened(&phone, &hotp_login(&phone));
        files
            .set_secret("f".into(), "mail".into(), "y".into())
            .unwrap();
        written(files.save("f".into(), bytes, None).unwrap());
        let credential = files
            .fill(web("bank.example"), "f".into(), "bank".into())
            .unwrap();
        assert_eq!(credential.password, b"pw");
        assert_eq!(
            credential.hotp,
            Some(HotpFill::Refused {
                refusal: FileRefusal::SaveNotWritten
            })
        );
        assert_eq!(
            files.hotp_code("f".into(), "bank".into()),
            Err(FileRefusal::HotpNotAdvanced.into())
        );
    }

    #[test]
    fn a_fill_from_a_read_only_store_says_why_it_carries_no_hotp_code() {
        let phone = phone();
        let (files, _) = opened(&phone, &hotp_login(&phone));
        let hrp = bech32::Hrp::parse("age1fido2-hmac").unwrap();
        let plugin = bech32::encode::<bech32::Bech32>(hrp, &[7; 32]).unwrap();
        files
            .lock_files()
            .get_mut("f")
            .unwrap()
            .store
            .recipients
            .push(Recipient {
                name: "token".into(),
                public_key: plugin,
            });
        let credential = files
            .fill(web("bank.example"), "f".into(), "bank".into())
            .unwrap();
        assert_eq!(credential.password, b"pw");
        assert_eq!(
            credential.hotp,
            Some(HotpFill::Refused {
                refusal: FileRefusal::ReadOnly
            })
        );
        assert!(!files.edited("f".into()).unwrap());
    }

    #[test]
    fn a_fill_at_the_last_hotp_counter_says_why_it_carries_no_hotp_code() {
        let phone = phone();
        let mut file = hotp_login(&phone);
        file.otp.get_mut("bank").unwrap().counter = u64::MAX;
        let (files, _) = opened(&phone, &file);
        let credential = files
            .fill(web("bank.example"), "f".into(), "bank".into())
            .unwrap();
        assert_eq!(
            credential.hotp,
            Some(HotpFill::Refused {
                refusal: FileRefusal::OneTimePasswordInvalid
            })
        );
    }

    #[test]
    fn a_fill_attaches_the_totp_code_of_an_exact_host() {
        let phone = phone();
        let mut file = hotp_login(&phone);
        file.otp.get_mut("bank").unwrap().otp_type = OneTimePasswordType::Totp;
        let (files, _) = opened(&phone, &file);
        let credential = files
            .fill(web("bank.example"), "f".into(), "bank".into())
            .unwrap();
        assert_eq!(credential.totp.as_deref().map(<[u8]>::len), Some(6));
        assert_eq!(credential.hotp, None);
        assert!(!files.edited("f".into()).unwrap());
    }

    #[test]
    fn pending_names_the_save_that_is_not_written() {
        let phone = phone();
        let (files, bytes) = opened(&phone, &store(&[&phone.recipient], &[]));
        assert_eq!(files.pending("f".into()).unwrap(), None);
        files
            .set_secret("f".into(), "a".into(), "1".into())
            .unwrap();
        let next = written(files.save("f".into(), bytes, None).unwrap());
        assert_eq!(files.pending("f".into()).unwrap(), Some(next.clone()));
        files.committed("f".into(), next).unwrap();
        assert_eq!(files.pending("f".into()).unwrap(), None);
        assert_eq!(files.pending("g".into()), Err(MobileError::NotFound));
    }

    #[test]
    fn a_restored_save_stays_pending_until_committed() {
        let phone = phone();
        let base = store(&[&phone.recipient], &[("mail", "x")]);
        let base_bytes = encrypt(&base);
        let mut edited = base;
        edited.secrets.insert("mail".into(), "new".into());
        let written_bytes = encrypt(&edited);
        let files = FileStores::new();
        let view = files
            .restore(
                "f".into(),
                "team".into(),
                base_bytes,
                written_bytes.clone(),
                Arc::clone(&phone.key),
            )
            .unwrap();
        assert_eq!(view.secrets, vec!["mail"]);
        assert_eq!(files.reveal("f".into(), "mail".into()).unwrap(), b"new");
        assert!(files.edited("f".into()).unwrap());
        assert_eq!(
            files.pending("f".into()).unwrap(),
            Some(written_bytes.clone())
        );
        assert!(
            files
                .set_secret("f".into(), "b".into(), "2".into())
                .is_err()
        );
        files.committed("f".into(), written_bytes).unwrap();
        assert!(!files.edited("f".into()).unwrap());
    }

    #[test]
    fn a_restored_save_merges_with_a_file_that_moved_on() {
        let phone = phone();
        let base = store(&[&phone.recipient], &[("mail", "x")]);
        let mut edited = base.clone();
        edited.secrets.insert("shop".into(), "phone".into());
        let files = FileStores::new();
        files
            .restore(
                "f".into(),
                "team".into(),
                encrypt(&base),
                encrypt(&edited),
                Arc::clone(&phone.key),
            )
            .unwrap();
        let mut theirs = base;
        theirs.secrets.insert("bank".into(), "laptop".into());
        let next = written(
            files
                .save("f".into(), encrypt(&theirs), Some(Arc::clone(&phone.key)))
                .unwrap(),
        );
        assert_eq!(
            decrypted(&phone, &next).secrets.keys().collect::<Vec<_>>(),
            vec!["bank", "mail", "shop"]
        );
    }

    #[test]
    fn refresh_reads_a_moved_file_unless_the_store_holds_edits() {
        let phone = phone();
        let base = store(&[&phone.recipient], &[("mail", "x")]);
        let (files, _) = opened(&phone, &base);
        let mut theirs = base.clone();
        theirs.secrets.insert("bank".into(), "laptop".into());
        let view = files
            .refresh("f".into(), encrypt(&theirs), Arc::clone(&phone.key))
            .unwrap();
        assert_eq!(view.secrets, vec!["bank", "mail"]);
        files
            .set_secret("f".into(), "shop".into(), "phone".into())
            .unwrap();
        let view = files
            .refresh("f".into(), encrypt(&base), Arc::clone(&phone.key))
            .unwrap();
        assert_eq!(view.secrets, vec!["bank", "mail", "shop"]);
        assert_eq!(
            files.refresh("g".into(), encrypt(&base), Arc::clone(&phone.key)),
            Err(MobileError::NotFound)
        );
    }

    fn forbidding() -> crate::policy::PolicyView {
        crate::policy::view(&pasejo_protocol::policy::Policy {
            file_stores_allowed: false,
            ..pasejo_protocol::policy::Policy::default()
        })
    }

    fn refused_by_policy(result: Result<impl std::fmt::Debug, MobileError>) {
        match result {
            Err(MobileError::Policy { denial }) => {
                assert_eq!(denial.key, "file_stores_allowed");
                assert_eq!(denial.reason, crate::policy::PolicyReason::Forbidden);
            }
            other => panic!("expected a policy refusal, got {other:?}"),
        }
    }

    #[test]
    fn an_organization_forbidding_file_stores_refuses_open_create_and_save() {
        let phone = phone();
        let (files, bytes) = opened(&phone, &store(&[&phone.recipient], &[("a", "1")]));
        files
            .set_secret("f".into(), "b".into(), "2".into())
            .unwrap();
        files.set_policy(Some(forbidding()));
        assert!(!files.unlocked());
        refused_by_policy(files.save("f".into(), bytes.clone(), Some(Arc::clone(&phone.key))));
        refused_by_policy(files.open(
            "f".into(),
            "personal".into(),
            bytes.clone(),
            Arc::clone(&phone.key),
        ));
        refused_by_policy(files.create(
            "g".into(),
            "new".into(),
            "phone".into(),
            Arc::clone(&phone.key),
        ));
        files.set_policy(Some(crate::policy::view(
            &pasejo_protocol::policy::Policy::default(),
        )));
        files
            .open(
                "f".into(),
                "personal".into(),
                bytes.clone(),
                Arc::clone(&phone.key),
            )
            .unwrap();
        files.set_policy(Some(forbidding()));
        files.set_policy(None);
        files
            .open("f".into(), "personal".into(), bytes, Arc::clone(&phone.key))
            .unwrap();
    }

    const GOOGLE_CSV: &[u8] = b"name,url,username,password,note\n\
        bank,https://bank.example,me,new,\n\
        shop,https://shop.example,me,pw,\n\
        broken,https://broken.example,me,,\n";

    #[test]
    fn a_google_export_previews_and_imports_into_the_edits() {
        let phone = phone();
        let (files, bytes) = opened(&phone, &store(&[&phone.recipient], &[("bank", "old")]));
        let preview = files
            .preview_google_csv("f".into(), GOOGLE_CSV.to_vec())
            .unwrap();
        assert_eq!(preview.names, ["bank", "shop"]);
        assert_eq!(preview.existing, ["bank"]);
        assert_eq!(preview.left_out.len(), 1);
        assert!(!files.edited("f".into()).unwrap());

        let outcome = files
            .import_google_csv("f".into(), GOOGLE_CSV.to_vec(), false)
            .unwrap();
        assert_eq!(outcome.written, ["shop"]);
        assert_eq!(outcome.kept, ["bank"]);
        let saved = decrypted(
            &phone,
            &written(files.save("f".into(), bytes, None).unwrap()),
        );
        assert_eq!(saved.secrets["bank"], "old");
        assert_eq!(
            saved.secrets["shop"],
            "pw\nusername: me\nurl: https://shop.example"
        );
        assert!(matches!(
            files.import_google_csv("f".into(), b"no,columns\n".to_vec(), true),
            Err(MobileError::Import { .. })
        ));
    }

    #[test]
    fn an_organization_forbidding_exports_refuses_the_csv_export() {
        let phone = phone();
        let (files, _) = opened(
            &phone,
            &store(&[&phone.recipient], &[("a", "pw\nurl: https://a.example")]),
        );
        assert_eq!(
            files.export_google_csv("f".into()).unwrap().csv,
            "name,url,username,password,note\na,https://a.example,,pw,\n".as_bytes()
        );
        files.set_policy(Some(crate::policy::view(
            &pasejo_protocol::policy::Policy {
                export_allowed: false,
                ..pasejo_protocol::policy::Policy::default()
            },
        )));
        match files.export_google_csv("f".into()) {
            Err(MobileError::Policy { denial }) => assert_eq!(denial.key, "export_allowed"),
            other => panic!("expected a policy refusal, got {other:?}"),
        }
        files.set_policy(None);
        assert!(files.export_google_csv("f".into()).is_ok());
    }
}
