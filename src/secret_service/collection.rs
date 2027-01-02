// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! A store file exported as a collection.
//!
//! Unlocking decrypts the store once and keeps the plaintext until the
//! collection locks; identities are never kept. Every read compares the
//! store file with the ciphertext the cache came from and decrypts again
//! when another process changed it. Every write takes the store's sidecar
//! lock, decrypts again if the file changed since, encrypts to the store's
//! recipients and asks for one debounced push.

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use pasejo_secret_service::backend::{
    Collection, CollectionSettings, DEFAULT_CONTENT_TYPE, Error, ItemInfo, ItemUpdate, NewItem,
    Prompter, SecretValue,
};
use pasejo_secret_service::schedule::Debounce;
use pasejo_store::secret_service::ItemMeta;
use zeroize::Zeroizing;

use super::plan::PlannedCollection;
use super::prompter::PrompterCallbacks;
use crate::cli::i18n;
use crate::commands::store_op::try_acquire_store_lock;
use crate::hooks::executor::HookExecutor;
use crate::identities;
use crate::integrity::{self, PinFile};
use crate::models::configuration::{
    Configuration, DEFAULT_IGNORE_MISSING_IDENTITIES, StoreRegistration, decrypt_store_bytes,
    write_store,
};
use crate::models::password_store::PasswordStore;
use crate::secrets;

/// How long a request waits for another process holding the store lock,
/// such as a `secret edit` with its editor open.
const STORE_LOCK_WAIT: Duration = Duration::from_secs(5);

struct Unlocked {
    store: PasswordStore,
    /// The store file the plaintext came from or was written to.
    ciphertext: Vec<u8>,
}

struct Inner {
    configuration: &'static Configuration,
    registration: StoreRegistration,
    label: String,
    prefix: String,
    settings: CollectionSettings,
    offline: bool,
    unlocked: AtomicBool,
    state: Mutex<Option<Unlocked>>,
    prompter: Mutex<Option<Arc<dyn Prompter>>>,
    push: Mutex<Debounce>,
    push_wake: Condvar,
}

/// A store file as a collection.
pub struct FileCollection {
    inner: Arc<Inner>,
}

fn guard<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

fn failed(error: &anyhow::Error) -> Error {
    Error::Failed(format!("{error:#}"))
}

impl FileCollection {
    pub fn new(
        configuration: &'static Configuration,
        planned: &PlannedCollection<'_>,
        push_debounce: Duration,
        offline: bool,
    ) -> Self {
        let inner = Arc::new(Inner {
            configuration,
            registration: planned.registration.clone(),
            label: planned.label.clone(),
            prefix: planned.prefix.clone(),
            settings: CollectionSettings {
                unlock_at_start: planned.unlock_at_start,
                lock_after: planned.lock_after,
                lock_on_screen_lock: planned.lock_on_screen_lock,
                unlock_on_search: planned.unlock_on_search,
            },
            offline,
            unlocked: AtomicBool::new(false),
            state: Mutex::new(None),
            prompter: Mutex::new(None),
            push: Mutex::new(Debounce::new(push_debounce)),
            push_wake: Condvar::new(),
        });
        let pusher = Arc::clone(&inner);
        thread::spawn(move || pusher.push_when_due());
        Self { inner }
    }
}

impl Inner {
    fn path(&self) -> PathBuf {
        self.registration.path().to_path_buf()
    }

    fn read_file(&self) -> Result<Vec<u8>, Error> {
        let path = self.path();
        if !path.exists() {
            return Err(Error::Failed(i18n::error_browser_store_file_missing(
                &path.display().to_string(),
            )));
        }
        secrets::read_encrypted(&path).map_err(|error| failed(&error))
    }

    /// This device's pin of the store, read before the store file: a write
    /// that finishes in between leaves a file newer than the pin, which
    /// passes the check.
    fn pin(&self) -> Result<Option<PinFile>, Error> {
        integrity::load(self.registration.path()).map_err(|error| failed(&error))
    }

    /// Decrypts `ciphertext` with the store's identities and checks it
    /// against `pin`. The identities' requests go to `prompter`.
    /// Passphrase-protected identity files are left out: the service cannot ask
    /// for their passphrase.
    fn decrypt(
        &self,
        pin: Option<&PinFile>,
        ciphertext: &[u8],
        prompter: &Arc<dyn Prompter>,
    ) -> Result<PasswordStore, Error> {
        let (protected, usable): (Vec<_>, Vec<_>) = self
            .configuration
            .all_identity_files(&self.registration)
            .into_iter()
            .partition(|file| identities::is_passphrase_protected(file));
        if usable.is_empty() {
            return Err(Error::Failed(if protected.is_empty() {
                i18n::error_no_identity_files_to_decrypt()
            } else {
                i18n::error_secret_service_identity_passphrase_protected()
            }));
        }
        let identities = identities::read_with_callbacks(
            usable,
            self.configuration
                .ignore_missing_identities
                .unwrap_or(DEFAULT_IGNORE_MISSING_IDENTITIES),
            &PrompterCallbacks(Arc::clone(prompter)),
        )
        .map_err(|error| failed(&error))?;
        let store = decrypt_store_bytes(ciphertext, &identities).map_err(|error| failed(&error))?;
        integrity::verify_seen(
            &self.registration.name,
            self.registration.path(),
            pin,
            &store,
        )
        .map_err(|error| failed(&error))?;
        Ok(store)
    }

    fn stored_prompter(&self) -> Result<Arc<dyn Prompter>, Error> {
        guard(&self.prompter).clone().ok_or(Error::Locked)
    }

    fn set_locked(&self, state: &mut Option<Unlocked>) {
        *state = None;
        self.unlocked.store(false, Ordering::SeqCst);
    }

    /// The unlocked state, decrypted again when the store file changed
    /// since. A failed decrypt locks the collection.
    fn current(&self) -> Result<MutexGuard<'_, Option<Unlocked>>, Error> {
        let mut state = guard(&self.state);
        let Some(unlocked) = state.as_mut() else {
            return Err(Error::Locked);
        };
        let pin = self.pin()?;
        let ciphertext = self.read_file()?;
        if ciphertext != unlocked.ciphertext {
            match self
                .stored_prompter()
                .and_then(|prompter| self.decrypt(pin.as_ref(), &ciphertext, &prompter))
            {
                Ok(store) => {
                    unlocked.store = store;
                    unlocked.ciphertext = ciphertext;
                }
                Err(error) => {
                    self.set_locked(&mut state);
                    return Err(error);
                }
            }
        }
        Ok(state)
    }

    /// Applies `mutate` under the store lock and writes the store.
    fn write(
        &self,
        mutate: impl FnOnce(&mut PasswordStore) -> Result<(), Error>,
    ) -> Result<(), Error> {
        let path = self.path();
        let lock =
            try_acquire_store_lock(&path, STORE_LOCK_WAIT).map_err(|error| failed(&error))?;
        let mut state = self.current()?;
        let unlocked = state.as_mut().ok_or(Error::Locked)?;
        mutate(&mut unlocked.store)?;
        let written = write_store(&self.registration, &mut unlocked.store)
            .map_err(|error| failed(&error))
            .and_then(|()| self.read_file());
        match written {
            Ok(ciphertext) => unlocked.ciphertext = ciphertext,
            Err(error) => {
                // The plaintext no longer matches any file; the next
                // request decrypts the file again.
                unlocked.ciphertext.clear();
                return Err(error);
            }
        }
        drop(state);
        drop(lock);
        guard(&self.push).request(Instant::now());
        self.push_wake.notify_all();
        Ok(())
    }

    fn push_when_due(&self) {
        let mut debounce = guard(&self.push);
        loop {
            match debounce.remaining(Instant::now()) {
                None => {
                    debounce = self
                        .push_wake
                        .wait(debounce)
                        .unwrap_or_else(PoisonError::into_inner);
                }
                Some(remaining) if !remaining.is_zero() => {
                    debounce = self
                        .push_wake
                        .wait_timeout(debounce, remaining)
                        .unwrap_or_else(PoisonError::into_inner)
                        .0;
                }
                Some(_) => {
                    if debounce.take(Instant::now(), false) {
                        drop(debounce);
                        self.push();
                        debounce = guard(&self.push);
                    }
                }
            }
        }
    }

    /// Runs a waiting push at once, as on lock and exit.
    fn flush(&self) {
        if guard(&self.push).take(Instant::now(), true) {
            self.push();
        }
    }

    fn push(&self) {
        if let Err(error) = HookExecutor::new(self.configuration, &self.registration, self.offline)
            .execute_push_commands()
        {
            i18n::secret_service_push_failed(&self.registration.name, &format!("{error:#}"));
        }
    }

    fn item_info(name: &str, store: &PasswordStore) -> ItemInfo {
        let meta = store.secret_service.get(name);
        ItemInfo {
            name: name.to_owned(),
            label: meta
                .map(|meta| meta.label.clone())
                .filter(|label| !label.is_empty())
                .unwrap_or_else(|| name.to_owned()),
            attributes: meta.map_or_default(|meta| meta.attributes.clone()),
            content_type: meta
                .map(|meta| meta.content_type.clone())
                .filter(|content_type| !content_type.is_empty())
                .unwrap_or_else(|| String::from(DEFAULT_CONTENT_TYPE)),
            created: meta.map_or(0, |meta| meta.created),
            modified: meta.map_or(0, |meta| meta.modified),
        }
    }

    fn is_item(&self, name: &str) -> bool {
        name.starts_with(&self.prefix)
    }
}

impl Collection for FileCollection {
    fn id(&self) -> &str {
        &self.inner.registration.name
    }

    fn label(&self) -> String {
        self.inner.label.clone()
    }

    fn prefix(&self) -> &str {
        &self.inner.prefix
    }

    fn settings(&self) -> CollectionSettings {
        self.inner.settings
    }

    fn is_unlocked(&self) -> bool {
        self.inner.unlocked.load(Ordering::SeqCst)
    }

    fn unlock(&self, prompter: Arc<dyn Prompter>) -> Result<(), Error> {
        let inner = &self.inner;
        let path = inner.path();
        // Pull hooks and the read run under the store lock; the decrypt,
        // which may wait for a touch or a PIN, does not, so CLI commands on
        // this store need not wait for the user.
        let lock =
            try_acquire_store_lock(&path, STORE_LOCK_WAIT).map_err(|error| failed(&error))?;
        HookExecutor::new(inner.configuration, &inner.registration, inner.offline)
            .execute_pull_commands()
            .map_err(|error| failed(&error))?;
        let pin = inner.pin()?;
        let ciphertext = inner.read_file()?;
        drop(lock);
        let store = inner.decrypt(pin.as_ref(), &ciphertext, &prompter)?;
        *guard(&inner.prompter) = Some(prompter);
        *guard(&inner.state) = Some(Unlocked { store, ciphertext });
        inner.unlocked.store(true, Ordering::SeqCst);
        Ok(())
    }

    fn lock(&self) {
        let inner = &self.inner;
        inner.set_locked(&mut guard(&inner.state));
        *guard(&inner.prompter) = None;
        inner.flush();
    }

    fn items(&self) -> Result<Vec<ItemInfo>, Error> {
        let inner = &self.inner;
        let state = inner.current()?;
        let unlocked = state.as_ref().ok_or(Error::Locked)?;
        let items = unlocked
            .store
            .secrets
            .keys()
            .filter(|name| inner.is_item(name))
            .map(|name| Inner::item_info(name, &unlocked.store))
            .collect();
        drop(state);
        Ok(items)
    }

    fn read(&self, name: &str) -> Result<SecretValue, Error> {
        let inner = &self.inner;
        if !inner.is_item(name) {
            return Err(Error::NoSuchItem);
        }
        let state = inner.current()?;
        let store = &state.as_ref().ok_or(Error::Locked)?.store;
        let secret = store.secrets.get(name).ok_or(Error::NoSuchItem)?;
        let meta = store.secret_service.get(name);
        let value = SecretValue {
            value: Zeroizing::new(ItemMeta::decode_value(meta, secret)),
            content_type: Inner::item_info(name, store).content_type,
        };
        drop(state);
        Ok(value)
    }

    fn create(&self, name: &str, item: NewItem, now: u64) -> Result<(), Error> {
        if !self.inner.is_item(name) {
            return Err(Error::NoSuchItem);
        }
        self.inner.write(|store| {
            if store.secrets.contains_key(name) {
                return Err(Error::Exists);
            }
            let mut meta = ItemMeta {
                label: item.label,
                attributes: item.attributes,
                content_type: item.value.content_type,
                created: now,
                modified: now,
                base64: false,
            };
            let secret = meta.encode_value(&item.value.value);
            store.secrets.insert(name.to_owned(), secret);
            store.secret_service.insert(name.to_owned(), meta);
            Ok(())
        })
    }

    fn update(&self, name: &str, update: ItemUpdate, now: u64) -> Result<(), Error> {
        if !self.inner.is_item(name) {
            return Err(Error::NoSuchItem);
        }
        self.inner.write(|store| {
            if !store.secrets.contains_key(name) {
                return Err(Error::NoSuchItem);
            }
            let mut meta = store
                .secret_service
                .remove(name)
                .unwrap_or_else(|| ItemMeta {
                    label: name.to_owned(),
                    ..ItemMeta::default()
                });
            if let Some(label) = update.label {
                meta.label = label;
            }
            if let Some(attributes) = update.attributes {
                meta.attributes = attributes;
            }
            if let Some(value) = update.value {
                meta.content_type = value.content_type;
                let secret = meta.encode_value(&value.value);
                if let Some(previous) = store.secrets.insert(name.to_owned(), secret) {
                    drop(Zeroizing::new(previous));
                }
            }
            meta.modified = now;
            store.secret_service.insert(name.to_owned(), meta);
            Ok(())
        })
    }

    fn delete(&self, name: &str) -> Result<(), Error> {
        if !self.inner.is_item(name) {
            return Err(Error::NoSuchItem);
        }
        self.inner.write(|store| {
            let removed = store.secrets.remove(name).ok_or(Error::NoSuchItem)?;
            drop(Zeroizing::new(removed));
            store.secret_service.remove(name);
            Ok(())
        })
    }

    fn shutdown(&self) {
        self.inner.flush();
    }
}
