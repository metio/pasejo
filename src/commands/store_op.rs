// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

use std::fmt;
use std::fs::{self, File, OpenOptions, TryLockError};
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use pasejo_protocol::api::ClientKind;
use pasejo_protocol::policy::Action;

use crate::cli::i18n;
use crate::hooks::executor::HookExecutor;
use crate::identities;
use crate::integrity;
use crate::models::configuration::{
    Configuration, DEFAULT_CLIPBOARD_TIMEOUT_SECONDS, StoreRegistration, decrypt_store_bytes,
    decrypt_store_with, encrypt_store,
};
use crate::models::password_store::PasswordStore;
use crate::recipients::protection;
use crate::remote::funnel::{self, Fetch, Opened};
use crate::secrets;

/// How a store flow reads identities that need the user.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Prompts {
    /// age's own reader: passphrases and plugin requests on the terminal.
    Terminal,
    /// For a process whose stdin and stdout carry a protocol: identities
    /// protected by a passphrase are left out, and plugins ask for a PIN or
    /// a confirmation through pinentry alone.
    PinentryOnly,
    /// For a command run without a terminal, such as `secret resolve` started
    /// by another program: plugins ask for a PIN or a confirmation, and
    /// passphrase-protected identities for their passphrase, through pinentry
    /// alone. Without a pinentry the passphrase-protected identities are left
    /// out and plugin requests are refused, so nothing waits on a terminal
    /// nobody watches.
    PinentryWithPassphrases,
}

/// Every identity of the store is protected by a passphrase, and a flow
/// reading with [`Prompts::PinentryOnly`] cannot ask for it.
#[derive(Debug)]
pub struct PassphraseRequired;

impl fmt::Display for PassphraseRequired {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&i18n::error_identity_passphrase_needs_terminal())
    }
}

impl std::error::Error for PassphraseRequired {}

/// Every identity of the store is protected by a passphrase, and a flow
/// reading with [`Prompts::PinentryWithPassphrases`] found no pinentry to ask
/// for it.
#[derive(Debug)]
pub struct PinentryRequired;

impl fmt::Display for PinentryRequired {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&i18n::error_identity_passphrase_needs_pinentry())
    }
}

impl std::error::Error for PinentryRequired {}

/// The identities that may decrypt the store of `registration`, read as
/// `prompts` allows.
pub fn read_identities(
    configuration: &Configuration,
    registration: &StoreRegistration,
    prompts: Prompts,
) -> Result<Vec<Box<dyn age::Identity>>> {
    match prompts {
        Prompts::Terminal => configuration.read_identities(registration),
        Prompts::PinentryOnly => {
            let (usable, protected) = configuration.identity_files_without_passphrase(registration);
            if usable.is_empty() && protected {
                return Err(PassphraseRequired.into());
            }
            configuration.read_identity_files_without_terminal(usable)
        }
        Prompts::PinentryWithPassphrases if identities::callbacks::pinentry_available() => {
            configuration.read_identity_files_without_terminal(
                configuration.all_identity_files(registration),
            )
        }
        Prompts::PinentryWithPassphrases => {
            let (usable, protected) = configuration.identity_files_without_passphrase(registration);
            if usable.is_empty() && protected {
                return Err(PinentryRequired.into());
            }
            configuration.read_identity_files_without_terminal(usable)
        }
    }
}

/// Selects the store for an operation, distinguishing "the requested or
/// default store name matches no registration" from "you have no stores
/// configured at all" — the two cases the bare `select_store` `Option`
/// collapses into one unhelpful "run `pasejo store add`" message even when
/// the user merely typo'd an existing store's name. Mirrors the host's
/// `unknown_store` vs `no_store_configured` split so the CLI and the browser
/// host agree.
pub fn require_store<'a>(
    configuration: &'a Configuration,
    store_name: Option<&String>,
) -> Result<&'a StoreRegistration> {
    if let Some(registration) = configuration.select_store(store_name) {
        return Ok(registration);
    }
    configuration.missing_store_name(store_name).map_or_else(
        || Err(anyhow::anyhow!(i18n::error_no_store_in_configuration())),
        |name| Err(anyhow::anyhow!(i18n::error_unknown_store(&name))),
    )
}

/// The sidecar file whose advisory lock serializes every operation on the
/// store at `store_path`: the store's file name plus `.lock`, in the same
/// directory.
pub fn store_lock_path(store_path: &Path) -> PathBuf {
    let mut lock_path = store_path.as_os_str().to_owned();
    lock_path.push(".lock");
    PathBuf::from(lock_path)
}

/// Acquires an exclusive advisory lock on the sidecar lock file of the store
/// at `path`, creating the file (and its directory) when missing. The
/// returned `File` holds the lock; dropping it releases the lock.
///
/// Holding it across pull hooks and the `decrypt → mutate → encrypt` window
/// keeps concurrent invocations from both reading the same HOTP counter and
/// losing one increment, and keeps a pull hook from rewriting the store
/// while another process is about to encrypt its own copy over it.
///
/// The lock lives on a sidecar because every encrypt, and many pull hooks,
/// replace the store file itself: a lock on the replaced file would no
/// longer exclude a process that opens the file the path names now. The
/// sidecar is never renamed, replaced or deleted.
pub fn acquire_store_lock(path: &Path) -> Result<File> {
    let file = open_store_lock(path)?;
    file.lock()
        .with_context(|| i18n::error_could_not_acquire_store_lock(&path.display().to_string()))?;
    Ok(file)
}

/// [`acquire_store_lock`] for callers that must not wait on another
/// process indefinitely: a lock still held after `wait` is an error.
pub fn try_acquire_store_lock(path: &Path, wait: Duration) -> Result<File> {
    let file = open_store_lock(path)?;
    let path_display = path.display().to_string();
    let deadline = Instant::now() + wait;
    loop {
        match file.try_lock() {
            Ok(()) => return Ok(file),
            Err(TryLockError::WouldBlock) if Instant::now() < deadline => {
                thread::sleep(LOCK_RETRY_INTERVAL);
            }
            Err(TryLockError::WouldBlock) => {
                anyhow::bail!(i18n::error_store_lock_wait_timed_out(&path_display));
            }
            Err(TryLockError::Error(error)) => {
                return Err(error)
                    .with_context(|| i18n::error_could_not_acquire_store_lock(&path_display));
            }
        }
    }
}

const LOCK_RETRY_INTERVAL: Duration = Duration::from_millis(50);

fn open_store_lock(path: &Path) -> Result<File> {
    let lock_path = store_lock_path(path);
    let lock_display = lock_path.display().to_string();
    if let Some(parent) = lock_path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    {
        fs::create_dir_all(parent)
            .with_context(|| i18n::error_could_not_open_store_for_lock(&lock_display))?;
    }
    let mut options = OpenOptions::new();
    options.write(true).create(true).truncate(false);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options
        .open(&lock_path)
        .with_context(|| i18n::error_could_not_open_store_for_lock(&lock_display))
}

/// Whether the closure passed to [`with_store_for`] and its siblings modified
/// the password store. `Modified` triggers re-encryption and the push hooks;
/// `Unchanged` skips both.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StoreMutation {
    Unchanged,
    Modified,
}

/// A store opened for an operation. Produced by [`open_store_fetching`], the
/// shared front half of every store flow: the selected `registration`, a
/// throttled `hooks` executor (`None` for a remote store, which has no hooks),
/// the held store `lock`, the decrypted `store`, and for a remote store what
/// [`persist`] needs to commit changes. The caller continues under the lock
/// and decides when to persist, drop the lock, and run push hooks.
pub struct OpenStore<'a> {
    pub registration: &'a StoreRegistration,
    pub hooks: Option<HookExecutor<'a>>,
    pub lock: File,
    pub store: PasswordStore,
    pub remote: Option<Box<Opened>>,
}

/// Writes `store` back where it came from: encrypts the store file, or
/// commits what changed to the server.
pub fn persist(
    registration: &StoreRegistration,
    remote: &mut Option<Box<Opened>>,
    store: &PasswordStore,
) -> Result<()> {
    if let Some(opened) = remote {
        return opened.save(store).map(|_| ());
    }
    encrypt_store(registration, store).context(i18n::error_cannot_encrypt_store())?;
    protection::warn_if_classic(&registration.name, &store.recipients);
    Ok(())
}

/// How long a copied value stays in the clipboard: the configured time,
/// capped by a remote store's `clipboard_clear_seconds` policy.
#[must_use]
pub fn clipboard_duration(configuration: &Configuration, remote: Option<&Opened>) -> Duration {
    let wanted = configuration
        .clipboard_timeout
        .unwrap_or(DEFAULT_CLIPBOARD_TIMEOUT_SECONDS);
    let seconds = remote.map_or(wanted, |opened| {
        u64::from(
            opened
                .policy
                .clipboard_clear(u32::try_from(wanted).unwrap_or(u32::MAX)),
        )
    });
    Duration::from_secs(seconds)
}

/// Runs the push hooks of a file store.
pub fn push(hooks: Option<&HookExecutor<'_>>) -> Result<()> {
    hooks.map_or(Ok(()), HookExecutor::execute_push_commands)
}

/// Opens the selected file store whole. It takes no policy action, so it
/// refuses remote stores, whose values are read only after the
/// organization's policy allowed an [`Action`].
pub fn open_file_store<'a>(
    configuration: &'a Configuration,
    store_name: Option<&String>,
    offline: bool,
) -> Result<OpenStore<'a>> {
    require_file_store(require_store(configuration, store_name)?)?;
    open(
        configuration,
        store_name,
        offline,
        false,
        &Fetch::Everything,
        None,
        Prompts::Terminal,
    )
}

/// The shared opening sequence — require a store, take the store lock, run
/// pull hooks (throttled), decrypt. This is the front half of
/// [`with_store_fetching_then`]; commands whose tail differs from the standard
/// `mutate → encrypt → push` (e.g. OTP `show`, which must persist the bumped
/// HOTP counter only *after* delivering the code) call this directly and
/// hand-roll only their tail, so the select/lock/pull/decrypt order has one
/// definition instead of drifting copies.
///
/// Of a remote store it reads only what `fetch` names, for `action`, which the
/// organization's policy must allow before any value is fetched. File stores
/// have no policy.
pub fn open_store_fetching<'a>(
    configuration: &'a Configuration,
    store_name: Option<&String>,
    offline: bool,
    fetch: &Fetch,
    action: Option<Action>,
) -> Result<OpenStore<'a>> {
    open(
        configuration,
        store_name,
        offline,
        false,
        fetch,
        action,
        Prompts::Terminal,
    )
}

/// [`open_file_store`] for the bootstrap path: when the store file does not
/// exist yet, it skips the pull hooks and the decrypt and starts from an empty
/// `PasswordStore` instead. The existence check runs under the store lock,
/// so two concurrent bootstraps cannot both start from an empty store.
pub fn open_or_create_store<'a>(
    configuration: &'a Configuration,
    store_name: Option<&String>,
    offline: bool,
) -> Result<OpenStore<'a>> {
    open(
        configuration,
        store_name,
        offline,
        true,
        &Fetch::Everything,
        None,
        Prompts::Terminal,
    )
}

/// Refuses commands that act on store files, such as recipients and hooks,
/// for a remote store.
pub fn require_file_store(registration: &StoreRegistration) -> Result<()> {
    if registration.remote.is_some() {
        anyhow::bail!(i18n::error_remote_store_command_not_applicable(
            &registration.name
        ));
    }
    Ok(())
}

fn open<'a>(
    configuration: &'a Configuration,
    store_name: Option<&String>,
    offline: bool,
    create: bool,
    fetch: &Fetch,
    action: Option<Action>,
    prompts: Prompts,
) -> Result<OpenStore<'a>> {
    let registration = require_store(configuration, store_name)?;
    if registration.remote.is_some() && create {
        require_file_store(registration)?;
    }
    let lock = acquire_store_lock(registration.path())?;
    open_locked(
        configuration,
        registration,
        lock,
        offline,
        create,
        fetch,
        action,
        prompts,
    )
}

/// The rest of [`open`] for a store whose `lock` the caller already holds:
/// pull hooks and decrypt for a file store, the remote funnel for a
/// remote store. Operations on two stores take both locks first, in a
/// fixed order, and then open each store with this.
#[allow(clippy::too_many_arguments)]
pub fn open_locked<'a>(
    configuration: &'a Configuration,
    registration: &'a StoreRegistration,
    lock: File,
    offline: bool,
    create: bool,
    fetch: &Fetch,
    action: Option<Action>,
    prompts: Prompts,
) -> Result<OpenStore<'a>> {
    if let Some(location) = &registration.remote {
        let identities = read_identities(configuration, registration, prompts)?;
        let (opened, store) = funnel::open_with(
            configuration,
            registration,
            location,
            identities,
            fetch,
            ClientKind::Cli,
            action,
        )?;
        return Ok(OpenStore {
            registration,
            hooks: None,
            lock,
            store,
            remote: Some(Box::new(opened)),
        });
    }
    crate::remote::policy::allow_file_store(configuration)?;
    let hooks = HookExecutor::new(configuration, registration, offline);
    let store = if create && !registration.path().exists() {
        PasswordStore::default()
    } else {
        hooks.execute_pull_commands()?;
        let store = decrypt_store_with(
            registration.path(),
            &read_identities(configuration, registration, prompts)?,
        )?;
        integrity::verify(&registration.name, registration.path(), &store)?;
        store
    };
    Ok(OpenStore {
        registration,
        hooks: Some(hooks),
        lock,
        store,
        remote: None,
    })
}

/// A store read to release a value. No lock is held, so nothing may be
/// written back.
pub struct ReadStore {
    pub store: PasswordStore,
    pub remote: Option<Box<Opened>>,
}

/// Reads the store of `registration` for `action`, waiting at most `wait`
/// for its lock.
///
/// A file store is locked only while its pull hooks run and the file is read.
/// Identities may wait for a touch or a pinentry dialog, and other processes
/// need not wait for that. A remote store takes no lock: its index pin is the
/// only file written, and it is replaced as a whole.
pub fn read_store(
    configuration: &Configuration,
    registration: &StoreRegistration,
    wait: Duration,
    offline: bool,
    fetch: &Fetch,
    action: Action,
    prompts: Prompts,
) -> Result<ReadStore> {
    if let Some(location) = &registration.remote {
        let (opened, store) = funnel::open_with(
            configuration,
            registration,
            location,
            read_identities(configuration, registration, prompts)?,
            fetch,
            ClientKind::Cli,
            Some(action),
        )?;
        return Ok(ReadStore {
            store,
            remote: Some(Box::new(opened)),
        });
    }
    crate::remote::policy::allow_file_store(configuration)?;
    let lock = try_acquire_store_lock(registration.path(), wait)?;
    HookExecutor::new(configuration, registration, offline).execute_pull_commands()?;
    let pin = integrity::load(registration.path())?;
    let encrypted = secrets::read_encrypted(registration.path())?;
    drop(lock);
    let identities = read_identities(configuration, registration, prompts)?;
    let store = decrypt_store_bytes(&encrypted, &identities)?;
    integrity::verify_seen(
        &registration.name,
        registration.path(),
        pin.as_ref(),
        &store,
    )?;
    Ok(ReadStore {
        store,
        remote: None,
    })
}

/// Run `f` against the selected file store, handling the full lifecycle:
/// select store → lock → pull hooks → decrypt → run `f` → (encrypt + push hooks
/// if `f` returned [`StoreMutation::Modified`]). Returns the closure's value.
///
/// Bails with the localized "no store" error when no store can be selected,
/// and refuses remote stores as [`open_file_store`] does.
pub fn with_file_store<F, T>(
    configuration: &Configuration,
    store_name: Option<&String>,
    offline: bool,
    f: F,
) -> Result<T>
where
    F: FnOnce(&StoreRegistration, &mut PasswordStore) -> Result<(T, StoreMutation)>,
{
    require_file_store(require_store(configuration, store_name)?)?;
    with_store_fetching_then(
        configuration,
        store_name,
        offline,
        &Fetch::Everything,
        None,
        f,
        |_, _| Ok(()),
    )
}

/// [`with_file_store`] for file and remote stores, reading only what `fetch`
/// names from a remote store. It decides no policy, so a command that hands
/// out or judges values uses [`with_store_for`].
pub fn with_store_fetching<F, T>(
    configuration: &Configuration,
    store_name: Option<&String>,
    offline: bool,
    fetch: &Fetch,
    f: F,
) -> Result<T>
where
    F: FnOnce(&StoreRegistration, &mut PasswordStore) -> Result<(T, StoreMutation)>,
{
    with_store_fetching_then(
        configuration,
        store_name,
        offline,
        fetch,
        None,
        f,
        |_, _| Ok(()),
    )
}

/// [`with_store_fetching`] for `action`, which the organization's policy
/// of a remote store must allow before any value is fetched.
pub fn with_store_for<F, T>(
    configuration: &Configuration,
    store_name: Option<&String>,
    offline: bool,
    fetch: &Fetch,
    action: Action,
    f: F,
) -> Result<T>
where
    F: FnOnce(&StoreRegistration, &mut PasswordStore) -> Result<(T, StoreMutation)>,
{
    with_store_fetching_then(
        configuration,
        store_name,
        offline,
        fetch,
        Some(action),
        f,
        |_, _| Ok(()),
    )
}

/// [`with_store_fetching`] with a `then` callback that runs after the store
/// is written and before the push hooks, so output appears between the
/// pull-hook and push-hook logs. `then` runs whatever the [`StoreMutation`]
/// and receives the opened remote store, whose policy caps the clipboard
/// timeout.
pub fn with_store_fetching_then<F, P, T>(
    configuration: &Configuration,
    store_name: Option<&String>,
    offline: bool,
    fetch: &Fetch,
    action: Option<Action>,
    f: F,
    then: P,
) -> Result<T>
where
    F: FnOnce(&StoreRegistration, &mut PasswordStore) -> Result<(T, StoreMutation)>,
    P: FnOnce(&T, Option<&Opened>) -> Result<()>,
{
    run(
        configuration,
        store_name,
        offline,
        fetch,
        action,
        Prompts::Terminal,
        f,
        then,
    )
}

/// [`with_store_for`] reading identities as `prompts` allows, for flows
/// that cannot use the terminal.
pub fn with_store_prompting<F, T>(
    configuration: &Configuration,
    store_name: Option<&String>,
    offline: bool,
    fetch: &Fetch,
    action: Action,
    prompts: Prompts,
    f: F,
) -> Result<T>
where
    F: FnOnce(&StoreRegistration, &mut PasswordStore) -> Result<(T, StoreMutation)>,
{
    run(
        configuration,
        store_name,
        offline,
        fetch,
        Some(action),
        prompts,
        f,
        |_, _| Ok(()),
    )
}

#[allow(clippy::too_many_arguments)]
fn run<F, P, T>(
    configuration: &Configuration,
    store_name: Option<&String>,
    offline: bool,
    fetch: &Fetch,
    action: Option<Action>,
    prompts: Prompts,
    f: F,
    then: P,
) -> Result<T>
where
    F: FnOnce(&StoreRegistration, &mut PasswordStore) -> Result<(T, StoreMutation)>,
    P: FnOnce(&T, Option<&Opened>) -> Result<()>,
{
    // The lock acquired by `open` is held across pull → decrypt → mutate →
    // persist so concurrent invocations cannot both read the same store
    // state, both mutate, and have the later writer's encrypt clobber the
    // earlier writer's changes (most visibly: a HOTP counter advancing by
    // one instead of two for two parallel `otp show` calls, or a pulled
    // change reverted by a writer that decrypted before the pull). It is
    // released before push hooks so long-running network syncs do not
    // serialize unnecessarily.
    let OpenStore {
        registration,
        hooks,
        lock,
        mut store,
        mut remote,
    } = open(
        configuration,
        store_name,
        offline,
        false,
        fetch,
        action,
        prompts,
    )?;
    let (value, mutation) = f(registration, &mut store)?;
    if matches!(mutation, StoreMutation::Modified) {
        persist(registration, &mut remote, &store)?;
    }
    drop(lock);
    then(&value, remote.as_deref())?;
    if matches!(mutation, StoreMutation::Modified) {
        push(hooks.as_ref())?;
    }
    Ok(value)
}

#[cfg(test)]
mod tests {
    // Classic keys stay supported next to post-quantum ones.
    #![allow(deprecated)]

    use std::sync::mpsc;
    use std::time::Duration;

    use assert_fs::TempDir;
    use assert_fs::prelude::*;

    use super::*;
    use crate::models::configuration::RemoteLocation;

    fn registration(name: &str) -> StoreRegistration {
        StoreRegistration {
            path: std::path::PathBuf::from(format!("/tmp/{name}")),
            name: name.to_string(),
            identities: vec![],
            pull_commands: vec![],
            push_commands: vec![],
            ..StoreRegistration::default()
        }
    }

    fn config_with(stores: Vec<StoreRegistration>) -> Configuration {
        Configuration {
            stores,
            ..Configuration::default()
        }
    }

    #[test]
    fn require_store_returns_the_named_store_when_it_exists() {
        crate::cli::i18n::init_for_tests();
        let cfg = config_with(vec![registration("alpha"), registration("beta")]);
        let got = require_store(&cfg, Some(&String::from("beta"))).unwrap();
        assert_eq!(got.name, "beta");
    }

    #[test]
    fn require_store_falls_back_to_the_first_store_when_no_name_is_given() {
        crate::cli::i18n::init_for_tests();
        let cfg = config_with(vec![registration("alpha"), registration("beta")]);
        let got = require_store(&cfg, None).unwrap();
        assert_eq!(got.name, "alpha");
    }

    #[test]
    fn whole_store_openers_refuse_a_remote_store_before_taking_its_lock() {
        crate::cli::i18n::init_for_tests();
        let temp = TempDir::new().unwrap();
        let remote = StoreRegistration {
            path: temp.child("team").path().to_path_buf(),
            remote: Some(RemoteLocation {
                server: String::from("https://pasejo.example"),
                org: String::from("org"),
                store: String::from("store"),
            }),
            ..registration("team")
        };
        let lock = store_lock_path(remote.path());
        let cfg = config_with(vec![remote]);
        let expected = i18n::error_remote_store_command_not_applicable("team");

        let mut ran = false;
        let refused = with_file_store(&cfg, None, true, |_, _| {
            ran = true;
            Ok(((), StoreMutation::Unchanged))
        });
        assert_eq!(refused.unwrap_err().to_string(), expected);
        assert!(!ran);

        let refused = open_file_store(&cfg, None, true).map(|_| ());
        assert_eq!(refused.unwrap_err().to_string(), expected);
        assert!(!lock.exists());
    }

    #[test]
    fn require_store_names_the_unknown_store_rather_than_claiming_none_configured() {
        // The whole reason `require_store` exists: a typo against a populated
        // config must report the unknown name, not collapse into the
        // empty-config "run `store add`" message.
        crate::cli::i18n::init_for_tests();
        let cfg = config_with(vec![registration("alpha")]);
        let message = require_store(&cfg, Some(&String::from("alfa")))
            .unwrap_err()
            .to_string();
        assert!(message.contains("alfa"), "should name the typo: {message}");
        assert!(
            !message.contains("store add"),
            "should not be the empty-config message: {message}"
        );
    }

    #[test]
    fn require_store_names_an_unregistered_default_store() {
        if std::env::var_os(crate::cli::environment_variables::PASEJO_DEFAULT_STORE).is_some() {
            return;
        }
        crate::cli::i18n::init_for_tests();
        let cfg = Configuration {
            default_store: Some(String::from("gone")),
            ..config_with(vec![registration("alpha")])
        };
        let message = require_store(&cfg, None).unwrap_err().to_string();
        assert!(
            message.contains("gone"),
            "should name the default: {message}"
        );
        assert!(
            !message.contains("store add"),
            "should not be the empty-config message: {message}"
        );
    }

    #[test]
    fn require_store_reports_no_store_when_the_configuration_is_empty() {
        crate::cli::i18n::init_for_tests();
        let cfg = config_with(vec![]);
        let message = require_store(&cfg, None).unwrap_err().to_string();
        assert!(
            message.contains("No store found"),
            "expected the empty-config message: {message}"
        );
    }

    #[test]
    fn store_lock_path_appends_lock_to_the_store_file_name() {
        assert_eq!(
            store_lock_path(Path::new("/data/pasejo.store")),
            PathBuf::from("/data/pasejo.store.lock")
        );
    }

    #[test]
    fn acquire_store_lock_creates_the_sidecar_for_a_missing_store_file() {
        let temp = TempDir::new().unwrap();
        let missing = temp.child("nested").child("never-existed");

        let lock = acquire_store_lock(missing.path()).unwrap();
        assert!(store_lock_path(missing.path()).is_file());
        assert!(!missing.path().exists());
        drop(lock);
    }

    #[test]
    fn acquire_store_lock_leaves_the_store_file_untouched() {
        let temp = TempDir::new().unwrap();
        let file = temp.child("store");
        file.write_str("payload").unwrap();

        let lock = acquire_store_lock(file.path()).unwrap();
        drop(lock);
        file.assert("payload");
    }

    #[test]
    fn acquire_store_lock_is_reacquirable_after_drop() {
        let temp = TempDir::new().unwrap();
        let file = temp.child("store");
        file.write_str("payload").unwrap();

        let first = acquire_store_lock(file.path()).unwrap();
        drop(first);
        let second = acquire_store_lock(file.path());
        assert!(second.is_ok());
    }

    #[test]
    fn try_acquire_store_lock_times_out_while_the_lock_is_held() {
        crate::cli::i18n::init_for_tests();
        let temp = TempDir::new().unwrap();
        let file = temp.child("store");

        let held = acquire_store_lock(file.path()).unwrap();
        let attempt = try_acquire_store_lock(file.path(), Duration::from_millis(100));
        assert!(attempt.is_err());
        drop(held);
        assert!(try_acquire_store_lock(file.path(), Duration::from_millis(100)).is_ok());
    }

    fn read(configuration: &Configuration, wait: Duration) -> Result<ReadStore> {
        read_store(
            configuration,
            &configuration.stores[0],
            wait,
            true,
            &Fetch::Lookup,
            Action::Fill,
            Prompts::PinentryOnly,
        )
    }

    #[test]
    fn read_store_returns_the_store_with_its_lock_free_and_gives_up_on_a_held_one() {
        crate::cli::i18n::init_for_tests();
        let temp = TempDir::new().unwrap();
        let identity = age::x25519::Identity::generate();
        let identity_file = temp.child("identity");
        identity_file
            .write_str(age::secrecy::ExposeSecret::expose_secret(
                &identity.to_string(),
            ))
            .unwrap();
        let mut store = PasswordStore::default();
        store
            .recipients
            .push(crate::models::password_store::Recipient {
                name: String::from("test"),
                public_key: identity.to_public().to_string(),
            });
        store
            .secrets
            .insert(String::from("a"), String::from("hunter2"));
        let registration = StoreRegistration {
            path: temp.child("store").path().to_path_buf(),
            identities: vec![crate::models::configuration::Identity {
                file: identity_file.path().to_path_buf(),
            }],
            ..registration("alpha")
        };
        encrypt_store(&registration, &store).unwrap();
        let path = registration.path().to_path_buf();
        let configuration = config_with(vec![registration]);

        let opened = read(&configuration, Duration::ZERO).unwrap();
        assert_eq!(opened.store.secrets["a"], "hunter2");
        let held = try_acquire_store_lock(&path, Duration::ZERO)
            .expect("the lock is free while the caller keeps the store");

        let refused = read(&configuration, Duration::from_millis(100))
            .err()
            .unwrap();
        assert_eq!(
            refused.to_string(),
            i18n::error_store_lock_wait_timed_out(&path.display().to_string())
        );
        drop(held);
        assert!(read(&configuration, Duration::ZERO).is_ok());
    }

    #[test]
    fn acquire_store_lock_blocks_concurrent_acquisition_until_first_drops() {
        let temp = TempDir::new().unwrap();
        let file = temp.child("store");
        file.write_str("payload").unwrap();
        let path = file.path().to_path_buf();

        let guard = acquire_store_lock(&path).unwrap();

        let (tx, rx) = mpsc::channel();
        let worker = std::thread::spawn(move || {
            let second = acquire_store_lock(&path).unwrap();
            // Signal the moment the worker acquires the lock.
            tx.send(()).unwrap();
            // Hold the lock until the test verifies the signal, then drop.
            drop(second);
        });

        // The worker must NOT have signalled within 150ms — proving its
        // `acquire_store_lock` call is blocked on the first guard.
        assert!(
            rx.recv_timeout(Duration::from_millis(150)).is_err(),
            "second acquisition completed while the first guard was still held"
        );

        // Releasing the first guard must unblock the worker.
        drop(guard);
        rx.recv_timeout(Duration::from_secs(2))
            .expect("second acquisition should succeed within 2s of first being released");
        worker.join().unwrap();
    }

    #[test]
    fn acquire_store_lock_serializes_a_waiter_and_a_newcomer_after_the_file_is_replaced() {
        let temp = TempDir::new().unwrap();
        let file = temp.child("store");
        file.write_str("payload").unwrap();
        let path = file.path().to_path_buf();

        let guard_a = acquire_store_lock(&path).unwrap();

        let (b_acquired_tx, b_acquired_rx) = mpsc::channel();
        let (b_release_tx, b_release_rx) = mpsc::channel::<()>();
        let b_path = path.clone();
        let waiter_b = std::thread::spawn(move || {
            let guard_b = acquire_store_lock(&b_path).unwrap();
            b_acquired_tx.send(()).unwrap();
            b_release_rx.recv().unwrap();
            drop(guard_b);
        });
        // Give B time to block on the lock.
        std::thread::sleep(Duration::from_millis(100));

        crate::cli::atomic_write::write(&path, b"replaced").unwrap();
        drop(guard_a);
        b_acquired_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("B should acquire once A releases");

        let (c_acquired_tx, c_acquired_rx) = mpsc::channel();
        let newcomer_c = std::thread::spawn(move || {
            let guard_c = acquire_store_lock(&path).unwrap();
            c_acquired_tx.send(()).unwrap();
            drop(guard_c);
        });

        assert!(
            c_acquired_rx
                .recv_timeout(Duration::from_millis(150))
                .is_err(),
            "C acquired the lock while B still held it"
        );

        b_release_tx.send(()).unwrap();
        waiter_b.join().unwrap();
        c_acquired_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("C should acquire once B releases");
        newcomer_c.join().unwrap();
    }
}
