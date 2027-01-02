// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

use std::env::var_os;
use std::ffi::OsString;
use std::fs;
use std::io;
use std::path::{Path, PathBuf, absolute};
use std::sync::OnceLock;

use anyhow::{Context, Result};
use directories::ProjectDirs;
use pasejo_protocol::Id;
use serde::{Deserialize, Serialize};
use toml::Table;

use crate::cli::{atomic_write, constants, environment_variables, i18n};
use crate::models::password_store::{self, PasswordStore};
use crate::{identities, recipients, secrets};

static CACHED_CONFIGURATION: OnceLock<Configuration> = OnceLock::new();

/// Built-in defaults for the optional configuration options. Each is the
/// single source for its default: `config get` prints it when the option is
/// unset, and every consumption site applies it via `unwrap_or`, so the
/// printed default and the effective behaviour can never drift apart.
pub const DEFAULT_IGNORE_MISSING_IDENTITIES: bool = true;
pub const DEFAULT_CLIPBOARD_TIMEOUT_SECONDS: u64 = 45;
pub const DEFAULT_CLIPBOARD_NOTIFY: bool = true;
pub const DEFAULT_REQUIRE_POST_QUANTUM_TLS: bool = false;
pub const DEFAULT_KEY_DOWNLOAD_TIMEOUT_SECONDS: u64 = 30;
pub const DEFAULT_HOOK_INTERVAL_SECONDS: u64 = 60 * 60 * 24;
pub const DEFAULT_SECRET_SERVICE_LOCK_AFTER_SECONDS: u64 = 15 * 60;
pub const DEFAULT_SECRET_SERVICE_PUSH_DEBOUNCE_SECONDS: u64 = 30;
pub const DEFAULT_SECRET_SERVICE_UNLOCK_AT_START: bool = false;
pub const DEFAULT_SECRET_SERVICE_LOCK_ON_SCREEN_LOCK: bool = true;
pub const DEFAULT_SECRET_SERVICE_UNLOCK_ON_SEARCH: bool = true;

#[derive(Debug, Serialize, Deserialize, Default, Clone)]
pub struct Configuration {
    /// All registered stores the user has configured on their system
    #[serde(default)]
    pub stores: Vec<StoreRegistration>,

    /// Global identities used for all stores
    #[serde(default)]
    pub identities: Vec<Identity>,

    /// The default store to use when no store name was specified
    pub default_store: Option<String>,

    /// Toggle whether missing identity files will be ignored. Defaults to
    /// `true` so users with multiple hardware tokens (e.g. Yubikeys) can
    /// plug in whichever backup is available without listing every key
    /// explicitly. age still requires a matching recipient to decrypt, so
    /// a missing identity surfaces as "cannot decrypt" rather than as a
    /// silent fallback to the wrong key.
    pub ignore_missing_identities: Option<bool>,

    /// How long should secrets/OTPs be kept in the clipboard in seconds?
    pub clipboard_timeout: Option<u64>,

    /// Whether to show a desktop notification when the clipboard is
    /// cleared (or fails to clear). Defaults to `true` so users see a
    /// confirmation. Set to `false` to silence the popup — the
    /// stderr warnings on clear failure are still emitted regardless.
    pub clipboard_notify: Option<bool>,

    /// How long to wait when downloading a public key from a provider
    /// (Codeberg / GitHub / GitLab) before aborting with an error.
    /// Defaults to 30 seconds. The download is a small file fetch and
    /// should complete in well under a second on a healthy provider; a
    /// shorter cap turns provider outages into prompt failures rather
    /// than apparent hangs of the CLI (and of the test suite).
    pub key_download_timeout_seconds: Option<u64>,

    /// Time in seconds between automated execution of configured pull commands
    pub pull_interval_seconds: Option<u64>,

    /// Time in seconds between automated execution of configured push commands
    pub push_interval_seconds: Option<u64>,

    /// Whether connections to pasejo servers refuse a TLS handshake that
    /// settles on a classic key exchange. Defaults to `false`, which connects
    /// and warns, because a server operator may need time to upgrade; a
    /// recorded classic session is decryptable once a quantum computer
    /// exists.
    pub require_post_quantum_tls: Option<bool>,

    /// Global pull commands used for all stores
    #[serde(default)]
    pub pull_commands: Vec<String>,

    /// Global push commands used for all stores
    #[serde(default)]
    pub push_commands: Vec<String>,

    /// Servers this installation is registered with as a device
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub servers: Vec<ServerRegistration>,

    /// The secrets `systemd-credential serve` may hand to which unit
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub systemd_credentials: Vec<SystemdCredential>,

    /// Which stores `pasejo secret-service serve` exports and how
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_service: Option<SecretServiceConfiguration>,

    /// Keys this version does not know, kept so saving the configuration
    /// does not drop options written by a newer pasejo.
    #[serde(flatten)]
    pub extra: Table,
}

#[derive(Debug, Serialize, Deserialize, Default, Clone)]
pub struct StoreRegistration {
    /// The local file system path of the store
    pub path: PathBuf,

    /// The name of the store
    pub name: String,

    /// The identities used in the store
    pub identities: Vec<Identity>,

    /// The commands to execute when pulling changes into the store
    pub pull_commands: Vec<String>,

    /// The commands to execute when pushing changes from the store
    pub push_commands: Vec<String>,

    /// Where the store lives on a server. For a remote store, `path` is
    /// the directory caching what the client verified.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote: Option<RemoteLocation>,

    /// Keys this version does not know, kept so saving the configuration
    /// does not drop options written by a newer pasejo.
    #[serde(flatten)]
    pub extra: Table,
}

/// One unit's permission to load one credential from one secret: the
/// credential `credential` of the unit `unit` is the secret `secret` of
/// the store `store`. Every field must be given, and unknown fields are
/// refused, so a misspelt entry fails to load rather than widening what a
/// unit receives.
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SystemdCredential {
    pub unit: String,
    pub credential: String,
    pub store: String,
    pub secret: String,
}

/// The `[secret_service]` table: the stores exported as Secret Service
/// collections. No store is exported unless it is listed.
#[derive(Debug, Serialize, Deserialize, Default, Clone)]
pub struct SecretServiceConfiguration {
    /// The store the `default` alias names; it must be listed
    pub default: Option<String>,

    /// Idle timeout in seconds of every collection that sets none; 0 never
    /// locks on idle
    pub lock_after_seconds: Option<u64>,

    /// Seconds without another write before the push hooks run once
    pub push_debounce_seconds: Option<u64>,

    /// The exported stores
    #[serde(default)]
    pub collections: Vec<SecretServiceCollection>,

    /// Keys this version does not know, kept so saving the configuration
    /// does not drop options written by a newer pasejo.
    #[serde(flatten)]
    pub extra: Table,
}

/// One `[[secret_service.collections]]` entry.
#[derive(Debug, Serialize, Deserialize, Default, Clone)]
pub struct SecretServiceCollection {
    /// The name of a registered store
    pub store: String,

    /// The label clients show; the store name when unset
    pub label: Option<String>,

    /// Only secrets whose names start with it are items; new items are
    /// named under it
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub prefix: String,

    /// Unlock when the service starts
    pub unlock_at_start: Option<bool>,

    /// Idle timeout in seconds; 0 never locks on idle
    pub lock_after_seconds: Option<u64>,

    /// Lock when the screen locks or the system sleeps
    pub lock_on_screen_lock: Option<bool>,

    /// Unlock while a search of the locked collection waits
    pub unlock_on_search: Option<bool>,

    /// Keys this version does not know, kept so saving the configuration
    /// does not drop options written by a newer pasejo.
    #[serde(flatten)]
    pub extra: Table,
}

#[derive(Debug, Serialize, Deserialize, Default, Clone)]
pub struct Identity {
    pub file: PathBuf,
}

/// This installation as a device of one server. The signing key and the
/// session live in the local data directory, never in the configuration.
#[derive(Debug, Serialize, Deserialize, Default, Clone, PartialEq, Eq)]
pub struct ServerRegistration {
    /// The server's base URL, without a trailing slash
    pub url: String,

    /// The device identifier, 32 hexadecimal characters
    pub device: String,

    /// The device label shown to approvers
    pub label: String,

    /// The age recipient the server's wrappings are encrypted to
    pub recipient: String,

    /// The server's checkpoint key, pinned at the first sign-in
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checkpoint_key: Option<CheckpointPin>,

    /// A file holding a workload token, read again whenever the session
    /// has expired
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workload_token: Option<PathBuf>,

    /// A command printing a workload token, the program followed by its
    /// arguments, run without a shell whenever the session has expired
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workload_token_command: Option<Vec<String>>,

    /// Organizations this machine signs in to by the SPIFFE ID their log
    /// binds to it, one session each. When there are any, the device signs
    /// in no other way. They are listed apart from `orgs`, because a machine
    /// needs its session before it can join.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub workload_orgs: Vec<String>,

    /// The server's public origin, where the machine reaches the server
    /// under another address. It names the server in the audience of a
    /// JWT-SVID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_origin: Option<String>,

    /// Organizations whose genesis this device pinned
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub orgs: Vec<OrgRegistration>,

    /// The hardware attestation of the recipient, carried into every
    /// enrollment of the device
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attestation: Option<pasejo_protocol::attestation::DeviceAttestation>,
}

/// A pinned checkpoint key as the configuration holds it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum CheckpointPin {
    /// A composite ML-DSA-87 + ECDSA P-384 key.
    Key(pasejo_protocol::envelope::PublicKey),
    /// A pin in any other form, such as an Ed25519 key as base64 text. It
    /// still parses, so `pasejo server logout --forget` can remove the
    /// registration, and is refused wherever the key is used.
    Unsupported(toml::Value),
}

// Equality only decides whether a pin changed; an unsupported pin holding
// a NaN float is refused before it is compared.
impl Eq for CheckpointPin {}

/// Where a machine's workload token comes from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WorkloadTokenSource {
    /// A file, read again on every sign-in
    File(PathBuf),
    /// A command, run again on every sign-in
    Command(Vec<String>),
}

/// How a device signs in to its server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignIn {
    /// A person approves each sign-in.
    Person,
    /// A rule of the server's configuration names the machine. One session
    /// reaches every organization of it.
    Machine(WorkloadTokenSource),
    /// The logs of these organizations bind the machine to the SPIFFE ID of
    /// its token. Each of them needs a session of its own.
    Workload {
        source: WorkloadTokenSource,
        orgs: Vec<Id>,
    },
}

impl ServerRegistration {
    /// The pinned checkpoint key, `None` before the first sign-in.
    ///
    /// # Errors
    ///
    /// Fails when the pin is not a composite key: the device has to be
    /// registered again.
    pub fn pinned_checkpoint_key(&self) -> Result<Option<&pasejo_protocol::envelope::PublicKey>> {
        match &self.checkpoint_key {
            None => Ok(None),
            Some(CheckpointPin::Key(key)) if key.check().is_ok() => Ok(Some(key)),
            Some(_) => {
                anyhow::bail!(i18n::error_remote_checkpoint_key_outdated(&self.url))
            }
        }
    }

    /// Whether this device signs in as a machine, with a workload token.
    #[must_use]
    pub const fn is_machine(&self) -> bool {
        self.workload_token.is_some() || self.workload_token_command.is_some()
    }

    /// Whether this is a machine that signs in to organizations and has not
    /// done so yet. Such a registration is stored before its first sign-in,
    /// so that every attempt has the same key, and pins the server's
    /// checkpoint key once one succeeded.
    pub const fn never_signed_in(&self) -> bool {
        self.checkpoint_key.is_none() && !self.workload_orgs.is_empty()
    }

    /// How this device signs in.
    ///
    /// # Errors
    ///
    /// Fails when the registration names both a token file and a token
    /// command, when it lists organizations to sign in to without either,
    /// and when one of them is no identifier.
    pub fn sign_in(&self) -> Result<SignIn> {
        let source = match (&self.workload_token, &self.workload_token_command) {
            (Some(_), Some(_)) => {
                anyhow::bail!(i18n::error_remote_workload_token_sources_conflict(
                    &self.url
                ))
            }
            (Some(path), None) => Some(WorkloadTokenSource::File(path.clone())),
            (None, Some(command)) => Some(WorkloadTokenSource::Command(command.clone())),
            (None, None) => None,
        };
        let orgs = self
            .workload_orgs
            .iter()
            .map(|org| crate::remote::connect::parse_id(org))
            .collect::<Result<Vec<Id>>>()?;
        match source {
            None if orgs.is_empty() => Ok(SignIn::Person),
            None => anyhow::bail!(i18n::error_remote_workload_source_required()),
            Some(source) if orgs.is_empty() => Ok(SignIn::Machine(source)),
            Some(source) => Ok(SignIn::Workload { source, orgs }),
        }
    }
}

/// An organization and the hash of its genesis entry.
#[derive(Debug, Serialize, Deserialize, Default, Clone, PartialEq, Eq)]
pub struct OrgRegistration {
    pub id: String,
    pub name: String,
    pub genesis: String,
}

impl OrgRegistration {
    /// The registration of `log`'s organization, pinning its genesis.
    #[must_use]
    pub fn for_log(id: &str, name: &str, log: &pasejo_protocol::log::OrgLog) -> Self {
        Self {
            id: id.to_owned(),
            name: name.to_owned(),
            genesis: pasejo_protocol::encoding::b64(&log.genesis_hash().0),
        }
    }
}

/// A store on a server.
#[derive(Debug, Serialize, Deserialize, Default, Clone, PartialEq, Eq)]
pub struct RemoteLocation {
    pub server: String,
    pub org: String,
    pub store: String,
}

impl Configuration {
    pub fn load_configuration() -> Result<Self> {
        let config_path = Self::config_path()?;
        Self::migrate_legacy_config_path(&config_path)?;
        Self::load_from_path(&config_path)
    }

    fn load_from_path(config_path: &Path) -> Result<Self> {
        if !config_path.exists() {
            return Ok(Self::default());
        }
        let content =
            fs::read_to_string(config_path).context(i18n::error_could_not_read_configuration())?;
        let path_display = config_path.display().to_string();
        let mut table = content
            .parse::<Table>()
            .with_context(|| i18n::error_config_not_valid_toml(&path_display))?;
        if needs_migration(&table) {
            migrate_table(&mut table);
            let serialized = toml::to_string_pretty(&table)
                .context(i18n::error_could_not_serialize_migrated_config())?;
            let configuration =
                toml::from_str(&serialized).context(i18n::error_could_not_load_migrated_config())?;
            atomic_write::write(config_path, serialized.as_bytes())
                .context(i18n::error_could_not_store_configuration())?;
            Ok(configuration)
        } else {
            toml::from_str(&content).context(i18n::error_could_not_load_configuration())
        }
    }

    /// Process-wide cached load. The first caller (clap value parser,
    /// completer, or `main`) reads the file from disk; subsequent callers
    /// within the same process get the same `Configuration` reference back.
    /// Errors are not cached — if the first call fails, the next call
    /// retries.
    pub fn cached() -> Result<&'static Self> {
        if let Some(cached) = CACHED_CONFIGURATION.get() {
            return Ok(cached);
        }
        let loaded = Self::load_configuration()?;
        Ok(CACHED_CONFIGURATION.get_or_init(|| loaded))
    }

    /// One-shot relocation of the configuration file from the path used by
    /// the previous `confy`-based implementation (`ProjectDirs::from("rs",
    /// "pasejo", "pasejo")`) to the current path. Only relevant on macOS
    /// and Windows; on Linux both paths resolve to the same directory.
    /// Remove this function and its caller once users have migrated.
    fn migrate_legacy_config_path(new_path: &Path) -> Result<()> {
        if var_os(environment_variables::PASEJO_CONFIG).is_some() || new_path.exists() {
            return Ok(());
        }
        let Some(legacy_dirs) = ProjectDirs::from(
            "rs",
            constants::APPLICATION_NAME,
            constants::APPLICATION_NAME,
        ) else {
            return Ok(());
        };
        let legacy_path = legacy_dirs.config_dir().join("config.toml");
        if legacy_path == new_path || !legacy_path.exists() {
            return Ok(());
        }
        if let Some(parent) = new_path.parent() {
            fs::create_dir_all(parent).context(i18n::error_could_not_create_config_dir())?;
        }
        move_file(&legacy_path, new_path).context(i18n::error_could_not_migrate_legacy_config())?;
        Ok(())
    }

    pub fn save_configuration(&self) -> Result<()> {
        let path = Self::config_path()?;
        let serialized =
            toml::to_string_pretty(self).context(i18n::error_could_not_serialize_configuration())?;
        atomic_write::write(&path, serialized.as_bytes())
            .context(i18n::error_could_not_store_configuration())
    }

    /// Surgically sets (`Some`) or clears (`None`, resetting to the
    /// built-in default) a single top-level key on the config file,
    /// preserving every OTHER key — including keys this binary does not
    /// recognize, e.g. a field written by a newer pasejo. Edits the
    /// on-disk TOML table directly rather than a typed [`Configuration`].
    pub fn set_top_level_key(key: &str, value: Option<toml::Value>) -> Result<()> {
        let path = Self::config_path()?;
        let mut table = if path.exists() {
            let content =
                fs::read_to_string(&path).context(i18n::error_could_not_read_configuration())?;
            let path_display = path.display().to_string();
            content
                .parse::<Table>()
                .with_context(|| i18n::error_config_not_valid_toml(&path_display))?
        } else {
            Table::new()
        };
        match value {
            Some(value) => {
                table.insert(key.to_owned(), value);
            }
            None => {
                table.remove(key);
            }
        }
        let serialized = toml::to_string_pretty(&table)
            .context(i18n::error_could_not_serialize_configuration())?;
        atomic_write::write(&path, serialized.as_bytes())
            .context(i18n::error_could_not_store_configuration())
    }

    fn config_path() -> Result<PathBuf> {
        if let Some(path) = var_os(environment_variables::PASEJO_CONFIG) {
            return absolute(PathBuf::from(path))
                .context(i18n::error_could_not_resolve_config_path());
        }
        let project_dirs = ProjectDirs::from("wtf", "metio", constants::APPLICATION_NAME)
            .context(i18n::error_could_not_determine_config_path())?;
        Ok(project_dirs.config_dir().join("config.toml"))
    }

    pub fn add_store(&mut self, store_root_path: &str, store_name: &str) -> Result<()> {
        let canonical_path = absolute(PathBuf::from(store_root_path))
            .context(i18n::error_could_not_resolve_store_path())?;
        let registration = StoreRegistration {
            path: canonical_path,
            name: store_name.to_owned(),
            ..StoreRegistration::default()
        };
        self.stores.push(registration);
        self.save_configuration()
    }

    pub fn remove_store(&mut self, store_name: &str) -> Result<()> {
        self.default_store
            .take_if(|value| value.eq_ignore_ascii_case(store_name));
        self.stores
            .retain(|store| !store.name.eq_ignore_ascii_case(store_name));
        self.save_configuration()
    }

    /// The store name used when none is given: `PASEJO_DEFAULT_STORE`,
    /// else `default_store`.
    pub fn default_store_name(&self) -> Option<String> {
        self.default_store_name_from(var_os(environment_variables::PASEJO_DEFAULT_STORE))
    }

    fn default_store_name_from(&self, env_value: Option<OsString>) -> Option<String> {
        env_value.map_or_else(
            || self.default_store.clone(),
            |value| Some(value.to_string_lossy().into_owned()),
        )
    }

    pub fn set_default_store(&mut self, store_name: &str) -> Result<()> {
        let canonical = self
            .canonical_store_name(store_name)
            .ok_or_else(|| anyhow::anyhow!(i18n::error_store_does_not_exist(store_name)))?;
        self.default_store = Some(canonical);
        self.save_configuration()
    }

    pub fn remove_identity(
        &mut self,
        identity: &Identity,
        store_name: Option<&String>,
        global: bool,
    ) -> Result<()> {
        if global {
            self.identities.retain(|i| i.file != identity.file);
            self.save_configuration()?;
        } else if let Some(store) = self.select_store_mut(store_name) {
            store.identities.retain(|i| i.file != identity.file);
            self.save_configuration()?;
        }
        Ok(())
    }

    pub fn has_identity(
        &mut self,
        identity: &Identity,
        store_name: Option<&String>,
        global: bool,
    ) -> bool {
        if global {
            return self.identities.iter().any(|i| i.file == identity.file);
        } else if let Some(store) = self.select_store_mut(store_name) {
            return store.identities.iter().any(|i| i.file == identity.file);
        }
        false
    }

    pub fn all_identity_files(&self, store: &StoreRegistration) -> Vec<PathBuf> {
        let mut identities = self.identities.clone();
        identities.extend(store.identities.clone());
        let mut files: Vec<PathBuf> = identities
            .iter()
            .map(|identity| identity.file.clone())
            .collect();
        files.sort();
        files.dedup();
        files
    }

    pub fn decrypt_store_from_path(
        &self,
        registration: &StoreRegistration,
        store_path: &Path,
    ) -> Result<PasswordStore> {
        let identities = self.read_identities(registration)?;
        decrypt_store_with(store_path, &identities)
    }

    /// The identities that may decrypt the store of `registration`: the
    /// global ones plus the store's own.
    pub fn read_identities(
        &self,
        registration: &StoreRegistration,
    ) -> Result<Vec<Box<dyn age::Identity>>> {
        self.read_identity_files(self.all_identity_files(registration))
    }

    /// Reads the given identity files, honouring the configured
    /// `ignore_missing_identities`.
    pub fn read_identity_files(
        &self,
        identity_files: Vec<PathBuf>,
    ) -> Result<Vec<Box<dyn age::Identity>>> {
        if identity_files.is_empty() {
            anyhow::bail!(i18n::error_no_identity_files_to_decrypt());
        }
        identities::read(
            identity_files,
            self.ignore_missing_identities
                .unwrap_or(DEFAULT_IGNORE_MISSING_IDENTITIES),
        )
    }

    /// The identity files of `registration` a process without a terminal
    /// can use: all but the passphrase-protected ones, since nothing could
    /// ask for their passphrase. The flag says whether any were left out.
    pub fn identity_files_without_passphrase(
        &self,
        registration: &StoreRegistration,
    ) -> (Vec<PathBuf>, bool) {
        let (protected, usable): (Vec<_>, Vec<_>) = self
            .all_identity_files(registration)
            .into_iter()
            .partition(|file| identities::is_passphrase_protected(file));
        (usable, !protected.is_empty())
    }

    /// Reads the given identity files like [`Self::read_identity_files`],
    /// with plugin requests answered through pinentry alone, for a process
    /// that has no terminal of its own.
    pub fn read_identity_files_without_terminal(
        &self,
        identity_files: Vec<PathBuf>,
    ) -> Result<Vec<Box<dyn age::Identity>>> {
        if identity_files.is_empty() {
            anyhow::bail!(i18n::error_no_identity_files_to_decrypt());
        }
        identities::read_without_terminal(
            identity_files,
            self.ignore_missing_identities
                .unwrap_or(DEFAULT_IGNORE_MISSING_IDENTITIES),
        )
    }

    pub fn select_store(&self, store_name: Option<&String>) -> Option<&StoreRegistration> {
        store_name
            .cloned()
            .or_else(|| self.default_store_name())
            .map_or_else(
                || self.stores.first(),
                |name| self.find_store(name.as_str()),
            )
    }

    /// The name `select_store(store_name)` looked up and did not find, or
    /// `None` when it missed because no store is registered at all.
    pub fn missing_store_name(&self, store_name: Option<&String>) -> Option<String> {
        match store_name {
            Some(name) => Some(name.clone()),
            None if self.stores.is_empty() => None,
            None => self.default_store_name(),
        }
    }

    pub fn select_store_mut(
        &mut self,
        store_name: Option<&String>,
    ) -> Option<&mut StoreRegistration> {
        if let Some(name) = store_name.cloned().or_else(|| self.default_store_name()) {
            self.find_store_mut(name.as_str())
        } else {
            self.stores.first_mut()
        }
    }

    pub fn find_store(&self, store_name: &str) -> Option<&StoreRegistration> {
        self.stores
            .iter()
            .find(|store| store.name.eq_ignore_ascii_case(store_name))
    }

    fn find_store_mut(&mut self, store_name: &str) -> Option<&mut StoreRegistration> {
        self.stores
            .iter_mut()
            .find(|store| store.name.eq_ignore_ascii_case(store_name))
    }

    /// Returns the registered store name that matches `input`
    /// case-insensitively. The returned string uses the casing from the
    /// registration, giving downstream code a stable canonical form.
    pub fn canonical_store_name(&self, input: &str) -> Option<String> {
        self.find_store(input).map(|store| store.name.clone())
    }

    /// Names of all registered stores whose name starts with `prefix`
    /// case-insensitively. Used by shell completion.
    pub fn store_names_with_prefix(&self, prefix: &str) -> Vec<String> {
        self.stores
            .iter()
            .filter(|store| starts_with_ignore_ascii_case(&store.name, prefix))
            .map(|store| store.name.clone())
            .collect()
    }
}

fn starts_with_ignore_ascii_case(haystack: &str, prefix: &str) -> bool {
    haystack.len() >= prefix.len()
        && haystack.as_bytes()[..prefix.len()].eq_ignore_ascii_case(prefix.as_bytes())
}

/// Move a file from `src` to `dst`. Tries `rename` first (atomic when both
/// paths live on the same filesystem); falls back to copy + remove when the
/// kernel rejects the rename as cross-device (EXDEV on Linux), which happens
/// whenever the source and destination straddle a mount point.
fn move_file(src: &Path, dst: &Path) -> Result<()> {
    match fs::rename(src, dst) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::CrossesDevices => move_via_copy(src, dst),
        Err(error) => Err(error).context(i18n::error_could_not_move_file()),
    }
}

fn move_via_copy(src: &Path, dst: &Path) -> Result<()> {
    fs::copy(src, dst).context(i18n::error_could_not_copy_file())?;
    fs::remove_file(src).context(i18n::error_could_not_remove_source_after_copy())?;
    Ok(())
}

impl StoreRegistration {
    pub fn path(&self) -> &Path {
        self.path.as_path()
    }
}

pub fn decrypt_store_with(
    store_path: &Path,
    identities: &[Box<dyn age::Identity>],
) -> Result<PasswordStore> {
    decrypt_store_bytes(&secrets::read_encrypted(store_path)?, identities)
}

/// Decrypts a store file already read into memory.
pub fn decrypt_store_bytes(
    encrypted: &[u8],
    identities: &[Box<dyn age::Identity>],
) -> Result<PasswordStore> {
    pasejo_store::decrypt_store(encrypted, identities).map_err(password_store::localize)
}

/// Writes a copy of `store` to the file of `registration`, see
/// [`write_store`].
pub fn encrypt_store(registration: &StoreRegistration, store: &PasswordStore) -> Result<()> {
    write_store(registration, &mut store.clone())
}

/// Writes `store` to the file of `registration` with a store key and the
/// next generation (see [`crate::integrity::prepare`]), which stay in
/// `store` for a caller that keeps writing it, and pins what it wrote as
/// this device's view of the store.
pub fn write_store(registration: &StoreRegistration, store: &mut PasswordStore) -> Result<()> {
    let prepared = crate::integrity::prepare(registration.path(), store)?;
    encrypt_store_to_path(&prepared, registration.path())?;
    crate::integrity::record(registration.path(), &prepared)?;
    store.store_key.clone_from(&prepared.store_key);
    store.generation = prepared.generation;
    Ok(())
}

pub fn encrypt_store_to_path(store: &PasswordStore, store_path: &Path) -> Result<()> {
    let recipients = recipients::read_recipients(&store.recipients)?;
    let store_toml = store.to_toml().map_err(password_store::localize)?;
    secrets::encrypt(&store_toml, store_path, &recipients)?;
    Ok(())
}

/// Encrypts `store` to its recipients without writing it, for callers that
/// check the bytes before they replace the store file.
pub fn encrypt_store_to_bytes(store: &PasswordStore) -> Result<Vec<u8>> {
    let recipients = recipients::read_recipients(&store.recipients)?;
    let store_toml = store.to_toml().map_err(password_store::localize)?;
    pasejo_store::encrypt(&store_toml, &recipients).map_err(password_store::localize)
}

fn default_hook_commands(synchronizer: &str) -> Option<(Vec<String>, Vec<String>)> {
    match synchronizer {
        "Git" => Some((
            vec![String::from("git pull")],
            vec![
                String::from("git add %p"),
                String::from("git commit --message 'pasejo commit'"),
                String::from("git push"),
            ],
        )),
        "Mercurial" => Some((
            vec![String::from("hg pull")],
            vec![
                String::from("hg add %p"),
                String::from("hg commit --message 'pasejo commit'"),
                String::from("hg push"),
            ],
        )),
        "Pijul" => Some((
            vec![String::from("pijul pull")],
            vec![
                String::from("pijul add %p"),
                String::from("pijul record --message 'pasejo commit'"),
                String::from("pijul push"),
            ],
        )),
        _ => None,
    }
}

/// Returns `true` when the on-disk schema carries a marker that
/// [`migrate_table`] would act on: missing top-level command arrays, a
/// per-store `synchronizer` field from the previous schema, or per-store
/// command arrays that haven't been initialized yet. Returning `false`
/// guarantees [`migrate_table`] would be a no-op, so the configuration can
/// be deserialized straight from disk without a rewrite round-trip.
///
/// This is the gate that keeps unrelated parse failures (TOML syntax
/// errors, type mismatches, IO errors) from triggering a spurious
/// migration write.
fn needs_migration(table: &Table) -> bool {
    if !table.contains_key("pull_commands") || !table.contains_key("push_commands") {
        return true;
    }
    let Some(stores) = table.get("stores").and_then(toml::Value::as_array) else {
        return false;
    };
    stores.iter().any(|store| {
        store.as_table().is_some_and(|store_table| {
            store_table.contains_key("synchronizer")
                || !store_table.contains_key("pull_commands")
                || !store_table.contains_key("push_commands")
        })
    })
}

fn migrate_table(table: &mut Table) {
    if !table.contains_key("pull_commands") {
        table.insert(
            "pull_commands".to_string(),
            toml::Value::from(Vec::<String>::new()),
        );
    }
    if !table.contains_key("push_commands") {
        table.insert(
            "push_commands".to_string(),
            toml::Value::from(Vec::<String>::new()),
        );
    }
    if let Some(stores_value) = table.get_mut("stores")
        && let Some(stores) = stores_value.as_array_mut()
    {
        for store in stores {
            if let Some(store_table) = store.as_table_mut() {
                migrate_store_table(store_table);
            }
        }
    }
}

fn migrate_store_table(table: &mut Table) {
    let has_pull_commands = table.contains_key("pull_commands");
    let has_push_commands = table.contains_key("push_commands");

    let (pull_commands, push_commands) = table
        .remove("synchronizer")
        .and_then(|synchronizer| synchronizer.as_str().and_then(default_hook_commands))
        .unwrap_or_default();

    if !has_pull_commands {
        table.insert(
            "pull_commands".to_string(),
            toml::Value::from(pull_commands),
        );
    }
    if !has_push_commands {
        table.insert(
            "push_commands".to_string(),
            toml::Value::from(push_commands),
        );
    }
}

#[cfg(test)]
mod tests {
    use assert_fs::TempDir;
    use assert_fs::prelude::*;

    use super::*;

    #[test]
    fn the_sign_in_follows_from_the_token_source_and_the_listed_organizations() {
        i18n::init_for_tests();
        let org = Id([7; 16]);
        let registration = |file: bool, command: bool, orgs: &[&str]| ServerRegistration {
            url: "https://pasejo.example".into(),
            workload_token: file.then(|| "token".into()),
            workload_token_command: command.then(|| vec!["issue".into()]),
            workload_orgs: orgs.iter().map(|org| (*org).to_owned()).collect(),
            ..ServerRegistration::default()
        };
        let id = org.to_string();
        let file = WorkloadTokenSource::File("token".into());
        let command = WorkloadTokenSource::Command(vec!["issue".into()]);
        for (server, expected) in [
            (registration(false, false, &[]), SignIn::Person),
            (
                registration(true, false, &[]),
                SignIn::Machine(file.clone()),
            ),
            (
                registration(false, true, &[]),
                SignIn::Machine(command.clone()),
            ),
            (
                registration(true, false, &[&id]),
                SignIn::Workload {
                    source: file,
                    orgs: vec![org],
                },
            ),
            (
                registration(false, true, &[&id]),
                SignIn::Workload {
                    source: command,
                    orgs: vec![org],
                },
            ),
        ] {
            assert_eq!(server.is_machine(), expected != SignIn::Person);
            assert_eq!(server.sign_in().unwrap(), expected);
        }
        for (server, expected) in [
            (registration(true, true, &[]), "names both"),
            (registration(true, true, &[&id]), "names both"),
            (registration(false, false, &[&id]), "--workload-token"),
            (registration(true, false, &["acme"]), "'acme'"),
        ] {
            let refused = server.sign_in().unwrap_err().to_string();
            assert!(refused.contains(expected), "{refused}");
        }
    }

    #[test]
    fn a_registration_without_the_workload_keys_is_written_without_them() {
        let mut server = ServerRegistration {
            workload_token: Some("token".into()),
            orgs: vec![OrgRegistration::default()],
            ..ServerRegistration::default()
        };
        let text = toml::to_string(&server).unwrap();
        assert!(!text.contains("workload_orgs") && !text.contains("public_origin"));
        assert_eq!(toml::from_str::<ServerRegistration>(&text).unwrap(), server);
        server.workload_orgs = vec!["07".into()];
        server.public_origin = Some("https://pasejo.example".into());
        let text = toml::to_string(&server).unwrap();
        assert_eq!(toml::from_str::<ServerRegistration>(&text).unwrap(), server);
    }

    #[test]
    fn move_file_relocates_content_within_same_directory() {
        let temp = TempDir::new().unwrap();
        let src = temp.child("source.toml");
        src.write_str("payload").unwrap();
        let dst = temp.child("dest.toml");

        move_file(src.path(), dst.path()).unwrap();

        assert!(!src.path().exists(), "source must be gone after move");
        assert_eq!(std::fs::read_to_string(dst.path()).unwrap(), "payload");
    }

    #[test]
    fn move_file_propagates_errors_other_than_cross_device() {
        let temp = TempDir::new().unwrap();
        let missing_src = temp.child("never-existed");
        let dst = temp.child("dest");

        let result = move_file(missing_src.path(), dst.path());

        assert!(result.is_err());
        assert!(
            !dst.path().exists(),
            "no destination should be created on failure"
        );
    }

    #[test]
    fn move_via_copy_relocates_content_and_removes_source() {
        let temp = TempDir::new().unwrap();
        let src = temp.child("source.toml");
        src.write_str("payload").unwrap();
        let dst = temp.child("dest.toml");

        move_via_copy(src.path(), dst.path()).unwrap();

        assert!(!src.path().exists());
        assert_eq!(std::fs::read_to_string(dst.path()).unwrap(), "payload");
    }

    #[test]
    fn move_via_copy_fails_when_source_is_missing() {
        let temp = TempDir::new().unwrap();
        let missing = temp.child("never-existed");
        let dst = temp.child("dest");

        let result = move_via_copy(missing.path(), dst.path());

        assert!(result.is_err());
    }

    #[test]
    fn move_via_copy_fails_when_destination_directory_is_missing() {
        let temp = TempDir::new().unwrap();
        let src = temp.child("source.toml");
        src.write_str("payload").unwrap();
        let dst = temp.child("missing-dir").child("dest.toml");

        let result = move_via_copy(src.path(), dst.path());

        assert!(result.is_err());
        // The fallback must not delete the source if the copy step failed.
        assert!(src.path().exists(), "source must survive a failed copy");
    }

    fn registration(name: &str, path: &str) -> StoreRegistration {
        StoreRegistration {
            path: PathBuf::from(path),
            name: name.to_string(),
            identities: vec![],
            pull_commands: vec![],
            push_commands: vec![],
            ..StoreRegistration::default()
        }
    }

    fn configuration_with_stores(stores: Vec<StoreRegistration>) -> Configuration {
        Configuration {
            stores,
            ..Configuration::default()
        }
    }

    #[test]
    fn find_store_is_case_insensitive() {
        let cfg = configuration_with_stores(vec![registration("Alpha", "/tmp/alpha")]);
        assert!(cfg.find_store("alpha").is_some());
        assert!(cfg.find_store("ALPHA").is_some());
        assert!(cfg.find_store("Alpha").is_some());
    }

    #[test]
    fn find_store_returns_none_for_unknown_name() {
        let cfg = configuration_with_stores(vec![registration("alpha", "/tmp/alpha")]);
        assert!(cfg.find_store("missing").is_none());
    }

    #[test]
    fn set_default_store_rejects_unknown_name() {
        let mut cfg = configuration_with_stores(vec![registration("Personal", "/tmp/personal")]);

        let result = cfg.set_default_store("missing");

        assert!(result.is_err());
        assert!(
            cfg.default_store.is_none(),
            "default_store must not be set on failure"
        );
    }

    #[test]
    fn set_default_store_rejects_unknown_name_without_clobbering_existing_default() {
        let mut cfg = configuration_with_stores(vec![registration("Personal", "/tmp/personal")]);
        cfg.default_store = Some(String::from("Personal"));

        let result = cfg.set_default_store("missing");

        assert!(result.is_err());
        assert_eq!(
            cfg.default_store.as_deref(),
            Some("Personal"),
            "existing default must survive a rejected update"
        );
    }

    #[test]
    fn set_default_store_error_message_mentions_the_input() {
        crate::cli::i18n::init_for_tests();
        let mut cfg = configuration_with_stores(vec![registration("Personal", "/tmp/personal")]);

        let error = cfg.set_default_store("WORK").unwrap_err().to_string();

        assert!(error.contains("WORK"));
    }

    #[test]
    fn canonical_store_name_returns_registered_casing() {
        let cfg = configuration_with_stores(vec![registration("Personal", "/tmp/personal")]);
        assert_eq!(
            cfg.canonical_store_name("personal").as_deref(),
            Some("Personal")
        );
        assert_eq!(
            cfg.canonical_store_name("PERSONAL").as_deref(),
            Some("Personal")
        );
        assert_eq!(
            cfg.canonical_store_name("Personal").as_deref(),
            Some("Personal")
        );
    }

    #[test]
    fn canonical_store_name_returns_none_for_unknown_name() {
        let cfg = configuration_with_stores(vec![registration("Personal", "/tmp/personal")]);
        assert!(cfg.canonical_store_name("work").is_none());
    }

    #[test]
    fn canonical_store_name_on_empty_configuration_is_none() {
        let cfg = Configuration::default();
        assert!(cfg.canonical_store_name("anything").is_none());
    }

    #[test]
    fn store_names_with_prefix_matches_case_insensitively() {
        let cfg = configuration_with_stores(vec![
            registration("Personal", "/tmp/personal"),
            registration("Work", "/tmp/work"),
            registration("personal-backup", "/tmp/backup"),
        ]);
        let mut matches = cfg.store_names_with_prefix("PER");
        matches.sort();
        assert_eq!(matches, vec!["Personal", "personal-backup"]);
    }

    #[test]
    fn store_names_with_prefix_returns_all_for_empty_prefix() {
        let cfg = configuration_with_stores(vec![
            registration("alpha", "/tmp/a"),
            registration("beta", "/tmp/b"),
        ]);
        assert_eq!(cfg.store_names_with_prefix(""), vec!["alpha", "beta"]);
    }

    #[test]
    fn store_names_with_prefix_returns_empty_for_no_matches() {
        let cfg = configuration_with_stores(vec![registration("alpha", "/tmp/a")]);
        assert!(cfg.store_names_with_prefix("zzz").is_empty());
    }

    #[test]
    fn store_names_with_prefix_does_not_match_longer_prefix_than_name() {
        let cfg = configuration_with_stores(vec![registration("ab", "/tmp/a")]);
        assert!(cfg.store_names_with_prefix("abc").is_empty());
    }

    #[test]
    fn starts_with_ignore_ascii_case_handles_basic_cases() {
        assert!(starts_with_ignore_ascii_case("Personal", "per"));
        assert!(starts_with_ignore_ascii_case("Personal", "PER"));
        assert!(starts_with_ignore_ascii_case("Personal", "Personal"));
        assert!(starts_with_ignore_ascii_case("Personal", ""));
        assert!(!starts_with_ignore_ascii_case("Personal", "Work"));
        assert!(!starts_with_ignore_ascii_case("ab", "abc"));
    }

    #[test]
    fn starts_with_ignore_ascii_case_handles_non_ascii_safely() {
        // Non-ASCII bytes should not panic and should not match an ASCII-folded
        // prefix. Multi-byte chars in `haystack` are compared byte-for-byte.
        assert!(!starts_with_ignore_ascii_case("Pérsonal", "PER"));
        assert!(starts_with_ignore_ascii_case("Pérsonal", "P"));
    }

    #[test]
    fn all_identity_files_combines_global_and_store_and_dedups() {
        let mut cfg = configuration_with_stores(vec![StoreRegistration {
            path: PathBuf::from("/tmp/alpha"),
            name: String::from("alpha"),
            identities: vec![
                Identity {
                    file: PathBuf::from("/keys/store"),
                },
                Identity {
                    file: PathBuf::from("/keys/shared"),
                },
            ],
            pull_commands: vec![],
            push_commands: vec![],
            ..StoreRegistration::default()
        }]);
        cfg.identities = vec![
            Identity {
                file: PathBuf::from("/keys/global"),
            },
            Identity {
                file: PathBuf::from("/keys/shared"),
            },
        ];

        let files = cfg.all_identity_files(cfg.stores.first().unwrap());
        assert_eq!(
            files,
            vec![
                PathBuf::from("/keys/global"),
                PathBuf::from("/keys/shared"),
                PathBuf::from("/keys/store"),
            ]
        );
    }

    #[test]
    fn all_identity_files_returns_empty_when_none_configured() {
        let cfg = configuration_with_stores(vec![registration("alpha", "/tmp/alpha")]);
        let files = cfg.all_identity_files(cfg.stores.first().unwrap());
        assert!(files.is_empty());
    }

    #[test]
    fn has_identity_global_finds_match() {
        let mut cfg = Configuration {
            identities: vec![Identity {
                file: PathBuf::from("/keys/k1"),
            }],
            ..Configuration::default()
        };
        let identity = Identity {
            file: PathBuf::from("/keys/k1"),
        };
        assert!(cfg.has_identity(&identity, None, true));
    }

    #[test]
    fn has_identity_global_returns_false_when_missing() {
        let mut cfg = Configuration::default();
        let identity = Identity {
            file: PathBuf::from("/keys/k1"),
        };
        assert!(!cfg.has_identity(&identity, None, true));
    }

    #[test]
    fn has_identity_per_store_uses_store_identities() {
        let mut cfg = configuration_with_stores(vec![StoreRegistration {
            path: PathBuf::from("/tmp/alpha"),
            name: String::from("alpha"),
            identities: vec![Identity {
                file: PathBuf::from("/keys/store"),
            }],
            pull_commands: vec![],
            push_commands: vec![],
            ..StoreRegistration::default()
        }]);
        let identity = Identity {
            file: PathBuf::from("/keys/store"),
        };
        let store_name = String::from("alpha");
        assert!(cfg.has_identity(&identity, Some(&store_name), false));

        let other_identity = Identity {
            file: PathBuf::from("/keys/elsewhere"),
        };
        assert!(!cfg.has_identity(&other_identity, Some(&store_name), false));
    }

    #[test]
    fn select_store_with_explicit_name_returns_named_store() {
        let cfg = configuration_with_stores(vec![
            registration("alpha", "/tmp/alpha"),
            registration("beta", "/tmp/beta"),
        ]);
        let name = String::from("beta");
        let store = cfg.select_store(Some(&name)).unwrap();
        assert_eq!(store.name, "beta");
    }

    #[test]
    fn select_store_falls_back_to_first_when_no_default() {
        let cfg = configuration_with_stores(vec![
            registration("alpha", "/tmp/alpha"),
            registration("beta", "/tmp/beta"),
        ]);
        // No name given and no default; first store is the fallback.
        // Note: this test must not run with PASEJO_DEFAULT_STORE set in the
        // environment, otherwise the env var will steer the lookup. Tests in
        // this crate run in parallel so we don't rely on env state here — we
        // only assert the structural behavior on default configurations.
        if std::env::var_os(crate::cli::environment_variables::PASEJO_DEFAULT_STORE).is_none() {
            let store = cfg.select_store(None).unwrap();
            assert_eq!(store.name, "alpha");
        }
    }

    #[test]
    #[cfg(unix)]
    fn default_store_name_keeps_a_non_utf8_environment_value() {
        use std::os::unix::ffi::OsStringExt;

        let cfg = Configuration {
            default_store: Some(String::from("beta")),
            ..configuration_with_stores(vec![
                registration("alpha", "/tmp/alpha"),
                registration("beta", "/tmp/beta"),
            ])
        };
        let name = cfg
            .default_store_name_from(Some(OsString::from_vec(b"w\xffrk".to_vec())))
            .expect("a set PASEJO_DEFAULT_STORE must not be ignored");
        assert!(cfg.find_store(&name).is_none());
    }

    #[test]
    fn select_store_returns_none_for_unknown_name() {
        let cfg = configuration_with_stores(vec![registration("alpha", "/tmp/alpha")]);
        let name = String::from("missing");
        assert!(cfg.select_store(Some(&name)).is_none());
    }

    #[test]
    fn store_registration_path_returns_inner_path() {
        let reg = registration("alpha", "/tmp/alpha");
        assert_eq!(reg.path(), Path::new("/tmp/alpha"));
    }

    #[test]
    fn add_store_canonicalizes_relative_path() {
        // We can't safely call save_configuration here (it touches the user
        // config), so we exercise the canonicalization step directly.
        let relative = "./relative-store.age";
        let resolved = absolute(PathBuf::from(relative)).unwrap();
        assert!(
            resolved.is_absolute(),
            "expected an absolute path, got {}",
            resolved.display()
        );
    }

    fn parse_table(toml_text: &str) -> Table {
        toml_text.parse::<Table>().unwrap()
    }

    fn string_array(value: &toml::Value) -> Vec<String> {
        value
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().to_string())
            .collect()
    }

    #[test]
    fn default_hook_commands_for_git() {
        let (pull, push) = default_hook_commands("Git").unwrap();
        assert_eq!(pull, vec!["git pull"]);
        assert_eq!(
            push,
            vec![
                "git add %p",
                "git commit --message 'pasejo commit'",
                "git push",
            ]
        );
    }

    #[test]
    fn default_hook_commands_for_mercurial() {
        let (pull, push) = default_hook_commands("Mercurial").unwrap();
        assert_eq!(pull, vec!["hg pull"]);
        assert_eq!(
            push,
            vec![
                "hg add %p",
                "hg commit --message 'pasejo commit'",
                "hg push",
            ]
        );
    }

    #[test]
    fn default_hook_commands_for_pijul() {
        let (pull, push) = default_hook_commands("Pijul").unwrap();
        assert_eq!(pull, vec!["pijul pull"]);
        assert_eq!(
            push,
            vec![
                "pijul add %p",
                "pijul record --message 'pasejo commit'",
                "pijul push",
            ]
        );
    }

    #[test]
    fn default_hook_commands_for_unknown_returns_none() {
        assert!(default_hook_commands("svn").is_none());
        assert!(default_hook_commands("").is_none());
    }

    #[test]
    fn migrate_table_inserts_top_level_command_arrays_when_missing() {
        let mut table = parse_table("");
        migrate_table(&mut table);
        assert_eq!(string_array(&table["pull_commands"]), Vec::<String>::new());
        assert_eq!(string_array(&table["push_commands"]), Vec::<String>::new());
    }

    #[test]
    fn migrate_table_preserves_existing_top_level_command_arrays() {
        let mut table = parse_table(
            r#"
            pull_commands = ["custom pull"]
            push_commands = ["custom push"]
            "#,
        );
        migrate_table(&mut table);
        assert_eq!(string_array(&table["pull_commands"]), vec!["custom pull"]);
        assert_eq!(string_array(&table["push_commands"]), vec!["custom push"]);
    }

    #[test]
    fn migrate_table_replaces_git_synchronizer_with_default_commands() {
        let mut table = parse_table(
            r#"
            [[stores]]
            path = "/tmp/store"
            name = "primary"
            synchronizer = "Git"
            "#,
        );
        migrate_table(&mut table);
        let store = table["stores"].as_array().unwrap()[0].as_table().unwrap();
        assert!(!store.contains_key("synchronizer"));
        assert_eq!(string_array(&store["pull_commands"]), vec!["git pull"]);
        assert_eq!(
            string_array(&store["push_commands"]),
            vec![
                "git add %p",
                "git commit --message 'pasejo commit'",
                "git push",
            ]
        );
    }

    #[test]
    fn migrate_table_drops_unknown_synchronizer_and_inserts_empty_commands() {
        let mut table = parse_table(
            r#"
            [[stores]]
            path = "/tmp/store"
            name = "primary"
            synchronizer = "svn"
            "#,
        );
        migrate_table(&mut table);
        let store = table["stores"].as_array().unwrap()[0].as_table().unwrap();
        assert!(!store.contains_key("synchronizer"));
        assert_eq!(string_array(&store["pull_commands"]), Vec::<String>::new());
        assert_eq!(string_array(&store["push_commands"]), Vec::<String>::new());
    }

    #[test]
    fn migrate_table_preserves_existing_per_store_commands_over_synchronizer_defaults() {
        let mut table = parse_table(
            r#"
            [[stores]]
            path = "/tmp/store"
            name = "primary"
            synchronizer = "Git"
            pull_commands = ["already configured"]
            push_commands = ["also configured"]
            "#,
        );
        migrate_table(&mut table);
        let store = table["stores"].as_array().unwrap()[0].as_table().unwrap();
        assert!(!store.contains_key("synchronizer"));
        assert_eq!(
            string_array(&store["pull_commands"]),
            vec!["already configured"]
        );
        assert_eq!(
            string_array(&store["push_commands"]),
            vec!["also configured"]
        );
    }

    #[test]
    fn migrate_table_inserts_empty_commands_when_no_synchronizer() {
        let mut table = parse_table(
            r#"
            [[stores]]
            path = "/tmp/store"
            name = "primary"
            "#,
        );
        migrate_table(&mut table);
        let store = table["stores"].as_array().unwrap()[0].as_table().unwrap();
        assert_eq!(string_array(&store["pull_commands"]), Vec::<String>::new());
        assert_eq!(string_array(&store["push_commands"]), Vec::<String>::new());
    }

    #[test]
    fn migrate_table_inserts_empty_commands_when_synchronizer_is_not_a_string() {
        let mut table = parse_table(
            r#"
            [[stores]]
            path = "/tmp/store"
            name = "primary"
            synchronizer = 42
            "#,
        );
        migrate_table(&mut table);
        let store = table["stores"].as_array().unwrap()[0].as_table().unwrap();
        assert!(!store.contains_key("synchronizer"));
        assert_eq!(string_array(&store["pull_commands"]), Vec::<String>::new());
        assert_eq!(string_array(&store["push_commands"]), Vec::<String>::new());
    }

    #[test]
    fn migrate_table_handles_missing_stores_array() {
        let mut table = parse_table(r#"default_store = "primary""#);
        migrate_table(&mut table);
        // Top-level command arrays still get filled in.
        assert!(table.contains_key("pull_commands"));
        assert!(table.contains_key("push_commands"));
        assert!(!table.contains_key("stores"));
    }

    #[test]
    fn needs_migration_returns_false_for_complete_modern_schema() {
        let table = parse_table(
            r#"
pull_commands = []
push_commands = []

[[stores]]
path = "/tmp/x"
name = "primary"
identities = []
pull_commands = []
push_commands = []
"#,
        );
        assert!(!needs_migration(&table));
    }

    #[test]
    fn needs_migration_returns_true_when_top_level_pull_commands_missing() {
        let table = parse_table(r"push_commands = []");
        assert!(needs_migration(&table));
    }

    #[test]
    fn needs_migration_returns_true_when_top_level_push_commands_missing() {
        let table = parse_table(r"pull_commands = []");
        assert!(needs_migration(&table));
    }

    #[test]
    fn needs_migration_returns_true_when_store_has_synchronizer() {
        let table = parse_table(
            r#"
pull_commands = []
push_commands = []

[[stores]]
path = "/tmp/x"
name = "primary"
identities = []
synchronizer = "git"
pull_commands = []
push_commands = []
"#,
        );
        assert!(needs_migration(&table));
    }

    #[test]
    fn needs_migration_returns_true_when_store_missing_pull_commands() {
        let table = parse_table(
            r#"
pull_commands = []
push_commands = []

[[stores]]
path = "/tmp/x"
name = "primary"
identities = []
push_commands = []
"#,
        );
        assert!(needs_migration(&table));
    }

    #[test]
    fn needs_migration_returns_true_when_store_missing_push_commands() {
        let table = parse_table(
            r#"
pull_commands = []
push_commands = []

[[stores]]
path = "/tmp/x"
name = "primary"
identities = []
pull_commands = []
"#,
        );
        assert!(needs_migration(&table));
    }

    #[test]
    fn needs_migration_returns_false_with_no_stores_array() {
        let table = parse_table(
            r"
pull_commands = []
push_commands = []
",
        );
        assert!(!needs_migration(&table));
    }

    #[test]
    fn load_from_path_returns_default_for_missing_file() {
        let temp = TempDir::new().unwrap();
        let missing = temp.child("config.toml");

        let cfg = Configuration::load_from_path(missing.path()).unwrap();

        assert!(cfg.stores.is_empty());
        assert!(cfg.identities.is_empty());
    }

    #[test]
    fn load_from_path_returns_modern_config_without_rewriting_file() {
        let temp = TempDir::new().unwrap();
        let config = temp.child("config.toml");
        let original = r#"default_store = "primary"
pull_commands = []
push_commands = []
identities = []

[[stores]]
path = "/tmp/x"
name = "primary"
identities = []
pull_commands = []
push_commands = []
"#;
        config.write_str(original).unwrap();

        let cfg = Configuration::load_from_path(config.path()).unwrap();

        assert_eq!(cfg.default_store.as_deref(), Some("primary"));
        assert_eq!(cfg.stores.len(), 1);
        // No migration marker → no rewrite. The on-disk bytes must match
        // exactly what the user wrote.
        let on_disk = std::fs::read_to_string(config.path()).unwrap();
        assert_eq!(on_disk, original);
    }

    #[test]
    fn load_from_path_migrates_legacy_synchronizer_and_rewrites_file() {
        let temp = TempDir::new().unwrap();
        let config = temp.child("config.toml");
        let legacy = r#"pull_commands = []
push_commands = []
identities = []

[[stores]]
path = "/tmp/x"
name = "primary"
identities = []
synchronizer = "Git"
"#;
        config.write_str(legacy).unwrap();

        let cfg = Configuration::load_from_path(config.path()).unwrap();

        // The store now carries the derived command arrays.
        assert_eq!(cfg.stores.len(), 1);
        assert!(!cfg.stores[0].pull_commands.is_empty());
        assert!(!cfg.stores[0].push_commands.is_empty());
        // The file was rewritten without the legacy `synchronizer` key.
        let on_disk = std::fs::read_to_string(config.path()).unwrap();
        assert!(!on_disk.contains("synchronizer"));
        assert!(on_disk.contains("pull_commands"));
        assert!(on_disk.contains("push_commands"));
    }

    #[test]
    fn load_from_path_returns_error_for_toml_syntax_failure_and_leaves_file_unchanged() {
        // The earlier load path would route a TOML syntax error through
        // `migrate_configuration` and report a misleading "could not
        // migrate" message. The current path surfaces the syntax error
        // directly and does not rewrite the user's file.
        crate::cli::i18n::init_for_tests();
        let temp = TempDir::new().unwrap();
        let config = temp.child("config.toml");
        let broken = "default_store = [oops missing quotes";
        config.write_str(broken).unwrap();

        let result = Configuration::load_from_path(config.path());

        assert!(result.is_err());
        let error_chain = format!("{:#}", result.unwrap_err());
        assert!(
            error_chain.contains("not valid TOML"),
            "expected 'not valid TOML' in error chain, got: {error_chain}"
        );
        let on_disk = std::fs::read_to_string(config.path()).unwrap();
        assert_eq!(on_disk, broken, "the broken file must not be rewritten");
    }

    #[test]
    fn load_from_path_returns_error_for_type_failure_and_leaves_file_unchanged() {
        // Wrong type on a typed field (here: a string where a u64 is
        // expected) must surface as a deserialization error, not trigger a
        // spurious migration write.
        let temp = TempDir::new().unwrap();
        let config = temp.child("config.toml");
        let bad_type = r#"pull_interval_seconds = "not-a-number"
pull_commands = []
push_commands = []
identities = []
"#;
        config.write_str(bad_type).unwrap();

        let result = Configuration::load_from_path(config.path());

        assert!(result.is_err());
        let on_disk = std::fs::read_to_string(config.path()).unwrap();
        assert_eq!(on_disk, bad_type, "the file must not be rewritten");
    }

    #[test]
    fn load_from_path_leaves_a_config_needing_migration_unchanged_on_type_failure() {
        let temp = TempDir::new().unwrap();
        let config = temp.child("config.toml");
        let bad_type = "# keep me\nclipboard_timeout = \"abc\"\n";
        config.write_str(bad_type).unwrap();

        let result = Configuration::load_from_path(config.path());

        assert!(result.is_err());
        let on_disk = std::fs::read_to_string(config.path()).unwrap();
        assert_eq!(on_disk, bad_type, "the file must not be rewritten");
    }

    #[test]
    fn load_from_path_migrates_a_non_string_synchronizer_in_one_pass() {
        let temp = TempDir::new().unwrap();
        let config = temp.child("config.toml");
        config
            .write_str(
                r#"
                [[stores]]
                path = "/tmp/store"
                name = "primary"
                identities = []
                synchronizer = 42
                "#,
            )
            .unwrap();

        let loaded = Configuration::load_from_path(config.path()).unwrap();

        assert!(loaded.stores[0].pull_commands.is_empty());
        assert!(loaded.stores[0].push_commands.is_empty());
    }
}
