// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! Organization policy keys and the values they accept. Replay never parses
//! a value (see [`crate::log`]); these functions decide what a client and
//! the server make of the keys the log holds.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::Millis;
use crate::api::ClientKind;
use crate::device::DeviceRecord;
use crate::encoding::Id;
use crate::log::{Approval, Body, Entry, OrgLog, OrgState, PolicySetting, Recipients};

/// At most this many keys change in one `org.policy` entry.
pub const MAX_KEYS: usize = 64;

/// An `org.policy` entry's signed payload stays below this many bytes.
pub const MAX_PAYLOAD: usize = 16 * 1024;

/// Who enforces a policy key: every client, or the server alone.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Scope {
    #[default]
    Client,
    Server,
}

/// Whether `key` is a well-formed policy key: 1 to 64 characters of `a-z`,
/// `0-9` and `_`, starting with a letter.
#[must_use]
pub fn valid_key(key: &str) -> bool {
    let mut chars = key.chars();
    key.len() <= 64
        && chars.next().is_some_and(|first| first.is_ascii_lowercase())
        && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
}

/// The minimum protection of a person's device identity.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord)]
pub enum KeyProtection {
    #[default]
    Any,
    Verified,
    Hardware,
}

impl KeyProtection {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Any => "any",
            Self::Verified => "verified",
            Self::Hardware => "hardware",
        }
    }
}

/// A release version: three numbers separated by dots, compared in order.
/// Releases carry calendar versions (`2026.11.30`); a build from source
/// reports `1.0.0`, which is older than every release.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct CalVer(pub u32, pub u32, pub u32);

impl CalVer {
    /// Parses any `a.b.c` of decimal numbers.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        let mut parts = text.split('.').map(|part| {
            if part.is_empty() || !part.bytes().all(|byte| byte.is_ascii_digit()) {
                None
            } else {
                part.parse::<u32>().ok()
            }
        });
        let version = Self(parts.next()??, parts.next()??, parts.next()??);
        parts.next().is_none().then_some(version)
    }

    /// Parses a calendar version `YYYY.M.D`, as a policy names one.
    #[must_use]
    pub fn release(text: &str) -> Option<Self> {
        Self::parse(text).filter(|Self(year, month, day)| {
            (2000..=9999).contains(year) && (1..=12).contains(month) && (1..=31).contains(day)
        })
    }
}

impl std::fmt::Display for CalVer {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{}.{}.{}", self.0, self.1, self.2)
    }
}

/// The version a `User-Agent` of the form `pasejo/<version> (<kind>)`
/// declares, or `None` for any other agent.
#[must_use]
pub fn declared_version(user_agent: &str) -> Option<CalVer> {
    let rest = user_agent.strip_prefix("pasejo/")?;
    CalVer::parse(rest.split(' ').next()?)
}

/// How devices join: approved automatically, by an approver, or by an
/// approver who compared the fingerprint shown on the new device.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord)]
pub enum ApprovalPolicy {
    #[default]
    Automatic,
    Manual,
    Compared,
}

impl ApprovalPolicy {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Automatic => "automatic",
            Self::Manual => "manual",
            Self::Compared => "compared",
        }
    }
}

/// How a device protects its identity, as it declares when it enrolls.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Protection {
    File,
    Passphrase,
    Sealed,
    Hardware,
    Browser,
    /// A device of a machine user, which the server admits only from a
    /// machine session.
    Machine,
    /// A paper device: keys generated offline for an admin and kept
    /// printed, which sign in only to approve or revoke devices of the same
    /// person. Its identity is a plain file, so it meets no requirement
    /// above `any`.
    Paper,
}

impl Protection {
    /// Whether this protection meets `required`. Browser devices never
    /// receive a data key, and machine devices are exempt, so both meet
    /// every requirement.
    #[must_use]
    pub const fn meets(self, required: KeyProtection) -> bool {
        matches!(
            (self, required),
            (_, KeyProtection::Any)
                | (Self::Browser | Self::Hardware | Self::Machine, _)
                | (Self::Passphrase | Self::Sealed, KeyProtection::Verified)
        )
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::File => "file",
            Self::Passphrase => "passphrase",
            Self::Sealed => "sealed",
            Self::Hardware => "hardware",
            Self::Browser => "browser",
            Self::Machine => "machine",
            Self::Paper => "paper",
        }
    }
}

/// The value of a policy key this release knows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Known {
    UnlockMaxSeconds(u32),
    KeyProtection(KeyProtection),
    ClipboardAllowed(bool),
    ClipboardClearSeconds(u32),
    ExportAllowed(bool),
    FileStoresAllowed(bool),
    StdoutRevealAllowed(bool),
    ApprovalCompare(bool),
    MinClientVersion(CalVer),
    /// Only in device and operator layers; the log keeps it in settings.
    OfflineReads(bool),
    /// Only in device and operator layers; the log keeps it in settings
    /// and in `approval_compare`.
    DeviceApproval(ApprovalPolicy),
}

/// Every policy key this release knows, as the log names them.
pub const KEYS: [&str; 9] = [
    "unlock_max_seconds",
    "key_protection",
    "clipboard_allowed",
    "clipboard_clear_seconds",
    "export_allowed",
    "file_stores_allowed",
    "stdout_reveal_allowed",
    "approval_compare",
    "min_client_version",
];

/// A whole number in `range`. A JSON number with a zero fraction counts,
/// because the console's JavaScript cannot tell `20.0` from `20`.
fn whole(value: &Value, range: std::ops::RangeInclusive<u32>) -> Option<u32> {
    let number = value.as_u64().or_else(|| {
        value
            .as_f64()
            .filter(|number| {
                number.fract() == 0.0 && *number >= 0.0 && *number <= f64::from(u32::MAX)
            })
            .map(|number| {
                #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
                let whole = number as u64;
                whole
            })
    })?;
    u32::try_from(number)
        .ok()
        .filter(|number| range.contains(number))
}

/// What this release makes of `key` set to `value` with `scope`: the known
/// value, or `None` when the key is unknown, the scope is not the key's,
/// or the value does not parse.
#[must_use]
pub fn parse(key: &str, scope: Scope, value: &Value) -> Option<Known> {
    if scope != Scope::Client {
        return None;
    }
    match key {
        "unlock_max_seconds" => whole(value, 10..=86_400).map(Known::UnlockMaxSeconds),
        "key_protection" => match value.as_str()? {
            "any" => Some(Known::KeyProtection(KeyProtection::Any)),
            "verified" => Some(Known::KeyProtection(KeyProtection::Verified)),
            "hardware" => Some(Known::KeyProtection(KeyProtection::Hardware)),
            _ => None,
        },
        "clipboard_allowed" => value.as_bool().map(Known::ClipboardAllowed),
        "clipboard_clear_seconds" => whole(value, 5..=3600).map(Known::ClipboardClearSeconds),
        "export_allowed" => value.as_bool().map(Known::ExportAllowed),
        "file_stores_allowed" => value.as_bool().map(Known::FileStoresAllowed),
        "stdout_reveal_allowed" => value.as_bool().map(Known::StdoutRevealAllowed),
        "approval_compare" => value.as_bool().map(Known::ApprovalCompare),
        "min_client_version" => CalVer::release(value.as_str()?).map(Known::MinClientVersion),
        _ => None,
    }
}

/// What a layer outside the log makes of `key`: the keys of [`parse`] plus
/// `offline_reads` and `device_approval`, which the log keeps in its
/// settings.
#[must_use]
pub fn parse_layer(key: &str, scope: Scope, value: &Value) -> Option<Known> {
    match (key, scope) {
        ("offline_reads", Scope::Client) => value.as_bool().map(Known::OfflineReads),
        ("device_approval", Scope::Client) => match value.as_str()? {
            "automatic" => Some(Known::DeviceApproval(ApprovalPolicy::Automatic)),
            "manual" => Some(Known::DeviceApproval(ApprovalPolicy::Manual)),
            "compared" => Some(Known::DeviceApproval(ApprovalPolicy::Compared)),
            _ => None,
        },
        _ => parse(key, scope, value),
    }
}

/// Which layer set a key. On a tie the earlier variant wins, so a denial
/// names the policy admins can see.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Source {
    Organization { seq: u64, time: Millis, author: Id },
    Device,
    Operator,
}

/// An effective policy: one layer, or the merge of several. The flags
/// mirror the policy keys of the same names, so they stay separate fields.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Policy {
    pub unlock_max_seconds: Option<u32>,
    pub key_protection: KeyProtection,
    pub clipboard_allowed: bool,
    pub clipboard_clear_seconds: Option<u32>,
    pub export_allowed: bool,
    pub file_stores_allowed: bool,
    pub stdout_reveal_allowed: bool,
    pub offline_reads: bool,
    pub device_approval: ApprovalPolicy,
    pub min_client_version: Option<CalVer>,
    /// Client keys this release does not know or cannot parse; every action
    /// that releases a value is refused while one is present.
    pub unsupported: BTreeSet<String>,
    /// Server keys this release does not know; displayed only.
    pub server_only: BTreeMap<String, Value>,
    /// For each key a layer set, the layer whose value is in force.
    pub sources: BTreeMap<String, Source>,
}

/// The most permissive policy, which is also the identity of
/// [`Policy::merge`]. An organization without `org.policy` entries gets
/// this, with its settings filled in by [`Policy::from_log`].
impl Default for Policy {
    fn default() -> Self {
        Self {
            unlock_max_seconds: None,
            key_protection: KeyProtection::Any,
            clipboard_allowed: true,
            clipboard_clear_seconds: None,
            export_allowed: true,
            file_stores_allowed: true,
            stdout_reveal_allowed: true,
            offline_reads: true,
            device_approval: ApprovalPolicy::Automatic,
            min_client_version: None,
            unsupported: BTreeSet::new(),
            server_only: BTreeMap::new(),
            sources: BTreeMap::new(),
        }
    }
}

/// Something a client is about to do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    Reveal,
    Copy,
    Fill,
    Export,
    /// Printing a value to a terminal or a pipe.
    Print,
    /// Creating, opening or writing a store file, whose recipients the
    /// organization does not control, on an installation holding one of
    /// its remote stores.
    UseFileStore,
    OfflineWrite,
    OfflineRead,
    Unlock {
        seconds: u32,
    },
    Approve {
        compared: bool,
    },
    /// Changing the organization: log entries, grants, pending actions.
    Administer,
}

impl Action {
    /// Whether the action releases a secret value. Unlocking counts,
    /// because it opens the keys every value is read with.
    #[must_use]
    pub const fn releases_value(self) -> bool {
        matches!(
            self,
            Self::Reveal
                | Self::Copy
                | Self::Fill
                | Self::Export
                | Self::Print
                | Self::OfflineWrite
                | Self::OfflineRead
                | Self::Unlock { .. }
        )
    }
}

/// What a client knows about itself when it asks [`Policy::decide`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClientFacts {
    pub kind: ClientKind,
    pub version: CalVer,
    pub protection: Protection,
    /// A device of a machine user, such as the bridge or CI.
    pub machine: bool,
}

/// Why a policy refuses an action.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DenialReason {
    /// The policy forbids the action outright.
    Forbidden,
    /// The action asks for more than the limit allows.
    Limit(u32),
    /// The client does not know the key or cannot parse its value.
    Unsupported,
    /// The client is older than the minimum version.
    Outdated(CalVer),
    /// The device's protection falls short.
    Protection(KeyProtection),
    /// The approval needs a compared fingerprint.
    NotCompared,
}

/// A refusal: the key that forbids the action, why, and who set it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Denial {
    pub key: String,
    pub reason: DenialReason,
    pub source: Option<Source>,
}

/// The source of the most recent genesis or `org.settings` entry.
fn settings_source(log: &OrgLog) -> Option<Source> {
    log.entries().iter().rev().find_map(|envelope| {
        let entry = envelope.open::<Entry>().ok()?;
        matches!(entry.body, Body::Genesis { .. } | Body::OrgSettings { .. }).then_some(
            Source::Organization {
                seq: entry.seq,
                time: entry.time,
                author: entry.author,
            },
        )
    })
}

impl Policy {
    /// The organization's policy, derived from its verified log.
    #[must_use]
    pub fn from_log(log: &OrgLog) -> Self {
        let state = log.state();
        let mut policy = Self::default();
        for (key, held) in &state.policy {
            policy.apply(
                key,
                held.scope,
                &held.value,
                Source::Organization {
                    seq: held.seq,
                    time: held.time,
                    author: held.author,
                },
                parse,
            );
        }
        policy.offline_reads = state.settings.offline_reads;
        let compare = policy.device_approval == ApprovalPolicy::Compared;
        policy.device_approval = match state.settings.device_approval {
            Approval::Automatic => ApprovalPolicy::Automatic,
            Approval::Manual if compare => ApprovalPolicy::Compared,
            Approval::Manual => ApprovalPolicy::Manual,
        };
        if let Some(source) = settings_source(log) {
            policy.sources.insert("offline_reads".into(), source);
            if policy.device_approval != ApprovalPolicy::Compared {
                policy.sources.insert("device_approval".into(), source);
            }
        }
        policy
    }

    /// A layer from keys outside the log, such as a device's managed
    /// configuration or the server's operator layer.
    #[must_use]
    pub fn from_entries(map: &BTreeMap<String, (Scope, Value)>, source: Source) -> Self {
        let mut policy = Self::default();
        for (key, (scope, value)) in map {
            policy.apply(key, *scope, value, source, parse_layer);
        }
        policy
    }

    fn apply(
        &mut self,
        key: &str,
        scope: Scope,
        value: &Value,
        source: Source,
        parser: fn(&str, Scope, &Value) -> Option<Known>,
    ) {
        let Some(known) = parser(key, scope, value) else {
            match scope {
                Scope::Client => {
                    self.unsupported.insert(key.to_owned());
                }
                Scope::Server => {
                    self.server_only.insert(key.to_owned(), value.clone());
                }
            }
            return;
        };
        let name = match known {
            Known::UnlockMaxSeconds(seconds) => {
                self.unlock_max_seconds = Some(seconds);
                "unlock_max_seconds"
            }
            Known::KeyProtection(protection) => {
                self.key_protection = protection;
                "key_protection"
            }
            Known::ClipboardAllowed(allowed) => {
                self.clipboard_allowed = allowed;
                "clipboard_allowed"
            }
            Known::ClipboardClearSeconds(seconds) => {
                self.clipboard_clear_seconds = Some(seconds);
                "clipboard_clear_seconds"
            }
            Known::ExportAllowed(allowed) => {
                self.export_allowed = allowed;
                "export_allowed"
            }
            Known::FileStoresAllowed(allowed) => {
                self.file_stores_allowed = allowed;
                "file_stores_allowed"
            }
            Known::StdoutRevealAllowed(allowed) => {
                self.stdout_reveal_allowed = allowed;
                "stdout_reveal_allowed"
            }
            Known::ApprovalCompare(compare) => {
                if compare {
                    self.device_approval = self.device_approval.max(ApprovalPolicy::Compared);
                }
                "device_approval"
            }
            Known::MinClientVersion(version) => {
                self.min_client_version = Some(version);
                "min_client_version"
            }
            Known::OfflineReads(allowed) => {
                self.offline_reads = allowed;
                "offline_reads"
            }
            Known::DeviceApproval(approval) => {
                self.device_approval = approval;
                "device_approval"
            }
        };
        self.sources.insert(name.to_owned(), source);
    }

    /// The strictest value of every key across `layers`. Commutative,
    /// associative and idempotent, with [`Policy::default`] as identity.
    #[must_use]
    pub fn merge(layers: &[Self]) -> Self {
        let mut merged = Self::default();
        for layer in layers {
            merged = merged.merge_with(layer);
        }
        merged
    }

    fn merge_with(&self, other: &Self) -> Self {
        fn min_option(a: Option<u32>, b: Option<u32>) -> Option<u32> {
            match (a, b) {
                (Some(a), Some(b)) => Some(a.min(b)),
                (a, b) => a.or(b),
            }
        }
        let mut merged = Self {
            unlock_max_seconds: min_option(self.unlock_max_seconds, other.unlock_max_seconds),
            key_protection: self.key_protection.max(other.key_protection),
            clipboard_allowed: self.clipboard_allowed && other.clipboard_allowed,
            clipboard_clear_seconds: min_option(
                self.clipboard_clear_seconds,
                other.clipboard_clear_seconds,
            ),
            export_allowed: self.export_allowed && other.export_allowed,
            file_stores_allowed: self.file_stores_allowed && other.file_stores_allowed,
            stdout_reveal_allowed: self.stdout_reveal_allowed && other.stdout_reveal_allowed,
            offline_reads: self.offline_reads && other.offline_reads,
            device_approval: self.device_approval.max(other.device_approval),
            min_client_version: self.min_client_version.max(other.min_client_version),
            unsupported: self
                .unsupported
                .union(&other.unsupported)
                .cloned()
                .collect(),
            server_only: self.server_only.clone(),
            sources: BTreeMap::new(),
        };
        for (key, value) in &other.server_only {
            merged
                .server_only
                .entry(key.clone())
                .and_modify(|held| {
                    let (candidate, current) = (value.to_string(), held.to_string());
                    if candidate < current {
                        *held = value.clone();
                    }
                })
                .or_insert_with(|| value.clone());
        }
        let keys: BTreeSet<&String> = self.sources.keys().chain(other.sources.keys()).collect();
        for key in keys {
            let candidates = [
                (self, self.sources.get(key)),
                (other, other.sources.get(key)),
            ];
            let source = candidates
                .iter()
                .filter_map(|(layer, source)| {
                    source.filter(|_| layer.value_of(key) == merged.value_of(key))
                })
                .min()
                .copied();
            if let Some(source) = source {
                merged.sources.insert(key.clone(), source);
            }
        }
        merged
    }

    /// A key's value as a comparable string, for picking its source.
    fn value_of(&self, key: &str) -> String {
        match key {
            "unlock_max_seconds" => format!("{:?}", self.unlock_max_seconds),
            "key_protection" => self.key_protection.as_str().to_owned(),
            "clipboard_allowed" => self.clipboard_allowed.to_string(),
            "clipboard_clear_seconds" => format!("{:?}", self.clipboard_clear_seconds),
            "export_allowed" => self.export_allowed.to_string(),
            "file_stores_allowed" => self.file_stores_allowed.to_string(),
            "stdout_reveal_allowed" => self.stdout_reveal_allowed.to_string(),
            "offline_reads" => self.offline_reads.to_string(),
            "device_approval" => self.device_approval.as_str().to_owned(),
            "min_client_version" => format!("{:?}", self.min_client_version),
            _ => String::new(),
        }
    }

    /// The operator layer a server publishes in its server information.
    #[must_use]
    pub fn operator(settings: &BTreeMap<String, PolicySetting>) -> Self {
        let entries = settings
            .iter()
            .map(|(key, setting)| (key.clone(), (setting.scope, setting.value.clone())))
            .collect();
        Self::from_entries(&entries, Source::Operator)
    }

    /// Whether a device recorded as `record` may hold store keys under this
    /// policy.
    #[must_use]
    pub fn admits(&self, record: &DeviceRecord) -> bool {
        record.protection().meets(self.key_protection)
    }

    /// The active devices whose declared protection falls short of
    /// `key_protection`.
    pub fn short_devices<'a>(
        &'a self,
        state: &'a OrgState,
    ) -> impl Iterator<Item = &'a DeviceRecord> + 'a {
        state
            .devices
            .values()
            .filter(|device| device.active && !self.admits(&device.record))
            .map(|device| &device.record)
    }

    /// The devices that receive `store`'s keys at `now`: the entitled ones
    /// whose protection meets the policy. Replay allows leaving the others
    /// out, because an epoch's recipients need only be entitled.
    #[must_use]
    pub fn eligible(&self, state: &OrgState, store: Id, now: Millis) -> Recipients {
        let mut recipients = state.entitled(store, now);
        for device in self.short_devices(state) {
            recipients.full.remove(&device.id);
            recipients.names_only.remove(&device.id);
        }
        recipients
    }

    /// Whether this policy is at least as strict as `other` on `key`.
    #[must_use]
    pub fn holds(&self, other: &Self, key: &str) -> bool {
        Self::merge(&[self.clone(), other.clone()]).value_of(key) == self.value_of(key)
    }

    /// The time after which a copied value is cleared: `wanted`, capped by
    /// the policy.
    #[must_use]
    pub fn clipboard_clear(&self, wanted: u32) -> u32 {
        self.clipboard_clear_seconds
            .map_or(wanted, |cap| wanted.min(cap))
    }

    /// Whether `action` is allowed for a client with `client`'s facts, and
    /// if not, which key forbids it and who set it. This is the only place
    /// that turns a policy into a verdict.
    ///
    /// # Errors
    ///
    /// Returns the denial.
    pub fn decide(&self, action: Action, client: &ClientFacts) -> Result<(), Denial> {
        let deny = |key: &str, reason| {
            Err(Denial {
                key: key.to_owned(),
                reason,
                source: self.sources.get(key).copied(),
            })
        };
        if action.releases_value()
            && let Some(key) = self.unsupported.iter().next()
        {
            return Err(Denial {
                key: key.clone(),
                reason: DenialReason::Unsupported,
                source: None,
            });
        }
        if let Some(minimum) = self.min_client_version
            && client.version < minimum
        {
            return deny("min_client_version", DenialReason::Outdated(minimum));
        }
        if action.releases_value()
            && !client.machine
            && !client.protection.meets(self.key_protection)
        {
            return deny(
                "key_protection",
                DenialReason::Protection(self.key_protection),
            );
        }
        match action {
            Action::Copy if !client.machine && !self.clipboard_allowed => {
                deny("clipboard_allowed", DenialReason::Forbidden)
            }
            Action::Export if !self.export_allowed => {
                deny("export_allowed", DenialReason::Forbidden)
            }
            Action::Print if !client.machine && !self.stdout_reveal_allowed => {
                deny("stdout_reveal_allowed", DenialReason::Forbidden)
            }
            Action::UseFileStore if !self.file_stores_allowed => {
                deny("file_stores_allowed", DenialReason::Forbidden)
            }
            Action::OfflineWrite | Action::OfflineRead if !self.offline_reads => {
                deny("offline_reads", DenialReason::Forbidden)
            }
            Action::Unlock { seconds } if !client.machine => match self.unlock_max_seconds {
                Some(max) if seconds > max => deny("unlock_max_seconds", DenialReason::Limit(max)),
                _ => Ok(()),
            },
            Action::Approve { compared: false }
                if self.device_approval == ApprovalPolicy::Compared =>
            {
                deny("device_approval", DenialReason::NotCompared)
            }
            _ => Ok(()),
        }
    }
}
/// How one change moved a key, for the audit views.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    Tightened,
    Loosened,
    Unchanged,
    /// The key is unknown to this release, or one of the values does not
    /// parse, so the change cannot be ordered.
    Unknown,
}

/// How setting `key` from `before` to `after` (`None` for unset) moved the
/// organization's policy.
#[must_use]
pub fn direction(
    key: &str,
    before: Option<&crate::log::PolicySetting>,
    after: Option<&crate::log::PolicySetting>,
) -> Direction {
    let layer = |setting: Option<&crate::log::PolicySetting>| {
        let mut policy = Policy::default();
        if let Some(setting) = setting {
            policy.apply(key, setting.scope, &setting.value, Source::Operator, parse);
        }
        policy.sources.clear();
        policy
    };
    let (before, after) = (layer(before), layer(after));
    if !before.unsupported.is_empty()
        || !after.unsupported.is_empty()
        || !before.server_only.is_empty()
        || !after.server_only.is_empty()
    {
        return Direction::Unknown;
    }
    let mut merged = Policy::merge(&[before.clone(), after.clone()]);
    merged.sources.clear();
    match (merged == after, merged == before) {
        (true, true) => Direction::Unchanged,
        (true, false) => Direction::Tightened,
        (false, true) => Direction::Loosened,
        (false, false) => Direction::Unknown,
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn keys_follow_the_grammar() {
        for key in ["a", "clipboard_allowed", "x1_2", &"k".repeat(64)] {
            assert!(valid_key(key), "{key}");
        }
        for key in [
            "",
            "1a",
            "_a",
            "A",
            "clip-board",
            "clipboard.allowed",
            "é",
            &"k".repeat(65),
        ] {
            assert!(!valid_key(key), "{key}");
        }
    }

    #[test]
    fn every_listed_key_parses_a_value_of_its_type() {
        let samples = [
            json!(60),
            json!("hardware"),
            json!(false),
            json!(20),
            json!(true),
            json!(false),
            json!(false),
            json!(true),
            json!("2026.11.30"),
        ];
        for (key, value) in KEYS.iter().zip(samples) {
            assert!(parse(key, Scope::Client, &value).is_some(), "{key}");
            assert!(
                parse(key, Scope::Server, &value).is_none(),
                "{key} as a server key"
            );
            assert!(
                parse(key, Scope::Client, &json!(null)).is_none(),
                "{key} null"
            );
        }
        assert_eq!(parse("org_future", Scope::Client, &json!(true)), None);
    }

    #[test]
    fn numbers_must_be_whole_and_in_range() {
        let key = "clipboard_clear_seconds";
        assert_eq!(
            parse(key, Scope::Client, &json!(20.0)),
            Some(Known::ClipboardClearSeconds(20))
        );
        for value in [json!(4), json!(3601), json!(20.5), json!(-20), json!("20")] {
            assert_eq!(parse(key, Scope::Client, &value), None, "{value}");
        }
    }

    #[test]
    fn versions_compare_in_order_and_policies_name_calendar_versions() {
        assert!(CalVer::parse("1.0.0").unwrap() < CalVer::release("2026.1.5").unwrap());
        assert!(CalVer::parse("2026.11.30") > CalVer::parse("2026.2.1"));
        for text in [
            "2026.11",
            "2026.11.30.1",
            "2026.x.1",
            "2026..1",
            "+2026.1.1",
            "",
        ] {
            assert_eq!(CalVer::parse(text), None, "{text}");
        }
        for text in ["1.0.0", "2026.13.1", "2026.0.1", "2026.1.32"] {
            assert_eq!(CalVer::release(text), None, "{text}");
        }
        assert_eq!(
            CalVer::release("2026.11.30").unwrap().to_string(),
            "2026.11.30"
        );
    }

    const ORG: Source = Source::Organization {
        seq: 3,
        time: 1_000,
        author: Id([1; 16]),
    };

    fn person(protection: Protection) -> ClientFacts {
        ClientFacts {
            kind: ClientKind::Cli,
            version: CalVer(2026, 11, 30),
            protection,
            machine: false,
        }
    }

    fn layer(entries: &[(&str, Scope, Value)], source: Source) -> Policy {
        let map = entries
            .iter()
            .map(|(key, scope, value)| ((*key).to_owned(), (*scope, value.clone())))
            .collect();
        Policy::from_entries(&map, source)
    }

    #[test]
    fn the_default_policy_allows_everything() {
        let policy = Policy::default();
        for action in [
            Action::Reveal,
            Action::Copy,
            Action::Fill,
            Action::Export,
            Action::Print,
            Action::UseFileStore,
            Action::OfflineWrite,
            Action::OfflineRead,
            Action::Unlock { seconds: u32::MAX },
            Action::Approve { compared: false },
            Action::Administer,
        ] {
            assert_eq!(
                policy.decide(action, &person(Protection::File)),
                Ok(()),
                "{action:?}"
            );
        }
    }

    #[test]
    fn each_key_forbids_its_action_and_names_itself_and_its_source() {
        let cases = [
            (
                "clipboard_allowed",
                json!(false),
                Action::Copy,
                DenialReason::Forbidden,
            ),
            (
                "export_allowed",
                json!(false),
                Action::Export,
                DenialReason::Forbidden,
            ),
            (
                "unlock_max_seconds",
                json!(60),
                Action::Unlock { seconds: 61 },
                DenialReason::Limit(60),
            ),
            (
                "key_protection",
                json!("verified"),
                Action::Reveal,
                DenialReason::Protection(KeyProtection::Verified),
            ),
            (
                "min_client_version",
                json!("2027.1.1"),
                Action::Administer,
                DenialReason::Outdated(CalVer(2027, 1, 1)),
            ),
        ];
        for (key, value, action, reason) in cases {
            let policy = layer(&[(key, Scope::Client, value)], ORG);
            assert_eq!(
                policy.decide(action, &person(Protection::File)),
                Err(Denial {
                    key: key.into(),
                    reason,
                    source: Some(ORG)
                }),
                "{key}"
            );
        }
        let offline = layer(
            &[("offline_reads", Scope::Client, json!(false))],
            Source::Device,
        );
        for action in [Action::OfflineWrite, Action::OfflineRead] {
            assert_eq!(
                offline
                    .decide(action, &person(Protection::File))
                    .unwrap_err()
                    .source,
                Some(Source::Device)
            );
        }
        let compared = layer(&[("approval_compare", Scope::Client, json!(true))], ORG);
        assert_eq!(compared.device_approval, ApprovalPolicy::Compared);
        assert_eq!(
            compared
                .decide(
                    Action::Approve { compared: false },
                    &person(Protection::File)
                )
                .unwrap_err()
                .reason,
            DenialReason::NotCompared
        );
        assert_eq!(
            compared.decide(
                Action::Approve { compared: true },
                &person(Protection::File)
            ),
            Ok(())
        );
        let limited = layer(&[("unlock_max_seconds", Scope::Client, json!(60))], ORG);
        assert_eq!(
            limited.decide(Action::Unlock { seconds: 60 }, &person(Protection::File)),
            Ok(())
        );
    }

    #[test]
    fn machines_are_exempt_from_the_person_keys_but_not_from_export_or_the_minimum_version() {
        let policy = layer(
            &[
                ("clipboard_allowed", Scope::Client, json!(false)),
                ("unlock_max_seconds", Scope::Client, json!(10)),
                ("key_protection", Scope::Client, json!("hardware")),
                ("export_allowed", Scope::Client, json!(false)),
            ],
            ORG,
        );
        let machine = ClientFacts {
            machine: true,
            ..person(Protection::File)
        };
        assert_eq!(policy.decide(Action::Copy, &machine), Ok(()));
        assert_eq!(
            policy.decide(Action::Unlock { seconds: 3600 }, &machine),
            Ok(())
        );
        assert_eq!(policy.decide(Action::Reveal, &machine), Ok(()));
        assert_eq!(
            policy.decide(Action::Export, &machine).unwrap_err().key,
            "export_allowed"
        );
        let old = layer(
            &[("min_client_version", Scope::Client, json!("2027.1.1"))],
            ORG,
        );
        assert_eq!(
            old.decide(Action::Reveal, &machine).unwrap_err().key,
            "min_client_version"
        );
    }

    #[test]
    fn protections_meet_the_levels_they_promise() {
        let rows = [
            (Protection::File, [true, false, false]),
            (Protection::Passphrase, [true, true, false]),
            (Protection::Sealed, [true, true, false]),
            (Protection::Hardware, [true, true, true]),
            (Protection::Browser, [true, true, true]),
        ];
        for (protection, expected) in rows {
            for (level, meets) in [
                KeyProtection::Any,
                KeyProtection::Verified,
                KeyProtection::Hardware,
            ]
            .into_iter()
            .zip(expected)
            {
                assert_eq!(protection.meets(level), meets, "{protection:?} {level:?}");
            }
        }
    }

    #[test]
    fn an_unsupported_key_refuses_only_actions_that_release_values() {
        let policy = layer(
            &[
                ("org_future", Scope::Client, json!(1)),
                ("clipboard_clear_seconds", Scope::Client, json!("twenty")),
                ("allowed_networks", Scope::Server, json!(["10.0.0.0/8"])),
            ],
            ORG,
        );
        assert_eq!(
            policy
                .unsupported
                .iter()
                .map(String::as_str)
                .collect::<Vec<_>>(),
            ["clipboard_clear_seconds", "org_future"]
        );
        assert_eq!(
            policy.server_only["allowed_networks"],
            json!(["10.0.0.0/8"])
        );
        let denial = policy
            .decide(Action::Reveal, &person(Protection::File))
            .unwrap_err();
        assert_eq!(
            (denial.key.as_str(), denial.reason),
            ("clipboard_clear_seconds", DenialReason::Unsupported)
        );
        assert_eq!(
            policy.decide(Action::Administer, &person(Protection::File)),
            Ok(())
        );
        assert_eq!(
            policy.decide(
                Action::Approve { compared: false },
                &person(Protection::File)
            ),
            Ok(())
        );
    }

    #[test]
    fn export_controls_refuse_printing_for_persons_and_file_stores_for_everyone() {
        let policy = layer(
            &[
                ("stdout_reveal_allowed", Scope::Client, json!(false)),
                ("file_stores_allowed", Scope::Client, json!(false)),
            ],
            Source::Device,
        );
        let machine = ClientFacts {
            machine: true,
            ..person(Protection::Machine)
        };
        assert_eq!(
            policy.decide(Action::Print, &person(Protection::File)),
            Err(Denial {
                key: "stdout_reveal_allowed".into(),
                reason: DenialReason::Forbidden,
                source: Some(Source::Device),
            })
        );
        assert_eq!(policy.decide(Action::Print, &machine), Ok(()));
        assert_eq!(
            policy.decide(Action::Copy, &person(Protection::File)),
            Ok(())
        );
        for client in [person(Protection::File), machine] {
            assert_eq!(
                policy
                    .decide(Action::UseFileStore, &client)
                    .map_err(|denial| denial.key),
                Err("file_stores_allowed".to_owned())
            );
        }
    }

    #[test]
    fn the_clipboard_is_cleared_after_the_shorter_of_the_wish_and_the_cap() {
        let policy = layer(
            &[("clipboard_clear_seconds", Scope::Client, json!(20))],
            ORG,
        );
        assert_eq!(policy.clipboard_clear(45), 20);
        assert_eq!(policy.clipboard_clear(10), 10);
        assert_eq!(Policy::default().clipboard_clear(45), 45);
    }

    /// A deterministic generator of layers over every key and both values
    /// of each, so the merge properties cover ties and every order.
    fn generated() -> Vec<Policy> {
        let mut state: u64 = 0x2545_f491_4f6c_dd1d;
        let mut next = move |bound: u64| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state % bound
        };
        let sources = [
            ORG,
            Source::Organization {
                seq: 9,
                time: 2_000,
                author: Id([2; 16]),
            },
            Source::Device,
            Source::Operator,
        ];
        (0..60)
            .map(|_| {
                let mut entries = Vec::new();
                let pick = |next: &mut dyn FnMut(u64) -> u64, values: &[Value]| {
                    values[usize::try_from(next(values.len() as u64)).unwrap()].clone()
                };
                for (key, values) in [
                    ("unlock_max_seconds", vec![json!(60), json!(300)]),
                    (
                        "key_protection",
                        vec![json!("any"), json!("verified"), json!("hardware")],
                    ),
                    ("clipboard_allowed", vec![json!(true), json!(false)]),
                    ("clipboard_clear_seconds", vec![json!(20), json!(45)]),
                    ("export_allowed", vec![json!(true), json!(false)]),
                    ("file_stores_allowed", vec![json!(true), json!(false)]),
                    ("stdout_reveal_allowed", vec![json!(true), json!(false)]),
                    ("offline_reads", vec![json!(true), json!(false)]),
                    (
                        "device_approval",
                        vec![json!("automatic"), json!("manual"), json!("compared")],
                    ),
                    (
                        "min_client_version",
                        vec![json!("2026.1.1"), json!("2026.6.1")],
                    ),
                    ("org_future", vec![json!(1)]),
                    ("allowed_networks", vec![json!("a"), json!("b")]),
                ] {
                    if next(2) == 0 {
                        let scope = if key == "allowed_networks" {
                            Scope::Server
                        } else {
                            Scope::Client
                        };
                        entries.push((key, scope, pick(&mut next, &values)));
                    }
                }
                let source = sources[usize::try_from(next(4)).unwrap()];
                layer(&entries, source)
            })
            .collect()
    }

    #[test]
    fn merge_is_commutative_associative_idempotent_and_has_the_default_as_identity() {
        let layers = generated();
        for (index, a) in layers.iter().enumerate() {
            let b = &layers[(index * 7 + 3) % layers.len()];
            let c = &layers[(index * 13 + 5) % layers.len()];
            assert_eq!(
                Policy::merge(&[a.clone(), b.clone()]),
                Policy::merge(&[b.clone(), a.clone()])
            );
            assert_eq!(
                Policy::merge(&[Policy::merge(&[a.clone(), b.clone()]), c.clone()]),
                Policy::merge(&[a.clone(), Policy::merge(&[b.clone(), c.clone()])])
            );
            assert_eq!(Policy::merge(&[a.clone(), a.clone()]), *a);
            assert_eq!(Policy::merge(&[a.clone(), Policy::default()]), *a);
            assert_eq!(Policy::merge(std::slice::from_ref(a)), *a);
        }
    }

    #[test]
    fn no_layer_loosens_the_merge() {
        let client = person(Protection::Passphrase);
        let actions = [
            Action::Reveal,
            Action::Copy,
            Action::Export,
            Action::OfflineRead,
            Action::Unlock { seconds: 100 },
            Action::Approve { compared: false },
            Action::Administer,
        ];
        let layers = generated();
        for (index, a) in layers.iter().enumerate() {
            let b = &layers[(index * 11 + 1) % layers.len()];
            let merged = Policy::merge(&[a.clone(), b.clone()]);
            for action in actions {
                if a.decide(action, &client).is_err() || b.decide(action, &client).is_err() {
                    assert!(merged.decide(action, &client).is_err(), "{action:?}");
                }
            }
            assert!(merged.unsupported.is_superset(&a.unsupported));
        }
    }

    #[test]
    fn a_tie_names_the_organization_as_the_source() {
        let organization = layer(&[("export_allowed", Scope::Client, json!(false))], ORG);
        let device = layer(
            &[("export_allowed", Scope::Client, json!(false))],
            Source::Device,
        );
        let merged = Policy::merge(&[device, organization]);
        assert_eq!(merged.sources["export_allowed"], ORG);
        let stricter = layer(
            &[("unlock_max_seconds", Scope::Client, json!(30))],
            Source::Device,
        );
        let looser = layer(&[("unlock_max_seconds", Scope::Client, json!(300))], ORG);
        let merged = Policy::merge(&[looser, stricter]);
        assert_eq!(
            (
                merged.unlock_max_seconds,
                merged.sources["unlock_max_seconds"]
            ),
            (Some(30), Source::Device)
        );
    }

    #[test]
    fn only_a_pasejo_user_agent_declares_a_version() {
        assert_eq!(
            declared_version("pasejo/2026.11.30 (cli)"),
            Some(CalVer(2026, 11, 30))
        );
        assert_eq!(declared_version("pasejo/1.0.0"), Some(CalVer(1, 0, 0)));
        for agent in [
            "Mozilla/5.0",
            "pasejo/",
            "pasejo/x (cli)",
            "xpasejo/2026.1.1",
        ] {
            assert_eq!(declared_version(agent), None, "{agent}");
        }
    }

    #[test]
    fn a_layer_holds_another_only_when_it_is_at_least_as_strict() {
        let operator = Policy::operator(&BTreeMap::from([(
            "unlock_max_seconds".to_owned(),
            PolicySetting {
                scope: Scope::Client,
                value: json!(60),
            },
        )]));
        assert_eq!(operator.sources["unlock_max_seconds"], Source::Operator);
        let strict = layer(
            &[("unlock_max_seconds", Scope::Client, json!(30))],
            Source::Device,
        );
        let loose = layer(
            &[("unlock_max_seconds", Scope::Client, json!(90))],
            Source::Device,
        );
        assert!(strict.holds(&operator, "unlock_max_seconds"));
        assert!(operator.holds(&operator, "unlock_max_seconds"));
        assert!(!loose.holds(&operator, "unlock_max_seconds"));
        assert!(!Policy::default().holds(&operator, "unlock_max_seconds"));
    }

    #[test]
    fn a_device_that_declared_nothing_counts_by_its_kind() {
        use crate::device::DeviceKind;
        let record = |kind, protection| DeviceRecord {
            id: Id([1; 16]),
            user: Id([2; 16]),
            kind,
            recipient: String::new(),
            signing_key: crate::envelope::PublicKey::MlDsa87P384(crate::Bytes(Vec::new())),
            label: String::new(),
            protection,
            attestation: None,
        };
        assert_eq!(record(DeviceKind::Age, None).protection(), Protection::File);
        assert_eq!(
            record(DeviceKind::Hpke, None).protection(),
            Protection::Browser
        );
        let hardware = record(DeviceKind::Age, Some(Protection::Hardware));
        let verified = Policy {
            key_protection: KeyProtection::Verified,
            ..Policy::default()
        };
        assert!(verified.admits(&hardware));
        assert!(!verified.admits(&record(DeviceKind::Age, None)));
        let protection = |record: &DeviceRecord| {
            serde_json::to_value(record)
                .ok()
                .and_then(|json| json.get("protection").cloned())
        };
        assert_eq!(protection(&hardware), Some(json!("hardware")));
        assert_eq!(protection(&record(DeviceKind::Age, None)), None);
    }
}
