// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! The organization policy as this installation applies it: the
//! organization's layer from its verified log merged with the device layer,
//! the facts `decide` needs about this client, and localized denials.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use pasejo_protocol::api::{ClientKind, VERSION};
use pasejo_protocol::log::OrgLog;
use pasejo_protocol::policy::{
    Action, CalVer, ClientFacts, Denial, DenialReason, KeyProtection, Policy, Protection, Scope,
    Source, parse_layer,
};
use serde_json::Value;

use crate::cli::i18n;
use crate::identities::is_passphrase_protected;
use crate::models::configuration::{Configuration, ServerRegistration, StoreRegistration};

/// Overrides the location of the device layer, for tests and for systems
/// that keep it elsewhere.
pub const POLICY_FILE_VARIABLE: &str = "PASEJO_POLICY_FILE";

/// Where device management places the device layer.
fn device_layer_path() -> Option<PathBuf> {
    if let Some(path) = std::env::var_os(POLICY_FILE_VARIABLE) {
        return (!path.is_empty()).then(|| PathBuf::from(path));
    }
    cfg!(target_os = "linux").then(|| PathBuf::from("/etc/pasejo/policy.toml"))
}

/// The device layer in `path`: TOML of policy keys at the top level. A key
/// this release does not know, or a value of the wrong type, is ignored, so
/// the organization's value stays in force.
///
/// # Errors
///
/// Fails when the file exists but cannot be read or is not TOML, so a
/// broken file never loosens what device management intended.
pub fn read_device_layer(path: &Path) -> Result<Policy> {
    if !path.exists() {
        return Ok(Policy::default());
    }
    let text = std::fs::read_to_string(path)
        .with_context(|| i18n::error_policy_device_file(&path.display().to_string()))?;
    let table: BTreeMap<String, Value> = toml::from_str(&text)
        .with_context(|| i18n::error_policy_device_file(&path.display().to_string()))?;
    let entries = table
        .into_iter()
        .filter(|(key, value)| parse_layer(key, Scope::Client, value).is_some())
        .map(|(key, value)| (key, (Scope::Client, value)))
        .collect();
    Ok(Policy::from_entries(&entries, Source::Device))
}

/// The effective policy of the organization whose verified log is `log`:
/// its own layer merged with this computer's device layer and the server
/// operator's layer.
///
/// # Errors
///
/// Fails when the device layer cannot be read.
pub fn effective(log: &OrgLog, operator: &Policy) -> Result<Policy> {
    let device = device_layer_path()
        .map_or_else(|| Ok(Policy::default()), |path| read_device_layer(&path))?;
    Ok(Policy::merge(&[
        Policy::from_log(log),
        device,
        operator.clone(),
    ]))
}

/// This release's version. A build from source reports `1.0.0` or another
/// version older than every release.
#[must_use]
pub fn version() -> CalVer {
    CalVer::parse(VERSION).unwrap_or(CalVer(0, 0, 0))
}

/// How the identities of `registration` protect the keys they unwrap: the
/// weakest of them, since any of them opens the store.
#[must_use]
pub fn protection(configuration: &Configuration, registration: &StoreRegistration) -> Protection {
    configuration
        .all_identity_files(registration)
        .iter()
        .map(|path| identity_protection(path))
        .min()
        .unwrap_or(Protection::File)
}

/// How this installation's own identities protect the keys wrapped to its
/// device: the weakest of the global identities, which a device declares
/// when it enrolls.
#[must_use]
pub fn device_protection(configuration: &Configuration) -> Protection {
    configuration
        .identities
        .iter()
        .map(|identity| identity_protection(&identity.file))
        .min()
        .unwrap_or(Protection::File)
}

fn identity_protection(path: &Path) -> Protection {
    if is_passphrase_protected(path) {
        return Protection::Passphrase;
    }
    let plugin = std::fs::read_to_string(path).is_ok_and(|text| {
        let keys = text
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty() && !line.starts_with('#'))
            .collect::<Vec<_>>();
        !keys.is_empty() && keys.iter().all(|line| line.starts_with("AGE-PLUGIN-"))
    });
    if plugin {
        Protection::Hardware
    } else {
        Protection::File
    }
}

/// What `decide` needs to know about this client.
#[must_use]
pub fn facts(
    configuration: &Configuration,
    registration: &StoreRegistration,
    server: &ServerRegistration,
    kind: ClientKind,
) -> ClientFacts {
    ClientFacts {
        kind,
        version: version(),
        protection: protection(configuration, registration),
        machine: server.is_machine(),
    }
}

/// The facts of a client acting on its organization rather than on a
/// store, where only the version matters.
#[must_use]
pub fn administrator(server: &ServerRegistration) -> ClientFacts {
    ClientFacts {
        kind: ClientKind::Cli,
        version: version(),
        protection: Protection::File,
        machine: server.is_machine(),
    }
}

/// Refuses `action` when `policy` forbids it for `client`, naming the
/// policy, why, and who set it.
///
/// # Errors
///
/// Returns the localized denial.
pub fn allow(policy: &Policy, client: &ClientFacts, org: &str, action: Action) -> Result<()> {
    policy
        .decide(action, client)
        .map_err(|denial| refused(org, denial))
}

/// The localized refusal of `denial` in organization `org`.
pub fn refused(org: &str, denial: Denial) -> anyhow::Error {
    anyhow::Error::new(Refused {
        message: denial_message(org, &denial),
        denial,
    })
}

/// Refuses creating, opening or writing a file store while this
/// installation holds a remote store whose organization's policy, merged
/// with the device layer, forbids file stores.
///
/// The check reads each organization's verified log as this installation
/// last saved it, so it needs no network; an organization whose log was
/// never fetched contributes only the device layer. File stores are not the
/// organization's, so this is the only decision that runs for them.
///
/// # Errors
///
/// Returns the localized denial, or fails when the device layer cannot be
/// read.
pub fn allow_file_store(configuration: &Configuration) -> Result<()> {
    let remote: Vec<_> = configuration
        .stores
        .iter()
        .filter_map(|store| store.remote.as_ref())
        .collect();
    if remote.is_empty() {
        return Ok(());
    }
    let device = device_layer_path()
        .map_or_else(|| Ok(Policy::default()), |path| read_device_layer(&path))?;
    for location in remote {
        let Ok((server, org, _)) = crate::remote::funnel::locate(configuration, location) else {
            continue;
        };
        let organization =
            cached_log(server, org).map_or_else(Policy::default, |log| Policy::from_log(&log));
        let policy = Policy::merge(&[organization, device.clone()]);
        allow(
            &policy,
            &administrator(server),
            &org.name,
            Action::UseFileStore,
        )?;
    }
    Ok(())
}

/// The verified log of `org` this installation saved last, when it still
/// replays against the pinned genesis.
fn cached_log(
    server: &ServerRegistration,
    org: &crate::models::configuration::OrgRegistration,
) -> Option<OrgLog> {
    let device = crate::remote::connect::parse_id(&server.device).ok()?;
    let id = crate::remote::connect::parse_id(&org.id).ok()?;
    let pinned = crate::remote::connect::parse_hash(&org.genesis).ok()?;
    let entries = crate::remote::device::DeviceFiles::new(device)
        .ok()?
        .cached_log(id)
        .ok()??;
    OrgLog::replay(entries)
        .ok()
        .filter(|log| log.genesis_hash() == pinned)
}

/// A policy's refusal, worded for the terminal, with the denial kept for
/// callers that word it themselves, such as the browser host.
#[derive(Debug)]
pub struct Refused {
    pub denial: Denial,
    message: String,
}

impl std::fmt::Display for Refused {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.message)
    }
}

impl std::error::Error for Refused {}

/// The localized text of a denial: what the policy forbids, then who set it.
#[must_use]
pub fn denial_message(org: &str, denial: &Denial) -> String {
    let what = match denial.reason {
        DenialReason::Unsupported => i18n::error_policy_unsupported(org, &denial.key),
        DenialReason::Outdated(minimum) => {
            i18n::error_policy_min_client_version(org, &minimum.to_string(), &version().to_string())
        }
        DenialReason::Protection(KeyProtection::Hardware) => {
            i18n::error_policy_key_protection_hardware(org)
        }
        DenialReason::Protection(_) => i18n::error_policy_key_protection_verified(org),
        DenialReason::Limit(seconds) => {
            i18n::error_policy_unlock_max_seconds(org, &seconds.to_string())
        }
        DenialReason::NotCompared => i18n::error_policy_device_approval(org),
        DenialReason::Forbidden => match denial.key.as_str() {
            "clipboard_allowed" => i18n::error_policy_clipboard_allowed(org),
            "export_allowed" => i18n::error_policy_export_allowed(org),
            "file_stores_allowed" => i18n::error_policy_file_stores_allowed(org),
            "stdout_reveal_allowed" => i18n::error_policy_stdout_reveal_allowed(org),
            "offline_reads" => i18n::error_policy_offline_reads(org),
            other => i18n::error_policy_forbidden(other, org),
        },
    };
    match &denial.source {
        Some(source) => format!("{what} {}", source_text(source)),
        None => what,
    }
}

/// Who set a policy value, in a sentence.
#[must_use]
pub fn source_text(source: &Source) -> String {
    match source {
        Source::Organization { seq, time, .. } => {
            i18n::policy_source_organization(&seq.to_string(), &day(*time))
        }
        Source::Device => i18n::policy_source_device(),
        Source::Operator => i18n::policy_source_operator(),
    }
}

/// The UTC date of a log time.
#[must_use]
pub fn day(time: pasejo_protocol::Millis) -> String {
    let mut text = crate::commands::audit::rfc3339(time);
    text.truncate(10);
    text
}

#[cfg(test)]
mod tests {
    use pasejo_protocol::policy::{ApprovalPolicy, CalVer};

    use super::*;

    fn file(dir: &Path, name: &str, text: &str) -> PathBuf {
        let path = dir.join(name);
        std::fs::write(&path, text).unwrap();
        path
    }

    #[test]
    fn the_device_layer_takes_known_keys_and_ignores_the_rest() {
        crate::cli::i18n::init_for_tests();
        let dir = assert_fs::TempDir::new().unwrap();
        let path = file(
            dir.path(),
            "policy.toml",
            "unlock_max_seconds = 60\nclipboard_allowed = \"no\"\norg_future = 1\n\
             device_approval = \"compared\"\nmin_client_version = \"2026.6.1\"\n",
        );
        let layer = read_device_layer(&path).unwrap();
        assert_eq!(layer.unlock_max_seconds, Some(60));
        assert!(layer.clipboard_allowed);
        assert!(layer.unsupported.is_empty());
        assert_eq!(layer.device_approval, ApprovalPolicy::Compared);
        assert_eq!(layer.min_client_version, Some(CalVer(2026, 6, 1)));
        assert_eq!(layer.sources["unlock_max_seconds"], Source::Device);
        assert_eq!(
            read_device_layer(&dir.path().join("absent.toml")).unwrap(),
            Policy::default()
        );
        let broken = file(dir.path(), "broken.toml", "unlock_max_seconds = [");
        let error = format!("{:#}", read_device_layer(&broken).unwrap_err());
        assert!(error.contains("broken.toml"), "{error}");
    }

    #[test]
    fn identities_protect_as_their_files_do() {
        let dir = assert_fs::TempDir::new().unwrap();
        let plain = file(
            dir.path(),
            "plain",
            "# public key: age1...\nAGE-SECRET-KEY-1ABC\n",
        );
        let plugin = file(dir.path(), "plugin", "# serial\nAGE-PLUGIN-YUBIKEY-1ABC\n");
        assert_eq!(identity_protection(&plain), Protection::File);
        assert_eq!(identity_protection(&plugin), Protection::Hardware);
        assert_eq!(
            identity_protection(&dir.path().join("absent")),
            Protection::File
        );
    }

    #[test]
    fn every_denial_names_what_is_forbidden_and_who_set_it() {
        crate::cli::i18n::init_for_tests();
        let org = Source::Organization {
            seq: 7,
            time: 1_764_374_400_000,
            author: pasejo_protocol::Id([1; 16]),
        };
        let cases = [
            ("clipboard_allowed", DenialReason::Forbidden, "clipboard"),
            ("export_allowed", DenialReason::Forbidden, "exporting"),
            (
                "file_stores_allowed",
                DenialReason::Forbidden,
                "file stores",
            ),
            ("stdout_reveal_allowed", DenialReason::Forbidden, "--clip"),
            ("offline_reads", DenialReason::Forbidden, "offline"),
            (
                "future_kind",
                DenialReason::Forbidden,
                "policy future_kind of acme",
            ),
            ("unlock_max_seconds", DenialReason::Limit(60), "60 seconds"),
            ("org_future", DenialReason::Unsupported, "org_future"),
            (
                "min_client_version",
                DenialReason::Outdated(CalVer(9999, 1, 1)),
                "9999.1.1",
            ),
            (
                "key_protection",
                DenialReason::Protection(KeyProtection::Verified),
                "passphrase",
            ),
            (
                "key_protection",
                DenialReason::Protection(KeyProtection::Hardware),
                "hardware key",
            ),
            ("device_approval", DenialReason::NotCompared, "fingerprint"),
        ];
        for (key, reason, expected) in cases {
            let message = denial_message(
                "acme",
                &Denial {
                    key: key.into(),
                    reason,
                    source: Some(org),
                },
            );
            assert!(
                message.contains("acme") && message.contains(expected),
                "{message}"
            );
            assert!(message.contains("log entry 7 on 2025-11-29"), "{message}");
        }
        let device = denial_message(
            "acme",
            &Denial {
                key: "export_allowed".into(),
                reason: DenialReason::Forbidden,
                source: Some(Source::Device),
            },
        );
        assert!(
            device.ends_with("This computer's administrator set this."),
            "{device}"
        );
    }
}
