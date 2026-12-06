// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! `pasejo org policy`: the organization's policies in force, their
//! history, and changes to them.

use std::collections::BTreeMap;

use anyhow::Result;
use pasejo_admin::{Operation, Refusal, check_policy_setting, check_unset_key};
use pasejo_protocol::Id;
use pasejo_protocol::log::PolicySetting;
use pasejo_protocol::policy::{Direction, Policy, Scope, Source, valid_key};
use serde_json::Value;

use crate::cli::i18n;
use crate::commands::org::{OrgContext, user_display};
use crate::models::cli::{OrgPolicyCommands, OrgPolicySetArgs, OrgPolicyUnsetArgs};
use crate::models::configuration::Configuration;
use crate::remote::errors::Localize;
use crate::remote::policy::{day, effective};

pub fn dispatch(command: &OrgPolicyCommands, configuration: &Configuration) -> Result<()> {
    match command {
        OrgPolicyCommands::Show(args) => show(configuration, args.org.as_deref()),
        OrgPolicyCommands::History(args) => history(configuration, args.org.as_deref()),
        OrgPolicyCommands::Set(args) => set(configuration, args),
        OrgPolicyCommands::Unset(args) => unset(configuration, args),
    }
}

/// The patch of `org policy set`: exactly the pairs given, each checked
/// against the keys this release knows unless they are server policies.
///
/// # Errors
///
/// Fails naming the first pair that is malformed, names an unknown client
/// policy or carries a value the policy does not accept.
pub fn patch(settings: &[String], server: bool) -> Result<BTreeMap<String, PolicySetting>> {
    let scope = if server { Scope::Server } else { Scope::Client };
    let mut patch = BTreeMap::new();
    for setting in settings {
        let Some((key, text)) = setting.split_once('=') else {
            anyhow::bail!(i18n::error_policy_assignment(setting));
        };
        if !valid_key(key) {
            anyhow::bail!(i18n::error_policy_invalid_key(key));
        }
        let value = serde_json::from_str(text).unwrap_or_else(|_| Value::String(text.to_owned()));
        let setting = PolicySetting { scope, value };
        match check_policy_setting(key, &setting) {
            Ok(()) => {}
            Err(Refusal::InvalidPolicyValue(_)) => {
                anyhow::bail!(i18n::error_policy_invalid_value(text, key))
            }
            Err(Refusal::UnknownPolicyKey(_)) => {
                anyhow::bail!(i18n::error_policy_unknown_key(key))
            }
            Err(_) => anyhow::bail!(i18n::error_policy_invalid_key(key)),
        }
        if patch.insert(key.to_owned(), setting).is_some() {
            anyhow::bail!(i18n::error_policy_repeated_key(key));
        }
    }
    Ok(patch)
}

/// The keys of `org policy unset`, each named once.
///
/// # Errors
///
/// Fails naming the first malformed or repeated key.
pub fn unset_keys(keys: &[String]) -> Result<Vec<String>> {
    let mut seen = Vec::new();
    for key in keys {
        if check_unset_key(key).is_err() {
            anyhow::bail!(i18n::error_policy_invalid_key(key));
        }
        if seen.contains(key) {
            anyhow::bail!(i18n::error_policy_repeated_key(key));
        }
        seen.push(key.clone());
    }
    Ok(seen)
}

fn set(configuration: &Configuration, args: &OrgPolicySetArgs) -> Result<()> {
    let set = patch(&args.settings, args.server)?;
    let mut context = OrgContext::open(configuration, args.org_selection.org.as_deref())?;
    context.change(&Operation::SetPolicy { set })
}

fn unset(configuration: &Configuration, args: &OrgPolicyUnsetArgs) -> Result<()> {
    let unset = unset_keys(&args.keys)?;
    let mut context = OrgContext::open(configuration, args.org_selection.org.as_deref())?;
    context.change(&Operation::UnsetPolicy { keys: unset })
}

fn short_source(source: Option<&Source>) -> String {
    match source {
        Some(Source::Organization { seq, time, .. }) => {
            i18n::policy_source_short_organization(&seq.to_string(), &day(*time))
        }
        Some(Source::Device) => i18n::policy_source_short_device(),
        Some(Source::Operator) => i18n::policy_source_short_operator(),
        None => i18n::policy_source_short_default(),
    }
}

/// Every key `decide` reads with its value as a policy names it.
fn values(policy: &Policy) -> Vec<(&'static str, String)> {
    let optional =
        |value: Option<u32>| value.map_or_else(i18n::policy_value_none, |v| v.to_string());
    vec![
        ("unlock_max_seconds", optional(policy.unlock_max_seconds)),
        ("key_protection", policy.key_protection.as_str().to_owned()),
        ("clipboard_allowed", policy.clipboard_allowed.to_string()),
        (
            "clipboard_clear_seconds",
            optional(policy.clipboard_clear_seconds),
        ),
        ("export_allowed", policy.export_allowed.to_string()),
        (
            "file_stores_allowed",
            policy.file_stores_allowed.to_string(),
        ),
        (
            "stdout_reveal_allowed",
            policy.stdout_reveal_allowed.to_string(),
        ),
        ("offline_reads", policy.offline_reads.to_string()),
        (
            "device_approval",
            policy.device_approval.as_str().to_owned(),
        ),
        (
            "min_client_version",
            policy
                .min_client_version
                .map_or_else(i18n::policy_value_none, |version| version.to_string()),
        ),
    ]
}

fn show(configuration: &Configuration, org: Option<&str>) -> Result<()> {
    let context = OrgContext::open(configuration, org)?;
    let policy = effective(
        &context.log,
        context.remote.client.operator_policy().localized()?,
    )?;
    for (key, value) in values(&policy) {
        i18n::policy_show_value(key, &value, &short_source(policy.sources.get(key)));
    }
    for key in &policy.unsupported {
        i18n::policy_show_unsupported(key);
    }
    for (key, value) in &policy.server_only {
        i18n::policy_show_server(key, &value.to_string());
    }
    Ok(())
}

fn direction_text(direction: Direction) -> String {
    match direction {
        Direction::Tightened => i18n::policy_direction_tightened(),
        Direction::Loosened => i18n::policy_direction_loosened(),
        Direction::Unchanged => i18n::policy_direction_unchanged(),
        Direction::Unknown => i18n::policy_direction_unknown(),
    }
}

fn history(configuration: &Configuration, org: Option<&str>) -> Result<()> {
    let context = OrgContext::open(configuration, org)?;
    let users = context.remote.client.users(context.id()).localized()?;
    let state = context.log.state();
    let signer = |device: &Id| {
        state
            .devices
            .get(device)
            .and_then(|known| users.iter().find(|user| user.id == known.record.user))
            .map_or_else(|| device.to_string(), user_display)
    };
    for change in context.log.policy_history() {
        let signers = change
            .signers
            .iter()
            .map(signer)
            .collect::<Vec<_>>()
            .join(", ");
        i18n::policy_history_change(&change.seq.to_string(), &day(change.time), &signers);
        for key in &change.unset {
            i18n::policy_history_unset(key, &direction_text(change.directions[key]));
        }
        for (key, setting) in &change.set {
            i18n::policy_history_set(
                key,
                &setting.value.to_string(),
                &direction_text(change.directions[key]),
            );
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use pasejo_protocol::log::Body;

    use super::*;

    fn strings(items: &[&str]) -> Vec<String> {
        items.iter().map(|item| (*item).to_owned()).collect()
    }

    #[test]
    fn set_writes_exactly_the_pairs_it_was_given() {
        crate::cli::i18n::init_for_tests();
        let patch = patch(
            &strings(&[
                "clipboard_allowed=false",
                "min_client_version=2026.11.30",
                "unlock_max_seconds=60",
            ]),
            false,
        )
        .unwrap();
        let body = Body::OrgPolicy {
            set: patch,
            unset: Vec::new(),
        };
        let json = serde_json::to_value(&body).unwrap();
        assert_eq!(
            json["body"]["set"],
            serde_json::json!({
                "clipboard_allowed": {"scope": "client", "value": false},
                "min_client_version": {"scope": "client", "value": "2026.11.30"},
                "unlock_max_seconds": {"scope": "client", "value": 60},
            })
        );
        assert_eq!(json["body"]["unset"], serde_json::json!([]));
    }

    #[test]
    fn set_refuses_what_the_organization_would_refuse() {
        crate::cli::i18n::init_for_tests();
        for (settings, message) in [
            (vec!["clipboard_allowed"], "KEY=VALUE"),
            (vec!["Clipboard=false"], "Clipboard"),
            (vec!["org_future=1"], "org_future"),
            (vec!["unlock_max_seconds=5"], "unlock_max_seconds"),
            (
                vec!["export_allowed=false", "export_allowed=true"],
                "export_allowed",
            ),
        ] {
            let error = patch(&strings(&settings), false).unwrap_err().to_string();
            assert!(error.contains(message), "{settings:?}: {error}");
        }
        let server = patch(&strings(&["allowed_networks=[\"10.0.0.0/8\"]"]), true).unwrap();
        assert_eq!(server["allowed_networks"].scope, Scope::Server);
        assert!(unset_keys(&strings(&["a", "a"])).is_err());
        assert_eq!(
            unset_keys(&strings(&["org_future"])).unwrap(),
            ["org_future"]
        );
    }
}
