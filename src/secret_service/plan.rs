// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! Turns the `[secret_service]` table into the collections to serve, or
//! into the localized reason it cannot be served.

use std::time::Duration;

use anyhow::Result;

use crate::cli::i18n;
use crate::models::configuration::{
    Configuration, DEFAULT_SECRET_SERVICE_LOCK_AFTER_SECONDS,
    DEFAULT_SECRET_SERVICE_LOCK_ON_SCREEN_LOCK, DEFAULT_SECRET_SERVICE_PUSH_DEBOUNCE_SECONDS,
    DEFAULT_SECRET_SERVICE_UNLOCK_AT_START, DEFAULT_SECRET_SERVICE_UNLOCK_ON_SEARCH,
    StoreRegistration,
};

/// One store to export, with every option resolved.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
#[derive(Debug, Clone)]
pub struct PlannedCollection<'a> {
    pub registration: &'a StoreRegistration,
    pub label: String,
    pub prefix: String,
    pub unlock_at_start: bool,
    /// `None` never locks on idle.
    pub lock_after: Option<Duration>,
    pub lock_on_screen_lock: bool,
    pub unlock_on_search: bool,
}

/// The collections to serve, in configuration order, and which of them the
/// `default` alias names.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
#[derive(Debug, Clone)]
pub struct Plan<'a> {
    pub collections: Vec<PlannedCollection<'a>>,
    pub default: usize,
    pub push_debounce: Duration,
}

fn idle_timeout(seconds: u64) -> Option<Duration> {
    (seconds > 0).then(|| Duration::from_secs(seconds))
}

/// Resolves the `[secret_service]` table against the registered stores.
///
/// # Errors
///
/// Fails, with a message naming what to change, when no store is listed,
/// when `default` is missing or names an unlisted store, when a listed
/// store is unknown, listed twice, or remote.
pub fn plan(configuration: &Configuration) -> Result<Plan<'_>> {
    let table = configuration
        .secret_service
        .as_ref()
        .filter(|table| !table.collections.is_empty())
        .ok_or_else(|| anyhow::anyhow!(i18n::error_secret_service_no_collections()))?;
    let lock_after_default = table
        .lock_after_seconds
        .unwrap_or(DEFAULT_SECRET_SERVICE_LOCK_AFTER_SECONDS);
    let mut collections: Vec<PlannedCollection<'_>> = vec![];
    for entry in &table.collections {
        let registration = configuration
            .stores
            .iter()
            .find(|store| store.name == entry.store)
            .ok_or_else(|| anyhow::anyhow!(i18n::error_unknown_store(&entry.store)))?;
        if collections
            .iter()
            .any(|planned| planned.registration.name == entry.store)
        {
            anyhow::bail!(i18n::error_secret_service_duplicate_collection(
                &entry.store
            ));
        }
        if registration.remote.is_some() {
            anyhow::bail!(i18n::error_secret_service_remote_store(&entry.store));
        }
        collections.push(PlannedCollection {
            registration,
            label: entry.label.clone().unwrap_or_else(|| entry.store.clone()),
            prefix: entry.prefix.clone(),
            unlock_at_start: entry
                .unlock_at_start
                .unwrap_or(DEFAULT_SECRET_SERVICE_UNLOCK_AT_START),
            lock_after: idle_timeout(entry.lock_after_seconds.unwrap_or(lock_after_default)),
            lock_on_screen_lock: entry
                .lock_on_screen_lock
                .unwrap_or(DEFAULT_SECRET_SERVICE_LOCK_ON_SCREEN_LOCK),
            unlock_on_search: entry
                .unlock_on_search
                .unwrap_or(DEFAULT_SECRET_SERVICE_UNLOCK_ON_SEARCH),
        });
    }
    let default_name = table
        .default
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!(i18n::error_secret_service_no_default()))?;
    let default = collections
        .iter()
        .position(|planned| &planned.registration.name == default_name)
        .ok_or_else(|| {
            anyhow::anyhow!(i18n::error_secret_service_default_not_listed(default_name))
        })?;
    Ok(Plan {
        collections,
        default,
        push_debounce: Duration::from_secs(
            table
                .push_debounce_seconds
                .unwrap_or(DEFAULT_SECRET_SERVICE_PUSH_DEBOUNCE_SECONDS),
        ),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::configuration::{
        RemoteLocation, SecretServiceCollection, SecretServiceConfiguration,
    };

    fn store(name: &str) -> StoreRegistration {
        StoreRegistration {
            name: name.to_owned(),
            path: std::path::PathBuf::from(format!("/tmp/{name}")),
            ..StoreRegistration::default()
        }
    }

    fn listed(name: &str) -> SecretServiceCollection {
        SecretServiceCollection {
            store: name.to_owned(),
            ..SecretServiceCollection::default()
        }
    }

    fn configuration(
        stores: Vec<StoreRegistration>,
        collections: Vec<SecretServiceCollection>,
        default: Option<&str>,
    ) -> Configuration {
        Configuration {
            stores,
            secret_service: Some(SecretServiceConfiguration {
                default: default.map(str::to_owned),
                collections,
                ..SecretServiceConfiguration::default()
            }),
            ..Configuration::default()
        }
    }

    #[test]
    fn listed_stores_become_collections_with_defaults_filled_in() {
        crate::cli::i18n::init_for_tests();
        let mut desktop = listed("desktop");
        desktop.label = Some(String::from("Desktop"));
        let mut services = listed("services");
        services.unlock_at_start = Some(true);
        services.lock_after_seconds = Some(0);
        services.lock_on_screen_lock = Some(false);
        services.prefix = String::from("apps/");
        let cfg = configuration(
            vec![store("main"), store("desktop"), store("services")],
            vec![desktop, services],
            Some("services"),
        );
        let plan = plan(&cfg).unwrap();
        assert_eq!(plan.default, 1);
        assert_eq!(plan.push_debounce, Duration::from_secs(30));
        let desktop = &plan.collections[0];
        assert_eq!(desktop.label, "Desktop");
        assert!(!desktop.unlock_at_start);
        assert_eq!(desktop.lock_after, Some(Duration::from_secs(900)));
        assert!(desktop.lock_on_screen_lock && desktop.unlock_on_search);
        let services = &plan.collections[1];
        assert_eq!(services.label, "services");
        assert_eq!(services.prefix, "apps/");
        assert!(services.unlock_at_start);
        assert_eq!(services.lock_after, None);
        assert!(!services.lock_on_screen_lock);
    }

    #[test]
    fn the_table_idle_timeout_applies_to_collections_without_their_own() {
        crate::cli::i18n::init_for_tests();
        let mut cfg = configuration(
            vec![store("desktop")],
            vec![listed("desktop")],
            Some("desktop"),
        );
        if let Some(table) = cfg.secret_service.as_mut() {
            table.lock_after_seconds = Some(60);
            table.push_debounce_seconds = Some(5);
        }
        let plan = plan(&cfg).unwrap();
        assert_eq!(
            plan.collections[0].lock_after,
            Some(Duration::from_secs(60))
        );
        assert_eq!(plan.push_debounce, Duration::from_secs(5));
    }

    fn error(cfg: &Configuration) -> String {
        plan(cfg).unwrap_err().to_string()
    }

    #[test]
    fn a_configuration_without_collections_is_refused() {
        crate::cli::i18n::init_for_tests();
        let none = Configuration::default();
        assert_eq!(error(&none), i18n::error_secret_service_no_collections());
        let empty = configuration(vec![store("desktop")], vec![], Some("desktop"));
        assert_eq!(error(&empty), i18n::error_secret_service_no_collections());
    }

    #[test]
    fn the_default_must_be_set_and_listed() {
        crate::cli::i18n::init_for_tests();
        let missing = configuration(vec![store("desktop")], vec![listed("desktop")], None);
        assert_eq!(error(&missing), i18n::error_secret_service_no_default());
        let unlisted = configuration(
            vec![store("desktop"), store("main")],
            vec![listed("desktop")],
            Some("main"),
        );
        assert_eq!(
            error(&unlisted),
            i18n::error_secret_service_default_not_listed("main")
        );
    }

    #[test]
    fn unknown_duplicate_and_remote_stores_are_refused() {
        crate::cli::i18n::init_for_tests();
        let unknown = configuration(vec![], vec![listed("desktop")], Some("desktop"));
        assert_eq!(error(&unknown), i18n::error_unknown_store("desktop"));
        let twice = configuration(
            vec![store("desktop")],
            vec![listed("desktop"), listed("desktop")],
            Some("desktop"),
        );
        assert_eq!(
            error(&twice),
            i18n::error_secret_service_duplicate_collection("desktop")
        );
        let mut remote = store("team");
        remote.remote = Some(RemoteLocation::default());
        let remote = configuration(vec![remote], vec![listed("team")], Some("team"));
        assert_eq!(
            error(&remote),
            i18n::error_secret_service_remote_store("team")
        );
    }
}
