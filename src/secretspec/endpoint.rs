// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! `pasejo provider`: a secretspec provider endpoint serving reads from
//! pasejo stores over the Secret Provider Protocol on stdin and stdout.

use std::collections::BTreeMap;
use std::io::IsTerminal;
use std::path::Path;
use std::sync::OnceLock;

use anyhow::{Context, Result, bail};
use async_trait::async_trait;
use secretspec_ipc::protocol::provider::method::{GET, GET_MANY, RESOLVE_ADDRESS};
use secretspec_ipc::protocol::provider::{
    Address, GetManyParams, GetManyResult, GetResult, InitializeApplication, Metadata,
    NamedGetResult, Persistence, ResolveAddressResult,
};
use secretspec_ipc::protocol::{Limits, Product};
use secretspec_ipc::provider::{ProvidedSecret, ProviderHandler, serve_provider};
use secretspec_ipc::server::{RequestContext, RpcResult, ServerConfig};
use secretspec_ipc::{ErrorKind, RpcError};
use zeroize::Zeroizing;

use crate::cli::i18n;
use crate::commands::environment::look_up;
use crate::commands::store_op::{PassphraseRequired, Prompts, require_store};
use crate::models::configuration::{Configuration, StoreRegistration};
use crate::models::environment::SecretReference;
use crate::remote::policy::Refused;
use crate::secretspec::address::{Settings, coordinates, parse_uri, reference};

/// Requests one session works on at once. Every read waits for its store's
/// lock anyway, so more would only queue inside pasejo.
const MAX_IN_FLIGHT: usize = 4;

/// Serves one secretspec session until secretspec shuts it down or closes
/// stdin. Log output is switched off first: the protocol forbids backend
/// text on stderr, and pasejo's messages name secrets and paths.
pub fn serve(configuration: &'static Configuration) -> Result<()> {
    if std::io::stdin().is_terminal() {
        bail!(i18n::error_provider_requires_pipe());
    }
    log::set_max_level(log::LevelFilter::Off);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .context(i18n::error_provider_session_failed())?;
    runtime
        .block_on(serve_provider(
            tokio::io::stdin(),
            tokio::io::stdout(),
            Endpoint::new(configuration),
            ServerConfig {
                product: Product {
                    name: env!("CARGO_PKG_NAME").to_owned(),
                    version: env!("CARGO_PKG_VERSION").to_owned(),
                },
                limits: Limits {
                    max_frame_bytes: secretspec_ipc::ABSOLUTE_MAX_FRAME_BYTES,
                    max_in_flight: MAX_IN_FLIGHT,
                },
                ..ServerConfig::default()
            },
        ))
        .context(i18n::error_provider_session_failed())
}

/// One session's provider: the configuration, and the settings of the URI
/// secretspec initialized it with.
struct Endpoint {
    configuration: &'static Configuration,
    settings: OnceLock<Settings>,
}

impl Endpoint {
    const fn new(configuration: &'static Configuration) -> Self {
        Self {
            configuration,
            settings: OnceLock::new(),
        }
    }

    fn settings(&self) -> RpcResult<&Settings> {
        self.settings
            .get()
            .ok_or_else(|| RpcError::new(ErrorKind::Internal))
    }

    /// The values `requests` name, in their order, each `None` when its
    /// secret, line or field does not exist. Stores are opened through the
    /// store-op funnel on a blocking thread, each once, with identities
    /// that need no terminal.
    async fn look_up(
        &self,
        requests: Vec<(String, Address)>,
    ) -> RpcResult<Vec<(String, Option<Zeroizing<String>>)>> {
        let settings = self.settings()?.clone();
        let mut references = BTreeMap::new();
        for (name, address) in &requests {
            references.insert(name.clone(), secret_reference(&settings, address)?);
        }
        let configuration = self.configuration;
        let offline = settings.offline;
        let mut values = tokio::task::spawn_blocking(move || {
            look_up(
                configuration,
                &references,
                None,
                offline,
                Prompts::PinentryOnly,
            )
        })
        .await
        .map_err(|_| RpcError::new(ErrorKind::Internal))?
        .map_err(|err| RpcError::new(error_kind(&err)))?;
        Ok(requests
            .into_iter()
            .map(|(name, _)| {
                let value = values.remove(&name).flatten();
                (name, value)
            })
            .collect())
    }
}

/// The pasejo secret `address` names, through the same coordinates
/// `provider.resolve_address` reports.
fn secret_reference(settings: &Settings, address: &Address) -> RpcResult<SecretReference> {
    let coordinates = coordinates(settings, address).map_err(|_| invalid_params())?;
    reference(settings, &coordinates).map_err(|_| invalid_params())
}

#[async_trait]
impl ProviderHandler for Endpoint {
    fn capabilities(&self) -> Vec<String> {
        [RESOLVE_ADDRESS, GET, GET_MANY]
            .into_iter()
            .map(str::to_owned)
            .collect()
    }

    async fn initialize(
        &self,
        _context: &RequestContext,
        application: InitializeApplication,
    ) -> RpcResult<Metadata> {
        let mut settings =
            parse_uri(&application.scheme, &application.uri).map_err(|_| invalid_params())?;
        if let Some(store) = &settings.store {
            settings.store = Some(
                self.configuration
                    .canonical_store_name(store)
                    .ok_or_else(invalid_params)?,
            );
        }
        let metadata = metadata(self.configuration, &application.scheme, &settings);
        self.settings
            .set(settings)
            .map_err(|_| RpcError::new(ErrorKind::Conflict))?;
        Ok(metadata)
    }

    async fn resolve_address(
        &self,
        _context: RequestContext,
        address: Address,
    ) -> RpcResult<ResolveAddressResult> {
        let coordinates = coordinates(self.settings()?, &address).map_err(|_| invalid_params())?;
        Ok(ResolveAddressResult { coordinates })
    }

    async fn get(
        &self,
        _context: RequestContext,
        address: Address,
    ) -> RpcResult<Option<ProvidedSecret>> {
        let mut values = self.look_up(vec![(String::from("value"), address)]).await?;
        Ok(values
            .pop()
            .and_then(|(_, value)| value)
            .map(|value| ProvidedSecret::new(value.as_str().to_owned(), None)))
    }

    async fn get_many(
        &self,
        _context: RequestContext,
        params: GetManyParams,
    ) -> RpcResult<GetManyResult> {
        let requests = params
            .requests
            .into_iter()
            .map(|request| (request.name, request.address))
            .collect();
        let results = self
            .look_up(requests)
            .await?
            .into_iter()
            .map(|(name, value)| NamedGetResult {
                name,
                outcome: value.map_or(GetResult::Missing, |value| GetResult::Found {
                    value: value.as_str().to_owned(),
                    expires_at_unix_ms: None,
                    revision: None,
                }),
            })
            .collect();
        Ok(GetManyResult { results })
    }
}

/// What secretspec learns about this provider. The identities name the
/// scheme and the store, never a secret; a file store also names its file,
/// so secretspec can tell two aliases of one store apart from two stores.
/// Values secretspec generates or prompts for are not written back, since
/// the provider only reads.
fn metadata(configuration: &Configuration, scheme: &str, settings: &Settings) -> Metadata {
    let registration = require_store(configuration, settings.store.as_ref()).ok();
    let store = registration.map_or_else(String::new, |registration| registration.name.clone());
    let identity = format!("{scheme}://{store}");
    let physical_store_path = registration
        .filter(|registration| registration.remote.is_none())
        .map(StoreRegistration::path)
        .filter(|path| path.is_absolute())
        .and_then(Path::to_str)
        .map(str::to_owned);
    Metadata {
        name: scheme.to_owned(),
        display_uri: identity.clone(),
        supported_coordinates: vec![
            secretspec_ipc::protocol::provider::CoordinateName::Field,
            secretspec_ipc::protocol::provider::CoordinateName::Vault,
        ],
        generated_value_persistence: Persistence::Ephemeral,
        prompted_value_persistence: Persistence::Ephemeral,
        storage_identity: identity.clone(),
        entry_container_identity: identity,
        physical_store_path,
    }
}

fn invalid_params() -> RpcError {
    RpcError::new(ErrorKind::InvalidParams)
}

/// The protocol's error kind for a failed lookup. secretspec receives the
/// kind alone, since pasejo's messages name secrets, stores and paths.
fn error_kind(err: &anyhow::Error) -> ErrorKind {
    if err.downcast_ref::<PassphraseRequired>().is_some() {
        return ErrorKind::InteractionRequired;
    }
    if err.downcast_ref::<Refused>().is_some() {
        return ErrorKind::PermissionDenied;
    }
    match err.downcast_ref::<age::DecryptError>() {
        Some(age::DecryptError::NoMatchingKeys | age::DecryptError::KeyDecryptionFailed) => {
            ErrorKind::PermissionDenied
        }
        Some(age::DecryptError::Plugin(_)) => ErrorKind::InteractionRequired,
        _ => ErrorKind::OperationFailed,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::i18n;

    #[test]
    fn a_passphrase_only_store_needs_interaction() {
        i18n::init_for_tests();
        let err = anyhow::Error::from(PassphraseRequired).context("opening the store");
        assert_eq!(error_kind(&err), ErrorKind::InteractionRequired);
    }

    #[test]
    fn identities_that_do_not_match_lack_permission() {
        let err = anyhow::Error::from(age::DecryptError::NoMatchingKeys).context("decrypting");
        assert_eq!(error_kind(&err), ErrorKind::PermissionDenied);
    }

    #[test]
    fn other_failures_are_operation_failures() {
        assert_eq!(
            error_kind(&anyhow::anyhow!("no such file")),
            ErrorKind::OperationFailed
        );
    }

    #[test]
    fn metadata_names_the_scheme_and_store_and_writes_nothing_back() {
        let configuration = Configuration::default();
        let settings = Settings {
            store: Some("work".to_owned()),
            template: crate::secretspec::address::DEFAULT_TEMPLATE.to_owned(),
            offline: false,
        };
        let metadata = metadata(&configuration, "pasejo", &settings);
        assert_eq!(metadata.name, "pasejo");
        assert_eq!(metadata.display_uri, "pasejo://");
        assert_eq!(metadata.generated_value_persistence, Persistence::Ephemeral);
        assert_eq!(metadata.prompted_value_persistence, Persistence::Ephemeral);
        assert_eq!(metadata.physical_store_path, None);
        assert!(metadata.validate().is_ok());
    }
}
