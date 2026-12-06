// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

mod browser;
mod cli;
mod commands;
mod downloader;
mod exporters;
mod hooks;
mod identities;
mod importers;
mod models;
mod one_time_passwords;
mod recipients;
mod remote;
mod secret_service;
mod secrets;
mod secretspec;
#[cfg(target_os = "linux")]
mod systemd_credentials;

use anyhow::Result;
use clap::{CommandFactory, Parser};
use clap_complete::CompleteEnv;
use human_panic::{Metadata, setup_panic};
use models::cli::Cli;
use models::configuration::Configuration;

use crate::cli::i18n;
use crate::commands::stores;
use crate::models::cli::Commands;

fn main() -> Result<()> {
    setup_panic!(
        Metadata::new(env!("CARGO_PKG_NAME"), env!("CARGO_PKG_VERSION"))
            .authors("metio.wtf <pasejo@metio.wtf>")
            .homepage("https://github.com/metio/pasejo")
            .support("- Open a support request by creating a ticket on GitHub")
    );

    i18n::init()?;

    CompleteEnv::with_factory(Cli::command).complete();

    let cli = Cli::parse();
    let mut logger = env_logger::builder();
    logger.filter_level(cli.verbose.log_level_filter());
    // The yubikey crate logs its PC/SC steps in English at info level,
    // between the localized lines this logger prints.
    #[cfg(feature = "yubikey")]
    logger.filter_module("yubikey", log::LevelFilter::Warn);
    logger
        .format_timestamp(None)
        .format_level(false)
        .format_module_path(false)
        .format_source_path(false)
        .format_target(false)
        .init();
    // The credential server loads its configuration itself: a failure must
    // reach the connection as a refusal, before the process exits.
    if let Commands::SystemdCredential { command } = &cli.command {
        return commands::systemd_credentials::dispatch(command);
    }
    let configuration = Configuration::cached()?;

    match &cli.command {
        Commands::Audit { command } => commands::audit::dispatch(command, configuration),
        Commands::Browser { command } => {
            commands::browser::dispatch(command, configuration, cli.offline)
        }
        Commands::Config { command } => commands::config::dispatch(command, configuration),
        Commands::Exec(args) => commands::environment::exec(configuration, args, cli.offline),
        Commands::Export { command } => {
            commands::export::dispatch(command, configuration, cli.offline)
        }
        Commands::Hook { command } => commands::hooks::dispatch(command, configuration),
        Commands::Identity { command } => commands::identities::dispatch(command, configuration),
        Commands::Import { command } => {
            commands::import::dispatch(command, configuration, cli.offline)
        }
        Commands::Org { command } => commands::org::dispatch(command, configuration),
        Commands::Otp { command } => {
            commands::one_time_passwords::dispatch(command, &cli, configuration)
        }
        Commands::Passkey { command } => {
            commands::passkeys::dispatch(command, configuration, cli.offline)
        }
        Commands::Provider(args) => commands::provider::dispatch(args, configuration),
        Commands::Recipient { command } => {
            commands::recipients::dispatch(command, configuration, cli.offline)
        }
        Commands::Secret { command } => {
            commands::secrets::dispatch(command, configuration, cli.offline)
        }
        Commands::SecretService { command } => {
            commands::secret_service::dispatch(command, configuration, cli.offline)
        }
        Commands::Server { command } => commands::server::dispatch(command, configuration),
        Commands::Store { command } => stores::dispatch(command, configuration, cli.offline),
        Commands::SystemdCredential { .. } => unreachable!("dispatched before loading"),
    }
}
