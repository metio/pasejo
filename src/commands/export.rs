// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

use pasejo_match::entry;
use pasejo_match::formats::google_csv;
use pasejo_protocol::policy::Action;
use zeroize::Zeroizing;

use crate::cli::{atomic_write, i18n};
use crate::commands::store_op::open_store_fetching;
use crate::exporters;
use crate::models::cli::{BitwardenArgs, ExportCommands, GoogleCsvExportArgs};
use crate::models::configuration::Configuration;
use crate::remote::funnel::Fetch;

pub fn dispatch(
    command: &ExportCommands,
    configuration: &Configuration,
    offline: bool,
) -> anyhow::Result<()> {
    match command {
        ExportCommands::Bitwarden(args) => export_as_json(configuration, args, offline),
        ExportCommands::GoogleCsv(args) => export_as_google_csv(configuration, args, offline),
    }
}

fn export_as_json(
    configuration: &Configuration,
    args: &BitwardenArgs,
    offline: bool,
) -> anyhow::Result<()> {
    let fetch = if args.passkeys {
        Fetch::WithPasskeys
    } else {
        Fetch::Everything
    };
    let store = open_store_fetching(
        configuration,
        args.store_selection.store.as_ref(),
        offline,
        &fetch,
        Some(Action::Export),
    )?
    .store;

    // The serialized export is the entire vault in cleartext — the largest
    // plaintext expansion in the codebase. Wrap it so the buffer is scrubbed
    // after it is written, rather than left in a freed heap page like a
    // plain `String`.
    let json = Zeroizing::new(exporters::bitwarden::json(
        &store,
        args.organization_id.as_ref(),
        args.collection_id.as_ref(),
        args.collection_name.as_ref(),
        args.username_keys.as_ref(),
        args.uri_keys.as_ref(),
        args.pretty.unwrap_or(false),
        args.passkeys,
    )?);

    // Warn (on stderr) that this is cleartext regardless of sink — a user
    // piping to a file or capturing stdout should know the whole vault just
    // left the encrypted store.
    i18n::export_plaintext_warning();
    let omitted = exporters::bitwarden::omitted_one_time_passwords(&store);
    if !omitted.hotp.is_empty() {
        i18n::export_hotp_omitted(&omitted.hotp.join(", "));
    }
    if !omitted.orphaned.is_empty() {
        i18n::export_orphaned_otp_omitted(&omitted.orphaned.join(", "));
    }
    let omitted = exporters::bitwarden::omitted_passkeys(&store, args.passkeys);
    if !omitted.not_requested.is_empty() {
        i18n::export_passkeys_not_requested(&omitted.not_requested.join(", "));
    }
    if !omitted.unsupported.is_empty() {
        i18n::export_passkeys_unsupported(&omitted.unsupported.join(", "));
    }
    if !omitted.prf_secrets.is_empty() {
        i18n::export_passkeys_prf_omitted(&omitted.prf_secrets.join(", "));
    }
    let exported = store.passkeys.len() - omitted.not_requested.len() - omitted.unsupported.len();
    if exported > 0 {
        i18n::export_passkeys_warning(&exported.to_string());
    }
    if let Some(out_path) = args.out.as_ref() {
        // `atomic_write` creates the file mode 0600 on Unix (sibling tempfile
        // + fsync + rename), avoiding the umask-default permissions a shell
        // `> file` redirection would leave.
        atomic_write::write(out_path, json.as_bytes())?;
        i18n::export_written_to_file(out_path);
    } else {
        println!("{}", *json);
    }

    Ok(())
}

fn export_as_google_csv(
    configuration: &Configuration,
    args: &GoogleCsvExportArgs,
    offline: bool,
) -> anyhow::Result<()> {
    let store = open_store_fetching(
        configuration,
        args.store_selection.store.as_ref(),
        offline,
        &Fetch::Everything,
        Some(Action::Export),
    )?
    .store;

    let (entries, without_password) = entry::from_secrets(
        store
            .secrets
            .iter()
            .map(|(name, secret)| (name.as_str(), secret.as_str())),
        args.username_keys.as_ref(),
        args.uri_keys.as_ref(),
    );
    let (csv, without_url) = google_csv::write(&entries);
    drop(entries);
    let one_time_passwords: Vec<&str> = store.otp.keys().map(String::as_str).collect();

    i18n::export_plaintext_warning();
    if !without_password.is_empty() {
        i18n::export_google_csv_no_password_omitted(&without_password.join(", "));
    }
    if !without_url.is_empty() {
        i18n::export_google_csv_no_url(&without_url.join(", "));
    }
    if !one_time_passwords.is_empty() {
        i18n::export_google_csv_otp_omitted(&one_time_passwords.join(", "));
    }
    if !store.passkeys.is_empty() {
        i18n::export_google_csv_passkeys_omitted(&store.passkey_names_as_list().join(", "));
    }
    if let Some(out_path) = args.out.as_ref() {
        atomic_write::write(out_path, csv.as_bytes())?;
        i18n::export_written_to_file(out_path);
    } else {
        print!("{}", *csv);
    }

    Ok(())
}
