// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

use std::io::Read;
use std::path::Path;
use std::{fs, io};

use anyhow::Context;
use pasejo_match::formats::google_csv;
use pasejo_match::import::{self, Existing};
use zeroize::Zeroizing;

use crate::cli::i18n;
use crate::commands::store_op::{StoreMutation, with_store_fetching};
use crate::models::cli::{GoogleCsvImportArgs, ImportCommands};
use crate::models::configuration::Configuration;
use crate::remote::funnel::Fetch;

pub fn dispatch(
    command: &ImportCommands,
    configuration: &Configuration,
    offline: bool,
) -> anyhow::Result<()> {
    match command {
        ImportCommands::GoogleCsv(args) => import_google_csv(configuration, args, offline),
    }
}

fn read_input(path: &Path) -> anyhow::Result<Zeroizing<Vec<u8>>> {
    let mut bytes = Zeroizing::new(vec![]);
    if path == Path::new("-") {
        io::stdin()
            .read_to_end(&mut bytes)
            .with_context(|| i18n::error_cannot_read_file("-"))?;
    } else {
        *bytes = fs::read(path)
            .with_context(|| i18n::error_cannot_read_file(&path.display().to_string()))?;
    }
    Ok(bytes)
}

fn lines(lines: &[u64]) -> String {
    lines
        .iter()
        .map(u64::to_string)
        .collect::<Vec<_>>()
        .join(", ")
}

fn localize_read(error: google_csv::Error) -> anyhow::Error {
    match error {
        google_csv::Error::Unreadable(message) => {
            anyhow::Error::msg(message).context(i18n::error_import_csv_unreadable())
        }
        google_csv::Error::MissingColumn(column) => {
            anyhow::anyhow!(i18n::error_import_csv_missing_column(column))
        }
        google_csv::Error::DuplicateColumn(column) => {
            anyhow::anyhow!(i18n::error_import_csv_duplicate_column(column))
        }
    }
}

fn localize_import(error: import::Error) -> anyhow::Error {
    anyhow::anyhow!(match error {
        import::Error::MissingPassword(rows) => {
            i18n::error_import_csv_missing_password(&lines(&rows))
        }
        import::Error::LineBreak(rows) => i18n::error_import_csv_line_break(&lines(&rows)),
        import::Error::MissingName(rows) => i18n::error_import_csv_missing_name(&lines(&rows)),
        import::Error::Exists(names) => i18n::error_import_secrets_exist(&names.join(", ")),
    })
}

fn import_google_csv(
    configuration: &Configuration,
    args: &GoogleCsvImportArgs,
    offline: bool,
) -> anyhow::Result<()> {
    // Every row is parsed and checked before the store is opened, so a
    // faulty file changes nothing and runs no hooks.
    let input = read_input(&args.file)?;
    let entries = google_csv::read(&input).map_err(localize_read)?;
    drop(input);
    let secrets =
        import::secrets(&entries, &args.username_key, &args.uri_key).map_err(localize_import)?;
    drop(entries);

    let existing = if args.force {
        Existing::Overwrite
    } else if args.skip_existing {
        Existing::Skip
    } else {
        Existing::Refuse
    };

    with_store_fetching(
        configuration,
        args.store_selection.store.as_ref(),
        offline,
        &Fetch::Names,
        |_, store| {
            let plan = import::plan(secrets, |name| store.secrets.contains_key(name), existing)
                .map_err(localize_import)?;
            if !plan.skipped.is_empty() {
                i18n::import_skipped_existing(&plan.skipped.join(", "));
            }
            for secret in &plan.write {
                let displaced = store
                    .secrets
                    .insert(secret.name.clone(), secret.body.to_string());
                drop(displaced.map(Zeroizing::new));
            }
            i18n::import_finished(&plan.write.len().to_string());
            let mutation = if plan.write.is_empty() {
                StoreMutation::Unchanged
            } else {
                StoreMutation::Modified
            };
            Ok(((), mutation))
        },
    )
}
