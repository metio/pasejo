// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

use std::io::Read;
use std::path::Path;
use std::{fs, io};

use anyhow::Context;
use pasejo_match::entry::Entry;
use pasejo_match::formats::{
    apple_csv, bitwarden_json, csv_file, firefox_csv, google_csv, keepassxc_csv,
};
use pasejo_match::import::{self, Existing, ImportedSecret};
use zeroize::Zeroizing;

use crate::cli::i18n;
use crate::commands::store_op::{StoreMutation, with_store_fetching};
use crate::models::cli::{FileImportArgs, ImportCommands, ImportOptions, StoreSelectionArgs};
use crate::models::configuration::Configuration;
use crate::models::password_store::OneTimePassword;
use crate::one_time_passwords::parser::parse_from_url;
use crate::remote::funnel::Fetch;

pub fn dispatch(
    command: &ImportCommands,
    configuration: &Configuration,
    offline: bool,
) -> anyhow::Result<()> {
    match command {
        ImportCommands::AppleCsv(args) => import_csv(configuration, args, offline, apple_csv::read),
        ImportCommands::Bitwarden(args) => import_bitwarden(configuration, args, offline),
        ImportCommands::FirefoxCsv(args) => {
            import_csv(configuration, args, offline, firefox_csv::read)
        }
        ImportCommands::GoogleCsv(args) => {
            import_csv(configuration, args, offline, google_csv::read)
        }
        ImportCommands::KeepassxcCsv(args) => {
            import_csv(configuration, args, offline, keepassxc_csv::read)
        }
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

/// Names an entry by its name, or by `#<position>` when it has none or
/// its name spans lines.
fn display_name(name: &str, position: u64) -> String {
    let name = name.trim();
    if name.is_empty() || name.contains(['\n', '\r']) {
        format!("#{position}")
    } else {
        name.to_owned()
    }
}

/// Names the entries at `positions`, for sources without lines.
fn entry_names(entries: &[Entry], positions: &[u64]) -> String {
    positions
        .iter()
        .map(|position| {
            entries
                .iter()
                .find(|entry| entry.position == *position)
                .map_or_else(
                    || format!("#{position}"),
                    |entry| display_name(&entry.name, *position),
                )
        })
        .collect::<Vec<_>>()
        .join(", ")
}

fn localize_csv_read(error: csv_file::Error) -> anyhow::Error {
    match error {
        csv_file::Error::Unreadable(message) => {
            anyhow::Error::msg(message).context(i18n::error_import_csv_unreadable())
        }
        csv_file::Error::MissingColumn(column) => {
            anyhow::anyhow!(i18n::error_import_csv_missing_column(column))
        }
        csv_file::Error::DuplicateColumn(column) => {
            anyhow::anyhow!(i18n::error_import_csv_duplicate_column(column))
        }
    }
}

fn localize_bitwarden_read(error: bitwarden_json::Error) -> anyhow::Error {
    match error {
        bitwarden_json::Error::Unreadable(message) => {
            anyhow::Error::msg(message).context(i18n::error_import_bitwarden_unreadable())
        }
        bitwarden_json::Error::Encrypted => {
            anyhow::anyhow!(i18n::error_import_bitwarden_encrypted())
        }
    }
}

/// Localizes an import error of a line-based source, naming the lines of
/// the offending entries.
fn localize_by_line(error: import::Error) -> anyhow::Error {
    anyhow::anyhow!(match error {
        import::Error::MissingPassword(rows) => {
            i18n::error_import_csv_missing_password(&lines(&rows))
        }
        import::Error::LineBreak(rows) => i18n::error_import_csv_line_break(&lines(&rows)),
        import::Error::MissingName(rows) => i18n::error_import_csv_missing_name(&lines(&rows)),
        import::Error::Exists(names) => i18n::error_import_secrets_exist(&names.join(", ")),
    })
}

/// Localizes an import error of a source without lines, naming the
/// offending entries.
fn localize_by_name(entries: &[Entry], error: import::Error) -> anyhow::Error {
    anyhow::anyhow!(match error {
        import::Error::MissingPassword(positions) => {
            i18n::error_import_missing_password(&entry_names(entries, &positions))
        }
        import::Error::LineBreak(positions) => {
            i18n::error_import_line_break(&entry_names(entries, &positions))
        }
        import::Error::MissingName(positions) => {
            i18n::error_import_missing_name(&entry_names(entries, &positions))
        }
        import::Error::Exists(names) => i18n::error_import_secrets_exist(&names.join(", ")),
    })
}

/// Imports a CSV file that `read` turns into entries.
fn import_csv(
    configuration: &Configuration,
    args: &FileImportArgs,
    offline: bool,
    read: fn(&[u8]) -> Result<Vec<Entry>, csv_file::Error>,
) -> anyhow::Result<()> {
    let input = read_input(&args.file)?;
    let entries = read(&input).map_err(localize_csv_read)?;
    drop(input);
    let secrets = import::secrets(&entries, &args.keys.username_key, &args.keys.uri_key)
        .map_err(localize_by_line)?;
    drop(entries);
    Prepared::new(secrets)?.write(configuration, &args.store_selection, &args.options, offline)
}

fn import_bitwarden(
    configuration: &Configuration,
    args: &FileImportArgs,
    offline: bool,
) -> anyhow::Result<()> {
    let input = read_input(&args.file)?;
    let export = bitwarden_json::read(&input).map_err(localize_bitwarden_read)?;
    drop(input);
    let secrets = import::secrets(&export.entries, &args.keys.username_key, &args.keys.uri_key)
        .map_err(|error| localize_by_name(&export.entries, error))?;
    let prepared = Prepared::new(secrets)?;
    let left_out = |reason| {
        export
            .left_out
            .iter()
            .filter(|item| item.reason == reason)
            .map(|item| display_name(&item.name, item.position))
            .collect::<Vec<_>>()
    };
    let not_logins = left_out(bitwarden_json::Reason::NotALogin);
    let no_password = left_out(bitwarden_json::Reason::NoPassword);
    drop(export);
    prepared.write(configuration, &args.store_selection, &args.options, offline)?;
    if !not_logins.is_empty() {
        i18n::import_bitwarden_not_logins(&not_logins.join(", "));
    }
    if !no_password.is_empty() {
        i18n::import_bitwarden_no_password(&no_password.join(", "));
    }
    Ok(())
}

/// Whether an `otpauth://` URL names an `encoder`, such as `encoder=steam`
/// for Steam Guard codes. The parser ignores the parameter, so
/// such a URL would yield a one-time password that generates the wrong codes.
fn has_encoder(url: &str) -> bool {
    url::Url::parse(url).is_ok_and(|url| {
        url.query_pairs()
            .any(|(key, _)| key.eq_ignore_ascii_case("encoder"))
    })
}

/// Secrets ready to be written, with the one-time passwords they carry
/// parsed.
struct Prepared {
    secrets: Vec<ImportedSecret>,
    one_time_passwords: Vec<(String, OneTimePassword)>,
}

impl Prepared {
    /// Parses the one-time password of every secret that carries one.
    ///
    /// # Errors
    ///
    /// When any of them is not a valid `otpauth://` URL, naming every such
    /// secret.
    fn new(secrets: Vec<ImportedSecret>) -> anyhow::Result<Self> {
        let mut one_time_passwords = vec![];
        let mut invalid = vec![];
        for secret in &secrets {
            if let Some(url) = &secret.otp {
                match parse_from_url(url) {
                    Ok(otp) if !has_encoder(url) => {
                        one_time_passwords.push((secret.name.clone(), otp));
                    }
                    _ => invalid.push(secret.name.clone()),
                }
            }
        }
        if !invalid.is_empty() {
            anyhow::bail!(i18n::error_import_invalid_otp(&invalid.join(", ")));
        }
        Ok(Self {
            secrets,
            one_time_passwords,
        })
    }

    /// Writes the secrets, and their one-time passwords under the same names,
    /// into the selected store.
    ///
    /// Callers check every entry before they call this, so a faulty source
    /// changes nothing and runs no hooks. A name counts as existing when the
    /// store holds a secret or a one-time password of that name.
    fn write(
        mut self,
        configuration: &Configuration,
        store_selection: &StoreSelectionArgs,
        options: &ImportOptions,
        offline: bool,
    ) -> anyhow::Result<()> {
        let existing = if options.force {
            Existing::Overwrite
        } else if options.skip_existing {
            Existing::Skip
        } else {
            Existing::Refuse
        };

        with_store_fetching(
            configuration,
            store_selection.store.as_ref(),
            offline,
            &Fetch::Names,
            |_, store| {
                let plan = import::plan(
                    self.secrets,
                    |name| store.secrets.contains_key(name) || store.otp.contains_key(name),
                    existing,
                )
                .map_err(localize_by_line)?;
                if !plan.skipped.is_empty() {
                    i18n::import_skipped_existing(&plan.skipped.join(", "));
                }
                for secret in &plan.write {
                    let displaced = store
                        .secrets
                        .insert(secret.name.clone(), secret.body.to_string());
                    drop(displaced.map(Zeroizing::new));
                }
                for (name, otp) in self.one_time_passwords.drain(..) {
                    if !plan.skipped.contains(&name) {
                        drop(store.otp.insert(name, otp));
                    }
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
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;
    use crate::cli::constants::{default_uri_keys, default_username_keys};
    use crate::exporters::bitwarden;
    use crate::models::password_store::{
        OneTimePasswordAlgorithm, OneTimePasswordType, PasswordStore,
    };

    #[test]
    fn importing_a_bitwarden_export_reproduces_the_secrets_and_totp_entries() {
        let mut store = PasswordStore::default();
        for (name, body) in [
            (
                "work/mail",
                "hunter2\nlogin: alice\nuri: https://mail.example.com/\nemail: a@b.c\npin: 1234\nfree text",
            ),
            ("bank", "  spaced  \nlogin: bob\nuri: https://bank.example/"),
            ("bare", "only-a-password"),
        ] {
            store.secrets.insert(name.to_owned(), body.to_owned());
        }
        let totp = OneTimePassword {
            secret: String::from("JBSWY3DPEHPK3PXP"),
            otp_type: OneTimePasswordType::Totp,
            algorithm: OneTimePasswordAlgorithm::Sha256,
            digits: 8,
            period: 60,
            counter: 0,
            skew: 1,
        };
        store.otp.insert(String::from("work/mail"), totp.clone());

        for organization in [None, Some(String::from("org"))] {
            let json = bitwarden::json(
                &store,
                organization.as_ref(),
                None,
                None,
                &default_username_keys(),
                &default_uri_keys(),
                false,
            )
            .unwrap();
            let export = bitwarden_json::read(json.as_bytes()).unwrap();
            assert!(export.left_out.is_empty());
            let prepared =
                Prepared::new(import::secrets(&export.entries, "login", "uri").unwrap()).unwrap();
            let imported: BTreeMap<String, String> = prepared
                .secrets
                .iter()
                .map(|secret| (secret.name.clone(), secret.body.to_string()))
                .collect();
            assert_eq!(imported, store.secrets);
            assert_eq!(
                prepared.one_time_passwords,
                [(String::from("work/mail"), totp.clone())]
            );
        }
    }

    #[test]
    fn refuses_secrets_whose_one_time_password_is_not_an_otpauth_url() {
        crate::cli::i18n::init_for_tests();
        let secret = |name: &str, otp: &str| ImportedSecret {
            name: name.to_owned(),
            body: Zeroizing::new(String::from("pw")),
            otp: Some(Zeroizing::new(otp.to_owned())),
        };
        let error = Prepared::new(vec![
            secret("a", "otpauth://totp/a?secret=JBSWY3DPEHPK3PXP"),
            secret("b", "steam://JBSWY3DPEHPK3PXP"),
            secret("c", "otpauth://totp/c?secret=!"),
            secret(
                "d",
                "otpauth://totp/d?secret=JBSWY3DPEHPK3PXP&period=30&digits=5&issuer=d&encoder=steam",
            ),
        ])
        .err()
        .unwrap();
        assert!(error.to_string().contains("b, c, d"), "{error}");
    }
}
