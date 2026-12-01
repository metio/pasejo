// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

use std::ffi::OsStr;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::{env, fs, io};

use anyhow::Context;
use pasejo_match::entry::Entry;
use pasejo_match::formats::{
    apple_csv, bitwarden_json, csv_file, firefox_csv, google_csv, keepassxc_csv,
};
use pasejo_match::import::{self, Existing, ImportedSecret};
use zeroize::Zeroizing;

use crate::cli::i18n;
use crate::commands::passkeys;
use crate::commands::store_op::{OpenStore, open_store_fetching, persist, push};
use crate::importers::{age_store, gpg_store, store_dir};
use crate::models::cli::{
    FileImportArgs, GopassImportArgs, ImportCommands, ImportOptions, PassImportArgs,
    PassageImportArgs, StoreSelectionArgs,
};
use crate::models::configuration::Configuration;
use crate::models::password_store::{OneTimePassword, PasswordStore, Recipient};
use crate::one_time_passwords::parser::parse_from_url;
use crate::recipients::public_key;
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
        ImportCommands::Gopass(args) => import_gopass(configuration, args, offline),
        ImportCommands::KeepassxcCsv(args) => {
            import_csv(configuration, args, offline, keepassxc_csv::read)
        }
        ImportCommands::Pass(args) => import_pass(configuration, args, offline),
        ImportCommands::Passage(args) => import_passage(configuration, args, offline),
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
    let unreadable_passkeys = export.unreadable_passkeys.clone();
    drop(export);
    prepared.write(configuration, &args.store_selection, &args.options, offline)?;
    if !not_logins.is_empty() {
        i18n::import_bitwarden_not_logins(&not_logins.join(", "));
    }
    if !no_password.is_empty() {
        i18n::import_bitwarden_no_password(&no_password.join(", "));
    }
    if !unreadable_passkeys.is_empty() {
        i18n::import_bitwarden_unreadable_passkeys(&unreadable_passkeys.join(", "));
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
    recipients: Option<CarriedRecipients>,
}

/// Recipients of the source to add to the store, and the file they come
/// from.
struct CarriedRecipients {
    source: String,
    public_keys: Vec<(String, String)>,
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
            recipients: None,
        })
    }

    /// Writes the secrets, and their one-time passwords and passkeys under
    /// the same names, into the selected store, and adds the carried
    /// recipients the store does not have yet. A store on a pasejo server
    /// manages access through its organization, so recipients are not added
    /// there.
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

        let mut open = open_store_fetching(
            configuration,
            store_selection.store.as_ref(),
            offline,
            &Fetch::Names,
            None,
        )?;
        let added = match self.recipients.take() {
            Some(carried) if open.registration.remote.is_some() => {
                i18n::import_store_recipients_not_carried(&carried.source);
                vec![]
            }
            Some(carried) => add_recipients(&mut open.store, carried.public_keys),
            None => vec![],
        };
        let store = &open.store;
        let plan = import::plan(
            self.secrets,
            |name| {
                store.secrets.contains_key(name)
                    || store.otp.contains_key(name)
                    || store.passkeys.contains_key(name)
            },
            existing,
        )
        .map_err(localize_by_line)?;
        // The readers counted here include the recipients this import adds.
        let passkey_names: Vec<String> = plan
            .write
            .iter()
            .filter(|secret| secret.passkey.is_some())
            .map(|secret| secret.name.clone())
            .collect();
        if !passkey_names.is_empty() {
            if !passkeys::accepts(&open) {
                anyhow::bail!(i18n::error_passkeys_refused(&passkey_names.join(", ")));
            }
            if passkeys::readers(&open) > 1 {
                i18n::passkey_shared_warning(&passkey_names.join(", "));
            }
        }
        let store = &mut open.store;
        if !plan.skipped.is_empty() {
            i18n::import_skipped_existing(&plan.skipped.join(", "));
        }
        for secret in &plan.write {
            if let Some(body) = &secret.body {
                let displaced = store.secrets.insert(secret.name.clone(), body.to_string());
                drop(displaced.map(Zeroizing::new));
            }
            if let Some(passkey) = &secret.passkey {
                store.passkeys.insert(secret.name.clone(), passkey.clone());
            }
        }
        for (name, otp) in self.one_time_passwords.drain(..) {
            if !plan.skipped.contains(&name) {
                drop(store.otp.insert(name, otp));
            }
        }
        let modified = !plan.write.is_empty() || !added.is_empty();
        if modified {
            persist(open.registration, &mut open.remote, &open.store)?;
        }
        let OpenStore { lock, hooks, .. } = open;
        drop(lock);
        for public_key in &added {
            i18n::recipient_added(public_key);
        }
        i18n::import_finished(&plan.write.len().to_string());
        if modified {
            push(hooks.as_ref())?;
        }
        Ok(())
    }
}

/// Adds the recipients among `public_keys` the store does not have yet,
/// returning their public keys.
fn add_recipients(store: &mut PasswordStore, public_keys: Vec<(String, String)>) -> Vec<String> {
    let mut added = vec![];
    for (public_key, name) in public_keys {
        let known = store
            .recipients
            .iter()
            .any(|recipient| public_key::normalize(&recipient.public_key) == public_key);
        if !known && !added.contains(&public_key) {
            store.recipients.push(Recipient {
                name,
                public_key: public_key.clone(),
            });
            added.push(public_key);
        }
    }
    added
}

/// The value of the environment variable `name`, when it is set and not
/// empty.
fn env_path(name: &str) -> Option<PathBuf> {
    env::var_os(name)
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
}

/// The home directory, or an empty path, which leaves the paths below it
/// relative, when it cannot be found.
fn home() -> PathBuf {
    directories::BaseDirs::new().map_or_else(PathBuf::new, |dirs| dirs.home_dir().to_path_buf())
}

/// The XDG base directory in `variable`, else `fallback` below the home
/// directory, as gopass resolves them outside Windows.
fn xdg_dir(variable: &str, fallback: &str) -> PathBuf {
    env_path(variable).unwrap_or_else(|| home().join(fallback))
}

/// The directory of a passage store: `PASSAGE_DIR`, else `~/.passage/store`.
fn passage_directory() -> PathBuf {
    env_path("PASSAGE_DIR").unwrap_or_else(|| home().join(".passage").join("store"))
}

/// The identities of a passage store: `PASSAGE_IDENTITIES_FILE`, else
/// `~/.passage/identities`.
fn passage_identities() -> PathBuf {
    env_path("PASSAGE_IDENTITIES_FILE")
        .unwrap_or_else(|| home().join(".passage").join("identities"))
}

/// The directory of gopass's root store, as gopass's `PwStoreDir` resolves
/// it: `PASSWORD_STORE_DIR`, else `~/.password-store` when it exists, else
/// `stores/root` in gopass's data directory.
fn gopass_directory() -> PathBuf {
    env_path("PASSWORD_STORE_DIR").unwrap_or_else(|| {
        let legacy = home().join(".password-store");
        if legacy.is_dir() {
            legacy
        } else {
            xdg_dir("XDG_DATA_HOME", ".local/share")
                .join("gopass")
                .join("stores")
                .join("root")
        }
    })
}

/// The age keyring of gopass, an identity file encrypted with a passphrase.
fn gopass_identities() -> PathBuf {
    xdg_dir("XDG_CONFIG_HOME", ".config")
        .join("gopass")
        .join("age")
        .join("identities")
}

/// Imports the `.age` files below `directory`, decrypted with
/// `identity_files`, and, unless `no_recipients` is set, the recipients of
/// the directory's own `.age-recipients` file.
fn import_age_store(
    configuration: &Configuration,
    store_selection: &StoreSelectionArgs,
    options: &ImportOptions,
    offline: bool,
    directory: &Path,
    identity_files: Vec<PathBuf>,
    no_recipients: bool,
) -> anyhow::Result<()> {
    let recipients_file = directory.join(age_store::RECIPIENTS_FILE);
    let recipients = if no_recipients || !recipients_file.is_file() {
        None
    } else {
        let source = recipients_file.display().to_string();
        let body = Zeroizing::new(
            fs::read_to_string(&recipients_file)
                .with_context(|| i18n::error_cannot_read_file(&source))?,
        );
        let public_keys = public_key::parse_recipient_file_body(&body)
            .with_context(|| i18n::error_cannot_read_file(&source))?;
        Some(CarriedRecipients {
            source,
            public_keys,
        })
    };
    let decrypted = age_store::decrypt(directory, identity_files)?;
    let entries = store_dir::entries(&decrypted.plaintexts);
    drop(decrypted.plaintexts);
    let secrets = import::secrets(&entries, "login", "uri")
        .map_err(|error| localize_by_name(&entries, error))?;
    drop(entries);
    let mut prepared = Prepared::new(secrets)?;
    prepared.recipients = recipients;
    prepared.write(configuration, store_selection, options, offline)?;
    if !no_recipients && !decrypted.nested_recipients.is_empty() {
        i18n::import_store_nested_recipients(&decrypted.nested_recipients.join(", "));
    }
    Ok(())
}

fn import_passage(
    configuration: &Configuration,
    args: &PassageImportArgs,
    offline: bool,
) -> anyhow::Result<()> {
    let identities = if args.identity.is_empty() {
        vec![passage_identities()]
    } else {
        args.identity.clone()
    };
    import_age_store(
        configuration,
        &args.store_selection,
        &args.options,
        offline,
        &args.directory.clone().unwrap_or_else(passage_directory),
        identities,
        args.no_recipients,
    )
}

/// Imports the `.gpg` files below `directory`, decrypted by running `gpg`.
fn import_gpg_store(
    configuration: &Configuration,
    store_selection: &StoreSelectionArgs,
    options: &ImportOptions,
    offline: bool,
    directory: &Path,
    gpg: &OsStr,
) -> anyhow::Result<()> {
    let plaintexts = gpg_store::decrypt(directory, gpg)?;
    let entries = store_dir::entries(&plaintexts);
    drop(plaintexts);
    let secrets = import::secrets(&entries, "login", "uri")
        .map_err(|error| localize_by_name(&entries, error))?;
    drop(entries);
    Prepared::new(secrets)?.write(configuration, store_selection, options, offline)
}

/// The directory of a pass store: `PASSWORD_STORE_DIR`, else
/// `~/.password-store`.
fn pass_directory() -> PathBuf {
    env_path("PASSWORD_STORE_DIR").unwrap_or_else(|| home().join(".password-store"))
}

fn import_pass(
    configuration: &Configuration,
    args: &PassImportArgs,
    offline: bool,
) -> anyhow::Result<()> {
    import_gpg_store(
        configuration,
        &args.store_selection,
        &args.options,
        offline,
        &args.directory.clone().unwrap_or_else(pass_directory),
        &args.gpg,
    )
}

/// Imports a gopass store through the backend its files were written with:
/// age when the directory holds `.age` files, gpg otherwise.
fn import_gopass(
    configuration: &Configuration,
    args: &GopassImportArgs,
    offline: bool,
) -> anyhow::Result<()> {
    let directory = args.directory.clone().unwrap_or_else(gopass_directory);
    if store_dir::list(&directory, "age", None)?.files.is_empty() {
        return import_gpg_store(
            configuration,
            &args.store_selection,
            &args.options,
            offline,
            &directory,
            &args.gpg,
        );
    }
    let identities = if args.identity.is_empty() {
        vec![gopass_identities()]
    } else {
        args.identity.clone()
    };
    import_age_store(
        configuration,
        &args.store_selection,
        &args.options,
        offline,
        &directory,
        identities,
        args.no_recipients,
    )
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
                .map(|secret| {
                    (
                        secret.name.clone(),
                        secret.body.as_deref().unwrap().to_string(),
                    )
                })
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
            body: Some(Zeroizing::new(String::from("pw"))),
            otp: Some(Zeroizing::new(otp.to_owned())),
            passkey: None,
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
