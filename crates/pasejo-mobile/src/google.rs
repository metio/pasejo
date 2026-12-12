// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! Google Password Manager's CSV for store files: what importing an export
//! adds to a store, the secrets it adds, and a store written in that
//! format.
//!
//! The phone imports what it can and names the rest, so an entry the store
//! format cannot hold leaves only itself out. Google writes app sign-ins
//! with the URL `android://<certificate hash>@<package>/`; the import turns
//! them into the `androidapp://<package>` URL and `android-cert` field that
//! autofill reads, so they fill the app they belong to.

use std::collections::BTreeSet;

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use pasejo_match::entry::{Entry, from_secrets};
use pasejo_match::formats::google_csv;
use pasejo_match::import::{self, ImportedSecret};
use pasejo_protocol::store::StoreSettings;
use pasejo_store::PasswordStore;
use zeroize::Zeroizing;

use crate::error::{ImportRefusal, MobileError};
use crate::fill::ANDROID_CERT_FIELD;

/// The fields an imported secret writes, as the app's autofill save does.
const USERNAME_KEY: &str = "username";
const URL_KEY: &str = "url";
const GOOGLE_APP_SCHEME: &str = "android://";
const APP_SCHEME: &str = "androidapp://";

/// Why an entry of the file stays out of the store.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum LeftOutReason {
    /// The password is empty or blank.
    MissingPassword,
    /// The name, password, username or URL spans lines.
    LineBreak,
    /// Neither a name nor a URL with a host.
    MissingName,
}

/// An entry the import leaves out: the line its row starts on, its name
/// as the file gives it, and why.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct LeftOutEntry {
    pub line: u64,
    pub name: String,
    pub reason: LeftOutReason,
}

/// An entry that shares its name with others and is stored under another.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct RenamedEntry {
    pub line: u64,
    pub from: String,
    pub to: String,
}

/// What importing a file into one store would do.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct CsvImportPreview {
    /// The secrets the file yields, in its order.
    pub names: Vec<String>,
    /// Those of `names` the store holds already.
    pub existing: Vec<String>,
    pub renamed: Vec<RenamedEntry>,
    pub left_out: Vec<LeftOutEntry>,
    /// How many of `names` are app sign-ins, stored with the app's package
    /// and signing certificate.
    pub apps: u32,
}

/// What an import wrote into the store's edits.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct CsvImportOutcome {
    pub written: Vec<String>,
    /// Secrets the store held already and keeps as they are.
    pub kept: Vec<String>,
    pub left_out: Vec<LeftOutEntry>,
}

/// A store as Google Password Manager's CSV, with what it leaves out.
#[derive(Clone, PartialEq, Eq, uniffi::Record)]
pub struct CsvExport {
    /// The file in UTF-8, holding every password of the store; the app
    /// fills it with zeros once it wrote it.
    pub csv: Vec<u8>,
    /// Secrets without a password, which have no row.
    pub without_password: Vec<String>,
    /// Rows without a URL, which Google Password Manager skips.
    pub without_url: Vec<String>,
    /// One-time passwords, which the format has no column for.
    pub one_time_passwords: Vec<String>,
}

impl std::fmt::Debug for CsvExport {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("CsvExport")
            .field("without_password", &self.without_password)
            .field("without_url", &self.without_url)
            .field("one_time_passwords", &self.one_time_passwords)
            .finish_non_exhaustive()
    }
}

/// The secrets of a file, and what the file holds that they do not.
pub struct Prepared {
    pub secrets: Vec<ImportedSecret>,
    pub renamed: Vec<RenamedEntry>,
    pub left_out: Vec<LeftOutEntry>,
    pub apps: u32,
}

fn refusal(error: google_csv::Error) -> MobileError {
    let refusal = match error {
        google_csv::Error::Unreadable(reason) => ImportRefusal::NotCsv { reason },
        google_csv::Error::MissingColumn(column) => ImportRefusal::MissingColumn {
            column: column.to_owned(),
        },
        google_csv::Error::DuplicateColumn(column) => ImportRefusal::DuplicateColumn {
            column: column.to_owned(),
        },
    };
    MobileError::Import { refusal }
}

/// The certificate hash of Google's app URL as the colon-separated hex of
/// the `android-cert` field. Chromium writes it in base64; both alphabets
/// are read, with or without padding.
fn fingerprint(hash: &str) -> Option<String> {
    let bytes = [STANDARD, URL_SAFE, STANDARD_NO_PAD, URL_SAFE_NO_PAD]
        .iter()
        .find_map(|engine| engine.decode(hash).ok())?;
    (bytes.len() == 32).then(|| {
        bytes
            .iter()
            .map(|byte| format!("{byte:02X}"))
            .collect::<Vec<_>>()
            .join(":")
    })
}

/// Rewrites Google's app URL of `entry` into the app URL and certificate
/// field autofill reads. Returns whether the entry is an app sign-in. A
/// hash that does not decode to a SHA-256 digest leaves the URL as it is.
fn app_entry(entry: &mut Entry) -> bool {
    let Some(url) = entry.urls.first() else {
        return false;
    };
    let Some((hash, package)) = url
        .trim()
        .strip_prefix(GOOGLE_APP_SCHEME)
        .and_then(|rest| rest.rsplit_once('@'))
    else {
        return false;
    };
    let package = package.trim_end_matches('/');
    if package.is_empty() || package.contains(['/', ':', '@', '?', '#']) {
        return false;
    }
    let Some(certificate) = fingerprint(hash) else {
        return false;
    };
    let app = format!("{APP_SCHEME}{package}");
    let field = format!("{ANDROID_CERT_FIELD}: {certificate}");
    let notes = if entry.notes.is_empty() {
        field
    } else {
        format!("{field}\n{}", entry.notes)
    };
    drop(Zeroizing::new(std::mem::replace(&mut entry.urls[0], app)));
    drop(Zeroizing::new(std::mem::replace(&mut entry.notes, notes)));
    true
}

fn host_of(url: &str) -> Option<String> {
    url::Url::parse(url.trim())
        .ok()?
        .host_str()
        .filter(|host| !host.is_empty())
        .map(str::to_owned)
}

/// The name the import gives `entry` before telling apart entries of the
/// same name, as [`import::secrets`] chooses it.
fn base_name(entry: &Entry) -> String {
    let name = entry.name.trim();
    if name.is_empty() {
        entry
            .urls
            .first()
            .and_then(|url| host_of(url))
            .unwrap_or_default()
    } else {
        name.to_owned()
    }
}

fn left_out(entry: &Entry, reason: LeftOutReason) -> LeftOutEntry {
    LeftOutEntry {
        line: entry.position,
        name: base_name(entry),
        reason,
    }
}

/// Reads `csv` and turns every entry the store format can hold into a
/// secret, leaving out the others.
///
/// # Errors
///
/// `Import` for a file that is not UTF-8 CSV or whose header lacks or
/// repeats a column Google writes.
pub fn prepare(csv: &[u8]) -> Result<Prepared, MobileError> {
    let mut entries = google_csv::read(csv).map_err(refusal)?;
    let mut apps = BTreeSet::new();
    for entry in &mut entries {
        if app_entry(entry) {
            apps.insert(entry.position);
        }
    }
    let mut dropped = vec![];
    // Each refusal names at least one entry, which leaves before the next
    // round, so the loop ends.
    let secrets = loop {
        let (positions, reason) = match import::secrets(&entries, USERNAME_KEY, URL_KEY) {
            Ok(secrets) => break secrets,
            Err(import::Error::MissingPassword(positions)) => {
                (positions, LeftOutReason::MissingPassword)
            }
            Err(import::Error::LineBreak(positions)) => (positions, LeftOutReason::LineBreak),
            Err(import::Error::MissingName(positions)) => (positions, LeftOutReason::MissingName),
            Err(import::Error::Exists(_)) => break vec![],
        };
        dropped.extend(
            entries
                .iter()
                .filter(|entry| positions.contains(&entry.position))
                .map(|entry| left_out(entry, reason)),
        );
        entries.retain(|entry| !positions.contains(&entry.position));
    };
    dropped.sort_by_key(|entry| entry.line);
    // `secrets` keeps the order of `entries`, one secret per entry.
    let renamed = entries
        .iter()
        .zip(&secrets)
        .filter_map(|(entry, secret)| {
            let from = base_name(entry);
            (from != secret.name).then(|| RenamedEntry {
                line: entry.position,
                from,
                to: secret.name.clone(),
            })
        })
        .collect();
    let apps = entries
        .iter()
        .filter(|entry| apps.contains(&entry.position))
        .count();
    Ok(Prepared {
        secrets,
        renamed,
        left_out: dropped,
        apps: u32::try_from(apps).unwrap_or(u32::MAX),
    })
}

/// What importing `prepared` into a store that holds the names `exists`
/// accepts would do.
pub fn preview(prepared: &Prepared, exists: impl Fn(&str) -> bool) -> CsvImportPreview {
    let names: Vec<String> = prepared
        .secrets
        .iter()
        .map(|secret| secret.name.clone())
        .collect();
    CsvImportPreview {
        existing: names.iter().filter(|name| exists(name)).cloned().collect(),
        names,
        renamed: prepared.renamed.clone(),
        left_out: prepared.left_out.clone(),
        apps: prepared.apps,
    }
}

/// Adds the secrets of `prepared` to `store`, replacing secrets of the same
/// name when `replace` is set and keeping them otherwise.
pub fn import_into(
    prepared: Prepared,
    store: &mut PasswordStore,
    replace: bool,
) -> CsvImportOutcome {
    let existing = if replace {
        import::Existing::Overwrite
    } else {
        import::Existing::Skip
    };
    let names = &store.secrets;
    // Only `Existing::Refuse` refuses, so the plan always comes back.
    let plan = import::plan(prepared.secrets, |name| names.contains_key(name), existing).unwrap_or(
        import::Plan {
            write: vec![],
            skipped: vec![],
        },
    );
    let mut written = vec![];
    // Google's CSV holds no passkeys, so every imported entry has a body.
    for secret in plan.write {
        if let Some(body) = &secret.body {
            written.push(secret.name.clone());
            store.secrets.insert(secret.name.clone(), body.to_string());
        }
    }
    CsvImportOutcome {
        written,
        kept: plan.skipped,
        left_out: prepared.left_out,
    }
}

/// `store` as Google Password Manager's CSV. Usernames and URLs come from
/// the fields autofill reads; every other field and line goes into the
/// note.
pub fn export(store: &PasswordStore) -> CsvExport {
    let settings = StoreSettings::default();
    let (entries, without_password) = from_secrets(
        store
            .secrets
            .iter()
            .map(|(name, secret)| (name.as_str(), secret.as_str())),
        &settings.username_keys,
        &settings.uri_keys,
    );
    let (csv, without_url) = google_csv::write(&entries);
    CsvExport {
        csv: csv.as_bytes().to_vec(),
        without_password,
        without_url,
        one_time_passwords: store.otp.keys().cloned().collect(),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    /// The SHA-256 digest 0x00…0x1f in standard base64.
    const HASH: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";
    const CERT: &str = "00:01:02:03:04:05:06:07:08:09:0A:0B:0C:0D:0E:0F:\
                        10:11:12:13:14:15:16:17:18:19:1A:1B:1C:1D:1E:1F";

    fn names(prepared: &Prepared) -> Vec<&str> {
        prepared
            .secrets
            .iter()
            .map(|secret| secret.name.as_str())
            .collect()
    }

    fn body<'a>(prepared: &'a Prepared, name: &str) -> &'a str {
        prepared
            .secrets
            .iter()
            .find(|secret| secret.name == name)
            .unwrap()
            .body
            .as_deref()
            .unwrap()
            .as_str()
    }

    #[test]
    fn writes_logins_in_the_format_autofill_reads() {
        let prepared = prepare(
            b"name,url,username,password,note\n\
              bank.example,https://bank.example/login,me,pw,\"two\nlines\"\n",
        )
        .unwrap();
        assert_eq!(
            body(&prepared, "bank.example"),
            "pw\nusername: me\nurl: https://bank.example/login\ntwo\nlines"
        );
        assert_eq!(prepared.left_out, []);
        assert_eq!(prepared.apps, 0);
    }

    #[test]
    fn turns_app_sign_ins_into_app_urls_with_their_certificate() {
        let csv = format!(
            "name,url,username,password,note\n\
             Mail,android://{HASH}@com.example.mail/,me,pw,note\n"
        );
        let prepared = prepare(csv.as_bytes()).unwrap();
        assert_eq!(
            body(&prepared, "Mail"),
            format!(
                "pw\nusername: me\nurl: androidapp://com.example.mail\nandroid-cert: {CERT}\nnote"
            )
        );
        assert_eq!(prepared.apps, 1);
    }

    #[test]
    fn reads_the_url_safe_alphabet_without_padding() {
        let hash = URL_SAFE_NO_PAD.encode([0xfb_u8; 32]);
        let csv = format!("name,url,username,password\n,android://{hash}@com.example.app,me,pw\n");
        let prepared = prepare(csv.as_bytes()).unwrap();
        assert_eq!(names(&prepared), ["com.example.app"]);
        assert!(body(&prepared, "com.example.app").contains("android-cert: FB:FB:"));
    }

    #[test]
    fn keeps_an_app_url_whose_hash_is_no_sha256_digest() {
        let prepared =
            prepare(b"name,url,username,password\nApp,android://hash@com.example.app/,me,pw\n")
                .unwrap();
        assert_eq!(
            body(&prepared, "App"),
            "pw\nusername: me\nurl: android://hash@com.example.app/"
        );
        assert_eq!(prepared.apps, 0);
    }

    #[test]
    fn leaves_out_only_the_entries_the_store_cannot_hold() {
        let prepared = prepare(
            b"name,url,username,password\n\
              ok,https://ok.example,me,pw\n\
              empty,https://empty.example,me,\n\
              ,,me,pw\n\
              broken,https://broken.example,\"a\nb\",pw\n\
              also,https://also.example,me,pw\n",
        )
        .unwrap();
        assert_eq!(names(&prepared), ["ok", "also"]);
        assert_eq!(
            prepared.left_out,
            [
                LeftOutEntry {
                    line: 3,
                    name: String::from("empty"),
                    reason: LeftOutReason::MissingPassword
                },
                LeftOutEntry {
                    line: 4,
                    name: String::new(),
                    reason: LeftOutReason::MissingName
                },
                LeftOutEntry {
                    line: 5,
                    name: String::from("broken"),
                    reason: LeftOutReason::LineBreak
                },
            ]
        );
    }

    #[test]
    fn names_the_entries_it_tells_apart() {
        let prepared = prepare(
            b"name,url,username,password\n\
              site,https://site.example,alice,1\n\
              site,https://site.example,bob,2\n\
              ,https://other.example/x,,3\n",
        )
        .unwrap();
        assert_eq!(
            names(&prepared),
            ["site/alice", "site/bob", "other.example"]
        );
        assert_eq!(
            prepared.renamed,
            [
                RenamedEntry {
                    line: 2,
                    from: String::from("site"),
                    to: String::from("site/alice")
                },
                RenamedEntry {
                    line: 3,
                    from: String::from("site"),
                    to: String::from("site/bob")
                },
            ]
        );
    }

    #[test]
    fn refuses_files_without_the_columns_google_writes() {
        assert_eq!(
            prepare(b"name,url,password\nx,https://x,pw\n").err(),
            Some(MobileError::Import {
                refusal: ImportRefusal::MissingColumn {
                    column: String::from("username")
                }
            })
        );
        assert!(matches!(
            prepare(b"url,username,password\nx,\xff,pw\n").err(),
            Some(MobileError::Import {
                refusal: ImportRefusal::NotCsv { .. }
            })
        ));
    }

    #[test]
    fn preview_names_the_secrets_the_store_holds() {
        let prepared = prepare(
            b"name,url,username,password\na,https://a.example,,1\nb,https://b.example,,2\n",
        )
        .unwrap();
        let preview = preview(&prepared, |name| name == "b");
        assert_eq!(preview.names, ["a", "b"]);
        assert_eq!(preview.existing, ["b"]);
    }

    #[test]
    fn import_keeps_or_replaces_secrets_the_store_holds() {
        let csv =
            b"name,url,username,password\na,https://a.example,,new\nb,https://b.example,,new\n";
        let mut store = PasswordStore::default();
        store.secrets.insert(String::from("b"), String::from("old"));

        let kept = import_into(prepare(csv).unwrap(), &mut store, false);
        assert_eq!(kept.written, ["a"]);
        assert_eq!(kept.kept, ["b"]);
        assert_eq!(store.secrets["b"], "old");

        let replaced = import_into(prepare(csv).unwrap(), &mut store, true);
        assert_eq!(replaced.written, ["a", "b"]);
        assert_eq!(replaced.kept, Vec::<String>::new());
        assert_eq!(store.secrets["b"], "new\nurl: https://b.example");
    }

    #[test]
    fn exports_what_the_format_holds_and_names_the_rest() {
        let mut store = PasswordStore::default();
        store.secrets.insert(
            String::from("bank"),
            String::from("pw\nusername: me\nurl: https://bank.example\npin: 1234"),
        );
        store
            .secrets
            .insert(String::from("bare"), String::from("pw"));
        store.secrets.insert(String::from("empty"), String::new());
        store.otp.insert(
            String::from("bank"),
            pasejo_store::OneTimePassword::default(),
        );
        let export = export(&store);
        assert_eq!(
            export.csv,
            "name,url,username,password,note\nbank,https://bank.example,me,pw,pin: 1234\nbare,,,pw,\n".as_bytes()
        );
        assert_eq!(export.without_password, ["empty"]);
        assert_eq!(export.without_url, ["bare"]);
        assert_eq!(export.one_time_passwords, ["bank"]);
    }
}
