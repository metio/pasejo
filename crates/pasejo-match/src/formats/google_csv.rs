// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! The password CSV of Google Password Manager.
//!
//! [`read`] finds columns by their header the way Chromium's importer finds
//! them in `csv_password_sequence.cc` (in Chromium's
//! `components/password_manager/core/browser/import/`): names are compared
//! after trimming and lowercasing, the URL, username and password columns
//! are required and may each appear once, and of several note columns the
//! one with the most preferred name wins. Chromium ignores the `name` column
//! its exporter writes; we read it as the entry name.
//!
//! [`write`] produces what Chromium's exporter writes in
//! `password_csv_writer.cc` and `csv_writer.cc` (in Chromium's
//! `components/password_manager/core/browser/export/`): the header
//! `name,url,username,password,note`, and a field enclosed in double quotes,
//! with inner quotes doubled, exactly when it holds a comma, a quote or a
//! line break. Lines end in `\n`, as Chromium writes them everywhere but on
//! Windows.

use zeroize::Zeroizing;

pub use super::csv_file::Error;
use super::csv_file::{self, Header};
use crate::entry::Entry;

const URL_COLUMNS: &[&str] = &["url", "website", "origin", "hostname", "login_uri"];
const USERNAME_COLUMNS: &[&str] = &["username", "user", "login", "account", "login_username"];
const PASSWORD_COLUMNS: &[&str] = &["password", "login_password"];
/// In order of preference.
const NOTE_COLUMNS: &[&str] = &["note", "notes", "comment", "comments"];
const NAME_COLUMN: &str = "name";
const HEADER: &str = "name,url,username,password,note\n";

struct Columns {
    name: Option<usize>,
    url: usize,
    username: usize,
    password: usize,
    note: Option<usize>,
}

impl Columns {
    fn from_header(header: &Header) -> Result<Self, Error> {
        let first_named = |name: &str| header.names().iter().position(|column| column == name);
        Ok(Self {
            url: header.required(URL_COLUMNS, "url")?,
            username: header.required(USERNAME_COLUMNS, "username")?,
            password: header.required(PASSWORD_COLUMNS, "password")?,
            note: NOTE_COLUMNS.iter().find_map(|name| first_named(name)),
            name: first_named(NAME_COLUMN),
        })
    }
}

/// Reads one entry per row.
///
/// An entry's position is the line on which its row starts, the header
/// being line 1. Rows shorter than the header read as empty in the missing
/// columns.
///
/// # Errors
///
/// [`Error`] when the file is not UTF-8 CSV or its header lacks a required
/// column or repeats one.
pub fn read(csv: &[u8]) -> Result<Vec<Entry>, Error> {
    csv_file::read(csv, Columns::from_header, |columns, line, record| {
        let url = csv_file::field(record, Some(columns.url));
        Some(Entry {
            passkey: None,
            position: line,
            name: csv_file::field(record, columns.name),
            password: csv_file::field(record, Some(columns.password)),
            username: csv_file::field(record, Some(columns.username)),
            urls: if url.is_empty() { vec![] } else { vec![url] },
            notes: csv_file::field(record, columns.note),
            otp: None,
        })
    })
}

/// Writes the header and one row per entry, in the order of `entries`.
///
/// A row holds the entry's first URL. The format has no column for further URLs
/// or for one-time passwords. Returns the names of the entries written without
/// a URL, which Google Password Manager skips when it imports the file.
pub fn write(entries: &[Entry]) -> (Zeroizing<String>, Vec<String>) {
    let mut output = Zeroizing::new(String::from(HEADER));
    let mut without_url = vec![];
    for entry in entries {
        let url = entry.urls.first().map_or("", String::as_str);
        if url.is_empty() {
            without_url.push(entry.name.clone());
        }
        let fields = [
            entry.name.as_str(),
            url,
            entry.username.as_str(),
            entry.password.as_str(),
            entry.notes.as_str(),
        ];
        for (index, value) in fields.into_iter().enumerate() {
            if index > 0 {
                output.push(',');
            }
            push_field(&mut output, value);
        }
        output.push('\n');
    }
    (output, without_url)
}

fn push_field(output: &mut String, value: &str) {
    if value.contains([',', '"', '\r', '\n']) {
        output.push('"');
        for character in value.chars() {
            if character == '"' {
                output.push('"');
            }
            output.push(character);
        }
        output.push('"');
    } else {
        output.push_str(value);
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;
    use crate::entry::from_secrets;
    use crate::import::secrets;

    fn row(entry: &Entry) -> (u64, &str, &str, &str, &str, &str) {
        (
            entry.position,
            entry.name.as_str(),
            entry.urls.first().map_or("", String::as_str),
            entry.username.as_str(),
            entry.password.as_str(),
            entry.notes.as_str(),
        )
    }

    fn keys(keys: &[&str]) -> Vec<String> {
        keys.iter().map(|key| (*key).to_owned()).collect()
    }

    #[test]
    fn reads_the_file_google_password_manager_exports() {
        let entries = read(
            b"name,url,username,password,note\n\
              example.com,https://example.com/,alice,hunter2,\n\
              Some App,android://hash@com.example.app/,bob,\"p,w\"\"x\",\"two\nlines\"\n",
        )
        .unwrap();
        assert_eq!(
            entries.iter().map(row).collect::<Vec<_>>(),
            [
                (
                    2,
                    "example.com",
                    "https://example.com/",
                    "alice",
                    "hunter2",
                    ""
                ),
                (
                    3,
                    "Some App",
                    "android://hash@com.example.app/",
                    "bob",
                    "p,w\"x",
                    "two\nlines"
                ),
            ]
        );
    }

    #[test]
    fn finds_columns_by_header_names_in_any_order_case_and_padding() {
        let entries = read(
            b" Password ,LOGIN_URI,Account,Notes,Comment\npw,https://a.example/,u,first,second\n",
        )
        .unwrap();
        assert_eq!(
            entries.iter().map(row).collect::<Vec<_>>(),
            [(2, "", "https://a.example/", "u", "pw", "first")]
        );
    }

    #[test]
    fn prefers_the_note_column_with_the_most_preferred_name() {
        let entries =
            read(b"comments,url,username,password,note\nlast,https://a.example/,u,pw,first\n")
                .unwrap();
        assert_eq!(entries[0].notes, "first");
    }

    #[test]
    fn requires_the_url_username_and_password_columns_once() {
        assert_eq!(
            read(b"name,username,password\n").err(),
            Some(Error::MissingColumn("url"))
        );
        assert_eq!(
            read(b"url,password\n").err(),
            Some(Error::MissingColumn("username"))
        );
        assert_eq!(
            read(b"url,username\n").err(),
            Some(Error::MissingColumn("password"))
        );
        assert_eq!(
            read(b"url,username,password,login_password\n").err(),
            Some(Error::DuplicateColumn("password"))
        );
    }

    #[test]
    fn refuses_a_file_that_is_not_utf8() {
        assert!(matches!(
            read(b"name,url,username,password\na,,u,\xff\n"),
            Err(Error::Unreadable(_))
        ));
    }

    #[test]
    fn reads_rows_shorter_than_the_header() {
        let entries = read(b"name,url,username,password,note\na,,u,pw\n").unwrap();
        assert_eq!(
            entries.iter().map(row).collect::<Vec<_>>(),
            [(2, "a", "", "u", "pw", "")]
        );
    }

    #[test]
    fn skips_a_byte_order_mark_and_reads_crlf_line_endings() {
        let entries = read(
            "\u{feff}name,url,username,password\r\na,,u,pw\r\n\r\nb,,\"x\r\ny\",pw\r\nc,,u,pw\r\n"
                .as_bytes(),
        )
        .unwrap();
        assert_eq!(
            entries.iter().map(row).collect::<Vec<_>>(),
            [
                (2, "a", "", "u", "pw", ""),
                (4, "b", "", "x\r\ny", "pw", ""),
                (6, "c", "", "u", "pw", ""),
            ]
        );
    }

    #[test]
    fn a_file_with_only_a_header_has_no_entries() {
        assert!(
            read(b"name,url,username,password,note\n")
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn writes_the_header_and_quotes_fields_holding_commas_quotes_or_line_breaks() {
        let entries = [
            Entry {
                passkey: None,
                position: 0,
                name: String::from("a,b"),
                password: String::from("p\"w"),
                username: String::new(),
                urls: vec![String::from("x"), String::from("y")],
                notes: String::from("first\nsecond"),
                otp: None,
            },
            Entry {
                passkey: None,
                position: 0,
                name: String::from("c"),
                password: String::from("pw"),
                username: String::from("u"),
                urls: vec![],
                notes: String::new(),
                otp: None,
            },
        ];
        let (csv, without_url) = write(&entries);
        assert_eq!(
            csv.as_str(),
            "name,url,username,password,note\n\"a,b\",x,,\"p\"\"w\",\"first\nsecond\"\nc,,u,pw,\n"
        );
        assert_eq!(without_url, ["c"]);
    }

    #[test]
    fn importing_the_export_reproduces_the_secrets() {
        let original: BTreeMap<String, String> = [
            (
                "example.com",
                "hunter2\nlogin: alice\nuri: https://example.com/",
            ),
            (
                "example.com/bob",
                "p,\"w\nlogin: bob\nuri: https://example.com/\nfirst\nsecond",
            ),
            (
                "app",
                "  spaced  \nlogin: x\nuri: android://hash@com.example.app/\nemail: a@b.c\nfree",
            ),
            ("bare", "only-a-password"),
        ]
        .into_iter()
        .map(|(name, body)| (name.to_owned(), body.to_owned()))
        .collect();
        let (entries, without_password) = from_secrets(
            original
                .iter()
                .map(|(name, body)| (name.as_str(), body.as_str())),
            &keys(&["login", "email", "username"]),
            &keys(&["uri", "url", "link", "site"]),
        );
        assert!(without_password.is_empty());
        let (csv, _) = write(&entries);
        let imported: BTreeMap<String, String> =
            secrets(&read(csv.as_bytes()).unwrap(), "login", "uri")
                .unwrap()
                .into_iter()
                .map(|secret| (secret.name, secret.body.as_deref().unwrap().to_string()))
                .collect();
        assert_eq!(imported, original);
    }
}
