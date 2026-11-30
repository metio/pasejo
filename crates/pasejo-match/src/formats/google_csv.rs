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

use crate::entry::Entry;

const URL_COLUMNS: &[&str] = &["url", "website", "origin", "hostname", "login_uri"];
const USERNAME_COLUMNS: &[&str] = &["username", "user", "login", "account", "login_username"];
const PASSWORD_COLUMNS: &[&str] = &["password", "login_password"];
/// In order of preference.
const NOTE_COLUMNS: &[&str] = &["note", "notes", "comment", "comments"];
const NAME_COLUMN: &str = "name";
const HEADER: &str = "name,url,username,password,note\n";

/// Why a file cannot be read.
#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    /// The file is not CSV, or not UTF-8; carries the parser's message.
    Unreadable(String),
    /// A required column is missing from the header.
    MissingColumn(&'static str),
    /// A required column appears more than once in the header.
    DuplicateColumn(&'static str),
}

#[derive(Default)]
struct Columns {
    name: Option<usize>,
    url: Option<usize>,
    username: Option<usize>,
    password: Option<usize>,
    note: Option<(usize, usize)>,
}

impl Columns {
    fn from_header(header: &csv::StringRecord) -> Result<Self, Error> {
        let mut columns = Self::default();
        for (index, raw) in header.iter().enumerate() {
            let name = raw.trim().to_ascii_lowercase();
            let slot = if URL_COLUMNS.contains(&name.as_str()) {
                Some((&mut columns.url, "url"))
            } else if USERNAME_COLUMNS.contains(&name.as_str()) {
                Some((&mut columns.username, "username"))
            } else if PASSWORD_COLUMNS.contains(&name.as_str()) {
                Some((&mut columns.password, "password"))
            } else {
                None
            };
            if let Some((slot, label)) = slot {
                if slot.replace(index).is_some() {
                    return Err(Error::DuplicateColumn(label));
                }
            } else if let Some(priority) = NOTE_COLUMNS.iter().position(|note| *note == name) {
                if columns.note.is_none_or(|(_, current)| priority < current) {
                    columns.note = Some((index, priority));
                }
            } else if name == NAME_COLUMN && columns.name.is_none() {
                columns.name = Some(index);
            }
        }
        if columns.url.is_none() {
            return Err(Error::MissingColumn("url"));
        }
        if columns.username.is_none() {
            return Err(Error::MissingColumn("username"));
        }
        if columns.password.is_none() {
            return Err(Error::MissingColumn("password"));
        }
        Ok(columns)
    }
}

fn field(record: &csv::StringRecord, index: Option<usize>) -> String {
    index
        .and_then(|index| record.get(index))
        .unwrap_or_default()
        .to_owned()
}

/// The line on which a record starts. On CRLF line endings the csv crate
/// places a record's start before the `\n` that ends the previous line,
/// and its line count stays one behind; lines are therefore counted from the
/// byte offset, past any line terminators at it.
fn line_at(csv: &[u8], position: Option<&csv::Position>) -> u64 {
    let mut offset = position.map_or(0, |position| {
        usize::try_from(position.byte()).unwrap_or(usize::MAX)
    });
    while matches!(csv.get(offset), Some(b'\r' | b'\n')) {
        offset += 1;
    }
    let before = csv.get(..offset).unwrap_or(csv);
    before.split(|byte| *byte == b'\n').count() as u64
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
    let mut reader = csv::ReaderBuilder::new()
        .has_headers(true)
        .flexible(true)
        .from_reader(csv);
    let header = reader
        .headers()
        .map_err(|error| Error::Unreadable(error.to_string()))?
        .clone();
    let columns = Columns::from_header(&header)?;

    let mut entries = vec![];
    // One reused record, so the parser keeps a single buffer of row data.
    // Neither it nor the reader's own buffer can be scrubbed: the csv crate
    // gives no access to them, so their last contents stay in freed memory.
    let mut record = csv::StringRecord::new();
    loop {
        match reader.read_record(&mut record) {
            Ok(true) => {}
            Ok(false) => break,
            Err(error) => return Err(Error::Unreadable(error.to_string())),
        }
        let url = field(&record, columns.url);
        entries.push(Entry {
            position: line_at(csv, record.position()),
            name: field(&record, columns.name),
            password: field(&record, columns.password),
            username: field(&record, columns.username),
            urls: if url.is_empty() { vec![] } else { vec![url] },
            notes: field(&record, columns.note.map(|(index, _)| index)),
            otp: None,
        });
    }
    Ok(entries)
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
                position: 0,
                name: String::from("a,b"),
                password: String::from("p\"w"),
                username: String::new(),
                urls: vec![String::from("x"), String::from("y")],
                notes: String::from("first\nsecond"),
                otp: None,
            },
            Entry {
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
                .map(|secret| (secret.name, secret.body.to_string()))
                .collect();
        assert_eq!(imported, original);
    }
}
