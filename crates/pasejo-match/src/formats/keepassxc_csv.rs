// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! The CSV that KeePassXC exports.
//!
//! KeePassXC's exporter (`src/format/CsvExporter.cpp` in
//! `keepassxreboot/keepassxc`) writes the header
//! `"Group","Title","Username","Password","URL","Notes","TOTP","Icon","Last
//! Modified","Created"`, encloses every value in double quotes with inner
//! quotes doubled, and ends lines in `\n`. The group is the path of the entry's
//! group from the root group, joined with `/` and starting with the root
//! group's own name, and the TOTP is an `otpauth://` URL (`Totp::writeSettings`
//! with `forceOtp`).
//!
//! [`read`] finds columns by their header name, ignoring case and
//! surrounding spaces: `title`, `username`, `password` and `url` are
//! required, `group`, `notes` and `totp` are read when present, and other
//! columns are ignored.

use super::csv_file::{self, Error};
use crate::entry::Entry;

/// Reads one entry per row.
///
/// An entry's position is the line on which its row starts, the header
/// being line 1. Its name is the title below the entry's group, without the
/// root group, which every entry shares: an entry titled `Mail` in the
/// group `Root/Work` is named `Work/Mail`, and one in the root group itself
/// `Mail`. An entry without a title gets an empty name, which the import
/// replaces with the host of its URL.
///
/// # Errors
///
/// [`Error`] when the file is not UTF-8 CSV or its header lacks a required
/// column or repeats a column it reads.
pub fn read(file: &[u8]) -> Result<Vec<Entry>, Error> {
    csv_file::read(
        file,
        |header| {
            Ok([
                header.optional(&["group"], "Group")?,
                Some(header.required(&["title"], "Title")?),
                Some(header.required(&["username"], "Username")?),
                Some(header.required(&["password"], "Password")?),
                Some(header.required(&["url"], "URL")?),
                header.optional(&["notes"], "Notes")?,
                header.optional(&["totp"], "TOTP")?,
            ])
        },
        |&[group, title, username, password, url, notes, otp], line, record| {
            let title = csv_file::field(record, title);
            let group = csv_file::field(record, group);
            let folder = group
                .split_once('/')
                .map_or("", |(_, below_root)| below_root);
            let url = csv_file::field(record, url);
            let otp = csv_file::field(record, otp);
            Some(Entry {
                passkey: None,
                position: line,
                name: if folder.is_empty() || title.trim().is_empty() {
                    title
                } else {
                    format!("{folder}/{title}")
                },
                password: csv_file::field(record, password),
                username: csv_file::field(record, username),
                urls: if url.is_empty() { vec![] } else { vec![url] },
                notes: csv_file::field(record, notes),
                otp: if otp.trim().is_empty() {
                    None
                } else {
                    Some(otp)
                },
            })
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::import::secrets;

    #[test]
    fn reads_the_file_keepassxc_exports() {
        let entries = read(
            b"\"Group\",\"Title\",\"Username\",\"Password\",\"URL\",\"Notes\",\"TOTP\",\"Icon\",\"Last Modified\",\"Created\"\n\
              \"Root\",\"Bank\",\"bob\",\"s3\"\"cret\",\"https://bank.example/\",\"\",\"\",\"0\",\"2026-11-01T10:00:00Z\",\"2026-11-01T10:00:00Z\"\n\
              \"Root/Work/Mail\",\"Webmail\",\"alice\",\"hunter2\",\"https://mail.example.com/\",\"first\nsecond\",\"otpauth://totp/Webmail:alice?secret=JBSWY3DPEHPK3PXP&period=30&digits=6&issuer=Webmail\",\"0\",\"2026-11-01T10:00:00Z\",\"2026-11-01T10:00:00Z\"\n\
              \"Root/Work\",\"\",\"carol\",\"pw\",\"https://intranet.example.org/\",\"\",\"\",\"0\",\"2026-11-01T10:00:00Z\",\"2026-11-01T10:00:00Z\"\n",
        )
        .unwrap();
        let secrets = secrets(&entries, "login", "uri").unwrap();
        assert_eq!(
            secrets
                .iter()
                .map(|secret| (
                    secret.name.as_str(),
                    secret.body.as_deref().unwrap().as_str(),
                    secret.otp.as_deref().map(String::as_str)
                ))
                .collect::<Vec<_>>(),
            [
                (
                    "Bank",
                    "s3\"cret\nlogin: bob\nuri: https://bank.example/",
                    None
                ),
                (
                    "Work/Mail/Webmail",
                    "hunter2\nlogin: alice\nuri: https://mail.example.com/\nfirst\nsecond",
                    Some(
                        "otpauth://totp/Webmail:alice?secret=JBSWY3DPEHPK3PXP&period=30&digits=6&issuer=Webmail"
                    )
                ),
                (
                    "intranet.example.org",
                    "pw\nlogin: carol\nuri: https://intranet.example.org/",
                    None
                ),
            ]
        );
    }

    #[test]
    fn reads_files_without_the_group_notes_and_totp_columns() {
        let entries = read(b"Title,Username,Password,URL\nBank,bob,pw,\n").unwrap();
        assert_eq!(entries[0].name, "Bank");
        assert!(entries[0].urls.is_empty());
    }

    #[test]
    fn requires_the_title_username_password_and_url_columns() {
        assert_eq!(
            read(b"\"Group\",\"Title\",\"Username\",\"Password\"\n").err(),
            Some(Error::MissingColumn("URL"))
        );
    }
}
