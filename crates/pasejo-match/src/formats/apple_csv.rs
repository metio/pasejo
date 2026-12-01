// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! The password CSV that Apple's Passwords app and Safari export.
//!
//! The export starts with the header
//! `Title,URL,Username,Password,Notes,OTPAuth`; exports of older Safari
//! versions have `Title,Url,Username,Password` only. Apple documents the export
//! action but not the columns, so the header is taken from the files these apps
//! write, as importers of other password managers read them. [`read`] finds
//! columns by their header name, ignoring case and surrounding spaces: `title`,
//! `url`, `username` and `password` are required, `notes` and `otpauth` are
//! read when present, and other columns are ignored. The title becomes the
//! entry's name and the `otpauth` value, an `otpauth://` URL, its one-time
//! password.

use super::csv_file::{self, Error};
use crate::entry::Entry;

/// Reads one entry per row.
///
/// An entry's position is the line on which its row starts, the header
/// being line 1.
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
                Some(header.required(&["title"], "Title")?),
                Some(header.required(&["url"], "URL")?),
                Some(header.required(&["username"], "Username")?),
                Some(header.required(&["password"], "Password")?),
                header.optional(&["notes"], "Notes")?,
                header.optional(&["otpauth"], "OTPAuth")?,
            ])
        },
        |&[title, url, username, password, notes, otp], line, record| {
            let url = csv_file::field(record, url);
            let otp = csv_file::field(record, otp);
            Some(Entry {
                passkey: None,
                position: line,
                name: csv_file::field(record, title),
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
    fn reads_the_file_apple_passwords_exports() {
        let entries = read(
            b"Title,URL,Username,Password,Notes,OTPAuth\n\
              example.com (alice),https://example.com/,alice,hunter2,\"Example note\n\
              More notes on new line\",otpauth://totp/example.com:alice?secret=JBSWY3DPEHPK3PXP&issuer=example.com\n\
              bank.example,https://bank.example/,bob,s3cret,,\n",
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
                    "example.com (alice)",
                    "hunter2\nlogin: alice\nuri: https://example.com/\nExample note\nMore notes on new line",
                    Some(
                        "otpauth://totp/example.com:alice?secret=JBSWY3DPEHPK3PXP&issuer=example.com"
                    )
                ),
                (
                    "bank.example",
                    "s3cret\nlogin: bob\nuri: https://bank.example/",
                    None
                ),
            ]
        );
    }

    #[test]
    fn reads_the_header_of_older_safari_exports() {
        let entries =
            read(b"Title,Url,Username,Password\nexample.com,https://example.com,u,pw\n").unwrap();
        assert_eq!(entries[0].urls, ["https://example.com"]);
        assert_eq!(entries[0].otp, None);
    }

    #[test]
    fn requires_the_title_url_username_and_password_columns() {
        assert_eq!(
            read(b"URL,Username,Password\n").err(),
            Some(Error::MissingColumn("Title"))
        );
        assert_eq!(
            read(b"Title,URL,Username,Password,OTPAuth,otpauth\n").err(),
            Some(Error::DuplicateColumn("OTPAuth"))
        );
    }
}
