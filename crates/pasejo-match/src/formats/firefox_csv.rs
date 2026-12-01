// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! The password CSV that Firefox exports from `about:logins`.
//!
//! Firefox's exporter (`LoginExport.sys.mjs` in mozilla-central's
//! `toolkit/components/passwordmgr/`) writes the header
//! `"url","username","password","httpRealm","formActionOrigin","guid","
//! timeCreated","timeLastUsed","timePasswordChanged"`, encloses every value in
//! double quotes with inner quotes doubled, and ends lines in `\r\n`. [`read`]
//! finds the URL, username and password columns by their header name, ignoring
//! case and surrounding spaces, and ignores the others. A login has no name of
//! its own, so the entry's name is empty and the import names it after the
//! URL's host.
//!
//! The row whose URL is `chrome://FirefoxAccounts` holds the session of the
//! Firefox account signed in to the browser rather than a website login;
//! [`read`] leaves it out.

use super::csv_file::{self, Error};
use crate::entry::Entry;

const FIREFOX_ACCOUNTS: &str = "chrome://FirefoxAccounts";

/// Reads one entry per row, except the Firefox account's row.
///
/// An entry's position is the line on which its row starts, the header
/// being line 1.
///
/// # Errors
///
/// [`Error`] when the file is not UTF-8 CSV or its header lacks the `url`,
/// `username` or `password` column or repeats one.
pub fn read(file: &[u8]) -> Result<Vec<Entry>, Error> {
    csv_file::read(
        file,
        |header| {
            Ok((
                header.required(&["url"], "url")?,
                header.required(&["username"], "username")?,
                header.required(&["password"], "password")?,
            ))
        },
        |&(url, username, password), line, record| {
            let url = csv_file::field(record, Some(url));
            if url == FIREFOX_ACCOUNTS {
                return None;
            }
            Some(Entry {
                passkey: None,
                position: line,
                name: String::new(),
                password: csv_file::field(record, Some(password)),
                username: csv_file::field(record, Some(username)),
                urls: if url.is_empty() { vec![] } else { vec![url] },
                notes: String::new(),
                otp: None,
            })
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::import::secrets;

    #[test]
    fn reads_the_file_firefox_exports_and_leaves_out_the_firefox_account() {
        let entries = read(
            b"\"url\",\"username\",\"password\",\"httpRealm\",\"formActionOrigin\",\"guid\",\"timeCreated\",\"timeLastUsed\",\"timePasswordChanged\"\r\n\
              \"chrome://FirefoxAccounts\",\"abc\",\"{\"\"version\"\":1}\",\"Firefox Accounts credentials\",,\"{1}\",\"1\",\"1\",\"1\"\r\n\
              \"https://example.com\",\"alice\",\"p,w\"\"x\",,\"https://example.com\",\"{2}\",\"1612345678900\",\"1612345678900\",\"1612345678900\"\r\n\
              \"https://intranet.example.org\",\"\",\"basic\",\"Intranet\",,\"{3}\",\"1\",\"1\",\"1\"",
        )
        .unwrap();
        let secrets = secrets(&entries, "login", "uri").unwrap();
        assert_eq!(
            secrets
                .iter()
                .map(|secret| (
                    secret.name.as_str(),
                    secret.body.as_deref().unwrap().as_str()
                ))
                .collect::<Vec<_>>(),
            [
                (
                    "example.com",
                    "p,w\"x\nlogin: alice\nuri: https://example.com"
                ),
                (
                    "intranet.example.org",
                    "basic\nuri: https://intranet.example.org"
                ),
            ]
        );
        assert_eq!(
            entries
                .iter()
                .map(|entry| entry.position)
                .collect::<Vec<_>>(),
            [3, 4]
        );
    }

    #[test]
    fn requires_the_url_username_and_password_columns() {
        assert_eq!(
            read(b"\"username\",\"password\"\r\n").err(),
            Some(Error::MissingColumn("url"))
        );
        assert_eq!(
            read(b"url,username,password,Password\n").err(),
            Some(Error::DuplicateColumn("password"))
        );
    }
}
