// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! Turns entries read from another password manager into secrets: checks
//! every entry, writes the secret bodies, gives each secret a unique name,
//! and decides which secrets an import writes into a store.

use std::collections::{BTreeMap, BTreeSet};

use pasejo_protocol::passkey::Passkey;
use zeroize::Zeroizing;

use crate::entry::Entry;

/// One entry to add to the store, under one name.
pub struct ImportedSecret {
    pub name: String,
    /// The secret's body; `None` for an entry that holds a passkey and no
    /// password.
    pub body: Option<Zeroizing<String>>,
    /// The entry's `otpauth://` URL, for a one-time password of the same
    /// name.
    pub otp: Option<Zeroizing<String>>,
    /// The entry's passkey, for a passkey of the same name.
    pub passkey: Option<Passkey>,
}

/// Why entries cannot be imported. Position lists hold
/// [`Entry::position`] of each offending entry.
#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    /// Entries whose password is empty or blank and that hold no passkey.
    MissingPassword(Vec<u64>),
    /// Entries with a line break in the name, password, username, a URL or
    /// the one-time password, which a secret can hold in its notes only.
    LineBreak(Vec<u64>),
    /// Entries with neither a name nor a URL with a host.
    MissingName(Vec<u64>),
    /// Secrets the import would replace, by name, when [`Existing::Refuse`]
    /// is in effect.
    Exists(Vec<String>),
}

fn has_line_break(value: &str) -> bool {
    value.contains(['\n', '\r'])
}

fn host_of(url: &str) -> Option<String> {
    url::Url::parse(url)
        .ok()?
        .host_str()
        .filter(|host| !host.is_empty())
        .map(str::to_owned)
}

/// Maps `entries` to secrets whose bodies follow the secret grammar.
///
/// A body holds the password on line 1, then `<username_key>: <username>` and
/// `<uri_key>: <first URL>` when the entry has them, then any further URL
/// and the notes, one line each.
///
/// An entry with a passkey and without a password yields the passkey alone.
///
/// A secret is named after the entry's name, else the host of its first
/// URL. When several entries share a name, those with a username are named
/// `<name>/<username>`, and any name still taken gets `-2`, `-3`, … in the
/// order of `entries`, so the same entries always yield the same names.
///
/// Every entry is checked before any secret is returned.
///
/// # Errors
///
/// The first kind of fault found, naming all entries that have it:
/// [`Error::MissingPassword`], [`Error::LineBreak`], then
/// [`Error::MissingName`].
pub fn secrets(
    entries: &[Entry],
    username_key: &str,
    uri_key: &str,
) -> Result<Vec<ImportedSecret>, Error> {
    let mut missing_password = vec![];
    let mut line_break = vec![];
    let mut missing_name = vec![];
    let mut named = vec![];
    for entry in entries {
        let name = entry.name.trim();
        let username = entry.username.trim();
        let urls: Vec<&str> = entry
            .urls
            .iter()
            .map(|url| url.trim())
            .filter(|url| !url.is_empty())
            .collect();
        if entry.password.trim().is_empty() && entry.passkey.is_none() {
            missing_password.push(entry.position);
            continue;
        }
        if [name, entry.password.as_str(), username]
            .into_iter()
            .chain(urls.iter().copied())
            .chain(entry.otp.as_deref())
            .any(has_line_break)
        {
            line_break.push(entry.position);
            continue;
        }
        let base_name = if name.is_empty() {
            urls.first().and_then(|url| host_of(url))
        } else {
            Some(name.to_owned())
        };
        let Some(base_name) = base_name else {
            missing_name.push(entry.position);
            continue;
        };
        named.push((base_name, username, urls, entry));
    }
    if !missing_password.is_empty() {
        return Err(Error::MissingPassword(missing_password));
    }
    if !line_break.is_empty() {
        return Err(Error::LineBreak(line_break));
    }
    if !missing_name.is_empty() {
        return Err(Error::MissingName(missing_name));
    }

    let mut occurrences: BTreeMap<&str, usize> = BTreeMap::new();
    for (base_name, ..) in &named {
        *occurrences.entry(base_name.as_str()).or_default() += 1;
    }
    let mut taken = BTreeSet::new();
    let mut secrets = vec![];
    for (base_name, username, urls, entry) in &named {
        let candidate = if occurrences[base_name.as_str()] > 1 && !username.is_empty() {
            format!("{base_name}/{username}")
        } else {
            base_name.clone()
        };
        let mut name = candidate.clone();
        let mut suffix = 2;
        while taken.contains(&name) {
            name = format!("{candidate}-{suffix}");
            suffix += 1;
        }
        taken.insert(name.clone());

        let body = (!entry.password.trim().is_empty()).then(|| {
            let mut body = Zeroizing::new(entry.password.clone());
            if !username.is_empty() {
                push_line(&mut body, &format!("{username_key}: {username}"));
            }
            let mut urls = urls.iter();
            if let Some(url) = urls.next() {
                push_line(&mut body, &format!("{uri_key}: {url}"));
            }
            for url in urls {
                push_line(&mut body, url);
            }
            for line in entry.notes.lines() {
                push_line(&mut body, line);
            }
            body
        });
        secrets.push(ImportedSecret {
            name,
            body,
            otp: entry.otp.clone().map(Zeroizing::new),
            passkey: entry.passkey.clone(),
        });
    }
    Ok(secrets)
}

fn push_line(body: &mut String, line: &str) {
    body.push('\n');
    body.push_str(line);
}

/// What an import does with a secret whose name the store already holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Existing {
    /// Refuse the whole import.
    Refuse,
    /// Replace the stored secret.
    Overwrite,
    /// Keep the stored secret and leave the entry out.
    Skip,
}

/// The secrets an import writes, and the names it keeps as they are.
pub struct Plan {
    pub write: Vec<ImportedSecret>,
    pub skipped: Vec<String>,
}

/// Decides which of `secrets` an import writes into a store.
///
/// `exists` tells whether the store holds a name.
///
/// # Errors
///
/// [`Error::Exists`], naming every secret the store holds, under
/// [`Existing::Refuse`].
pub fn plan(
    secrets: Vec<ImportedSecret>,
    exists: impl Fn(&str) -> bool,
    existing: Existing,
) -> Result<Plan, Error> {
    let taken: Vec<String> = secrets
        .iter()
        .filter(|secret| exists(&secret.name))
        .map(|secret| secret.name.clone())
        .collect();
    match existing {
        Existing::Refuse if !taken.is_empty() => Err(Error::Exists(taken)),
        Existing::Refuse | Existing::Overwrite => Ok(Plan {
            write: secrets,
            skipped: vec![],
        }),
        Existing::Skip => Ok(Plan {
            write: secrets
                .into_iter()
                .filter(|secret| !taken.contains(&secret.name))
                .collect(),
            skipped: taken,
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(position: u64, name: &str, url: &str, username: &str, password: &str) -> Entry {
        Entry {
            position,
            name: name.to_owned(),
            password: password.to_owned(),
            username: username.to_owned(),
            urls: if url.is_empty() {
                vec![]
            } else {
                vec![url.to_owned()]
            },
            notes: String::new(),
            otp: None,
            passkey: None,
        }
    }

    fn import(entries: &[Entry]) -> Result<Vec<ImportedSecret>, Error> {
        secrets(entries, "login", "uri")
    }

    fn names(secrets: &[ImportedSecret]) -> Vec<&str> {
        secrets.iter().map(|secret| secret.name.as_str()).collect()
    }

    #[test]
    fn writes_password_username_url_and_notes_in_secret_grammar() {
        let mut first = entry(2, "a", "https://a.example/", " alice ", "  pw  ");
        first.notes = String::from("one\r\ntwo");
        first.urls.push(String::from("https://b.example/"));
        let secrets = import(&[first, entry(3, "b", "", "", "pw")]).unwrap();
        assert_eq!(
            secrets[0].body.as_deref().map(String::as_str),
            Some("  pw  \nlogin: alice\nuri: https://a.example/\nhttps://b.example/\none\ntwo")
        );
        assert_eq!(secrets[1].body.as_deref().map(String::as_str), Some("pw"));
    }

    #[test]
    fn names_an_entry_after_its_url_host_when_it_has_no_name() {
        let secrets = import(&[entry(2, " ", "https://login.example.com/x", "u", "pw")]).unwrap();
        assert_eq!(names(&secrets), ["login.example.com"]);
    }

    #[test]
    fn refuses_entries_without_a_name_or_url_host() {
        assert_eq!(
            import(&[
                entry(2, "ok", "", "u", "pw"),
                entry(3, "", "", "u", "pw"),
                entry(4, "", "not a url", "u", "pw"),
            ])
            .err(),
            Some(Error::MissingName(vec![3, 4]))
        );
    }

    #[test]
    fn refuses_entries_with_an_empty_or_blank_password() {
        assert_eq!(
            import(&[
                entry(2, "a", "", "u", ""),
                entry(3, "b", "", "u", "pw"),
                entry(4, "c", "", "u", "  "),
            ])
            .err(),
            Some(Error::MissingPassword(vec![2, 4]))
        );
    }

    #[test]
    fn refuses_entries_with_a_line_break_outside_the_notes() {
        let mut otp = entry(5, "d", "", "u", "pw");
        otp.otp = Some(String::from("otpauth://totp/x\n"));
        assert_eq!(
            import(&[
                entry(2, "a", "", "u", "p\nw"),
                entry(3, "b", "", "u\nv", "pw"),
                entry(4, "c", "", "u", "pw"),
                otp,
            ])
            .err(),
            Some(Error::LineBreak(vec![2, 3, 5]))
        );
    }

    #[test]
    fn makes_shared_names_unique_with_the_username_then_a_counter() {
        let secrets = import(&[
            entry(2, "example.com", "", "alice", "1"),
            entry(3, "example.com", "", "bob", "2"),
            entry(4, "example.com", "", "", "3"),
            entry(5, "example.com", "", "", "4"),
            entry(6, "example.com/alice", "", "", "5"),
            entry(7, "other", "", "", "6"),
        ])
        .unwrap();
        assert_eq!(
            names(&secrets),
            [
                "example.com/alice",
                "example.com/bob",
                "example.com",
                "example.com-2",
                "example.com/alice-2",
                "other",
            ]
        );
    }

    #[test]
    fn carries_the_one_time_password_along() {
        let mut with_otp = entry(2, "a", "", "", "pw");
        with_otp.otp = Some(String::from("otpauth://totp/a?secret=JBSWY3DPEHPK3PXP"));
        let secrets = import(&[with_otp]).unwrap();
        assert_eq!(
            secrets[0].otp.as_deref().map(String::as_str),
            Some("otpauth://totp/a?secret=JBSWY3DPEHPK3PXP")
        );
        assert_eq!(secrets[0].body.as_deref().map(String::as_str), Some("pw"));
    }

    #[test]
    fn an_entry_with_a_passkey_and_no_password_yields_the_passkey_alone() {
        let mut passkey_only = entry(2, "a", "", "alice", "");
        let mut passkey = Passkey::default();
        passkey.rp_id = String::from("a.example");
        passkey_only.passkey = Some(passkey.clone());
        let mut both = entry(3, "b", "", "", "pw");
        both.passkey = Some(passkey.clone());
        let secrets = import(&[passkey_only, both]).unwrap();
        assert!(secrets[0].body.is_none());
        assert_eq!(secrets[0].passkey.as_ref(), Some(&passkey));
        assert_eq!(secrets[1].body.as_deref().map(String::as_str), Some("pw"));
        assert_eq!(secrets[1].passkey.as_ref(), Some(&passkey));
    }

    #[test]
    fn plan_refuses_existing_names_unless_told_to_overwrite_or_skip() {
        let entries = [
            entry(2, "a", "", "", "1"),
            entry(3, "b", "", "", "2"),
            entry(4, "c", "", "", "3"),
        ];
        let exists = |name: &str| name != "b";
        assert_eq!(
            plan(import(&entries).unwrap(), exists, Existing::Refuse).err(),
            Some(Error::Exists(vec![String::from("a"), String::from("c")]))
        );
        let overwrite = plan(import(&entries).unwrap(), exists, Existing::Overwrite).unwrap();
        assert_eq!(names(&overwrite.write), ["a", "b", "c"]);
        assert!(overwrite.skipped.is_empty());
        let skip = plan(import(&entries).unwrap(), exists, Existing::Skip).unwrap();
        assert_eq!(names(&skip.write), ["b"]);
        assert_eq!(skip.skipped, ["a", "c"]);
        let fresh = plan(import(&entries).unwrap(), |_| false, Existing::Refuse).unwrap();
        assert_eq!(names(&fresh.write), ["a", "b", "c"]);
    }
}
