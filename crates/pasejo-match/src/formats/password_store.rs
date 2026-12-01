// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! The decrypted files of pass, passage and gopass stores.
//!
//! These password managers keep one encrypted file per secret, named after
//! the secret, and leave the format of the plaintext to the user. The
//! convention they share is the one pasejo's secrets follow: the password on
//! the first line, anything else on the lines below. gopass writes its
//! secrets the same way; versions around 1.10 wrote a transient format that
//! starts with the line `GOPASS-SECRET-1.0`, followed by MIME-style
//! `Key: Value` headers (`Password` among them), an empty line and the body
//! (`parseLegacyMIME` in gopass's `pkg/gopass/secrets/secparse/mime.go`).
//!
//! Decrypting the files is up to the caller; [`entry`] turns one plaintext
//! into an entry for [`crate::import::secrets`].

use zeroize::Zeroizing;

use crate::entry::Entry;

const GOPASS_MIME_IDENT: &str = "GOPASS-SECRET-1.0";

/// The name of the secret a store file holds.
///
/// That is its path below the store directory, given as components, with the
/// encryption extension (such as `.gpg` or `.age`, compared without regard to
/// case) dropped from the last one, and the components joined with `/`.
/// `None` when the last component does not end in `.<extension>` or would be
/// empty without it.
#[must_use]
pub fn secret_name<'a>(
    components: impl IntoIterator<Item = &'a str>,
    extension: &str,
) -> Option<String> {
    let mut components: Vec<&str> = components.into_iter().collect();
    let last = components.pop()?;
    let suffix_start = last.len().checked_sub(extension.len() + 1)?;
    let (stem, suffix) = (last.get(..suffix_start)?, last.get(suffix_start..)?);
    if stem.is_empty() || !suffix.starts_with('.') || !suffix[1..].eq_ignore_ascii_case(extension) {
        return None;
    }
    components.push(stem);
    Some(components.join("/"))
}

/// Turns the plaintext of the store file of secret `name` into an entry.
///
/// The first line is the password and the remaining lines the notes, so the
/// import writes the plaintext back as it was, without the line break that
/// ends the file. Fields such as `login:` or `url:` stay lines of the notes,
/// where pasejo reads them as fields. A gopass secret in the
/// `GOPASS-SECRET-1.0` format is converted: the `Password` header becomes
/// the password, every other header a `<key>: <value>` line with the key in
/// lowercase as gopass reads it, followed by the body.
#[must_use]
pub fn entry(position: u64, name: &str, plaintext: &str) -> Entry {
    let plaintext = plaintext
        .strip_suffix('\n')
        .map_or(plaintext, |text| text.strip_suffix('\r').unwrap_or(text));
    if let Some(entry) = gopass_mime(position, name, plaintext) {
        return entry;
    }
    let (password, notes) = plaintext.split_once('\n').unwrap_or((plaintext, ""));
    Entry {
        position,
        name: name.to_owned(),
        password: password.strip_suffix('\r').unwrap_or(password).to_owned(),
        username: String::new(),
        urls: vec![],
        notes: notes.to_owned(),
        otp: None,
        passkey: None,
    }
}

fn gopass_mime(position: u64, name: &str, plaintext: &str) -> Option<Entry> {
    let (first, rest) = plaintext.split_once('\n').unwrap_or((plaintext, ""));
    if first.trim() != GOPASS_MIME_IDENT {
        return None;
    }
    let (headers, body) = rest
        .split_once("\r\n\r\n")
        .or_else(|| rest.split_once("\n\n"))
        .unwrap_or((rest, ""));
    let mut password = String::new();
    let mut notes = Zeroizing::new(String::new());
    for header in headers.lines() {
        let Some((key, value)) = header.split_once(':') else {
            continue;
        };
        let (key, value) = (key.trim(), value.trim());
        if key.eq_ignore_ascii_case("password") && password.is_empty() {
            value.clone_into(&mut password);
        } else {
            push_line(&mut notes, &format!("{}: {value}", key.to_lowercase()));
        }
    }
    if !body.is_empty() {
        push_line(&mut notes, body);
    }
    Some(Entry {
        position,
        name: name.to_owned(),
        password,
        username: String::new(),
        urls: vec![],
        notes: notes.to_string(),
        otp: None,
        passkey: None,
    })
}

fn push_line(text: &mut String, line: &str) {
    if !text.is_empty() {
        text.push('\n');
    }
    text.push_str(line);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::import::secrets;

    fn body(plaintext: &str) -> String {
        secrets(&[entry(1, "a", plaintext)], "login", "uri").unwrap()[0]
            .body
            .as_deref()
            .unwrap()
            .to_string()
    }

    #[test]
    fn keeps_the_plaintext_without_its_final_line_break() {
        assert_eq!(body("hunter2\n"), "hunter2");
        assert_eq!(
            body("hunter2\nlogin: alice\nurl: https://example.com/\n\nfree text\n"),
            "hunter2\nlogin: alice\nurl: https://example.com/\n\nfree text"
        );
        assert_eq!(body("pw\r\nsecond\r\n"), "pw\nsecond");
        assert_eq!(body("no final line break"), "no final line break");
    }

    #[test]
    fn a_file_with_an_empty_first_line_has_no_password() {
        assert_eq!(entry(3, "notes", "\nonly notes\n").password, "");
    }

    #[test]
    fn converts_the_gopass_mime_format() {
        assert_eq!(
            body(
                "GOPASS-SECRET-1.0\nPassword: hunter2\nUsername: alice\nUrl: https://example.com/\n\nfree text\nmore\n"
            ),
            "hunter2\nusername: alice\nurl: https://example.com/\nfree text\nmore"
        );
    }

    #[test]
    fn names_a_secret_after_its_path_without_the_extension() {
        assert_eq!(
            secret_name(["work", "it's \"here\" now.gpg"], "gpg").as_deref(),
            Some("work/it's \"here\" now")
        );
        assert_eq!(secret_name(["a.AGE"], "age").as_deref(), Some("a"));
        assert_eq!(secret_name(["a.gpg"], "age"), None);
        assert_eq!(secret_name([".gpg"], "gpg"), None);
        assert_eq!(secret_name(["gpg"], "gpg"), None);
    }
}
