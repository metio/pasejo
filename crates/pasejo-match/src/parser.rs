// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

use std::collections::BTreeMap;

pub struct ParsedSecret {
    pub password: Option<String>,
    pub notes: Vec<String>,
    /// Every field by key. A repeated key keeps its last value, the value
    /// `field` reads.
    pub fields: BTreeMap<String, String>,
    /// Every line of a field named in `uri_keys`, as key and trimmed value,
    /// in the order of the secret. A secret may name several URLs under one
    /// key, and each of them counts, while `fields` holds only the last.
    pub uris: Vec<(String, String)>,
}

/// The `key: value` fields of a secret. `pasejo_protocol::secret` holds the
/// one definition of the field grammar, shared with the Kubernetes bridge;
/// the parser, the browser policies and field selection all read fields
/// through it.
pub use pasejo_protocol::secret::{field, fields};

/// Splits a secret into password, fields and notes.
///
/// Values of fields named in `username_keys` or `uri_keys` are trimmed,
/// because stores often align them (`login:    alice`) and the padding
/// would otherwise reach a login form or an import. The password, the
/// notes and every other field value are kept verbatim.
#[must_use]
pub fn parse_secret(secret: &str, username_keys: &[String], uri_keys: &[String]) -> ParsedSecret {
    let mut password: Option<String> = None;
    let mut notes: Vec<String> = vec![];
    let mut fields: BTreeMap<String, String> = BTreeMap::new();
    let mut uris: Vec<(String, String)> = vec![];

    for line in secret.lines() {
        // Skip lines that contain only whitespace — they are visual padding,
        // not content.
        if line.trim().is_empty() {
            continue;
        }
        if password.is_none() {
            password = Some(line.to_owned());
        } else if let Some((key, value)) = line.split_once(": ") {
            // Keys are conventional identifiers, so indentation is dropped.
            let key = key.trim().to_owned();
            let value = if username_keys.contains(&key) || uri_keys.contains(&key) {
                value.trim()
            } else {
                value
            };
            if uri_keys.contains(&key) {
                uris.push((key.clone(), value.to_owned()));
            }
            fields.insert(key, value.to_owned());
        } else {
            notes.push(line.to_owned());
        }
    }

    ParsedSecret {
        password,
        notes,
        fields,
        uris,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_input_yields_empty_parsed_secret() {
        let parsed = parse_secret("", &[], &[]);
        assert!(parsed.password.is_none());
        assert!(parsed.notes.is_empty());
        assert!(parsed.fields.is_empty());
    }

    #[test]
    fn first_non_field_line_becomes_password() {
        let parsed = parse_secret("hunter2", &[], &[]);
        assert_eq!(parsed.password.as_deref(), Some("hunter2"));
        assert!(parsed.notes.is_empty());
        assert!(parsed.fields.is_empty());
    }

    #[test]
    fn lines_with_colon_separator_become_fields() {
        let parsed = parse_secret("hunter2\nuser: alice\nurl: https://example.com", &[], &[]);
        assert_eq!(parsed.password.as_deref(), Some("hunter2"));
        assert_eq!(parsed.fields.get("user").map(String::as_str), Some("alice"));
        assert_eq!(
            parsed.fields.get("url").map(String::as_str),
            Some("https://example.com")
        );
        assert!(parsed.notes.is_empty());
    }

    #[test]
    fn additional_non_field_lines_become_notes() {
        let parsed = parse_secret("hunter2\nfirst note\nsecond note", &[], &[]);
        assert_eq!(parsed.password.as_deref(), Some("hunter2"));
        assert_eq!(parsed.notes, vec!["first note", "second note"]);
    }

    #[test]
    fn empty_lines_are_skipped() {
        let parsed = parse_secret("\n\nhunter2\n\nnote\n", &[], &[]);
        assert_eq!(parsed.password.as_deref(), Some("hunter2"));
        assert_eq!(parsed.notes, vec!["note"]);
    }

    #[test]
    fn password_preserves_deliberate_whitespace() {
        let parsed = parse_secret("  hunter2  ", &[], &[]);
        assert_eq!(parsed.password.as_deref(), Some("  hunter2  "));
    }

    #[test]
    fn field_key_is_trimmed_but_value_is_preserved_verbatim() {
        let parsed = parse_secret("hunter2\n  token:   abc   ", &[], &[]);
        assert_eq!(parsed.password.as_deref(), Some("hunter2"));
        assert_eq!(
            parsed.fields.get("token").map(String::as_str),
            Some("  abc   ")
        );
    }

    #[test]
    fn username_and_uri_values_are_trimmed() {
        let parsed = parse_secret(
            "  hunter2  \n  user:   alice   \nurl: \thttps://example.com \nnote:  kept  ",
            &[String::from("user")],
            &[String::from("url")],
        );
        assert_eq!(parsed.password.as_deref(), Some("  hunter2  "));
        assert_eq!(parsed.fields.get("user").map(String::as_str), Some("alice"));
        assert_eq!(
            parsed.fields.get("url").map(String::as_str),
            Some("https://example.com")
        );
        assert_eq!(
            parsed.fields.get("note").map(String::as_str),
            Some(" kept  ")
        );
    }

    #[test]
    fn every_uri_line_is_kept_in_order_while_fields_keep_the_last() {
        let parsed = parse_secret(
            "pw\nurl:  https://a.example \nsite: b.example\nuser: alice\nurl: https://c.example",
            &[String::from("user")],
            &[String::from("url"), String::from("site")],
        );
        assert_eq!(
            parsed.uris,
            [
                (String::from("url"), String::from("https://a.example")),
                (String::from("site"), String::from("b.example")),
                (String::from("url"), String::from("https://c.example")),
            ]
        );
        assert_eq!(
            parsed.fields.get("url").map(String::as_str),
            Some("https://c.example")
        );
    }

    #[test]
    fn notes_preserve_deliberate_whitespace() {
        let parsed = parse_secret("hunter2\n  indented note  ", &[], &[]);
        assert_eq!(parsed.notes, vec!["  indented note  "]);
    }

    #[test]
    fn whitespace_only_lines_are_skipped() {
        let parsed = parse_secret("\n   \n\thunter2\n \nnote", &[], &[]);
        // The first non-blank line is "\thunter2" (with a leading tab); the
        // leading tab is part of the password content.
        assert_eq!(parsed.password.as_deref(), Some("\thunter2"));
        assert_eq!(parsed.notes, vec!["note"]);
    }

    #[test]
    fn line_without_colon_space_is_not_a_field() {
        // The parser specifically looks for ": " (colon + space), so
        // "user:alice" is treated as the password (first non-field line), not a
        // field.
        let parsed = parse_secret("user:alice", &[], &[]);
        assert_eq!(parsed.password.as_deref(), Some("user:alice"));
        assert!(parsed.fields.is_empty());
    }

    #[test]
    fn first_line_is_the_password_even_when_it_contains_colon_space() {
        let parsed = parse_secret("p4ss: w0rd\nnote\nuser: alice", &[], &[]);
        assert_eq!(parsed.password.as_deref(), Some("p4ss: w0rd"));
        assert_eq!(parsed.notes, vec!["note"]);
        assert_eq!(parsed.fields.len(), 1);
        assert_eq!(parsed.fields.get("user").map(String::as_str), Some("alice"));
    }

    #[test]
    fn single_line_secret_with_colon_space_is_the_password() {
        let parsed = parse_secret("ab: cd", &[], &[]);
        assert_eq!(parsed.password.as_deref(), Some("ab: cd"));
        assert!(parsed.fields.is_empty());
    }

    #[test]
    fn fields_yields_every_key_value_line_after_the_password() {
        let secret = "p4ss: w0rd\nnote\n  user: alice\n\ntoken:  abc ";
        assert_eq!(
            fields(secret).collect::<Vec<_>>(),
            vec![("user", "alice"), ("token", " abc ")]
        );
    }

    #[test]
    fn field_returns_the_trimmed_value_of_the_named_field() {
        assert_eq!(field("hunter2\nlogin:    alice  ", "login"), Some("alice"));
    }

    #[test]
    fn field_compares_keys_exactly() {
        assert_eq!(field("hunter2\nLogin: alice", "login"), None);
    }

    #[test]
    fn field_prefers_the_last_of_repeated_fields() {
        assert_eq!(
            field("hunter2\nuser: alice\nuser: bob", "user"),
            Some("bob")
        );
    }

    #[test]
    fn field_never_reads_the_password_line() {
        assert_eq!(field("user: alice", "user"), None);
    }
}
