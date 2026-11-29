// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! Organization policy keys and the values they accept. Replay never parses
//! a value (see [`crate::log`]); these functions decide what a client and
//! the server make of the keys the log holds.

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// At most this many keys change in one `org.policy` entry.
pub const MAX_KEYS: usize = 64;

/// An `org.policy` entry's signed payload stays below this many bytes.
pub const MAX_PAYLOAD: usize = 16 * 1024;

/// Who enforces a policy key: every client, or the server alone.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Scope {
    #[default]
    Client,
    Server,
}

/// Whether `key` is a well-formed policy key: 1 to 64 characters of `a-z`,
/// `0-9` and `_`, starting with a letter.
#[must_use]
pub fn valid_key(key: &str) -> bool {
    let mut chars = key.chars();
    key.len() <= 64
        && chars.next().is_some_and(|first| first.is_ascii_lowercase())
        && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
}

/// The minimum protection of a person's device identity.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord)]
pub enum KeyProtection {
    #[default]
    Any,
    Verified,
    Hardware,
}

impl KeyProtection {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Any => "any",
            Self::Verified => "verified",
            Self::Hardware => "hardware",
        }
    }
}

/// A release version: three numbers separated by dots, compared in order.
/// Releases carry calendar versions (`2026.11.30`); a build from source
/// reports `1.0.0`, which is older than every release.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct CalVer(pub u32, pub u32, pub u32);

impl CalVer {
    /// Parses any `a.b.c` of decimal numbers.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        let mut parts = text.split('.').map(|part| {
            if part.is_empty() || !part.bytes().all(|byte| byte.is_ascii_digit()) {
                None
            } else {
                part.parse::<u32>().ok()
            }
        });
        let version = Self(parts.next()??, parts.next()??, parts.next()??);
        parts.next().is_none().then_some(version)
    }

    /// Parses a calendar version `YYYY.M.D`, as a policy names one.
    #[must_use]
    pub fn release(text: &str) -> Option<Self> {
        Self::parse(text).filter(|Self(year, month, day)| {
            (2000..=9999).contains(year) && (1..=12).contains(month) && (1..=31).contains(day)
        })
    }
}

impl std::fmt::Display for CalVer {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{}.{}.{}", self.0, self.1, self.2)
    }
}

/// The value of a policy key this release knows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Known {
    UnlockMaxSeconds(u32),
    KeyProtection(KeyProtection),
    ClipboardAllowed(bool),
    ClipboardClearSeconds(u32),
    ExportAllowed(bool),
    ApprovalCompare(bool),
    MinClientVersion(CalVer),
}

/// Every policy key this release knows, as the log names them.
pub const KEYS: [&str; 7] = [
    "unlock_max_seconds",
    "key_protection",
    "clipboard_allowed",
    "clipboard_clear_seconds",
    "export_allowed",
    "approval_compare",
    "min_client_version",
];

/// A whole number in `range`. A JSON number with a zero fraction counts,
/// because the console's JavaScript cannot tell `20.0` from `20`.
fn whole(value: &Value, range: std::ops::RangeInclusive<u32>) -> Option<u32> {
    let number = value.as_u64().or_else(|| {
        value
            .as_f64()
            .filter(|number| {
                number.fract() == 0.0 && *number >= 0.0 && *number <= f64::from(u32::MAX)
            })
            .map(|number| {
                #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
                let whole = number as u64;
                whole
            })
    })?;
    u32::try_from(number)
        .ok()
        .filter(|number| range.contains(number))
}

/// What this release makes of `key` set to `value` with `scope`: the known
/// value, or `None` when the key is unknown, the scope is not the key's,
/// or the value does not parse.
#[must_use]
pub fn parse(key: &str, scope: Scope, value: &Value) -> Option<Known> {
    if scope != Scope::Client {
        return None;
    }
    match key {
        "unlock_max_seconds" => whole(value, 10..=86_400).map(Known::UnlockMaxSeconds),
        "key_protection" => match value.as_str()? {
            "any" => Some(Known::KeyProtection(KeyProtection::Any)),
            "verified" => Some(Known::KeyProtection(KeyProtection::Verified)),
            "hardware" => Some(Known::KeyProtection(KeyProtection::Hardware)),
            _ => None,
        },
        "clipboard_allowed" => value.as_bool().map(Known::ClipboardAllowed),
        "clipboard_clear_seconds" => whole(value, 5..=3600).map(Known::ClipboardClearSeconds),
        "export_allowed" => value.as_bool().map(Known::ExportAllowed),
        "approval_compare" => value.as_bool().map(Known::ApprovalCompare),
        "min_client_version" => CalVer::release(value.as_str()?).map(Known::MinClientVersion),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn keys_follow_the_grammar() {
        for key in ["a", "clipboard_allowed", "x1_2", &"k".repeat(64)] {
            assert!(valid_key(key), "{key}");
        }
        for key in [
            "",
            "1a",
            "_a",
            "A",
            "clip-board",
            "clipboard.allowed",
            "é",
            &"k".repeat(65),
        ] {
            assert!(!valid_key(key), "{key}");
        }
    }

    #[test]
    fn every_listed_key_parses_a_value_of_its_type() {
        let samples = [
            json!(60),
            json!("hardware"),
            json!(false),
            json!(20),
            json!(true),
            json!(true),
            json!("2026.11.30"),
        ];
        for (key, value) in KEYS.iter().zip(samples) {
            assert!(parse(key, Scope::Client, &value).is_some(), "{key}");
            assert!(
                parse(key, Scope::Server, &value).is_none(),
                "{key} as a server key"
            );
            assert!(
                parse(key, Scope::Client, &json!(null)).is_none(),
                "{key} null"
            );
        }
        assert_eq!(parse("org_future", Scope::Client, &json!(true)), None);
    }

    #[test]
    fn numbers_must_be_whole_and_in_range() {
        let key = "clipboard_clear_seconds";
        assert_eq!(
            parse(key, Scope::Client, &json!(20.0)),
            Some(Known::ClipboardClearSeconds(20))
        );
        for value in [json!(4), json!(3601), json!(20.5), json!(-20), json!("20")] {
            assert_eq!(parse(key, Scope::Client, &value), None, "{value}");
        }
    }

    #[test]
    fn versions_compare_in_order_and_policies_name_calendar_versions() {
        assert!(CalVer::parse("1.0.0").unwrap() < CalVer::release("2026.1.5").unwrap());
        assert!(CalVer::parse("2026.11.30") > CalVer::parse("2026.2.1"));
        for text in [
            "2026.11",
            "2026.11.30.1",
            "2026.x.1",
            "2026..1",
            "+2026.1.1",
            "",
        ] {
            assert_eq!(CalVer::parse(text), None, "{text}");
        }
        for text in ["1.0.0", "2026.13.1", "2026.0.1", "2026.1.32"] {
            assert_eq!(CalVer::release(text), None, "{text}");
        }
        assert_eq!(
            CalVer::release("2026.11.30").unwrap().to_string(),
            "2026.11.30"
        );
    }
}
