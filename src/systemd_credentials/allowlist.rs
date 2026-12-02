// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! Which unit may load which credential from which secret: the
//! `[[systemd_credentials]]` entries of the configuration.

use crate::models::configuration::SystemdCredential;
use crate::systemd_credentials::address::Request;

/// Why the allowlist does not answer a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// No entry names the unit and the credential together.
    NotAllowed,
    /// More than one entry names them, so the secret is ambiguous.
    Ambiguous,
}

/// The one entry naming exactly the requested unit and credential. Names
/// compare byte for byte, because systemd's unit and credential names are
/// case-sensitive.
pub fn find<'a>(
    entries: &'a [SystemdCredential],
    request: &Request,
) -> Result<&'a SystemdCredential, Refusal> {
    let mut matching = entries
        .iter()
        .filter(|entry| entry.unit == request.unit && entry.credential == request.credential);
    match (matching.next(), matching.next()) {
        (Some(entry), None) => Ok(entry),
        (Some(_), Some(_)) => Err(Refusal::Ambiguous),
        (None, _) => Err(Refusal::NotAllowed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(unit: &str, credential: &str, secret: &str) -> SystemdCredential {
        SystemdCredential {
            unit: unit.to_owned(),
            credential: credential.to_owned(),
            store: String::from("personal"),
            secret: secret.to_owned(),
        }
    }

    fn request(unit: &str, credential: &str) -> Request {
        Request {
            unit: unit.to_owned(),
            credential: credential.to_owned(),
        }
    }

    fn entries() -> Vec<SystemdCredential> {
        vec![
            entry("tik-backend.service", "tik-metio-key", "tik/metio/claude"),
            entry(
                "tik-backend.service",
                "tik-default-key",
                "tik/default/claude",
            ),
            entry("kajero.service", "tik-metio-key", "kajero/key"),
        ]
    }

    #[test]
    fn an_allowlisted_pair_names_its_secret() {
        let entries = entries();
        let found = find(&entries, &request("tik-backend.service", "tik-metio-key")).unwrap();
        assert_eq!(found.secret, "tik/metio/claude");
        let found = find(&entries, &request("kajero.service", "tik-metio-key")).unwrap();
        assert_eq!(found.secret, "kajero/key");
    }

    #[test]
    fn an_unknown_unit_is_refused() {
        assert_eq!(
            find(&entries(), &request("other.service", "tik-metio-key")),
            Err(Refusal::NotAllowed)
        );
    }

    #[test]
    fn a_credential_the_unit_was_not_granted_is_refused() {
        assert_eq!(
            find(&entries(), &request("kajero.service", "tik-default-key")),
            Err(Refusal::NotAllowed)
        );
    }

    #[test]
    fn names_compare_exactly() {
        for (unit, credential) in [
            ("TIK-BACKEND.service", "tik-metio-key"),
            ("tik-backend", "tik-metio-key"),
            ("tik-backend.service", "TIK-METIO-KEY"),
            ("tik-backend.service", "tik-metio-key "),
        ] {
            assert_eq!(
                find(&entries(), &request(unit, credential)),
                Err(Refusal::NotAllowed),
                "{unit} {credential}"
            );
        }
    }

    #[test]
    fn a_pair_listed_twice_is_refused() {
        let mut entries = entries();
        entries.push(entry(
            "tik-backend.service",
            "tik-metio-key",
            "other/secret",
        ));
        assert_eq!(
            find(&entries, &request("tik-backend.service", "tik-metio-key")),
            Err(Refusal::Ambiguous)
        );
    }

    #[test]
    fn an_empty_allowlist_refuses_everything() {
        assert_eq!(
            find(&[], &request("tik-backend.service", "tik-metio-key")),
            Err(Refusal::NotAllowed)
        );
    }
}
