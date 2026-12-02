// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! The abstract socket address systemd binds before it connects to an
//! `AF_UNIX` socket named in `LoadCredential=`:
//! `\0<random hex>/unit/<unit name>/<credential name>`. The leading NUL
//! marks the address as abstract and is not part of the name parsed here.

/// The unit and credential a connection asks for, as its address claims.
/// The claim is unverified until the peer's control group confirms it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    pub unit: String,
    pub credential: String,
}

/// Why an address is not one systemd binds for a credential.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AddressError {
    /// The peer did not bind an abstract address at all.
    Absent,
    /// The address does not have the shape systemd gives it.
    Malformed,
}

/// The longest unit name systemd accepts (`UNIT_NAME_MAX`).
const UNIT_NAME_MAX: usize = 255;

/// The longest credential name systemd accepts (`NAME_MAX`).
const CREDENTIAL_NAME_MAX: usize = 255;

/// systemd prints a random 64-bit number in lower-case hexadecimal.
const RANDOM_HEX_MAX: usize = 16;

/// Parses the abstract name of the peer's address, without its leading
/// NUL. `None` stands for a peer bound to no abstract address.
pub fn parse(abstract_name: Option<&[u8]>) -> Result<Request, AddressError> {
    let name = abstract_name.ok_or(AddressError::Absent)?;
    let name = std::str::from_utf8(name).map_err(|_| AddressError::Malformed)?;
    let mut parts = name.split('/');
    let (Some(random), Some("unit"), Some(unit), Some(credential), None) = (
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
    ) else {
        return Err(AddressError::Malformed);
    };
    if !is_random_hex(random) || !is_unit_name(unit) || !is_credential_name(credential) {
        return Err(AddressError::Malformed);
    }
    Ok(Request {
        unit: unit.to_owned(),
        credential: credential.to_owned(),
    })
}

fn is_random_hex(value: &str) -> bool {
    (1..=RANDOM_HEX_MAX).contains(&value.len())
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// The characters systemd allows in a unit name, with at most one `@`
/// separating a template from its instance, and a type suffix after the
/// last dot.
fn is_unit_name(value: &str) -> bool {
    let allowed = |byte: u8| byte.is_ascii_alphanumeric() || b":-_.\\@".contains(&byte);
    let Some((prefix, suffix)) = value.rsplit_once('.') else {
        return false;
    };
    value.len() <= UNIT_NAME_MAX
        && !prefix.is_empty()
        && !suffix.is_empty()
        && suffix.bytes().all(|byte| byte.is_ascii_lowercase())
        && value.bytes().all(allowed)
        && value.bytes().filter(|byte| *byte == b'@').count() <= 1
        && !prefix.starts_with('@')
}

/// A credential name is a file name in `$CREDENTIALS_DIRECTORY`.
fn is_credential_name(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= CREDENTIAL_NAME_MAX
        && value != "."
        && value != ".."
        && !value.bytes().any(|byte| byte == b'/' || byte == 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(unit: &str, credential: &str) -> Request {
        Request {
            unit: unit.to_owned(),
            credential: credential.to_owned(),
        }
    }

    #[test]
    fn the_address_systemd_binds_names_unit_and_credential() {
        assert_eq!(
            parse(Some(
                b"dc3e900c50218f48/unit/tik-backend.service/tik-metio-key"
            )),
            Ok(request("tik-backend.service", "tik-metio-key"))
        );
    }

    #[test]
    fn template_instances_and_short_random_numbers_parse() {
        assert_eq!(
            parse(Some(b"3f/unit/getty@tty1.service/token.txt")),
            Ok(request("getty@tty1.service", "token.txt"))
        );
    }

    #[test]
    fn an_unbound_peer_has_no_request() {
        assert_eq!(parse(None), Err(AddressError::Absent));
    }

    #[test]
    fn addresses_of_another_shape_are_malformed() {
        for name in [
            &b""[..],
            b"dc3e900c50218f48",
            b"dc3e900c50218f48/unit/tik-backend.service",
            b"dc3e900c50218f48/unit/tik-backend.service/",
            b"dc3e900c50218f48/unit/tik-backend.service/a/b",
            b"dc3e900c50218f48/user/tik-backend.service/key",
            b"/unit/tik-backend.service/key",
            b"DC3E900C50218F48/unit/tik-backend.service/key",
            b"dc3e900c50218f48a/unit/tik-backend.service/key",
            b"xyz/unit/tik-backend.service/key",
            b"ab/unit/tik-backend/key",
            b"ab/unit/.service/key",
            b"ab/unit/a@b@c.service/key",
            b"ab/unit/tik backend.service/key",
            b"ab/unit/tik-backend.service/.",
            b"ab/unit/tik-backend.service/..",
            b"ab/unit/tik-backend.service/k\0ey",
            b"ab/unit/tik-backend.service/\xff",
        ] {
            assert_eq!(
                parse(Some(name)),
                Err(AddressError::Malformed),
                "{}",
                name.escape_ascii()
            );
        }
    }

    #[test]
    fn overlong_names_are_malformed() {
        let unit = format!("{}.service", "a".repeat(UNIT_NAME_MAX));
        let name = format!("ab/unit/{unit}/key");
        assert_eq!(parse(Some(name.as_bytes())), Err(AddressError::Malformed));
        let credential = "k".repeat(CREDENTIAL_NAME_MAX + 1);
        let name = format!("ab/unit/a.service/{credential}");
        assert_eq!(parse(Some(name.as_bytes())), Err(AddressError::Malformed));
    }
}
