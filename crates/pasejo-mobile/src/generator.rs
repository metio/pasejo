// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! The password generator of the apps, which follows the rules and defaults
//! of the CLI's `secret generate` through `pasejo_store::generator`.

use pasejo_store::generator::{self, GeneratorError};

use crate::error::{MobileError, PasswordRefusal};

/// The rules a generated password follows; see
/// [`pasejo_store::generator::PasswordOptions`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Record)]
#[allow(clippy::struct_excessive_bools)]
pub struct PasswordOptions {
    pub length: u32,
    pub numbers: bool,
    pub lowercase_letters: bool,
    pub uppercase_letters: bool,
    pub symbols: bool,
    pub spaces: bool,
    pub exclude_similar_characters: bool,
    pub strict: bool,
}

impl From<generator::PasswordOptions> for PasswordOptions {
    fn from(options: generator::PasswordOptions) -> Self {
        Self {
            length: u32::try_from(options.length).unwrap_or(u32::MAX),
            numbers: options.numbers,
            lowercase_letters: options.lowercase_letters,
            uppercase_letters: options.uppercase_letters,
            symbols: options.symbols,
            spaces: options.spaces,
            exclude_similar_characters: options.exclude_similar_characters,
            strict: options.strict,
        }
    }
}

impl From<PasswordOptions> for generator::PasswordOptions {
    fn from(options: PasswordOptions) -> Self {
        Self {
            length: usize::try_from(options.length).unwrap_or(usize::MAX),
            numbers: options.numbers,
            lowercase_letters: options.lowercase_letters,
            uppercase_letters: options.uppercase_letters,
            symbols: options.symbols,
            spaces: options.spaces,
            exclude_similar_characters: options.exclude_similar_characters,
            strict: options.strict,
        }
    }
}

impl From<GeneratorError> for PasswordRefusal {
    fn from(error: GeneratorError) -> Self {
        match error {
            GeneratorError::LengthZero => Self::LengthZero,
            GeneratorError::LengthTooShort => Self::LengthTooShort,
            GeneratorError::NoCharacterKinds => Self::NoCharacterKinds,
            GeneratorError::Refused(_) => Self::Refused,
        }
    }
}

/// The defaults of the CLI's `secret generate`.
#[uniffi::export]
#[must_use]
pub fn password_defaults() -> PasswordOptions {
    generator::PasswordOptions::DEFAULT.into()
}

/// One password following `options`, as UTF-8 bytes the app fills with
/// zeros once it no longer needs them.
///
/// # Errors
///
/// [`MobileError::Password`] naming the rule the options break.
#[uniffi::export]
pub fn generate_password(options: PasswordOptions) -> Result<Vec<u8>, MobileError> {
    generator::PasswordOptions::from(options)
        .generate()
        .map(|password| password.as_bytes().to_vec())
        .map_err(|error| PasswordRefusal::from(error).into())
}

#[cfg(test)]
mod tests {
    use pasejo_store::generator;

    use super::{PasswordOptions, generate_password, password_defaults};
    use crate::error::{MobileError, PasswordRefusal};

    fn refusal(options: PasswordOptions) -> Option<PasswordRefusal> {
        match generate_password(options) {
            Err(MobileError::Password { refusal }) => Some(refusal),
            _ => None,
        }
    }

    #[test]
    fn defaults_are_the_shared_defaults() {
        assert_eq!(
            generator::PasswordOptions::from(password_defaults()),
            generator::PasswordOptions::DEFAULT
        );
    }

    #[test]
    fn generate_password_respects_the_length() {
        let options = PasswordOptions {
            length: 40,
            ..password_defaults()
        };
        assert_eq!(
            generate_password(options)
                .map(|password| String::from_utf8_lossy(&password).chars().count()),
            Ok(40)
        );
    }

    #[test]
    fn generate_password_honours_each_kind() {
        let options = PasswordOptions {
            length: 30,
            numbers: true,
            lowercase_letters: false,
            uppercase_letters: false,
            ..password_defaults()
        };
        let password =
            String::from_utf8(generate_password(options).unwrap_or_default()).unwrap_or_default();
        assert_eq!(password.chars().count(), 30);
        assert!(password.chars().all(|c| c.is_ascii_digit()), "{password:?}");
    }

    #[test]
    fn generate_password_names_a_zero_length() {
        let options = PasswordOptions {
            length: 0,
            ..password_defaults()
        };
        assert_eq!(refusal(options), Some(PasswordRefusal::LengthZero));
    }

    #[test]
    fn generate_password_names_options_without_a_kind() {
        let options = PasswordOptions {
            numbers: false,
            lowercase_letters: false,
            uppercase_letters: false,
            symbols: false,
            spaces: false,
            ..password_defaults()
        };
        assert_eq!(refusal(options), Some(PasswordRefusal::NoCharacterKinds));
    }

    #[test]
    fn generate_password_names_a_length_too_short_for_strict() {
        let options = PasswordOptions {
            length: 2,
            ..password_defaults()
        };
        assert_eq!(refusal(options), Some(PasswordRefusal::LengthTooShort));
    }
}
