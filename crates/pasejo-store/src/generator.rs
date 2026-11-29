// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! The password generator of `secret generate` and of the apps. Both read
//! their defaults from [`PasswordOptions::DEFAULT`], so a password generated
//! with default options follows the same rules everywhere.

use zeroize::Zeroizing;

/// The rules a generated password follows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)]
pub struct PasswordOptions {
    /// The number of characters.
    pub length: usize,
    /// Digits may appear, and must when `strict` is set.
    pub numbers: bool,
    /// Lowercase letters may appear, and must when `strict` is set.
    pub lowercase_letters: bool,
    /// Uppercase letters may appear, and must when `strict` is set.
    pub uppercase_letters: bool,
    /// Symbols may appear, and must when `strict` is set.
    pub symbols: bool,
    /// Spaces may appear, and must when `strict` is set.
    pub spaces: bool,
    /// Leaves out characters that are easily mistaken for one another,
    /// ``iI1loO0"'`|``.
    pub exclude_similar_characters: bool,
    /// Every enabled kind of character appears at least once.
    pub strict: bool,
}

/// Why the options produce no password.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum GeneratorError {
    #[error("the password length must not be 0")]
    LengthZero,
    /// `strict` requires more kinds of character than the length holds.
    #[error("the password length is too short for the required character kinds")]
    LengthTooShort,
    #[error("at least one kind of character must be enabled")]
    NoCharacterKinds,
    /// The underlying generator refused the options for a reason the checks
    /// above do not name; its English text is kept for diagnostics.
    #[error("cannot generate a password: {0}")]
    Refused(&'static str),
}

impl PasswordOptions {
    /// The defaults of `secret generate` and of the apps.
    pub const DEFAULT: Self = Self {
        length: 25,
        numbers: true,
        lowercase_letters: true,
        uppercase_letters: true,
        symbols: false,
        spaces: false,
        exclude_similar_characters: true,
        strict: true,
    };

    /// The number of enabled kinds of character.
    #[must_use]
    pub fn kinds(&self) -> usize {
        [
            self.numbers,
            self.lowercase_letters,
            self.uppercase_letters,
            self.symbols,
            self.spaces,
        ]
        .into_iter()
        .filter(|enabled| *enabled)
        .count()
    }

    /// Checks that the options can produce a password.
    ///
    /// # Errors
    ///
    /// The first rule the options break, in the order length, kinds,
    /// strictness.
    pub fn check(&self) -> Result<(), GeneratorError> {
        if self.length == 0 {
            Err(GeneratorError::LengthZero)
        } else if self.kinds() == 0 {
            Err(GeneratorError::NoCharacterKinds)
        } else if self.strict && self.length < self.kinds() {
            Err(GeneratorError::LengthTooShort)
        } else {
            Ok(())
        }
    }

    /// Generates one password from a cryptographically secure random source.
    ///
    /// # Errors
    ///
    /// When [`Self::check`] refuses the options.
    pub fn generate(&self) -> Result<Zeroizing<String>, GeneratorError> {
        self.check()?;
        passwords::PasswordGenerator {
            length: self.length,
            numbers: self.numbers,
            lowercase_letters: self.lowercase_letters,
            uppercase_letters: self.uppercase_letters,
            symbols: self.symbols,
            spaces: self.spaces,
            exclude_similar_characters: self.exclude_similar_characters,
            strict: self.strict,
        }
        .generate_one()
        .map(Zeroizing::new)
        .map_err(GeneratorError::Refused)
    }
}

impl Default for PasswordOptions {
    fn default() -> Self {
        Self::DEFAULT
    }
}

#[cfg(test)]
mod tests {
    use super::{GeneratorError, PasswordOptions};

    const SIMILAR: &str = "iI1loO0\"'`|";

    fn only(class: fn(&mut PasswordOptions)) -> PasswordOptions {
        let mut options = PasswordOptions {
            numbers: false,
            lowercase_letters: false,
            uppercase_letters: false,
            symbols: false,
            spaces: false,
            ..PasswordOptions::DEFAULT
        };
        class(&mut options);
        options
    }

    fn generated(options: &PasswordOptions) -> String {
        options
            .generate()
            .map_or_else(|_| String::new(), |password| password.to_string())
    }

    #[test]
    fn generate_respects_the_length() {
        for length in [1, 8, 25, 100] {
            let options = PasswordOptions {
                length,
                strict: false,
                ..PasswordOptions::DEFAULT
            };
            assert_eq!(generated(&options).chars().count(), length);
        }
    }

    #[test]
    fn generate_with_defaults_has_the_default_length() {
        assert_eq!(
            generated(&PasswordOptions::default()).chars().count(),
            PasswordOptions::DEFAULT.length
        );
    }

    #[test]
    fn generate_uses_only_the_enabled_kind() {
        type Enable = fn(&mut PasswordOptions);
        type Belongs = fn(char) -> bool;
        let cases: [(Enable, Belongs); 5] = [
            (|options| options.numbers = true, |c| c.is_ascii_digit()),
            (
                |options| options.lowercase_letters = true,
                |c| c.is_ascii_lowercase(),
            ),
            (
                |options| options.uppercase_letters = true,
                |c| c.is_ascii_uppercase(),
            ),
            (
                |options| options.symbols = true,
                |c| c.is_ascii_punctuation(),
            ),
            (|options| options.spaces = true, |c| c == ' '),
        ];
        for (enable, belongs) in cases {
            let password = generated(&only(enable));
            assert_eq!(password.chars().count(), PasswordOptions::DEFAULT.length);
            assert!(password.chars().all(belongs), "{password:?}");
        }
    }

    #[test]
    fn generate_leaves_out_disabled_kinds() {
        let options = PasswordOptions {
            numbers: false,
            uppercase_letters: false,
            length: 200,
            ..PasswordOptions::DEFAULT
        };
        let password = generated(&options);
        assert!(!password.chars().any(|c| c.is_ascii_digit()));
        assert!(!password.chars().any(|c| c.is_ascii_uppercase()));
        assert!(!password.contains(' '));
        assert!(!password.chars().any(|c| c.is_ascii_punctuation()));
    }

    #[test]
    fn generate_excludes_similar_characters_when_asked() {
        let options = PasswordOptions {
            symbols: true,
            length: 500,
            ..PasswordOptions::DEFAULT
        };
        let password = generated(&options);
        assert!(
            !password.chars().any(|c| SIMILAR.contains(c)),
            "{password:?}"
        );
    }

    #[test]
    fn strict_generates_every_enabled_kind() {
        let options = PasswordOptions {
            length: 5,
            symbols: true,
            spaces: true,
            ..PasswordOptions::DEFAULT
        };
        for _ in 0..50 {
            let password = generated(&options);
            assert!(password.chars().any(|c| c.is_ascii_digit()), "{password:?}");
            assert!(
                password.chars().any(|c| c.is_ascii_lowercase()),
                "{password:?}"
            );
            assert!(
                password.chars().any(|c| c.is_ascii_uppercase()),
                "{password:?}"
            );
            assert!(
                password.chars().any(|c| c.is_ascii_punctuation()),
                "{password:?}"
            );
            assert!(password.contains(' '), "{password:?}");
        }
    }

    #[test]
    fn generate_refuses_a_zero_length() {
        let options = PasswordOptions {
            length: 0,
            ..PasswordOptions::DEFAULT
        };
        assert_eq!(options.generate(), Err(GeneratorError::LengthZero));
    }

    #[test]
    fn generate_refuses_options_without_a_kind() {
        assert_eq!(
            only(|_| {}).generate(),
            Err(GeneratorError::NoCharacterKinds)
        );
    }

    #[test]
    fn strict_refuses_a_length_below_the_number_of_kinds() {
        let options = PasswordOptions {
            length: 2,
            ..PasswordOptions::DEFAULT
        };
        assert_eq!(options.generate(), Err(GeneratorError::LengthTooShort));
        let lenient = PasswordOptions {
            strict: false,
            ..options
        };
        assert_eq!(generated(&lenient).chars().count(), 2);
    }
}
