// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

use std::time::Duration;

use pasejo_protocol::policy::Action;
use pasejo_store::generator::GeneratorError;
use zeroize::Zeroizing;

use crate::cli::{clipboard, i18n, prompts};
use crate::commands::store_op::{
    OpenStore, StoreMutation, clipboard_duration, open_store_fetching, with_store_fetching,
    with_store_fetching_then, with_store_for,
};
use crate::commands::{environment, transfer};
use crate::models::cli::{SecretCommands, SecretCopyArgs, SecretGenerateArgs, SecretMoveArgs};
use crate::models::configuration::{Configuration, DEFAULT_CLIPBOARD_NOTIFY};
use crate::remote::funnel::Fetch;
use crate::secrets;
use crate::secrets::selection::Selection;

pub fn dispatch(
    command: &SecretCommands,
    configuration: &Configuration,
    offline: bool,
) -> anyhow::Result<()> {
    match command {
        SecretCommands::Add(args) => add(
            configuration,
            args.store_selection.store.as_ref(),
            &args.secret_path,
            args.force,
            args.multiline,
            offline,
        ),
        SecretCommands::Audit(args) => audit(
            configuration,
            args.store_selection.store.as_ref(),
            args.secret_path.as_ref(),
            offline,
        ),
        SecretCommands::Copy(args) => copy_command(configuration, args, offline),
        SecretCommands::List(args) => list(
            configuration,
            args.store_selection.store.as_ref(),
            args.tree,
            offline,
        ),
        SecretCommands::Resolve(args) => environment::resolve_from_stdin(
            configuration,
            args.store_selection.store.as_ref(),
            offline,
        ),
        SecretCommands::Show(args) => show(
            configuration,
            args.store_selection.store.as_ref(),
            args.qrcode,
            &args.secret_path,
            &Selection::from_args(args.line, args.skip_lines, args.field.as_deref()),
            args.clip,
            offline,
        ),
        SecretCommands::Move(args) => mv_command(configuration, args, offline),
        SecretCommands::Remove(args) => remove(
            configuration,
            args.store_selection.store.as_ref(),
            args.force,
            &args.secret_path,
            offline,
        ),
        SecretCommands::Generate(args) => generate(configuration, args, offline),
        SecretCommands::Edit(args) => edit(
            configuration,
            args.store_selection.store.as_ref(),
            &args.secret_path,
            offline,
        ),
        SecretCommands::Grep(args) => grep(
            configuration,
            args.store_selection.store.as_ref(),
            &args.search_string,
            args.regex,
            args.show_values,
            offline,
        ),
    }
}

/// Scrubs a plaintext secret displaced by a `BTreeMap::insert`. Every
/// overwrite path (add/copy/mv/edit/generate) hands the displaced
/// value — typically the old password being rotated — through here so
/// it is zeroized rather than dropped as a plain `String`. Call as
/// `scrub_displaced(store.secrets.insert(k, v))`: the `insert` is a
/// method call, so its receiver borrow is two-phase and the value
/// expression (e.g. a `remainder.join` that still reads the store) is
/// allowed during argument evaluation.
fn scrub_displaced(displaced: Option<String>) {
    drop(displaced.map(Zeroizing::new));
}

fn add(
    configuration: &Configuration,
    store_name: Option<&String>,
    secret_path: &str,
    force: bool,
    multiline: bool,
    offline: bool,
) -> anyhow::Result<()> {
    with_store_fetching(
        configuration,
        store_name,
        offline,
        &Fetch::secrets([secret_path]),
        |_, store| {
            if store.secrets.contains_key(secret_path)
                && !force
                && !prompts::get_confirmation_from_user(&i18n::prompt_overwrite_secret())?
            {
                anyhow::bail!(i18n::error_secret_already_exists(secret_path));
            }
            let secret = prompts::read_secret_from_user_input(secret_path, multiline)?;
            scrub_displaced(store.secrets.insert(secret_path.to_owned(), secret));
            i18n::secret_added(secret_path);
            Ok(((), StoreMutation::Modified))
        },
    )
}

fn audit(
    configuration: &Configuration,
    store_name: Option<&String>,
    secret_path: Option<&String>,
    offline: bool,
) -> anyhow::Result<()> {
    with_store_for(
        configuration,
        store_name,
        offline,
        &Fetch::Everything,
        Action::Reveal,
        |_, store| {
            if let Some(secret_path) = secret_path {
                let value = store
                    .secrets
                    .get(secret_path)
                    .ok_or_else(|| anyhow::anyhow!(i18n::error_no_secret_found(secret_path)))?;
                i18n::password_strength(secret_path, audit_score(value));
            } else {
                for (key, value) in &store.secrets {
                    i18n::password_strength(key, audit_score(value));
                }
            }
            Ok(((), StoreMutation::Unchanged))
        },
    )
}

fn audit_score(value: &str) -> f64 {
    use passwords::{analyzer, scorer};
    let password = value
        .lines()
        .find(|line| !line.trim().is_empty())
        .unwrap_or_default();
    scorer::score(&analyzer::analyze(password))
}

/// `copy` within the selected store, or into `--to-store`.
fn copy_command(
    configuration: &Configuration,
    args: &SecretCopyArgs,
    offline: bool,
) -> anyhow::Result<()> {
    let request = transfer::Request {
        entry: transfer::Entry::Secret,
        mode: transfer::Mode::Copy,
        source_path: &args.source_path,
        target_path: &args.target_path,
        force: args.force,
        offline,
    };
    if transfer::across(
        configuration,
        args.store_selection.store.as_ref(),
        args.to_store.as_ref(),
        &request,
    )? {
        return Ok(());
    }
    copy(
        configuration,
        args.store_selection.store.as_ref(),
        args.force,
        &args.source_path,
        &args.target_path,
        offline,
    )
}

fn copy(
    configuration: &Configuration,
    store_name: Option<&String>,
    force: bool,
    source_path: &str,
    target_path: &str,
    offline: bool,
) -> anyhow::Result<()> {
    with_store_fetching(
        configuration,
        store_name,
        offline,
        &Fetch::secrets([source_path, target_path]),
        |_, store| {
            if store.secrets.contains_key(target_path)
                && !force
                && !prompts::get_confirmation_from_user(&i18n::prompt_overwrite_secret())?
            {
                anyhow::bail!(i18n::error_secret_already_exists(target_path));
            }
            let Some(secret) = store.secrets.get(source_path) else {
                anyhow::bail!(i18n::error_no_secret_found(source_path))
            };
            scrub_displaced(
                store
                    .secrets
                    .insert(target_path.to_owned(), secret.to_owned()),
            );
            // A copy is a plain secret: Secret Service lookups keep finding
            // only the original.
            store.secret_service.remove(target_path);
            i18n::secret_copied(source_path, target_path);
            Ok(((), StoreMutation::Modified))
        },
    )
}

/// `mv` within the selected store, or into `--to-store`.
fn mv_command(
    configuration: &Configuration,
    args: &SecretMoveArgs,
    offline: bool,
) -> anyhow::Result<()> {
    let request = transfer::Request {
        entry: transfer::Entry::Secret,
        mode: transfer::Mode::Move,
        source_path: &args.current_path,
        target_path: &args.new_path,
        force: args.force,
        offline,
    };
    if transfer::across(
        configuration,
        args.store_selection.store.as_ref(),
        args.to_store.as_ref(),
        &request,
    )? {
        return Ok(());
    }
    mv(
        configuration,
        args.store_selection.store.as_ref(),
        args.force,
        &args.current_path,
        &args.new_path,
        offline,
    )
}

fn mv(
    configuration: &Configuration,
    store_name: Option<&String>,
    force: bool,
    current_path: &str,
    new_path: &str,
    offline: bool,
) -> anyhow::Result<()> {
    with_store_fetching(
        configuration,
        store_name,
        offline,
        &Fetch::secrets([current_path, new_path]),
        |_, store| {
            if store.secrets.contains_key(new_path)
                && !force
                && !prompts::get_confirmation_from_user(&i18n::prompt_overwrite_secret())?
            {
                anyhow::bail!(i18n::error_secret_already_exists(new_path));
            }
            let Some(secret) = store.secrets.remove(current_path) else {
                anyhow::bail!(i18n::error_no_secret_found(current_path))
            };
            scrub_displaced(store.secrets.insert(new_path.to_owned(), secret));
            store.secret_service.remove(new_path);
            if let Some(meta) = store.secret_service.remove(current_path) {
                store.secret_service.insert(new_path.to_owned(), meta);
            }
            i18n::secret_moved(current_path, new_path);
            Ok(((), StoreMutation::Modified))
        },
    )
}

fn list(
    configuration: &Configuration,
    store_name: Option<&String>,
    tree: bool,
    offline: bool,
) -> anyhow::Result<()> {
    with_store_fetching(
        configuration,
        store_name,
        offline,
        &Fetch::Names,
        |registration, store| {
            if tree {
                print!(
                    "{}",
                    secrets::format_as_tree(&registration.name, &store.secret_names_as_list())
                );
            } else {
                for secret in store.secret_names_as_list() {
                    println!("{secret}");
                }
            }
            Ok(((), StoreMutation::Unchanged))
        },
    )
}

fn remove(
    configuration: &Configuration,
    store_name: Option<&String>,
    force: bool,
    secret_path: &str,
    offline: bool,
) -> anyhow::Result<()> {
    with_store_fetching(
        configuration,
        store_name,
        offline,
        &Fetch::Names,
        |_, store| {
            if store.secrets.contains_key(secret_path)
                && !force
                && !prompts::get_confirmation_from_user(&i18n::prompt_remove_secret())?
            {
                anyhow::bail!(i18n::error_not_allowed_to_remove_secret(secret_path));
            }
            let Some(removed) = store.secrets.remove(secret_path) else {
                anyhow::bail!(i18n::error_no_secret_found(secret_path))
            };
            drop(Zeroizing::new(removed));
            store.secret_service.remove(secret_path);
            i18n::secret_removed(secret_path);
            Ok(((), StoreMutation::Modified))
        },
    )
}

fn show(
    configuration: &Configuration,
    store_name: Option<&String>,
    qrcode: bool,
    secret_path: &str,
    selection: &Selection,
    clip: bool,
    offline: bool,
) -> anyhow::Result<()> {
    let OpenStore {
        lock,
        store,
        remote,
        ..
    } = open_store_fetching(
        configuration,
        store_name,
        offline,
        &Fetch::secrets([secret_path]),
        Some(if clip { Action::Copy } else { Action::Print }),
    )?;
    let Some(decrypted_text) = store.secrets.get(secret_path) else {
        anyhow::bail!(i18n::error_no_secret_found(secret_path))
    };
    let text_to_show = match (selection.extract(decrypted_text), selection) {
        (Some(text), _) => text,
        (None, Selection::Field(key)) => {
            anyhow::bail!(i18n::error_no_field_found(secret_path, key))
        }
        // A line outside the secret shows as empty, like an empty line.
        (None, _) => Zeroizing::new(String::new()),
    };
    let duration = clipboard_duration(configuration, remote.as_deref());
    drop(store);
    drop(remote);
    drop(lock);
    if qrcode {
        i18n::secret_show_as_qrcode(secret_path);
        qr2term::print_qr(text_to_show.as_str())?;
    } else if clip {
        place_in_clipboard(configuration, secret_path, text_to_show.as_str(), duration)?();
    } else {
        i18n::secret_show_as_text(secret_path);
        println!("{}", text_to_show.as_str());
    }
    Ok(())
}

fn generate(
    configuration: &Configuration,
    args: &SecretGenerateArgs,
    offline: bool,
) -> anyhow::Result<()> {
    let secret_path = args.secret_path.as_str();
    let (force, inplace, clip) = (args.force, args.inplace, args.clip);
    let options = args.password_options();
    let mut hold = None;
    let generated = with_store_fetching_then(
        configuration,
        args.store_selection.store.as_ref(),
        offline,
        &Fetch::secrets([secret_path]),
        clip.then_some(Action::Copy),
        |_, store| {
            if store.secrets.contains_key(secret_path)
                && !force
                && !inplace
                && !prompts::get_confirmation_from_user(&i18n::prompt_overwrite_secret())?
            {
                anyhow::bail!(i18n::error_secret_already_exists_overwrite_or_inplace(
                    secret_path
                ));
            }

            let secret = options
                .generate()
                .map_err(|error| anyhow::anyhow!(localize_generator_error(error)))?;

            if inplace {
                if let Some(current_value) = store.secrets.get(secret_path) {
                    let mut remainder = current_value.lines().skip(1).collect::<Vec<&str>>();
                    remainder.splice(..0, vec![secret.as_str()]);
                    scrub_displaced(
                        store
                            .secrets
                            .insert(secret_path.to_owned(), remainder.join("\n")),
                    );
                } else {
                    scrub_displaced(
                        store
                            .secrets
                            .insert(secret_path.to_owned(), secret.to_string()),
                    );
                }
            } else {
                scrub_displaced(
                    store
                        .secrets
                        .insert(secret_path.to_owned(), secret.to_string()),
                );
            }

            i18n::secret_generated(secret_path);
            Ok((secret, StoreMutation::Modified))
        },
        |generated, remote| {
            if clip {
                let duration = clipboard_duration(configuration, remote);
                hold = Some(place_in_clipboard(
                    configuration,
                    secret_path,
                    generated.as_str(),
                    duration,
                )?);
            }
            Ok(())
        },
    );
    // The hold runs after the push hooks, so a sync does not wait for the
    // clipboard timeout, and also after a failed push, so the password
    // stays in the clipboard for its full time.
    if let Some(hold) = hold {
        hold();
    }
    generated.map(drop)
}

/// Logs the copy of `secret_path` and places `text` in the clipboard. The
/// returned function holds it there until `duration` expires or the user
/// presses Ctrl-C, and then clears it; it blocks, so callers run it after
/// releasing the store lock.
fn place_in_clipboard(
    configuration: &Configuration,
    secret_path: &str,
    text: &str,
    duration: Duration,
) -> anyhow::Result<impl FnOnce() + use<>> {
    let notify = configuration
        .clipboard_notify
        .unwrap_or(DEFAULT_CLIPBOARD_NOTIFY);
    i18n::secret_copy_into_clipboard(secret_path, &duration);
    let session = clipboard::place_secret_in_clipboard(text)?;
    Ok(move || session.hold_until_cleared(duration, notify))
}

fn localize_generator_error(error: GeneratorError) -> String {
    match error {
        GeneratorError::LengthZero => i18n::error_password_length_zero(),
        GeneratorError::LengthTooShort => i18n::error_password_length_too_short(),
        GeneratorError::NoCharacterKinds => i18n::error_password_no_character_kinds(),
        GeneratorError::Refused(reason) => i18n::error_password_generation_failed(reason),
    }
}

fn edit(
    configuration: &Configuration,
    store_name: Option<&String>,
    secret_path: &str,
    offline: bool,
) -> anyhow::Result<()> {
    with_store_for(
        configuration,
        store_name,
        offline,
        &Fetch::secrets([secret_path]),
        Action::Reveal,
        |_, store| {
            let Some(current_value) = store.secrets.get(secret_path) else {
                anyhow::bail!(i18n::error_secret_does_not_exist_for_edit(secret_path));
            };
            let Some(secret) = prompts::edit_secret(secret_path, current_value)? else {
                i18n::secret_unchanged(secret_path);
                return Ok(((), StoreMutation::Unchanged));
            };
            scrub_displaced(store.secrets.insert(secret_path.to_owned(), secret));
            i18n::secret_edited(secret_path);
            Ok(((), StoreMutation::Modified))
        },
    )
}

enum Pattern<'a> {
    Substring(&'a str),
    Regex(regex::Regex),
}

impl<'a> Pattern<'a> {
    fn new(needle: &'a str, use_regex: bool) -> anyhow::Result<Self> {
        if use_regex {
            Ok(Self::Regex(regex::Regex::new(needle)?))
        } else {
            Ok(Self::Substring(needle))
        }
    }

    fn matches(&self, value: &str) -> bool {
        match self {
            Self::Substring(needle) => value.contains(needle),
            Self::Regex(re) => re.is_match(value),
        }
    }
}

fn grep(
    configuration: &Configuration,
    store_name: Option<&String>,
    search_string: &str,
    regex: bool,
    show_values: bool,
    offline: bool,
) -> anyhow::Result<()> {
    let action = if show_values {
        Action::Print
    } else {
        Action::Reveal
    };
    with_store_for(
        configuration,
        store_name,
        offline,
        &Fetch::Everything,
        action,
        |_, store| {
            let pattern = Pattern::new(search_string, regex)?;
            for (key, value) in &store.secrets {
                if pattern.matches(value) {
                    if show_values {
                        i18n::secret_search_match(key, value);
                    } else {
                        println!("{key}");
                    }
                }
            }
            Ok(((), StoreMutation::Unchanged))
        },
    )
}

#[cfg(test)]
mod tests {
    use pasejo_store::generator::PasswordOptions;

    use super::{Pattern, audit_score, localize_generator_error};
    use crate::cli::i18n;

    #[test]
    fn localize_generator_error_translates_every_refusal() {
        crate::cli::i18n::init_for_tests();
        for (options, expected) in [
            (
                PasswordOptions {
                    length: 0,
                    ..PasswordOptions::DEFAULT
                },
                i18n::error_password_length_zero(),
            ),
            (
                PasswordOptions {
                    length: 2,
                    ..PasswordOptions::DEFAULT
                },
                i18n::error_password_length_too_short(),
            ),
            (
                PasswordOptions {
                    numbers: false,
                    lowercase_letters: false,
                    uppercase_letters: false,
                    symbols: false,
                    spaces: false,
                    ..PasswordOptions::DEFAULT
                },
                i18n::error_password_no_character_kinds(),
            ),
        ] {
            let Err(error) = options.generate() else {
                panic!("generated a password from {options:?}");
            };
            assert_eq!(localize_generator_error(error), expected);
        }
    }

    #[test]
    fn audit_score_ignores_metadata_lines() {
        assert!(
            (audit_score("hunter2\nlogin: alice\nurl: https://example.com")
                - audit_score("hunter2"))
            .abs()
                < f64::EPSILON
        );
    }

    #[test]
    fn audit_score_uses_the_first_non_blank_line() {
        assert!((audit_score("\n  \nhunter2\nnote") - audit_score("hunter2")).abs() < f64::EPSILON);
    }

    #[test]
    fn pattern_substring_matches_when_value_contains_needle() {
        let pattern = Pattern::new("foo", false).unwrap();
        assert!(pattern.matches("hello foo world"));
        assert!(pattern.matches("foo"));
        assert!(pattern.matches("foobar"));
    }

    #[test]
    fn pattern_substring_does_not_match_when_value_lacks_needle() {
        let pattern = Pattern::new("foo", false).unwrap();
        assert!(!pattern.matches("bar"));
        assert!(!pattern.matches(""));
    }

    #[test]
    fn pattern_substring_is_case_sensitive() {
        let pattern = Pattern::new("Foo", false).unwrap();
        assert!(pattern.matches("Foobar"));
        assert!(!pattern.matches("foobar"));
    }

    #[test]
    fn pattern_substring_treats_regex_metacharacters_as_literal() {
        let pattern = Pattern::new("[abc].*", false).unwrap();
        assert!(pattern.matches("prefix [abc].* suffix"));
        assert!(!pattern.matches("a"));
    }

    #[test]
    fn pattern_substring_with_empty_needle_matches_everything() {
        let pattern = Pattern::new("", false).unwrap();
        assert!(pattern.matches("anything"));
        assert!(pattern.matches(""));
    }

    #[test]
    fn pattern_regex_matches_when_value_matches() {
        let pattern = Pattern::new(r"^foo\d+$", true).unwrap();
        assert!(pattern.matches("foo123"));
        assert!(pattern.matches("foo0"));
    }

    #[test]
    fn pattern_regex_does_not_match_when_value_does_not_match() {
        let pattern = Pattern::new(r"^foo\d+$", true).unwrap();
        assert!(!pattern.matches("foo"));
        assert!(!pattern.matches("foobar"));
        assert!(!pattern.matches("123foo"));
    }

    #[test]
    fn pattern_regex_is_case_sensitive_by_default() {
        let pattern = Pattern::new("foo", true).unwrap();
        assert!(pattern.matches("foobar"));
        assert!(!pattern.matches("FOOBAR"));
    }

    #[test]
    fn pattern_regex_dot_matches_any_char() {
        let pattern = Pattern::new("f.o", true).unwrap();
        assert!(pattern.matches("foo"));
        assert!(pattern.matches("fXo"));
        assert!(!pattern.matches("fo"));
    }

    #[test]
    fn pattern_regex_invalid_returns_error() {
        assert!(Pattern::new("[unclosed", true).is_err());
        assert!(Pattern::new("(", true).is_err());
    }

    #[test]
    fn pattern_substring_with_invalid_regex_chars_does_not_error() {
        // In substring mode regex syntax is irrelevant — every input is a
        // literal needle.
        assert!(Pattern::new("[unclosed", false).is_ok());
        assert!(Pattern::new("(", false).is_ok());
    }
}
