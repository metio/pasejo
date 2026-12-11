// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! `secret resolve` and `exec`: values from secrets, bound to environment
//! variable names.

use std::collections::BTreeMap;
use std::io::{self, IsTerminal, Read, Write};
use std::process::{Command, ExitStatus, Stdio};
use std::thread;

use anyhow::{Context, Result};
use pasejo_protocol::policy::Action;
use zeroize::Zeroizing;

use crate::cli::i18n;
use crate::cli::redact::{Coverage, MIN_REDACTED_LEN, RELIABLE_REDACTED_LEN, Redactor, coverage};
use crate::commands::store_op::{Prompts, StoreMutation, require_store, with_store_prompting};
use crate::models::cli::ExecArgs;
use crate::models::configuration::Configuration;
use crate::models::environment::{SecretReference, collect_assignments, parse_references};
use crate::models::password_store::PasswordStore;
use crate::remote::funnel::Fetch;
use crate::secrets::selection::Selection;

/// Values keyed by the caller's names (variable names for `exec`). Each
/// value is wiped when the map drops.
pub type ResolvedValues = BTreeMap<String, Zeroizing<String>>;

/// Values keyed by the caller's names, `None` where the secret, line or
/// field does not exist.
pub type LookedUpValues = BTreeMap<String, Option<Zeroizing<String>>>;

/// The part of a reference that does not exist.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Missing {
    Secret,
    Line,
    Field,
}

/// How `secret resolve` and `exec` read identities that need the user. age
/// writes its prompts to stderr and reads the answers from the terminal, so
/// the terminal prompts apply only while stderr is one. stdin does not
/// decide: `secret resolve` reads its references from it, and age never
/// reads an answer from it. Without a terminal on stderr every request goes
/// to pinentry, which keeps a program that started pasejo with captured
/// streams from waiting on a prompt nobody sees, or on the controlling
/// terminal it shares with pasejo.
fn prompts_for_standard_streams() -> Prompts {
    if io::stderr().is_terminal() {
        Prompts::Terminal
    } else {
        Prompts::PinentryWithPassphrases
    }
}

/// Resolves every reference, decrypting each store once and running its
/// pull hooks as any read does. References without a store use
/// `default_store`, else the store `--store` would select by default. Stores
/// are opened one after another, each under its own lock, so the result is
/// all values or an error naming the first reference that failed.
/// Identities are read as [`prompts_for_standard_streams`] decides.
pub fn resolve(
    configuration: &Configuration,
    references: &BTreeMap<String, SecretReference>,
    default_store: Option<&String>,
    offline: bool,
) -> Result<ResolvedValues> {
    let mut values = ResolvedValues::new();
    lookup_each(
        configuration,
        references,
        default_store,
        offline,
        prompts_for_standard_streams(),
        |variable, reference, value| {
            let value = value.map_err(|missing| {
                missing_error(reference, missing).context(i18n::error_value_unresolved(variable))
            })?;
            values.insert(variable.clone(), value);
            Ok(())
        },
    )?;
    Ok(values)
}

/// Looks up every reference like [`resolve`], with identities read as
/// `prompts` allows, and reports a missing secret, line or field as `None`
/// instead of failing. Every other failure still fails the whole lookup.
pub fn look_up(
    configuration: &Configuration,
    references: &BTreeMap<String, SecretReference>,
    default_store: Option<&String>,
    offline: bool,
    prompts: Prompts,
) -> Result<LookedUpValues> {
    let mut values = LookedUpValues::new();
    lookup_each(
        configuration,
        references,
        default_store,
        offline,
        prompts,
        |variable, _, value| {
            values.insert(variable.clone(), value.ok());
            Ok(())
        },
    )?;
    Ok(values)
}

/// Opens each store the references name once, in name order, and hands
/// every reference's value or the part that is missing to `found`. An error
/// from `found` stops before the next store is opened.
fn lookup_each<F>(
    configuration: &Configuration,
    references: &BTreeMap<String, SecretReference>,
    default_store: Option<&String>,
    offline: bool,
    prompts: Prompts,
    mut found: F,
) -> Result<()>
where
    F: FnMut(
        &String,
        &SecretReference,
        std::result::Result<Zeroizing<String>, Missing>,
    ) -> Result<()>,
{
    let mut by_store: BTreeMap<String, Vec<(&String, &SecretReference)>> = BTreeMap::new();
    for (variable, reference) in references {
        let store_name = reference.store.as_ref().or(default_store);
        let registration = require_store(configuration, store_name)
            .with_context(|| i18n::error_value_unresolved(variable))?;
        by_store
            .entry(registration.name.clone())
            .or_default()
            .push((variable, reference));
    }

    for (store_name, entries) in &by_store {
        let fetch = Fetch::secrets(
            entries
                .iter()
                .map(|(_, reference)| reference.secret.as_str()),
        );
        let looked_up = with_store_prompting(
            configuration,
            Some(store_name),
            offline,
            &fetch,
            Action::Reveal,
            prompts,
            |_, store| {
                let looked_up = entries
                    .iter()
                    .map(|(variable, reference)| (*variable, *reference, select(store, reference)))
                    .collect::<Vec<_>>();
                Ok((looked_up, StoreMutation::Unchanged))
            },
        )?;
        for (variable, reference, value) in looked_up {
            found(variable, reference, value)?;
        }
    }
    Ok(())
}

/// The value `reference` selects, or the part of it that is missing.
fn select(
    store: &PasswordStore,
    reference: &SecretReference,
) -> std::result::Result<Zeroizing<String>, Missing> {
    let secret = store
        .secrets
        .get(&reference.secret)
        .ok_or(Missing::Secret)?;
    match (reference.selection.extract(secret), &reference.selection) {
        (Some(value), _) => Ok(value),
        (None, Selection::Field(_)) => Err(Missing::Field),
        (None, Selection::Line(_)) => Err(Missing::Line),
        // Selecting all of a secret, or its remainder, always yields text.
        (None, Selection::All | Selection::SkipFirst(_)) => Ok(Zeroizing::new(String::new())),
    }
}

/// A missing line or field is an error for [`resolve`], unlike in `secret
/// show`: an empty variable would pass for a real value in the command that
/// reads it.
fn missing_error(reference: &SecretReference, missing: Missing) -> anyhow::Error {
    match (missing, &reference.selection) {
        (Missing::Field, Selection::Field(key)) => {
            anyhow::anyhow!(i18n::error_no_field_found(&reference.secret, key))
        }
        (Missing::Line, Selection::Line(line)) => anyhow::anyhow!(i18n::error_no_line_found(
            &reference.secret,
            &line.to_string()
        )),
        _ => anyhow::anyhow!(i18n::error_no_secret_found(&reference.secret)),
    }
}

/// `secret resolve`: reads a JSON object of references from stdin and
/// prints a JSON object of the same names with their values.
pub fn resolve_from_stdin(
    configuration: &Configuration,
    default_store: Option<&String>,
    offline: bool,
) -> Result<()> {
    let mut input = String::new();
    io::stdin()
        .read_to_string(&mut input)
        .context(i18n::error_resolve_input_invalid())?;
    let references = parse_references(&input).context(i18n::error_resolve_input_invalid())?;
    let values = resolve(configuration, &references, default_store, offline)?;
    let printable: BTreeMap<&str, &str> = values
        .iter()
        .map(|(variable, value)| (variable.as_str(), value.as_str()))
        .collect();
    let mut stdout = io::stdout().lock();
    serde_json::to_writer(&mut stdout, &printable)?;
    writeln!(stdout)?;
    stdout.flush()?;
    Ok(())
}

/// Whether `exec` replaces the values in the command's output. `--redact`
/// and `--no-redact` decide when given. Otherwise output is redacted when
/// pasejo's stdout is not a terminal: redirected or piped stdout is where
/// output gets kept (a log, a CI job, a pipe into another program), while a
/// terminal on stdout is a person watching, and the command keeps that
/// terminal for itself, which interactive programs need. stderr does not
/// decide: redacting means piping both streams, and stdout would lose its
/// terminal whenever only stderr is redirected. Redaction always covers
/// both streams.
const fn redacts(redact: bool, no_redact: bool, stdout_is_terminal: bool) -> bool {
    if redact {
        true
    } else if no_redact {
        false
    } else {
        !stdout_is_terminal
    }
}

/// `exec`: resolves the assignments, then runs the command with the values
/// added to the inherited environment. Without redaction (see [`redacts`]),
/// Unix replaces this process with the command, so the exit status, signals
/// and the terminal belong to the command alone. With redaction, or on
/// Windows, the command runs as a child and pasejo exits with its status.
pub fn exec(configuration: &Configuration, args: &ExecArgs, offline: bool) -> Result<()> {
    let references = collect_assignments(args.env.iter().chain(&args.env_field))?;
    let values = resolve(
        configuration,
        &references,
        args.store_selection.store.as_ref(),
        offline,
    )?;
    let Some((program, arguments)) = args.command.split_first() else {
        return Ok(());
    };
    let mut command = Command::new(program);
    command.args(arguments);
    for (variable, value) in &values {
        command.env(variable, value.as_str());
    }

    let status = if redacts(args.redact, args.no_redact, io::stdout().is_terminal()) {
        run_redacted(command, &values)
            .with_context(|| i18n::error_failed_to_run_command(program))?
    } else {
        drop(values);
        run(command).with_context(|| i18n::error_failed_to_run_command(program))?
    };
    exit_like(status)
}

#[cfg(unix)]
fn run(mut command: Command) -> io::Result<ExitStatus> {
    use std::os::unix::process::CommandExt;
    // Only returns when the command could not be started.
    Err(command.exec())
}

#[cfg(not(unix))]
fn run(mut command: Command) -> io::Result<ExitStatus> {
    command.status()
}

/// Runs the command with its stdout and stderr piped through a
/// [`Redactor`], one thread per stream. Stdin stays the terminal's.
fn run_redacted(mut command: Command, values: &ResolvedValues) -> io::Result<ExitStatus> {
    for (variable, value) in values {
        match coverage(value) {
            Coverage::NotRedacted => {
                i18n::exec_value_too_short_to_redact(variable, &MIN_REDACTED_LEN.to_string());
            }
            Coverage::Short => {
                i18n::exec_value_short_may_match_other_output(
                    variable,
                    &RELIABLE_REDACTED_LEN.to_string(),
                );
            }
            Coverage::Reliable => {}
        }
    }
    let redactor = Redactor::new(
        values
            .iter()
            .map(|(variable, value)| (value.as_str(), format!("${{{variable}}}"))),
    );
    let mut child = command
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    drop(command);
    let child_stdout = child.stdout.take();
    let child_stderr = child.stderr.take();
    thread::scope(|scope| {
        let redactor = &redactor;
        let stdout =
            child_stdout.map(|pipe| scope.spawn(move || redactor.copy(pipe, io::stdout())));
        let stderr =
            child_stderr.map(|pipe| scope.spawn(move || redactor.copy(pipe, io::stderr())));
        let status = child.wait();
        for copier in [stdout, stderr].into_iter().flatten() {
            // A closed stdout of our own ends the copy early; the command's
            // exit status still decides how pasejo exits.
            let _ = copier.join();
        }
        status
    })
}

/// Exits the way the command did: with its exit code, or on Unix with
/// 128 plus the signal that ended it, as shells report it.
fn exit_like(status: ExitStatus) -> Result<()> {
    if status.success() {
        return Ok(());
    }
    let code = status.code().unwrap_or_else(|| signal_exit_code(status));
    io::stdout().flush().ok();
    io::stderr().flush().ok();
    std::process::exit(code)
}

#[cfg(unix)]
fn signal_exit_code(status: ExitStatus) -> i32 {
    use std::os::unix::process::ExitStatusExt;
    status.signal().map_or(1, |signal| 128 + signal)
}

#[cfg(not(unix))]
const fn signal_exit_code(_status: ExitStatus) -> i32 {
    1
}

#[cfg(test)]
mod tests {
    use super::*;

    fn store_with(secrets: &[(&str, &str)]) -> PasswordStore {
        let mut store = PasswordStore::default();
        for (name, value) in secrets {
            store
                .secrets
                .insert((*name).to_owned(), (*value).to_owned());
        }
        store
    }

    fn reference(secret: &str, selection: Selection) -> SecretReference {
        SecretReference {
            store: None,
            secret: secret.to_owned(),
            selection,
        }
    }

    #[test]
    fn select_reads_the_selected_value() {
        let store = store_with(&[("db", "hunter2\nusername: alice")]);
        assert_eq!(
            select(&store, &reference("db", Selection::Line(1)))
                .unwrap()
                .as_str(),
            "hunter2"
        );
        assert_eq!(
            select(
                &store,
                &reference("db", Selection::Field(String::from("username")))
            )
            .unwrap()
            .as_str(),
            "alice"
        );
    }

    #[test]
    fn select_names_the_missing_secret_line_or_field() {
        let store = store_with(&[("db", "hunter2")]);
        let missing = |reference| select(&store, &reference).err();
        assert_eq!(
            missing(reference("other", Selection::Line(1))),
            Some(Missing::Secret)
        );
        assert_eq!(
            missing(reference("db", Selection::Line(2))),
            Some(Missing::Line)
        );
        assert_eq!(
            missing(reference("db", Selection::Field(String::from("user")))),
            Some(Missing::Field)
        );
    }

    #[test]
    fn redacts_by_default_only_when_stdout_is_not_a_terminal() {
        assert!(redacts(false, false, false));
        assert!(!redacts(false, false, true));
    }

    #[test]
    fn redaction_flags_override_the_terminal_check() {
        assert!(redacts(true, false, true));
        assert!(redacts(true, false, false));
        assert!(!redacts(false, true, true));
        assert!(!redacts(false, true, false));
    }

    #[test]
    fn resolve_words_each_missing_part() {
        crate::cli::i18n::init_for_tests();
        let field = reference("db", Selection::Field(String::from("user")));
        assert_eq!(
            missing_error(&field, Missing::Field).to_string(),
            crate::cli::i18n::error_no_field_found("db", "user")
        );
        let line = reference("db", Selection::Line(2));
        assert_eq!(
            missing_error(&line, Missing::Line).to_string(),
            crate::cli::i18n::error_no_line_found("db", "2")
        );
        assert_eq!(
            missing_error(&line, Missing::Secret).to_string(),
            crate::cli::i18n::error_no_secret_found("db")
        );
    }
}
