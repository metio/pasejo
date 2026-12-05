// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

use std::io::{BufReader, IsTerminal, Read, stdin};

use anyhow::Context;
use inquire::{Confirm, Password};
use zeroize::Zeroizing;

use crate::cli::editor::{self, Edit};
use crate::cli::i18n;

pub fn read_secret_from_user_input(secret_path: &str, multiline: bool) -> anyhow::Result<String> {
    let secret = if stdin().is_terminal() {
        let failure = i18n::prompt_could_not_read_secret(secret_path);
        if multiline {
            edit_new_secret().context(failure)?
        } else {
            Password::new(&i18n::prompt_enter_secret(secret_path))
                .prompt()
                .context(failure)?
        }
    } else {
        let mut str = String::new();
        BufReader::new(stdin().lock()).read_to_string(&mut str)?;
        str
    };
    Ok(secret)
}

/// Opens `current_value` in the editor. Returns `None` when the editor saved
/// it back unchanged, so the caller can skip rewriting the store.
pub fn edit_secret(secret_path: &str, current_value: &str) -> anyhow::Result<Option<String>> {
    let edit =
        editor::edit(current_value).context(i18n::prompt_could_not_read_secret(secret_path))?;
    Ok(match edit {
        Edit::Unchanged => None,
        Edit::Changed(text) => Some(into_plain(text)),
    })
}

/// Opens an empty file in the editor for a new secret. The editor refuses an
/// empty result, so an unchanged edit cannot occur; it would mean the empty
/// text.
fn edit_new_secret() -> anyhow::Result<String> {
    Ok(match editor::edit("")? {
        Edit::Unchanged => String::new(),
        Edit::Changed(text) => into_plain(text),
    })
}

/// Moves the edited text out of its `Zeroizing` wrapper without copying, so
/// the only plaintext copy is the one handed to the store.
fn into_plain(mut text: Zeroizing<String>) -> String {
    std::mem::take(&mut *text)
}

pub fn get_confirmation_from_user(message: &str) -> anyhow::Result<bool> {
    if stdin().is_terminal() {
        let confirmation = Confirm::new(message)
            .with_default(false)
            .prompt()
            .context(i18n::error_cannot_get_user_confirmation())?;
        Ok(confirmation)
    } else {
        anyhow::bail!(i18n::error_no_confirmation_from_non_terminal())
    }
}
