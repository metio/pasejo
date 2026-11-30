// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! Decrypting the `.age` files of passage and gopass stores.

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::Context;
use zeroize::Zeroizing;

use super::store_dir::{self, StoreFile};
use crate::cli::i18n;
use crate::identities;
use crate::models::password_store;

/// The file that lists the recipients of the secrets in its directory and
/// the directories below it that hold none of their own.
pub const RECIPIENTS_FILE: &str = ".age-recipients";

/// The plaintexts of a store, and the directories with recipients of their
/// own.
pub struct Decrypted {
    /// Each secret's name and plaintext, in the order of their names.
    pub plaintexts: Vec<(String, Zeroizing<String>)>,
    /// The directories below the store directory, joined with `/`, that hold
    /// a `.age-recipients` file. The store directory itself is not among
    /// them.
    pub nested_recipients: Vec<String>,
}

/// Decrypts every `.age` file below `root` with the identities in
/// `identity_files`.
///
/// Every file is listed before the identities are read, so a directory
/// without secrets is refused before age asks for a passphrase or a plugin
/// for a touch.
///
/// # Errors
///
/// When `root` holds no `.age` file, an identity file cannot be read, or any
/// file cannot be read, decrypted or is not UTF-8 text, naming that file.
pub fn decrypt(root: &Path, identity_files: Vec<PathBuf>) -> anyhow::Result<Decrypted> {
    let listing = store_dir::list(root, "age", Some(RECIPIENTS_FILE))?;
    if listing.files.is_empty() {
        anyhow::bail!(i18n::error_import_store_empty(
            &root.display().to_string(),
            ".age"
        ));
    }
    let identities = identities::read(identity_files, false)?;
    let plaintexts = listing
        .files
        .into_iter()
        .map(|StoreFile { name, path }| {
            let display = path.display().to_string();
            let encrypted = Zeroizing::new(
                fs::read(&path).with_context(|| i18n::error_cannot_read_file(&display))?,
            );
            let plaintext = pasejo_store::decrypt_bytes(&encrypted, &identities)
                .map_err(password_store::localize)
                .with_context(|| i18n::error_import_store_cannot_decrypt(&display))?;
            Ok((name, plaintext))
        })
        .collect::<anyhow::Result<_>>()?;
    Ok(Decrypted {
        plaintexts,
        nested_recipients: listing
            .marked
            .into_iter()
            .filter(|directory| !directory.is_empty())
            .collect(),
    })
}
