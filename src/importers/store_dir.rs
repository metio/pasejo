// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! Reading the store directories of pass, passage and gopass.

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::Context;
use pasejo_match::entry::Entry;
use pasejo_match::formats::password_store;
use zeroize::Zeroizing;

use crate::cli::i18n;

/// Directories that hold no secrets: the Git repository the stores sync
/// through, and pass's extension commands.
const SKIPPED_DIRECTORIES: &[&str] = &[".git", ".extensions"];

/// One encrypted file of a store.
pub struct StoreFile {
    /// The secret's name: the path below the store directory without the
    /// extension, joined with `/`.
    pub name: String,
    pub path: PathBuf,
}

/// What [`list`] finds below a store directory.
#[derive(Default)]
pub struct Listing {
    /// The encrypted files, in the order of their names.
    pub files: Vec<StoreFile>,
    /// The directories holding the marker file, as paths below the store
    /// directory joined with `/`, the store directory itself being `""`.
    pub marked: Vec<String>,
}

/// Lists the files ending in `.<extension>` below `root`, and the
/// directories holding a file named `marker`, skipping `.git` and
/// `.extensions` directories as pass and passage do. Symbolic links to files
/// are followed; symbolic links to directories are not, so a link cannot
/// make the walk loop.
///
/// # Errors
///
/// When `root` or a directory below it cannot be read, or a file name is
/// not UTF-8.
pub fn list(root: &Path, extension: &str, marker: Option<&str>) -> anyhow::Result<Listing> {
    let mut listing = Listing::default();
    walk(root, &mut vec![], extension, marker, &mut listing)?;
    listing.files.sort_by(|a, b| a.name.cmp(&b.name));
    listing.marked.sort();
    Ok(listing)
}

fn walk(
    directory: &Path,
    components: &mut Vec<String>,
    extension: &str,
    marker: Option<&str>,
    listing: &mut Listing,
) -> anyhow::Result<()> {
    let display = directory.display().to_string();
    let entries =
        fs::read_dir(directory).with_context(|| i18n::error_cannot_read_file(&display))?;
    for entry in entries {
        let entry = entry.with_context(|| i18n::error_cannot_read_file(&display))?;
        let path = entry.path();
        let file_name = entry.file_name().into_string().map_err(|_| {
            anyhow::anyhow!(i18n::error_cannot_read_file(&path.display().to_string()))
        })?;
        let file_type = entry
            .file_type()
            .with_context(|| i18n::error_cannot_read_file(&path.display().to_string()))?;
        if file_type.is_dir() {
            if SKIPPED_DIRECTORIES.contains(&file_name.as_str()) {
                continue;
            }
            components.push(file_name);
            walk(&path, components, extension, marker, listing)?;
            components.pop();
        } else if file_type.is_file() || (file_type.is_symlink() && path.is_file()) {
            if marker == Some(file_name.as_str()) {
                listing.marked.push(components.join("/"));
                continue;
            }
            let name = password_store::secret_name(
                components
                    .iter()
                    .map(String::as_str)
                    .chain([file_name.as_str()]),
                extension,
            );
            if let Some(name) = name {
                listing.files.push(StoreFile { name, path });
            }
        }
    }
    Ok(())
}

/// Turns the plaintexts of a store's files into entries, numbered from 1 in
/// the order of `files`.
pub fn entries(plaintexts: &[(String, Zeroizing<String>)]) -> Vec<Entry> {
    plaintexts
        .iter()
        .zip(1..)
        .map(|((name, plaintext), position)| password_store::entry(position, name, plaintext))
        .collect()
}
