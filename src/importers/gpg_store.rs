// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! Decrypting the `.gpg` files of pass and gopass stores by running gpg.

use std::ffi::OsStr;
use std::path::Path;
use std::process::{Command, Stdio};

use anyhow::Context;
use zeroize::Zeroizing;

use super::store_dir::{self, StoreFile};
use crate::cli::i18n;

/// The options pass passes to gpg for every decryption, plus `--decrypt`.
/// `--batch` keeps gpg from prompting on the terminal itself; the
/// gpg-agent still asks for a passphrase or a smartcard PIN through its
/// pinentry.
const GPG_ARGS: &[&str] = &[
    "--decrypt",
    "--quiet",
    "--yes",
    "--batch",
    "--compress-algo=none",
    "--no-encrypt-to",
];

/// Decrypts every `.gpg` file below `root` with `gpg`, one run per file,
/// returning each secret's name and plaintext in the order of their names.
///
/// gpg is run without a shell, with the file's path as one argument after
/// `--`, so names holding spaces, quotes or leading dashes reach it as they
/// are. Its standard error stays connected to the terminal, so its own
/// messages appear when a decryption fails.
///
/// # Errors
///
/// When gpg cannot be started, fails for a file, or a plaintext is not
/// UTF-8 text, naming that file.
pub fn decrypt(root: &Path, gpg: &OsStr) -> anyhow::Result<Vec<(String, Zeroizing<String>)>> {
    let files = store_dir::list(root, "gpg", None)?.files;
    if files.is_empty() {
        anyhow::bail!(i18n::error_import_store_empty(
            &root.display().to_string(),
            ".gpg"
        ));
    }
    files
        .into_iter()
        .map(|StoreFile { name, path }| {
            let display = path.display().to_string();
            let output = Command::new(gpg)
                .args(GPG_ARGS)
                .arg("--")
                .arg(&path)
                .stdin(Stdio::null())
                .stderr(Stdio::inherit())
                .output()
                .with_context(|| i18n::error_import_gpg_not_started(&gpg.to_string_lossy()))?;
            let stdout = Zeroizing::new(output.stdout);
            if !output.status.success() {
                let code = output
                    .status
                    .code()
                    .map_or_else(|| String::from("-"), |code| code.to_string());
                anyhow::bail!(i18n::error_import_gpg_failed(&display, &code));
            }
            let plaintext = std::str::from_utf8(&stdout)
                .map(|text| Zeroizing::new(text.to_owned()))
                .map_err(anyhow::Error::from)
                .with_context(|| i18n::error_import_store_not_text(&display))?;
            Ok((name, plaintext))
        })
        .collect()
}
