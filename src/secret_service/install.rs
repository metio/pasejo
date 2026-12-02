// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! The D-Bus activation file and the systemd user unit that start
//! `pasejo secret-service serve`. Both are written, never enabled.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};

use crate::cli::i18n;

pub const UNIT_NAME: &str = "pasejo-secret-service.service";
const DBUS_SERVICE_FILE: &str = "org.freedesktop.secrets.service";

/// The two files: where each goes and what it holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Files {
    pub dbus_service: (PathBuf, String),
    pub unit: (PathBuf, String),
}

/// Quotes `value` for an `Exec=` line of a D-Bus service file and for
/// systemd's `ExecStart=`/`Environment=`, which both split on spaces and
/// honour double quotes with backslash escapes.
fn quoted(value: &str) -> String {
    let mut out = String::from("\"");
    for c in value.chars() {
        if matches!(c, '"' | '\\') {
            out.push('\\');
        }
        out.push(c);
    }
    out.push('"');
    out
}

/// The files for `binary`, under the XDG data and config directories.
/// `environment` is baked into the unit, for variables the user's service
/// manager would not pass on, such as `PINENTRY_PROGRAM`.
#[must_use]
pub fn files(
    binary: &Path,
    data_dir: &Path,
    config_dir: &Path,
    environment: &[(String, String)],
) -> Files {
    let command = format!(
        "{} secret-service serve",
        quoted(&binary.display().to_string())
    );
    let dbus_service = format!(
        "[D-BUS Service]\nName=org.freedesktop.secrets\nExec={command}\nSystemdService={UNIT_NAME}\n"
    );
    let mut unit = format!(
        "[Unit]\nDescription=pasejo Secret Service\nPartOf=graphical-session.target\nAfter=graphical-session.target\n\n[Service]\nType=dbus\nBusName=org.freedesktop.secrets\nExecStart={command}\n"
    );
    for (key, value) in environment {
        let _ = writeln!(unit, "Environment={}", quoted(&format!("{key}={value}")));
    }
    unit.push_str(
        "NoNewPrivileges=yes\nRestart=on-failure\n\n[Install]\nWantedBy=graphical-session.target\n",
    );
    Files {
        dbus_service: (
            data_dir
                .join("dbus-1")
                .join("services")
                .join(DBUS_SERVICE_FILE),
            dbus_service,
        ),
        unit: (
            config_dir.join("systemd").join("user").join(UNIT_NAME),
            unit,
        ),
    }
}

/// Writes both files, creating their directories.
///
/// # Errors
///
/// Fails when a directory or file cannot be written.
pub fn write(files: &Files) -> Result<()> {
    for (path, content) in [&files.dbus_service, &files.unit] {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).with_context(|| {
                i18n::error_failed_to_create_directory(&parent.display().to_string())
            })?;
        }
        crate::cli::atomic_write::write(path, content.as_bytes())?;
        i18n::secret_service_install_written(&path.display().to_string());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_files_start_the_service_through_dbus_and_systemd() {
        let files = files(
            Path::new("/opt/my apps/pasejo"),
            Path::new("/home/a/.local/share"),
            Path::new("/home/a/.config"),
            &[(
                String::from("PINENTRY_PROGRAM"),
                String::from("/usr/bin/pinentry-gnome3"),
            )],
        );
        assert_eq!(
            files.dbus_service.0,
            PathBuf::from("/home/a/.local/share/dbus-1/services/org.freedesktop.secrets.service")
        );
        assert_eq!(
            files.dbus_service.1,
            "[D-BUS Service]\nName=org.freedesktop.secrets\nExec=\"/opt/my apps/pasejo\" secret-service serve\nSystemdService=pasejo-secret-service.service\n"
        );
        assert_eq!(
            files.unit.0,
            PathBuf::from("/home/a/.config/systemd/user/pasejo-secret-service.service")
        );
        assert!(
            files
                .unit
                .1
                .contains("Type=dbus\nBusName=org.freedesktop.secrets\n")
        );
        assert!(
            files
                .unit
                .1
                .contains("ExecStart=\"/opt/my apps/pasejo\" secret-service serve\n")
        );
        assert!(
            files
                .unit
                .1
                .contains("Environment=\"PINENTRY_PROGRAM=/usr/bin/pinentry-gnome3\"\n")
        );
    }

    #[test]
    fn quotes_and_backslashes_are_escaped() {
        assert_eq!(quoted(r#"a "b" \c"#), r#""a \"b\" \\c""#);
    }
}
