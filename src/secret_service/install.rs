// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! The D-Bus activation file and the systemd user unit that start
//! `pasejo secret-service serve`. Both are written, never enabled.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};

use crate::cli::i18n;
use crate::models::configuration::Configuration;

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

/// Quotes a path for `ReadWritePaths=`. The leading `-` makes systemd skip
/// a path that does not exist instead of failing the start, and `%` is
/// doubled because systemd expands specifiers in every path setting.
fn writable_path(path: &Path) -> String {
    quoted(&format!(
        "-{}",
        path.display().to_string().replace('%', "%%")
    ))
}

/// The directories the daemon has to write to under `ProtectSystem=strict`:
/// the directory holding each file store (its `.lock` sidecar and the
/// rewritten store file) and the work tree around it when the store sits in
/// one, because pull and push hooks update the repository's metadata; the
/// cache directory of each remote store; and the local data directory.
/// Sorted and deduplicated.
#[must_use]
pub fn writable_directories(
    configuration: &Configuration,
    local_data_dir: Option<&Path>,
) -> Vec<PathBuf> {
    let mut directories: Vec<PathBuf> = local_data_dir.map(Path::to_path_buf).into_iter().collect();
    for registration in &configuration.stores {
        if registration.remote.is_some() {
            directories.push(registration.path.clone());
            continue;
        }
        let Some(parent) = registration.path.parent() else {
            continue;
        };
        let work_tree = parent
            .ancestors()
            .find(|ancestor| ancestor.join(".git").exists());
        directories.push(work_tree.unwrap_or(parent).to_path_buf());
    }
    directories.sort();
    directories.dedup();
    directories
}

/// The files for `binary`, under the XDG data and config directories.
/// `environment` is baked into the unit, for variables the user's service
/// manager would not pass on, such as `PINENTRY_PROGRAM`. `writable` lists
/// the only places the sandboxed daemon may write.
#[must_use]
pub fn files(
    binary: &Path,
    data_dir: &Path,
    config_dir: &Path,
    environment: &[(String, String)],
    writable: &[PathBuf],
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
        "NoNewPrivileges=yes\nPrivateTmp=yes\nProtectSystem=strict\nProtectKernelTunables=yes\nProtectKernelModules=yes\nProtectControlGroups=yes\nRestrictSUIDSGID=yes\nRestrictRealtime=yes\nLockPersonality=yes\n",
    );
    for path in writable {
        let _ = writeln!(unit, "ReadWritePaths={}", writable_path(path));
    }
    unit.push_str("Restart=on-failure\n\n[Install]\nWantedBy=graphical-session.target\n");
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
            &[PathBuf::from("/home/a/my stores"), PathBuf::from("/data")],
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
    fn the_unit_sandboxes_the_daemon_and_names_what_it_may_write() {
        let files = files(
            Path::new("/usr/bin/pasejo"),
            Path::new("/d"),
            Path::new("/c"),
            &[],
            &[PathBuf::from("/home/a/my stores"), PathBuf::from("/100%")],
        );
        let unit = &files.unit.1;
        for directive in [
            "NoNewPrivileges=yes",
            "PrivateTmp=yes",
            "ProtectSystem=strict",
        ] {
            assert!(unit.contains(&format!("\n{directive}\n")), "{directive}");
        }
        assert!(unit.contains("\nReadWritePaths=\"-/home/a/my stores\"\n"));
        assert!(unit.contains("\nReadWritePaths=\"-/100%%\"\n"));
    }

    #[test]
    fn writable_directories_cover_stores_work_trees_and_the_data_dir() {
        let root = std::env::temp_dir().join(format!("pasejo-writable-{}", std::process::id()));
        let tree = root.join("tree");
        std::fs::create_dir_all(tree.join(".git")).unwrap();
        std::fs::create_dir_all(tree.join("sub")).unwrap();
        let plain = root.join("plain");
        std::fs::create_dir_all(&plain).unwrap();
        let mut configuration = Configuration::default();
        for (name, path) in [
            ("a", tree.join("sub").join("a.age")),
            ("b", plain.join("b.age")),
            ("c", plain.join("c.age")),
        ] {
            configuration
                .stores
                .push(crate::models::configuration::StoreRegistration {
                    name: name.to_string(),
                    path,
                    ..Default::default()
                });
        }
        let directories = writable_directories(&configuration, Some(Path::new("/data/pasejo")));
        std::fs::remove_dir_all(&root).unwrap();
        assert_eq!(
            directories,
            vec![PathBuf::from("/data/pasejo"), plain, tree]
        );
    }

    #[test]
    fn quotes_and_backslashes_are_escaped() {
        assert_eq!(quoted(r#"a "b" \c"#), r#""a \"b\" \\c""#);
    }
}
