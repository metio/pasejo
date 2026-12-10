// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

use anyhow::Context;

use crate::browser::release_log::ReleaseLog;
use crate::cli::i18n;
use crate::models::cli::{SecretServiceCommands, SecretServiceInstallArgs, SecretServiceServeArgs};
use crate::models::configuration::Configuration;
use crate::secret_service::plan;
use crate::secret_service::release::{Access, Action};

pub fn dispatch(
    command: &SecretServiceCommands,
    configuration: &'static Configuration,
    offline: bool,
) -> anyhow::Result<()> {
    match command {
        SecretServiceCommands::Serve(args) => serve(args, configuration, offline),
        SecretServiceCommands::Install(args) => install(args, configuration),
        SecretServiceCommands::Log => log(),
    }
}

#[cfg(target_os = "linux")]
fn serve(
    args: &SecretServiceServeArgs,
    configuration: &'static Configuration,
    offline: bool,
) -> anyhow::Result<()> {
    let plan = plan::plan(configuration)?;
    crate::secret_service::serve::run(configuration, &plan, args.replace, offline)
}

/// The configuration is checked on every system, so its errors read the
/// same everywhere; only serving needs Linux.
#[cfg(not(target_os = "linux"))]
fn serve(
    _args: &SecretServiceServeArgs,
    configuration: &'static Configuration,
    _offline: bool,
) -> anyhow::Result<()> {
    plan::plan(configuration)?;
    anyhow::bail!(i18n::error_secret_service_unsupported_platform())
}

#[cfg(target_os = "linux")]
fn install(args: &SecretServiceInstallArgs, configuration: &Configuration) -> anyhow::Result<()> {
    use crate::secret_service::install;
    let binary = match &args.binary {
        Some(binary) => binary.clone(),
        None => std::env::current_exe().context(i18n::error_secret_service_current_exe())?,
    };
    let base = directories::BaseDirs::new().context(i18n::error_secret_service_no_home())?;
    let mut environment = vec![];
    if let Some(pinentry) = &args.pinentry {
        environment.push((
            String::from("PINENTRY_PROGRAM"),
            pinentry.display().to_string(),
        ));
    }
    if let Some(config) = std::env::var_os(crate::cli::environment_variables::PASEJO_CONFIG) {
        let config = std::path::PathBuf::from(config);
        let config = std::path::absolute(&config).unwrap_or(config);
        environment.push((String::from("PASEJO_CONFIG"), config.display().to_string()));
    }
    if let Some(data) = std::env::var_os(crate::cli::environment_variables::PASEJO_DATA_DIR) {
        let data = std::path::PathBuf::from(data);
        let data = std::path::absolute(&data).unwrap_or(data);
        environment.push((String::from("PASEJO_DATA_DIR"), data.display().to_string()));
    }
    let local_data =
        crate::cli::data_dir::local_data_dir().map(|dir| std::path::absolute(&dir).unwrap_or(dir));
    let writable = install::writable_directories(configuration, local_data.as_deref());
    let files = install::files(
        &binary,
        base.data_dir(),
        base.config_dir(),
        &environment,
        &writable,
    );
    if args.print {
        print!(
            "# {}\n{}\n# {}\n{}",
            files.dbus_service.0.display(),
            files.dbus_service.1,
            files.unit.0.display(),
            files.unit.1
        );
        return Ok(());
    }
    if let Some(data) = &local_data {
        std::fs::create_dir_all(data)
            .with_context(|| i18n::error_failed_to_create_directory(&data.display().to_string()))?;
    }
    install::write(&files)?;
    i18n::secret_service_install_hint(install::UNIT_NAME);
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn install(_args: &SecretServiceInstallArgs, _configuration: &Configuration) -> anyhow::Result<()> {
    anyhow::bail!(i18n::error_secret_service_unsupported_platform())
}

fn log() -> anyhow::Result<()> {
    let release_log = ReleaseLog::<Access>::in_data_dir()
        .context(i18n::error_secret_service_release_log_no_data_dir())?;
    let entries = release_log.read()?;
    if entries.unreadable_lines > 0 {
        i18n::secret_service_log_unreadable_lines(&entries.unreadable_lines.to_string());
    }
    if entries.releases.is_empty() {
        i18n::secret_service_log_empty();
        return Ok(());
    }
    print!("{}", render(&entries.releases));
    Ok(())
}

/// One tab-separated line per access under a localized header. Control
/// characters are escaped, so a label a client chose cannot forge rows or
/// columns.
fn render(accesses: &[Access]) -> String {
    let header = [
        i18n::secret_service_log_header_time(),
        i18n::secret_service_log_header_action(),
        i18n::secret_service_log_header_store(),
        i18n::secret_service_log_header_secret(),
        i18n::secret_service_log_header_label(),
        i18n::secret_service_log_header_process(),
    ];
    let mut out = header.join("\t");
    out.push('\n');
    for access in accesses {
        let action = match access.action {
            Action::Read => i18n::secret_service_log_action_read(),
            Action::Create => i18n::secret_service_log_action_create(),
            Action::Write => i18n::secret_service_log_action_write(),
            Action::Delete => i18n::secret_service_log_action_delete(),
        };
        let process = match (&access.executable, access.pid) {
            (Some(executable), Some(pid)) => format!("{executable} ({pid}, {})", access.bus_name),
            (None, Some(pid)) => format!("{pid} ({})", access.bus_name),
            _ => access.bus_name.clone(),
        };
        let row = [
            access.time.as_str(),
            action.as_str(),
            access.store.as_str(),
            access.name.as_str(),
            access.label.as_str(),
            process.as_str(),
        ];
        let row: Vec<String> = row.iter().map(|value| escape_controls(value)).collect();
        out.push_str(&row.join("\t"));
        out.push('\n');
    }
    out
}

fn escape_controls(value: &str) -> String {
    value
        .chars()
        .map(|c| {
            if c.is_control() {
                c.escape_default().to_string()
            } else {
                c.to_string()
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accesses_render_as_escaped_tab_separated_rows() {
        crate::cli::i18n::init_for_tests();
        let access = Access {
            time: String::from("2026-12-03T12:00:00Z"),
            action: Action::Read,
            store: String::from("desktop"),
            name: String::from("org.git.Password/git-000001"),
            label: String::from("Git:\thttps://example.com"),
            bus_name: String::from(":1.42"),
            pid: Some(42),
            executable: Some(String::from("/usr/bin/git")),
        };
        let rendered = render(&[access]);
        let lines: Vec<&str> = rendered.lines().collect();
        assert_eq!(lines[0], "Time\tAction\tStore\tSecret\tLabel\tProcess");
        assert_eq!(
            lines[1],
            "2026-12-03T12:00:00Z\tread\tdesktop\torg.git.Password/git-000001\tGit:\\thttps://example.com\t/usr/bin/git (42, :1.42)"
        );
    }
}
