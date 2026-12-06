// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

use crate::models::cli::SystemdCredentialCommands;

pub fn dispatch(command: &SystemdCredentialCommands) -> anyhow::Result<()> {
    match command {
        SystemdCredentialCommands::Serve => serve(),
    }
}

/// Answers the connection socket activation passes on standard input
/// (`Accept=yes`, `StandardInput=socket`). Standard output and standard
/// error must lead elsewhere, or a log line would reach the unit as part of
/// its credential; a connection shared with either receives the refusal
/// before anything is logged, so the unit fails to start.
#[cfg(target_os = "linux")]
fn serve() -> anyhow::Result<()> {
    use std::io;
    use std::os::fd::AsFd;
    use std::os::unix::net::UnixStream;

    use anyhow::Context;

    use crate::cli::i18n;
    use crate::models::configuration::Configuration;
    use crate::systemd_credentials::peer::Kernel;
    use crate::systemd_credentials::serve::{answer, refuse};

    let stdin = io::stdin()
        .as_fd()
        .try_clone_to_owned()
        .context(i18n::error_systemd_credential_not_a_socket())?;
    let stream = UnixStream::from(stdin);
    stream
        .peer_addr()
        .context(i18n::error_systemd_credential_not_a_socket())?;
    if same_file(&stream, io::stdout().as_fd()) || same_file(&stream, io::stderr().as_fd()) {
        let _ = refuse(&stream);
        anyhow::bail!(i18n::error_systemd_credential_output_is_connection());
    }
    // A configuration that cannot be read, parsed or migrated still refuses
    // the request; exiting first would leave systemd with an empty credential.
    let configuration = match Configuration::cached() {
        Ok(configuration) => configuration,
        Err(error) => {
            let _ = refuse(&stream);
            return Err(error);
        }
    };
    // SAFETY: geteuid has no preconditions and cannot fail.
    let uid = unsafe { libc::geteuid() };
    answer(&stream, configuration, &Kernel, uid)
}

/// Whether `fd` refers to the same open file as `stream`. A descriptor
/// that cannot be inspected counts as the same, so the check fails closed.
#[cfg(target_os = "linux")]
fn same_file(stream: &std::os::unix::net::UnixStream, fd: std::os::fd::BorrowedFd<'_>) -> bool {
    use std::fs::File;
    use std::os::fd::AsFd;
    use std::os::unix::fs::MetadataExt;

    let identity = |fd: std::os::fd::BorrowedFd<'_>| {
        fd.try_clone_to_owned()
            .map(File::from)
            .and_then(|file| file.metadata())
            .map(|metadata| (metadata.dev(), metadata.ino()))
    };
    match (identity(stream.as_fd()), identity(fd)) {
        (Ok(connection), Ok(other)) => connection == other,
        _ => true,
    }
}

#[cfg(not(target_os = "linux"))]
fn serve() -> anyhow::Result<()> {
    anyhow::bail!(crate::cli::i18n::error_systemd_credential_unsupported_os())
}
