// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! Where a git repository lives: the two URL forms git accepts for SSH.

use crate::error::GitError;

/// The user git hosts expect when a URL names none.
const DEFAULT_USER: &str = "git";
const DEFAULT_PORT: u16 = 22;

/// An SSH repository location.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Location {
    pub user: String,
    pub host: String,
    pub port: u16,
    /// The path as the host's `git-upload-pack` receives it: absolute for
    /// `ssh://` URLs, relative to the user's home for the scp form.
    pub path: String,
}

impl Location {
    /// Parses `ssh://[user@]host[:port]/path` or the scp form
    /// `[user@]host:path`. IPv6 hosts are written in brackets.
    pub fn parse(url: &str) -> Result<Self, GitError> {
        let url = url.trim();
        if url.is_empty() || url.chars().any(char::is_control) {
            return Err(GitError::RemoteInvalid);
        }
        let parsed = if let Some(rest) = url.strip_prefix("ssh://") {
            let (authority, path) = rest
                .find('/')
                .map_or((rest, ""), |slash| (&rest[..slash], &rest[slash..]));
            let (user, host_port) = split_user(authority);
            let (host, port) = split_port(host_port)?;
            Self {
                user,
                host,
                port,
                path: path.to_owned(),
            }
        } else if url.contains("://") {
            return Err(GitError::RemoteInvalid);
        } else {
            let (user, rest) = split_user_scp(url);
            let (host, path) = split_scp_host(rest)?;
            Self {
                user,
                host,
                port: DEFAULT_PORT,
                path: path.to_owned(),
            }
        };
        if parsed.host.is_empty()
            || parsed.user.is_empty()
            || parsed.path.is_empty()
            || parsed.path == "/"
        {
            return Err(GitError::RemoteInvalid);
        }
        Ok(parsed)
    }

    /// The command that runs `service` for this repository on the host,
    /// with the path quoted for a POSIX shell as git itself quotes it.
    pub fn command(&self, service: &str) -> String {
        format!("{service} '{}'", self.path.replace('\'', r"'\''"))
    }

    /// The `(host, port)` pair to connect to, with IPv6 brackets removed.
    pub fn address(&self) -> (String, u16) {
        (self.host.clone(), self.port)
    }
}

fn split_user(authority: &str) -> (String, &str) {
    authority.rsplit_once('@').map_or_else(
        || (DEFAULT_USER.to_owned(), authority),
        |(user, rest)| (user.to_owned(), rest),
    )
}

/// The scp form allows `@` in the path, so the user ends at the first `@`
/// before the host's colon.
fn split_user_scp(url: &str) -> (String, &str) {
    let host_end = url.find(':').unwrap_or(url.len());
    url[..host_end].find('@').map_or_else(
        || (DEFAULT_USER.to_owned(), url),
        |at| (url[..at].to_owned(), &url[at + 1..]),
    )
}

fn split_port(host_port: &str) -> Result<(String, u16), GitError> {
    if let Some(rest) = host_port.strip_prefix('[') {
        let (host, after) = rest.split_once(']').ok_or(GitError::RemoteInvalid)?;
        let port = match after {
            "" => DEFAULT_PORT,
            _ => parse_port(after.strip_prefix(':').ok_or(GitError::RemoteInvalid)?)?,
        };
        return Ok((host.to_owned(), port));
    }
    match host_port.split_once(':') {
        None => Ok((host_port.to_owned(), DEFAULT_PORT)),
        Some((host, port)) => Ok((host.to_owned(), parse_port(port)?)),
    }
}

fn split_scp_host(rest: &str) -> Result<(String, &str), GitError> {
    if let Some(bracketed) = rest.strip_prefix('[') {
        let (host, after) = bracketed.split_once("]:").ok_or(GitError::RemoteInvalid)?;
        return Ok((host.to_owned(), after));
    }
    let (host, path) = rest.split_once(':').ok_or(GitError::RemoteInvalid)?;
    // git reads `host/x:y` as a local path, not as the scp form.
    if host.contains('/') {
        return Err(GitError::RemoteInvalid);
    }
    Ok((host.to_owned(), path))
}

fn parse_port(port: &str) -> Result<u16, GitError> {
    match port.parse::<u16>() {
        Ok(0) | Err(_) => Err(GitError::RemoteInvalid),
        Ok(port) => Ok(port),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    fn location(user: &str, host: &str, port: u16, path: &str) -> Location {
        Location {
            user: user.into(),
            host: host.into(),
            port,
            path: path.into(),
        }
    }

    #[test]
    fn ssh_urls_name_user_host_port_and_an_absolute_path() {
        assert_eq!(
            Location::parse("ssh://git@example.com/stores/team.git").unwrap(),
            location("git", "example.com", 22, "/stores/team.git")
        );
        assert_eq!(
            Location::parse("ssh://me@example.com:2222/~/team.git").unwrap(),
            location("me", "example.com", 2222, "/~/team.git")
        );
        assert_eq!(
            Location::parse("ssh://[::1]:2200/srv/team.git").unwrap(),
            location("git", "::1", 2200, "/srv/team.git")
        );
    }

    #[test]
    fn the_scp_form_keeps_a_relative_path() {
        assert_eq!(
            Location::parse("git@github.com:metio/stores.git").unwrap(),
            location("git", "github.com", 22, "metio/stores.git")
        );
        assert_eq!(
            Location::parse("example.com:team.git").unwrap(),
            location("git", "example.com", 22, "team.git")
        );
        assert_eq!(
            Location::parse("me@[::1]:team.git").unwrap(),
            location("me", "::1", 22, "team.git")
        );
    }

    #[test]
    fn other_urls_are_refused() {
        for url in [
            "",
            "https://github.com/metio/stores.git",
            "/srv/team.git",
            "./team.git",
            "ssh://example.com",
            "ssh://example.com/",
            "ssh://example.com:0/x",
            "ssh://example.com:port/x",
            "example.com:",
            "dir/x:y",
            "ssh://example.com/x\ny",
        ] {
            assert_eq!(Location::parse(url), Err(GitError::RemoteInvalid), "{url}");
        }
    }

    #[test]
    fn commands_quote_the_path() {
        let location = location("git", "h", 22, "it's/team.git");
        assert_eq!(
            location.command("git-upload-pack"),
            r"git-upload-pack 'it'\''s/team.git'"
        );
    }
}
