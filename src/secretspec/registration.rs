// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! The provider claim secretspec reads to find `pasejo provider`: a file
//! `<scheme>.secretspec.json` in its per-user `providers.d` directory,
//! naming the executable it starts as `<executable> provider`.

use std::ffi::OsString;
use std::path::{Path, PathBuf};

use serde::Serialize;

/// The scheme a registration uses unless told otherwise, so provider URIs
/// read `pasejo://…`.
pub const DEFAULT_SCHEME: &str = "pasejo";

/// The variables secretspec passes on beyond its fixed base set (`PATH`,
/// `HOME`, `XDG_*`, `LANG`, `SSH_AUTH_SOCK` and a few more): pasejo's own,
/// such as `PASEJO_CONFIG`, and the pinentry that plugin identities ask
/// through.
pub const ENVIRONMENT: &[&str] = &["PASEJO_*", "PINENTRY_PROGRAM"];

#[derive(Serialize)]
struct Claim<'a> {
    executable: &'a Path,
    environment: &'a [&'a str],
}

/// The claim's JSON for `executable`, which secretspec requires to be an
/// absolute path.
pub fn claim(executable: &Path) -> String {
    let mut json = serde_json::to_string_pretty(&Claim {
        executable,
        environment: ENVIRONMENT,
    })
    .unwrap_or_default();
    json.push('\n');
    json
}

/// The claim's file name, from which secretspec takes the scheme.
pub fn file_name(scheme: &str) -> String {
    format!("{scheme}.secretspec.json")
}

/// Whether secretspec accepts `scheme`: a lowercase letter followed by
/// lowercase letters, digits and `-`.
pub fn is_valid_scheme(scheme: &str) -> bool {
    let mut chars = scheme.chars();
    chars.next().is_some_and(|first| first.is_ascii_lowercase())
        && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
}

/// The per-user directory secretspec reads claims from, derived from the
/// environment the way secretspec derives it: `$XDG_CONFIG_HOME` (else
/// `~/.config`) plus `secretspec/providers.d` on Linux, `~/Library/Application
/// Support/SecretSpec/providers.d` on macOS and
/// `%APPDATA%\SecretSpec\providers.d` on Windows. `None` on other systems, or
/// when the variable is unset.
pub fn user_directory(env: impl Fn(&str) -> Option<OsString>) -> Option<PathBuf> {
    user_directory_for(std::env::consts::OS, env)
}

fn user_directory_for(os: &str, env: impl Fn(&str) -> Option<OsString>) -> Option<PathBuf> {
    match os {
        "linux" => env("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .or_else(|| env("HOME").map(|home| PathBuf::from(home).join(".config")))
            .map(|base| base.join("secretspec").join("providers.d")),
        "macos" => env("HOME").map(|home| {
            PathBuf::from(home)
                .join("Library")
                .join("Application Support")
                .join("SecretSpec")
                .join("providers.d")
        }),
        "windows" => {
            env("APPDATA").map(|base| PathBuf::from(base).join("SecretSpec").join("providers.d"))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env<'a>(vars: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<OsString> + 'a {
        move |name| {
            vars.iter()
                .find(|(key, _)| *key == name)
                .map(|(_, value)| OsString::from(value))
        }
    }

    #[test]
    fn the_claim_names_the_executable_and_the_variables_to_pass_on() {
        let json = claim(Path::new("/usr/bin/pasejo"));
        let value: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(
            value,
            serde_json::json!({
                "executable": "/usr/bin/pasejo",
                "environment": ["PASEJO_*", "PINENTRY_PROGRAM"],
            })
        );
    }

    #[test]
    fn schemes_follow_secretspecs_rule() {
        for valid in ["pasejo", "pasejo-work", "p4"] {
            assert!(is_valid_scheme(valid), "{valid}");
        }
        for invalid in ["", "Pasejo", "4p", "-p", "pasejo_work", "pasejo.work"] {
            assert!(!is_valid_scheme(invalid), "{invalid}");
        }
        assert_eq!(file_name("pasejo"), "pasejo.secretspec.json");
    }

    #[test]
    fn linux_prefers_xdg_config_home() {
        assert_eq!(
            user_directory_for("linux", env(&[("XDG_CONFIG_HOME", "/x"), ("HOME", "/h")])),
            Some(PathBuf::from("/x/secretspec/providers.d"))
        );
        assert_eq!(
            user_directory_for("linux", env(&[("HOME", "/h")])),
            Some(PathBuf::from("/h/.config/secretspec/providers.d"))
        );
        assert_eq!(user_directory_for("linux", env(&[])), None);
    }

    #[test]
    fn macos_and_windows_use_their_application_directories() {
        assert_eq!(
            user_directory_for("macos", env(&[("HOME", "/Users/a")])),
            Some(PathBuf::from(
                "/Users/a/Library/Application Support/SecretSpec/providers.d"
            ))
        );
        assert_eq!(
            user_directory_for("windows", env(&[("APPDATA", "C:/a")])),
            Some(PathBuf::from("C:/a").join("SecretSpec").join("providers.d"))
        );
        assert_eq!(user_directory_for("freebsd", env(&[("HOME", "/h")])), None);
    }
}
