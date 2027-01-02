// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! The provider claim secretspec reads to find `pasejo provider`: a file
//! `<scheme>.secretspec.json` in its per-user `providers.d` directory,
//! naming the executable it starts as `<executable> provider`.

#[cfg(unix)]
use std::collections::HashSet;
use std::ffi::OsString;
#[cfg(unix)]
use std::io;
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

/// The mode bits secretspec refuses on a claim, an executable and every
/// directory above them: writable by the group or by others.
#[cfg(unix)]
const WRITABLE: u32 = 0o022;

/// The mode bit that makes secretspec accept a writable directory such as
/// `/tmp`, where only its owner can replace an entry.
#[cfg(unix)]
const STICKY: u32 = 0o1000;

/// What secretspec looks at in a file or directory.
#[cfg(unix)]
#[derive(Clone, Copy)]
pub struct Stat {
    pub mode: u32,
    pub uid: u32,
}

#[cfg(unix)]
impl From<&std::fs::Metadata> for Stat {
    fn from(metadata: &std::fs::Metadata) -> Self {
        use std::os::unix::fs::MetadataExt;
        Self {
            mode: metadata.mode(),
            uid: metadata.uid(),
        }
    }
}

/// Something that makes secretspec refuse a registration.
#[cfg(unix)]
#[derive(Debug, PartialEq, Eq)]
pub enum Hazard {
    /// A directory its group or others can write to, without the sticky bit.
    WritableDirectory(PathBuf),
    /// A directory owned by neither the user nor root.
    ForeignDirectory(PathBuf),
    /// The executable itself is writable by its group or by others.
    WritableExecutable(PathBuf),
}

/// What secretspec refuses about a registration at `claim` naming
/// `executable`, both canonical, for the user `user`: the directories above
/// the claim, then those above the executable, each once, then the
/// executable. A failing `stat` ends the walk it happens in.
#[cfg(unix)]
pub fn hazards(
    claim: &Path,
    executable: &Path,
    user: u32,
    mut stat: impl FnMut(&Path) -> io::Result<Stat>,
) -> Vec<Hazard> {
    let mut hazards = Vec::new();
    let mut visited = HashSet::new();
    for file in [claim, executable] {
        for directory in file.ancestors().skip(1) {
            if !visited.insert(directory) {
                continue;
            }
            let Ok(Stat { mode, uid }) = stat(directory) else {
                break;
            };
            if mode & WRITABLE != 0 && mode & STICKY == 0 {
                hazards.push(Hazard::WritableDirectory(directory.to_path_buf()));
            }
            if uid != user && uid != 0 {
                hazards.push(Hazard::ForeignDirectory(directory.to_path_buf()));
            }
        }
    }
    if stat(executable).is_ok_and(|stat| stat.mode & WRITABLE != 0) {
        hazards.push(Hazard::WritableExecutable(executable.to_path_buf()));
    }
    hazards
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    mod hazards {
        use std::collections::HashMap;

        use super::super::*;

        const USER: u32 = 1000;
        const CLAIM: &str = "/home/a/providers.d/pasejo.secretspec.json";
        const EXECUTABLE: &str = "/home/a/bin/pasejo";

        /// The hazards of a sound tree with `changes` (path, mode, owner)
        /// applied to it.
        fn found(changes: &[(&str, u32, u32)]) -> Vec<Hazard> {
            let mut tree = HashMap::from([
                ("/", (0o755, 0)),
                ("/home", (0o755, 0)),
                ("/home/a", (0o755, USER)),
                ("/home/a/providers.d", (0o700, USER)),
                ("/home/a/bin", (0o755, USER)),
                (EXECUTABLE, (0o755, USER)),
            ]);
            for &(path, mode, uid) in changes {
                tree.insert(path, (mode, uid));
            }
            hazards(Path::new(CLAIM), Path::new(EXECUTABLE), USER, |path| {
                let &(mode, uid) = path
                    .to_str()
                    .and_then(|path| tree.get(path))
                    .ok_or(io::ErrorKind::NotFound)?;
                Ok(Stat { mode, uid })
            })
        }

        fn writable(path: &str) -> Hazard {
            Hazard::WritableDirectory(PathBuf::from(path))
        }

        #[test]
        fn directories_of_the_user_and_root_are_sound() {
            assert_eq!(found(&[]), []);
        }

        #[test]
        fn a_group_writable_directory_is_reported_alone() {
            assert_eq!(
                found(&[("/home/a/providers.d", 0o775, USER)]),
                [writable("/home/a/providers.d")]
            );
        }

        #[test]
        fn the_sticky_bit_excuses_a_writable_directory() {
            assert_eq!(found(&[("/home", 0o1777, 0)]), []);
            assert_eq!(found(&[("/home", 0o777, 0)]), [writable("/home")]);
        }

        #[test]
        fn a_directory_of_another_user_is_reported() {
            let foreign = Hazard::ForeignDirectory(PathBuf::from("/home/a/bin"));
            assert_eq!(found(&[("/home/a/bin", 0o755, 1234)]), [foreign]);
            assert_eq!(found(&[("/home/a/bin", 0o755, 0)]), []);
        }

        #[test]
        fn a_writable_directory_of_another_user_is_reported_for_both() {
            assert_eq!(
                found(&[("/home/a/bin", 0o775, 1234)]),
                [
                    writable("/home/a/bin"),
                    Hazard::ForeignDirectory(PathBuf::from("/home/a/bin")),
                ]
            );
        }

        #[test]
        fn a_writable_executable_is_reported() {
            assert_eq!(
                found(&[(EXECUTABLE, 0o775, USER)]),
                [Hazard::WritableExecutable(PathBuf::from(EXECUTABLE))]
            );
        }

        #[test]
        fn a_shared_directory_is_reported_once_in_the_claims_order() {
            assert_eq!(
                found(&[
                    ("/home/a/bin", 0o775, USER),
                    ("/home/a", 0o775, USER),
                    ("/home/a/providers.d", 0o775, USER),
                ]),
                [
                    writable("/home/a/providers.d"),
                    writable("/home/a"),
                    writable("/home/a/bin"),
                ]
            );
        }

        #[test]
        fn a_failing_stat_ends_its_walk_without_a_hazard() {
            let hazards = hazards(Path::new(CLAIM), Path::new(EXECUTABLE), USER, |path| {
                if path == Path::new("/home/a") {
                    return Err(io::ErrorKind::PermissionDenied.into());
                }
                let mode = if path == Path::new("/home") {
                    0o777
                } else {
                    0o755
                };
                Ok(Stat { mode, uid: USER })
            });
            // The second walk starts below the failing directory, which
            // counts as visited, and goes on to those above it.
            assert_eq!(hazards, [writable("/home")]);
        }
    }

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
