// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! A local, append-only record of every credential the browser host hands
//! to an extension, and of every value the Secret Service hands to a
//! client. It names what was released where, never the secret material
//! itself.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::marker::PhantomData;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use anyhow::{Context, Result};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::cli::{data_dir, i18n};

const FILE_NAME: &str = "browser-releases.jsonl";

/// The kind of line a log holds: which file in the data directory it is
/// kept in, and how a failure to lock that file is reported.
pub trait LogEntry: Serialize + DeserializeOwned {
    const FILE_NAME: &'static str;

    fn lock_error(path: &str) -> String;
}

impl LogEntry for Release {
    const FILE_NAME: &'static str = FILE_NAME;

    fn lock_error(path: &str) -> String {
        i18n::error_browser_release_log_lock(path)
    }
}

/// Once the log would grow past this size it is moved aside to `<log>.1`,
/// replacing an older rotation, so the two files together stay bounded.
const MAX_LOG_BYTES: u64 = 1024 * 1024;

/// One line of the log.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Release {
    /// UTC timestamp in RFC 3339 form.
    pub time: String,
    /// The domain a password was released for, or the relying party a
    /// passkey signed for.
    pub domain: String,
    pub store: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub caller: Option<String>,
    /// What was released. Lines without it record passwords.
    #[serde(default, skip_serializing_if = "ReleaseKind::is_password")]
    pub kind: ReleaseKind,
    /// The origin of the page a passkey signed for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin: Option<String>,
    /// Whether a passkey assertion also released outputs of the passkey's
    /// pseudo-random function. Neither inputs nor outputs are recorded.
    #[serde(default, skip_serializing_if = "is_false")]
    pub prf: bool,
}

// serde's skip_serializing_if passes a reference.
#[allow(clippy::trivially_copy_pass_by_ref)]
const fn is_false(value: &bool) -> bool {
    !*value
}

/// What a release handed out: a password, or a passkey assertion, which
/// releases a signature and never the key.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReleaseKind {
    #[default]
    Password,
    Passkey,
}

impl ReleaseKind {
    #[allow(clippy::trivially_copy_pass_by_ref)]
    const fn is_password(&self) -> bool {
        matches!(self, Self::Password)
    }
}

impl Release {
    pub fn now(domain: &str, store: &str, name: &str, caller: Option<&str>) -> Self {
        let seconds = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_secs());
        Self {
            time: rfc3339_utc(seconds),
            domain: domain.to_owned(),
            store: store.to_owned(),
            name: name.to_owned(),
            caller: caller.map(str::to_owned),
            kind: ReleaseKind::Password,
            origin: None,
            prf: false,
        }
    }

    /// The password of `name` released for a page on `origin`, recorded
    /// under the origin's host as its domain.
    pub fn password_now(origin: &str, store: &str, name: &str, caller: Option<&str>) -> Self {
        let domain = pasejo_match::matcher::extract_host(origin).unwrap_or_else(|| origin.into());
        Self {
            origin: Some(origin.to_owned()),
            ..Self::now(&domain, store, name, caller)
        }
    }

    /// An assertion the passkey `name` signed for `rp_id` on `origin`;
    /// `prf` says whether it released PRF outputs as well.
    pub fn passkey_now(
        rp_id: &str,
        origin: &str,
        store: &str,
        name: &str,
        caller: Option<&str>,
        prf: bool,
    ) -> Self {
        Self {
            kind: ReleaseKind::Passkey,
            origin: Some(origin.to_owned()),
            prf,
            ..Self::now(rp_id, store, name, caller)
        }
    }
}

/// The entries of the log, oldest first, and how many lines could not be
/// read as an entry.
#[derive(Debug)]
pub struct Entries<T = Release> {
    pub releases: Vec<T>,
    pub unreadable_lines: usize,
}

impl<T> Default for Entries<T> {
    fn default() -> Self {
        Self {
            releases: vec![],
            unreadable_lines: 0,
        }
    }
}

#[derive(Debug)]
pub struct ReleaseLog<T = Release> {
    path: PathBuf,
    max_bytes: u64,
    entry: PhantomData<fn() -> T>,
}

impl<T> Clone for ReleaseLog<T> {
    fn clone(&self) -> Self {
        Self {
            path: self.path.clone(),
            max_bytes: self.max_bytes,
            entry: PhantomData,
        }
    }
}

impl<T: LogEntry> ReleaseLog<T> {
    pub const fn new(path: PathBuf) -> Self {
        Self {
            path,
            max_bytes: MAX_LOG_BYTES,
            entry: PhantomData,
        }
    }

    /// The log in pasejo's local data directory.
    pub fn in_data_dir() -> Option<Self> {
        data_dir::local_data_dir().map(|dir| Self::new(dir.join(T::FILE_NAME)))
    }

    #[cfg(test)]
    pub fn path(&self) -> &Path {
        &self.path
    }

    fn rotated_path(&self) -> PathBuf {
        suffixed(&self.path, ".1")
    }

    fn lock_path(&self) -> PathBuf {
        suffixed(&self.path, ".lock")
    }

    /// Appends one entry. Concurrent writers, whether worker threads of one
    /// host or several hosts started by different browsers, serialise on an
    /// advisory lock of a sibling file, so rotation and append cannot
    /// interleave.
    pub fn append(&self, release: &T) -> Result<()> {
        let display = self.path.display().to_string();
        if let Some(parent) = self.path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).with_context(|| {
                i18n::error_failed_to_create_directory(&parent.display().to_string())
            })?;
        }
        let lock =
            open_private(&self.lock_path(), false).with_context(|| T::lock_error(&display))?;
        lock.lock().with_context(|| T::lock_error(&display))?;

        let mut line = serde_json::to_vec(release)?;
        line.push(b'\n');
        let current = match fs::metadata(&self.path) {
            Ok(metadata) => metadata.len(),
            Err(error) if error.kind() == io::ErrorKind::NotFound => 0,
            Err(error) => {
                return Err(error).with_context(|| i18n::error_failed_to_write_file(&display));
            }
        };
        let line_len = u64::try_from(line.len()).unwrap_or(u64::MAX);
        if current > 0 && current.saturating_add(line_len) > self.max_bytes {
            fs::rename(&self.path, self.rotated_path())
                .with_context(|| i18n::error_failed_to_write_file(&display))?;
        }
        let mut file = open_private(&self.path, true)
            .with_context(|| i18n::error_failed_to_write_file(&display))?;
        file.write_all(&line)
            .and_then(|()| file.sync_all())
            .with_context(|| i18n::error_failed_to_write_file(&display))?;
        drop(lock);
        Ok(())
    }

    /// Reads the rotated file, then the current one. Missing files count as
    /// empty.
    pub fn read(&self) -> Result<Entries<T>> {
        let mut entries = Entries::default();
        for path in [self.rotated_path(), self.path.clone()] {
            let content = match fs::read_to_string(&path) {
                Ok(content) => content,
                Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
                Err(error) => {
                    return Err(error).with_context(|| {
                        i18n::error_cannot_read_file(&path.display().to_string())
                    });
                }
            };
            for line in content.lines().filter(|line| !line.trim().is_empty()) {
                match serde_json::from_str::<T>(line) {
                    Ok(release) => entries.releases.push(release),
                    Err(_) => entries.unreadable_lines = entries.unreadable_lines.saturating_add(1),
                }
            }
        }
        Ok(entries)
    }
}

fn suffixed(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(suffix);
    PathBuf::from(name)
}

/// Opens `path` for writing, creating it readable by the owner only on Unix.
fn open_private(path: &Path, append: bool) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.create(true);
    if append {
        options.append(true);
    } else {
        options.write(true).truncate(false);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)
}

/// Formats seconds since the Unix epoch as `YYYY-MM-DDTHH:MM:SSZ`, using the
/// days-to-civil-date conversion of the proleptic Gregorian calendar.
pub fn rfc3339_utc(seconds: u64) -> String {
    let days = seconds / 86_400;
    let of_day = seconds % 86_400;
    let (hour, minute, second) = (of_day / 3_600, of_day % 3_600 / 60, of_day % 60);

    let shifted = days + 719_468;
    let era = shifted / 146_097;
    let day_of_era = shifted % 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_index = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_index + 2) / 5 + 1;
    let month = if month_index < 10 {
        month_index + 3
    } else {
        month_index - 9
    };
    let year = year_of_era + era * 400 + u64::from(month <= 2);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn release(name: &str) -> Release {
        Release {
            time: "2025-11-06T12:00:00Z".into(),
            domain: "example.com".into(),
            store: "personal".into(),
            name: name.into(),
            caller: Some("chrome-extension://abcdefgh/".into()),
            kind: ReleaseKind::Password,
            origin: None,
            prf: false,
        }
    }

    #[test]
    fn rfc3339_utc_formats_known_instants() {
        assert_eq!(rfc3339_utc(0), "1970-01-01T00:00:00Z");
        assert_eq!(rfc3339_utc(951_782_400), "2000-02-29T00:00:00Z");
        assert_eq!(rfc3339_utc(1_709_210_096), "2024-02-29T12:34:56Z");
        assert_eq!(rfc3339_utc(1_762_430_400), "2025-11-06T12:00:00Z");
        assert_eq!(rfc3339_utc(4_102_444_799), "2099-12-31T23:59:59Z");
    }

    #[test]
    fn appended_releases_read_back_in_order() {
        crate::cli::i18n::init_for_tests();
        let temp = assert_fs::TempDir::new().unwrap();
        let log = ReleaseLog::new(temp.path().join("nested").join(FILE_NAME));
        log.append(&release("alice")).unwrap();
        log.append(&release("bob")).unwrap();
        let entries = log.read().unwrap();
        assert_eq!(entries.releases, vec![release("alice"), release("bob")]);
        assert_eq!(entries.unreadable_lines, 0);
    }

    #[test]
    fn each_release_is_one_json_line_without_an_unknown_caller() {
        crate::cli::i18n::init_for_tests();
        let temp = assert_fs::TempDir::new().unwrap();
        let log = ReleaseLog::new(temp.path().join(FILE_NAME));
        let mut anonymous = release("alice");
        anonymous.caller = None;
        log.append(&anonymous).unwrap();
        let content = fs::read_to_string(log.path()).unwrap();
        assert_eq!(
            content,
            "{\"time\":\"2025-11-06T12:00:00Z\",\"domain\":\"example.com\",\"store\":\"personal\",\"name\":\"alice\"}\n"
        );
    }

    #[test]
    fn a_passkey_release_names_its_kind_and_origin() {
        crate::cli::i18n::init_for_tests();
        let temp = assert_fs::TempDir::new().unwrap();
        let log = ReleaseLog::new(temp.path().join(FILE_NAME));
        let mut passkey = Release::passkey_now(
            "example.com",
            "https://login.example.com",
            "personal",
            "alice",
            None,
            false,
        );
        passkey.time = "2025-11-06T12:00:00Z".into();
        log.append(&passkey).unwrap();
        let content = fs::read_to_string(log.path()).unwrap();
        assert_eq!(
            content,
            "{\"time\":\"2025-11-06T12:00:00Z\",\"domain\":\"example.com\",\"store\":\"personal\",\"name\":\"alice\",\"kind\":\"passkey\",\"origin\":\"https://login.example.com\"}\n"
        );
        let mut with_prf = passkey.clone();
        with_prf.prf = true;
        log.append(&with_prf).unwrap();
        let content = fs::read_to_string(log.path()).unwrap();
        assert!(content.ends_with(",\"prf\":true}\n"), "{content}");
        assert_eq!(log.read().unwrap().releases, vec![passkey, with_prf]);
    }

    #[test]
    fn a_missing_log_reads_as_empty() {
        let temp = assert_fs::TempDir::new().unwrap();
        let entries = ReleaseLog::<Release>::new(temp.path().join(FILE_NAME))
            .read()
            .unwrap();
        assert!(entries.releases.is_empty());
        assert_eq!(entries.unreadable_lines, 0);
    }

    #[test]
    fn unreadable_lines_are_counted_and_skipped() {
        let temp = assert_fs::TempDir::new().unwrap();
        let log = ReleaseLog::<Release>::new(temp.path().join(FILE_NAME));
        let valid = serde_json::to_string(&release("alice")).unwrap();
        fs::write(log.path(), format!("{{\"time\":\n{valid}\nnot json\n")).unwrap();
        let entries = log.read().unwrap();
        assert_eq!(entries.releases, vec![release("alice")]);
        assert_eq!(entries.unreadable_lines, 2);
    }

    #[test]
    fn a_full_log_is_rotated_and_both_files_are_read() {
        crate::cli::i18n::init_for_tests();
        let temp = assert_fs::TempDir::new().unwrap();
        let line_len = serde_json::to_vec(&release("alice")).unwrap().len() as u64 + 1;
        let log = ReleaseLog::<Release> {
            path: temp.path().join(FILE_NAME),
            max_bytes: line_len * 2,
            entry: PhantomData,
        };
        for name in ["alice", "bob", "carol"] {
            log.append(&release(name)).unwrap();
        }
        let rotated = fs::read_to_string(log.rotated_path()).unwrap();
        assert_eq!(rotated.lines().count(), 2);
        let current = fs::read_to_string(log.path()).unwrap();
        assert_eq!(current.lines().count(), 1);
        let names: Vec<String> = log
            .read()
            .unwrap()
            .releases
            .into_iter()
            .map(|r| r.name)
            .collect();
        assert_eq!(names, ["alice", "bob", "carol"]);
    }

    #[test]
    fn a_second_rotation_keeps_the_size_bounded() {
        crate::cli::i18n::init_for_tests();
        let temp = assert_fs::TempDir::new().unwrap();
        let line_len = serde_json::to_vec(&release("alice")).unwrap().len() as u64 + 1;
        let log = ReleaseLog::<Release> {
            path: temp.path().join(FILE_NAME),
            max_bytes: line_len,
            entry: PhantomData,
        };
        for name in ["alice", "bob", "carol"] {
            log.append(&release(name)).unwrap();
        }
        let names: Vec<String> = log
            .read()
            .unwrap()
            .releases
            .into_iter()
            .map(|r| r.name)
            .collect();
        assert_eq!(names, ["bob", "carol"]);
    }

    #[cfg(unix)]
    #[test]
    fn the_log_is_readable_by_its_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        crate::cli::i18n::init_for_tests();
        let temp = assert_fs::TempDir::new().unwrap();
        let log = ReleaseLog::new(temp.path().join(FILE_NAME));
        log.append(&release("alice")).unwrap();
        let mode = fs::metadata(log.path()).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    #[test]
    fn concurrent_appends_keep_every_line_whole() {
        crate::cli::i18n::init_for_tests();
        let temp = assert_fs::TempDir::new().unwrap();
        let log = ReleaseLog::new(temp.path().join(FILE_NAME));
        std::thread::scope(|scope| {
            for worker in 0..8 {
                let log = &log;
                scope.spawn(move || {
                    for index in 0..20 {
                        log.append(&release(&format!("w{worker}-{index}"))).unwrap();
                    }
                });
            }
        });
        let entries = log.read().unwrap();
        assert_eq!(entries.releases.len(), 160);
        assert_eq!(entries.unreadable_lines, 0);
    }

    #[test]
    fn appending_fails_when_the_log_path_is_a_directory() {
        crate::cli::i18n::init_for_tests();
        let temp = assert_fs::TempDir::new().unwrap();
        let path = temp.path().join(FILE_NAME);
        fs::create_dir(&path).unwrap();
        assert!(ReleaseLog::new(path).append(&release("alice")).is_err());
    }
}
