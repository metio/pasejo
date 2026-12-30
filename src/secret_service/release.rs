// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! The lines of the Secret Service release log: every value handed to a
//! client and every change a client made, with who asked.

use std::time::SystemTime;

use serde::{Deserialize, Serialize};

use crate::browser::release_log::{LogEntry, rfc3339_utc};
use crate::cli::i18n;

/// What a client did with an item.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    Read,
    Create,
    Write,
    Delete,
}

/// One line of `secret-service-releases.jsonl`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Access {
    /// UTC timestamp in RFC 3339 form.
    pub time: String,
    pub action: Action,
    pub store: String,
    pub name: String,
    pub label: String,
    /// The client's unique bus name.
    pub bus_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub executable: Option<String>,
}

impl Access {
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    #[allow(clippy::too_many_arguments)]
    pub fn now(
        action: Action,
        store: &str,
        name: &str,
        label: &str,
        bus_name: &str,
        pid: Option<u32>,
        executable: Option<&str>,
    ) -> Self {
        let seconds = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_secs());
        Self {
            time: rfc3339_utc(seconds),
            action,
            store: store.to_owned(),
            name: name.to_owned(),
            label: label.to_owned(),
            bus_name: bus_name.to_owned(),
            pid,
            executable: executable.map(str::to_owned),
        }
    }
}

impl LogEntry for Access {
    const FILE_NAME: &'static str = "secret-service-releases.jsonl";

    fn lock_error(path: &str) -> String {
        i18n::error_secret_service_release_log_lock(path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::browser::release_log::ReleaseLog;

    #[test]
    fn accesses_are_one_json_line_each_and_read_back() {
        crate::cli::i18n::init_for_tests();
        let temp = assert_fs::TempDir::new().unwrap();
        let log = ReleaseLog::<Access>::new(temp.path().join(Access::FILE_NAME));
        let mut access = Access::now(
            Action::Read,
            "desktop",
            "generic/token-000001",
            "Token",
            ":1.42",
            Some(42),
            Some("/usr/bin/git"),
        );
        access.time = String::from("2026-12-03T12:00:00Z");
        log.append(&access).unwrap();
        let content = std::fs::read_to_string(temp.path().join(Access::FILE_NAME)).unwrap();
        assert_eq!(
            content,
            "{\"time\":\"2026-12-03T12:00:00Z\",\"action\":\"read\",\"store\":\"desktop\",\"name\":\"generic/token-000001\",\"label\":\"Token\",\"bus_name\":\":1.42\",\"pid\":42,\"executable\":\"/usr/bin/git\"}\n"
        );
        assert_eq!(log.read().unwrap().releases, vec![access]);
    }
}
