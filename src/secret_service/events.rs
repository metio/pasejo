// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! Records accesses in the release log and logs what the service did.

use std::collections::HashMap;

use pasejo_secret_service::backend::{Access, AccessKind, Error, Events, LockReason};

use super::release::{self, Action};
use crate::browser::release_log::ReleaseLog;
use crate::cli::i18n;

pub struct LoggingEvents {
    pub log: ReleaseLog<release::Access>,
    /// Store name by collection label, for the release log.
    pub stores: HashMap<String, String>,
}

impl Events for LoggingEvents {
    fn record(&self, access: &Access<'_>) -> Result<(), Error> {
        let action = match access.kind {
            AccessKind::Read => Action::Read,
            AccessKind::Create => Action::Create,
            AccessKind::Write => Action::Write,
            AccessKind::Delete => Action::Delete,
        };
        let store = self
            .stores
            .get(access.collection)
            .map_or(access.collection, String::as_str);
        let line = release::Access::now(
            action,
            store,
            access.item,
            access.label,
            &access.caller.bus_name,
            access.caller.pid,
            access.caller.executable.as_deref(),
        );
        self.log.append(&line).map_err(|error| {
            log::warn!("{error:#}");
            Error::Failed(i18n::error_secret_service_release_log_failed())
        })
    }

    fn serving(&self) {
        i18n::secret_service_serving();
    }

    fn unlocked(&self, collection: &str) {
        i18n::secret_service_unlocked(collection);
    }

    fn unlock_failed(&self, collection: &str, error: &Error) {
        let reason = match error {
            Error::Failed(message) => message.clone(),
            Error::Locked | Error::NoSuchItem | Error::Exists => String::new(),
        };
        i18n::secret_service_unlock_failed(collection, &reason);
    }

    fn locked(&self, collection: &str, reason: LockReason) {
        match reason {
            LockReason::Requested => i18n::secret_service_locked_requested(collection),
            LockReason::Idle => i18n::secret_service_locked_idle(collection),
            LockReason::ScreenLock => i18n::secret_service_locked_screen_lock(collection),
            LockReason::Sleep => i18n::secret_service_locked_sleep(collection),
            LockReason::Shutdown => i18n::secret_service_locked_shutdown(collection),
        }
    }
}
