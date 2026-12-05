// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! One process-wide handler for Ctrl-C, SIGTERM and SIGHUP.
//!
//! `ctrlc::set_handler` allows a single handler per process, so every caller
//! that has to outlive one of these signals shares this flag. Once installed,
//! the signals set the flag instead of ending the process, which lets a
//! caller run its cleanup: clearing the clipboard, or wiping the file an
//! editor had open. The handler is a function, not an ignored disposition, so
//! child processes start with the default action for these signals.

use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, Ordering};

static INTERRUPTED: AtomicBool = AtomicBool::new(false);
static INSTALLED: OnceLock<Result<(), String>> = OnceLock::new();

/// Installs the handler on the first call and returns whether it is in place.
/// The error of a failed installation is returned on every call, so each
/// caller can say what the missing handler means for it.
pub fn install() -> Result<(), &'static str> {
    INSTALLED
        .get_or_init(|| {
            ctrlc::set_handler(|| INTERRUPTED.store(true, Ordering::Relaxed))
                .map_err(|error| error.to_string())
        })
        .as_ref()
        .copied()
        .map_err(String::as_str)
}

/// Forgets signals that arrived before the caller's critical section began.
pub fn reset() {
    INTERRUPTED.store(false, Ordering::Relaxed);
}

/// Whether one of the signals arrived since the last [`reset`].
pub fn interrupted() -> bool {
    INTERRUPTED.load(Ordering::Relaxed)
}
