// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

pub mod callbacks;
mod files;

#[cfg(target_os = "linux")]
pub use self::files::read_with_callbacks;
pub use self::files::{is_passphrase_protected, read, read_without_terminal};
