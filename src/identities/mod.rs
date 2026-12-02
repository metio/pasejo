// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

pub mod callbacks;
mod files;

pub use self::files::{is_passphrase_protected, read, read_with_callbacks, read_without_terminal};
