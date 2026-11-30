// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! Readers and writers of the files other password managers import and
//! export. A reader turns a file into [`crate::entry::Entry`] values; a
//! writer turns entries into a file.

pub mod apple_csv;
pub mod bitwarden_json;
pub mod csv_file;
pub mod firefox_csv;
pub mod google_csv;
pub mod keepassxc_csv;
pub mod password_store;
