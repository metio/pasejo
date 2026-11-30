// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! Readers and writers of the files other password managers import and
//! export. A reader turns a file into [`crate::entry::Entry`] values; a
//! writer turns entries into a file.

pub mod bitwarden_json;
pub mod google_csv;
