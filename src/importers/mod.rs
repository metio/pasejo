// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! Reading the stores of other password managers that keep one encrypted
//! file per secret. Decryption needs the user's keys and programs, so it
//! lives in the CLI; the plaintexts go through
//! `pasejo_match::formats::password_store` and the shared import pipeline.

pub mod age_store;
pub mod gpg_store;
pub mod store_dir;
