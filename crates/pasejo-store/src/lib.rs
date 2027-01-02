// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! The age-encrypted store file of pasejo: a TOML document holding the
//! store's recipients, secrets, one-time passwords, passkeys, Secret Service
//! metadata, settings and the integrity fields (store key and generation),
//! encrypted to every recipient. The CLI and the apps read and write it through
//! this crate, so both produce the same bytes and merge concurrent edits the
//! same way. The password generator that fills a secret's first line lives here
//! for the same reason: both generate under the same rules and defaults.
//!
//! The crate carries no user-facing text. Errors and merge conflicts are
//! data, which callers turn into localized messages.

#![forbid(unsafe_code)]

mod crypto;
mod error;
pub mod generator;
pub mod integrity;
pub mod merge;
mod model;
mod objects;
pub mod recipient;
pub mod secret_service;
pub mod tag;
pub mod yubikey;

pub use pasejo_protocol::passkey::Passkey;

pub use crate::crypto::{decrypt_bytes, decrypt_store, encrypt, encrypt_store};
pub use crate::error::Error;
pub use crate::integrity::{Changes, Pin, StoreKey, StoreKeyChange};
pub use crate::model::{
    OneTimePassword, OneTimePasswordAlgorithm, OneTimePasswordType, PasswordStore, Recipient,
    StoreSettings,
};
pub use crate::objects::{ObjectError, UnknownOneTimePassword, recovery_store};
