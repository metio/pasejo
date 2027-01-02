// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! A blocking client for `pasejo-server`.
//!
//! The client signs every request with the device key, verifies everything
//! the server returns against the organization's membership log, and builds
//! commits from changes to a store's decrypted content. It holds no state
//! on disk: callers keep the session, the pinned log and the pinned index
//! versions between runs.

#![forbid(unsafe_code)]

pub mod actions;
pub mod admin;
pub mod archive;
pub mod audit;
pub mod billing;
pub mod epochs;
pub mod error;
#[cfg(test)]
mod fixtures;
pub mod keys;
pub mod opened;
pub mod org;
pub mod paper;
pub mod passkey;
pub mod recipient;
pub mod reviews;
pub mod server_store;
pub mod session;
pub mod store;
pub mod tls;
pub mod transport;
pub mod workload;

pub use crate::error::{Error, Result, Unavailable};
pub use crate::transport::{Client, Clock, DeviceIdentity, Session};
