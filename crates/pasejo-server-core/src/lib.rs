// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The rules of the pasejo server without I/O, and the storage traits that
//! its backends implement. Everything here compiles to
//! `wasm32-unknown-unknown`; the hosted design (kajero `7f1e166a`) describes
//! the split.

// Rule errors are the documented HTTP error responses.
#![allow(clippy::missing_errors_doc)]

pub mod actions;
pub mod audit;
pub mod auth;
pub mod clock;
pub mod error;
pub mod export;
#[cfg(test)]
mod fixtures;
pub mod flows;
pub mod founding;
pub mod keys;
pub mod log;
pub mod orgs;
pub mod paper;
pub mod passkeys;
pub mod reviews;
pub mod storage;
pub mod stores;
pub mod time;
pub mod users;

use std::str::FromStr;

use pasejo_protocol::Id;

use crate::error::{ApiError, ApiResult};

/// Parses an identifier from a request path; an unparsable one names no
/// resource.
pub fn parse_id(text: &str) -> ApiResult<Id> {
    Id::from_str(text).map_err(|_| ApiError::not_found("no such resource"))
}
