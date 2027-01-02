// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The rules of the pasejo server without I/O, and the storage traits that
//! its backends implement. Everything here compiles to
//! `wasm32-unknown-unknown`; the hosted design (kajero `7f1e166a`) describes
//! the split.

#![forbid(unsafe_code)]
// Rule errors are the documented HTTP error responses.
#![allow(clippy::missing_errors_doc)]
// The storage traits ask for no `Send` future, because a Workers backend
// answers over JavaScript values, and the generic functions over them
// inherit that. The self-hosted backend's futures are `Send` anyway.
#![allow(clippy::future_not_send)]

pub mod abuse;
pub mod actions;
pub mod admission;
pub mod analytics;
pub mod api;
pub mod audit;
pub mod auth;
pub mod billing;
pub mod clock;
pub mod context;
pub mod error;
pub mod export;
#[cfg(test)]
mod fixtures;
pub mod flows;
pub mod founding;
pub mod invitations;
pub mod keys;
pub mod log;
pub mod maintenance;
pub mod net;
pub mod org_webhook;
pub mod orgs;
pub mod pages;
pub mod paper;
pub mod passkeys;
pub mod plans;
pub mod policy;
pub mod reviews;
pub mod storage;
pub mod stores;
#[cfg(feature = "testing")]
pub mod testing;
pub mod time;
pub mod users;
pub mod webhook;
pub mod workloads;

use std::str::FromStr;

use pasejo_protocol::Id;

use crate::error::{ApiError, ApiResult};

/// Parses an identifier from a request path; an unparsable one names no
/// resource.
pub fn parse_id(text: &str) -> ApiResult<Id> {
    Id::from_str(text).map_err(|_| ApiError::not_found("no such resource"))
}
