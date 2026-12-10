// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The Cloudflare Workers backend of the pasejo server.
//!
//! Every organization lives in one Durable Object and every account in
//! another; a D1 database holds the directory of organizations. The
//! storage of each is written over a synchronous SQLite [`sql::Connection`],
//! which is a Durable Object's `ctx.storage.sql` inside workerd and an
//! in-memory SQLite database in the native tests. The Worker and its
//! objects are built for `wasm32-unknown-unknown` only.

#![forbid(unsafe_code)]
// Storage errors are the documented failures of every trait method.
#![allow(clippy::missing_errors_doc)]
// The storage traits are `async`, and these implementations answer
// synchronously on purpose: a Durable Object's request must not yield
// between the statements of one call. Their futures hold the connection,
// which over JavaScript values is not `Send`, and the traits ask for none.
#![allow(clippy::unused_async_trait_impl, clippy::future_not_send)]

pub mod access;
pub mod account;
pub mod billing;
pub mod directory;
pub mod founding;
pub mod grant;
pub mod maintenance;
#[cfg(test)]
mod memory;
pub mod operator;
pub mod organization;
pub mod plans;
pub mod routing;
pub mod schema;
pub mod serving;
pub mod snapshot;
pub mod sql;
#[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
mod workers;

pub use self::account::AccountDatabase;
pub use self::directory::DirectoryDatabase;
pub use self::organization::OrganizationDatabase;
