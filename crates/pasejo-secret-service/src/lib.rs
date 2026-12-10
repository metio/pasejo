// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! The freedesktop Secret Service (`org.freedesktop.secrets`) over
//! pluggable collections.
//!
//! The host implements [`backend::Collection`] for each store it exports,
//! [`backend::Prompter`] for identities that ask the user, and
//! [`backend::Events`] to record accesses, then calls `serve`. The D-Bus
//! layer exists on Linux only; sessions, paths, naming, matching and the
//! lock schedule are plain functions on every system.

#![forbid(unsafe_code)]

pub mod backend;
pub mod items;
pub mod memory;
pub mod schedule;
pub mod session;

#[cfg(target_os = "linux")]
mod service;

#[cfg(target_os = "linux")]
pub use service::{ServeError, ServeOptions, StopHandle, StopSignal, serve, stop_handle};
