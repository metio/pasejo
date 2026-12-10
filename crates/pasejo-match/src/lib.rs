// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! Matches stored credentials against the domain a browser or an app asks
//! for. A query returns metadata only; [`matcher::reveal`] releases a
//! credential only for a secret the query returns for the same domain.

#![forbid(unsafe_code)]

pub mod entry;
pub mod formats;
pub mod import;
pub mod lookalike;
pub mod matcher;
pub mod parser;
pub mod passkey;
pub mod policy;
