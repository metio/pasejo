// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! Management operations on an organization's membership log, without I/O.
//!
//! An [`Operation`] names a change: approving or revoking a device, a role,
//! a team, the settings, a policy, a store grant or the recovery recipient.
//! [`draft`] checks it against the verified [`OrgLog`], the effective
//! policy and the log's own rules, and returns a [`Draft`]: the unsigned
//! entry, the payload it becomes and the message both halves of the
//! composite signature cover. The caller signs that message with whatever
//! holds its key (a file, a platform key store, `WebCrypto` and WASM) and
//! hands the signature to [`finish`], which returns the envelope to append
//! or to propose for a second admin.
//!
//! Nothing here fetches, sleeps, spawns or reads a clock: the caller passes
//! the time in [`Actor`] and fresh identifiers in the operation, so the
//! crate builds for `wasm32-unknown-unknown` and every client runs the same
//! checks. After the server answers `conflict`, draft the same operation
//! again against the refetched log, which re-runs every check.
//!
//! [`actions::plan`] turns each pending action the server computes into the
//! operations it asks for, or into what else a client does about it.
//!
//! [`consequences`] says what a draft brings about for the access to stores, so
//! a client tells the person before it signs.
//!
//! [`view`] derives what an admin reads first, members and teams, from the
//! same verified log.
//!
//! [`workload`] turns what an admin typed about a machine's device into the
//! digest its record lists.
//!
//! [`OrgLog`]: pasejo_protocol::log::OrgLog

#![forbid(unsafe_code)]

pub mod actions;
mod change;
mod consequences;
mod operation;
mod rules;
pub mod stores;
#[cfg(test)]
mod tests;
pub mod view;
pub mod workload;

pub use change::{Actor, Draft, Refusal, Route, Signed, draft, finish, sign, signature};
pub use consequences::{Consequence, consequences};
pub use operation::{Operation, SettingsPatch};
pub use rules::{
    ChangeWarning, ClassicExposure, SettingsWarning, change_warnings, check_policy_setting,
    check_unset_key, classic_exposure, entry_warnings, settings_warnings,
};
