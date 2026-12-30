// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! `pasejo secret-service`: store files exported as collections of the
//! freedesktop Secret Service, which `pasejo-secret-service` serves on the
//! session bus.

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub mod install;
pub mod plan;
pub mod release;

#[cfg(target_os = "linux")]
mod collection;
#[cfg(target_os = "linux")]
mod events;
#[cfg(target_os = "linux")]
mod prompter;
#[cfg(target_os = "linux")]
pub mod serve;
