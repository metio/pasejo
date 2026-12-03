// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! `systemd-credential serve`: secrets handed to systemd units through
//! `LoadCredential=` and a socket-activated pasejo. The address, allowlist
//! and cgroup checks are pure; `peer` asks the kernel and `serve` composes
//! them with the store.

pub mod address;
pub mod allowlist;
pub mod cgroup;
pub mod peer;
pub mod reply;
pub mod serve;
