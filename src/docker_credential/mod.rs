// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! The pure parts of `pasejo docker-credential`: the credential helper
//! protocol of Docker and Podman, the names of registries, and the choice of
//! the one secret that answers a request.

pub mod protocol;
pub mod registry;
pub mod select;
