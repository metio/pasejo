// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! The rules the browser console shares with every other client, compiled to
//! WebAssembly: the membership log's replay, policies, the
//! management operations of `pasejo-admin` and the verification of audit
//! chains.
//!
//! Script sends one JSON request per call and reads one JSON answer (see
//! [`abi`]). Replayed logs and running audit verifications stay in the
//! module, addressed by handles, so an entry is verified once. The module holds
//! no key: it returns the bytes to sign, and script signs them with `WebCrypto`
//! and `xwing.wasm`.

pub mod abi;
pub mod audit;
#[allow(clippy::too_many_lines)] // `dispatch` is one flat match over the requests.
pub mod calls;
pub mod view;

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests;
