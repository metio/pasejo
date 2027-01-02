// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! `GET /v1/server`.

use pasejo_protocol::Millis;
use pasejo_protocol::api::ServerInfo;
use pasejo_protocol::envelope::PublicKey;

use crate::policy::{OperatorTable, operator_settings};

/// What a deployment says about itself. Each flag names a feature of its
/// own, so they stay separate fields.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone)]
pub struct ServerFacts<'a> {
    /// The public key checkpoints are signed with.
    pub checkpoint_key: PublicKey,
    pub oidc: bool,
    pub passkeys: bool,
    pub break_glass: bool,
    pub emergency_until: Option<Millis>,
    pub operator: &'a OperatorTable,
    /// Whether the server serves a checkout page.
    pub checkout: bool,
    /// Whether the server opens customer portal sessions.
    pub billing_portal: bool,
    /// Whether every organization's wrappings must be post-quantum.
    pub require_pq_wrappings: bool,
}

/// `GET /v1/server`
#[must_use]
pub fn server_info(facts: ServerFacts<'_>) -> ServerInfo {
    ServerInfo {
        version: env!("CARGO_PKG_VERSION").to_owned(),
        checkpoint_key: facts.checkpoint_key,
        oidc: facts.oidc,
        passkeys: facts.passkeys,
        break_glass: facts.break_glass,
        emergency_until: facts.emergency_until,
        policy: operator_settings(facts.operator),
        checkout: facts.checkout,
        billing_portal: facts.billing_portal,
        epoch_start: true,
        require_pq_wrappings: facts.require_pq_wrappings,
    }
}
