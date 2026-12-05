// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! `GET /v1/server`.

use pasejo_protocol::Millis;
use pasejo_protocol::api::ServerInfo;
use pasejo_protocol::envelope::PublicKey;

use crate::policy::{OperatorTable, operator_settings};

/// What a deployment says about itself.
#[derive(Debug, Clone)]
pub struct ServerFacts<'a> {
    /// The public key checkpoints are signed with.
    pub checkpoint_key: PublicKey,
    pub oidc: bool,
    pub passkeys: bool,
    pub break_glass: bool,
    pub emergency_until: Option<Millis>,
    pub operator: &'a OperatorTable,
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
    }
}
