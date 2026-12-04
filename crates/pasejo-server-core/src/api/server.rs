// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! `GET /v1/server`.

use pasejo_protocol::Millis;
use pasejo_protocol::api::ServerInfo;
use pasejo_protocol::checkpoint::KeyEndorsement;
use pasejo_protocol::encoding::Fixed;

use crate::policy::{OperatorTable, operator_settings};

/// What a deployment says about itself.
#[derive(Debug, Clone)]
pub struct ServerFacts<'a> {
    /// The public key checkpoints are signed with.
    pub checkpoint_key: Fixed<32>,
    /// The ML-DSA-65 half of the checkpoint key, endorsed by the Ed25519
    /// half, when the key is hybrid.
    pub checkpoint_endorsement: Option<KeyEndorsement>,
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
        checkpoint_endorsement: facts.checkpoint_endorsement,
        oidc: facts.oidc,
        passkeys: facts.passkeys,
        break_glass: facts.break_glass,
        emergency_until: facts.emergency_until,
        policy: operator_settings(facts.operator),
    }
}
