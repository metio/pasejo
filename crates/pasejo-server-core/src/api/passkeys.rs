// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Passkey ceremonies over the storage of the account that holds the
//! passkey: the self-hosted server's database, or the Worker's account
//! object.

use pasejo_protocol::Id;
use pasejo_protocol::Millis;

use crate::error::{ApiError, ApiResult};
use crate::passkeys::{self, Assertion, CEREMONY_LIFETIME, RelyingParty};
use crate::storage::passkeys::PasskeyStorage;

/// Verifies a sign-in `assertion` against the passkey `storage` holds.
///
/// `state` is the encoded state of the ceremony it answers. The
/// challenge is spent, so the answer verifies once, and the passkey's use
/// and new sign count are recorded. Answers the account it signed in.
///
/// A classic passkey of an account that refuses them is turned away only
/// after its answer verified and the challenge is spent, so nobody but the
/// holder of its key learns of the refusal, and its use is not recorded.
///
/// # Errors
///
/// Fails with `unauthorized` for an unknown passkey, an answer that does
/// not verify and a challenge answered before, and with `classic_passkey`
/// for a classic passkey the account refuses.
pub async fn verify_sign_in<S: PasskeyStorage>(
    storage: &S,
    party: &RelyingParty,
    state: &[u8],
    assertion: &Assertion,
    now: Millis,
) -> ApiResult<Id> {
    let credential_id = assertion.credential_id();
    let stored = storage
        .passkey(&credential_id)
        .await?
        .ok_or_else(|| ApiError::unauthorized("the passkey is unknown"))?;
    let changed = passkeys::finish_assertion(party, state, assertion, &stored, now)?;
    let challenge = assertion.challenge()?;
    if !storage
        .spend_challenge(&challenge, now + CEREMONY_LIFETIME)
        .await?
    {
        return Err(ApiError::unauthorized("the challenge was answered before"));
    }
    storage
        .account_keys(stored.user)
        .await?
        .admit_sign_in(passkeys::cose_algorithm(&stored.static_state))?;
    storage
        .record_passkey_use(&credential_id, changed.as_deref(), now)
        .await?;
    Ok(stored.user)
}
