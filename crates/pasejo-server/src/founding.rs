// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Which accounts may found organizations, and the operator commands that
//! let one account found them by its identifier.

use pasejo_protocol::Id;
use pasejo_protocol::api::OrgCreation;
use pasejo_server_core::billing::Subscription;
use pasejo_server_core::founding::{Founder, may_create_org};
use pasejo_server_core::storage::billing::BillingStorage;
use pasejo_server_core::storage::{Directory, FoundingGrant};

use crate::audit::{self, Event};
use crate::error::ApiResult;
use crate::state::AppState;
use crate::users;

/// Whether `account`, whose email address is `email`, may found an
/// organization, as `GET /v1/me` reports it: by `[orgs]`, by the
/// operator's grant, or by a paid subscription that pays for no
/// organization yet.
///
/// # Errors
///
/// Fails when the database does.
pub async fn verdict(state: &AppState, account: Id, email: &str) -> ApiResult<OrgCreation> {
    let paid = state
        .db
        .subscriptions_of(account)
        .await?
        .iter()
        .any(Subscription::may_found);
    if paid {
        return Ok(OrgCreation::Allowed);
    }
    granted_verdict(state, account, email).await
}

/// Whether `account`, whose email address is `email`, may found an
/// organization without a subscription.
///
/// `[orgs]` or the operator's grant decide. `POST /v1/orgs` asks here once
/// it found no subscription to claim for the organization
/// (`billing::claim_founding`).
///
/// # Errors
///
/// Fails when the database does.
pub async fn granted_verdict(state: &AppState, account: Id, email: &str) -> ApiResult<OrgCreation> {
    let granted = state.db.founding_granted(account).await?;
    Ok(may_create_org(
        Founder { email, granted },
        state.config.orgs.grant(),
    ))
}

/// Lets `account` found organizations and records the grant in the
/// server's audit chain; answers `false`, recording nothing, when it already
/// could.
///
/// # Errors
///
/// Fails when the account does not exist or the database does.
pub async fn allow(state: &AppState, account: Id) -> anyhow::Result<bool> {
    if users::summary(state, account)
        .await
        .map_err(|error| anyhow::anyhow!(error.message))?
        .is_none()
    {
        anyhow::bail!("no account {account}");
    }
    let granted = state.db.grant_founding(account, state.now()).await?;
    if granted {
        record(state, "founding.allow", account).await?;
    }
    Ok(granted)
}

/// Takes the founding grant of `account` back and records that in the
/// server's audit chain; answers `false`, recording nothing, when it had
/// none. Organizations the account already founded stay.
///
/// # Errors
///
/// Fails when the database does.
pub async fn revoke(state: &AppState, account: Id) -> anyhow::Result<bool> {
    let revoked = state.db.revoke_founding(account).await?;
    if revoked {
        record(state, "founding.revoke", account).await?;
    }
    Ok(revoked)
}

/// Every account the operator let found organizations, oldest grant first.
///
/// # Errors
///
/// Fails when the database does.
pub async fn grants(state: &AppState) -> anyhow::Result<Vec<FoundingGrant>> {
    Ok(state.db.founding_grants().await?)
}

async fn record(state: &AppState, action: &str, account: Id) -> anyhow::Result<()> {
    audit::record(state, None, Event::ok(action).detail(account.to_string()))
        .await
        .map_err(|error| anyhow::anyhow!(error.message))?;
    Ok(())
}
