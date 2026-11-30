// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The server's user records: people identified by OIDC issuer and
//! subject, users provisioned by SCIM before their first sign-in, and
//! machines named by workload rules.

use pasejo_protocol::Id;
use pasejo_protocol::api::UserSummary;
use pasejo_server_core::storage::{AccountStorage, NewUser};
pub use pasejo_server_core::users::{MACHINE, UNLINKED};

use crate::error::ApiResult;
use crate::oidc::Identity;
use crate::state::AppState;

/// Finds or creates the user an OIDC identity signs in as. A SCIM user with
/// the same verified email and no linked identity yet becomes that user.
///
/// # Errors
///
/// Fails when the database does.
pub async fn sign_in(state: &AppState, identity: &Identity) -> ApiResult<Id> {
    let db = &state.db;
    if let Some(user) = db
        .user_by_identity(&identity.issuer, &identity.subject)
        .await?
    {
        db.update_user(user, &identity.email, &identity.name)
            .await?;
        return Ok(user);
    }
    if !identity.email.is_empty()
        && let Some(user) = db.user_by_email(UNLINKED, &identity.email).await?
    {
        db.link_user(
            user,
            UNLINKED,
            &identity.issuer,
            &identity.subject,
            &identity.name,
        )
        .await?;
        return Ok(user);
    }
    insert(
        state,
        &identity.issuer,
        &identity.subject,
        &identity.email,
        &identity.name,
        false,
    )
    .await
}

/// Finds or creates the machine user `name`.
///
/// # Errors
///
/// Fails when the database does.
pub async fn machine(state: &AppState, name: &str) -> ApiResult<Id> {
    if let Some(user) = state.db.user_by_identity(MACHINE, name).await? {
        return Ok(user);
    }
    insert(state, MACHINE, name, "", name, true).await
}

/// Whether `user` is a machine user.
///
/// # Errors
///
/// Fails when the database does.
pub async fn is_machine(state: &AppState, user: Id) -> ApiResult<bool> {
    Ok(state.db.user_has_issuer(user, MACHINE).await?)
}

/// Creates an unlinked user for SCIM.
///
/// # Errors
///
/// Fails when the database does.
pub async fn provision(state: &AppState, email: &str, name: &str) -> ApiResult<Id> {
    let subject = Id::random().to_string();
    insert(state, UNLINKED, &subject, email, name, false).await
}

async fn insert(
    state: &AppState,
    issuer: &str,
    subject: &str,
    email: &str,
    name: &str,
    machine: bool,
) -> ApiResult<Id> {
    let id = Id::random();
    state
        .db
        .insert_user(NewUser {
            id,
            issuer,
            subject,
            email,
            name,
            machine,
            created: state.now(),
        })
        .await?;
    Ok(id)
}

/// Updates a user's email and display name.
///
/// # Errors
///
/// Fails when the database does.
pub async fn rename(state: &AppState, user: Id, email: &str, name: &str) -> ApiResult<()> {
    Ok(state.db.update_user(user, email, name).await?)
}

/// Sets whether a user may sign in.
///
/// # Errors
///
/// Fails when the database does.
pub async fn set_active(state: &AppState, user: Id, active: bool) -> ApiResult<bool> {
    Ok(state.db.set_user_active(user, active).await?)
}

/// One user's summary.
///
/// # Errors
///
/// Fails when the database does.
pub async fn summary(state: &AppState, user: Id) -> ApiResult<Option<UserSummary>> {
    Ok(state.db.user_summary(user).await?)
}

/// Summaries of `users`, skipping unknown ones.
///
/// # Errors
///
/// Fails when the database does.
pub async fn summaries(
    state: &AppState,
    users: impl IntoIterator<Item = Id>,
) -> ApiResult<Vec<UserSummary>> {
    let mut summaries = Vec::new();
    for user in users {
        if let Some(summary) = summary(state, user).await? {
            summaries.push(summary);
        }
    }
    Ok(summaries)
}

/// Every user.
///
/// # Errors
///
/// Fails when the database does.
pub async fn all(state: &AppState) -> ApiResult<Vec<UserSummary>> {
    Ok(state.db.user_summaries().await?)
}
