// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Who may found organizations on the hosted service, the accounts'
//! requests to, and the operator's decisions on them.
//!
//! A signed-in account that may not found asks with
//! `POST /v1/founding/request` and an optional short note; the directory
//! keeps one request per account. `GET /v1/me` tells the account where its
//! request stands and whether founding is by invitation only (the
//! `FOUNDING` variable: `open`, or invitation only for anything else). The
//! operator lists the requests at `GET /_operator/founding/requests` and
//! decides one with `POST /_operator/founding/requests/{account}/grant` or
//! `…/decline`, behind the same Cloudflare Access application and bearer
//! token as the restore routes (see [`crate::operator`]). Granting writes
//! the account's founding grant, which [`crate::serving::may_found`] reads.
//! No email is collected: the operator answers through the request's state,
//! which the console shows.

use std::str::FromStr;

use pasejo_protocol::api::{FoundingRequestBody, FoundingRequestStatus, Me};
use pasejo_protocol::{Id, Millis};
use pasejo_server_core::api::Reply;
use pasejo_server_core::error::{ApiError, ApiResult};
use pasejo_server_core::founding::{
    Admission, Decision, FoundingRequest, check_note, may_request, request_status,
};
use pasejo_server_core::storage::billing::BillingStorage;
use pasejo_server_core::storage::{Directory, FoundingRequestStorage};
use serde::Serialize;

use crate::serving::may_found;

/// The route a signed-in account asks to found organizations at.
pub const REQUEST_PATH: &str = "/v1/founding/request";

/// The variable naming who may found organizations ([`Admission::parse`]).
pub const ADMISSION_VAR: &str = "FOUNDING";

/// The prefix of the operator's founding routes.
pub const PREFIX: &str = "/_operator/founding/requests";

/// What the operator asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Call {
    /// `GET /_operator/founding/requests`: every request, oldest first.
    List,
    /// `POST …/{account}/grant` or `…/decline`.
    Decide(Id, Decision),
}

/// The call of an operator founding route, or `None` for any other path or
/// method.
#[must_use]
pub fn route(method: &str, path: &str) -> Option<Call> {
    let rest = path.strip_prefix(PREFIX)?;
    if rest.is_empty() {
        return (method == "GET").then_some(Call::List);
    }
    let (account, action) = rest.strip_prefix('/')?.split_once('/')?;
    let account = Id::from_str(account).ok()?;
    let decision = match (method, action) {
        ("POST", "grant") => Decision::Granted,
        ("POST", "decline") => Decision::Declined,
        _ => return None,
    };
    Some(Call::Decide(account, decision))
}

/// Completes `GET /v1/me` as the account object answered it.
///
/// The directory adds what only it knows: whether the account may found
/// organizations, where its founding request stands and whether founding
/// is by invitation only.
///
/// # Errors
///
/// Fails when the directory does.
pub async fn answer_me<D: Directory + FoundingRequestStorage + BillingStorage>(
    directory: &D,
    me: Me,
    admission: Admission,
) -> ApiResult<Me> {
    let verdict = may_found(directory, me.user, admission).await?;
    let granted = directory.founding_granted(me.user).await?;
    let request = directory.founding_request(me.user).await?;
    Ok(Me {
        org_creation: Some(verdict),
        founding_request: Some(request_status(request.as_ref(), granted)),
        invite_only: admission == Admission::InviteOnly,
        ..me
    })
}

/// `POST /v1/founding/request` of `account` with `body`: stores a waiting
/// request and answers its state.
///
/// # Errors
///
/// Fails with `bad_request` for a malformed body or note, and `conflict`
/// when the account may found already or its request still waits.
pub async fn request<D: Directory + FoundingRequestStorage>(
    directory: &D,
    account: Id,
    body: &[u8],
    now: Millis,
) -> ApiResult<FoundingRequestStatus> {
    let body: FoundingRequestBody = if body.is_empty() {
        FoundingRequestBody::default()
    } else {
        serde_json::from_slice(body)?
    };
    let note = check_note(body.note.as_deref())?;
    let granted = directory.founding_granted(account).await?;
    let existing = directory.founding_request(account).await?;
    may_request(request_status(existing.as_ref(), granted))?;
    if !directory
        .put_founding_request(account, note.as_deref(), now)
        .await?
    {
        may_request(FoundingRequestStatus::Pending)?;
    }
    Ok(FoundingRequestStatus::Pending)
}

/// One request as the operator's listing shows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, serde::Deserialize)]
pub struct Listed {
    pub account: Id,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    pub requested: Millis,
    /// `granted` or `declined`; absent while the request waits.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decision: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decided: Option<Millis>,
}

impl From<FoundingRequest> for Listed {
    fn from(request: FoundingRequest) -> Self {
        Self {
            account: request.account,
            note: request.note,
            requested: request.requested,
            decision: request
                .decision
                .map(|(decision, _)| decision.as_str().to_owned()),
            decided: request.decision.map(|(_, decided)| decided),
        }
    }
}

/// Answers an operator founding call.
pub async fn operate<D: Directory + FoundingRequestStorage>(
    directory: &D,
    call: Call,
    now: Millis,
) -> Reply {
    Reply::from_result(decide(directory, call, now).await)
}

async fn decide<D: Directory + FoundingRequestStorage>(
    directory: &D,
    call: Call,
    now: Millis,
) -> ApiResult<serde_json::Value> {
    let (account, decision) = match call {
        Call::List => {
            let listed: Vec<Listed> = directory
                .founding_requests()
                .await?
                .into_iter()
                .map(Listed::from)
                .collect();
            return Ok(serde_json::json!({ "requests": listed }));
        }
        Call::Decide(account, decision) => (account, decision),
    };
    let waiting = directory
        .founding_request(account)
        .await?
        .is_some_and(|request| request.decision.is_none());
    if !waiting {
        return Err(ApiError::not_found("this account has no waiting request"));
    }
    // The grant is written before the decision: should the decision fail,
    // the account stands granted anyway, since a grant outranks a request.
    if decision == Decision::Granted {
        directory.grant_founding(account, now).await?;
    }
    if !directory
        .decide_founding_request(account, decision, now)
        .await?
    {
        return Err(ApiError::not_found("this account has no waiting request"));
    }
    Ok(serde_json::json!({ "account": account, "decision": decision.as_str() }))
}

#[cfg(test)]
mod tests;
