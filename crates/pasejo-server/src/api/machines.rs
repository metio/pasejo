// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The machine users an organization's admins create, so a workload signs
//! in without a rule in the server's configuration.
//!
//! Creating one gives it nothing: an admin makes it a member and binds its
//! SPIFFE ID in the membership log.

use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use pasejo_protocol::Id;
use pasejo_protocol::api::{CreateMachine, ErrorCode, UserSummary, Users};
use pasejo_protocol::log::Role;
use pasejo_server_core::api::Backend as _;
use pasejo_server_core::storage::MachineStorage;
use pasejo_server_core::workloads::{MAX_MACHINES, check_machine_name};

use crate::audit::{self, Event};
use crate::auth::{Authed, OrgAccess};
use crate::error::{ApiError, ApiResult};
use crate::state::{AppState, parse_id};

/// `POST /v1/orgs/{org}/machines`: creates the machine user `name`, or
/// answers the one that has the name already.
pub async fn create(
    State(state): State<AppState>,
    Path(org): Path<String>,
    authed: Authed,
) -> ApiResult<(StatusCode, Json<UserSummary>)> {
    let org = parse_id(&org)?;
    // The guard keeps two requests from passing the limit together.
    let _guard = state.lock_appends(org).await;
    let access = OrgAccess::load(&state, &authed, org).await?;
    access.require(&[Role::Admin])?;
    let CreateMachine { name } = authed.json()?;
    check_machine_name(&name)?;
    if let Some(existing) = state.db.machine_by_name(org, &name).await? {
        return Ok((StatusCode::OK, Json(existing)));
    }
    if state.db.machines(org).await?.len() >= MAX_MACHINES {
        return Err(ApiError::new(
            ErrorCode::Conflict,
            format!("the organization has {MAX_MACHINES} machines already"),
        ));
    }
    let created = state
        .db
        .insert_machine(org, Id::random(), &name, state.now())
        .await?;
    // Another process of this server may have created it meanwhile.
    let machine = state
        .db
        .machine_by_name(org, &name)
        .await?
        .ok_or_else(ApiError::internal)?;
    if !created {
        return Ok((StatusCode::OK, Json(machine)));
    }
    audit::record(
        &state,
        Some(&authed.ctx),
        Event::ok("machine.create")
            .org(org)
            .detail(format!("{name} {}", machine.id)),
    )
    .await?;
    Ok((StatusCode::CREATED, Json(machine)))
}

/// `GET /v1/orgs/{org}/machines`: every machine created in the
/// organization, including those that are no members.
pub async fn list(
    State(state): State<AppState>,
    Path(org): Path<String>,
    authed: Authed,
) -> ApiResult<Json<Users>> {
    let org = parse_id(&org)?;
    let access = OrgAccess::load(&state, &authed, org).await?;
    access.require(&[Role::Admin])?;
    Ok(Json(Users {
        users: state.db.machines(org).await?,
    }))
}
