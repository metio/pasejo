// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! A session's view of one organization.

use std::sync::Arc;

use pasejo_protocol::Id;
use pasejo_protocol::api::ErrorCode;
use pasejo_protocol::device::DeviceRecord;
use pasejo_protocol::log::{OrgLog, Role};

use super::{Authed, Backend};
use crate::admission::require_binding_session;
use crate::auth::SessionKind;
use crate::error::{ApiError, ApiResult};
use crate::policy;
use crate::storage::ScimStorage;

/// A session's view of one organization.
pub struct OrgAccess {
    pub org: Id,
    pub log: Arc<OrgLog>,
    pub user: Option<Id>,
    pub device: Option<DeviceRecord>,
    pub role: Option<Role>,
    pub break_glass: bool,
}

impl OrgAccess {
    /// Resolves the session's device and role in `org`, refusing a client
    /// below the organization's minimum version.
    ///
    /// # Errors
    ///
    /// Fails with `unknown_org` for an unknown organization and with
    /// `policy` for an outdated client.
    pub async fn load<B: Backend>(backend: &B, authed: &Authed, org: Id) -> ApiResult<Self> {
        let access = Self::load_any_version(backend, authed, org).await?;
        policy::require_version(
            &policy::effective(backend.operator(), &access.log),
            authed.ctx.user_agent.as_deref(),
        )?;
        Ok(access)
    }

    /// Resolves the session's device and role in `org` for clients of any
    /// version, so an outdated client can still read the log and its
    /// enrollment and show why it is refused. A user whom SCIM deactivated
    /// in the organization holds neither, even before the log removes them.
    ///
    /// # Errors
    ///
    /// Fails with `unknown_org` for an unknown organization, with
    /// `forbidden` for a session confined to another one, whether or not
    /// this one exists, with `unauthorized` once the binding that started a
    /// confined session has ended, with `policy`
    /// for a request from outside the organization's `allowed_networks`,
    /// and with `plan_lapsed` or `plan_disabled` for a request the
    /// organization's plan does not allow now.
    pub async fn load_any_version<B: Backend>(
        backend: &B,
        authed: &Authed,
        org: Id,
    ) -> ApiResult<Self> {
        let binding = authed.session.binding.as_ref();
        if binding.is_some_and(|binding| binding.org != org) {
            return Err(ApiError::forbidden(
                "this session reaches only its own organization",
            ));
        }
        let log = backend.log(org).await?;
        if let Some(binding) = binding {
            binding.require(authed.session.user, &log)?;
        }
        policy::require_network(backend.operator(), &log, authed.ctx.ip)?;
        require_binding_session(backend.storage(), backend.operator(), &log, &authed.session)
            .await?;
        backend
            .admit_route(org, &authed.method, &authed.path)
            .await?;
        let user = authed.session.user;
        let suspended = match user {
            Some(user) => backend.storage().scim_suspended(org, user).await?,
            None => false,
        };
        let paper = authed.session.kind == SessionKind::Paper;
        // A paper device's key acts only in a paper session, and a paper
        // session only through its paper device, so neither reaches what
        // the other may do.
        let device = if suspended {
            None
        } else {
            user.and_then(|user| {
                log.state()
                    .devices_of(user)
                    .find(|device| authed.session.speaks_for(device))
                    .filter(|device| device.is_paper() == paper)
                    .cloned()
            })
        };
        if paper && device.is_none() {
            return Err(ApiError::forbidden(
                "a paper device's session reaches only its own organization",
            ));
        }
        // The log limits what a paper device signs; on the server its
        // session holds no organization role either.
        let role = if suspended || paper {
            None
        } else {
            user.and_then(|user| log.state().members.get(&user).copied())
        };
        authed
            .ctx
            .set_device(device.as_ref().map(|device| device.id));
        Ok(Self {
            org,
            log,
            user,
            device,
            role,
            break_glass: authed.session.kind == SessionKind::BreakGlass,
        })
    }

    /// The session's active device in the organization.
    ///
    /// # Errors
    ///
    /// Fails with `pending_device` while the device is not in the log.
    pub fn device(&self) -> ApiResult<&DeviceRecord> {
        self.device.as_ref().ok_or_else(|| {
            ApiError::new(
                ErrorCode::PendingDevice,
                "this device is not active in the organization",
            )
        })
    }

    /// Requires an active device whose user holds one of `roles`.
    ///
    /// # Errors
    ///
    /// Fails with `pending_device` or `forbidden`.
    pub fn require(&self, roles: &[Role]) -> ApiResult<&DeviceRecord> {
        let device = self.device()?;
        match self.role {
            Some(role) if roles.contains(&role) => Ok(device),
            _ => Err(ApiError::forbidden("your role does not allow this")),
        }
    }

    #[must_use]
    pub fn has_role(&self, roles: &[Role]) -> bool {
        self.device.is_some() && self.role.is_some_and(|role| roles.contains(&role))
    }
}
