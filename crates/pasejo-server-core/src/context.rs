// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! What every backend knows about a request while serving it: where it came
//! from and who is behind it, for audit events.

use std::net::IpAddr;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

use pasejo_protocol::Id;

/// Who is behind a request, for audit events.
#[derive(Debug, Clone, Default)]
pub struct Actor {
    pub user: Option<Id>,
    pub device: Option<Id>,
    pub session_kind: Option<String>,
}

/// Per-request context shared between middleware, extractors and handlers.
#[derive(Debug)]
pub struct RequestCtx {
    pub ip: IpAddr,
    pub user_agent: Option<String>,
    actor: Mutex<Actor>,
    audited: AtomicBool,
}

impl RequestCtx {
    #[must_use]
    pub fn new(ip: IpAddr, user_agent: Option<String>) -> Self {
        Self {
            ip,
            user_agent,
            actor: Mutex::default(),
            audited: AtomicBool::new(false),
        }
    }

    #[must_use]
    pub fn actor(&self) -> Actor {
        self.actor
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    pub fn set_user(&self, user: Option<Id>, session_kind: &str) {
        let mut actor = self
            .actor
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        actor.user = user;
        actor.session_kind = Some(session_kind.to_owned());
    }

    pub fn set_device(&self, device: Option<Id>) {
        self.actor
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .device = device;
    }

    pub fn mark_audited(&self) {
        self.audited.store(true, Ordering::Relaxed);
    }

    #[must_use]
    pub fn audited(&self) -> bool {
        self.audited.load(Ordering::Relaxed)
    }
}
