// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The hosted service's founding by invitation in front of a self-hosted
//! server: `GET /v1/me` gains the verdict and the request's state, and
//! `POST /v1/founding/request` takes requests, with the rules of
//! `pasejo_server_core::founding` the Worker applies. The self-hosted
//! server takes no requests, so clients of the hosted service test against
//! this front.

use std::sync::{Arc, Mutex};

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::extract::{Request, State};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use pasejo_protocol::api::{FoundingRequestBody, FoundingRequestStatus, Me, OrgCreation};
use pasejo_server_core::error::ApiResult;
use pasejo_server_core::founding::{check_note, may_request};

use super::Wrap;

/// What the front knows of the one account it serves.
#[derive(Debug, Default)]
pub struct Front {
    state: Mutex<Account>,
}

#[derive(Debug, Default)]
struct Account {
    granted: bool,
    /// The waiting or last decided request, with its note.
    request: Option<(Option<String>, Option<bool>)>,
    /// The notes of every request the front accepted.
    notes: Vec<Option<String>>,
}

impl Account {
    const fn status(&self) -> FoundingRequestStatus {
        if self.granted {
            return FoundingRequestStatus::Granted;
        }
        match self.request {
            None => FoundingRequestStatus::None,
            Some((_, None)) => FoundingRequestStatus::Pending,
            Some((_, Some(_))) => FoundingRequestStatus::Declined,
        }
    }
}

impl Front {
    /// The wrap that puts this front before a server's router.
    pub fn wrap(self: &Arc<Self>) -> Wrap {
        let front = Arc::clone(self);
        Arc::new(move |router: Router| {
            router.layer(middleware::from_fn_with_state(Arc::clone(&front), answer))
        })
    }

    /// The operator decides the waiting request; a grant lets the account
    /// found organizations.
    pub fn decide(&self, grant: bool) {
        let mut account = self.state.lock().unwrap();
        if let Some((_, decision)) = account.request.as_mut() {
            *decision = Some(grant);
        }
        account.granted = grant;
    }

    /// The notes of the requests the front accepted, oldest first.
    pub fn notes(&self) -> Vec<Option<String>> {
        self.state.lock().unwrap().notes.clone()
    }

    fn request(&self, body: &[u8]) -> ApiResult<FoundingRequestStatus> {
        let body: FoundingRequestBody = serde_json::from_slice(body)?;
        let note = check_note(body.note.as_deref())?;
        {
            let mut account = self.state.lock().unwrap();
            may_request(account.status())?;
            account.request = Some((note.clone(), None));
            account.notes.push(note);
        }
        Ok(FoundingRequestStatus::Pending)
    }

    fn me(&self, me: Me) -> Me {
        let account = self.state.lock().unwrap();
        Me {
            org_creation: Some(if account.granted {
                OrgCreation::Allowed
            } else {
                OrgCreation::Forbidden
            }),
            founding_request: Some(account.status()),
            invite_only: true,
            ..me
        }
    }
}

async fn answer(State(front): State<Arc<Front>>, request: Request, next: Next) -> Response {
    let path = request.uri().path().to_owned();
    let method = request.method().clone();
    match (method.as_str(), path.as_str()) {
        ("POST", "/v1/founding/request") => {
            let body = to_bytes(request.into_body(), 4096).await.unwrap();
            match front.request(&body) {
                Ok(status) => axum::Json(status).into_response(),
                Err(error) => error.into_response(),
            }
        }
        ("GET", "/v1/me") => {
            let response = next.run(request).await;
            if !response.status().is_success() {
                return response;
            }
            let (parts, body) = response.into_parts();
            let bytes = to_bytes(body, 1 << 20).await.unwrap();
            let me: Me = serde_json::from_slice(&bytes).unwrap();
            let bytes = serde_json::to_vec(&front.me(me)).unwrap();
            let mut response = Response::from_parts(parts, Body::from(bytes));
            response
                .headers_mut()
                .remove(axum::http::header::CONTENT_LENGTH);
            response
        }
        _ => next.run(request).await,
    }
}
