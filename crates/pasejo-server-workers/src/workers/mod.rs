// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The Worker and its Durable Objects.
//!
//! The front Worker routes each request: `/v1/orgs/{org}/…` to the
//! organization's object in the `eu` jurisdiction, everything else to
//! itself. Each object opens its storage when workerd constructs it, which
//! migrates the object's schema before its first request.
//!
//! The server's handlers do not run here yet, so every route answers
//! `unavailable`. The request a route will hand an object, carrying the
//! actor the account object resolved, is not defined yet either.

mod sql;

use js_sys::{Function, Reflect};
use pasejo_protocol::api::{ErrorBody, ErrorCode};
use wasm_bindgen::{JsCast, JsValue};
use worker::{
    DurableObject, Env, ObjectNamespace, Request, Response, Result, State, durable_object, event,
};

use self::sql::ObjectSql;
use crate::routing::{self, Route};
use crate::{AccountDatabase, OrganizationDatabase};

fn unavailable() -> Result<Response> {
    let body = ErrorBody {
        code: ErrorCode::Unavailable,
        message: "this deployment does not serve the request yet".to_owned(),
        current_version: None,
        policy: None,
    };
    Ok(Response::from_json(&body)?.with_status(ErrorCode::Unavailable.status()))
}

/// The organization namespace restricted to [`routing::JURISDICTION`].
fn organizations(env: &Env) -> Result<ObjectNamespace> {
    let namespace = env.durable_object(routing::ORGANIZATIONS)?;
    let restrict = Reflect::get(namespace.as_ref(), &JsValue::from_str("jurisdiction"))?
        .dyn_into::<Function>()?;
    Ok(restrict
        .call1(
            namespace.as_ref(),
            &JsValue::from_str(routing::JURISDICTION),
        )?
        .unchecked_into())
}

#[event(fetch)]
async fn fetch(request: Request, env: Env, _context: worker::Context) -> Result<Response> {
    match routing::route(&request.path()) {
        Route::Organization(org) => {
            organizations(&env)?
                .id_from_name(&org.to_string())?
                .get_stub()?
                .fetch_with_request(request)
                .await
        }
        Route::Front => unavailable(),
    }
}

/// One organization's object.
#[durable_object]
pub struct Organization {
    #[expect(
        dead_code,
        reason = "the handlers that read it do not run in the Worker yet"
    )]
    storage: OrganizationDatabase<ObjectSql>,
}

impl DurableObject for Organization {
    fn new(state: State, _env: Env) -> Self {
        let storage = OrganizationDatabase::open(ObjectSql::new(&state.storage()))
            .unwrap_or_else(|error| panic!("cannot open the organization's storage: {error:#}"));
        Self { storage }
    }

    async fn fetch(&self, _request: Request) -> Result<Response> {
        unavailable()
    }
}

/// One account's object.
#[durable_object]
pub struct Account {
    #[expect(
        dead_code,
        reason = "the handlers that read it do not run in the Worker yet"
    )]
    storage: AccountDatabase<ObjectSql>,
}

impl DurableObject for Account {
    fn new(state: State, _env: Env) -> Self {
        let storage = AccountDatabase::open(ObjectSql::new(&state.storage()))
            .unwrap_or_else(|error| panic!("cannot open the account's storage: {error:#}"));
        Self { storage }
    }

    async fn fetch(&self, _request: Request) -> Result<Response> {
        unavailable()
    }
}
