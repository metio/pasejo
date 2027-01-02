// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! A front before the server that loses answers, gives answers of its own
//! and records what passed.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use axum::extract::Request;
use axum::middleware::{Next, from_fn};
use axum::response::{IntoResponse, Response};
use pasejo_protocol::api::ErrorCode;
use pasejo_server_core::error::ApiError;
use reqwest::StatusCode;

use super::Wrap;

/// What happens to one request.
#[derive(Clone, Copy)]
pub enum Fault {
    /// The server handles it and the connection breaks before the answer.
    Lost,
    /// The server never sees it and the front answers this code.
    Coded(ErrorCode),
    /// The server never sees it and the front answers this status with a
    /// body that names no code.
    Plain(StatusCode),
    /// The server handles it as if no front were there.
    Passes,
}

/// Each fault meets the first request with its method whose path ends in
/// its suffix, in the order they were added.
#[derive(Clone, Default)]
pub struct Faults {
    pending: Arc<Mutex<VecDeque<(&'static str, &'static str, Fault)>>>,
    passed: Arc<Mutex<Vec<String>>>,
}

impl Faults {
    pub fn add(&self, method: &'static str, suffix: &'static str, fault: Fault) {
        self.pending
            .lock()
            .unwrap()
            .push_back((method, suffix, fault));
    }

    /// Every request since the last call, as `METHOD path status`, where a
    /// lost answer counts with the status the server gave it. Fails when a
    /// fault met no request.
    pub fn take(&self) -> Vec<String> {
        assert!(
            self.pending.lock().unwrap().is_empty(),
            "a fault met no request"
        );
        self.take_passed()
    }

    /// Like [`Self::take`], while faults still wait for their request.
    pub fn take_passed(&self) -> Vec<String> {
        std::mem::take(&mut *self.passed.lock().unwrap())
    }

    fn fault_for(&self, request: &Request) -> Fault {
        let mut pending = self.pending.lock().unwrap();
        pending
            .iter()
            .position(|(method, suffix, _)| {
                request.method().as_str() == *method && request.uri().path().ends_with(suffix)
            })
            .and_then(|index| pending.remove(index))
            .map_or(Fault::Passes, |(_, _, fault)| fault)
    }

    async fn answer(self, request: Request, next: Next) -> Response {
        let fault = self.fault_for(&request);
        let line = format!("{} {}", request.method(), request.uri().path());
        let response = match fault {
            Fault::Coded(code) => ApiError::new(code, "injected").into_response(),
            Fault::Plain(status) => (status, "injected").into_response(),
            Fault::Lost | Fault::Passes => next.run(request).await,
        };
        self.passed
            .lock()
            .unwrap()
            .push(format!("{line} {}", response.status().as_u16()));
        if matches!(fault, Fault::Lost) {
            // Ends the connection's task, which closes the connection
            // without an answer, and prints no panic message.
            std::panic::resume_unwind(Box::new("answer lost"));
        }
        response
    }

    pub fn wrap(&self) -> Wrap {
        let faults = self.clone();
        Arc::new(move |router| {
            let faults = faults.clone();
            router.layer(from_fn(move |request, next| {
                faults.clone().answer(request, next)
            }))
        })
    }
}
