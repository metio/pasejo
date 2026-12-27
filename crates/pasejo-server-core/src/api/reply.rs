// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! A handler's answer, independent of any HTTP stack.

use pasejo_protocol::api::{ErrorBody, ErrorCode};
use serde::Serialize;

use crate::error::{ApiError, ApiResult};

/// A JSON answer: its status, its body and, for a refusal, the code the
/// body carries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reply {
    pub status: u16,
    pub body: Vec<u8>,
    pub code: Option<ErrorCode>,
}

impl Reply {
    /// `value` as a JSON body with `status`.
    #[must_use]
    pub fn json<T: Serialize>(status: u16, value: &T) -> Self {
        match serde_json::to_vec(value) {
            Ok(body) => Self {
                status,
                body,
                code: None,
            },
            Err(error) => Self::error(ApiError::from(anyhow::Error::from(error))),
        }
    }

    /// A refusal, with the same body as the self-hosted server's answer.
    #[must_use]
    pub fn error(error: ApiError) -> Self {
        let body = ErrorBody {
            code: error.code,
            message: error.message,
            current_version: error.current_version,
            policy: error.policy,
        };
        Self {
            status: error.code.status(),
            body: serde_json::to_vec(&body).unwrap_or_default(),
            code: Some(error.code),
        }
    }

    /// `200` with the value, or the refusal.
    #[must_use]
    pub fn from_result<T: Serialize>(result: ApiResult<T>) -> Self {
        match result {
            Ok(value) => Self::json(200, &value),
            Err(error) => Self::error(error),
        }
    }

    /// `204` without a body, or the refusal.
    #[must_use]
    pub fn empty(result: ApiResult<()>) -> Self {
        match result {
            Ok(()) => Self {
                status: 204,
                body: Vec::new(),
                code: None,
            },
            Err(error) => Self::error(error),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refusals_carry_their_code_and_status() {
        let reply = Reply::error(ApiError::not_found("no such enrollment"));
        assert_eq!(reply.status, 404);
        assert_eq!(reply.code, Some(ErrorCode::NotFound));
        let body: ErrorBody = serde_json::from_slice(&reply.body).unwrap();
        assert_eq!(body.message, "no such enrollment");
    }

    #[test]
    fn values_answer_200() {
        let reply = Reply::from_result::<u8>(Ok(7));
        assert_eq!(
            (reply.status, reply.body, reply.code),
            (200, b"7".to_vec(), None)
        );
    }
}
