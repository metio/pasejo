// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! What the server checks about policies beyond replay.

use pasejo_protocol::api::ErrorCode;
use pasejo_protocol::log::{Body, Entry};
use pasejo_protocol::policy;

use crate::error::{ApiError, ApiResult};

/// Refuses an `org.policy` entry setting a key or value this server cannot
/// parse.
///
/// The log therefore never holds a policy the server could not enforce or
/// check. Unsetting any key stays allowed.
///
/// # Errors
///
/// Fails with `rejected`, naming the first such key.
pub fn admit(entry: &Entry) -> ApiResult<()> {
    if let Body::OrgPolicy { set, .. } = &entry.body
        && let Some(key) = set
            .iter()
            .find(|(key, setting)| policy::parse(key, setting.scope, &setting.value).is_none())
            .map(|(key, _)| key)
    {
        return Err(ApiError::new(
            ErrorCode::Rejected,
            format!("the policy {key} is unknown to this server, or its value is invalid"),
        ));
    }
    Ok(())
}

/// The audit detail of an entry: its kind, and for `org.policy` the keys it
/// sets and unsets.
#[must_use]
pub fn describe(body: &Body) -> String {
    match body {
        Body::OrgPolicy { set, unset } => {
            let mut parts = Vec::new();
            if !set.is_empty() {
                parts.push(format!(
                    "set {}",
                    set.keys()
                        .map(String::as_str)
                        .collect::<Vec<_>>()
                        .join(", ")
                ));
            }
            if !unset.is_empty() {
                parts.push(format!("unset {}", unset.join(", ")));
            }
            format!("{}: {}", body.kind(), parts.join("; "))
        }
        _ => body.kind().to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use pasejo_protocol::log::PolicySetting;
    use pasejo_protocol::policy::Scope;
    use serde_json::json;

    use super::*;

    fn patch(set: &[(&str, Scope, serde_json::Value)], unset: &[&str]) -> Body {
        Body::OrgPolicy {
            set: set
                .iter()
                .map(|(key, scope, value)| {
                    (
                        (*key).to_owned(),
                        PolicySetting {
                            scope: *scope,
                            value: value.clone(),
                        },
                    )
                })
                .collect(),
            unset: unset.iter().map(|key| (*key).to_owned()).collect(),
        }
    }

    #[test]
    fn the_audit_detail_names_the_keys() {
        let body = patch(
            &[
                ("clipboard_allowed", Scope::Client, json!(false)),
                ("clipboard_clear_seconds", Scope::Client, json!(20)),
            ],
            &["export_allowed"],
        );
        assert_eq!(
            describe(&body),
            "org.policy: set clipboard_allowed, clipboard_clear_seconds; unset export_allowed"
        );
        assert_eq!(describe(&patch(&[], &["a"])), "org.policy: unset a");
        assert_eq!(
            describe(&Body::StoreDelete {
                store: pasejo_protocol::Id([1; 16])
            }),
            "store.delete"
        );
    }
}
