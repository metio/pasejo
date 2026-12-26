// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! What connects the organization to other systems: SCIM tokens for its
//! directory and the webhook that receives its audit events. Every call is
//! for admins; the server refuses anyone else with
//! [`MobileError::Refused`].

use crate::device::{Device, parse_id};
use crate::error::MobileError;

/// A new SCIM token.
#[derive(Clone, PartialEq, Eq, uniffi::Record)]
pub struct ScimToken {
    pub token_id: String,
    /// The token as UTF-8, which the server answers only this once. The
    /// app fills it with zeros after use.
    pub token: Vec<u8>,
}

/// Leaves the token out, so logging the record does not give it away.
impl std::fmt::Debug for ScimToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ScimToken")
            .field("token_id", &self.token_id)
            .finish_non_exhaustive()
    }
}

/// A live SCIM token, without its secret.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ScimTokenView {
    pub token_id: String,
    /// In milliseconds since the epoch.
    pub created: u64,
}

/// The organization's audit webhook. Times are in milliseconds since the
/// epoch.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct WebhookView {
    pub url: String,
    pub created: u64,
    /// When the signing secret was last generated.
    pub rotated: u64,
}

/// What setting the webhook answered.
#[derive(Clone, PartialEq, Eq, uniffi::Record)]
pub struct WebhookSet {
    pub url: String,
    /// The signing secret as UTF-8, present only when the server generated
    /// one, which it does when the webhook is created. It is never
    /// answered again; the app fills it with zeros after use.
    pub secret: Option<Vec<u8>>,
}

/// Says whether there is a secret, never which.
impl std::fmt::Debug for WebhookSet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WebhookSet")
            .field("url", &self.url)
            .field("has_secret", &self.secret.is_some())
            .finish_non_exhaustive()
    }
}

#[uniffi::export]
#[allow(clippy::needless_pass_by_value)]
impl Device {
    /// Creates a SCIM token for the organization's directory.
    ///
    /// # Errors
    ///
    /// Fails like [`Device::admin_view`].
    pub fn create_scim_token(&self) -> Result<ScimToken, MobileError> {
        self.administer(|client, log, _, _| {
            let created = client.create_scim_token(log.state().org)?;
            Ok(ScimToken {
                token_id: created.id.to_string(),
                token: created.token.into_bytes(),
            })
        })
    }

    /// The live SCIM tokens.
    ///
    /// # Errors
    ///
    /// Fails like [`Device::admin_view`].
    pub fn scim_tokens(&self) -> Result<Vec<ScimTokenView>, MobileError> {
        self.administer(|client, log, _, _| {
            Ok(client
                .scim_tokens(log.state().org)?
                .into_iter()
                .map(|token| ScimTokenView {
                    token_id: token.id.to_string(),
                    created: token.created,
                })
                .collect())
        })
    }

    /// Revokes a SCIM token; the directory using it loses access at once.
    ///
    /// # Errors
    ///
    /// `NotFound` for an unknown token, and like [`Device::admin_view`].
    pub fn revoke_scim_token(&self, token_id: String) -> Result<(), MobileError> {
        let token = parse_id(&token_id)?;
        self.administer(|client, log, _, _| client.revoke_scim_token(log.state().org, token))
    }

    /// The organization's audit webhook, or `None` when it has none.
    ///
    /// # Errors
    ///
    /// Fails like [`Device::admin_view`].
    pub fn webhook(&self) -> Result<Option<WebhookView>, MobileError> {
        self.administer(|client, log, _, _| {
            Ok(client
                .org_webhook(log.state().org)?
                .map(|webhook| WebhookView {
                    url: webhook.url,
                    created: webhook.created,
                    rotated: webhook.rotated,
                }))
        })
    }

    /// Points the audit webhook at `url`, creating it when the
    /// organization has none.
    ///
    /// # Errors
    ///
    /// `Refused` for a URL the server does not deliver to, and like
    /// [`Device::admin_view`].
    pub fn set_webhook(&self, url: String) -> Result<WebhookSet, MobileError> {
        self.administer(|client, log, _, _| {
            let set = client.set_org_webhook(log.state().org, url.trim())?;
            Ok(WebhookSet {
                url: set.url,
                secret: set.secret.map(String::into_bytes),
            })
        })
    }

    /// Replaces the webhook's signing secret and returns the new one as
    /// UTF-8, which the app fills with zeros after use. Deliveries are
    /// signed with it from now on.
    ///
    /// # Errors
    ///
    /// `NotFound` when the organization has no webhook, `Verification`
    /// when the server answers no secret, and like [`Device::admin_view`].
    pub fn rotate_webhook(&self) -> Result<Vec<u8>, MobileError> {
        self.administer(|client, log, _, _| client.rotate_org_webhook(log.state().org))?
            .secret
            .map(String::into_bytes)
            .ok_or_else(|| MobileError::verification("the server answered no webhook secret"))
    }

    /// Removes the audit webhook, which stops its deliveries.
    ///
    /// # Errors
    ///
    /// `NotFound` when the organization has no webhook, and like
    /// [`Device::admin_view`].
    pub fn remove_webhook(&self) -> Result<(), MobileError> {
        self.administer(|client, log, _, _| client.remove_org_webhook(log.state().org))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn printed_records_do_not_show_their_secrets() {
        let token = ScimToken {
            token_id: "t".into(),
            token: vec![211, 212],
        };
        let set = WebhookSet {
            url: "https://example.com".into(),
            secret: Some(vec![211, 212]),
        };
        for text in [format!("{token:?}"), format!("{set:?}")] {
            assert!(!text.contains("211"), "{text}");
        }
    }
}
