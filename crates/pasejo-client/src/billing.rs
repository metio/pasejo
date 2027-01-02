// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! The links into the payment provider's customer portal. They sign the
//! customer in, so no error of this module quotes one.

use pasejo_protocol::Id;
use pasejo_protocol::api::{BillingPortal, ErrorCode};

use crate::error::{Error, Result};
use crate::transport::Client;

impl Client {
    /// Opens a session in the payment provider's customer portal for the
    /// subscription that pays for `org`, and answers the links into it.
    ///
    /// Answers `None` when no subscription pays for the organization. A
    /// server that opens no portal answers the same, so ask
    /// [`ServerInfo::billing_portal`] first.
    ///
    /// [`ServerInfo::billing_portal`]: pasejo_protocol::api::ServerInfo::billing_portal
    ///
    /// # Errors
    ///
    /// Fails for non-admins, with `unavailable` when the provider opens no
    /// session, and when a link is not a plain `https` one.
    pub fn billing_portal(&self, org: Id) -> Result<Option<BillingPortal>> {
        match self.post_bytes(&format!("/v1/orgs/{org}/billing/portal")) {
            Ok(body) => read(&body).map(Some),
            Err(error) if error.is(ErrorCode::NotFound) => Ok(None),
            Err(error) => Err(error),
        }
    }
}

/// Reads the server's answer and checks every link in it.
fn read(body: &[u8]) -> Result<BillingPortal> {
    // serde quotes a string in the wrong place, which may be a link.
    let portal: BillingPortal = serde_json::from_slice(body)
        .map_err(|_| Error::verification("malformed billing portal answer"))?;
    let deep = portal
        .subscription
        .iter()
        .flat_map(|links| [&links.view, &links.update_payment_method, &links.cancel]);
    if std::iter::once(&portal.overview)
        .chain(deep)
        .all(|link| is_printable_https(link))
    {
        Ok(portal)
    } else {
        Err(Error::verification(
            "a billing portal link is not a plain https link",
        ))
    }
}

/// Whether `link` is `https` and holds visible ASCII only, so that printing
/// it can neither steer a terminal nor show another address than it opens.
fn is_printable_https(link: &str) -> bool {
    link.starts_with("https://") && link.bytes().all(|byte| byte.is_ascii_graphic())
}

#[cfg(test)]
mod tests {
    use pasejo_protocol::api::SubscriptionLinks;

    use super::*;

    const LINK: &str = "https://portal.example/cpl_1?action=overview&token=pga_secret";

    fn portal(links: [&str; 4]) -> BillingPortal {
        let [overview, view, update_payment_method, cancel] = links.map(str::to_owned);
        BillingPortal {
            overview,
            subscription: Some(SubscriptionLinks {
                view,
                update_payment_method,
                cancel,
            }),
        }
    }

    fn answer(portal: &BillingPortal) -> Vec<u8> {
        serde_json::to_vec(portal).unwrap()
    }

    #[test]
    fn an_answer_is_read_with_and_without_the_subscriptions_links() {
        let full = portal([LINK; 4]);
        assert_eq!(read(&answer(&full)).unwrap(), full);
        let overview = BillingPortal {
            subscription: None,
            ..full
        };
        assert_eq!(read(&answer(&overview)).unwrap(), overview);
    }

    #[test]
    fn a_link_that_is_not_plain_https_is_refused_wherever_it_stands() {
        for bad in [
            "http://portal.example/pga_secret",
            "javascript:alert('pga_secret')",
            "https://portal.example/\u{1b}[2Jpga_secret",
            "https://portal.example/ pga_secret",
            "https://portal.example/\npga_secret",
            "https://portal.example/\u{202e}pga_secret",
        ] {
            for position in 0..4 {
                let mut links = [LINK; 4];
                links[position] = bad;
                let error = read(&answer(&portal(links))).unwrap_err();
                assert!(matches!(error, Error::Verification(_)), "{error:?}");
                assert_quotes_no_link(&error);
            }
        }
    }

    #[test]
    fn a_malformed_answer_is_refused_without_quoting_a_link() {
        for body in [
            format!(r#"{{"overview":"{LINK}","subscription":"{LINK}"}}"#),
            format!(r#""{LINK}""#),
            format!(r#"{{"overview":["{LINK}"]}}"#),
        ] {
            let error = read(body.as_bytes()).unwrap_err();
            assert!(matches!(error, Error::Verification(_)), "{error:?}");
            assert_quotes_no_link(&error);
        }
    }

    fn assert_quotes_no_link(error: &Error) {
        let text = format!("{error} {error:?}");
        assert!(!text.contains("pga_secret"), "{text}");
    }
}
