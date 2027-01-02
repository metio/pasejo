// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! `pasejo org billing`: the links into the payment provider's customer
//! portal, where an admin manages the organization's subscription.

use anyhow::Result;
use pasejo_protocol::api::{BillingPortal, ErrorCode};

use crate::cli::i18n;
use crate::commands::org::OrgContext;
use crate::models::configuration::Configuration;
use crate::remote::errors::Localize;

pub fn show(configuration: &Configuration, org: Option<&str>) -> Result<()> {
    let context = OrgContext::open(configuration, org)?;
    let client = &context.remote.client;
    // The route answers a server without a portal and an organization
    // without a subscription alike, and a refused request is recorded in the
    // organization's audit chain.
    if !client.server_info().localized()?.billing_portal {
        anyhow::bail!(i18n::error_remote_billing_no_portal(
            &context.remote.server.url
        ));
    }
    let portal = match client.billing_portal(context.id()) {
        Err(error) if error.is(ErrorCode::Unavailable) => {
            return Err(anyhow::Error::new(error).context(i18n::error_remote_billing_unavailable()));
        }
        answer => answer.localized()?,
    };
    let Some(portal) = portal else {
        anyhow::bail!(i18n::error_remote_billing_no_subscription());
    };
    // The links sign the customer in, so they never pass the logger.
    for line in lines(&portal) {
        println!("{line}");
    }
    i18n::remote_billing_notice();
    Ok(())
}

/// The printed links, one per line.
fn lines(portal: &BillingPortal) -> Vec<String> {
    let mut lines = vec![i18n::remote_billing_overview(&portal.overview)];
    if let Some(links) = &portal.subscription {
        lines.extend([
            i18n::remote_billing_subscription(&links.view),
            i18n::remote_billing_payment_method(&links.update_payment_method),
            i18n::remote_billing_cancel(&links.cancel),
        ]);
    }
    lines
}

#[cfg(test)]
mod tests {
    use pasejo_protocol::api::SubscriptionLinks;

    use super::*;

    #[test]
    fn the_subscriptions_links_follow_the_overview_when_the_provider_gives_them() {
        i18n::init_for_tests();
        let mut portal = BillingPortal {
            overview: "https://portal.example/overview".into(),
            subscription: Some(SubscriptionLinks {
                view: "https://portal.example/view".into(),
                update_payment_method: "https://portal.example/payment".into(),
                cancel: "https://portal.example/cancel".into(),
            }),
        };
        assert_eq!(
            lines(&portal),
            [
                "Billing portal: https://portal.example/overview",
                "Subscription: https://portal.example/view",
                "Change the payment method: https://portal.example/payment",
                "Cancel the subscription: https://portal.example/cancel",
            ]
        );
        portal.subscription = None;
        assert_eq!(
            lines(&portal),
            ["Billing portal: https://portal.example/overview"]
        );
    }
}
