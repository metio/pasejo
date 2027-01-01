// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! What a person who signed in and belongs to no organization can do next.

use pasejo_protocol::Id;
use pasejo_protocol::api::{FoundingRequestStatus, Me, OrgCreation};
use pasejo_protocol::device::{DeviceKind, post_quantum};

use crate::cli::i18n;
use crate::models::configuration::ServerRegistration;

/// One way on. Commands are complete apart from their upper-case
/// placeholders.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Step {
    /// The command giving the device a post-quantum key, which comes before
    /// every other step.
    ChangeKeys(String),
    /// The command founding an organization with its first store.
    CreateWithStore(String),
    /// The command founding an organization.
    Create(String),
    /// The address of the console, which sells an organization.
    Buy(String),
    /// The address of the console, which takes requests for early access.
    RequestAccess(String),
    /// [`Self::RequestAccess`] after the operator declined a request.
    RequestAgain(String),
    /// The operator has not decided a request yet.
    RequestPending,
    /// The account the operator has to let found organizations.
    AskOperator(Id),
    /// The command joining an organization, to which an invitation's token
    /// can be added.
    JoinInvited(String),
    /// The command joining an organization.
    Join(String),
}

/// The ways on for the account `me`, signed in from the registration
/// `server` of a server that sells organizations when `checkout` is set.
/// Machines get none, and neither does a person whose account the server
/// lists in an organization: as a member, or waiting to be let in.
///
/// Only the hosted service reports a founding request. It serves neither
/// stores nor the redemption of invitations, so its steps mention neither.
/// It also refuses every classic device, whatever the settings of an
/// organization say.
pub fn steps(me: &Me, checkout: bool, server: &ServerRegistration) -> Vec<Step> {
    if me.machine || server.is_machine() || !me.orgs.is_empty() {
        return Vec::new();
    }
    let hosted = me.founding_request.is_some();
    let console = format!("{}/console/", server.url);
    let mut steps = Vec::new();
    let classic = !post_quantum(DeviceKind::Age, &server.recipient);
    if hosted && classic {
        steps.push(Step::ChangeKeys(format!(
            "pasejo server keys {} --recipient RECIPIENT",
            server.url
        )));
    }
    if me.org_creation == Some(OrgCreation::Forbidden) {
        let sells = checkout && !me.invite_only;
        if sells {
            steps.push(Step::Buy(console.clone()));
        }
        match me.founding_request {
            Some(FoundingRequestStatus::None) => steps.push(Step::RequestAccess(console)),
            Some(FoundingRequestStatus::Declined) => steps.push(Step::RequestAgain(console)),
            Some(FoundingRequestStatus::Pending) => steps.push(Step::RequestPending),
            Some(FoundingRequestStatus::Granted) | None if !sells => {
                steps.push(Step::AskOperator(me.user));
            }
            Some(FoundingRequestStatus::Granted) | None => {}
        }
    } else if hosted {
        steps.push(Step::Create(format!(
            "pasejo org create NAME --server {}",
            server.url
        )));
    } else {
        // A classic device founds only without post-quantum wrappings.
        let wrappings = if classic { " --pq-wrappings false" } else { "" };
        steps.push(Step::CreateWithStore(format!(
            "pasejo org create NAME --store LABEL --server {}{wrappings}",
            server.url
        )));
    }
    let join = format!("pasejo org join {} ORG", server.url);
    steps.push(if hosted {
        Step::Join(join)
    } else {
        Step::JoinInvited(join)
    });
    steps
}

/// Logs one line per step.
pub fn print(steps: &[Step]) {
    for step in steps {
        match step {
            Step::ChangeKeys(command) => i18n::remote_next_change_keys(command),
            Step::CreateWithStore(command) => i18n::remote_next_create_with_store(command),
            Step::Create(command) => i18n::remote_next_create(command),
            Step::Buy(url) => i18n::remote_next_buy(url),
            Step::RequestAccess(url) => i18n::remote_next_request_access(url),
            Step::RequestAgain(url) => i18n::remote_next_request_again(url),
            Step::RequestPending => i18n::remote_next_request_pending(),
            Step::AskOperator(account) => i18n::remote_next_ask_operator(&account.to_string()),
            Step::JoinInvited(command) => i18n::remote_next_join_invited(command),
            Step::Join(command) => i18n::remote_next_join(command),
        }
    }
}

#[cfg(test)]
#[allow(deprecated)] // Classic recipients still found organizations.
mod tests {
    use pasejo_protocol::api::OrgSummary;

    use super::*;

    const URL: &str = "https://pasejo.example";

    fn me(org_creation: Option<OrgCreation>, request: Option<FoundingRequestStatus>) -> Me {
        Me {
            user: Id([7; 16]),
            name: "Alice".into(),
            email: "alice@example.com".into(),
            machine: false,
            orgs: Vec::new(),
            org_creation,
            founding_request: request,
            invite_only: false,
        }
    }

    fn server() -> ServerRegistration {
        ServerRegistration {
            url: URL.into(),
            recipient: age::pq::Identity::generate().to_public().to_string(),
            ..ServerRegistration::default()
        }
    }

    fn console() -> String {
        format!("{URL}/console/")
    }

    fn join() -> Step {
        Step::Join(format!("pasejo org join {URL} ORG"))
    }

    fn join_invited() -> Step {
        Step::JoinInvited(format!("pasejo org join {URL} ORG"))
    }

    #[test]
    fn an_account_that_may_found_creates_an_organization_with_a_store_or_joins_one() {
        // A server that does not say who may found decides when asked.
        for creation in [Some(OrgCreation::Allowed), None] {
            assert_eq!(
                steps(&me(creation, None), false, &server()),
                [
                    Step::CreateWithStore(format!(
                        "pasejo org create NAME --store LABEL --server {URL}"
                    )),
                    join_invited(),
                ]
            );
        }
    }

    fn classic() -> ServerRegistration {
        ServerRegistration {
            recipient: age::x25519::Identity::generate().to_public().to_string(),
            ..server()
        }
    }

    #[test]
    fn a_classic_device_changes_its_keys_before_any_step_on_the_hosted_service() {
        use FoundingRequestStatus::{Declined, Granted, None as Unasked, Pending};

        let change = Step::ChangeKeys(format!("pasejo server keys {URL} --recipient RECIPIENT"));
        for (creation, state) in [
            (OrgCreation::Allowed, Granted),
            (OrgCreation::Forbidden, Unasked),
            (OrgCreation::Forbidden, Pending),
            (OrgCreation::Forbidden, Declined),
        ] {
            let account = me(Some(creation), Some(state));
            let mut expected = vec![change.clone()];
            expected.extend(steps(&account, false, &server()));
            assert_eq!(steps(&account, false, &classic()), expected, "{state:?}");
        }
    }

    #[test]
    fn a_classic_device_founds_without_post_quantum_wrappings() {
        assert_eq!(
            steps(&me(Some(OrgCreation::Allowed), None), false, &classic())[0],
            Step::CreateWithStore(format!(
                "pasejo org create NAME --store LABEL --server {URL} --pq-wrappings false"
            ))
        );
    }

    #[test]
    fn a_granted_account_of_the_hosted_service_creates_an_organization_without_a_store() {
        let granted = me(
            Some(OrgCreation::Allowed),
            Some(FoundingRequestStatus::Granted),
        );
        assert_eq!(
            steps(&granted, false, &server()),
            [
                Step::Create(format!("pasejo org create NAME --server {URL}")),
                join(),
            ]
        );
    }

    #[test]
    fn machines_and_members_get_no_steps() {
        let person = me(Some(OrgCreation::Allowed), None);
        let machine = Me {
            machine: true,
            ..person.clone()
        };
        assert_eq!(steps(&machine, false, &server()), []);
        for registration in [
            ServerRegistration {
                workload_token: Some("token".into()),
                ..server()
            },
            ServerRegistration {
                workload_token_command: Some(vec!["token".into()]),
                ..server()
            },
        ] {
            assert_eq!(steps(&person, false, &registration), []);
        }
        let member = Me {
            orgs: vec![OrgSummary {
                id: Id([1; 16]),
                name: "acme".into(),
            }],
            ..person
        };
        assert_eq!(steps(&member, false, &server()), []);
    }

    #[test]
    fn an_account_that_may_not_found_reads_every_way_the_server_offers() {
        use FoundingRequestStatus::{Declined, Granted, None as Unasked, Pending};

        let ask = || Step::AskOperator(Id([7; 16]));
        let buy = || Step::Buy(console());
        let request = || Step::RequestAccess(console());
        let again = || Step::RequestAgain(console());
        // Request state, the ways without a checkout, the ways with one.
        let rows = [
            (None, vec![ask()], vec![buy()]),
            (Some(Granted), vec![ask()], vec![buy()]),
            (Some(Unasked), vec![request()], vec![buy(), request()]),
            (Some(Declined), vec![again()], vec![buy(), again()]),
            (
                Some(Pending),
                vec![Step::RequestPending],
                vec![buy(), Step::RequestPending],
            ),
        ];
        for (state, closed, selling) in rows {
            let last = if state.is_some() {
                join()
            } else {
                join_invited()
            };
            let with_join = |mut ways: Vec<Step>| {
                ways.push(last.clone());
                ways
            };
            let open = me(Some(OrgCreation::Forbidden), state);
            let invite_only = Me {
                invite_only: true,
                ..open.clone()
            };
            let closed = with_join(closed);
            assert_eq!(steps(&open, false, &server()), closed, "{state:?}");
            assert_eq!(steps(&invite_only, true, &server()), closed, "{state:?}");
            assert_eq!(
                steps(&open, true, &server()),
                with_join(selling),
                "{state:?}"
            );
        }
    }
}
