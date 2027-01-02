// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! `pasejo org workload`: the SPIFFE domains an organization trusts and the
//! machines its log binds to SPIFFE IDs.

use std::io::IsTerminal;

use anyhow::Result;
use pasejo_admin::{Actor, ChangeWarning, Operation, Refusal, Route, change_warnings, draft};
use pasejo_client::Error;
use pasejo_protocol::api::{Enrollment, ErrorCode, UserSummary};
use pasejo_protocol::device::digest_text;
use pasejo_protocol::log::{Principal, RoleChange};
use pasejo_protocol::spiffe::{SpiffeId, TrustDomain};
use pasejo_protocol::{Hash, Id};

use crate::cli::{i18n, prompts};
use crate::commands::org::{MACHINE_PREFIX, OrgContext, declined, enrolling_user, named};
use crate::models::cli::{
    OrgWorkloadBindArgs, OrgWorkloadCommands, OrgWorkloadCreateArgs, OrgWorkloadDistrustArgs,
    OrgWorkloadTrustArgs, OrgWorkloadUnbindArgs,
};
use crate::models::configuration::Configuration;
use crate::remote::errors::Localize;

pub fn dispatch(command: &OrgWorkloadCommands, configuration: &Configuration) -> Result<()> {
    match command {
        OrgWorkloadCommands::Bind(args) => bind(configuration, args),
        OrgWorkloadCommands::Create(args) => create(configuration, args),
        OrgWorkloadCommands::Distrust(args) => distrust(configuration, args),
        OrgWorkloadCommands::List(args) => list(configuration, args.org.as_deref()),
        OrgWorkloadCommands::Trust(args) => trust(configuration, args),
        OrgWorkloadCommands::Unbind(args) => unbind(configuration, args),
    }
}

fn trust_domain(typed: &str) -> Result<TrustDomain> {
    TrustDomain::parse(typed.trim())
        .map_err(|_| anyhow::anyhow!(i18n::error_remote_invalid_trust_domain(typed.trim())))
}

fn spiffe_id(typed: &str) -> Result<SpiffeId> {
    SpiffeId::parse(typed.trim())
        .map_err(|_| anyhow::anyhow!(i18n::error_remote_invalid_spiffe_id(typed.trim())))
}

/// Makes `operation`, or names the open proposal that makes it already. The
/// server stores every proposal it gets, so a repeated command would leave
/// another one each time.
fn change(context: &mut OrgContext, operation: &Operation) -> Result<()> {
    let (policy, client) = context.administration()?;
    if change_warnings(context.log.state(), &policy, operation)
        .contains(&ChangeWarning::NoSecondAdmin)
    {
        i18n::remote_no_second_admin();
    }
    let actor = Actor {
        device: context.remote.client.device.id,
        client,
        now: context.remote.client.now(),
    };
    // A refused draft is worded below, where the change itself meets the
    // same refusal.
    if let Ok(draft) = draft(&context.log, &policy, &actor, operation)
        && draft.route == Route::Propose
    {
        let open = context.remote.client.proposals(context.id()).localized()?;
        // A proposal for an earlier place in the log can no longer be
        // co-signed.
        let same = open
            .iter()
            .find(|(_, entry)| entry.seq == draft.entry.seq && entry.body == draft.entry.body);
        if let Some((proposal, _)) = same {
            i18n::remote_change_waiting(operation.kind(), &proposal.id.to_string());
            return Ok(());
        }
    }
    context.change_with(operation, |refusal| match refusal {
        Refusal::Unchanged => {
            i18n::remote_workload_unchanged();
            Ok(())
        }
        refusal => Err(declined(refusal)),
    })
}

fn trust(configuration: &Configuration, args: &OrgWorkloadTrustArgs) -> Result<()> {
    let domain = trust_domain(&args.domain)?;
    let mut context = OrgContext::open(configuration, args.org_selection.org.as_deref())?;
    let operation = Operation::TrustDomain {
        trust_domain: domain.to_string(),
    };
    let (policy, _) = context.administration()?;
    let locks_out = change_warnings(context.log.state(), &policy, &operation)
        .contains(&ChangeWarning::OlderReleases);
    if locks_out && !args.yes {
        if !std::io::stdin().is_terminal() {
            anyhow::bail!(i18n::error_remote_trust_needs_yes());
        }
        if !prompts::get_confirmation_from_user(&i18n::prompt_remote_trust_older_releases())? {
            anyhow::bail!(i18n::error_remote_trust_not_confirmed());
        }
    }
    change(&mut context, &operation)
}

fn distrust(configuration: &Configuration, args: &OrgWorkloadDistrustArgs) -> Result<()> {
    let domain = trust_domain(&args.domain)?;
    let mut context = OrgContext::open(configuration, args.org_selection.org.as_deref())?;
    let unbound: Vec<(Id, SpiffeId)> = context
        .log
        .state()
        .workloads
        .iter()
        .filter_map(|(user, workload)| Some((*user, workload.spiffe_id.clone()?)))
        .filter(|(_, id)| id.trust_domain() == domain)
        .collect();
    if !unbound.is_empty() {
        let users = context.remote.client.users(context.id()).localized()?;
        for (user, id) in unbound {
            i18n::remote_distrust_unbinds(
                &context.describe(&Principal::User(user), &users),
                id.as_str(),
            );
        }
    }
    change(
        &mut context,
        &Operation::DistrustDomain {
            trust_domain: domain.to_string(),
        },
    )
}

/// The answer of a route for machine users. A self-hosted server of an
/// older release has none, and the hosted service answers `unavailable`.
fn offered<T>(context: &OrgContext, answer: pasejo_client::Result<T>) -> Result<Option<T>> {
    let missing = |error: &Error| {
        error.is(ErrorCode::NotFound)
            || error.is(ErrorCode::Unavailable)
            || matches!(
                error,
                Error::Api {
                    status: 404,
                    code: None,
                    ..
                }
            )
    };
    match answer {
        Ok(answer) => Ok(Some(answer)),
        Err(error) if missing(&error) => Ok(None),
        Err(error) => context.administered(Err(error)),
    }
}

fn create(configuration: &Configuration, args: &OrgWorkloadCreateArgs) -> Result<()> {
    let name = args.name.trim();
    if name.is_empty() {
        anyhow::bail!(i18n::error_remote_machine_name_empty());
    }
    let mut context = OrgContext::open(configuration, args.org_selection.org.as_deref())?;
    let answer = context.remote.client.create_machine(context.id(), name);
    let Some(machine) = offered(&context, answer)? else {
        anyhow::bail!(i18n::error_remote_machines_not_offered(
            &context.remote.server.url
        ));
    };
    let label = format!("{MACHINE_PREFIX}{}", machine.name);
    i18n::remote_machine_created(&label, &machine.id.to_string());
    if context.log.state().members.contains_key(&machine.id) {
        i18n::remote_machine_is_member(&label);
        return Ok(());
    }
    context.change(&Operation::SetRole {
        user: machine.id,
        role: RoleChange::Member,
    })
}

/// The machine user `name` names among the members, the machines created in
/// the organization and the ones whose devices wait in `enrollments`.
fn machine(context: &OrgContext, enrollments: &[Enrollment], name: &str) -> Result<Id> {
    let mut users: Vec<UserSummary> = context.remote.client.users(context.id()).localized()?;
    let created = offered(context, context.remote.client.machines(context.id()))?;
    users.extend(created.unwrap_or_default());
    users.extend(enrollments.iter().map(enrolling_user));
    users.retain(|user| user.machine);
    named(name, &users)?.ok_or_else(|| anyhow::anyhow!(i18n::error_remote_unknown_machine(name)))
}

fn bind(configuration: &Configuration, args: &OrgWorkloadBindArgs) -> Result<()> {
    let id = spiffe_id(&args.spiffe_id)?;
    let mut context = OrgContext::open(configuration, args.org_selection.org.as_deref())?;
    let enrollments = context
        .remote
        .client
        .enrollments(context.id())
        .localized()?;
    let user = machine(&context, &enrollments, args.machine.trim())?;
    let state = context.log.state();
    if !state.members.contains_key(&user) {
        anyhow::bail!(i18n::error_remote_machine_not_member(args.machine.trim()));
    }
    let digests = |typed: &[String]| -> Result<Vec<Hash>> {
        typed
            .iter()
            .map(|device| {
                pasejo_admin::workload::resolve(state, &enrollments, user, device).map_err(declined)
            })
            .collect()
    };
    let operation = Operation::BindWorkload {
        user,
        spiffe_id: Some(id.to_string()),
        add: digests(&args.devices)?,
        remove: digests(&args.remove_devices)?,
    };
    change(&mut context, &operation)
}

fn unbind(configuration: &Configuration, args: &OrgWorkloadUnbindArgs) -> Result<()> {
    let id = spiffe_id(&args.spiffe_id)?;
    let mut context = OrgContext::open(configuration, args.org_selection.org.as_deref())?;
    let user = context
        .log
        .state()
        .workloads
        .iter()
        .find(|(_, workload)| workload.spiffe_id.as_ref() == Some(&id))
        .map(|(user, _)| *user)
        .ok_or_else(|| anyhow::anyhow!(i18n::error_remote_spiffe_id_unbound(id.as_str())))?;
    change(&mut context, &Operation::UnbindWorkload { user })
}

fn list(configuration: &Configuration, org: Option<&str>) -> Result<()> {
    let context = OrgContext::open(configuration, org)?;
    let state = context.log.state();
    if state.trust_domains.is_empty() && state.workloads.is_empty() {
        i18n::remote_no_workloads();
        return Ok(());
    }
    for domain in &state.trust_domains {
        i18n::remote_trusted_domain_line(domain.as_str());
    }
    let users = context.remote.client.users(context.id()).localized()?;
    for (user, workload) in &state.workloads {
        let binding = workload
            .spiffe_id
            .as_ref()
            .map_or_else(i18n::remote_workload_not_bound, |id| id.as_str().to_owned());
        i18n::remote_workload_line(
            &context.describe(&Principal::User(*user), &users),
            &user.to_string(),
            &binding,
        );
        for digest in &workload.devices {
            i18n::remote_workload_device_line(&digest_text(digest));
        }
    }
    Ok(())
}
