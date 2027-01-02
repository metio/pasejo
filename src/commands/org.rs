// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! `pasejo org`: organizations, their devices, members, teams, settings,
//! recovery and pending actions.

use std::collections::BTreeSet;
use std::io::IsTerminal;

use anyhow::{Context as _, Result};
use pasejo_admin::{
    ChangeWarning, Operation, Refusal, SettingsPatch, SettingsWarning, change_warnings,
};
use pasejo_client::Error;
use pasejo_client::actions::{Outcome, Skip};
use pasejo_client::admin::Changed;
use pasejo_client::epochs::LeftOut;
use pasejo_protocol::api::{Action, Decision, Enrollment, ErrorCode, Review, UserSummary};
use pasejo_protocol::device::{ApprovalLink, DeviceRecord, digest_text, org_fingerprint};
use pasejo_protocol::envelope::PublicKey;
use pasejo_protocol::log::{Approval, OrgLog, Principal, Role, RoleChange, Settings};
use pasejo_protocol::policy::ClientFacts;
use pasejo_protocol::{Id, Millis};

use crate::cli::{i18n, prompts};
use crate::models::cli::{
    ApprovalArg, OrgActionsArgs, OrgApproveArgs, OrgCommands, OrgCosignArgs, OrgCreateArgs,
    OrgInvitationCommands, OrgJoinArgs, OrgRecoveryCommands, OrgRefuseArgs, OrgReviewCommands,
    OrgReviewDecideArgs, OrgReviewOpenArgs, OrgRevokeArgs, OrgRoleArg, OrgRoleArgs,
    OrgScimTokenCommands, OrgSettingsArgs, OrgTeamCommands, OrgWebhookCommands, ReviewDecisionArg,
};
use crate::models::configuration::{Configuration, OrgRegistration};
use crate::remote::connect::{self, Remote, Scope, parse_id};
use crate::remote::errors::Localize;
use crate::remote::policy;

pub fn dispatch(command: &OrgCommands, configuration: &Configuration) -> Result<()> {
    match command {
        OrgCommands::Actions(args) => actions(configuration, args),
        OrgCommands::Approve(args) => approve(configuration, args),
        OrgCommands::Billing(args) => {
            crate::commands::org_billing::show(configuration, args.org.as_deref())
        }
        OrgCommands::Cosign(args) => cosign(configuration, args),
        OrgCommands::Create(args) => create(configuration, args),
        OrgCommands::Devices(args) => devices(configuration, args.org.as_deref()),
        OrgCommands::Export(args) => crate::commands::org_export::export(configuration, args),
        OrgCommands::Join(args) => join(configuration, args),
        OrgCommands::Members(args) => members(configuration, args.org.as_deref()),
        OrgCommands::Plan(args) => {
            crate::commands::org_plan::show(configuration, args.org.as_deref())
        }
        OrgCommands::Policy { command } => {
            crate::commands::policies::dispatch(command, configuration)
        }
        OrgCommands::PaperDevice { command } => {
            crate::commands::paper::dispatch(command, configuration)
        }
        OrgCommands::Proposals(args) => proposals(configuration, args.org.as_deref()),
        OrgCommands::Recover(args) => crate::commands::recovery::recover(configuration, args),
        OrgCommands::Recovery { command } => match command {
            OrgRecoveryCommands::Set(args) => {
                crate::remote::funnel::validate_recipient(&args.recipient)?;
                crate::recipients::protection::require_post_quantum(
                    &args.recipient,
                    args.allow_classic,
                    i18n::error_classic_recovery_recipient_needs_allow_classic,
                )?;
                let mut org = OrgContext::open(configuration, args.org_selection.org.as_deref())?;
                org.change_with(
                    &Operation::SetRecovery {
                        recipient: Some(args.recipient.clone()),
                    },
                    |refusal| match refusal {
                        Refusal::Unchanged => {
                            i18n::remote_recovery_unchanged();
                            Ok(())
                        }
                        refusal => Err(declined(refusal)),
                    },
                )
            }
        },
        OrgCommands::Review { command } => match command {
            OrgReviewCommands::Decide(args) => decide_review(configuration, args),
            OrgReviewCommands::List(args) => reviews(configuration, args.org.as_deref()),
            OrgReviewCommands::Open(args) => open_review(configuration, args),
        },
        OrgCommands::Refuse(args) => refuse(configuration, args),
        OrgCommands::Revoke(args) => revoke(configuration, args),
        OrgCommands::Role(args) => role(configuration, args),
        OrgCommands::ScimToken { command } => scim_token(configuration, command),
        OrgCommands::Invitation { command } => invitation(configuration, command),
        OrgCommands::Webhook { command } => webhook(configuration, command),
        OrgCommands::Settings(args) => settings(configuration, args),
        OrgCommands::Stores(args) => {
            crate::commands::remote_stores::list(configuration, args.org.as_deref())
        }
        OrgCommands::Team { command } => team(configuration, command),
        OrgCommands::Workload { command } => {
            crate::commands::workloads::dispatch(command, configuration)
        }
    }
}

/// An organization opened for a command: a signed-in client and the
/// verified membership log.
pub struct OrgContext {
    pub remote: Remote,
    pub org: OrgRegistration,
    pub log: OrgLog,
}

impl OrgContext {
    /// # Errors
    ///
    /// Fails when the organization is not registered, the device is not
    /// signed in, or the log does not verify.
    pub fn open(configuration: &Configuration, org: Option<&str>) -> Result<Self> {
        let (server, org) = connect::org(configuration, org)?;
        let remote = Remote::connect(server, Scope::Org(parse_id(&org.id)?))?;
        let log = remote.log(org)?;
        Ok(Self {
            remote,
            org: org.clone(),
            log,
        })
    }

    pub const fn id(&self) -> Id {
        self.log.state().org
    }

    /// The server's checkpoint key, as [`server_key`] reads it.
    ///
    /// # Errors
    ///
    /// Fails like [`server_key`].
    pub fn server_key(&self) -> Result<PublicKey> {
        server_key(&self.remote)
    }

    /// The effective policy of the organization and what this device tells
    /// it when it administers.
    ///
    /// # Errors
    ///
    /// Fails when the operator's policy cannot be fetched or the device
    /// layer cannot be read.
    pub fn administration(&self) -> Result<(pasejo_protocol::policy::Policy, ClientFacts)> {
        let policy =
            policy::effective(&self.log, self.remote.client.operator_policy().localized()?)?;
        Ok((policy, policy::administrator(&self.remote.server)))
    }

    /// The error of a client call that administers the organization: a
    /// policy denial names the organization like every other change.
    pub fn administered<T>(&self, result: pasejo_client::Result<T>) -> Result<T> {
        match result {
            Err(Error::Declined(Refusal::Policy(denial))) => {
                Err(policy::refused(&self.org.name, denial))
            }
            other => other.localized(),
        }
    }

    /// Makes `operation`: appends it, or proposes it when it needs a
    /// second admin.
    ///
    /// # Errors
    ///
    /// Fails when the policy, the operation's checks, the log or the
    /// server refuse the change.
    pub fn change(&mut self, operation: &Operation) -> Result<()> {
        self.change_with(operation, |refusal| Err(declined(refusal)))
    }

    /// Makes `operation` like [`Self::change`], handing the refusals of the
    /// operation's own checks to `refused`, which words them for the
    /// command or accepts them. Refusals of the policy and of the log
    /// read the same for every command.
    ///
    /// # Errors
    ///
    /// Fails like [`Self::change`], or with what `refused` returns.
    pub fn change_with(
        &mut self,
        operation: &Operation,
        refused: impl FnOnce(Refusal) -> Result<()>,
    ) -> Result<()> {
        self.apply(operation, refused).map(|_| ())
    }

    /// Makes `operation` like [`Self::change_with`] and says what became
    /// of it.
    ///
    /// # Errors
    ///
    /// Fails like [`Self::change_with`].
    pub fn apply(
        &mut self,
        operation: &Operation,
        refused: impl FnOnce(Refusal) -> Result<()>,
    ) -> Result<Applied> {
        let (policy, client) = self.administration()?;
        let kind = operation.kind();
        match self
            .remote
            .client
            .change(&mut self.log, &policy, client, operation)
        {
            Ok(Changed::Recorded(_)) => {
                self.remote.files.save_log(self.id(), &self.log)?;
                i18n::remote_change_recorded(kind);
                crate::recipients::protection::warn_if_org_classic(
                    &self.org.name,
                    self.log.state(),
                );
                Ok(Applied::Recorded)
            }
            Ok(Changed::Proposed(proposal)) => {
                i18n::remote_change_proposed(kind, &proposal.id.to_string());
                Ok(Applied::Proposed)
            }
            Err(Error::Declined(Refusal::Policy(denial))) => {
                Err(policy::refused(&self.org.name, denial))
            }
            Err(Error::Declined(refusal)) => refused(refusal).map(|()| Applied::Accepted),
            Err(error) => Err(error).localized(),
        }
    }

    /// The member or enrolling user named `name`: an email address, a
    /// user's identifier, or `machine:NAME` for a machine user, which has no
    /// email address.
    ///
    /// # Errors
    ///
    /// Fails when nobody in the organization goes by that name, and when
    /// several machines do.
    pub fn user(&self, name: &str) -> Result<Id> {
        let mut users = self.remote.client.users(self.id()).localized()?;
        // An email address is unique, and a machine's name is not: one of
        // the machines may be enrolling still.
        let settled = !name.starts_with(MACHINE_PREFIX) && named(name, &users)?.is_some();
        if !settled {
            let enrolling = self
                .remote
                .client
                .enrollments(self.id())
                .unwrap_or_default();
            users.extend(enrolling.iter().map(enrolling_user));
        }
        named(name, &users)?.ok_or_else(|| anyhow::anyhow!(i18n::error_remote_unknown_user(name)))
    }

    /// The team named `name`.
    ///
    /// # Errors
    ///
    /// Fails for unknown teams.
    pub fn team(&self, name: &str) -> Result<Id> {
        self.log
            .state()
            .teams
            .iter()
            .find(|(_, team)| team.name.eq_ignore_ascii_case(name))
            .map(|(id, _)| *id)
            .ok_or_else(|| anyhow::anyhow!(i18n::error_remote_unknown_team(name)))
    }

    /// The member named as [`Self::user`] takes it, or else the team named
    /// `name`.
    ///
    /// # Errors
    ///
    /// Fails when neither exists.
    pub fn principal(&self, name: &str) -> Result<Principal> {
        let identifies_user = name
            .parse()
            .is_ok_and(|id| self.log.state().members.contains_key(&id));
        if name.contains('@') || name.starts_with(MACHINE_PREFIX) || identifies_user {
            Ok(Principal::User(self.user(name)?))
        } else {
            Ok(Principal::Team(self.team(name)?))
        }
    }

    /// A member's label, or team's name, for display.
    pub fn describe(&self, principal: &Principal, users: &[UserSummary]) -> String {
        match principal {
            Principal::User(id) => users
                .iter()
                .find(|user| user.id == *id)
                .map_or_else(|| id.to_string(), user_display),
            Principal::Team(id) => self
                .log
                .state()
                .teams
                .get(id)
                .map_or_else(|| id.to_string(), |team| team.name.clone()),
        }
    }

    /// The identities that open this organization's store keys: the global
    /// ones.
    ///
    /// # Errors
    ///
    /// Fails when no identity is configured or one cannot be read.
    pub fn identities(configuration: &Configuration) -> Result<Vec<Box<dyn age::Identity>>> {
        configuration.read_identity_files(
            configuration
                .identities
                .iter()
                .map(|identity| identity.file.clone())
                .collect(),
        )
    }
}

/// What became of a change a command made.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Applied {
    /// The log holds it.
    Recorded,
    /// It waits for a second admin.
    Proposed,
    /// The command accepted the refusal of the operation's own checks,
    /// such as a change that changes nothing.
    Accepted,
}

/// A refusal of an operation's checks that the command does not word
/// itself.
pub fn declined(refusal: Refusal) -> anyhow::Error {
    let error = Error::Declined(refusal);
    let message = crate::remote::errors::message(&error);
    anyhow::Error::new(error).context(message)
}

/// How the CLI names a machine user, which has no email address.
pub const MACHINE_PREFIX: &str = "machine:";

/// Whether `name`, as a person types it, names the user with `email` and
/// display name `display`.
fn user_matches(name: &str, email: &str, display: &str, machine: bool) -> bool {
    if let Some(machine_name) = name.strip_prefix(MACHINE_PREFIX) {
        return machine && display == machine_name;
    }
    !email.is_empty() && email.eq_ignore_ascii_case(name)
}

/// The user among `users` that `name` names: by identifier, or as
/// [`user_matches`] compares. One user may be listed several times.
///
/// # Errors
///
/// Fails when `name` names several machines, listing their identifiers.
pub fn named(name: &str, users: &[UserSummary]) -> Result<Option<Id>> {
    let id = name.parse::<Id>().ok();
    let mut found = users
        .iter()
        .filter(|user| {
            id == Some(user.id) || user_matches(name, &user.email, &user.name, user.machine)
        })
        .map(|user| user.id);
    if !name.starts_with(MACHINE_PREFIX) {
        return Ok(found.next());
    }
    let machines: BTreeSet<Id> = found.collect();
    if machines.len() > 1 {
        let ids = machines.iter().map(Id::to_string).collect::<Vec<_>>();
        anyhow::bail!(i18n::error_remote_user_ambiguous(name, &ids.join(", ")));
    }
    Ok(machines.first().copied())
}

/// The owner of an enrolling device, as the server lists users.
pub fn enrolling_user(enrollment: &Enrollment) -> UserSummary {
    UserSummary {
        id: enrollment.device.user,
        name: enrollment.user_name.clone(),
        email: enrollment.user_email.clone(),
        machine: enrollment.user_machine,
        active: true,
    }
}

/// How many hexadecimal digits of a user's identifier tell people without
/// an email address apart. The server draws identifiers at random, so
/// nobody chooses theirs to look like somebody else's.
const SHORT_ID_LEN: usize = 8;

/// A user as the CLI names them: `machine:NAME`, the email address, or for
/// a person without one their name with the start of their identifier.
///
/// People choose their display name freely, so it may read like an email
/// address or a machine and is not unique. It therefore never stands alone.
pub fn user_label(id: Id, name: &str, email: &str, machine: bool) -> String {
    if machine {
        format!("{MACHINE_PREFIX}{name}")
    } else if !email.is_empty() {
        email.to_owned()
    } else if name.is_empty() {
        id.to_string()
    } else {
        let short: String = id.to_string().chars().take(SHORT_ID_LEN).collect();
        i18n::remote_user_without_email(name, &short)
    }
}

/// The label of a user the server lists.
pub fn user_display(user: &UserSummary) -> String {
    user_label(user.id, &user.name, &user.email, user.machine)
}

/// The label of the owner of an enrolling device.
fn enrollment_display(enrollment: &Enrollment) -> String {
    user_label(
        enrollment.device.user,
        &enrollment.user_name,
        &enrollment.user_email,
        enrollment.user_machine,
    )
}

/// Compares the keys of `record` with what the user confirms: the
/// fingerprint or approval code given as `--fingerprint`, or an interactive
/// confirmation of both.
pub fn confirm_device(record: &DeviceRecord, given: Option<&str>) -> Result<()> {
    confirm(
        &record.fingerprint(),
        &record.approval_code(),
        given.map(|given| record.confirmed_by(given)),
    )
}

/// Compares an organization's fingerprint `expected` with the one the user
/// confirms: the given `--fingerprint`, or an interactive confirmation.
fn confirm_fingerprint(expected: &str, given: Option<&str>) -> Result<()> {
    let normalize = |text: &str| {
        text.chars()
            .filter(char::is_ascii_hexdigit)
            .collect::<String>()
            .to_ascii_lowercase()
    };
    confirm(
        expected,
        NO_CODE,
        given.map(|given| normalize(given) == normalize(expected)),
    )
}

/// The approval code of what has none: an organization.
const NO_CODE: &str = "none";

/// Accepts what the user typed when it `matches`, and asks on a terminal
/// when they typed nothing.
fn confirm(expected: &str, code: &str, matches: Option<bool>) -> Result<()> {
    match matches {
        Some(true) => Ok(()),
        Some(false) => anyhow::bail!(i18n::error_remote_fingerprint_mismatch(expected)),
        None if std::io::stdin().is_terminal() => {
            if prompts::get_confirmation_from_user(&i18n::prompt_remote_confirm_fingerprint(
                expected, code,
            ))? {
                Ok(())
            } else {
                anyhow::bail!(i18n::error_remote_fingerprint_not_confirmed())
            }
        }
        None => anyhow::bail!(i18n::error_remote_fingerprint_required(expected)),
    }
}

fn create(configuration: &Configuration, args: &OrgCreateArgs) -> Result<()> {
    let server = connect::server(configuration, args.server.as_deref())?;
    // The log refuses a genesis whose founding device is classic while
    // `pq_wrappings` is on, so the refusal names the way out before connecting.
    crate::recipients::protection::require_post_quantum(
        &server.recipient,
        !args.pq_wrappings,
        i18n::error_founder_classic_recipient_needs_pq_wrappings_false,
    )?;
    if let Some(label) = &args.store
        && configuration.canonical_store_name(label).is_some()
    {
        anyhow::bail!(i18n::error_remote_store_name_taken(label));
    }
    let mut remote = Remote::connect(server, Scope::Account)?;
    remote.client.device.protection = Some(policy::device_protection(configuration));
    let id = Id::random();
    let log = remote
        .client
        .create_org(
            id,
            &args.name,
            Settings {
                pq_wrappings: args.pq_wrappings,
                ..Settings::founding()
            },
        )
        .localized()?;
    remote.files.save_log(id, &log)?;
    let org = OrgRegistration::for_log(&id.to_string(), &args.name, &log);
    let mut configuration = configuration.clone();
    let server_url = server.url.clone();
    if let Some(registration) = configuration
        .servers
        .iter_mut()
        .find(|registered| registered.url == server_url)
    {
        registration.orgs.push(org.clone());
    }
    configuration.save_configuration()?;
    i18n::remote_org_created(
        &args.name,
        &id.to_string(),
        &org_fingerprint(&log.fingerprint_hash()),
    );
    // Paper devices belong to people, and only a paper device brings a
    // person back in: the recovery export needs an active admin device.
    if !server.is_machine() {
        i18n::remote_org_only_device(&format!(
            "pasejo org paper-device create --output FILE --org {id}"
        ));
    }
    if let Some(label) = &args.store {
        let mut context = OrgContext { remote, org, log };
        crate::commands::remote_stores::create_in(
            &configuration,
            &mut context,
            label,
            label,
            false,
        )
        .with_context(|| i18n::error_remote_org_created_without_store(&args.name))?;
    }
    Ok(())
}

fn join(configuration: &Configuration, args: &OrgJoinArgs) -> Result<()> {
    let server = connect::server(configuration, Some(&args.url))?;
    let org = parse_id(&args.org)?;
    // The route that redeems invitations belongs to the account.
    if args.invitation.is_some() && !server.workload_orgs.is_empty() {
        anyhow::bail!(i18n::error_remote_workload_invitation());
    }
    let mut remote = Remote::connect(server, Scope::Org(org))?;
    remote.client.device.protection = Some(policy::device_protection(configuration));
    let mut configuration = configuration.clone();
    let registered = server
        .orgs
        .iter()
        .find(|registered| registered.id == org.to_string())
        .cloned();
    let log = if let Some(registration) = &registered {
        let log = remote.log(registration)?;
        if log.state().active_device(remote.client.device.id).is_none() {
            enroll(&remote, org)?;
        }
        log
    } else {
        // Only members and enrolling devices may read the log, so the
        // device asks to join before it sees the fingerprint. An
        // enrollment in an organization whose fingerprint does not
        // match stays unused: the organization is never registered.
        if let Some(token) = &args.invitation {
            redeem(&remote, org, token)?;
        }
        enroll(&remote, org)?;
        let log = remote.client.fetch_log(org, None, None).localized()?;
        confirm_fingerprint(
            &org_fingerprint(&log.fingerprint_hash()),
            args.fingerprint.as_deref(),
        )?;
        remote.files.save_log(org, &log)?;
        let server_url = server.url.clone();
        if let Some(registration) = configuration
            .servers
            .iter_mut()
            .find(|registered| registered.url == server_url)
        {
            registration.orgs.push(OrgRegistration::for_log(
                &org.to_string(),
                &log.state().name,
                &log,
            ));
        }
        configuration.save_configuration()?;
        log
    };
    let name = log.state().name.clone();
    if log.state().active_device(remote.client.device.id).is_some() {
        i18n::remote_device_active(&name);
        return Ok(());
    }
    i18n::remote_device_pending(
        &name,
        &remote.client.device.id.to_string(),
        &remote.client.device.fingerprint(),
    );
    let device = &remote.client.device;
    i18n::remote_device_approval_code(&device.approval_code());
    if std::io::stdout().is_terminal() {
        let link = ApprovalLink::new(
            org,
            device.id,
            device.kind,
            &device.recipient,
            &device.signer.public_key(),
        );
        qr2term::print_qr(link.to_string())?;
    }
    Ok(())
}

/// Redeems the invitation `token` to `org`, which asks the server to add
/// this device's user as a member.
fn redeem(remote: &Remote, org: Id, token: &str) -> Result<()> {
    let invited = remote.client.redeem_invitation(token).localized()?;
    if invited != org {
        anyhow::bail!(i18n::error_remote_invitation_other_org(
            &invited.to_string(),
            &org.to_string()
        ));
    }
    i18n::remote_invitation_redeemed(&org.to_string());
    Ok(())
}

/// Asks the server to enroll this device in `org`. A conflict counts as
/// success only while the server holds this device as pending or active: any
/// other conflict means the organization's log already holds the device's
/// signing key or identifier, as it does for a revoked device, whose keys
/// never come back.
fn enroll(remote: &Remote, org: Id) -> Result<()> {
    let conflict = match remote.client.enroll(org) {
        Err(error) if error.is(ErrorCode::Conflict) => error,
        answer => return answer.localized(),
    };
    match remote.client.enrollment_status(org) {
        Ok(status) if status.pending || status.active => Ok(()),
        Err(error) if !error.is(ErrorCode::NotFound) => Err(error).localized(),
        _ => Err(
            anyhow::Error::new(conflict).context(i18n::error_remote_device_keys_retired(
                &org.to_string(),
                &remote.server.url,
            )),
        ),
    }
}

fn devices(configuration: &Configuration, org: Option<&str>) -> Result<()> {
    let context = OrgContext::open(configuration, org)?;
    let users = context.remote.client.users(context.id()).localized()?;
    let owner = |user: Id| {
        users
            .iter()
            .find(|summary| summary.id == user)
            .map_or_else(|| user.to_string(), user_display)
    };
    for (id, device) in &context.log.state().devices {
        if device.active {
            i18n::remote_device_line(
                &id.to_string(),
                &device.record.label,
                &owner(device.record.user),
                &device.record.fingerprint(),
                &i18n::remote_device_state_active(),
            );
        }
    }
    // Admins and approvers see every pending enrollment, other people their
    // own.
    let enrollments: Vec<Enrollment> = context
        .remote
        .client
        .enrollments(context.id())
        .unwrap_or_default();
    for enrollment in enrollments {
        i18n::remote_device_line(
            &enrollment.device.id.to_string(),
            &enrollment.device.label,
            &enrollment_display(&enrollment),
            &enrollment.device.fingerprint(),
            &i18n::remote_device_state_pending(),
        );
    }
    Ok(())
}

fn members(configuration: &Configuration, org: Option<&str>) -> Result<()> {
    let context = OrgContext::open(configuration, org)?;
    let users = context.remote.client.users(context.id()).localized()?;
    let state = context.log.state();
    for member in pasejo_admin::view::members(state) {
        let teams = member
            .teams
            .iter()
            .filter_map(|team| state.teams.get(team))
            .map(|team| team.name.as_str())
            .collect::<Vec<_>>()
            .join(", ");
        let user = context.describe(&Principal::User(member.user), &users);
        let role = role_name(member.role);
        match member.workload.and_then(|workload| workload.spiffe_id) {
            Some(id) => i18n::remote_workload_member_line(&user, role, &teams, id.as_str()),
            None => i18n::remote_member_line(&user, role, &teams),
        }
    }
    Ok(())
}

/// A role as `pasejo org role` takes it.
const fn role_name(role: Role) -> &'static str {
    match role {
        Role::Admin => "admin",
        Role::Approver => "approver",
        Role::Auditor => "auditor",
        Role::Member => "member",
    }
}

fn teams(configuration: &Configuration, org: Option<&str>) -> Result<()> {
    let context = OrgContext::open(configuration, org)?;
    let teams = pasejo_admin::view::teams(context.log.state());
    if teams.is_empty() {
        i18n::remote_no_teams();
        return Ok(());
    }
    let users = context.remote.client.users(context.id()).localized()?;
    for team in teams {
        let members = team
            .members
            .iter()
            .map(|user| context.describe(&Principal::User(*user), &users))
            .collect::<Vec<_>>()
            .join(", ");
        i18n::remote_team_line(&team.name, &members);
    }
    Ok(())
}

fn approve(configuration: &Configuration, args: &OrgApproveArgs) -> Result<()> {
    let mut context = OrgContext::open(configuration, args.org_selection.org.as_deref())?;
    let enrollments = context
        .remote
        .client
        .enrollments(context.id())
        .localized()?;
    let enrollment = select_enrollment(
        enrollments,
        args.device.as_deref(),
        args.fingerprint.as_deref(),
    )?;
    let owner = enrollment_display(&enrollment);
    let device = enrollment.device.id;
    context.change_with(
        &Operation::ApproveDevice {
            device: enrollment.device,
        },
        |refusal| match refusal {
            Refusal::NotMember(_) => {
                anyhow::bail!(i18n::error_remote_device_user_not_member(&owner))
            }
            Refusal::Attestation(shortfall) => {
                use pasejo_protocol::attestation::requirement::Shortfall;
                let reason = match shortfall {
                    Shortfall::Missing => "missing",
                    Shortfall::Invalid(_) => "invalid",
                    Shortfall::ForeignKeys => "foreign",
                    Shortfall::Unbound => "unbound",
                    Shortfall::Software => "software",
                    Shortfall::Boot => "boot",
                };
                anyhow::bail!(i18n::error_remote_device_attestation(&owner, reason))
            }
            refusal => Err(declined(refusal)),
        },
    )?;
    hand_over_keys(configuration, &mut context, device)
}

/// The pending enrollment of `device`, once `typed` or a person confirms
/// its keys; without `device`, the one whose keys `typed` confirms.
fn select_enrollment(
    enrollments: Vec<Enrollment>,
    device: Option<&str>,
    typed: Option<&str>,
) -> Result<Enrollment> {
    let Some(name) = device else {
        return enrollments
            .into_iter()
            .find(|enrollment| typed.is_some_and(|typed| enrollment.device.confirmed_by(typed)))
            .ok_or_else(|| anyhow::anyhow!(i18n::error_remote_approval_no_match()));
    };
    let id = parse_id(name)?;
    let enrollment = enrollments
        .into_iter()
        .find(|enrollment| enrollment.device.id == id)
        .ok_or_else(|| anyhow::anyhow!(i18n::error_remote_unknown_device(name)))?;
    confirm_device(&enrollment.device, typed)?;
    Ok(enrollment)
}

/// Takes the enrollment of a pending device back, so nobody approves it.
fn refuse(configuration: &Configuration, args: &OrgRefuseArgs) -> Result<()> {
    let context = OrgContext::open(configuration, args.org_selection.org.as_deref())?;
    let device = parse_id(&args.device)?;
    match context
        .remote
        .client
        .refuse_enrollment(context.id(), device)
    {
        Err(error) if error.is(ErrorCode::NotFound) => {
            anyhow::bail!(i18n::error_remote_unknown_device(&args.device))
        }
        result => result.localized()?,
    }
    i18n::remote_enrollment_refused(&args.device);
    Ok(())
}

/// Wraps the keys of every store this device's user holds a role on for the
/// newly approved `device`, so it reads secrets without anyone running
/// `org actions --run`. Stores this user holds no role on wait for a device
/// that holds their keys. Nothing runs while the approval waits for a
/// second admin, because the device is not active until then.
fn hand_over_keys(
    configuration: &Configuration,
    context: &mut OrgContext,
    device: Id,
) -> Result<()> {
    let state = context.log.state();
    if state.active_device(device).is_none() {
        return Ok(());
    }
    let now = context.remote.client.now();
    let stores: Vec<Id> = state
        .active_device(context.remote.client.device.id)
        .map_or_default(|own| {
            state
                .stores
                .keys()
                .copied()
                .filter(|store| state.store_role(*store, own.user, now).is_some())
                .collect()
        });
    let names_device = |action: &Action| matches!(action, Action::WrapKeys { devices, .. } if devices.contains(&device));
    let runnable = |action: &Action| {
        names_device(action)
            && matches!(action, Action::WrapKeys { store, .. } if stores.contains(store))
    };
    let waiting = |context: &OrgContext| -> Result<Vec<Action>> {
        Ok(context
            .remote
            .client
            .actions(context.id())
            .localized()?
            .into_iter()
            .filter(|action| names_device(action))
            .collect())
    };
    let mut pending = waiting(context)?;
    // Reading identities may ask for a passphrase, so it waits until there
    // is something to wrap.
    if pending.iter().any(&runnable) {
        let identities = OrgContext::identities(configuration)?;
        let key = context.server_key()?;
        let (policy, facts) = context.administration()?;
        let outcomes = context
            .remote
            .client
            .run_actions_where(
                &mut context.log,
                &identities,
                &key,
                &policy,
                &facts,
                runnable,
            )
            .localized()?;
        context.remote.files.save_log(context.id(), &context.log)?;
        let users = context.remote.client.users(context.id()).localized()?;
        report(context, &outcomes, &users);
        pending = waiting(context)?;
    }
    if !pending.is_empty() {
        i18n::remote_device_keys_waiting(&device.to_string(), &pending.len().to_string());
    }
    Ok(())
}

fn revoke(configuration: &Configuration, args: &OrgRevokeArgs) -> Result<()> {
    let mut context = OrgContext::open(configuration, args.org_selection.org.as_deref())?;
    let device = parse_id(&args.device)?;
    context.change_with(
        &Operation::RevokeDevice { device },
        |refusal| match refusal {
            Refusal::UnknownDevice(_) => {
                anyhow::bail!(i18n::error_remote_unknown_device(&args.device))
            }
            refusal => Err(declined(refusal)),
        },
    )
}

fn role(configuration: &Configuration, args: &OrgRoleArgs) -> Result<()> {
    let mut context = OrgContext::open(configuration, args.org_selection.org.as_deref())?;
    let user = context.user(&args.user)?;
    let role = match args.role {
        OrgRoleArg::Admin => RoleChange::Admin,
        OrgRoleArg::Approver => RoleChange::Approver,
        OrgRoleArg::Auditor => RoleChange::Auditor,
        OrgRoleArg::Member => RoleChange::Member,
        OrgRoleArg::None => RoleChange::None,
    };
    let operation = Operation::SetRole { user, role };
    let (policy, _) = context.administration()?;
    if change_warnings(context.log.state(), &policy, &operation)
        .contains(&ChangeWarning::DropsWorkload)
    {
        i18n::remote_drops_workload(&args.user);
    }
    context.change(&operation)
}

fn settings(configuration: &Configuration, args: &OrgSettingsArgs) -> Result<()> {
    let mut context = OrgContext::open(configuration, args.org_selection.org.as_deref())?;
    let patch = SettingsPatch {
        device_approval: args.device_approval.map(|approval| match approval {
            ApprovalArg::Manual => Approval::Manual,
            ApprovalArg::Automatic => Approval::Automatic,
        }),
        two_admin: args.two_admin,
        auto_join: args.auto_join,
        offline_reads: args.offline_reads,
        pq_wrappings: args.pq_wrappings,
    };
    let state = context.log.state();
    for warning in pasejo_admin::settings_warnings(state, &patch.apply(state.settings)) {
        match warning {
            SettingsWarning::AutomaticApproval => i18n::remote_automatic_approval_warning(),
            SettingsWarning::OfflineReads => i18n::remote_offline_reads_warning(),
            SettingsWarning::ClassicDevices { count } => {
                i18n::remote_pq_wrappings_classic_devices(&count.to_string());
            }
        }
    }
    context.change_with(
        &Operation::ChangeSettings { settings: patch },
        |refusal| match refusal {
            Refusal::Unchanged => {
                i18n::remote_settings_unchanged();
                Ok(())
            }
            refusal => Err(declined(refusal)),
        },
    )
}

fn team(configuration: &Configuration, command: &OrgTeamCommands) -> Result<()> {
    match command {
        OrgTeamCommands::Create(args) => {
            let mut context = OrgContext::open(configuration, args.org_selection.org.as_deref())?;
            context.change_with(
                &Operation::CreateTeam {
                    team: Id::random(),
                    name: args.name.clone(),
                },
                |refusal| match refusal {
                    Refusal::TeamExists(_) => {
                        anyhow::bail!(i18n::error_remote_team_exists(&args.name))
                    }
                    refusal => Err(declined(refusal)),
                },
            )
        }
        OrgTeamCommands::List(args) => teams(configuration, args.org.as_deref()),
        OrgTeamCommands::Delete(args) => {
            let mut context = OrgContext::open(configuration, args.org_selection.org.as_deref())?;
            let team = context.team(&args.name)?;
            context.change_with(&Operation::DeleteTeam { team }, |refusal| match refusal {
                Refusal::UnknownTeam(_) => {
                    anyhow::bail!(i18n::error_remote_unknown_team(&args.name))
                }
                refusal => Err(declined(refusal)),
            })
        }
        OrgTeamCommands::Add(args) | OrgTeamCommands::Remove(args) => {
            let mut context = OrgContext::open(configuration, args.org_selection.org.as_deref())?;
            let team = context.team(&args.team)?;
            let user = context.user(&args.user)?;
            let member = matches!(command, OrgTeamCommands::Add(_));
            context.change(&Operation::SetTeamMember { team, user, member })
        }
    }
}

fn proposals(configuration: &Configuration, org: Option<&str>) -> Result<()> {
    let context = OrgContext::open(configuration, org)?;
    let proposals = context.remote.client.proposals(context.id()).localized()?;
    if proposals.is_empty() {
        i18n::remote_no_proposals();
    }
    let devices = &context.log.state().devices;
    for (proposal, entry) in proposals {
        let author = devices.get(&entry.author).map_or_else(
            || entry.author.to_string(),
            |device| device.record.label.clone(),
        );
        i18n::remote_proposal_line(&proposal.id.to_string(), entry.body.kind(), &author);
    }
    Ok(())
}

fn cosign(configuration: &Configuration, args: &OrgCosignArgs) -> Result<()> {
    let mut context = OrgContext::open(configuration, args.org_selection.org.as_deref())?;
    let id = parse_id(&args.proposal)?;
    let (proposal, entry) = context
        .remote
        .client
        .proposals(context.id())
        .localized()?
        .into_iter()
        .find(|(proposal, _)| proposal.id == id)
        .ok_or_else(|| anyhow::anyhow!(i18n::error_remote_unknown_proposal(&args.proposal)))?;
    context
        .remote
        .client
        .cosign_proposal(&mut context.log, &proposal)
        .localized()?;
    context.remote.files.save_log(context.id(), &context.log)?;
    i18n::remote_change_recorded(entry.body.kind());
    Ok(())
}

/// One line describing a pending action.
fn describe_action(context: &OrgContext, action: &Action, users: &[UserSummary]) -> String {
    let user = |id: &Id| context.describe(&Principal::User(*id), users);
    match action {
        Action::ApproveDevice { enrollment } => i18n::remote_action_approve_device(
            &enrollment.device.label,
            &enrollment_display(enrollment),
            &enrollment.device.fingerprint(),
        ),
        Action::JoinMember {
            user: id,
            name,
            email,
        } => i18n::remote_action_join_member(
            &users
                .iter()
                .find(|user| user.id == *id)
                .map_or_else(|| user_label(*id, name, email, false), user_display),
        ),
        Action::RemoveMember { user: id } => i18n::remote_action_remove_member(&user(id)),
        Action::SyncTeam { name, .. } => i18n::remote_action_sync_team(name),
        Action::RotateEpoch { store, .. } => i18n::remote_action_rotate_epoch(&store.to_string()),
        Action::WrapKeys { store, devices, .. } => {
            i18n::remote_action_wrap_keys(&store.to_string(), &devices.len().to_string())
        }
        Action::RevokeExpired { store, principal }
        | Action::RevokeGrant {
            store, principal, ..
        } => i18n::remote_action_revoke_grant(
            &context.describe(principal, users),
            &store.to_string(),
        ),
        Action::CosignCheckpoint { seq } => i18n::remote_action_cosign_checkpoint(&seq.to_string()),
        Action::ReplaceDevice {
            device,
            user: owner,
            reason,
        } => i18n::remote_action_replace_device(&device.to_string(), &user(owner), reason.as_str()),
    }
}

/// Warns about every device, and the recovery recipient, that did not receive
/// a store's keys.
pub fn report_left_out(context: &OrgContext, left_out: &[LeftOut]) {
    for LeftOut {
        device,
        recovery,
        error,
    } in left_out
    {
        let reason = crate::remote::errors::left_out_reason(error);
        if *recovery {
            i18n::remote_recovery_left_out(reason);
        } else {
            let name = context.log.state().devices.get(device).map_or_else(
                || device.to_string(),
                |state| format!("{} ({device})", state.record.label),
            );
            i18n::remote_device_left_out(&name, reason);
        }
        log::debug!("{error}");
    }
}

/// Prints the outcome of every action run.
pub fn report(context: &OrgContext, outcomes: &[Outcome], users: &[UserSummary]) {
    for outcome in outcomes {
        match outcome {
            Outcome::Done(action) => {
                i18n::remote_action_done(&describe_action(context, action, users));
                if let Action::ApproveDevice { enrollment } = action {
                    i18n::remote_device_approved_automatically(&enrollment.device.label);
                }
            }
            Outcome::Incomplete(action, left_out) => {
                i18n::remote_action_done(&describe_action(context, action, users));
                report_left_out(context, left_out);
            }
            Outcome::Skipped(action, reason) => {
                i18n::remote_action_skipped(
                    &describe_action(context, action, users),
                    &match reason {
                        Skip::UnlistedDevice { digest } => {
                            i18n::remote_action_unlisted_device(&digest_text(digest))
                        }
                        reason => reason.to_string(),
                    },
                );
            }
            Outcome::Failed(action, error) => i18n::remote_action_failed(
                &describe_action(context, action, users),
                &format!(
                    "{:#}",
                    anyhow::anyhow!(crate::remote::errors::message(error))
                ),
            ),
        }
    }
}

fn actions(configuration: &Configuration, args: &OrgActionsArgs) -> Result<()> {
    let mut context = OrgContext::open(configuration, args.org_selection.org.as_deref())?;
    let users = context.remote.client.users(context.id()).localized()?;
    if args.run {
        let identities = OrgContext::identities(configuration)?;
        let key = context.server_key()?;
        let (policy, facts) = context.administration()?;
        let outcomes = context
            .remote
            .client
            .run_actions(&mut context.log, &identities, &key, &policy, &facts)
            .localized()?;
        context.remote.files.save_log(context.id(), &context.log)?;
        if outcomes.is_empty() {
            i18n::remote_no_actions();
        }
        report(&context, &outcomes, &users);
        if outcomes
            .iter()
            .any(|outcome| matches!(outcome, Outcome::Failed(..)))
        {
            anyhow::bail!(i18n::error_remote_actions_failed());
        }
        return Ok(());
    }
    let pending = context.remote.client.actions(context.id()).localized()?;
    if pending.is_empty() {
        i18n::remote_no_actions();
    }
    for action in &pending {
        i18n::remote_action_pending(&describe_action(&context, action, &users));
    }
    Ok(())
}

/// The UTC day of `end`, an end-of-day instant as `parser::utc_date` returns
/// it.
fn day(end: Millis) -> String {
    let mut text = crate::commands::audit::rfc3339(end.saturating_sub(1));
    text.truncate(10);
    text
}

/// The local name of a remote store, or its identifier when this
/// installation has not registered it.
fn store_name(configuration: &Configuration, store: Id) -> String {
    configuration
        .stores
        .iter()
        .find(|registration| {
            registration
                .remote
                .as_ref()
                .is_some_and(|remote| remote.store == store.to_string())
        })
        .map_or_else(
            || store.to_string(),
            |registration| registration.name.clone(),
        )
}

fn decision_text(decision: Option<Decision>) -> String {
    match decision {
        Some(Decision::Keep) => i18n::remote_review_decision_keep(),
        Some(Decision::Revoke) => i18n::remote_review_decision_revoke(),
        None => i18n::remote_review_decision_pending(),
    }
}

fn open_review(configuration: &Configuration, args: &OrgReviewOpenArgs) -> Result<()> {
    let registration = crate::commands::store_op::require_store(
        configuration,
        args.store_selection.store.as_ref(),
    )?;
    let Some(location) = &registration.remote else {
        anyhow::bail!(i18n::error_remote_store_required(&registration.name));
    };
    let (_, org, store) = crate::remote::funnel::locate(configuration, location)?;
    let context = OrgContext::open(configuration, Some(&org.id))?;
    let reviewers = args
        .reviewers
        .iter()
        .map(|email| context.user(email))
        .collect::<Result<Vec<_>>>()?;
    let review = context
        .remote
        .client
        .open_review(context.id(), store, reviewers, args.due)
        .localized()?;
    i18n::remote_review_opened(&review.id.to_string(), &registration.name, &day(review.due));
    Ok(())
}

fn print_review(
    configuration: &Configuration,
    context: &OrgContext,
    review: &Review,
    users: &[UserSummary],
) {
    let state = if review.complete {
        i18n::remote_review_state_complete()
    } else {
        i18n::remote_review_state_open()
    };
    i18n::remote_review_line(
        &review.id.to_string(),
        &store_name(configuration, review.store),
        &day(review.due),
        &state,
    );
    for item in &review.items {
        i18n::remote_review_item(
            &context.describe(&item.principal, users),
            &format!("{:?}", item.role).to_ascii_lowercase(),
            &decision_text(item.decision),
        );
    }
}

fn reviews(configuration: &Configuration, org: Option<&str>) -> Result<()> {
    let context = OrgContext::open(configuration, org)?;
    let reviews = context.remote.client.reviews(context.id()).localized()?;
    if reviews.is_empty() {
        i18n::remote_no_reviews();
        return Ok(());
    }
    let users = context.remote.client.users(context.id()).localized()?;
    for review in &reviews {
        print_review(configuration, &context, review, &users);
    }
    Ok(())
}

fn decide_review(configuration: &Configuration, args: &OrgReviewDecideArgs) -> Result<()> {
    let context = OrgContext::open(configuration, args.org_selection.org.as_deref())?;
    let id = parse_id(&args.review)?;
    let review = context
        .remote
        .client
        .reviews(context.id())
        .localized()?
        .into_iter()
        .find(|review| review.id == id)
        .ok_or_else(|| anyhow::anyhow!(i18n::error_remote_unknown_review(&args.review)))?;
    let principal = context.principal(&args.principal)?;
    if !review.items.iter().any(|item| item.principal == principal) {
        anyhow::bail!(i18n::error_remote_not_under_review(
            &args.principal,
            &args.review
        ));
    }
    let decision = match args.decision {
        ReviewDecisionArg::Keep => Decision::Keep,
        ReviewDecisionArg::Revoke => Decision::Revoke,
    };
    context
        .remote
        .client
        .decide(context.id(), id, principal, decision)
        .localized()?;
    i18n::remote_review_decided(
        &decision_text(Some(decision)),
        &args.principal,
        &args.review,
    );
    if decision == Decision::Revoke {
        i18n::remote_review_revokes_pending();
    }
    Ok(())
}

fn invitation(configuration: &Configuration, command: &OrgInvitationCommands) -> Result<()> {
    match command {
        OrgInvitationCommands::Create(args) => {
            let context = OrgContext::open(configuration, args.org.as_deref())?;
            let created = context
                .remote
                .client
                .create_invitation(context.id())
                .localized()?;
            i18n::remote_invitation_created(
                &created.id.to_string(),
                &crate::commands::audit::rfc3339(created.expires),
            );
            i18n::remote_invitation_usage(
                &context.remote.server.url,
                &context.id().to_string(),
                &org_fingerprint(&context.log.genesis_hash()),
            );
            println!("{}", created.token);
        }
        OrgInvitationCommands::List(args) => {
            let context = OrgContext::open(configuration, args.org.as_deref())?;
            let invitations = context
                .remote
                .client
                .invitations(context.id())
                .localized()?;
            if invitations.is_empty() {
                i18n::remote_no_invitations();
            }
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |elapsed| {
                    u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX)
                });
            for invitation in invitations {
                let state = if invitation.used.is_some() {
                    i18n::remote_invitation_used()
                } else if invitation.revoked {
                    i18n::remote_invitation_revoked_state()
                } else if invitation.expires <= now {
                    i18n::remote_invitation_expired()
                } else {
                    i18n::remote_invitation_open()
                };
                i18n::remote_invitation_line(
                    &invitation.id.to_string(),
                    &crate::commands::audit::rfc3339(invitation.created),
                    &crate::commands::audit::rfc3339(invitation.expires),
                    &state,
                );
            }
        }
        OrgInvitationCommands::Revoke(args) => {
            let context = OrgContext::open(configuration, args.org_selection.org.as_deref())?;
            let id = parse_id(&args.invitation)?;
            context
                .remote
                .client
                .revoke_invitation(context.id(), id)
                .localized()?;
            i18n::remote_invitation_revoked(&args.invitation);
        }
    }
    Ok(())
}

fn scim_token(configuration: &Configuration, command: &OrgScimTokenCommands) -> Result<()> {
    match command {
        OrgScimTokenCommands::Create(args) => {
            let context = OrgContext::open(configuration, args.org.as_deref())?;
            let created = context
                .remote
                .client
                .create_scim_token(context.id())
                .localized()?;
            i18n::remote_scim_token_created(&created.id.to_string());
            println!("{}", created.token);
        }
        OrgScimTokenCommands::List(args) => {
            let context = OrgContext::open(configuration, args.org.as_deref())?;
            let tokens = context
                .remote
                .client
                .scim_tokens(context.id())
                .localized()?;
            if tokens.is_empty() {
                i18n::remote_no_scim_tokens();
            }
            for token in tokens {
                i18n::remote_scim_token_line(
                    &token.id.to_string(),
                    &crate::commands::audit::rfc3339(token.created),
                );
            }
        }
        OrgScimTokenCommands::Revoke(args) => {
            let context = OrgContext::open(configuration, args.org_selection.org.as_deref())?;
            let id = parse_id(&args.token)?;
            context
                .remote
                .client
                .revoke_scim_token(context.id(), id)
                .localized()?;
            i18n::remote_scim_token_revoked(&args.token);
        }
    }
    Ok(())
}

fn webhook(configuration: &Configuration, command: &OrgWebhookCommands) -> Result<()> {
    match command {
        OrgWebhookCommands::Set(args) => {
            let context = OrgContext::open(configuration, args.org_selection.org.as_deref())?;
            let set = context
                .remote
                .client
                .set_org_webhook(context.id(), &args.url)
                .localized()?;
            i18n::remote_webhook_set(&set.url);
            if let Some(secret) = set.secret {
                i18n::remote_webhook_secret();
                println!("{secret}");
            }
        }
        OrgWebhookCommands::Show(args) => {
            let context = OrgContext::open(configuration, args.org.as_deref())?;
            match context
                .remote
                .client
                .org_webhook(context.id())
                .localized()?
            {
                Some(webhook) => i18n::remote_webhook_line(
                    &webhook.url,
                    &crate::commands::audit::rfc3339(webhook.created),
                    &crate::commands::audit::rfc3339(webhook.rotated),
                ),
                None => i18n::remote_no_webhook(),
            }
        }
        OrgWebhookCommands::Rotate(args) => {
            let context = OrgContext::open(configuration, args.org.as_deref())?;
            let rotated = context
                .remote
                .client
                .rotate_org_webhook(context.id())
                .localized()?;
            i18n::remote_webhook_rotated();
            if let Some(secret) = rotated.secret {
                println!("{secret}");
            }
        }
        OrgWebhookCommands::Remove(args) => {
            let context = OrgContext::open(configuration, args.org.as_deref())?;
            context
                .remote
                .client
                .remove_org_webhook(context.id())
                .localized()?;
            i18n::remote_webhook_removed();
        }
    }
    Ok(())
}

/// The checkpoint key of `remote`'s server pinned at the first sign-in.
///
/// # Errors
///
/// Fails when no key is pinned or the pin is not a composite key.
pub fn server_key(remote: &Remote) -> Result<PublicKey> {
    let server = &remote.server;
    server
        .pinned_checkpoint_key()?
        .cloned()
        .ok_or_else(|| anyhow::anyhow!(i18n::error_remote_checkpoint_key_outdated(&server.url)))
}

#[cfg(test)]
mod tests {
    use pasejo_protocol::device::DeviceKind;
    use pasejo_protocol::envelope::Signer;

    use super::*;
    use crate::cli::parser::utc_date;
    use crate::models::configuration::{RemoteLocation, StoreRegistration};

    #[test]
    fn due_days_print_the_day_the_user_named() {
        for date in ["1970-01-01", "2024-02-29", "2099-12-31"] {
            assert_eq!(day(utc_date(date).unwrap()), date);
        }
    }

    #[test]
    fn stores_print_under_their_local_name_or_identifier() {
        let registered = Id::random();
        let unregistered = Id::random();
        let configuration = Configuration {
            stores: vec![
                StoreRegistration {
                    name: "files".into(),
                    ..StoreRegistration::default()
                },
                StoreRegistration {
                    name: "team".into(),
                    remote: Some(RemoteLocation {
                        server: "https://pasejo.example".into(),
                        org: Id::random().to_string(),
                        store: registered.to_string(),
                    }),
                    ..StoreRegistration::default()
                },
            ],
            ..Configuration::default()
        };
        assert_eq!(store_name(&configuration, registered), "team");
        assert_eq!(
            store_name(&configuration, unregistered),
            unregistered.to_string()
        );
    }

    #[test]
    fn machines_are_named_with_a_prefix_and_people_by_email() {
        assert!(user_matches(
            "alice@example.com",
            "Alice@Example.com",
            "Alice",
            false
        ));
        assert!(!user_matches(
            "alice@example.com",
            "bob@example.com",
            "Alice",
            false
        ));
        assert!(user_matches("machine:ci", "", "ci", true));
        assert!(
            !user_matches("machine:ci", "", "ci", false),
            "a person named ci"
        );
        assert!(!user_matches("machine:ci", "", "deploy", true));
        assert!(
            !user_matches("", "", "ci", true),
            "an empty name never matches"
        );
        let machine = UserSummary {
            id: Id::random(),
            name: "ci".into(),
            email: String::new(),
            machine: true,
            active: true,
        };
        assert_eq!(user_display(&machine), "machine:ci");
        let person = UserSummary {
            name: "Alice".into(),
            email: "alice@example.com".into(),
            machine: false,
            ..machine
        };
        assert_eq!(user_display(&person), "alice@example.com");
    }

    #[test]
    fn people_without_email_are_named_with_the_start_of_their_identifier() {
        crate::cli::i18n::init_for_tests();
        let id = Id([0xab; 16]);
        assert_eq!(user_label(id, "ci", "", true), "machine:ci");
        assert_eq!(
            user_label(id, "ci", "ci@example.com", true),
            "machine:ci",
            "a machine is named as one even with an email address"
        );
        assert_eq!(
            user_label(id, "Alice", "alice@example.com", false),
            "alice@example.com"
        );
        for name in ["Alice", "a@b", "machine:ci"] {
            assert_eq!(
                user_label(id, name, "", false),
                format!("{name} (account abababab)")
            );
        }
        assert_ne!(
            user_label(id, "Alice", "", false),
            user_label(Id([0xcd; 16]), "Alice", "", false)
        );
        assert_eq!(user_label(id, "", "", false), id.to_string());
    }

    #[test]
    fn a_pending_person_without_email_is_not_taken_for_a_machine() {
        crate::cli::i18n::init_for_tests();
        let mut enrollment = Enrollment {
            device: DeviceRecord {
                id: Id::random(),
                user: Id([0xab; 16]),
                kind: DeviceKind::Age,
                recipient: "age1".into(),
                signing_key: Signer::public_key(
                    &pasejo_protocol::composite::CompositeKey::generate(),
                ),
                label: "laptop".into(),
                protection: None,
                attestation: None,
            },
            fingerprint: String::new(),
            requested: 0,
            user_name: "ci".into(),
            user_email: String::new(),
            user_machine: false,
        };
        assert_eq!(enrollment_display(&enrollment), "ci (account abababab)");
        let owner = |enrollment: &Enrollment| [enrolling_user(enrollment)];
        assert_eq!(named("machine:ci", &owner(&enrollment)).unwrap(), None);
        enrollment.user_machine = true;
        assert_eq!(enrollment_display(&enrollment), "machine:ci");
        assert_eq!(
            named("machine:ci", &owner(&enrollment)).unwrap(),
            Some(enrollment.device.user)
        );
    }

    #[test]
    fn machines_of_one_name_are_told_apart_by_identifier() {
        crate::cli::i18n::init_for_tests();
        let machine = |id: u8, name: &str| UserSummary {
            id: Id([id; 16]),
            name: name.into(),
            email: String::new(),
            machine: true,
            active: true,
        };
        let users = [
            machine(1, "ci"),
            machine(2, "ci"),
            machine(3, "deploy"),
            machine(3, "deploy"),
        ];
        let refused = named("machine:ci", &users).unwrap_err().to_string();
        for id in [1, 2] {
            let text = Id([id; 16]).to_string();
            assert!(refused.contains(&text), "{refused}");
            assert_eq!(named(&text, &users).unwrap(), Some(Id([id; 16])));
        }
        assert_eq!(
            named("machine:deploy", &users).unwrap(),
            Some(Id([3; 16])),
            "listed twice, one machine"
        );
        assert_eq!(named("machine:other", &users).unwrap(), None);
        assert_eq!(named(&Id([9; 16]).to_string(), &users).unwrap(), None);
    }

    #[test]
    fn decisions_print_in_the_user_language() {
        crate::cli::i18n::init_for_tests();
        assert_eq!(decision_text(Some(Decision::Keep)), "keep");
        assert_eq!(decision_text(Some(Decision::Revoke)), "revoke");
        assert_eq!(decision_text(None), "pending");
    }
}
