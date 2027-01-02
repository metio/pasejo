// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! Organizations: creation, the verified membership log, enrollment,
//! appends, two-admin proposals, members and SCIM tokens.

use pasejo_protocol::Id;
use pasejo_protocol::api::{
    Action, Append, Appended, Cosign, CreateMachine, CreateOrg, Enrollment, EnrollmentRequest,
    EnrollmentStatus, Enrollments, ErrorCode, InvitationCreated, InvitationInfo, Invitations,
    LogPage, OrgSummary, PlanView, Proposal, Proposals, RedeemInvitation, Redeemed,
    ScimTokenCreated, ScimTokenInfo, ScimTokens, UserSummary, Users, WebhookInfo, WebhookSecret,
    WebhookTarget,
};
use pasejo_protocol::encoding::Hash;
use pasejo_protocol::envelope::{Context, Envelope, Signature};
use pasejo_protocol::log::{Body, Entry, OrgLog, Settings, genesis, next_entry, seal_entry};

use crate::error::{Error, Result};
use crate::transport::Client;

impl Client {
    /// Creates organization `org` with this device as its founding device.
    ///
    /// # Errors
    ///
    /// Fails when the server refuses, for instance because creation is
    /// restricted or the identifier is taken.
    pub fn create_org(&self, org: Id, name: &str, settings: Settings) -> Result<OrgLog> {
        let envelope = self.org_genesis(org, name, settings)?;
        self.found_org(&envelope)?;
        Ok(OrgLog::genesis(envelope)?)
    }

    /// Signs the genesis entry of organization `org`, with this device as
    /// its founding device and the signed-in user as its founder, and sends
    /// nothing. A caller that keeps it can repeat [`Client::found_org`] with
    /// the same organization after a lost answer.
    ///
    /// # Errors
    ///
    /// Fails without a session.
    pub fn org_genesis(&self, org: Id, name: &str, settings: Settings) -> Result<Envelope> {
        Ok(genesis(
            org,
            name,
            self.device.record(self.user()?),
            settings,
            self.now(),
            &*self.device.signer,
        )?)
    }

    /// Asks the server to found the organization `genesis` starts.
    ///
    /// A refusal does not mean that the organization is missing when an
    /// earlier request with the same genesis may have arrived: a server may
    /// answer `conflict`, a plan limit or `forbidden` although it holds
    /// it. The organization's log tells.
    ///
    /// # Errors
    ///
    /// Fails like [`Client::create_org`].
    pub fn found_org(&self, genesis: &Envelope) -> Result<()> {
        let _: OrgSummary = self.call(
            "POST",
            "/v1/orgs",
            &CreateOrg {
                genesis: genesis.clone(),
            },
        )?;
        Ok(())
    }

    /// Fetches and verifies an organization's membership log.
    ///
    /// With `known`, only entries after it are fetched and they must extend
    /// it. Without, the whole log is replayed, and its genesis must hash to
    /// `pinned_genesis` when one is given.
    ///
    /// # Errors
    ///
    /// Fails when the server refuses, or when the entries do not replay,
    /// fork from `known` or start from another genesis.
    pub fn fetch_log(
        &self,
        org: Id,
        known: Option<OrgLog>,
        pinned_genesis: Option<Hash>,
    ) -> Result<OrgLog> {
        let path = known.as_ref().map_or_else(
            || format!("/v1/orgs/{org}/log"),
            |log| format!("/v1/orgs/{org}/log?since={}", log.entries().len() - 1),
        );
        let page: LogPage = self.get(&path)?;
        let log = match known {
            Some(mut log) => {
                for envelope in page.entries {
                    log.append(envelope)?;
                }
                log
            }
            None => OrgLog::replay(page.entries).map_err(|(seq, rejection)| match rejection {
                pasejo_protocol::Rejection::UnknownKind(kind) => Error::Outdated(kind),
                rejection => {
                    Error::verification(format!("membership log entry {seq}: {rejection}"))
                }
            })?,
        };
        if log.state().org != org {
            return Err(Error::verification(
                "the log belongs to another organization",
            ));
        }
        if let Some(pin) = pinned_genesis
            && log.genesis_hash() != pin
        {
            return Err(Error::verification(
                "the organization's genesis differs from the pinned one",
            ));
        }
        Ok(log)
    }

    fn entry(&self, log: &OrgLog, body: Body) -> Entry {
        next_entry(log, self.device.id, self.now(), body)
    }

    /// Signs `body` as the next entry and appends it, extending `log` with
    /// it on success.
    ///
    /// # Errors
    ///
    /// Fails when the log rejects the entry locally, or the server refuses
    /// it, for instance because another entry came first.
    pub fn append(&self, log: &mut OrgLog, body: Body) -> Result<Appended> {
        let envelope = seal_entry(&self.entry(log, body), &*self.device.signer)?;
        let mut trial = log.clone();
        trial.append(envelope.clone()).map_err(Error::refused)?;
        let org = log.state().org;
        let appended: Appended = self.call(
            "POST",
            &format!("/v1/orgs/{org}/log"),
            &Append { entry: envelope },
        )?;
        *log = trial;
        Ok(appended)
    }

    /// Appends `body`, refreshing the log and retrying once when another
    /// entry took the next sequence number first.
    ///
    /// # Errors
    ///
    /// Fails like [`Client::append`].
    pub fn append_fresh(&self, log: &mut OrgLog, body: Body) -> Result<Appended> {
        match self.append(log, body.clone()) {
            Err(error) if error.is(ErrorCode::Conflict) => {
                let org = log.state().org;
                *log = self.fetch_log(org, Some(log.clone()), None)?;
                self.append(log, body)
            }
            other => other,
        }
    }

    /// Checks the entry [`Client::change_keys`] would append against the
    /// rules of `log`, without signing or sending anything.
    ///
    /// # Errors
    ///
    /// Fails when the log refuses the entry.
    pub fn try_keys(
        &self,
        log: &OrgLog,
        recipient: &str,
        attestation: Option<pasejo_protocol::attestation::DeviceAttestation>,
    ) -> Result<()> {
        let entry = self.entry(log, self.keys_entry(recipient, attestation));
        log.trial(&entry, &[self.device.id])
            .map(|_| ())
            .map_err(Error::refused)
    }

    fn keys_entry(
        &self,
        recipient: &str,
        attestation: Option<pasejo_protocol::attestation::DeviceAttestation>,
    ) -> Body {
        Body::DeviceKeys {
            device: self.device.id,
            recipient: recipient.to_owned(),
            attestation,
        }
    }

    /// Replaces the recipient this device's keys are wrapped to with a
    /// `device.keys` entry signed by the device itself, so no approval is
    /// repeated. The attestation replaces the recorded one. Pending actions
    /// then rotate every store whose current keys the device holds, so its
    /// next wrappings go to the new recipient.
    ///
    /// # Errors
    ///
    /// Fails when the log or the server refuses the entry.
    pub fn change_keys(
        &mut self,
        log: &mut OrgLog,
        recipient: &str,
        attestation: Option<pasejo_protocol::attestation::DeviceAttestation>,
    ) -> Result<Appended> {
        let appended = self.append_fresh(log, self.keys_entry(recipient, attestation.clone()))?;
        recipient.clone_into(&mut self.device.recipient);
        self.device.attestation = attestation;
        Ok(appended)
    }

    /// Proposes an entry that needs a second admin.
    ///
    /// # Errors
    ///
    /// Fails when the entry needs no second admin or the server refuses.
    pub fn propose(&self, log: &OrgLog, body: Body) -> Result<Proposal> {
        let envelope = seal_entry(&self.entry(log, body), &*self.device.signer)?;
        let org = log.state().org;
        self.call(
            "POST",
            &format!("/v1/orgs/{org}/log/proposals"),
            &Append { entry: envelope },
        )
    }

    /// Open proposals, each with its entry decoded for review.
    ///
    /// # Errors
    ///
    /// Fails when the server refuses or a proposal is malformed.
    pub fn proposals(&self, org: Id) -> Result<Vec<(Proposal, Entry)>> {
        let proposals: Proposals = self.get(&format!("/v1/orgs/{org}/log/proposals"))?;
        proposals
            .proposals
            .into_iter()
            .map(|proposal| {
                let entry = proposal.entry.open()?;
                Ok((proposal, entry))
            })
            .collect()
    }

    /// Co-signs a proposal; the server appends it once replay accepts both
    /// signatures, and `log` is refreshed to include it.
    ///
    /// # Errors
    ///
    /// Fails when the proposal is stale or the server refuses.
    pub fn cosign_proposal(&self, log: &mut OrgLog, proposal: &Proposal) -> Result<Appended> {
        let org = log.state().org;
        let signature = Signature::make(
            Context::LogEntry,
            &proposal.entry.payload.0,
            self.device.id,
            &*self.device.signer,
        )?;
        let appended: Appended = self.call(
            "POST",
            &format!("/v1/orgs/{org}/log/proposals/{}/cosign", proposal.id),
            &Cosign { signature },
        )?;
        *log = self.fetch_log(org, Some(log.clone()), None)?;
        Ok(appended)
    }

    /// Asks to enroll this device in `org`.
    ///
    /// # Errors
    ///
    /// Fails when the server refuses.
    pub fn enroll(&self, org: Id) -> Result<()> {
        let request = EnrollmentRequest {
            id: self.device.id,
            kind: self.device.kind,
            recipient: self.device.recipient.clone(),
            label: self.device.label.clone(),
            protection: self.device.protection,
            attestation: self.device.attestation.clone(),
        };
        let _: serde_json::Value =
            self.call("POST", &format!("/v1/orgs/{org}/enrollments"), &request)?;
        Ok(())
    }

    /// Whether this device is pending or active in `org`.
    ///
    /// # Errors
    ///
    /// Fails when the server refuses.
    pub fn enrollment_status(&self, org: Id) -> Result<EnrollmentStatus> {
        self.get(&format!("/v1/orgs/{org}/enrollments/{}", self.device.id))
    }

    /// Refuses the pending `device`, or withdraws this device's own
    /// enrollment.
    ///
    /// # Errors
    ///
    /// Fails for a device that waits for no approval, and for one of
    /// another person when this device's user is neither an admin nor an
    /// approver.
    pub fn refuse_enrollment(&self, org: Id, device: Id) -> Result<()> {
        self.call_empty::<()>(
            "DELETE",
            &format!("/v1/orgs/{org}/enrollments/{device}"),
            None,
        )
    }

    /// Devices waiting for approval: all of them for admins and approvers,
    /// this device's user's own for anybody else.
    ///
    /// # Errors
    ///
    /// Fails when the server refuses.
    pub fn enrollments(&self, org: Id) -> Result<Vec<Enrollment>> {
        Ok(self
            .get::<Enrollments>(&format!("/v1/orgs/{org}/enrollments"))?
            .enrollments)
    }

    /// Names and emails of the organization's members.
    ///
    /// # Errors
    ///
    /// Fails when the server refuses.
    pub fn users(&self, org: Id) -> Result<Vec<UserSummary>> {
        Ok(self.get::<Users>(&format!("/v1/orgs/{org}/users"))?.users)
    }

    /// The machine user named `name` of an organization, created when there
    /// is none. It is no member until an admin makes it one.
    ///
    /// # Errors
    ///
    /// Fails for non-admins, for a name the server does not accept, and on
    /// servers without this route.
    pub fn create_machine(&self, org: Id, name: &str) -> Result<UserSummary> {
        self.call(
            "POST",
            &format!("/v1/orgs/{org}/machines"),
            &CreateMachine {
                name: name.to_owned(),
            },
        )
    }

    /// The machine users created in an organization, members or not.
    ///
    /// # Errors
    ///
    /// Fails for non-admins and on servers without this route.
    pub fn machines(&self, org: Id) -> Result<Vec<UserSummary>> {
        Ok(self
            .get::<Users>(&format!("/v1/orgs/{org}/machines"))?
            .users)
    }

    /// Pending actions this device's user could resolve.
    ///
    /// # Errors
    ///
    /// Fails when the server refuses.
    ///
    /// Actions of kinds this release does not know are left out, so a newer
    /// server never stops an older client from running the rest.
    pub fn actions(&self, org: Id) -> Result<Vec<Action>> {
        let listed: ListedActions = self.get(&format!("/v1/orgs/{org}/actions"))?;
        Ok(listed
            .actions
            .into_iter()
            .filter_map(|action| serde_json::from_value(action).ok())
            .collect())
    }

    /// Creates a SCIM token; the token is returned only now.
    ///
    /// # Errors
    ///
    /// Fails for non-admins.
    pub fn create_scim_token(&self, org: Id) -> Result<ScimTokenCreated> {
        self.call("POST", &format!("/v1/orgs/{org}/scim-tokens"), &())
    }

    /// Live SCIM tokens.
    ///
    /// # Errors
    ///
    /// Fails for non-admins.
    pub fn scim_tokens(&self, org: Id) -> Result<Vec<ScimTokenInfo>> {
        Ok(self
            .get::<ScimTokens>(&format!("/v1/orgs/{org}/scim-tokens"))?
            .tokens)
    }

    /// Revokes a SCIM token.
    ///
    /// # Errors
    ///
    /// Fails for non-admins or unknown tokens.
    pub fn revoke_scim_token(&self, org: Id, token: Id) -> Result<()> {
        self.call_empty::<()>(
            "DELETE",
            &format!("/v1/orgs/{org}/scim-tokens/{token}"),
            None,
        )
    }

    /// The organization's plan: its phase, the limits in force and what the
    /// organization uses of them.
    ///
    /// Answers `None` when the server has no such route: it then answers
    /// `404` without an error code, or with `not_found`.
    ///
    /// # Errors
    ///
    /// Fails for non-admins, and with `unknown_org` for an organization the
    /// server does not hold.
    pub fn plan(&self, org: Id) -> Result<Option<PlanView>> {
        match self.get::<PlanView>(&format!("/v1/orgs/{org}/plan")) {
            Ok(plan) => Ok(Some(plan)),
            Err(Error::Api {
                status: 404,
                code: None | Some(ErrorCode::NotFound),
                ..
            }) => Ok(None),
            Err(error) => Err(error),
        }
    }

    /// The organization's webhook, or `None` when it has none.
    ///
    /// # Errors
    ///
    /// Fails for non-admins.
    pub fn org_webhook(&self, org: Id) -> Result<Option<WebhookInfo>> {
        match self.get::<WebhookInfo>(&format!("/v1/orgs/{org}/webhook")) {
            Ok(webhook) => Ok(Some(webhook)),
            Err(error) if error.is(ErrorCode::NotFound) => Ok(None),
            Err(error) => Err(error),
        }
    }

    /// Points the organization's webhook at `url`. The answer carries the
    /// signing secret when the server generated one, which happens once,
    /// when the webhook is created.
    ///
    /// # Errors
    ///
    /// Fails for non-admins or URLs the server does not allow.
    pub fn set_org_webhook(&self, org: Id, url: &str) -> Result<WebhookSecret> {
        self.call(
            "PUT",
            &format!("/v1/orgs/{org}/webhook"),
            &WebhookTarget {
                url: url.to_owned(),
            },
        )
    }

    /// Replaces the webhook's signing secret and answers the new one.
    ///
    /// # Errors
    ///
    /// Fails for non-admins or when the organization has no webhook.
    pub fn rotate_org_webhook(&self, org: Id) -> Result<WebhookSecret> {
        self.call("POST", &format!("/v1/orgs/{org}/webhook/rotate"), &())
    }

    /// Removes the organization's webhook, which stops its deliveries.
    ///
    /// # Errors
    ///
    /// Fails for non-admins or when the organization has no webhook.
    pub fn remove_org_webhook(&self, org: Id) -> Result<()> {
        self.call_empty::<()>("DELETE", &format!("/v1/orgs/{org}/webhook"), None)
    }

    /// Creates an invitation; its token is returned only now.
    ///
    /// # Errors
    ///
    /// Fails for non-admins, and with `plan_limit` or `plan_lapsed` when
    /// the organization's plan takes no more members.
    pub fn create_invitation(&self, org: Id) -> Result<InvitationCreated> {
        self.call("POST", &format!("/v1/orgs/{org}/invitations"), &())
    }

    /// The organization's invitations, newest first.
    ///
    /// # Errors
    ///
    /// Fails for non-admins.
    pub fn invitations(&self, org: Id) -> Result<Vec<InvitationInfo>> {
        Ok(self
            .get::<Invitations>(&format!("/v1/orgs/{org}/invitations"))?
            .invitations)
    }

    /// Revokes an open invitation.
    ///
    /// # Errors
    ///
    /// Fails for non-admins, and for invitations that are unknown, used or
    /// revoked.
    pub fn revoke_invitation(&self, org: Id, invitation: Id) -> Result<()> {
        self.call_empty::<()>(
            "DELETE",
            &format!("/v1/orgs/{org}/invitations/{invitation}"),
            None,
        )
    }

    /// Redeems an invitation, which asks to join its organization; answers
    /// the organization.
    ///
    /// # Errors
    ///
    /// Fails for invitations that are unknown, used, revoked or expired.
    pub fn redeem_invitation(&self, token: &str) -> Result<Id> {
        Ok(self
            .call::<_, Redeemed>(
                "POST",
                "/v1/invitations/redeem",
                &RedeemInvitation {
                    token: token.to_owned(),
                },
            )?
            .org)
    }
}

/// The actions listing, read action by action.
#[derive(serde::Deserialize)]
struct ListedActions {
    actions: Vec<serde_json::Value>,
}
