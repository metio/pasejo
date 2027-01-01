// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Appending to the membership log, and the proposals that wait for a
//! second admin.

use std::collections::BTreeSet;

use pasejo_protocol::api::{Append, Appended, Cosign, ErrorCode, Proposal, Proposals};
use pasejo_protocol::envelope::{Context, Envelope, verify_signature};
use pasejo_protocol::log::{Body, Entry, OrgLog, Rejection, Role};
use pasejo_protocol::{Hash, Id};

use super::enrollments::membership_of;
use super::orgs::pending_enrollments;
use super::{Authed, Backend, Effect, OrgAccess};
use crate::admission::{
    admit, admit_attestation, admit_machine, admit_machine_sign_in, admit_network,
    admit_post_quantum, describe,
};
use crate::audit::Event;
use crate::auth::SessionKind;
use crate::error::{ApiError, ApiResult};
use crate::log::cosign_proposal;
use crate::orgs::require_fresh;
use crate::policy::operator;
use crate::storage::{LogStorage, MemberStorage, NewEpoch};
use crate::stores::{check_post_quantum, post_quantum_required};
use crate::workloads::ended;

/// Where [`store_entry`] stored an entry, and what it made of the log.
struct Stored {
    seq: u64,
    head: Hash,
    log: OrgLog,
    /// The machine users whose binding the entry ended.
    unbound: BTreeSet<Id>,
}

/// What an accepted entry asks of the accounts it concerns, session
/// revocations first: the sessions of the devices it revoked or of the
/// member it removed, and the standing of the people whose membership it
/// changed. `log` is the log the entry made. The enrollments an entry
/// settles do not change the answer: a `device.add` names a member, who
/// belongs to the organization whatever they enrolled.
async fn effects_of<S: MemberStorage>(
    storage: &S,
    org: Id,
    entry: &Entry,
    log: &OrgLog,
) -> ApiResult<Vec<Effect>> {
    let mut effects = Vec::new();
    match &entry.body {
        Body::DeviceAdd { device } => {
            let change = membership_of(storage, log, org, device.user).await?;
            effects.push(Effect::Membership(change));
        }
        Body::DeviceRevoke { device } => {
            if let Some(revoked) = log.state().devices.get(device) {
                effects.push(Effect::RevokeSessions {
                    user: revoked.record.user,
                    org,
                    signing_keys: vec![revoked.record.signing_key.clone()],
                });
            }
        }
        Body::MemberRole { user, role } => {
            if role.role().is_none() {
                let signing_keys = log
                    .state()
                    .devices
                    .values()
                    .filter(|device| device.record.user == *user)
                    .map(|device| device.record.signing_key.clone())
                    .collect();
                effects.push(Effect::RevokeSessions {
                    user: *user,
                    org,
                    signing_keys,
                });
            }
            let change = membership_of(storage, log, org, *user).await?;
            effects.push(Effect::Membership(change));
        }
        _ => {}
    }
    Ok(effects)
}

/// Refuses an entry bringing a classic recipient into `log`'s organization
/// on a backend that requires post-quantum recipients of every
/// organization.
fn admit_recipients<B: Backend>(backend: &B, entry: &Entry, log: &OrgLog) -> ApiResult<()> {
    if backend.post_quantum_only() {
        admit_post_quantum(&entry.body, Some(log))
    } else {
        Ok(())
    }
}

/// Replays `envelope` against the current log, checks what replay does not
/// and stores it, with the `keys` of the epoch it starts or the effects it
/// asks for, holding the backend's append guard throughout.
async fn store_entry<B: Backend>(
    backend: &B,
    org: Id,
    envelope: &Envelope,
    keys: Option<NewEpoch<'_>>,
) -> ApiResult<Stored> {
    let _guard = backend.lock_appends(org).await;
    let before = backend.log(org).await?;
    let mut after = (*before).clone();
    let entry = after.append(envelope.clone())?;
    admit(&entry, &before, &operator(backend.operator()))?;
    admit_recipients(backend, &entry, &before)?;
    let stored = if let Some(keys) = keys {
        check_post_quantum(
            post_quantum_required(&before, backend.require_pq_wrappings()),
            keys.wrappings,
        )?;
        backend
            .commit_epoch(org, entry.seq, envelope, entry.time, keys)
            .await?
    } else {
        let effects = effects_of(backend.storage(), org, &entry, &after).await?;
        backend
            .commit_entry(org, entry.seq, envelope, entry.time, effects)
            .await?
    };
    if !stored {
        return Err(ApiError::new(ErrorCode::Conflict, "the log moved on"));
    }
    Ok(Stored {
        seq: entry.seq,
        head: envelope.hash(),
        unbound: ended(&before, &after),
        log: after,
    })
}

/// What the organization's storage drops or creates once an entry is
/// accepted: the enrollment or join request the entry settled, the store
/// it names, and the enrollments of the machines it unbound.
async fn after_append<B: Backend>(
    backend: &B,
    authed: &Authed,
    org: Id,
    entry: &Entry,
    stored: &Stored,
) -> ApiResult<()> {
    let storage = backend.storage();
    match &entry.body {
        Body::DeviceAdd { device } => storage.delete_enrollment(org, device.id).await?,
        Body::MemberRole { user, .. } => storage.delete_join_request(org, *user).await?,
        Body::StoreCreate { store } => storage.create_store(org, *store, entry.time).await?,
        _ => {}
    }
    drop_enrollments(backend, authed, org, stored).await
}

/// Deletes the enrollments still waiting of the machine users whose binding
/// an entry ended: the sign-in that asked for them no longer counts.
async fn drop_enrollments<B: Backend>(
    backend: &B,
    authed: &Authed,
    org: Id,
    stored: &Stored,
) -> ApiResult<()> {
    if stored.unbound.is_empty() {
        return Ok(());
    }
    let storage = backend.storage();
    let devices = &stored.log.state().devices;
    for enrollment in storage.enrollments(org).await? {
        let record = enrollment.record;
        if !stored.unbound.contains(&record.user) || devices.contains_key(&record.id) {
            continue;
        }
        storage.delete_enrollment(org, record.id).await?;
        backend
            .record(
                &authed.ctx,
                Event::ok("device.enrollment.end")
                    .org(org)
                    .detail(record.id.to_string()),
            )
            .await?;
        let change = membership_of(storage, &stored.log, org, record.user).await?;
        if !change.member {
            backend.carry_out(Effect::Membership(change)).await?;
        }
    }
    Ok(())
}

/// What paper devices and their sessions may append beyond the log's own
/// rules. A paper device is enrolled from a person's session, never from a
/// machine, emergency or paper session, so its key never travelled through
/// a sign-in. A paper session adds only a device its user enrolled through
/// a sign-in of their own, exactly as enrolled, so the key file alone
/// cannot bring in a device of whoever holds it; it revokes devices, which
/// the log limits to its own user's.
async fn admit_paper<B: Backend>(
    backend: &B,
    authed: &Authed,
    org: Id,
    entry: &Entry,
) -> ApiResult<()> {
    let paper_session = authed.session.kind == SessionKind::Paper;
    match &entry.body {
        Body::DeviceAdd { device } if device.is_paper() => {
            if authed.session.kind == SessionKind::Person {
                Ok(())
            } else {
                Err(ApiError::forbidden(
                    "paper devices are added from a person's own session",
                ))
            }
        }
        Body::DeviceAdd { device } if paper_session => {
            let enrolled = pending_enrollments(backend, org)
                .await?
                .into_iter()
                .any(|enrollment| enrollment.device == *device);
            if enrolled {
                Ok(())
            } else {
                Err(ApiError::forbidden(
                    "a paper device adds only a device its user enrolled",
                ))
            }
        }
        Body::DeviceAdd { .. } | Body::DeviceRevoke { .. } => Ok(()),
        _ if paper_session => Err(ApiError::forbidden(
            "a paper device's session may not do this",
        )),
        _ => Ok(()),
    }
}

/// Refuses an entry that starts an epoch without the keys to open it: once
/// the log held it, nobody could read or rotate the store until its author
/// uploaded them, which they may never do.
fn admit_epoch(entry: &Entry, keys: Option<&NewEpoch<'_>>) -> ApiResult<()> {
    if matches!(entry.body, Body::StoreEpoch { .. }) && keys.is_none() {
        return Err(ApiError::new(
            ErrorCode::Rejected,
            "an epoch starts together with its wrappings; upgrade pasejo to rotate or create stores on this server",
        ));
    }
    Ok(())
}

/// Checks, stores and audits an entry, then carries out what it asks.
/// `keys` are what opens the epoch a `store.epoch` entry starts.
pub(super) async fn append_entry<B: Backend>(
    backend: &B,
    authed: &Authed,
    org: Id,
    envelope: Envelope,
    keys: Option<NewEpoch<'_>>,
) -> ApiResult<Appended> {
    let entry: Entry = envelope.open()?;
    let kind = keys.as_ref().map_or_else(
        || describe(&entry.body),
        |keys| {
            format!(
                "{}: epoch {}, {} wrappings",
                describe(&entry.body),
                keys.epoch,
                keys.wrappings.len()
            )
        },
    );
    let store = entry.body.store();
    let admitted = match admit_epoch(&entry, keys.as_ref())
        .and_then(|()| admit_network(&entry, authed.ctx.ip))
    {
        Ok(()) => admit_machine(backend.storage(), &entry).await,
        Err(error) => Err(error),
    };
    let admitted = match admitted {
        Ok(()) => admit_machine_sign_in(backend.storage(), &authed.session, &entry).await,
        Err(error) => Err(error),
    };
    let admitted = match admitted {
        Ok(()) => admit_paper(backend, authed, org, &entry).await,
        Err(error) => Err(error),
    };
    let admitted = match admitted {
        Ok(()) if matches!(entry.body, Body::DeviceAdd { .. } | Body::DeviceKeys { .. }) => {
            match backend.log(org).await {
                Ok(log) => admit_attestation(
                    backend.operator(),
                    backend.anchors(),
                    &log,
                    &entry,
                    backend.now() / 1000,
                ),
                Err(error) => Err(error),
            }
        }
        other => other,
    };
    let admitted = match admitted {
        Ok(()) => match backend.log(org).await {
            Ok(log) => backend.admit_entry(&log, &entry.body).await,
            Err(error) => Err(error),
        },
        Err(error) => Err(error),
    };
    let result = match admitted {
        Ok(()) => store_entry(backend, org, &envelope, keys).await,
        Err(error) => Err(error),
    };
    let mut event = match &result {
        Ok(_) => Event::ok("log.append"),
        Err(error) => Event::denied("log.append").detail(error.message.clone()),
    }
    .org(org);
    event.detail = Some(
        event
            .detail
            .map_or_else(|| kind.clone(), |detail| format!("{kind}: {detail}")),
    );
    if let Some(store) = store {
        event = event.store(store);
    }
    backend.record(&authed.ctx, event).await?;
    let stored = result?;
    after_append(backend, authed, org, &entry, &stored).await?;
    Ok(Appended {
        seq: stored.seq,
        head: stored.head,
    })
}

/// The entry in `envelope`, refused unless the session's active device
/// authored it at about the server's time.
pub(super) fn authored<B: Backend>(
    backend: &B,
    access: &OrgAccess,
    envelope: &Envelope,
) -> ApiResult<Entry> {
    let device = access.device()?;
    let entry: Entry = envelope.open()?;
    require_fresh(entry.time, backend.now())?;
    if entry.author != device.id {
        return Err(ApiError::forbidden(
            "entries must be authored by this device",
        ));
    }
    Ok(entry)
}

/// The [`authored`] entry of an [`Append`] request.
fn authored_entry<B: Backend>(
    backend: &B,
    authed: &Authed,
    access: &OrgAccess,
) -> ApiResult<(Envelope, Entry)> {
    let request: Append = authed.json()?;
    let entry = authored(backend, access, &request.entry)?;
    Ok((request.entry, entry))
}

/// `POST /v1/orgs/{org}/log`: appends an entry the session's device
/// authored.
///
/// # Errors
///
/// Fails with `rejected` when replay refuses the entry and for a
/// `store.epoch`, which [`super::start_epoch`] appends, `conflict` when
/// another entry took its sequence number, and `policy` or `forbidden` as
/// the checks beyond replay decide.
pub async fn append<B: Backend>(backend: &B, authed: &Authed, org: Id) -> ApiResult<Appended> {
    let access = OrgAccess::load(backend, authed, org).await?;
    let (envelope, _) = authored_entry(backend, authed, &access)?;
    append_entry(backend, authed, org, envelope, None).await
}

/// `POST /v1/orgs/{org}/log/proposals`: keeps an entry that needs a second
/// admin until one co-signs it.
///
/// # Errors
///
/// Fails with `bad_request` for an entry that needs no second admin, and
/// as [`append`] does for one replay or the checks refuse otherwise.
pub async fn propose<B: Backend>(backend: &B, authed: &Authed, org: Id) -> ApiResult<Proposal> {
    let access = OrgAccess::load(backend, authed, org).await?;
    let (envelope, entry) = authored_entry(backend, authed, &access)?;
    let mut trial = (*access.log).clone();
    match trial.append(envelope.clone()) {
        Err(Rejection::SecondAdminRequired) => {}
        Ok(_) => {
            return Err(ApiError::bad_request(
                "this entry needs no second admin; append it",
            ));
        }
        Err(rejection) => return Err(rejection.into()),
    }
    admit(&entry, &access.log, &operator(backend.operator()))?;
    admit_recipients(backend, &entry, &access.log)?;
    admit_network(&entry, authed.ctx.ip)?;
    admit_machine(backend.storage(), &entry).await?;
    admit_machine_sign_in(backend.storage(), &authed.session, &entry).await?;
    admit_attestation(
        backend.operator(),
        backend.anchors(),
        &access.log,
        &entry,
        backend.now() / 1000,
    )?;
    backend.admit_entry(&access.log, &entry.body).await?;
    let proposal = Proposal {
        id: Id::random(),
        entry: envelope,
        created: backend.now(),
    };
    backend.storage().put_proposal(org, &proposal).await?;
    backend
        .record(
            &authed.ctx,
            Event::ok("log.propose")
                .org(org)
                .detail(describe(&entry.body)),
        )
        .await?;
    Ok(proposal)
}

/// `GET /v1/orgs/{org}/log/proposals`, for admins.
///
/// # Errors
///
/// Fails with `forbidden` for anybody else.
pub async fn proposals<B: Backend>(backend: &B, authed: &Authed, org: Id) -> ApiResult<Proposals> {
    let access = OrgAccess::load(backend, authed, org).await?;
    access.require(&[Role::Admin])?;
    Ok(Proposals {
        proposals: backend.storage().proposals(org).await?,
    })
}

/// `POST /v1/orgs/{org}/log/proposals/{id}/cosign`: adds an admin's
/// signature to a proposal, and appends its entry once the log accepts it.
///
/// # Errors
///
/// Fails with `rejected` while the entry still needs another admin, with
/// `conflict` (dropping the proposal) once the log moved past it, and as
/// [`append`] does otherwise.
pub async fn cosign<B: Backend>(
    backend: &B,
    authed: &Authed,
    org: Id,
    id: Id,
) -> ApiResult<Appended> {
    let access = OrgAccess::load(backend, authed, org).await?;
    let device = access.require(&[Role::Admin])?.clone();
    let request: Cosign = authed.json()?;
    if request.signature.device != device.id {
        return Err(ApiError::forbidden("co-sign with this device"));
    }
    let storage = backend.storage();
    let proposal = storage
        .proposals(org)
        .await?
        .into_iter()
        .find(|proposal| proposal.id == id)
        .ok_or_else(|| ApiError::not_found("no such proposal"))?;
    let mut envelope = proposal.entry;
    verify_signature(
        Context::LogEntry,
        &envelope.payload.0,
        &device.signing_key,
        &request.signature,
    )?;
    cosign_proposal(&mut envelope, request.signature);
    let mut trial = (*access.log).clone();
    match trial.append(envelope.clone()) {
        Err(Rejection::SecondAdminRequired) => {
            storage.update_proposal(id, &envelope).await?;
            Err(ApiError::new(
                ErrorCode::Rejected,
                "still needs another admin's signature",
            ))
        }
        Err(Rejection::WrongSequence | Rejection::WrongPredecessor) => {
            storage.delete_proposal(id).await?;
            Err(ApiError::new(
                ErrorCode::Conflict,
                "the log moved on; propose the entry again",
            ))
        }
        _ => {
            let appended = append_entry(backend, authed, org, envelope, None).await?;
            storage.delete_proposal(id).await?;
            Ok(appended)
        }
    }
}
