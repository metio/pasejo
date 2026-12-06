// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Rules for stores that only a server applies: how many references one
//! request names, reads on behalf of a tenant, and reported offline reads.
//!
//! The rules for commits, wrappings and chain links live in
//! [`pasejo_protocol::rules::stores`], which file stores apply too.

use pasejo_protocol::Millis;
use pasejo_protocol::log::OrgLog;
pub use pasejo_protocol::rules::stores::{
    HISTORY, IndexVersion, MAX_OBJECT, MAX_WRAPPING, PurgePlan, StoreHead, access_ended,
    any_classic, check_commit, check_post_quantum, check_stored_chain, check_targets,
    current_epoch, entitled, epoch_chain, existing_at, post_quantum_required, purge_plan,
    require_held, require_keys, store_admin,
};

use crate::error::{ApiError, ApiResult};

/// Most objects one request fetches, and most reads one report names.
pub const MAX_REFERENCES: usize = 10_000;

#[must_use]
pub fn unknown_store() -> ApiError {
    pasejo_protocol::rules::stores::unknown_store().into()
}

/// The audit detail naming the tenant a read is made for. Only machine
/// sessions read on behalf of a tenant.
pub fn tenant_detail(tenant: Option<&str>, machine: bool) -> ApiResult<Option<String>> {
    match tenant {
        None => Ok(None),
        Some(_) if !machine => Err(ApiError::bad_request(
            "only machine sessions read on behalf of a tenant",
        )),
        Some(label) if !pasejo_protocol::api::valid_tenant(label) => {
            Err(ApiError::bad_request("malformed tenant label"))
        }
        Some(label) => Ok(Some(format!("tenant {label}"))),
    }
}

/// Checks one reported offline read.
///
/// Its time lies no further in the future than the request skew allows,
/// the log allowed offline reads at that time, and the object has reached
/// the version read. The server
/// keeps only the last [`HISTORY`] versions of an object, so a read of an
/// older version counts while the object has reached it.
pub fn check_offline_read(
    log: &OrgLog,
    time: Millis,
    version: u64,
    latest: Option<u64>,
    now: Millis,
) -> ApiResult<()> {
    if time > now + pasejo_protocol::request::MAX_SKEW_MILLIS {
        return Err(ApiError::bad_request("a reported read lies in the future"));
    }
    if !log.offline_reads_allowed_at(time) {
        return Err(ApiError::forbidden(
            "the organization did not allow offline reads at that time",
        ));
    }
    if version == 0 || latest.is_none_or(|latest| version > latest) {
        return Err(ApiError::not_found("no such object version"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use pasejo_protocol::api::ErrorCode;
    use pasejo_protocol::composite::CompositeKey;
    use pasejo_protocol::log::{Settings, genesis};

    use super::*;
    use crate::fixtures::{TIME, record};

    const HOUR: Millis = 3_600_000;

    fn log(settings: Settings) -> OrgLog {
        let key = CompositeKey::generate();
        let device = pasejo_protocol::Id::random();
        let record = record(device, pasejo_protocol::Id::random(), &key);
        OrgLog::genesis(
            genesis(
                pasejo_protocol::Id::random(),
                "Acme",
                record,
                settings,
                TIME,
                &key,
            )
            .unwrap(),
        )
        .unwrap()
    }

    #[test]
    fn unknown_stores_answer_their_own_code() {
        let error = unknown_store();
        assert_eq!(error.code, ErrorCode::UnknownStore);
        assert_eq!(error.message, "unknown store");
    }

    #[test]
    fn only_machine_sessions_name_a_well_formed_tenant() {
        assert_eq!(tenant_detail(None, false).unwrap(), None);
        assert_eq!(
            tenant_detail(Some("team-a"), true).unwrap().as_deref(),
            Some("tenant team-a")
        );
        assert_eq!(
            tenant_detail(Some("team-a"), false).unwrap_err().code,
            ErrorCode::BadRequest
        );
        assert_eq!(
            tenant_detail(Some("bad label!"), true).unwrap_err().code,
            ErrorCode::BadRequest
        );
    }

    #[test]
    fn offline_reads_count_while_allowed_and_the_version_exists() {
        let allowed = log(Settings {
            offline_reads: true,
            ..Settings::default()
        });
        let check = |log: &OrgLog, time, version, latest| {
            check_offline_read(log, time, version, latest, TIME + HOUR)
        };
        assert!(check(&allowed, TIME, 3, Some(3)).is_ok());
        assert!(check(&allowed, TIME, 1, Some(12)).is_ok());
        let future = TIME + HOUR + pasejo_protocol::request::MAX_SKEW_MILLIS + 1;
        assert_eq!(
            check(&allowed, future, 1, Some(1)).unwrap_err().code,
            ErrorCode::BadRequest
        );
        for (version, latest) in [(0, Some(1)), (2, Some(1)), (1, None)] {
            let error = check(&allowed, TIME, version, latest).unwrap_err();
            assert_eq!(error.code, ErrorCode::NotFound);
        }
        let refused = log(Settings::default());
        assert_eq!(
            check(&refused, TIME, 1, Some(1)).unwrap_err().code,
            ErrorCode::Forbidden
        );
    }
}
