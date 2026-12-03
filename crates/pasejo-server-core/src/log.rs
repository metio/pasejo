// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Bringing a replayed membership log up to date with its stored entries.

use pasejo_protocol::Id;
use pasejo_protocol::envelope::{Envelope, Signature};
use pasejo_protocol::log::OrgLog;

/// Whether `log` holds every stored entry up to `last_seq`.
#[must_use]
pub const fn is_current(log: &OrgLog, last_seq: u64) -> bool {
    log.state().next_seq == last_seq + 1
}

/// The sequence number of the last entry `log` holds, after which stored
/// entries extend it.
#[must_use]
pub const fn last_seq(log: &OrgLog) -> u64 {
    log.state().next_seq.saturating_sub(1)
}

/// Extends `cached` with the stored entries after it, or replays them from
/// the genesis when nothing is cached.
///
/// # Errors
///
/// Fails when the stored entries do not replay, which only a damaged
/// store causes.
pub fn catch_up(
    org: Id,
    cached: Option<&OrgLog>,
    envelopes: Vec<Envelope>,
) -> anyhow::Result<OrgLog> {
    match cached {
        Some(log) => {
            let mut log = log.clone();
            for envelope in envelopes {
                log.append(envelope).map_err(|rejection| {
                    anyhow::anyhow!("stored log of {org} does not replay: {rejection}")
                })?;
            }
            Ok(log)
        }
        None => OrgLog::replay(envelopes).map_err(|(seq, rejection)| {
            anyhow::anyhow!("stored log of {org} does not replay at {seq}: {rejection}")
        }),
    }
}

/// Adds a co-signature to a proposed entry, replacing an earlier one of the
/// same device.
pub fn cosign_proposal(envelope: &mut Envelope, signature: Signature) {
    envelope
        .signatures
        .retain(|existing| existing.device != signature.device);
    envelope.signatures.push(signature);
}

#[cfg(test)]
mod tests {
    use pasejo_protocol::encoding::Fixed;
    use pasejo_protocol::log::Body;

    use super::*;
    use crate::fixtures::Org;

    #[test]
    fn a_log_without_cache_replays_from_the_genesis() {
        let mut org = Org::new();
        org.append(Body::StoreCreate {
            store: Id::random(),
        });
        let log = catch_up(Id::random(), None, org.log.entries().to_vec()).unwrap();
        assert_eq!(log.head(), org.log.head());
        assert!(is_current(&log, 1));
    }

    #[test]
    fn a_cached_log_is_extended_by_the_entries_after_it() {
        let mut org = Org::new();
        let cached = org.log.clone();
        assert_eq!(last_seq(&cached), 0);
        assert!(is_current(&cached, 0));
        assert!(!is_current(&cached, 1));
        let added = org.append(Body::StoreCreate {
            store: Id::random(),
        });
        let log = catch_up(Id::random(), Some(&cached), vec![added]).unwrap();
        assert_eq!(log.head(), org.log.head());
    }

    #[test]
    fn entries_that_do_not_replay_are_an_error() {
        let mut org = Org::new();
        let cached = org.log.clone();
        org.append(Body::StoreCreate {
            store: Id::random(),
        });
        let skipped = org.append(Body::StoreCreate {
            store: Id::random(),
        });
        assert!(catch_up(Id::random(), Some(&cached), vec![skipped]).is_err());
        assert!(catch_up(Id::random(), None, Vec::new()).is_err());
    }

    #[test]
    fn a_cosignature_replaces_the_same_devices_earlier_one() {
        let org = Org::new();
        let mut envelope = org.seal(Body::StoreCreate {
            store: Id::random(),
        });
        let device = Id::random();
        let first = Signature {
            ml_dsa: None,
            device,
            signature: Fixed([1; 64]),
        };
        let second = Signature {
            ml_dsa: None,
            device,
            signature: Fixed([2; 64]),
        };
        let signed = envelope.signatures.len();
        cosign_proposal(&mut envelope, first);
        cosign_proposal(&mut envelope, second.clone());
        assert_eq!(envelope.signatures.len(), signed + 1);
        assert_eq!(envelope.signatures.last(), Some(&second));
    }
}
