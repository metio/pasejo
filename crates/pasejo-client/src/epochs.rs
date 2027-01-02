// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! Epochs of remote stores: starting the next one together with its
//! wrappings, and wrapping the current one for further devices.

use pasejo_protocol::api::{
    Appended, ChainLink, EpochStart, ErrorCode, WrappingUpload, WrappingsUpload,
};
use pasejo_protocol::crypto::{EpochKeys, data_commitment, names_commitment, seal_chain};
use pasejo_protocol::encoding::Bytes;
use pasejo_protocol::log::{Body, OrgLog, OrgState, StoreState, next_entry, seal_entry};
use pasejo_protocol::{Hash, Id, wrapping};

use crate::error::{Error, Result, Unavailable};
use crate::keys::KeyRing;
use crate::store::wrapping_for;
use crate::transport::Client;

/// A device or recovery recipient that should hold a store's keys and that
/// this client cannot wrap them to.
#[derive(Debug)]
pub struct LeftOut {
    pub device: Id,
    /// Whether `device` names the organization's recovery recipient.
    pub recovery: bool,
    pub error: Error,
}

/// An epoch this client started.
#[derive(Debug)]
pub struct Started {
    pub ring: KeyRing,
    /// The entitled devices the epoch leaves out. They open none of its
    /// entries until somebody wraps its keys for them.
    pub left_out: Vec<LeftOut>,
}

/// The wrappings of one epoch's keys.
struct Wrapped {
    wrappings: Vec<WrappingUpload>,
    left_out: Vec<LeftOut>,
}

/// One request that starts an epoch, built for one state of the log.
struct Attempt {
    start: EpochStart,
    epoch: u64,
    names_commit: Hash,
    /// The log with the epoch's entry appended.
    log: OrgLog,
    left_out: Vec<LeftOut>,
}

/// The wrapping of `keys` for `device`; classic ones are refused while the
/// server takes post-quantum wrappings only.
fn wrapping(
    state: &OrgState,
    store: Id,
    epoch: u64,
    keys: &EpochKeys,
    device: Id,
    full: bool,
    post_quantum_only: bool,
) -> Result<WrappingUpload> {
    let wrapping = wrapping_for(state, store, epoch, keys, device, full)?;
    if post_quantum_only && !wrapping::post_quantum(&wrapping.ciphertext.0) {
        return Err(Unavailable::ClassicWrapping.into());
    }
    Ok(wrapping)
}

/// Whether `log` holds `epoch` of `store` with the names key
/// `names_commit` commits to, which only the client that drew it knows.
fn landed(log: &OrgLog, store: Id, epoch: u64, names_commit: Hash) -> bool {
    log.epoch(store, epoch)
        .is_some_and(|record| record.names_commit == names_commit)
}

impl Client {
    /// Whether the server takes post-quantum wrappings only.
    ///
    /// # Errors
    ///
    /// Fails with [`Error::ServerOutdated`] when the server cannot store an
    /// epoch together with its wrappings.
    fn epoch_rules(&self) -> Result<bool> {
        let server = self.server_info()?;
        if !server.epoch_start {
            return Err(Error::ServerOutdated);
        }
        Ok(server.require_pq_wrappings)
    }

    /// Checks that an epoch of `store` could start once this device created
    /// it, without changing anything.
    ///
    /// # Errors
    ///
    /// Fails like [`Client::start_epoch`].
    pub(crate) fn check_first_epoch(&self, log: &OrgLog, store: Id) -> Result<()> {
        let post_quantum_only = self.epoch_rules()?;
        let entry = next_entry(log, self.device.id, self.now(), Body::StoreCreate { store });
        // Creating the store reports why the log refuses it.
        let Ok(created) = log.trial(&entry, &[self.device.id]) else {
            return Ok(());
        };
        let keys = EpochKeys::generate();
        self.wrap_epoch(log, &created, store, 0, &keys, post_quantum_only)?;
        Ok(())
    }

    /// Starts the store's next epoch. Its log entry, its chain link and its
    /// wrappings travel in one request, which the server stores whole or
    /// not at all, so the store never reaches an epoch nobody can open.
    ///
    /// Entitled devices this client cannot wrap to are left out of the
    /// epoch and reported, so that one unusable recipient does not keep the
    /// keys of somebody who lost access current.
    ///
    /// When another entry came first, everything is built again from the
    /// log that holds it, since that entry may have changed a recipient.
    /// When the answer is lost, the log tells whether the epoch started.
    ///
    /// # Errors
    ///
    /// Fails with [`Error::ServerOutdated`] on a server without the
    /// request, with [`Unavailable::RotatingDevice`] or
    /// [`Unavailable::RecoveryRecipient`] when this device or the recovery
    /// recipient would be left out, without the current epoch's full keys,
    /// and when the log or the server refuses.
    pub fn start_epoch(
        &self,
        log: &mut OrgLog,
        store: Id,
        previous: Option<&KeyRing>,
    ) -> Result<Started> {
        let post_quantum_only = self.epoch_rules()?;
        let keys = EpochKeys::generate();
        let path = Self::store_path(log, store, "epochs");
        let mut attempts = 2;
        loop {
            let attempt = self.attempt(log, store, previous, &keys, post_quantum_only)?;
            attempts -= 1;
            let started = |left_out| Started {
                ring: KeyRing::generated(store, attempt.epoch, keys.clone(), previous),
                left_out,
            };
            let Err(error) = self.call::<_, Appended>("POST", &path, &attempt.start) else {
                *log = attempt.log;
                return Ok(started(attempt.left_out));
            };
            let conflict = error.is(ErrorCode::Conflict);
            if !conflict && !error.outcome_unknown() {
                return Err(error);
            }
            let Ok(fresh) = self.fetch_log(log.state().org, Some(log.clone()), None) else {
                return Err(error);
            };
            *log = fresh;
            if landed(log, store, attempt.epoch, attempt.names_commit) {
                return Ok(started(attempt.left_out));
            }
            if !conflict || attempts == 0 {
                return Err(error);
            }
        }
    }

    /// The request that starts the store's next epoch after `log`.
    fn attempt(
        &self,
        log: &OrgLog,
        store: Id,
        previous: Option<&KeyRing>,
        keys: &EpochKeys,
        post_quantum_only: bool,
    ) -> Result<Attempt> {
        let current = log
            .state()
            .stores
            .get(&store)
            .and_then(StoreState::current_epoch);
        if current != previous.map(|ring| ring.current) {
            return Err(Unavailable::CurrentEpochKeys.into());
        }
        let epoch = current.map_or(0, |epoch| epoch + 1);
        let chain = previous
            .map(|ring| seal_chain(store, epoch, keys, ring.current()))
            .transpose()?
            .map(|chain| ChainLink {
                epoch,
                prev_names: Bytes(chain.prev_names),
                prev_data: Bytes(chain.prev_data),
            });
        let Wrapped {
            wrappings,
            left_out,
        } = self.wrap_epoch(log, log.state(), store, epoch, keys, post_quantum_only)?;
        let named = |full| {
            wrappings
                .iter()
                .filter(|wrapping| wrapping.full == full)
                .map(|wrapping| wrapping.device)
                .collect()
        };
        let names_commit = names_commitment(store, epoch, &keys.names);
        let body = Body::StoreEpoch {
            store,
            epoch,
            names_commit,
            data_commit: data_commitment(store, epoch, keys.data()?),
            full: named(true),
            names_only: named(false),
        };
        let entry = seal_entry(
            &next_entry(log, self.device.id, self.now(), body),
            &*self.device.signer,
        )?;
        let mut extended = log.clone();
        extended.append(entry.clone()).map_err(Error::refused)?;
        Ok(Attempt {
            start: EpochStart {
                entry,
                chain,
                wrappings,
            },
            epoch,
            names_commit,
            log: extended,
            left_out,
        })
    }

    /// Wraps an epoch's keys for everybody `state` and the policy in force
    /// in `log` give them to, leaving out whom it cannot wrap to.
    ///
    /// # Errors
    ///
    /// Fails when this device or the recovery recipient would get no
    /// wrapping.
    fn wrap_epoch(
        &self,
        log: &OrgLog,
        state: &OrgState,
        store: Id,
        epoch: u64,
        keys: &EpochKeys,
        post_quantum_only: bool,
    ) -> Result<Wrapped> {
        let eligible = self.policy(log)?.eligible(state, store, self.now());
        if !eligible.full.contains(&self.device.id) {
            return Err(Unavailable::RotatingDevice(
                "the organization gives it no keys of new epochs".into(),
            )
            .into());
        }
        let mut wrapped = Wrapped {
            wrappings: Vec::new(),
            left_out: Vec::new(),
        };
        let recipients = eligible
            .full
            .iter()
            .map(|device| (*device, true))
            .chain(eligible.names_only.iter().map(|device| (*device, false)));
        for (device, full) in recipients {
            match wrapping(state, store, epoch, keys, device, full, post_quantum_only) {
                Ok(wrapping) => wrapped.wrappings.push(wrapping),
                Err(error) if device == self.device.id => {
                    return Err(Unavailable::RotatingDevice(error.to_string()).into());
                }
                Err(error) if state.is_recovery(device) => {
                    return Err(Unavailable::RecoveryRecipient(error.to_string()).into());
                }
                Err(error) => wrapped.left_out.push(LeftOut {
                    device,
                    recovery: false,
                    error,
                }),
            }
        }
        Ok(wrapped)
    }

    /// Wraps the keys of the current epoch for `devices`, uploads the
    /// wrappings and answers the devices it cannot wrap to.
    ///
    /// # Errors
    ///
    /// Fails for devices the log does not entitle, or when the server
    /// refuses.
    pub fn wrap(&self, log: &OrgLog, ring: &KeyRing, devices: &[Id]) -> Result<Vec<LeftOut>> {
        let entitled = self
            .policy(log)?
            .eligible(log.state(), ring.store, self.now());
        let mut wrappings = Vec::new();
        let mut left_out = Vec::new();
        for device in devices {
            let full = entitled.full.contains(device);
            if !full && !entitled.names_only.contains(device) {
                return Err(Unavailable::DeviceNotEntitled(*device).into());
            }
            if full && !ring.full() {
                return Err(Unavailable::NamesOnlyKeys.into());
            }
            match wrapping_for(
                log.state(),
                ring.store,
                ring.current,
                ring.current(),
                *device,
                full,
            ) {
                Ok(wrapping) => wrappings.push(wrapping),
                Err(error) => left_out.push(LeftOut {
                    device: *device,
                    recovery: log.state().is_recovery(*device),
                    error,
                }),
            }
        }
        let classic = |wrapping: &WrappingUpload| !wrapping::post_quantum(&wrapping.ciphertext.0);
        // A server that answers no information still judges the upload.
        if wrappings.iter().any(classic)
            && self
                .server_info()
                .is_ok_and(|server| server.require_pq_wrappings)
        {
            let (refused, taken) = wrappings.into_iter().partition(classic);
            wrappings = taken;
            left_out.extend(Vec::into_iter(refused).map(|wrapping| LeftOut {
                device: wrapping.device,
                recovery: log.state().is_recovery(wrapping.device),
                error: Unavailable::ClassicWrapping.into(),
            }));
        }
        if !wrappings.is_empty() {
            self.call_empty(
                "POST",
                &Self::store_path(log, ring.store, "wrappings"),
                Some(&WrappingsUpload {
                    epoch: ring.current,
                    wrappings,
                }),
            )?;
        }
        Ok(left_out)
    }
}
