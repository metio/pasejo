// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! An open store on a server.

use std::collections::{BTreeMap, BTreeSet};

use pasejo_protocol::api::ErrorCode;
use pasejo_protocol::encoding::Hash;
use pasejo_protocol::log::OrgLog;
use pasejo_protocol::store::{ObjectPlain, Pin};

use crate::error::{Error, Result, Unavailable};
use crate::keys::KeyRing;
use crate::opened::{Access, Committed, Lookup, OpenedStore, Remembered, StoreView, read_only};
use crate::store::{Changes, Kind, Snapshot, concurrent_change};
use crate::transport::Client;

/// How often a commit is tried when other writers keep coming first.
const ATTEMPTS: usize = 3;

/// A store on a server, open with this device's keys.
///
/// The server puts the versions of a store in order, so the view has one
/// tip, no conflicts and nothing that waits.
pub struct ServerStore {
    client: Client,
    log: OrgLog,
    ring: KeyRing,
    snapshot: Snapshot,
    identities: Vec<Box<dyn age::Identity>>,
    view: StoreView,
}

impl ServerStore {
    /// Opens the store of `ring` at its current index, which must not lie
    /// before `pinned`. `identities` open its keys again when they were
    /// replaced during a commit.
    ///
    /// # Errors
    ///
    /// Fails when the server refuses or the index does not verify.
    pub fn open(
        client: Client,
        log: OrgLog,
        ring: KeyRing,
        identities: Vec<Box<dyn age::Identity>>,
        pinned: Option<Pin>,
    ) -> Result<Self> {
        let snapshot = client.index(&log, &ring, pinned)?;
        let view = view(&client, &log, &ring, &snapshot);
        Ok(Self {
            client,
            log,
            ring,
            snapshot,
            identities,
            view,
        })
    }

    #[must_use]
    pub const fn client(&self) -> &Client {
        &self.client
    }

    /// The membership log the store was verified against.
    #[must_use]
    pub const fn log(&self) -> &OrgLog {
        &self.log
    }

    #[must_use]
    pub const fn ring(&self) -> &KeyRing {
        &self.ring
    }

    #[must_use]
    pub const fn snapshot(&self) -> &Snapshot {
        &self.snapshot
    }

    /// Goes on from `snapshot`, which the caller committed by other means.
    pub fn advance(&mut self, snapshot: Snapshot) {
        self.snapshot = snapshot;
        self.refresh();
    }

    fn refresh(&mut self) {
        self.view = view(&self.client, &self.log, &self.ring, &self.snapshot);
    }

    /// Goes on from the index another writer committed, unless it changed
    /// an entry `changes` touch. The log grows either way.
    fn catch_up(&mut self, changes: &Changes) -> Result<()> {
        let org = self.log.state().org;
        let genesis = self.log.genesis_hash();
        self.log = self
            .client
            .fetch_log(org, Some(self.log.clone()), Some(genesis))?;
        self.ring = self
            .client
            .keys(&self.log, self.ring.store, &self.identities)?;
        let fresh = self
            .client
            .index(&self.log, &self.ring, self.snapshot.pin())?;
        if let Some((_, name)) = concurrent_change(&self.snapshot, &fresh, changes) {
            return Err(Error::ConcurrentChange(name));
        }
        self.advance(fresh);
        Ok(())
    }
}

/// The view of `snapshot`.
fn view(client: &Client, log: &OrgLog, ring: &KeyRing, snapshot: &Snapshot) -> StoreView {
    let access = read_only(
        log.state(),
        ring.store,
        client.device.id,
        ring.full(),
        client.now(),
    )
    .map_or(Access::Writable, Access::ReadOnly);
    StoreView {
        plain: snapshot.plain.clone(),
        tips: snapshot.head.into_iter().collect(),
        conflicts: Vec::new(),
        waiting: Vec::new(),
        access,
    }
}

impl OpenedStore for ServerStore {
    fn view(&self) -> &StoreView {
        &self.view
    }

    fn lookup(&self) -> Result<Lookup> {
        Ok(Lookup {
            plain: self.client.lookup(&self.log, &self.ring, &self.snapshot)?,
            incomplete: BTreeSet::new(),
        })
    }

    fn objects(&self, names: &[(Kind, String)]) -> Result<BTreeMap<(Kind, String), ObjectPlain>> {
        self.client
            .objects(&self.log, &self.ring, &self.snapshot, names)
    }

    /// Tries again on the newer index when another writer came first. The
    /// server decides whether this device may write.
    fn commit(&mut self, changes: &Changes, adopt: &[Hash]) -> Result<Committed> {
        if let Some(version) = adopt.first() {
            return Err(Unavailable::NothingWaiting(*version).into());
        }
        let mut attempt = 1;
        loop {
            match self
                .client
                .commit(&self.log, &self.ring, &self.snapshot, changes)
            {
                Ok(next) => {
                    self.advance(next);
                    return Ok(Committed::default());
                }
                Err(error) if error.is(ErrorCode::Conflict) => {
                    self.catch_up(changes)?;
                    if attempt == ATTEMPTS {
                        return Err(error);
                    }
                    attempt += 1;
                }
                Err(error) => return Err(error),
            }
        }
    }

    fn remembered(&self) -> Remembered {
        Remembered::Server(self.snapshot.pin())
    }
}
