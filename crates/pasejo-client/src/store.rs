// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! Remote stores: the verified index, the lookup object, secret objects,
//! commits built from a set of changes, epochs and wrappings.

use std::collections::{BTreeMap, BTreeSet};

use pasejo_protocol::api::{
    Commit, Committed, ErrorCode, IndexResponse, LookupResponse, ObjectRef, ObjectsRequest,
    ObjectsResponse, OfflineRead, OfflineReadsRequest, Rotation, StoreSummary, Stores,
    WrappingUpload,
};
use pasejo_protocol::crypto::EpochKeys;
use pasejo_protocol::device::{DeviceKind, recovery_id};
use pasejo_protocol::encoding::{Bytes, Hash, unb64};
use pasejo_protocol::filestore::index::Parents;
/// Which map of the index an entry lives in.
pub use pasejo_protocol::filestore::merge::Kind;
use pasejo_protocol::log::{Body, OrgLog, OrgState, Principal, StoreRoleChange};
use pasejo_protocol::passkey::Passkey;
use pasejo_protocol::store::{
    IndexEntry, IndexPayload, IndexPlain, LookupPlain, ObjectPlain, OtpParams, Pin, SealedObject,
    StoreSettings, check_chain, open_index, open_lookup, open_object, seal_index, seal_lookup,
    seal_object, sign_index,
};
use pasejo_protocol::wrapping::{wrap_age, wrap_hpke};
use pasejo_protocol::{Id, Millis};

use crate::epochs::{LeftOut, Started};
use crate::error::{Error, Result, Unavailable};
use crate::keys::KeyRing;
use crate::transport::Client;

/// The fields the lookup object carries beside the lookup keys: the browser
/// policies, the certificates of Android apps, and the registries a secret is
/// the login of.
pub const POLICY_KEYS: [&str; 4] = [
    "pasejo-fill",
    "pasejo-confirm",
    "android-cert",
    "pasejo-registry",
];

/// A store this client created.
#[derive(Debug)]
pub struct Created {
    pub ring: KeyRing,
    pub snapshot: Snapshot,
    /// The entitled devices its first epoch leaves out.
    pub left_out: Vec<LeftOut>,
}

/// A verified, decrypted index version; version 0 is the empty store
/// before its first commit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Snapshot {
    pub store: Id,
    pub version: u64,
    pub head: Option<Hash>,
    pub epoch: u64,
    pub lookup_hash: Option<Hash>,
    pub plain: IndexPlain,
}

impl Snapshot {
    /// The pin a client keeps to refuse an index that goes backwards.
    #[must_use]
    pub fn pin(&self) -> Option<Pin> {
        self.head.map(|hash| Pin {
            version: self.version,
            hash,
        })
    }

    fn empty(store: Id, epoch: u64) -> Self {
        Self {
            store,
            version: 0,
            head: None,
            epoch,
            lookup_hash: None,
            plain: IndexPlain::default(),
        }
    }
}

/// Changes to apply in one commit.
#[derive(Debug, Clone, Default)]
pub struct Changes {
    /// Secrets to write (`Some`) or remove (`None`).
    pub secrets: BTreeMap<String, Option<String>>,
    /// One-time passwords to write (`Some`) or remove (`None`).
    pub otp: BTreeMap<String, Option<OtpParams>>,
    /// Passkeys to write (`Some`) or remove (`None`).
    pub passkeys: BTreeMap<String, Option<Passkey>>,
    /// Entries to move to a new name, keeping their identifier. Applied
    /// before writes and removals, which then refer to the new names.
    pub renames: Vec<(Kind, String, String)>,
    pub label: Option<String>,
    pub settings: Option<StoreSettings>,
    /// Entries to rewrite unchanged under the current epoch.
    pub rewrite: BTreeSet<(Kind, String)>,
}

impl Changes {
    /// The changes that rewrite every entry of `index` unchanged under the
    /// current epoch.
    #[must_use]
    pub fn rekey(index: &IndexPlain) -> Self {
        let mut changes = Self::default();
        for name in index.secrets.keys() {
            changes.rewrite.insert((Kind::Secret, name.clone()));
        }
        for name in index.otp.keys() {
            changes.rewrite.insert((Kind::Otp, name.clone()));
        }
        for name in index.passkeys.keys() {
            changes.rewrite.insert((Kind::Passkey, name.clone()));
        }
        changes
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.secrets.is_empty()
            && self.otp.is_empty()
            && self.passkeys.is_empty()
            && self.renames.is_empty()
            && self.label.is_none()
            && self.settings.is_none()
            && self.rewrite.is_empty()
    }

    /// Every entry the changes touch, under the name it has before them;
    /// a rename touches both its names.
    #[must_use]
    pub fn touched(&self) -> Vec<(Kind, String)> {
        let mut names: Vec<(Kind, String)> = self
            .secrets
            .keys()
            .map(|name| (Kind::Secret, name.clone()))
            .chain(self.otp.keys().map(|name| (Kind::Otp, name.clone())))
            .chain(
                self.passkeys
                    .keys()
                    .map(|name| (Kind::Passkey, name.clone())),
            )
            .collect();
        for (kind, from, to) in &self.renames {
            names.push((*kind, from.clone()));
            names.push((*kind, to.clone()));
        }
        names
    }
}

/// The first entry `changes` touch that changed between `old` and `fresh`.
///
/// Reapplying the changes on `fresh` would overwrite that writer's change,
/// so callers refuse instead. An entry created or removed in between counts
/// as changed.
#[must_use]
pub fn concurrent_change(
    old: &Snapshot,
    fresh: &Snapshot,
    changes: &Changes,
) -> Option<(Kind, String)> {
    changes.touched().into_iter().find(|(kind, name)| {
        entries(&old.plain, *kind).get(name) != entries(&fresh.plain, *kind).get(name)
    })
}

/// The lookup text of a secret: its lookup and policy fields, one per line.
///
/// Like the secret parser, it takes the first non-blank line for the
/// password and never includes it. Readers that parse a lookup text as a
/// secret put a placeholder password line above it.
#[must_use]
pub fn lookup_text(secret: &str, settings: &StoreSettings) -> String {
    let wanted = |key: &str| {
        let key = key.trim().to_ascii_lowercase();
        settings
            .uri_keys
            .iter()
            .any(|candidate| candidate.eq_ignore_ascii_case(&key))
            || settings
                .username_keys
                .iter()
                .any(|candidate| candidate.eq_ignore_ascii_case(&key))
            || POLICY_KEYS.contains(&key.as_str())
    };
    let fields = secret
        .lines()
        .skip_while(|line| line.trim().is_empty())
        .skip(1)
        .filter(|line| line.split_once(':').is_some_and(|(key, _)| wanted(key)));
    fields.collect::<Vec<_>>().join("\n")
}

const fn entries_mut(plain: &mut IndexPlain, kind: Kind) -> &mut BTreeMap<String, IndexEntry> {
    match kind {
        Kind::Secret => &mut plain.secrets,
        Kind::Otp => &mut plain.otp,
        Kind::Passkey => &mut plain.passkeys,
    }
}

pub(crate) const fn entries(plain: &IndexPlain, kind: Kind) -> &BTreeMap<String, IndexEntry> {
    match kind {
        Kind::Secret => &plain.secrets,
        Kind::Otp => &plain.otp,
        Kind::Passkey => &plain.passkeys,
    }
}

/// An index version ready to sign, with the objects and lookup it needs.
#[derive(Debug, Clone)]
pub struct Draft {
    pub payload: IndexPayload,
    pub plain: IndexPlain,
    pub lookup: Option<Vec<u8>>,
    pub objects: Vec<SealedObject>,
}

/// Refuses passkeys that do not check, and new passkeys in a store that
/// does not accept them under its setting and its readers at `time`.
/// Removing or replacing a passkey is always allowed.
fn check_passkeys(
    log: &OrgLog,
    store: Id,
    time: Millis,
    plain: &IndexPlain,
    changes: &Changes,
) -> Result<()> {
    let readers = log.state().store_readers(store, time);
    let accepts = pasejo_protocol::passkey::allowed(plain.settings.passkeys, readers);
    for (name, value) in &changes.passkeys {
        if let Some(passkey) = value {
            passkey
                .check()
                .map_err(|error| Unavailable::InvalidPasskey(name.clone(), error))?;
            if !accepts && !plain.passkeys.contains_key(name) {
                return Err(Unavailable::PasskeysRefused(name.clone()).into());
            }
        }
    }
    Ok(())
}

/// Seals every secret `changes` writes, with its lookup text, and removes
/// every one it deletes.
fn seal_secrets(
    sealer: &mut Sealer<'_>,
    plain: &mut IndexPlain,
    lookup: &mut LookupPlain,
    changes: &Changes,
) -> Result<()> {
    for (name, value) in &changes.secrets {
        if let Some(secret) = value {
            let object = ObjectPlain::Secret {
                secret: secret.clone(),
            };
            sealer.seal(plain, Kind::Secret, name, &object)?;
            lookup
                .secrets
                .insert(name.clone(), lookup_text(secret, &plain.settings));
        } else {
            sealer.remove(plain, Kind::Secret, name);
        }
    }
    Ok(())
}

/// Seals every one-time password `changes` writes and removes every one it
/// deletes.
fn seal_one_time_passwords(
    sealer: &mut Sealer<'_>,
    plain: &mut IndexPlain,
    changes: &Changes,
) -> Result<()> {
    for (name, value) in &changes.otp {
        if let Some(otp) = value {
            sealer.seal(
                plain,
                Kind::Otp,
                name,
                &ObjectPlain::Otp { otp: otp.clone() },
            )?;
        } else {
            sealer.remove(plain, Kind::Otp, name);
        }
    }
    Ok(())
}

/// Seals every passkey `changes` writes and removes every one it deletes,
/// keeping the lookup's passkey metadata beside them.
fn seal_passkeys(
    sealer: &mut Sealer<'_>,
    plain: &mut IndexPlain,
    lookup: &mut LookupPlain,
    changes: &Changes,
) -> Result<()> {
    for (name, value) in &changes.passkeys {
        if let Some(passkey) = value {
            sealer.seal(
                plain,
                Kind::Passkey,
                name,
                &ObjectPlain::Passkey {
                    passkey: passkey.clone(),
                },
            )?;
            lookup.passkeys.insert(name.clone(), passkey.lookup());
        } else {
            sealer.remove(plain, Kind::Passkey, name);
        }
    }
    Ok(())
}

/// Builds the next index version from `snapshot` and `changes`.
///
/// `lookup` is the current lookup plaintext; `values` holds the current
/// values of entries to rewrite. Writes and rewrites are sealed under the
/// ring's current epoch.
///
/// # Errors
///
/// Fails for names-only rings, renames of missing entries, renames onto
/// taken names, rewrites without a value, passkeys that do not check, and
/// new passkeys in a store that does not accept them
/// ([`pasejo_protocol::passkey::allowed`], counting the people the log lets
/// read the store).
pub fn draft(
    log: &OrgLog,
    ring: &KeyRing,
    snapshot: &Snapshot,
    lookup: LookupPlain,
    changes: &Changes,
    values: &BTreeMap<(Kind, String), ObjectPlain>,
    time: Millis,
) -> Result<Draft> {
    let basis = Basis {
        store: snapshot.store,
        plain: snapshot.plain.clone(),
        parents: Parents {
            version: snapshot.version + 1,
            prev: snapshot.head,
            merges: Vec::new(),
        },
        lookup,
        renew: BTreeSet::new(),
    };
    draft_on(log, ring, basis, changes, values, time)
}

/// What the next index version goes on from.
#[derive(Debug, Clone)]
pub(crate) struct Basis {
    pub store: Id,
    /// The index the changes apply to, merged when there are several
    /// parents.
    pub plain: IndexPlain,
    pub parents: Parents,
    pub lookup: LookupPlain,
    /// Entries that get an identifier of their own, because another name
    /// holds the same object. Their values come with those to rewrite,
    /// under the names they have before the changes.
    pub renew: BTreeSet<(Kind, String)>,
}

/// [`draft`] on any basis.
pub(crate) fn draft_on(
    log: &OrgLog,
    ring: &KeyRing,
    basis: Basis,
    changes: &Changes,
    values: &BTreeMap<(Kind, String), ObjectPlain>,
    time: Millis,
) -> Result<Draft> {
    let Basis {
        store,
        mut plain,
        parents,
        mut lookup,
        renew,
    } = basis;
    let epoch = ring.current;
    let keys = ring.current();
    let data = keys.data()?;
    let version = parents.version;
    let renewed = give_identifiers(&mut plain, renew);
    if let Some(label) = &changes.label {
        plain.label.clone_from(label);
    }
    if let Some(settings) = &changes.settings {
        plain.settings = settings.clone();
    }
    apply_renames(&mut plain, &mut lookup, &changes.renames)?;
    let mut sealer = Sealer {
        store,
        epoch,
        data,
        objects: Vec::new(),
        deleted: Vec::new(),
    };
    seal_secrets(&mut sealer, &mut plain, &mut lookup, changes)?;
    seal_one_time_passwords(&mut sealer, &mut plain, changes)?;
    check_passkeys(log, store, time, &plain, changes)?;
    seal_passkeys(&mut sealer, &mut plain, &mut lookup, changes)?;
    for (kind, name) in &changes.rewrite {
        let written = match kind {
            Kind::Secret => changes.secrets.contains_key(name),
            Kind::Otp => changes.otp.contains_key(name),
            Kind::Passkey => changes.passkeys.contains_key(name),
        };
        if written || !entries(&plain, *kind).contains_key(name) {
            continue;
        }
        let value = values
            .get(&(*kind, name.clone()))
            .ok_or_else(|| Error::from(Unavailable::ValueToRewrite(name.clone())))?;
        sealer.seal(&mut plain, *kind, name, value)?;
        // New lookup keys change every secret's lookup text, so callers
        // changing settings rewrite every secret.
        if let ObjectPlain::Secret { secret } = value {
            lookup
                .secrets
                .insert(name.clone(), lookup_text(secret, &plain.settings));
        }
    }
    sealer.seal_renewed(&mut plain, &renewed, values)?;
    lookup
        .secrets
        .retain(|name, _| plain.secrets.contains_key(name));
    lookup
        .passkeys
        .retain(|name, _| plain.passkeys.contains_key(name));
    let held: BTreeSet<Id> = plain.ids().collect();
    sealer.deleted.retain(|id| !held.contains(id));
    let sealed_lookup = seal_lookup(store, epoch, version, data, &lookup)?;
    let payload = IndexPayload {
        store,
        version,
        prev: parents.prev,
        merges: parents.merges,
        epoch,
        log_head: log.head(),
        time,
        index: Bytes(seal_index(store, epoch, version, &keys.names, &plain)?),
        lookup_hash: Some(Hash::of(&sealed_lookup)),
        changed: sealer.objects.iter().map(|object| object.id).collect(),
        deleted: sealer.deleted,
    };
    Ok(Draft {
        payload,
        plain,
        lookup: Some(sealed_lookup),
        objects: sealer.objects,
    })
}

/// Gives the entries `renew` names fresh identifiers, at version 0 until
/// they are sealed, and answers which entry each belongs to.
fn give_identifiers(
    plain: &mut IndexPlain,
    renew: BTreeSet<(Kind, String)>,
) -> BTreeMap<Id, (Kind, String)> {
    let mut renewed = BTreeMap::new();
    for (kind, name) in renew {
        if let Some(entry) = entries_mut(plain, kind).get_mut(&name) {
            entry.id = Id::random();
            entry.version = 0;
            renewed.insert(entry.id, (kind, name));
        }
    }
    renewed
}

/// Moves entries to new names, keeping their identifiers, versions and
/// lookup texts.
fn apply_renames(
    plain: &mut IndexPlain,
    lookup: &mut LookupPlain,
    renames: &[(Kind, String, String)],
) -> Result<()> {
    for (kind, from, to) in renames {
        let map = entries_mut(plain, *kind);
        if map.contains_key(to) {
            return Err(Unavailable::NameTaken(to.clone()).into());
        }
        let entry = map
            .remove(from)
            .ok_or_else(|| Error::from(Unavailable::NoSuchEntry(from.clone())))?;
        map.insert(to.clone(), entry);
        if *kind == Kind::Secret
            && let Some(text) = lookup.secrets.remove(from)
        {
            lookup.secrets.insert(to.clone(), text);
        }
        if *kind == Kind::Passkey
            && let Some(metadata) = lookup.passkeys.remove(from)
        {
            lookup.passkeys.insert(to.clone(), metadata);
        }
    }
    Ok(())
}

/// Seals objects of one draft and collects what the commit lists.
struct Sealer<'a> {
    store: Id,
    epoch: u64,
    data: &'a pasejo_protocol::crypto::Key,
    objects: Vec<SealedObject>,
    deleted: Vec<Id>,
}

impl Sealer<'_> {
    /// Seals `object` as the next version of `name`, or as a new entry.
    fn seal(
        &mut self,
        plain: &mut IndexPlain,
        kind: Kind,
        name: &str,
        object: &ObjectPlain,
    ) -> Result<()> {
        let map = entries_mut(plain, kind);
        let (id, version) = map
            .get(name)
            .map_or_else(|| (Id::random(), 1), |entry| (entry.id, entry.version + 1));
        let ciphertext = seal_object(self.store, self.epoch, id, version, self.data, object)?;
        map.insert(
            name.to_owned(),
            IndexEntry {
                id,
                version,
                hash: Hash::of(&ciphertext),
            },
        );
        self.objects.push(SealedObject {
            id,
            version,
            epoch: self.epoch,
            ciphertext: Bytes(ciphertext),
        });
        Ok(())
    }

    fn remove(&mut self, plain: &mut IndexPlain, kind: Kind, name: &str) {
        if let Some(entry) = entries_mut(plain, kind).remove(name)
            && entry.version > 0
        {
            self.deleted.push(entry.id);
        }
    }

    /// Seals the entries of `renewed` that no change has written or removed.
    fn seal_renewed(
        &mut self,
        plain: &mut IndexPlain,
        renewed: &BTreeMap<Id, (Kind, String)>,
        values: &BTreeMap<(Kind, String), ObjectPlain>,
    ) -> Result<()> {
        for kind in [Kind::Secret, Kind::Otp, Kind::Passkey] {
            let unsealed: Vec<(String, Id)> = entries(plain, kind)
                .iter()
                .filter(|(_, entry)| entry.version == 0)
                .map(|(name, entry)| (name.clone(), entry.id))
                .collect();
            for (name, id) in unsealed {
                let value = renewed
                    .get(&id)
                    .and_then(|before| values.get(before))
                    .ok_or_else(|| Error::from(Unavailable::ValueToRewrite(name.clone())))?;
                self.seal(plain, kind, &name, value)?;
            }
        }
        Ok(())
    }
}

/// Refuses a classic wrapping while the organization requires post-quantum
/// ones, which the server would refuse too.
fn refuse_classic(state: &OrgState, ciphertext: &[u8]) -> Result<()> {
    if state.settings.pq_wrappings && !pasejo_protocol::wrapping::post_quantum(ciphertext) {
        return Err(Unavailable::ClassicWrapping.into());
    }
    Ok(())
}

/// The wrapping of `keys` for `device`, full or names-only as the log
/// entitles it.
///
/// # Errors
///
/// Fails for unknown devices and unusable recipients.
pub fn wrapping_for(
    state: &OrgState,
    store: Id,
    epoch: u64,
    keys: &EpochKeys,
    device: Id,
    full: bool,
) -> Result<WrappingUpload> {
    let recipient = if state.is_recovery(device) {
        state.recovery.as_deref()
    } else {
        state
            .keyholder(store, device)
            .map(|keyholder| keyholder.recipient.as_str())
    };
    if let Some(recipient) = recipient {
        let parsed = crate::recipient::parse(recipient)?;
        let ciphertext = wrap_age(store, epoch, keys, parsed.as_ref())?;
        refuse_classic(state, &ciphertext)?;
        return Ok(WrappingUpload {
            device,
            full: true,
            ciphertext: Bytes(ciphertext),
        });
    }
    let record = state
        .active_device(device)
        .ok_or_else(|| Error::from(Unavailable::DeviceNotActive(device)))?;
    let ciphertext = match record.kind {
        DeviceKind::Age => {
            let parsed = crate::recipient::parse(&record.recipient)?;
            let wrapped = if full {
                keys.clone()
            } else {
                keys.names_only()
            };
            wrap_age(store, epoch, &wrapped, parsed.as_ref())?
        }
        DeviceKind::Hpke => {
            let public = unb64(&record.recipient)?;
            wrap_hpke(store, epoch, device, &public, &keys.names_only())?
        }
    };
    refuse_classic(state, &ciphertext)?;
    Ok(WrappingUpload {
        device,
        full: full && record.kind == DeviceKind::Age,
        ciphertext: Bytes(ciphertext),
    })
}

impl Client {
    pub(crate) fn store_path(log: &OrgLog, store: Id, rest: &str) -> String {
        format!("/v1/orgs/{}/stores/{store}/{rest}", log.state().org)
    }

    /// Stores the session may see.
    ///
    /// # Errors
    ///
    /// Fails when the server refuses.
    pub fn stores(&self, org: Id) -> Result<Vec<StoreSummary>> {
        Ok(self
            .get::<Stores>(&format!("/v1/orgs/{org}/stores"))?
            .stores)
    }

    /// Fetches, verifies and decrypts the current index.
    ///
    /// # Errors
    ///
    /// Fails when the server refuses, or the index does not verify against
    /// `log`, goes backwards from `pinned` or does not decrypt.
    pub fn index(&self, log: &OrgLog, ring: &KeyRing, pinned: Option<Pin>) -> Result<Snapshot> {
        let store = ring.store;
        let response: IndexResponse = self.get(&Self::store_path(log, store, "index"))?;
        let Some(envelope) = response.index else {
            if pinned.is_some() {
                return Err(Error::verification("the store's index disappeared"));
            }
            return Ok(Snapshot::empty(store, ring.current));
        };
        let payload = log.check_index(&envelope)?;
        check_chain(&envelope, &payload, store, pinned)?;
        let keys = ring.epoch(payload.epoch)?;
        let plain = open_index(
            store,
            payload.epoch,
            payload.version,
            &keys.names,
            &payload.index.0,
        )?;
        Ok(Snapshot {
            store,
            version: payload.version,
            head: Some(envelope.hash()),
            epoch: payload.epoch,
            lookup_hash: payload.lookup_hash,
            plain,
        })
    }

    /// Fetches and decrypts the lookup object of `snapshot`.
    ///
    /// # Errors
    ///
    /// Fails when the lookup object does not match the index.
    pub fn lookup(&self, log: &OrgLog, ring: &KeyRing, snapshot: &Snapshot) -> Result<LookupPlain> {
        if snapshot.version == 0 {
            return Ok(LookupPlain::default());
        }
        let response: LookupResponse =
            self.get(&Self::store_path(log, snapshot.store, "lookup"))?;
        if response.version != snapshot.version {
            return Err(Error::Api {
                status: 409,
                code: Some(ErrorCode::Conflict),
                message: "the store moved on".into(),
                current_version: Some(response.version),
                policy: None,
            });
        }
        match (response.lookup, snapshot.lookup_hash) {
            (None, None) => Ok(LookupPlain::default()),
            (Some(sealed), Some(hash)) if Hash::of(&sealed.0) == hash => Ok(open_lookup(
                snapshot.store,
                snapshot.epoch,
                snapshot.version,
                ring.epoch(snapshot.epoch)?.data()?,
                &sealed.0,
            )?),
            _ => Err(Error::verification(
                "the lookup object does not match the index",
            )),
        }
    }

    /// Reports reads this device made from its offline copy of `store`,
    /// for the audit log. The server refuses reads outside the periods in
    /// which the organization allowed offline reads
    /// ([`OrgLog::offline_read_periods`]).
    ///
    /// # Errors
    ///
    /// Fails when the server refuses the report.
    pub fn report_offline_reads(
        &self,
        log: &OrgLog,
        store: Id,
        reads: &[OfflineRead],
    ) -> Result<()> {
        self.call_empty(
            "POST",
            &Self::store_path(log, store, "offline-reads"),
            Some(&OfflineReadsRequest {
                reads: reads.to_vec(),
            }),
        )
    }

    /// Fetches and decrypts the named entries of `snapshot`.
    ///
    /// # Errors
    ///
    /// Fails for unknown names, objects whose hash differs from the index,
    /// and objects that do not decrypt.
    pub fn objects(
        &self,
        log: &OrgLog,
        ring: &KeyRing,
        snapshot: &Snapshot,
        names: &[(Kind, String)],
    ) -> Result<BTreeMap<(Kind, String), ObjectPlain>> {
        self.objects_for(log, ring, snapshot, names, None)
    }

    /// Fetches and decrypts the named entries of `snapshot` on behalf of
    /// `tenant`, which the server records with every read. Only machine
    /// sessions may name a tenant.
    ///
    /// # Errors
    ///
    /// Fails like [`Self::objects`], and when the server refuses the
    /// tenant label.
    pub fn objects_for(
        &self,
        log: &OrgLog,
        ring: &KeyRing,
        snapshot: &Snapshot,
        names: &[(Kind, String)],
        tenant: Option<&str>,
    ) -> Result<BTreeMap<(Kind, String), ObjectPlain>> {
        if names.is_empty() {
            return Ok(BTreeMap::new());
        }
        let mut wanted = BTreeMap::new();
        for (kind, name) in names {
            let entry = entries(&snapshot.plain, *kind)
                .get(name)
                .ok_or_else(|| Error::from(Unavailable::NoSuchEntry(name.clone())))?;
            wanted.insert(
                (entry.id, entry.version),
                ((*kind, name.clone()), entry.hash),
            );
        }
        let request = ObjectsRequest {
            objects: wanted
                .keys()
                .map(|(id, version)| ObjectRef {
                    id: *id,
                    version: *version,
                })
                .collect(),
            tenant: tenant.map(str::to_owned),
        };
        let response: ObjectsResponse = self.call(
            "POST",
            &Self::store_path(log, snapshot.store, "objects"),
            &request,
        )?;
        let mut values = BTreeMap::new();
        for object in response.objects {
            let Some((key, hash)) = wanted.remove(&(object.id, object.version)) else {
                return Err(Error::verification(
                    "the server sent an object nobody asked for",
                ));
            };
            if Hash::of(&object.ciphertext.0) != hash {
                return Err(Error::verification(format!(
                    "{} differs from the index",
                    key.1
                )));
            }
            let data = ring.epoch(object.epoch)?.data()?;
            let opened = open_object(
                snapshot.store,
                object.epoch,
                object.id,
                object.version,
                data,
                &object.ciphertext.0,
            )?;
            values.insert(key, opened);
        }
        if let Some((_, (key, _))) = wanted.into_iter().next() {
            return Err(Error::verification(format!(
                "the server withheld {}",
                key.1
            )));
        }
        Ok(values)
    }

    /// Commits `changes` on top of `snapshot` and returns the new version.
    ///
    /// # Errors
    ///
    /// Fails with a `conflict` API error when the store moved on; callers
    /// fetch the new index and reapply their changes.
    pub fn commit(
        &self,
        log: &OrgLog,
        ring: &KeyRing,
        snapshot: &Snapshot,
        changes: &Changes,
    ) -> Result<Snapshot> {
        let lookup = self.lookup(log, ring, snapshot)?;
        let values = if changes.rewrite.is_empty() {
            BTreeMap::new()
        } else {
            let names: Vec<(Kind, String)> = changes
                .rewrite
                .iter()
                .filter(|(kind, name)| entries(&snapshot.plain, *kind).contains_key(name))
                .cloned()
                .collect();
            self.objects(log, ring, snapshot, &names)?
        };
        let draft = draft(log, ring, snapshot, lookup, changes, &values, self.now())?;
        let commit = Commit {
            index: sign_index(&draft.payload, self.device.id, &*self.device.signer)?,
            lookup: draft.lookup.clone().map(Bytes),
            objects: draft.objects,
        };
        let committed: Committed = self.call(
            "POST",
            &Self::store_path(log, snapshot.store, "commits"),
            &commit,
        )?;
        Ok(Snapshot {
            store: snapshot.store,
            version: committed.version,
            head: Some(commit.index.hash()),
            epoch: draft.payload.epoch,
            lookup_hash: draft.payload.lookup_hash,
            plain: draft.plain,
        })
    }

    /// Rewrites every entry under the current epoch.
    ///
    /// # Errors
    ///
    /// Fails like [`Client::commit`].
    pub fn rekey(&self, log: &OrgLog, ring: &KeyRing, snapshot: &Snapshot) -> Result<Snapshot> {
        self.commit(log, ring, snapshot, &Changes::rekey(&snapshot.plain))
    }

    /// Deletes the store's classic wrappings and the object versions sealed
    /// under an epoch they exposed, once the current epoch is post-quantum
    /// and every entry is sealed under it ([`Client::rekey`] does that).
    ///
    /// # Errors
    ///
    /// Fails for non-admins of the store, and with a conflict while the
    /// current epoch has classic wrappings or entries remain under an
    /// older epoch.
    pub fn purge(&self, log: &OrgLog, store: Id) -> Result<pasejo_protocol::api::Purged> {
        self.call(
            "POST",
            &Self::store_path(log, store, "purge"),
            &serde_json::json!({}),
        )
    }

    /// Creates a store under a fresh identifier, its first epoch and its
    /// first index version. Whether the epoch can start is checked before
    /// the store exists. Creating a store changes the organization, so
    /// it goes through [`Client::change`] and the effective `policy`
    /// decides.
    ///
    /// # Errors
    ///
    /// Fails with [`Error::Declined`] when the policy refuses, when the log
    /// or the server refuses a step, and like [`Client::start_epoch`].
    pub fn create_store(
        &self,
        log: &mut OrgLog,
        policy: &pasejo_protocol::policy::Policy,
        facts: pasejo_protocol::policy::ClientFacts,
        label: &str,
    ) -> Result<Created> {
        self.create_store_as(log, policy, facts, Id::random(), label)
    }

    /// [`Client::create_store`] under the fresh identifier `store`. A
    /// failure between the steps leaves an unfinished store in the
    /// organization that no later call completes; a caller that knows the
    /// identifier can find it in the log and delete it.
    ///
    /// # Errors
    ///
    /// Fails like [`Client::create_store`].
    pub fn create_store_as(
        &self,
        log: &mut OrgLog,
        policy: &pasejo_protocol::policy::Policy,
        facts: pasejo_protocol::policy::ClientFacts,
        store: Id,
        label: &str,
    ) -> Result<Created> {
        self.check_first_epoch(log, store)?;
        self.change(
            log,
            policy,
            facts,
            &pasejo_admin::Operation::CreateStore { store },
        )?;
        let Started { ring, left_out } = self.start_epoch(log, store, None)?;
        let changes = Changes {
            label: Some(label.to_owned()),
            ..Changes::default()
        };
        let snapshot = self.commit(log, &ring, &Snapshot::empty(store, ring.current), &changes)?;
        Ok(Created {
            ring,
            snapshot,
            left_out,
        })
    }

    /// Grants `principal` a role on `store`, or takes it away with `None`.
    ///
    /// # Errors
    ///
    /// Fails for non-admins of the store.
    pub fn grant(
        &self,
        log: &mut OrgLog,
        store: Id,
        principal: Principal,
        role: StoreRoleChange,
        expires: Option<Millis>,
    ) -> Result<()> {
        self.append_fresh(
            log,
            Body::StoreGrant {
                store,
                principal,
                role,
                expires,
            },
        )?;
        Ok(())
    }

    /// The rotation list of `user` for `store`.
    ///
    /// # Errors
    ///
    /// Fails for non-admins of the store.
    pub fn rotation(&self, log: &OrgLog, store: Id, user: Id) -> Result<Rotation> {
        self.get(&Self::store_path(
            log,
            store,
            &format!("rotation?user={user}"),
        ))
    }
}

/// A store decrypted from the recovery export.
#[derive(Debug, Clone)]
pub struct Recovered {
    pub store: Id,
    pub label: String,
    pub settings: StoreSettings,
    pub values: BTreeMap<(Kind, String), ObjectPlain>,
}

/// Whether `object` holds a value of `kind`.
const fn is_kind(object: &ObjectPlain, kind: Kind) -> bool {
    matches!(
        (object, kind),
        (ObjectPlain::Secret { .. }, Kind::Secret)
            | (ObjectPlain::Otp { .. }, Kind::Otp)
            | (ObjectPlain::Passkey { .. }, Kind::Passkey)
    )
}

/// Decrypts one store of the recovery export with the organization's
/// offline recovery identity, verifying keys, index and objects against
/// `log`.
///
/// # Errors
///
/// Fails when the organization has no recovery recipient, the identity does
/// not open the keys, or anything does not verify, including an object of
/// another kind than the index lists it under.
pub fn recover(
    log: &OrgLog,
    export: &pasejo_protocol::api::RecoveryStore,
    identities: &[Box<dyn age::Identity>],
) -> Result<Recovered> {
    let recipient = log
        .state()
        .recovery
        .as_deref()
        .ok_or_else(|| Error::from(Unavailable::NoRecoveryRecipient))?;
    let ring = KeyRing::open(
        log,
        export.id,
        recovery_id(recipient),
        &export.keys,
        identities,
    )?;
    let Some(envelope) = &export.index else {
        return Ok(Recovered {
            store: export.id,
            label: String::new(),
            settings: StoreSettings::default(),
            values: BTreeMap::new(),
        });
    };
    let payload = log.check_index(envelope)?;
    check_chain(envelope, &payload, export.id, None)?;
    let plain = open_index(
        export.id,
        payload.epoch,
        payload.version,
        &ring.epoch(payload.epoch)?.names,
        &payload.index.0,
    )?;
    let objects: BTreeMap<(Id, u64), &SealedObject> = export
        .objects
        .iter()
        .map(|object| ((object.id, object.version), object))
        .collect();
    let mut values = BTreeMap::new();
    for kind in [Kind::Secret, Kind::Otp, Kind::Passkey] {
        for (name, entry) in entries(&plain, kind) {
            let object = objects
                .get(&(entry.id, entry.version))
                .ok_or_else(|| Error::verification(format!("the export lacks {name}")))?;
            if Hash::of(&object.ciphertext.0) != entry.hash {
                return Err(Error::verification(format!(
                    "{name} differs from the index"
                )));
            }
            let data = ring.epoch(object.epoch)?.data()?;
            let opened = open_object(
                export.id,
                object.epoch,
                entry.id,
                entry.version,
                data,
                &object.ciphertext.0,
            )?;
            if !is_kind(&opened, kind) {
                return Err(Error::verification(format!(
                    "{name} is of another kind than the index says"
                )));
            }
            values.insert((kind, name.clone()), opened);
        }
    }
    Ok(Recovered {
        store: export.id,
        settings: plain.settings.clone(),
        label: plain.label,
        values,
    })
}

impl Client {
    /// Everything the recovery identity needs to decrypt every store.
    ///
    /// # Errors
    ///
    /// Fails for non-admins and organizations without a recovery recipient.
    pub fn recovery_export(&self, org: Id) -> Result<pasejo_protocol::api::RecoveryExport> {
        self.get(&format!("/v1/orgs/{org}/recovery"))
    }

    /// The organization's archive as the server signed it, for
    /// `pasejo-server import` on another server. The bytes are returned
    /// unparsed, because the signature covers them exactly.
    ///
    /// # Errors
    ///
    /// Fails for non-admins, or when the archive exceeds `limit` bytes.
    pub fn export_org(&self, org: Id, limit: u64) -> Result<Vec<u8>> {
        self.get_bytes(&format!("/v1/orgs/{org}/export"), limit)
    }

    /// [`Client::export_org`] read as it arrives, so the archive can go
    /// straight to a file. The reader fails once more than `limit` bytes
    /// arrive, or when the connection stays silent for the client's time
    /// limit; the download as a whole has none ([`Client::get_reader`]).
    ///
    /// # Errors
    ///
    /// Fails for non-admins.
    pub fn export_org_reader(&self, org: Id, limit: u64) -> Result<impl std::io::Read + use<>> {
        self.get_reader(&format!("/v1/orgs/{org}/export"), limit)
    }
}

/// The identifier the log uses for the organization's recovery recipient.
#[must_use]
pub fn recovery_device(recipient: &str) -> Id {
    recovery_id(recipient)
}

#[cfg(test)]
mod tests {
    use pasejo_protocol::store::{open_index, open_lookup, open_object};

    use super::*;
    use crate::fixtures::{Fixture, TIME};

    fn ring(fixture: &Fixture) -> KeyRing {
        KeyRing::open(
            &fixture.log,
            fixture.store,
            fixture.device.id,
            &fixture.keys(true),
            &fixture.identities(),
        )
        .unwrap()
    }

    fn write(changes: &mut Changes, name: &str, value: &str) {
        changes.secrets.insert(name.into(), Some(value.into()));
    }

    /// Applies a draft as the server would and returns the next snapshot.
    fn apply(snapshot: &Snapshot, draft: &Draft) -> Snapshot {
        Snapshot {
            store: snapshot.store,
            version: draft.payload.version,
            head: Some(Hash::of(draft.payload.index.0.as_slice())),
            epoch: draft.payload.epoch,
            lookup_hash: draft.payload.lookup_hash,
            plain: draft.plain.clone(),
        }
    }

    #[test]
    fn a_draft_seals_every_part_under_the_current_epoch() {
        let fixture = Fixture::new(1);
        let ring = ring(&fixture);
        let empty = Snapshot::empty(fixture.store, 0);
        let mut changes = Changes {
            label: Some("prod".into()),
            ..Changes::default()
        };
        write(&mut changes, "db", "pw\nurl: https://db.example\nnote: x");
        changes.otp.insert(
            "gh".into(),
            Some(OtpParams {
                secret: "JBSWY3DPEHPK3PXP".into(),
                otp_type: "totp".into(),
                algorithm: "sha1".into(),
                digits: 6,
                period: 30,
                counter: 0,
                skew: 1,
            }),
        );
        let draft = draft(
            &fixture.log,
            &ring,
            &empty,
            LookupPlain::default(),
            &changes,
            &BTreeMap::new(),
            TIME,
        )
        .unwrap();
        let payload = &draft.payload;
        assert_eq!((payload.version, payload.prev, payload.epoch), (1, None, 0));
        assert_eq!(payload.log_head, fixture.log.head());
        assert_eq!(payload.changed.len(), 2);
        assert!(payload.deleted.is_empty());
        let keys = ring.current();
        let plain = open_index(fixture.store, 0, 1, &keys.names, &payload.index.0).unwrap();
        assert_eq!(plain, draft.plain);
        assert_eq!(plain.label, "prod");
        for object in &draft.objects {
            let entry = plain
                .secrets
                .values()
                .chain(plain.otp.values())
                .find(|entry| entry.id == object.id)
                .unwrap();
            assert_eq!(
                (entry.version, entry.hash),
                (object.version, Hash::of(&object.ciphertext.0))
            );
            open_object(
                fixture.store,
                0,
                object.id,
                object.version,
                keys.data().unwrap(),
                &object.ciphertext.0,
            )
            .unwrap();
        }
        let sealed = draft.lookup.unwrap();
        assert_eq!(payload.lookup_hash, Some(Hash::of(&sealed)));
        let lookup = open_lookup(fixture.store, 0, 1, keys.data().unwrap(), &sealed).unwrap();
        assert_eq!(lookup.secrets["db"], "url: https://db.example");
        assert!(!lookup.secrets.contains_key("gh"));
    }

    #[test]
    fn updates_bump_versions_and_removals_list_identifiers() {
        let fixture = Fixture::new(1);
        let ring = ring(&fixture);
        let empty = Snapshot::empty(fixture.store, 0);
        let mut changes = Changes::default();
        write(&mut changes, "a", "1");
        write(&mut changes, "b", "2");
        let first = draft(
            &fixture.log,
            &ring,
            &empty,
            LookupPlain::default(),
            &changes,
            &BTreeMap::new(),
            TIME,
        )
        .unwrap();
        let snapshot = apply(&empty, &first);
        let lookup = open_lookup(
            fixture.store,
            0,
            1,
            ring.current().data().unwrap(),
            first.lookup.as_ref().unwrap(),
        )
        .unwrap();
        let mut changes = Changes::default();
        write(&mut changes, "a", "3");
        changes.secrets.insert("b".into(), None);
        changes.secrets.insert("never-existed".into(), None);
        let second = draft(
            &fixture.log,
            &ring,
            &snapshot,
            lookup,
            &changes,
            &BTreeMap::new(),
            TIME,
        )
        .unwrap();
        assert_eq!(second.payload.prev, snapshot.head);
        assert_eq!(second.plain.secrets["a"].id, snapshot.plain.secrets["a"].id);
        assert_eq!(second.plain.secrets["a"].version, 2);
        assert_eq!(second.payload.deleted, vec![snapshot.plain.secrets["b"].id]);
        assert_eq!(second.payload.changed, vec![snapshot.plain.secrets["a"].id]);
        let lookup = open_lookup(
            fixture.store,
            0,
            2,
            ring.current().data().unwrap(),
            second.lookup.as_ref().unwrap(),
        )
        .unwrap();
        assert_eq!(lookup.secrets.keys().collect::<Vec<_>>(), ["a"]);
    }

    #[test]
    fn renames_keep_identifiers_and_move_lookup_texts() {
        let fixture = Fixture::new(1);
        let ring = ring(&fixture);
        let empty = Snapshot::empty(fixture.store, 0);
        let mut changes = Changes::default();
        write(&mut changes, "old", "pw\nuser: alice");
        write(&mut changes, "taken", "x");
        let first = draft(
            &fixture.log,
            &ring,
            &empty,
            LookupPlain::default(),
            &changes,
            &BTreeMap::new(),
            TIME,
        )
        .unwrap();
        let snapshot = apply(&empty, &first);
        let data = ring.current().data().unwrap();
        let lookup =
            open_lookup(fixture.store, 0, 1, data, first.lookup.as_ref().unwrap()).unwrap();
        let rename = Changes {
            renames: vec![(Kind::Secret, "old".into(), "new".into())],
            ..Changes::default()
        };
        let renamed = draft(
            &fixture.log,
            &ring,
            &snapshot,
            lookup.clone(),
            &rename,
            &BTreeMap::new(),
            TIME,
        )
        .unwrap();
        assert_eq!(renamed.plain.secrets["new"], snapshot.plain.secrets["old"]);
        assert!(renamed.objects.is_empty());
        let moved =
            open_lookup(fixture.store, 0, 2, data, renamed.lookup.as_ref().unwrap()).unwrap();
        assert_eq!(moved.secrets["new"], "user: alice");
        let onto = Changes {
            renames: vec![(Kind::Secret, "old".into(), "taken".into())],
            ..Changes::default()
        };
        assert!(
            draft(
                &fixture.log,
                &ring,
                &snapshot,
                lookup.clone(),
                &onto,
                &BTreeMap::new(),
                TIME
            )
            .is_err()
        );
        let missing = Changes {
            renames: vec![(Kind::Otp, "old".into(), "x".into())],
            ..Changes::default()
        };
        assert!(
            draft(
                &fixture.log,
                &ring,
                &snapshot,
                lookup,
                &missing,
                &BTreeMap::new(),
                TIME
            )
            .is_err()
        );
    }

    #[test]
    fn rewrites_reseal_under_a_new_epoch_and_need_values() {
        let mut fixture = Fixture::new(1);
        let first_ring = ring(&fixture);
        let empty = Snapshot::empty(fixture.store, 0);
        let mut changes = Changes::default();
        write(&mut changes, "a", "1");
        let first = draft(
            &fixture.log,
            &first_ring,
            &empty,
            LookupPlain::default(),
            &changes,
            &BTreeMap::new(),
            TIME,
        )
        .unwrap();
        let snapshot = apply(&empty, &first);
        fixture.add_epoch();
        let second_ring = ring(&fixture);
        let rewrite = Changes {
            rewrite: [(Kind::Secret, "a".to_owned())].into(),
            ..Changes::default()
        };
        assert!(
            draft(
                &fixture.log,
                &second_ring,
                &snapshot,
                LookupPlain::default(),
                &rewrite,
                &BTreeMap::new(),
                TIME
            )
            .is_err()
        );
        let values = BTreeMap::from([(
            (Kind::Secret, "a".to_owned()),
            ObjectPlain::Secret { secret: "1".into() },
        )]);
        let rewritten = draft(
            &fixture.log,
            &second_ring,
            &snapshot,
            LookupPlain::default(),
            &rewrite,
            &values,
            TIME,
        )
        .unwrap();
        assert_eq!(rewritten.payload.epoch, 1);
        assert_eq!(rewritten.objects.len(), 1);
        assert_eq!(rewritten.objects[0].epoch, 1);
        assert_eq!(
            rewritten.plain.secrets["a"].id,
            snapshot.plain.secrets["a"].id
        );
        assert_eq!(rewritten.plain.secrets["a"].version, 2);
        // An entry that a rewrite names but the index lacks is skipped.
        let gone = Changes {
            rewrite: [(Kind::Otp, "nope".to_owned())].into(),
            ..Changes::default()
        };
        assert!(
            draft(
                &fixture.log,
                &second_ring,
                &snapshot,
                LookupPlain::default(),
                &gone,
                &BTreeMap::new(),
                TIME
            )
            .unwrap()
            .objects
            .is_empty()
        );
    }

    fn secret(text: &str) -> ObjectPlain {
        ObjectPlain::Secret {
            secret: text.into(),
        }
    }

    /// A merged index in which `a` and `b` hold one object and `c` its own.
    fn sharing(fixture: &Fixture) -> Basis {
        let entry = |mark: u8| IndexEntry {
            id: Id([mark; 16]),
            version: 4,
            hash: Hash([mark; 32]),
        };
        let mut lookup = LookupPlain::default();
        for name in ["a", "b", "c"] {
            lookup.secrets.insert(name.into(), format!("url: {name}"));
        }
        Basis {
            store: fixture.store,
            plain: IndexPlain {
                secrets: [("a", entry(1)), ("b", entry(1)), ("c", entry(3))]
                    .map(|(name, entry)| (name.to_owned(), entry))
                    .into(),
                ..IndexPlain::default()
            },
            parents: Parents {
                version: 8,
                prev: Some(Hash([7; 32])),
                merges: vec![Hash([5; 32]), Hash([6; 32])],
            },
            lookup,
            renew: [(Kind::Secret, "b".to_owned())].into(),
        }
    }

    #[test]
    fn a_draft_on_several_parents_names_them_and_parts_shared_identifiers() {
        let fixture = Fixture::new(1);
        let basis = sharing(&fixture);
        let values = BTreeMap::from([((Kind::Secret, "b".to_owned()), secret("shared"))]);
        let draft = draft_on(
            &fixture.log,
            &ring(&fixture),
            basis.clone(),
            &Changes::default(),
            &values,
            TIME,
        )
        .unwrap();
        assert_eq!(draft.payload.version, 8);
        assert_eq!(draft.payload.prev, basis.parents.prev);
        assert_eq!(draft.payload.merges, basis.parents.merges);
        assert_eq!(draft.plain.secrets["a"], basis.plain.secrets["a"]);
        assert_eq!(draft.plain.secrets["c"], basis.plain.secrets["c"]);
        let renewed = &draft.plain.secrets["b"];
        assert_ne!(renewed.id, Id([1; 16]));
        assert_eq!(renewed.version, 1);
        assert_eq!(draft.payload.changed, [renewed.id]);
        assert!(draft.payload.deleted.is_empty());
    }

    #[test]
    fn changes_to_a_renewed_entry_leave_the_other_name_alone() {
        let fixture = Fixture::new(1);
        let ring = ring(&fixture);
        let values = BTreeMap::from([((Kind::Secret, "b".to_owned()), secret("shared"))]);
        let on = |changes: &Changes| {
            draft_on(
                &fixture.log,
                &ring,
                sharing(&fixture),
                changes,
                &values,
                TIME,
            )
            .unwrap()
        };
        let removing = on(&Changes {
            secrets: [("b".to_owned(), None)].into(),
            ..Changes::default()
        });
        assert!(removing.payload.deleted.is_empty());
        assert!(removing.objects.is_empty());
        assert!(removing.plain.secrets.contains_key("a"));

        // The object belongs to the renewed name once the other one goes.
        let removing = on(&Changes {
            secrets: [("a".to_owned(), None)].into(),
            ..Changes::default()
        });
        assert_eq!(removing.payload.deleted, [Id([1; 16])]);

        let renaming = on(&Changes {
            renames: vec![(Kind::Secret, "b".into(), "d".into())],
            ..Changes::default()
        });
        assert_eq!(renaming.plain.secrets["d"].version, 1);
        assert_eq!(renaming.objects.len(), 1);

        let writing = on(&Changes {
            secrets: [("b".to_owned(), Some("new".to_owned()))].into(),
            ..Changes::default()
        });
        assert_eq!(writing.plain.secrets["b"].version, 1);
        assert_eq!(writing.objects.len(), 1);
    }

    #[test]
    fn names_only_rings_cannot_draft() {
        let fixture = Fixture::new(1);
        let ring = KeyRing::open(
            &fixture.log,
            fixture.store,
            fixture.device.id,
            &fixture.keys(false),
            &fixture.identities(),
        )
        .unwrap();
        let empty = Snapshot::empty(fixture.store, 0);
        assert!(
            draft(
                &fixture.log,
                &ring,
                &empty,
                LookupPlain::default(),
                &Changes::default(),
                &BTreeMap::new(),
                TIME
            )
            .is_err()
        );
    }

    #[test]
    fn wrappings_follow_the_device_kind_and_entitlement() {
        let fixture = Fixture::new(1);
        let state = fixture.log.state();
        let keys = &fixture.epochs[0];
        let full = wrapping_for(state, fixture.store, 0, keys, fixture.device.id, true).unwrap();
        assert!(full.full);
        let opened = pasejo_protocol::wrapping::unwrap_age(
            fixture.store,
            0,
            &full.ciphertext.0,
            &fixture.identities(),
        )
        .unwrap();
        assert_eq!(&opened, keys);
        let names = wrapping_for(state, fixture.store, 0, keys, fixture.device.id, false).unwrap();
        assert!(!names.full);
        let opened = pasejo_protocol::wrapping::unwrap_age(
            fixture.store,
            0,
            &names.ciphertext.0,
            &fixture.identities(),
        )
        .unwrap();
        assert!(opened.data().is_err());
        assert!(wrapping_for(state, fixture.store, 0, keys, Id::random(), true).is_err());
    }

    #[test]
    fn keyholders_receive_full_wrappings_to_their_recipient() {
        let mut fixture = Fixture::new(1);
        let holder = age::pq::Identity::generate();
        let recipient = holder.to_public().to_string();
        fixture.append(Body::KeyholderAdd {
            store: fixture.store,
            recipient: recipient.clone(),
            label: "safe".into(),
        });
        let state = fixture.log.state();
        let keys = &fixture.epochs[0];
        let id = pasejo_protocol::device::keyholder_id(fixture.store, &recipient);
        let wrapping = wrapping_for(state, fixture.store, 0, keys, id, false).unwrap();
        assert!(wrapping.full);
        let identities: Vec<Box<dyn age::Identity>> = vec![Box::new(holder)];
        let opened = pasejo_protocol::wrapping::unwrap_age(
            fixture.store,
            0,
            &wrapping.ciphertext.0,
            &identities,
        )
        .unwrap();
        assert_eq!(&opened, keys);
    }

    #[test]
    fn lookup_text_keeps_lookup_and_policy_fields_only() {
        let settings = StoreSettings::default();
        let secret = "hunter2\nurl: https://example.com\nnote: private\nUser: alice\npasejo-fill: never\nPasejo-Registry: ghcr.io\n";
        assert_eq!(
            lookup_text(secret, &settings),
            "url: https://example.com\nUser: alice\npasejo-fill: never\nPasejo-Registry: ghcr.io"
        );
        assert_eq!(lookup_text("only a password", &settings), "");
        assert_eq!(
            lookup_text(
                "\n  \nurl: is the password\nurl: https://example.com",
                &settings
            ),
            "url: https://example.com"
        );
    }

    /// The recovery export of a store whose index lists `object` as the
    /// secret `db`, with the fixture's identity as the recovery identity.
    fn recovery_of(object: &ObjectPlain) -> Result<Recovered> {
        let mut fixture = Fixture::new(1);
        let recipient = fixture.device.recipient.clone();
        fixture.append(Body::RecoverySet {
            recipient: Some(recipient.clone()),
        });
        let (store, keys, id) = (fixture.store, &fixture.epochs[0], Id::random());
        let ciphertext = seal_object(store, 0, id, 1, keys.data().unwrap(), object).unwrap();
        let mut plain = IndexPlain {
            label: "prod".into(),
            ..IndexPlain::default()
        };
        plain.secrets.insert(
            "db".into(),
            IndexEntry {
                id,
                version: 1,
                hash: Hash::of(&ciphertext),
            },
        );
        let payload = IndexPayload {
            store,
            version: 1,
            prev: None,
            merges: Vec::new(),
            epoch: 0,
            log_head: fixture.log.head(),
            time: TIME,
            index: Bytes(seal_index(store, 0, 1, &keys.names, &plain).unwrap()),
            lookup_hash: None,
            changed: vec![id],
            deleted: vec![],
        };
        let mut wrapped = fixture.keys(true);
        wrapped.wrappings[0].device = recovery_id(&recipient);
        let export = pasejo_protocol::api::RecoveryStore {
            id: store,
            keys: wrapped,
            index: Some(sign_index(&payload, fixture.device.id, &*fixture.device.signer).unwrap()),
            objects: vec![SealedObject {
                id,
                version: 1,
                epoch: 0,
                ciphertext: Bytes(ciphertext),
            }],
        };
        recover(&fixture.log, &export, &fixture.identities())
    }

    #[test]
    fn a_recovered_object_must_be_of_the_kind_the_index_lists() {
        let secret = ObjectPlain::Secret {
            secret: "pw".into(),
        };
        let recovered = recovery_of(&secret);
        let recovered = recovered.unwrap();
        assert_eq!(recovered.label, "prod");
        assert_eq!(recovered.values[&(Kind::Secret, "db".into())], secret);

        let refused = recovery_of(&ObjectPlain::Otp {
            otp: OtpParams {
                secret: "JBSWY3DPEHPK3PXP".into(),
                otp_type: "totp".into(),
                algorithm: "sha1".into(),
                digits: 6,
                period: 30,
                counter: 0,
                skew: 1,
            },
        });
        let error = refused.unwrap_err();
        assert!(matches!(error, Error::Verification(_)), "{error}");
        assert!(error.to_string().contains("db"), "{error}");
    }

    #[test]
    fn empty_changes_are_empty() {
        assert!(Changes::default().is_empty());
        let mut changes = Changes::default();
        changes.secrets.insert("a".into(), None);
        assert!(!changes.is_empty());
    }

    fn listing(entries: &[(&str, u64)]) -> Snapshot {
        let mut snapshot = Snapshot::empty(Id([0; 16]), 0);
        for (name, version) in entries {
            snapshot.plain.secrets.insert(
                (*name).to_owned(),
                IndexEntry {
                    id: Id([1; 16]),
                    version: *version,
                    hash: Hash([0; 32]),
                },
            );
        }
        snapshot
    }

    #[test]
    fn concurrent_changes_to_touched_entries_conflict() {
        let old = listing(&[("a", 1), ("b", 1)]);
        let mut changes = Changes::default();
        write(&mut changes, "a", "x");
        let fresh = listing(&[("a", 1), ("b", 2), ("c", 1)]);
        assert_eq!(concurrent_change(&old, &fresh, &changes), None);
        assert_eq!(
            concurrent_change(&old, &listing(&[("a", 2), ("b", 1)]), &changes),
            Some((Kind::Secret, "a".into()))
        );
        let mut adding = Changes::default();
        write(&mut adding, "c", "x");
        let fresh = listing(&[("a", 1), ("b", 1), ("c", 1)]);
        assert!(concurrent_change(&old, &fresh, &adding).is_some());
        let renaming = Changes {
            renames: vec![(Kind::Secret, "b".into(), "d".into())],
            ..Changes::default()
        };
        assert!(concurrent_change(&old, &listing(&[("a", 1)]), &renaming).is_some());
    }
}
