// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! The D-Bus objects of the Secret Service and the tasks around them: the
//! idle lock, locking on screen lock and sleep, and forgetting the sessions
//! and prompts of clients that left the bus.
//!
//! Object methods run as tasks on zbus's executor; every call into a
//! [`Collection`] may block on a decrypt or an encrypt, so it runs on
//! `blocking`'s thread pool.

// The object methods are async throughout, property setters take
// `&mut self` as the `#[interface]` macro expects, and arguments the
// protocol defines but we ignore keep their names.
#![allow(
    clippy::unused_async,
    clippy::unused_async_trait_impl,
    clippy::used_underscore_binding,
    clippy::needless_pass_by_ref_mut
)]

use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::{Duration, Instant, SystemTime};

use futures_lite::StreamExt;
use rand_core::{OsRng, RngCore};
use zbus::fdo::{DBusProxy, RequestNameFlags, RequestNameReply};
use zbus::message::{Header, Message, Type as MessageType};
use zbus::names::{BusName, ErrorName, UniqueName};
use zbus::object_server::SignalEmitter;
use zbus::zvariant::{ObjectPath, OwnedObjectPath, OwnedValue, Value};
use zbus::{Connection, MatchRule, MessageStream, interface};

use crate::backend::{
    Access, AccessKind, Caller, Collection, DEFAULT_CONTENT_TYPE, Error as CollectionError, Events,
    ItemInfo, ItemUpdate, LockReason, NewItem, Prompter, SecretValue,
};
use crate::items::{self, ROOT, SCHEMA_ATTRIBUTE};
use crate::memory::MemoryCollection;
use crate::schedule;
use crate::session::{self, SessionError, SessionKey};

/// The well-known name of the Secret Service.
pub const BUS_NAME: &str = "org.freedesktop.secrets";

const LABEL_PROPERTY: &str = "org.freedesktop.Secret.Item.Label";
const ATTRIBUTES_PROPERTY: &str = "org.freedesktop.Secret.Item.Attributes";
const SESSION_ELEMENT: &str = "session";

/// How often the idle lock looks at the collections.
const IDLE_TICK: Duration = Duration::from_millis(250);

/// The `Secret` struct of the specification: session, parameters, value
/// and content type.
type SecretStruct = (OwnedObjectPath, Vec<u8>, Vec<u8>, String);

/// What the service exports and who it reports to.
pub struct ServeOptions {
    /// The exported stores, in the order of the `Collections` property.
    pub collections: Vec<Arc<dyn Collection>>,
    /// The index of the collection the `default` alias names.
    pub default: usize,
    pub prompter: Arc<dyn Prompter>,
    pub events: Arc<dyn Events>,
    /// Take the name over from its current owner instead of refusing.
    pub replace: bool,
    /// Ends the service when its handle is used.
    pub stop: StopSignal,
}

/// Why the service could not run, or stopped on its own.
#[derive(Debug)]
pub enum ServeError {
    /// The session bus could not be reached or refused a request.
    Bus(zbus::Error),
    /// Another process owns the name.
    NameTaken {
        pid: Option<u32>,
        executable: Option<String>,
    },
    /// Another process took the name over while the service ran.
    NameLost,
}

impl From<zbus::Error> for ServeError {
    fn from(error: zbus::Error) -> Self {
        Self::Bus(error)
    }
}

/// Stops a running service.
#[derive(Clone)]
pub struct StopHandle(async_channel::Sender<()>);

/// The receiving end of a [`StopHandle`].
pub struct StopSignal(async_channel::Receiver<()>);

/// A connected pair: [`StopHandle::stop`] ends the service that received
/// the [`StopSignal`].
#[must_use]
pub fn stop_handle() -> (StopHandle, StopSignal) {
    let (sender, receiver) = async_channel::bounded(1);
    (StopHandle(sender), StopSignal(receiver))
}

impl StopHandle {
    pub fn stop(&self) {
        let _ = self.0.try_send(());
    }
}

/// Owns `org.freedesktop.secrets` on the session bus and serves until
/// stopped. Every collection is locked, and pending work finished, before it
/// returns.
///
/// # Errors
///
/// See [`ServeError`].
pub fn serve(options: ServeOptions) -> Result<(), ServeError> {
    async_io::block_on(run(options))
}

async fn run(options: ServeOptions) -> Result<(), ServeError> {
    let ServeOptions {
        collections,
        default,
        prompter,
        events,
        replace,
        stop,
    } = options;
    let state = Arc::new(State::new(collections, default, prompter, events));
    let connection = zbus::connection::Builder::session()?.build().await?;
    let _ = state.connection.set(connection.clone());
    export_objects(&state, &connection).await?;

    let dbus = DBusProxy::new(&connection).await?;
    let mut name_lost = dbus.receive_name_lost().await?;
    // Allowing replacement lets a later `--replace` take the name over, the
    // way this service takes it from an owner that allows it.
    let mut flags = RequestNameFlags::DoNotQueue | RequestNameFlags::AllowReplacement;
    if replace {
        flags |= RequestNameFlags::ReplaceExisting;
    }
    match connection.request_name_with_flags(BUS_NAME, flags).await {
        Ok(RequestNameReply::PrimaryOwner | RequestNameReply::AlreadyOwner) => {}
        Ok(_) | Err(zbus::Error::NameTaken) => {
            let (pid, executable) = name_owner(&dbus).await;
            return Err(ServeError::NameTaken { pid, executable });
        }
        Err(error) => return Err(error.into()),
    }
    state.events.serving();

    let executor = connection.executor();
    executor
        .spawn(idle_lock(Arc::clone(&state)), "idle-lock")
        .detach();
    executor
        .spawn(
            forget_departed_clients(Arc::clone(&state)),
            "departed-clients",
        )
        .detach();
    executor
        .spawn(lock_on_logind(Arc::clone(&state)), "logind")
        .detach();
    for index in 0..state.entries.len() {
        if state.entries[index].collection.settings().unlock_at_start
            && !state.entries[index].collection.is_unlocked()
        {
            let state = Arc::clone(&state);
            executor
                .spawn(
                    async move {
                        let _ = unlock_entry(&state, index).await;
                    },
                    "unlock-at-start",
                )
                .detach();
        }
    }

    let outcome = futures_lite::future::or(
        async {
            let _ = stop.0.recv().await;
            Ok(())
        },
        async {
            while let Some(signal) = name_lost.next().await {
                if signal.args().is_ok_and(|args| args.name() == BUS_NAME) {
                    return Err(ServeError::NameLost);
                }
            }
            Err(ServeError::NameLost)
        },
    )
    .await;

    for index in 0..state.entries.len() {
        lock_entry(&state, index, LockReason::Shutdown).await;
    }
    for entry in &state.entries {
        let collection = Arc::clone(&entry.collection);
        blocking::unblock(move || collection.shutdown()).await;
    }
    let _ = connection.release_name(BUS_NAME).await;
    outcome
}

async fn name_owner(dbus: &DBusProxy<'_>) -> (Option<u32>, Option<String>) {
    let Ok(name) = BusName::try_from(BUS_NAME) else {
        return (None, None);
    };
    let Ok(owner) = dbus.get_name_owner(name).await else {
        return (None, None);
    };
    let pid = dbus
        .get_connection_unix_process_id(BusName::Unique(owner.into_inner()))
        .await
        .ok();
    (pid, pid.and_then(executable_of))
}

fn executable_of(pid: u32) -> Option<String> {
    std::fs::read_link(format!("/proc/{pid}/exe"))
        .ok()
        .map(|path| path.display().to_string())
}

/// One exported collection.
struct Entry {
    collection: Arc<dyn Collection>,
    path: OwnedObjectPath,
    last_use: Mutex<Instant>,
    /// Held while the collection unlocks or locks, so concurrent unlocks
    /// share one decrypt.
    transition: async_lock::Mutex<()>,
    /// The exported items: object path to secret name.
    items: Mutex<BTreeMap<String, String>>,
}

struct SessionEntry {
    owner: String,
    key: SessionKey,
}

struct PromptEntry {
    owner: String,
    targets: Vec<usize>,
    started: bool,
}

struct State {
    entries: Vec<Entry>,
    default: usize,
    session: usize,
    prompter: Arc<dyn Prompter>,
    events: Arc<dyn Events>,
    sessions: Mutex<HashMap<String, SessionEntry>>,
    prompts: Mutex<HashMap<String, PromptEntry>>,
    callers: Mutex<HashMap<String, Caller>>,
    next_id: AtomicU64,
    connection: OnceLock<Connection>,
}

fn guard<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

fn path(value: String) -> OwnedObjectPath {
    OwnedObjectPath::try_from(value).unwrap_or_else(|_| no_object())
}

fn no_object() -> OwnedObjectPath {
    OwnedObjectPath::try_from("/").unwrap_or_default()
}

fn now_seconds() -> u64 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

impl State {
    fn new(
        collections: Vec<Arc<dyn Collection>>,
        default: usize,
        prompter: Arc<dyn Prompter>,
        events: Arc<dyn Events>,
    ) -> Self {
        let mut taken = vec![String::from(SESSION_ELEMENT)];
        let mut entries = vec![];
        for collection in collections {
            let element = items::collection_element(collection.id(), &taken);
            taken.push(element.clone());
            entries.push(Entry::new(collection, &element));
        }
        let session = entries.len();
        entries.push(Entry::new(
            Arc::new(MemoryCollection::new(SESSION_ELEMENT, "Session")),
            SESSION_ELEMENT,
        ));
        Self {
            entries,
            default,
            session,
            prompter,
            events,
            sessions: Mutex::new(HashMap::new()),
            prompts: Mutex::new(HashMap::new()),
            callers: Mutex::new(HashMap::new()),
            next_id: AtomicU64::new(1),
            connection: OnceLock::new(),
        }
    }

    fn connection(&self) -> Option<&Connection> {
        self.connection.get()
    }

    fn next_id(&self) -> u64 {
        self.next_id.fetch_add(1, Ordering::Relaxed)
    }

    /// The collection a collection or alias path names.
    fn collection_at(&self, object: &str) -> Option<usize> {
        match object.strip_prefix(ROOT) {
            Some("/aliases/default") => Some(self.default),
            Some("/aliases/session") => Some(self.session),
            _ => self
                .entries
                .iter()
                .position(|entry| entry.path.as_str() == object),
        }
    }

    /// The exported item at `object`: its collection and secret name.
    fn item_at(&self, object: &str) -> Option<(usize, String)> {
        self.entries.iter().enumerate().find_map(|(index, entry)| {
            guard(&entry.items)
                .get(object)
                .map(|name| (index, name.clone()))
        })
    }

    fn touch(&self, index: usize) {
        *guard(&self.entries[index].last_use) = Instant::now();
    }

    fn session_key<T>(
        &self,
        session: &str,
        sender: &str,
        use_key: impl FnOnce(&SessionKey) -> T,
    ) -> Result<T, ServiceError> {
        let sessions = guard(&self.sessions);
        match sessions.get(session) {
            Some(entry) if entry.owner == sender => Ok(use_key(&entry.key)),
            _ => Err(ServiceError::NoSession),
        }
    }

    async fn caller(&self, sender: &str) -> Caller {
        if let Some(caller) = guard(&self.callers).get(sender) {
            return caller.clone();
        }
        let mut caller = Caller {
            bus_name: sender.to_owned(),
            ..Caller::default()
        };
        if let (Some(connection), Ok(name)) = (self.connection(), UniqueName::try_from(sender))
            && let Ok(dbus) = DBusProxy::new(connection).await
            && let Ok(pid) = dbus
                .get_connection_unix_process_id(BusName::Unique(name))
                .await
        {
            caller.pid = Some(pid);
            caller.executable = executable_of(pid);
        }
        guard(&self.callers).insert(sender.to_owned(), caller.clone());
        caller
    }
}

impl Entry {
    fn new(collection: Arc<dyn Collection>, element: &str) -> Self {
        Self {
            collection,
            path: path(format!("{ROOT}/collection/{element}")),
            last_use: Mutex::new(Instant::now()),
            transition: async_lock::Mutex::new(()),
            items: Mutex::new(BTreeMap::new()),
        }
    }

    fn item_path(&self, name: &str) -> String {
        format!(
            "{}/{}",
            self.path.as_str(),
            items::item_element(self.collection.id(), name)
        )
    }
}

/// The errors clients see.
#[derive(Debug)]
enum ServiceError {
    NotSupported,
    IsLocked,
    NoSession,
    NoSuchObject,
    InvalidArgs(String),
    Failed(String),
}

impl ServiceError {
    const fn name_str(&self) -> &'static str {
        match self {
            Self::NotSupported => "org.freedesktop.DBus.Error.NotSupported",
            Self::IsLocked => "org.freedesktop.Secret.Error.IsLocked",
            Self::NoSession => "org.freedesktop.Secret.Error.NoSession",
            Self::NoSuchObject => "org.freedesktop.Secret.Error.NoSuchObject",
            Self::InvalidArgs(_) => "org.freedesktop.DBus.Error.InvalidArgs",
            Self::Failed(_) => "org.freedesktop.DBus.Error.Failed",
        }
    }
}

impl zbus::DBusError for ServiceError {
    fn create_reply(&self, call: &Header<'_>) -> zbus::Result<Message> {
        Message::error(call, self.name())?.build(&(self.description().unwrap_or_default(),))
    }

    fn name(&self) -> ErrorName<'_> {
        ErrorName::from_static_str_unchecked(self.name_str())
    }

    fn description(&self) -> Option<&str> {
        match self {
            Self::InvalidArgs(message) | Self::Failed(message) => Some(message),
            _ => None,
        }
    }
}

impl From<CollectionError> for ServiceError {
    fn from(error: CollectionError) -> Self {
        match error {
            CollectionError::Locked => Self::IsLocked,
            CollectionError::NoSuchItem => Self::NoSuchObject,
            CollectionError::Exists => Self::Failed(String::from("exists")),
            CollectionError::Failed(message) => Self::Failed(message),
        }
    }
}

impl From<SessionError> for ServiceError {
    fn from(error: SessionError) -> Self {
        match error {
            SessionError::UnsupportedAlgorithm => Self::NotSupported,
            SessionError::InvalidPublicKey => Self::InvalidArgs(String::from("invalid public key")),
            SessionError::InvalidSecret => Self::InvalidArgs(String::from("invalid secret")),
        }
    }
}

fn property_error(error: ServiceError) -> zbus::fdo::Error {
    match error {
        ServiceError::NotSupported => zbus::fdo::Error::NotSupported(String::new()),
        ServiceError::InvalidArgs(message) => zbus::fdo::Error::InvalidArgs(message),
        ServiceError::NoSuchObject => zbus::fdo::Error::UnknownObject(String::new()),
        other => zbus::fdo::Error::Failed(other.name_str().to_owned()),
    }
}

fn sender_of(header: &Header<'_>) -> String {
    header.sender().map_or_default(ToString::to_string)
}

async fn on_blocking<T: Send + 'static>(
    collection: &Arc<dyn Collection>,
    call: impl FnOnce(&dyn Collection) -> T + Send + 'static,
) -> T {
    let collection = Arc::clone(collection);
    blocking::unblock(move || call(collection.as_ref())).await
}

/// Exports the service, every collection with its alias, and the session
/// collection.
async fn export_objects(state: &Arc<State>, connection: &Connection) -> zbus::Result<()> {
    let server = connection.object_server();
    server
        .at(
            ROOT,
            ServiceObject {
                state: Arc::clone(state),
            },
        )
        .await?;
    for index in 0..state.entries.len() {
        server
            .at(
                state.entries[index].path.as_str(),
                CollectionObject {
                    state: Arc::clone(state),
                    index,
                },
            )
            .await?;
    }
    for (alias, index) in [("default", state.default), ("session", state.session)] {
        server
            .at(
                format!("{ROOT}/aliases/{alias}"),
                CollectionObject {
                    state: Arc::clone(state),
                    index,
                },
            )
            .await?;
    }
    Ok(())
}

/// Exports the items of collection `index` while it is unlocked and removes
/// the objects of items that are gone, or of every item once it is locked.
async fn sync_items(state: &Arc<State>, index: usize) -> Result<Vec<ItemInfo>, ServiceError> {
    let entry = &state.entries[index];
    let listed = if entry.collection.is_unlocked() {
        on_blocking(&entry.collection, |collection| collection.items()).await
    } else {
        Err(CollectionError::Locked)
    };
    let current: BTreeMap<String, String> = listed.as_ref().map_or_else(
        |_| BTreeMap::new(),
        |infos| {
            infos
                .iter()
                .map(|info| (entry.item_path(&info.name), info.name.clone()))
                .collect()
        },
    );
    let (added, removed) = {
        let mut exported = guard(&entry.items);
        let added: Vec<(String, String)> = current
            .iter()
            .filter(|(path, name)| exported.get(*path) != Some(name))
            .map(|(path, name)| (path.clone(), name.clone()))
            .collect();
        let removed: Vec<String> = exported
            .keys()
            .filter(|path| !current.contains_key(*path))
            .cloned()
            .collect();
        exported.clone_from(&current);
        drop(exported);
        (added, removed)
    };
    if let Some(connection) = state.connection() {
        let server = connection.object_server();
        for path in removed {
            let _ = server.remove::<ItemObject, _>(path.as_str()).await;
        }
        for (path, name) in added {
            let _ = server.remove::<ItemObject, _>(path.as_str()).await;
            let _ = server
                .at(
                    path.as_str(),
                    ItemObject {
                        state: Arc::clone(state),
                        index,
                        name,
                    },
                )
                .await;
        }
    }
    listed.map_err(ServiceError::from)
}

async fn emit_collection_changed(state: &State, index: usize) {
    if let Some(connection) = state.connection()
        && let Ok(emitter) = SignalEmitter::new(connection, ROOT)
    {
        let _ =
            ServiceObject::collection_changed(&emitter, state.entries[index].path.as_ref()).await;
    }
}

/// Unlocks collection `index`, sharing one decrypt among concurrent callers.
async fn unlock_entry(state: &Arc<State>, index: usize) -> Result<(), CollectionError> {
    let entry = &state.entries[index];
    let transition = entry.transition.lock().await;
    if entry.collection.is_unlocked() {
        return Ok(());
    }
    let prompter = Arc::clone(&state.prompter);
    let result = on_blocking(&entry.collection, move |collection| {
        collection.unlock(prompter)
    })
    .await;
    drop(transition);
    let label = entry.collection.label();
    match &result {
        Ok(()) => {
            state.touch(index);
            state.events.unlocked(&label);
            let _ = sync_items(state, index).await;
            emit_collection_changed(state, index).await;
        }
        Err(error) => state.events.unlock_failed(&label, error),
    }
    result
}

async fn lock_entry(state: &Arc<State>, index: usize, reason: LockReason) {
    let entry = &state.entries[index];
    let transition = entry.transition.lock().await;
    if !entry.collection.is_unlocked() || index == state.session {
        return;
    }
    on_blocking(&entry.collection, |collection| collection.lock()).await;
    drop(transition);
    state.events.locked(&entry.collection.label(), reason);
    let _ = sync_items(state, index).await;
    emit_collection_changed(state, index).await;
}

async fn idle_lock(state: Arc<State>) {
    loop {
        async_io::Timer::after(IDLE_TICK).await;
        let now = Instant::now();
        for index in 0..state.entries.len() {
            let entry = &state.entries[index];
            if !entry.collection.is_unlocked() {
                continue;
            }
            let last_use = *guard(&entry.last_use);
            if schedule::idle_expired(last_use, now, entry.collection.settings().lock_after) {
                lock_entry(&state, index, LockReason::Idle).await;
            }
        }
    }
}

/// Drops the sessions and prompts of clients that disconnected, since both
/// are bound to the client's connection.
async fn forget_departed_clients(state: Arc<State>) {
    let Some(connection) = state.connection().cloned() else {
        return;
    };
    let Ok(dbus) = DBusProxy::new(&connection).await else {
        return;
    };
    let Ok(mut changes) = dbus.receive_name_owner_changed().await else {
        return;
    };
    while let Some(change) = changes.next().await {
        let Ok(args) = change.args() else { continue };
        if args.new_owner().is_some() || !args.name().starts_with(':') {
            continue;
        }
        let name = args.name().to_string();
        let sessions: Vec<String> = {
            let mut sessions = guard(&state.sessions);
            let gone: Vec<String> = sessions
                .iter()
                .filter(|(_, entry)| entry.owner == name)
                .map(|(path, _)| path.clone())
                .collect();
            for path in &gone {
                sessions.remove(path);
            }
            gone
        };
        let prompts: Vec<String> = {
            let mut prompts = guard(&state.prompts);
            let gone: Vec<String> = prompts
                .iter()
                .filter(|(_, entry)| entry.owner == name)
                .map(|(path, _)| path.clone())
                .collect();
            for path in &gone {
                prompts.remove(path);
            }
            gone
        };
        guard(&state.callers).remove(&name);
        let server = connection.object_server();
        for path in sessions {
            let _ = server.remove::<SessionObject, _>(path.as_str()).await;
        }
        for path in prompts {
            let _ = server.remove::<PromptObject, _>(path.as_str()).await;
        }
    }
}

/// Locks the collections that ask for it when logind reports that a session
/// of this user locks its screen, or that the system prepares for sleep.
/// Without a system bus or logind, nothing locks for these reasons.
async fn lock_on_logind(state: Arc<State>) {
    let Ok(system) = Connection::system().await else {
        log::debug!("no system bus; screen lock and sleep do not lock collections");
        return;
    };
    let (Some(locks), Some(sleeps)) = (
        signal_stream(&system, "org.freedesktop.login1.Session", "Lock").await,
        signal_stream(&system, "org.freedesktop.login1.Manager", "PrepareForSleep").await,
    ) else {
        return;
    };
    let mut signals = futures_lite::stream::or(locks, sleeps);
    while let Some(Ok(message)) = signals.next().await {
        let header = message.header();
        let reason = match header.member().map(zbus::names::MemberName::as_str) {
            Some("PrepareForSleep") => {
                if !message.body().deserialize::<bool>().unwrap_or(false) {
                    continue;
                }
                LockReason::Sleep
            }
            Some("Lock") => {
                if !session_of_this_user(&system, &header).await {
                    continue;
                }
                LockReason::ScreenLock
            }
            _ => continue,
        };
        for index in 0..state.entries.len() {
            if state.entries[index]
                .collection
                .settings()
                .lock_on_screen_lock
            {
                lock_entry(&state, index, reason).await;
            }
        }
    }
}

/// Whether the logind session that sent `header` belongs to the user this
/// process runs as.
async fn session_of_this_user(system: &Connection, header: &Header<'_>) -> bool {
    use std::os::unix::fs::MetadataExt;
    let (Some(sender), Some(object)) = (header.sender(), header.path()) else {
        return false;
    };
    let Ok(uid) = std::fs::metadata("/proc/self").map(|metadata| metadata.uid()) else {
        return false;
    };
    let Ok(properties) = zbus::fdo::PropertiesProxy::builder(system)
        .destination(sender.to_owned())
        .and_then(|builder| builder.path(object.to_owned()))
    else {
        return false;
    };
    let Ok(properties) = properties.build().await else {
        return false;
    };
    let Ok(interface) = zbus::names::InterfaceName::try_from("org.freedesktop.login1.Session")
    else {
        return false;
    };
    properties
        .get(interface, "User")
        .await
        .ok()
        .and_then(|value| <(u32, OwnedObjectPath)>::try_from(value).ok())
        .is_some_and(|(user, _)| user == uid)
}

async fn signal_stream(
    system: &Connection,
    interface: &str,
    member: &str,
) -> Option<MessageStream> {
    let rule = MatchRule::builder()
        .msg_type(MessageType::Signal)
        .interface(interface)
        .and_then(|builder| builder.member(member))
        .ok()?
        .build();
    match MessageStream::for_match_rule(rule, system, None).await {
        Ok(stream) => Some(stream),
        Err(error) => {
            log::debug!("cannot watch logind {member}: {error}");
            None
        }
    }
}

/// Searches collection `index`, unlocking it first when it is locked and
/// its settings allow it. A failed unlock matches nothing.
async fn search_entry(
    state: &Arc<State>,
    index: usize,
    query: &BTreeMap<String, String>,
) -> Vec<OwnedObjectPath> {
    let entry = &state.entries[index];
    if !entry.collection.is_unlocked() {
        if !entry.collection.settings().unlock_on_search {
            return vec![];
        }
        if unlock_entry(state, index).await.is_err() {
            return vec![];
        }
    }
    state.touch(index);
    sync_items(state, index).await.map_or_else(
        |_| vec![],
        |infos| {
            infos
                .iter()
                .filter(|info| items::matches(&info.attributes, query))
                .map(|info| path(entry.item_path(&info.name)))
                .collect()
        },
    )
}

/// Reads an item's value for `caller`, recording the read first.
async fn read_secret(
    state: &Arc<State>,
    index: usize,
    name: &str,
    session: &str,
    sender: &str,
) -> Result<SecretStruct, ServiceError> {
    state.session_key(session, sender, |_| ())?;
    let entry = &state.entries[index];
    if !entry.collection.is_unlocked() {
        return Err(ServiceError::IsLocked);
    }
    state.touch(index);
    let owned = name.to_owned();
    let (info, value) = on_blocking(&entry.collection, move |collection| {
        let info = collection
            .items()?
            .into_iter()
            .find(|info| info.name == owned)
            .ok_or(CollectionError::NoSuchItem)?;
        let value = collection.read(&owned)?;
        Ok::<_, CollectionError>((info, value))
    })
    .await?;
    let caller = state.caller(sender).await;
    record(
        state,
        index,
        AccessKind::Read,
        &info.name,
        &info.label,
        &caller,
    )
    .await?;
    let (parameters, encrypted) =
        state.session_key(session, sender, |key| key.encrypt(&value.value))?;
    Ok((
        path(session.to_owned()),
        parameters,
        encrypted,
        value.content_type,
    ))
}

async fn record(
    state: &Arc<State>,
    index: usize,
    kind: AccessKind,
    item: &str,
    label: &str,
    caller: &Caller,
) -> Result<(), ServiceError> {
    let events = Arc::clone(&state.events);
    let collection = state.entries[index].collection.label();
    let (item, label, caller) = (item.to_owned(), label.to_owned(), caller.clone());
    blocking::unblock(move || {
        events.record(&Access {
            kind,
            collection: &collection,
            item: &item,
            label: &label,
            caller: &caller,
        })
    })
    .await
    .map_err(ServiceError::from)
}

/// Decrypts a value a client sent through its session.
fn received_secret(
    state: &State,
    secret: &SecretStruct,
    sender: &str,
) -> Result<SecretValue, ServiceError> {
    let (session, parameters, value, content_type) = secret;
    let plaintext = state.session_key(session.as_str(), sender, |key| {
        key.decrypt(parameters, value)
    })??;
    Ok(SecretValue {
        value: plaintext,
        content_type: if content_type.is_empty() {
            String::from(DEFAULT_CONTENT_TYPE)
        } else {
            content_type.clone()
        },
    })
}

/// The label and attributes a client passed when creating an item.
type ItemProperties = (Option<String>, Option<BTreeMap<String, String>>);

fn item_properties(
    properties: &HashMap<String, OwnedValue>,
) -> Result<ItemProperties, ServiceError> {
    let label = properties
        .get(LABEL_PROPERTY)
        .map(|value| {
            String::try_from(
                value
                    .try_clone()
                    .map_err(|e| ServiceError::InvalidArgs(e.to_string()))?,
            )
            .map_err(|e| ServiceError::InvalidArgs(e.to_string()))
        })
        .transpose()?;
    let attributes = properties
        .get(ATTRIBUTES_PROPERTY)
        .map(|value| {
            HashMap::<String, String>::try_from(
                value
                    .try_clone()
                    .map_err(|e| ServiceError::InvalidArgs(e.to_string()))?,
            )
            .map(|map| map.into_iter().collect::<BTreeMap<_, _>>())
            .map_err(|e| ServiceError::InvalidArgs(e.to_string()))
        })
        .transpose()?;
    Ok((label, attributes))
}

fn paths_value(paths: Vec<OwnedObjectPath>) -> OwnedValue {
    OwnedValue::try_from(Value::from(paths)).unwrap_or_else(|_| OwnedValue::from(0_u8))
}

struct ServiceObject {
    state: Arc<State>,
}

#[interface(name = "org.freedesktop.Secret.Service")]
impl ServiceObject {
    #[zbus(out_args("output", "result"))]
    async fn open_session(
        &self,
        algorithm: String,
        input: OwnedValue,
        #[zbus(header)] header: Header<'_>,
    ) -> Result<(OwnedValue, OwnedObjectPath), ServiceError> {
        let bytes = if algorithm == session::DH {
            Vec::<u8>::try_from(input).map_err(|e| ServiceError::InvalidArgs(e.to_string()))?
        } else {
            vec![]
        };
        let negotiated = session::negotiate(&algorithm, &bytes)?;
        let output = if algorithm == session::DH {
            OwnedValue::try_from(Value::from(negotiated.output))
                .map_err(|e| ServiceError::Failed(e.to_string()))?
        } else {
            OwnedValue::from(zbus::zvariant::Str::from(""))
        };
        let object = format!("{ROOT}/session/s{}", self.state.next_id());
        guard(&self.state.sessions).insert(
            object.clone(),
            SessionEntry {
                owner: sender_of(&header),
                key: negotiated.key,
            },
        );
        if let Some(connection) = self.state.connection() {
            connection
                .object_server()
                .at(
                    object.as_str(),
                    SessionObject {
                        state: Arc::clone(&self.state),
                    },
                )
                .await
                .map_err(|e| ServiceError::Failed(e.to_string()))?;
        }
        Ok((output, path(object)))
    }

    #[zbus(out_args("collection", "prompt"))]
    async fn create_collection(
        &self,
        _properties: HashMap<String, OwnedValue>,
        alias: String,
    ) -> Result<(OwnedObjectPath, OwnedObjectPath), ServiceError> {
        match alias.as_str() {
            "default" => Ok((
                self.state.entries[self.state.default].path.clone(),
                no_object(),
            )),
            "session" => Ok((
                self.state.entries[self.state.session].path.clone(),
                no_object(),
            )),
            _ => Err(ServiceError::NotSupported),
        }
    }

    #[zbus(out_args("unlocked", "locked"))]
    async fn search_items(
        &self,
        attributes: HashMap<String, String>,
    ) -> (Vec<OwnedObjectPath>, Vec<OwnedObjectPath>) {
        let query: BTreeMap<String, String> = attributes.into_iter().collect();
        let mut unlocked = vec![];
        for index in 0..self.state.entries.len() {
            unlocked.extend(search_entry(&self.state, index, &query).await);
        }
        (unlocked, vec![])
    }

    #[zbus(out_args("unlocked", "prompt"))]
    async fn unlock(
        &self,
        objects: Vec<OwnedObjectPath>,
        #[zbus(header)] header: Header<'_>,
    ) -> Result<(Vec<OwnedObjectPath>, OwnedObjectPath), ServiceError> {
        let mut unlocked = vec![];
        let mut targets = vec![];
        for object in objects {
            let index = self
                .state
                .collection_at(object.as_str())
                .or_else(|| self.state.item_at(object.as_str()).map(|(index, _)| index));
            let Some(index) = index else { continue };
            if self.state.entries[index].collection.is_unlocked() {
                self.state.touch(index);
                unlocked.push(object);
            } else if !targets.contains(&index) {
                targets.push(index);
            }
        }
        if targets.is_empty() {
            return Ok((unlocked, no_object()));
        }
        let object = format!("{ROOT}/prompt/p{}", self.state.next_id());
        guard(&self.state.prompts).insert(
            object.clone(),
            PromptEntry {
                owner: sender_of(&header),
                targets,
                started: false,
            },
        );
        if let Some(connection) = self.state.connection() {
            connection
                .object_server()
                .at(
                    object.as_str(),
                    PromptObject {
                        state: Arc::clone(&self.state),
                    },
                )
                .await
                .map_err(|e| ServiceError::Failed(e.to_string()))?;
        }
        Ok((unlocked, path(object)))
    }

    #[zbus(out_args("locked", "Prompt"))]
    async fn lock(&self, objects: Vec<OwnedObjectPath>) -> (Vec<OwnedObjectPath>, OwnedObjectPath) {
        let mut locked = vec![];
        for object in objects {
            let Some(index) = self.state.collection_at(object.as_str()) else {
                continue;
            };
            lock_entry(&self.state, index, LockReason::Requested).await;
            if !self.state.entries[index].collection.is_unlocked() {
                locked.push(object);
            }
        }
        (locked, no_object())
    }

    #[zbus(out_args("secrets"))]
    async fn get_secrets(
        &self,
        items: Vec<OwnedObjectPath>,
        session: OwnedObjectPath,
        #[zbus(header)] header: Header<'_>,
    ) -> Result<HashMap<OwnedObjectPath, SecretStruct>, ServiceError> {
        let sender = sender_of(&header);
        self.state.session_key(session.as_str(), &sender, |_| ())?;
        let mut secrets = HashMap::new();
        for item in items {
            let Some((index, name)) = self.state.item_at(item.as_str()) else {
                continue;
            };
            match read_secret(&self.state, index, &name, session.as_str(), &sender).await {
                Ok(secret) => {
                    secrets.insert(item, secret);
                }
                Err(ServiceError::IsLocked | ServiceError::NoSuchObject) => {}
                Err(error) => return Err(error),
            }
        }
        Ok(secrets)
    }

    #[zbus(out_args("collection"))]
    async fn read_alias(&self, name: String) -> OwnedObjectPath {
        match name.as_str() {
            "default" => self.state.entries[self.state.default].path.clone(),
            "session" => self.state.entries[self.state.session].path.clone(),
            _ => no_object(),
        }
    }

    async fn set_alias(
        &self,
        _name: String,
        _collection: OwnedObjectPath,
    ) -> Result<(), ServiceError> {
        Err(ServiceError::NotSupported)
    }

    #[zbus(property)]
    async fn collections(&self) -> Vec<OwnedObjectPath> {
        self.state
            .entries
            .iter()
            .map(|entry| entry.path.clone())
            .collect()
    }

    #[zbus(signal)]
    async fn collection_created(
        emitter: &SignalEmitter<'_>,
        collection: ObjectPath<'_>,
    ) -> zbus::Result<()>;

    #[zbus(signal)]
    async fn collection_deleted(
        emitter: &SignalEmitter<'_>,
        collection: ObjectPath<'_>,
    ) -> zbus::Result<()>;

    #[zbus(signal)]
    async fn collection_changed(
        emitter: &SignalEmitter<'_>,
        collection: ObjectPath<'_>,
    ) -> zbus::Result<()>;
}

struct CollectionObject {
    state: Arc<State>,
    index: usize,
}

impl CollectionObject {
    fn entry(&self) -> &Entry {
        &self.state.entries[self.index]
    }

    async fn emit(&self, kind: ItemSignal, item: &str) {
        let Some(connection) = self.state.connection() else {
            return;
        };
        let (Ok(emitter), Ok(item)) = (
            SignalEmitter::new(connection, self.entry().path.as_str()),
            ObjectPath::try_from(item),
        ) else {
            return;
        };
        let _ = match kind {
            ItemSignal::Created => Self::item_created(&emitter, item).await,
            ItemSignal::Deleted => Self::item_deleted(&emitter, item).await,
            ItemSignal::Changed => Self::item_changed(&emitter, item).await,
        };
    }
}

#[derive(Clone, Copy)]
enum ItemSignal {
    Created,
    Deleted,
    Changed,
}

#[interface(name = "org.freedesktop.Secret.Collection")]
impl CollectionObject {
    #[zbus(out_args("prompt"))]
    async fn delete(&self) -> Result<OwnedObjectPath, ServiceError> {
        Err(ServiceError::NotSupported)
    }

    #[zbus(out_args("results"))]
    async fn search_items(&self, attributes: HashMap<String, String>) -> Vec<OwnedObjectPath> {
        let query: BTreeMap<String, String> = attributes.into_iter().collect();
        search_entry(&self.state, self.index, &query).await
    }

    #[zbus(out_args("item", "prompt"))]
    async fn create_item(
        &self,
        properties: HashMap<String, OwnedValue>,
        secret: SecretStruct,
        replace: bool,
        #[zbus(header)] header: Header<'_>,
    ) -> Result<(OwnedObjectPath, OwnedObjectPath), ServiceError> {
        let sender = sender_of(&header);
        let entry = self.entry();
        if !entry.collection.is_unlocked() {
            return Err(ServiceError::IsLocked);
        }
        let (label, attributes) = item_properties(&properties)?;
        let label = label.unwrap_or_default();
        let attributes = attributes.unwrap_or_default();
        let value = received_secret(&self.state, &secret, &sender)?;
        self.state.touch(self.index);
        let infos = sync_items(&self.state, self.index).await?;
        let existing = if replace {
            infos
                .iter()
                .find(|info| info.attributes == attributes)
                .map(|info| info.name.clone())
        } else {
            None
        };
        let caller = self.state.caller(&sender).await;
        let now = now_seconds();
        let (name, kind) = if let Some(name) = existing {
            record(
                &self.state,
                self.index,
                AccessKind::Write,
                &name,
                &label,
                &caller,
            )
            .await?;
            let update = ItemUpdate {
                label: Some(label),
                attributes: Some(attributes),
                value: Some(value),
            };
            let owned = name.clone();
            on_blocking(&entry.collection, move |collection| {
                collection.update(&owned, update, now)
            })
            .await?;
            (name, ItemSignal::Changed)
        } else {
            let mut suffix = [0_u8; 3];
            let name = loop {
                OsRng.fill_bytes(&mut suffix);
                let candidate = items::new_item_name(
                    entry.collection.prefix(),
                    attributes.get(SCHEMA_ATTRIBUTE).map(String::as_str),
                    &label,
                    suffix,
                );
                if !infos.iter().any(|info| info.name == candidate) {
                    break candidate;
                }
            };
            record(
                &self.state,
                self.index,
                AccessKind::Create,
                &name,
                &label,
                &caller,
            )
            .await?;
            let item = NewItem {
                label,
                attributes,
                value,
            };
            let owned = name.clone();
            on_blocking(&entry.collection, move |collection| {
                collection.create(&owned, item, now)
            })
            .await?;
            (name, ItemSignal::Created)
        };
        sync_items(&self.state, self.index).await?;
        let item = entry.item_path(&name);
        self.emit(kind, &item).await;
        Ok((path(item), no_object()))
    }

    #[zbus(property)]
    async fn items(&self) -> Vec<OwnedObjectPath> {
        if !self.entry().collection.is_unlocked() {
            return vec![];
        }
        let _ = sync_items(&self.state, self.index).await;
        guard(&self.entry().items)
            .keys()
            .cloned()
            .map(path)
            .collect()
    }

    #[zbus(property)]
    async fn label(&self) -> String {
        self.entry().collection.label()
    }

    #[zbus(property)]
    async fn set_label(&mut self, _label: String) -> zbus::fdo::Result<()> {
        Err(property_error(ServiceError::NotSupported))
    }

    #[zbus(property)]
    async fn locked(&self) -> bool {
        !self.entry().collection.is_unlocked()
    }

    #[zbus(property)]
    async fn created(&self) -> u64 {
        self.entry().collection.created()
    }

    #[zbus(property)]
    async fn modified(&self) -> u64 {
        self.entry().collection.created()
    }

    #[zbus(signal)]
    async fn item_created(emitter: &SignalEmitter<'_>, item: ObjectPath<'_>) -> zbus::Result<()>;

    #[zbus(signal)]
    async fn item_deleted(emitter: &SignalEmitter<'_>, item: ObjectPath<'_>) -> zbus::Result<()>;

    #[zbus(signal)]
    async fn item_changed(emitter: &SignalEmitter<'_>, item: ObjectPath<'_>) -> zbus::Result<()>;
}

struct ItemObject {
    state: Arc<State>,
    index: usize,
    name: String,
}

impl ItemObject {
    fn entry(&self) -> &Entry {
        &self.state.entries[self.index]
    }

    async fn info(&self) -> Result<ItemInfo, ServiceError> {
        if !self.entry().collection.is_unlocked() {
            return Err(ServiceError::IsLocked);
        }
        let name = self.name.clone();
        on_blocking(&self.entry().collection, move |collection| {
            collection
                .items()?
                .into_iter()
                .find(|info| info.name == name)
                .ok_or(CollectionError::NoSuchItem)
        })
        .await
        .map_err(ServiceError::from)
    }

    async fn change(&self, update: ItemUpdate, sender: &str) -> Result<(), ServiceError> {
        let info = self.info().await?;
        let caller = self.state.caller(sender).await;
        record(
            &self.state,
            self.index,
            AccessKind::Write,
            &self.name,
            &info.label,
            &caller,
        )
        .await?;
        self.state.touch(self.index);
        let name = self.name.clone();
        let now = now_seconds();
        on_blocking(&self.entry().collection, move |collection| {
            collection.update(&name, update, now)
        })
        .await?;
        let item = self.entry().item_path(&self.name);
        CollectionObject {
            state: Arc::clone(&self.state),
            index: self.index,
        }
        .emit(ItemSignal::Changed, &item)
        .await;
        Ok(())
    }
}

#[interface(name = "org.freedesktop.Secret.Item")]
impl ItemObject {
    #[zbus(out_args("Prompt"))]
    async fn delete(
        &self,
        #[zbus(header)] header: Header<'_>,
    ) -> Result<OwnedObjectPath, ServiceError> {
        let info = self.info().await?;
        let caller = self.state.caller(&sender_of(&header)).await;
        record(
            &self.state,
            self.index,
            AccessKind::Delete,
            &self.name,
            &info.label,
            &caller,
        )
        .await?;
        let name = self.name.clone();
        on_blocking(&self.entry().collection, move |collection| {
            collection.delete(&name)
        })
        .await?;
        let item = self.entry().item_path(&self.name);
        let _ = sync_items(&self.state, self.index).await;
        CollectionObject {
            state: Arc::clone(&self.state),
            index: self.index,
        }
        .emit(ItemSignal::Deleted, &item)
        .await;
        Ok(no_object())
    }

    #[zbus(out_args("secret"))]
    async fn get_secret(
        &self,
        session: OwnedObjectPath,
        #[zbus(header)] header: Header<'_>,
    ) -> Result<SecretStruct, ServiceError> {
        read_secret(
            &self.state,
            self.index,
            &self.name,
            session.as_str(),
            &sender_of(&header),
        )
        .await
    }

    async fn set_secret(
        &self,
        secret: SecretStruct,
        #[zbus(header)] header: Header<'_>,
    ) -> Result<(), ServiceError> {
        let sender = sender_of(&header);
        let value = received_secret(&self.state, &secret, &sender)?;
        self.change(
            ItemUpdate {
                value: Some(value),
                ..ItemUpdate::default()
            },
            &sender,
        )
        .await
    }

    #[zbus(property)]
    async fn locked(&self) -> bool {
        !self.entry().collection.is_unlocked()
    }

    #[zbus(property)]
    async fn attributes(&self) -> zbus::fdo::Result<HashMap<String, String>> {
        self.info()
            .await
            .map(|info| info.attributes.into_iter().collect())
            .map_err(property_error)
    }

    #[zbus(property)]
    async fn set_attributes(
        &mut self,
        attributes: HashMap<String, String>,
        #[zbus(header)] header: Option<Header<'_>>,
    ) -> zbus::fdo::Result<()> {
        let sender = header.as_ref().map_or_default(sender_of);
        self.change(
            ItemUpdate {
                attributes: Some(attributes.into_iter().collect()),
                ..ItemUpdate::default()
            },
            &sender,
        )
        .await
        .map_err(property_error)
    }

    #[zbus(property)]
    async fn label(&self) -> zbus::fdo::Result<String> {
        self.info()
            .await
            .map(|info| info.label)
            .map_err(property_error)
    }

    #[zbus(property)]
    async fn set_label(
        &mut self,
        label: String,
        #[zbus(header)] header: Option<Header<'_>>,
    ) -> zbus::fdo::Result<()> {
        let sender = header.as_ref().map_or_default(sender_of);
        self.change(
            ItemUpdate {
                label: Some(label),
                ..ItemUpdate::default()
            },
            &sender,
        )
        .await
        .map_err(property_error)
    }

    #[zbus(property)]
    async fn created(&self) -> zbus::fdo::Result<u64> {
        self.info()
            .await
            .map(|info| info.created)
            .map_err(property_error)
    }

    #[zbus(property)]
    async fn modified(&self) -> zbus::fdo::Result<u64> {
        self.info()
            .await
            .map(|info| info.modified)
            .map_err(property_error)
    }
}

struct SessionObject {
    state: Arc<State>,
}

#[interface(name = "org.freedesktop.Secret.Session")]
impl SessionObject {
    async fn close(
        &self,
        #[zbus(header)] header: Header<'_>,
        #[zbus(object_server)] server: &zbus::ObjectServer,
    ) -> Result<(), ServiceError> {
        let object = header.path().map_or_default(ToString::to_string);
        let sender = sender_of(&header);
        let removed = {
            let mut sessions = guard(&self.state.sessions);
            match sessions.get(&object) {
                Some(entry) if entry.owner == sender => sessions.remove(&object).is_some(),
                Some(_) => return Err(ServiceError::NoSession),
                None => false,
            }
        };
        if removed {
            let _ = server.remove::<Self, _>(object.as_str()).await;
        }
        Ok(())
    }
}

struct PromptObject {
    state: Arc<State>,
}

/// Finishes the prompt at `object`: removes it and emits `Completed`.
async fn complete_prompt(
    state: &State,
    object: &str,
    dismissed: bool,
    result: Vec<OwnedObjectPath>,
) {
    guard(&state.prompts).remove(object);
    let Some(connection) = state.connection() else {
        return;
    };
    if let Ok(emitter) = SignalEmitter::new(connection, object) {
        let _ =
            PromptObject::completed(&emitter, dismissed, Value::from(paths_value(result))).await;
    }
    let _ = connection
        .object_server()
        .remove::<PromptObject, _>(object)
        .await;
}

#[interface(name = "org.freedesktop.Secret.Prompt")]
impl PromptObject {
    async fn prompt(
        &self,
        _window_id: String,
        #[zbus(header)] header: Header<'_>,
    ) -> Result<(), ServiceError> {
        let object = header.path().map_or_default(ToString::to_string);
        let sender = sender_of(&header);
        let targets = {
            let mut prompts = guard(&self.state.prompts);
            match prompts.get_mut(&object) {
                Some(entry) if entry.owner == sender && !entry.started => {
                    entry.started = true;
                    entry.targets.clone()
                }
                _ => return Err(ServiceError::NoSuchObject),
            }
        };
        let state = Arc::clone(&self.state);
        let Some(connection) = state.connection().cloned() else {
            return Err(ServiceError::Failed(String::from("no connection")));
        };
        connection
            .executor()
            .spawn(
                async move {
                    let mut unlocked = vec![];
                    for index in targets {
                        if unlock_entry(&state, index).await.is_ok() {
                            unlocked.push(state.entries[index].path.clone());
                        }
                    }
                    if guard(&state.prompts).contains_key(&object) {
                        let dismissed = unlocked.is_empty();
                        complete_prompt(&state, &object, dismissed, unlocked).await;
                    }
                },
                "prompt",
            )
            .detach();
        Ok(())
    }

    async fn dismiss(&self, #[zbus(header)] header: Header<'_>) -> Result<(), ServiceError> {
        let object = header.path().map_or_default(ToString::to_string);
        let sender = sender_of(&header);
        match guard(&self.state.prompts).get(&object) {
            Some(entry) if entry.owner == sender => {}
            _ => return Err(ServiceError::NoSuchObject),
        }
        complete_prompt(&self.state, &object, true, vec![]).await;
        Ok(())
    }

    #[zbus(signal)]
    async fn completed(
        emitter: &SignalEmitter<'_>,
        dismissed: bool,
        result: Value<'_>,
    ) -> zbus::Result<()>;
}
