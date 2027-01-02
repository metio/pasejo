// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The storage of passkey accounts: their passkeys, recovery codes, the
//! challenges their ceremonies spent and the chain of their own events.

use pasejo_protocol::{Id, Millis};

use super::{NewUser, StorageResult};
use crate::passkeys::{
    AccountEvent, AccountEventDraft, AccountKeys, AccountRefusal, Authority, StoredCredential,
};

/// A passkey to store.
#[derive(Debug, Clone, Copy)]
pub struct NewPasskey<'a> {
    pub id: &'a [u8],
    pub user: Id,
    pub static_state: &'a [u8],
    pub dynamic_state: &'a [u8],
    pub transports: u8,
    pub label: &'a str,
    pub created: Millis,
}

/// A passkey as the account's owner sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PasskeySummary {
    pub id: Vec<u8>,
    /// The COSE algorithm of its key, `None` when the key does not decode.
    pub algorithm: Option<i64>,
    pub label: String,
    pub created: Millis,
    pub last_used: Option<Millis>,
}

/// An account to create with its first passkey.
#[derive(Debug, Clone, Copy)]
pub struct NewAccount<'a> {
    pub user: NewUser<'a>,
    pub passkey: NewPasskey<'a>,
    /// The SHA-256 hashes of the account's recovery codes.
    pub recovery_codes: &'a [[u8; 32]],
    /// The `account.create` event that starts the account's chain.
    pub event: &'a AccountEventDraft,
}

/// The storage of passkey accounts.
///
/// The changes a signed-in person makes take the [`Authority`] of their grant.
/// Each locks the account, reads its [`AccountKeys`], applies the matching rule
/// and writes, all in one transaction; a refused change writes nothing.
#[allow(async_fn_in_trait)]
pub trait PasskeyStorage {
    /// Creates a user, its first passkey, its recovery codes and the first
    /// event of its chain atomically. Answers `None`, writing nothing, when
    /// the passkey is already stored.
    async fn create_account(&self, account: NewAccount<'_>) -> StorageResult<Option<AccountEvent>>;

    /// Stores another passkey of an existing account and appends `event`
    /// to its chain, when [`AccountKeys::may_add`] lets `by` add it. Answers
    /// [`AccountRefusal::Registered`] when the passkey is already stored.
    async fn add_passkey(
        &self,
        passkey: NewPasskey<'_>,
        by: Authority<'_>,
        event: &AccountEventDraft,
    ) -> StorageResult<Result<AccountEvent, AccountRefusal>>;

    /// Removes passkey `id` of `user` and appends `event`, when
    /// [`AccountKeys::may_remove`] lets `by` remove it.
    async fn remove_passkey(
        &self,
        user: Id,
        id: &[u8],
        by: Authority<'_>,
        event: &AccountEventDraft,
    ) -> StorageResult<Result<AccountEvent, AccountRefusal>>;

    /// The passkeys of `user` and whether the account refuses classic ones.
    async fn account_keys(&self, user: Id) -> StorageResult<AccountKeys>;

    /// Makes the account of `user` refuse classic passkeys, or accept them
    /// again, and appends `event`, when [`AccountKeys::may_set_refusal`] lets
    /// `by` do it. Answers `None`, writing nothing, when the account is set
    /// so already.
    ///
    /// Refusing ends no session and removes no passkey. A sign-in a classic
    /// passkey completed before may still finish its device approval, app
    /// code or console cookie within [`crate::flows::FLOW_LIFETIME`].
    async fn set_classic_refusal(
        &self,
        user: Id,
        refuse: bool,
        by: Authority<'_>,
        event: &AccountEventDraft,
    ) -> StorageResult<Result<Option<AccountEvent>, AccountRefusal>>;

    /// The passkey with credential identifier `id`.
    async fn passkey(&self, id: &[u8]) -> StorageResult<Option<StoredCredential>>;

    /// The passkeys of `user`, oldest first.
    async fn passkeys_of(&self, user: Id) -> StorageResult<Vec<PasskeySummary>>;

    /// Records a sign-in with passkey `id` at `time`, replacing its dynamic
    /// state when the sign-in changed it.
    async fn record_passkey_use(
        &self,
        id: &[u8],
        dynamic_state: Option<&[u8]>,
        time: Millis,
    ) -> StorageResult<()>;

    /// Replaces every recovery code of `user` with `codes` and appends
    /// `event`, when [`AccountKeys::may_replace_codes`] lets `by` do it.
    async fn replace_recovery_codes(
        &self,
        user: Id,
        codes: &[[u8; 32]],
        by: Authority<'_>,
        event: &AccountEventDraft,
        time: Millis,
    ) -> StorageResult<Result<AccountEvent, AccountRefusal>>;

    /// Spends the unspent recovery code with SHA-256 `hash` at `time` and
    /// appends `event` to its account's chain atomically. Answers the
    /// account, or `None` for an unknown or spent code.
    async fn spend_recovery_code(
        &self,
        hash: &[u8; 32],
        event: &AccountEventDraft,
        time: Millis,
    ) -> StorageResult<Option<Id>>;

    /// How many unspent recovery codes `user` holds.
    async fn recovery_codes_left(&self, user: Id) -> StorageResult<u64>;

    /// Records a WebAuthn challenge as answered until `expires`; answers
    /// `false` when it was answered before.
    async fn spend_challenge(&self, challenge: &[u8], expires: Millis) -> StorageResult<bool>;

    /// Appends an event to `user`'s chain.
    async fn append_account_event(
        &self,
        user: Id,
        event: &AccountEventDraft,
    ) -> StorageResult<AccountEvent>;

    /// The chain of `user`, oldest first.
    async fn account_events(&self, user: Id) -> StorageResult<Vec<AccountEvent>>;
}
