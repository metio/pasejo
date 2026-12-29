// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! Recovering every store of the organization with its offline recovery
//! identity.

use pasejo_client::store::recover;
use pasejo_protocol::Id;
use pasejo_protocol::api::RecoveryStore;
use pasejo_protocol::log::{OrgLog, OrgState, Role};
use pasejo_protocol::policy::Action;
use pasejo_store::recipient::encryption_recipients;
use pasejo_store::{encrypt_store, recovery_store};
use zeroize::Zeroizing;

use crate::device::Device;
use crate::error::{FileRefusal, MobileError, RecoveryRefusal};

/// A store decrypted with the recovery identity, as a store file.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct RecoveredStore {
    /// The store's identifier; the CLI names the file `<id>.age`.
    pub id: String,
    /// The store's name, empty for a store nothing was ever written to.
    pub label: String,
    /// How many secrets, one-time passwords and passkeys the file holds.
    pub entries: u64,
    /// The store file, encrypted to the recovery recipient alone.
    pub file: Vec<u8>,
}

/// One key of the recovery identity the person entered.
struct RecoveryKey {
    /// The recipient belonging to the key, in its canonical form.
    recipient: String,
    identity: Box<dyn age::Identity>,
}

impl RecoveryKey {
    #[allow(deprecated)] // Classic recovery recipients stay usable.
    fn parse(line: &str) -> Option<Self> {
        if let Ok(identity) = line.parse::<age::pq::Identity>() {
            return Some(Self {
                recipient: identity.to_public().to_string(),
                identity: Box::new(identity),
            });
        }
        let identity = line.parse::<age::x25519::Identity>().ok()?;
        Some(Self {
            recipient: identity.to_public().to_string(),
            identity: Box::new(identity),
        })
    }
}

/// The keys of an age identity file or of a bare key: one per line, beside
/// blank lines and `#` comments. Plugin identities, SSH keys and
/// passphrase-protected files are refused, since this device can open
/// nothing with them.
fn parse_identity(identity: &[u8]) -> Result<Vec<RecoveryKey>, RecoveryRefusal> {
    let text = std::str::from_utf8(identity).map_err(|_| RecoveryRefusal::UnsupportedIdentity)?;
    let keys = text
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(RecoveryKey::parse)
        .collect::<Option<Vec<_>>>()
        .filter(|keys| !keys.is_empty());
    keys.ok_or(RecoveryRefusal::UnsupportedIdentity)
}

/// The canonical form of a recovery recipient a [`RecoveryKey`] can belong
/// to.
#[allow(deprecated)] // Classic recovery recipients stay usable.
fn canonical(recipient: &str) -> Option<String> {
    recipient
        .parse::<age::pq::Recipient>()
        .map(|recipient| recipient.to_string())
        .or_else(|_| {
            recipient
                .parse::<age::x25519::Recipient>()
                .map(|recipient| recipient.to_string())
        })
        .ok()
}

/// The organization's recovery recipient and the key of `keys` that
/// belongs to it, for an admin's `device`.
fn select(
    state: &OrgState,
    device: Id,
    keys: Vec<RecoveryKey>,
) -> Result<(String, Box<dyn age::Identity>), RecoveryRefusal> {
    let recipient = state
        .recovery
        .as_deref()
        .ok_or(RecoveryRefusal::NoRecipient)?;
    let admin = state
        .active_device(device)
        .and_then(|record| state.members.get(&record.user))
        .is_some_and(|role| *role == Role::Admin);
    if !admin {
        return Err(RecoveryRefusal::NotAdmin);
    }
    let recipient = canonical(recipient).ok_or(RecoveryRefusal::WrongIdentity)?;
    let key = keys
        .into_iter()
        .find(|key| key.recipient == recipient)
        .ok_or(RecoveryRefusal::WrongIdentity)?;
    Ok((recipient, key.identity))
}

/// Decrypts `exported` and encrypts it again to `recipient`.
fn recovered(
    log: &OrgLog,
    exported: &RecoveryStore,
    identities: &[Box<dyn age::Identity>],
    recipient: &str,
) -> Result<RecoveredStore, MobileError> {
    let opened = recover(log, exported, identities)?;
    let values = opened
        .values
        .iter()
        .map(|((_, name), value)| (name.as_str(), value));
    let store = recovery_store(recipient, &opened.settings, values)
        .map_err(|error| MobileError::verification(error.to_string()))?;
    let recipients = encryption_recipients(&store.recipients)
        .map_err(|_| MobileError::from(FileRefusal::RecipientUnsupported))?;
    let file = encrypt_store(&store, &recipients)
        .map_err(|_| MobileError::from(FileRefusal::EncryptionFailed))?;
    Ok(RecoveredStore {
        id: opened.store.to_string(),
        label: opened.label.clone(),
        entries: opened.values.len() as u64,
        file,
    })
}

#[uniffi::export]
impl Device {
    /// Every store of the organization, decrypted with the offline
    /// recovery identity and encrypted again to the recovery recipient
    /// alone, for the app to write as store files. `identity` is an age
    /// identity file or a bare `AGE-SECRET-KEY-PQ-1…` or
    /// `AGE-SECRET-KEY-1…` key. The core keeps no copy of it; the app
    /// clears its own after the call. The server records the export.
    ///
    /// The server answers every store at once, at most 64 MiB; a larger
    /// organization recovers nothing here.
    ///
    /// # Errors
    ///
    /// Before anything is fetched but the log: `Recovery` when the identity
    /// is of a kind this device cannot use or not the organization's, when
    /// the organization names no recovery recipient, and for anyone but an
    /// admin; `Policy` when the policy in force forbids exports.
    /// Afterwards when a store has no keys for the recovery recipient yet
    /// or does not verify; no store is returned then.
    pub fn recover_org(&self, identity: Vec<u8>) -> Result<Vec<RecoveredStore>, MobileError> {
        let identity = Zeroizing::new(identity);
        let keys = parse_identity(&identity)?;
        drop(identity);
        self.administer(|client, log, policy, facts| {
            if let Err(denial) = policy.decide(Action::Export, &facts) {
                return Ok(Err(MobileError::Policy {
                    denial: crate::policy::denial(denial),
                }));
            }
            let (recipient, key) = match select(log.state(), client.device.id, keys) {
                Ok(selected) => selected,
                Err(refusal) => return Ok(Err(refusal.into())),
            };
            let export = client.recovery_export(log.state().org)?;
            let identities = [key];
            // Each store's plaintext is gone before the next one opens.
            Ok(export
                .stores
                .into_iter()
                .map(|exported| recovered(log, &exported, &identities, &recipient))
                .collect())
        })?
    }
}

#[cfg(test)]
mod tests {
    #![allow(deprecated)] // Classic recovery recipients stay usable.

    use age::secrecy::ExposeSecret as _;

    use super::*;

    fn recipients(identity: &str) -> Result<Vec<String>, RecoveryRefusal> {
        parse_identity(identity.as_bytes())
            .map(|keys| keys.into_iter().map(|key| key.recipient).collect())
    }

    #[test]
    fn bare_keys_and_identity_files_parse() {
        let pq = age::pq::Identity::generate();
        let classic = age::x25519::Identity::generate();
        let (pq_public, classic_public) =
            (pq.to_public().to_string(), classic.to_public().to_string());
        let (pq, classic) = (pq.to_string(), classic.to_string());
        let (pq, classic) = (pq.expose_secret(), classic.expose_secret());
        assert_eq!(recipients(pq), Ok(vec![pq_public.clone()]));
        assert_eq!(recipients(classic), Ok(vec![classic_public.clone()]));
        let file = format!(
            "# created: 2026-12-01T00:00:00Z\r\n# public key: {pq_public}\r\n{pq}\r\n\r\n  {classic}\n"
        );
        assert_eq!(recipients(&file), Ok(vec![pq_public, classic_public]));
    }

    #[test]
    fn identities_the_phone_cannot_use_are_refused() {
        let pq = age::pq::Identity::generate().to_string();
        let mixed = format!("{}\nAGE-PLUGIN-YUBIKEY-1QQQQQQ", pq.expose_secret());
        for text in [
            "",
            "# public key: age1\n\n",
            "AGE-PLUGIN-YUBIKEY-1QQQQQQ",
            "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaA==\n-----END OPENSSH PRIVATE KEY-----",
            "-----BEGIN AGE ENCRYPTED FILE-----\nYWdl\n-----END AGE ENCRYPTED FILE-----",
            mixed.as_str(),
        ] {
            assert_eq!(
                recipients(text),
                Err(RecoveryRefusal::UnsupportedIdentity),
                "{text}"
            );
        }
        assert_eq!(
            parse_identity(&[0xff, 0xfe]).err(),
            Some(RecoveryRefusal::UnsupportedIdentity)
        );
    }

    #[test]
    fn only_native_recipients_can_belong_to_a_key() {
        let pq = age::pq::Identity::generate().to_public().to_string();
        let classic = age::x25519::Identity::generate().to_public().to_string();
        assert_eq!(canonical(&pq), Some(pq.clone()));
        assert_eq!(canonical(&classic), Some(classic.clone()));
        for other in ["ssh-ed25519 AAAA", "age1yubikey1qqqq", ""] {
            assert_eq!(canonical(other), None, "{other}");
        }
    }
}
