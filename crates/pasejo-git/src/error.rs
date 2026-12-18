// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

/// Why a call failed. Every variant is a code the app translates; none
/// carries text meant for a person.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, uniffi::Error)]
pub enum GitError {
    /// The host cannot be reached, or the connection broke off.
    #[error("the git host cannot be reached")]
    Unreachable,
    /// The repository URL is neither `ssh://[user@]host[:port]/path` nor
    /// `[user@]host:path`, or the branch or file path is not usable.
    #[error("the git remote is not usable")]
    RemoteInvalid,
    /// The SSH key is not a 32-byte Ed25519 seed, or the pinned host key is
    /// not an OpenSSH public key.
    #[error("an SSH key is not usable")]
    KeyInvalid,
    /// The host did not accept the device's SSH key.
    #[error("the git host refused the device key")]
    AuthenticationFailed,
    /// The host presented another key than the pinned one. `presented` is
    /// its key in OpenSSH form, for the app to show next to the pinned one;
    /// nothing was sent to the host.
    #[error("the git host presented another key")]
    HostKeyMismatch { presented: String },
    /// The device requires the hybrid post-quantum key exchange
    /// `mlkem768x25519-sha256` and the host offers none of it; nothing was
    /// authenticated or sent.
    #[error("the git host offers no post-quantum key exchange")]
    KeyExchangeRefused,
    /// The remote has no such branch.
    #[error("the branch is missing")]
    BranchMissing,
    /// The branch's head holds no file at the store's path.
    #[error("the store file is missing")]
    FileMissing,
    /// Other devices kept pushing first. Nothing of this save is on the
    /// remote; the edits stay pending for the next save.
    #[error("the remote kept moving")]
    PushRejected,
    /// The host or the local repository failed in a way this crate does not
    /// tell apart, such as a missing repository on the host.
    #[error("the repository failed")]
    RepositoryFailed,
    /// No store is open.
    #[error("no store is open")]
    Locked,
    /// No store is open under that identifier.
    #[error("no such store")]
    NotFound,
    /// The app's [`crate::StoreMerge`] failed; the app knows why.
    #[error("the merge failed")]
    Merge,
}

/// A foreign [`crate::StoreMerge`] threw something other than a
/// `GitError`.
impl From<uniffi::UnexpectedUniFFICallbackError> for GitError {
    fn from(_: uniffi::UnexpectedUniFFICallbackError) -> Self {
        Self::Merge
    }
}
