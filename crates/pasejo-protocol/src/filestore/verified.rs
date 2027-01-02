// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! Which signatures a device has already checked.
//!
//! A file store is judged as a whole on every opening, and index versions
//! are never collected, so the same signatures come up every time. Checking
//! a composite signature is by far the most expensive step of an opening and
//! its result never changes, so a device remembers the ones that passed.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::Error;
use crate::crypto::concat;
use crate::encoding::Hash;
use crate::envelope::{Context, PublicKey, Signature, verify_signature};

/// The signatures that passed, each as one hash over its context, public
/// key, payload and bytes.
///
/// The set holds facts about bytes and none about a log, so it stays valid
/// for every log and never expires, and an empty one is correct, only
/// slower. A wrong member makes a forged signature pass: keep the set where
/// the pins are kept.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Verified(BTreeSet<Hash>);

impl Verified {
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Checks `signature` over `payload`, unless it passed before, and
    /// remembers it when it passes.
    ///
    /// # Errors
    ///
    /// Fails when the signature does not verify; nothing is remembered then.
    pub fn check(
        &mut self,
        context: Context,
        payload: &[u8],
        key: &PublicKey,
        signature: &Signature,
    ) -> Result<(), Error> {
        let fact = fact(context, payload, key, signature);
        if self.0.contains(&fact) {
            return Ok(());
        }
        verify_signature(context, payload, key, signature)?;
        self.0.insert(fact);
        Ok(())
    }
}

/// One hash over everything a verification depends on. Each part is hashed
/// on its own first, so no two inputs share an encoding.
fn fact(context: Context, payload: &[u8], key: &PublicKey, signature: &Signature) -> Hash {
    let parts = [
        context.label().as_bytes(),
        key.algorithm().as_bytes(),
        key.bytes(),
        payload,
        &signature.signature.0,
    ]
    .map(|part| Hash::of(part).0);
    let mut bytes = b"pasejo verified signature v1".to_vec();
    bytes.extend_from_slice(&concat(&parts.each_ref().map(<[u8; 32]>::as_slice)));
    Hash::of(&bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::composite::CompositeKey;
    use crate::encoding::Id;
    use crate::envelope::Signer as _;

    #[test]
    fn a_signature_that_fails_is_never_remembered() {
        let key = CompositeKey::generate();
        let mut signature = Signature::make(Context::Index, b"x", Id::random(), &key).unwrap();
        signature.signature.0[7] ^= 1;
        let mut verified = Verified::default();
        for _ in 0..2 {
            let checked = verified.check(Context::Index, b"x", &key.public_key(), &signature);
            assert_eq!(checked, Err(Error::Signature));
            assert!(verified.is_empty());
        }
    }

    #[test]
    fn a_remembered_signature_counts_for_no_other_key_payload_or_context() {
        let (key, other) = (CompositeKey::generate(), CompositeKey::generate());
        let signature = Signature::make(Context::Index, b"x", Id::random(), &key).unwrap();
        let mut verified = Verified::default();
        let public = key.public_key();
        verified
            .check(Context::Index, b"x", &public, &signature)
            .unwrap();
        assert_eq!(verified.len(), 1);
        let mut changed = signature.clone();
        changed.signature.0[7] ^= 1;
        for (context, payload, key, signature) in [
            (Context::LogEntry, b"x", &public, &signature),
            (Context::Index, b"y", &public, &signature),
            (Context::Index, b"x", &other.public_key(), &signature),
            (Context::Index, b"x", &public, &changed),
        ] {
            assert!(verified.check(context, payload, key, signature).is_err());
        }
        assert!(
            verified
                .check(Context::Index, b"x", &public, &signature)
                .is_ok()
        );
    }

    #[test]
    fn the_memory_round_trips_through_json() {
        let key = CompositeKey::generate();
        let signature = Signature::make(Context::Index, b"x", Id::random(), &key).unwrap();
        let mut verified = Verified::default();
        verified
            .check(Context::Index, b"x", &key.public_key(), &signature)
            .unwrap();
        let json = serde_json::to_string(&verified).unwrap();
        assert_eq!(serde_json::from_str::<Verified>(&json).unwrap(), verified);
    }
}
