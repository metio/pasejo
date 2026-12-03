// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The keys derived from the server's master key.

use anyhow::bail;
use ed25519_dalek::SigningKey;
use hkdf::Hkdf;
use pasejo_protocol::checkpoint::KeyEndorsement;
use pasejo_protocol::crypto::Key;
use pasejo_protocol::encoding::unb64;
use pasejo_protocol::envelope::HybridKey;
use pasejo_protocol::hybrid::MlDsaKey;
use sha2::Sha256;
use zeroize::Zeroizing;

/// Keys derived from the server's master key.
pub struct ServerKeys {
    /// Signs checkpoints with hybrid signatures. The Ed25519 half is the
    /// checkpoint key clients pinned before the ML-DSA-65 half existed.
    pub checkpoint: HybridKey,
    /// The Ed25519 half's endorsement of the ML-DSA-65 half, for clients
    /// that pinned only the Ed25519 half.
    pub endorsement: KeyEndorsement,
    pub totp: Key,
    /// Seals passkey ceremonies and account grants.
    pub passkeys: [u8; 32],
    /// Seals the challenges paper devices sign.
    pub paper: [u8; 32],
    /// Seals the signing secrets of organization webhooks.
    pub webhooks: Key,
    /// Derives the per-organization keys that seal the hosted service's
    /// snapshots.
    pub snapshots: Key,
}

impl ServerKeys {
    #[must_use]
    pub fn derive(master: &[u8; 32]) -> Self {
        let hkdf = Hkdf::<Sha256>::new(None, master);
        let mut checkpoint = Zeroizing::new([0u8; 32]);
        let mut checkpoint_ml_dsa = Zeroizing::new([0u8; 32]);
        let mut totp = [0u8; 32];
        let mut passkeys = [0u8; 32];
        let mut paper = [0u8; 32];
        let mut webhooks = [0u8; 32];
        let mut snapshots = [0u8; 32];
        // Every output is 32 bytes, far below HKDF's limit.
        let _ = hkdf.expand(b"pasejo-server checkpoint v1", checkpoint.as_mut());
        let _ = hkdf.expand(
            b"pasejo-server checkpoint ml-dsa-65 v1",
            checkpoint_ml_dsa.as_mut(),
        );
        let _ = hkdf.expand(b"pasejo-server totp v1", &mut totp);
        let _ = hkdf.expand(b"pasejo-server passkeys v1", &mut passkeys);
        let _ = hkdf.expand(b"pasejo-server paper v1", &mut paper);
        let _ = hkdf.expand(b"pasejo-server webhooks v1", &mut webhooks);
        let _ = hkdf.expand(b"pasejo-server snapshots v1", &mut snapshots);
        let checkpoint = HybridKey {
            ed25519: SigningKey::from_bytes(&checkpoint),
            ml_dsa: MlDsaKey::from_seed(&checkpoint_ml_dsa),
        };
        let endorsement =
            KeyEndorsement::sign(&checkpoint.ml_dsa.public_key(), &checkpoint.ed25519);
        Self {
            checkpoint,
            endorsement,
            totp: Key(totp),
            passkeys,
            paper,
            webhooks: Key(webhooks),
            snapshots: Key(snapshots),
        }
    }

    /// Derives the keys from a master key written as base64url text of 32
    /// bytes, with surrounding whitespace.
    ///
    /// # Errors
    ///
    /// Fails when the text does not hold 32 bytes.
    pub fn parse(text: &str) -> anyhow::Result<Self> {
        let bytes = Zeroizing::new(
            unb64(text.trim()).map_err(|_| anyhow::anyhow!("master key is not base64url"))?,
        );
        let Ok(master) = <[u8; 32]>::try_from(bytes.as_slice()) else {
            bail!("master key must hold 32 bytes");
        };
        Ok(Self::derive(&master))
    }
}

#[cfg(test)]
mod tests {
    use pasejo_protocol::encoding::b64;

    use super::*;

    #[test]
    fn server_keys_are_deterministic_and_distinct() {
        let first = ServerKeys::derive(&[7; 32]);
        let second = ServerKeys::derive(&[7; 32]);
        let other = ServerKeys::derive(&[8; 32]);
        assert_eq!(
            first.checkpoint.ed25519.to_bytes(),
            second.checkpoint.ed25519.to_bytes()
        );
        assert_eq!(first.totp.0, second.totp.0);
        assert_ne!(
            first.checkpoint.ed25519.to_bytes(),
            other.checkpoint.ed25519.to_bytes()
        );
        assert_ne!(first.checkpoint.ed25519.to_bytes(), first.totp.0);
        assert_eq!(first.passkeys, second.passkeys);
        assert_eq!(
            first.checkpoint.ml_dsa.public_key(),
            second.checkpoint.ml_dsa.public_key()
        );
        assert_ne!(
            first.checkpoint.ml_dsa.public_key(),
            other.checkpoint.ml_dsa.public_key()
        );
        let pinned = first.checkpoint.ed25519.verifying_key().to_bytes();
        assert_eq!(
            first.endorsement.verify(&pinned).unwrap(),
            first.checkpoint.public()
        );
        assert_ne!(first.passkeys, first.totp.0);
        assert_eq!(first.paper, second.paper);
        assert_ne!(first.paper, first.passkeys);
        assert_eq!(first.webhooks.0, second.webhooks.0);
        assert_ne!(first.webhooks.0, first.passkeys);
        assert_ne!(first.webhooks.0, first.totp.0);
        assert_eq!(first.snapshots.0, second.snapshots.0);
        assert_ne!(first.snapshots.0, first.webhooks.0);
        assert_ne!(first.snapshots.0, other.snapshots.0);
    }

    #[test]
    fn master_keys_must_hold_32_bytes_of_base64url() {
        let parsed = ServerKeys::parse(&format!("{}\n", b64(&[1; 32]))).unwrap();
        assert_eq!(
            parsed.checkpoint.ed25519.to_bytes(),
            ServerKeys::derive(&[1; 32]).checkpoint.ed25519.to_bytes()
        );
        assert!(ServerKeys::parse(&b64(&[1; 16])).is_err());
        assert!(ServerKeys::parse("not base64!").is_err());
    }
}
