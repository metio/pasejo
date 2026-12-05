// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The keys derived from the server's master key.

use anyhow::bail;
use hkdf::Hkdf;
use pasejo_protocol::composite::{CompositeKey, EcdsaKey, MlDsaKey};
use pasejo_protocol::crypto::Key;
use pasejo_protocol::encoding::unb64;
use sha2::Sha256;
use zeroize::Zeroizing;

/// Keys derived from the server's master key.
pub struct ServerKeys {
    /// Signs checkpoints and tree heads; clients pin its public key.
    pub checkpoint: CompositeKey,
    pub totp: Key,
    /// Seals passkey ceremonies and account grants.
    pub passkeys: [u8; 32],
    /// Seals the challenges paper devices sign.
    pub paper: [u8; 32],
    /// Seals the signing secrets of organization webhooks.
    pub webhooks: Key,
}

impl ServerKeys {
    #[must_use]
    pub fn derive(master: &[u8; 32]) -> Self {
        let hkdf = Hkdf::<Sha256>::new(None, master);
        let mut checkpoint_ml_dsa = Zeroizing::new([0u8; 32]);
        let mut totp = [0u8; 32];
        let mut passkeys = [0u8; 32];
        let mut paper = [0u8; 32];
        let mut webhooks = [0u8; 32];
        // Every output is 32 bytes, far below HKDF's limit.
        let _ = hkdf.expand(
            b"pasejo-server checkpoint ml-dsa-87 v1",
            checkpoint_ml_dsa.as_mut(),
        );
        let _ = hkdf.expand(b"pasejo-server totp v1", &mut totp);
        let _ = hkdf.expand(b"pasejo-server passkeys v1", &mut passkeys);
        let _ = hkdf.expand(b"pasejo-server paper v1", &mut paper);
        let _ = hkdf.expand(b"pasejo-server webhooks v1", &mut webhooks);
        let checkpoint = CompositeKey {
            ml_dsa: MlDsaKey::from_seed(&checkpoint_ml_dsa),
            ecdsa: checkpoint_ecdsa(&hkdf),
        };
        Self {
            checkpoint,
            totp: Key(totp),
            passkeys,
            paper,
            webhooks: Key(webhooks),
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

/// The P-384 half of the checkpoint key. An output that is zero or not
/// below the group order (probability about 2^-190) is replaced by the next
/// counter's output.
fn checkpoint_ecdsa(hkdf: &Hkdf<Sha256>) -> EcdsaKey {
    (0u8..)
        .find_map(|counter| {
            let mut info = b"pasejo-server checkpoint p-384 v1".to_vec();
            if counter > 0 {
                info.push(counter);
            }
            let mut scalar = Zeroizing::new([0u8; 48]);
            // 48 bytes are far below HKDF's limit.
            let _ = hkdf.expand(&info, scalar.as_mut());
            EcdsaKey::from_scalar(&scalar).ok()
        })
        .unwrap_or_else(|| unreachable!("256 consecutive invalid P-384 scalars"))
}

#[cfg(test)]
mod tests {
    use pasejo_protocol::encoding::b64;

    use super::*;

    #[test]
    fn server_keys_are_deterministic_and_distinct() {
        use pasejo_protocol::envelope::Signer as _;

        let first = ServerKeys::derive(&[7; 32]);
        let second = ServerKeys::derive(&[7; 32]);
        let other = ServerKeys::derive(&[8; 32]);
        assert_eq!(
            first.checkpoint.public_key(),
            second.checkpoint.public_key()
        );
        assert_ne!(first.checkpoint.public_key(), other.checkpoint.public_key());
        assert_eq!(
            *first.checkpoint.ecdsa.scalar(),
            *second.checkpoint.ecdsa.scalar()
        );
        assert_eq!(first.totp.0, second.totp.0);
        assert_eq!(first.passkeys, second.passkeys);
        assert_ne!(first.passkeys, first.totp.0);
        assert_eq!(first.paper, second.paper);
        assert_ne!(first.paper, first.passkeys);
        assert_eq!(first.webhooks.0, second.webhooks.0);
        assert_ne!(first.webhooks.0, first.passkeys);
        assert_ne!(first.webhooks.0, first.totp.0);
    }

    #[test]
    fn master_keys_must_hold_32_bytes_of_base64url() {
        use pasejo_protocol::envelope::Signer as _;

        let parsed = ServerKeys::parse(&format!("{}\n", b64(&[1; 32]))).unwrap();
        assert_eq!(
            parsed.checkpoint.public_key(),
            ServerKeys::derive(&[1; 32]).checkpoint.public_key()
        );
        assert!(ServerKeys::parse(&b64(&[1; 16])).is_err());
        assert!(ServerKeys::parse("not base64!").is_err());
    }
}
