// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! Transfer encryption of secrets between the service and a client: the
//! `plain` algorithm and `dh-ietf1024-sha256-aes128-cbc-pkcs7`.
//!
//! The DH algorithm agrees on a key over the 1024-bit Second Oakley Group of
//! RFC 2409 with generator 2, digests the shared secret, left-padded to the
//! length of the prime, with HKDF-SHA256 (no salt, empty info) into an
//! AES-128 key, and encrypts each secret with AES-128-CBC and PKCS#7
//! padding under a fresh 16-byte IV, which travels as the secret's
//! parameters.

use aes::cipher::block_padding::Pkcs7;
use aes::cipher::{BlockDecryptMut, BlockEncryptMut, KeyIvInit};
use crypto_bigint::modular::{FixedMontyForm, FixedMontyParams};
use crypto_bigint::{Odd, U1024};
use hkdf::Hkdf;
use rand_core::{OsRng, RngCore};
use sha2::Sha256;
use zeroize::{Zeroize, Zeroizing};

/// The name of the algorithm without transfer encryption.
pub const PLAIN: &str = "plain";

/// The name of the DH algorithm.
pub const DH: &str = "dh-ietf1024-sha256-aes128-cbc-pkcs7";

/// The Second Oakley Group prime of RFC 2409, section 6.2.
const MODULUS: Odd<U1024> = Odd::<U1024>::from_be_hex(concat!(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1",
    "29024E088A67CC74020BBEA63B139B22514A08798E3404DD",
    "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245",
    "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED",
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE65381",
    "FFFFFFFFFFFFFFFF"
));

/// The prime as a plain integer, for the range checks on public keys.
const PRIME: U1024 = *MODULUS.as_ref();

const KEY_LEN: usize = 16;
const IV_LEN: usize = 16;
const PRIME_LEN: usize = 128;

type Aes128CbcEnc = cbc::Encryptor<aes::Aes128>;
type Aes128CbcDec = cbc::Decryptor<aes::Aes128>;

/// Why a session could not be opened or a secret could not be decrypted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionError {
    /// The algorithm is neither `plain` nor the DH algorithm.
    UnsupportedAlgorithm,
    /// The client's public key is not an element of the group, or is 1 or
    /// p - 1, which would make the shared secret predictable.
    InvalidPublicKey,
    /// The parameters are not a 16-byte IV, or the ciphertext does not
    /// decrypt and unpad under the session key.
    InvalidSecret,
}

/// The key a session encrypts secrets with; `None` for `plain`.
pub struct SessionKey {
    key: Option<Zeroizing<[u8; KEY_LEN]>>,
}

/// An opened session: its key and the output `OpenSession` returns, empty
/// for `plain` and the service's public key for DH.
pub struct Negotiated {
    pub key: SessionKey,
    pub output: Vec<u8>,
}

/// Opens a session for `algorithm` with the client's `input`, its public key
/// for DH.
///
/// # Errors
///
/// Returns [`SessionError::UnsupportedAlgorithm`] for any other algorithm,
/// and [`SessionError::InvalidPublicKey`] for a DH public key outside the
/// group.
pub fn negotiate(algorithm: &str, input: &[u8]) -> Result<Negotiated, SessionError> {
    match algorithm {
        PLAIN => Ok(Negotiated {
            key: SessionKey { key: None },
            output: vec![],
        }),
        DH => {
            let private = random_private_key();
            negotiate_dh(&private, input)
        }
        _ => Err(SessionError::UnsupportedAlgorithm),
    }
}

/// A private exponent of 1023 random bits, below the prime and non-zero
/// with overwhelming probability; a zero is drawn again.
fn random_private_key() -> Zeroizing<[u8; PRIME_LEN]> {
    let mut bytes = Zeroizing::new([0_u8; PRIME_LEN]);
    loop {
        OsRng.fill_bytes(bytes.as_mut());
        bytes[0] &= 0x7f;
        if bytes.iter().any(|byte| *byte != 0) {
            return bytes;
        }
    }
}

fn negotiate_dh(
    private: &[u8; PRIME_LEN],
    client_public: &[u8],
) -> Result<Negotiated, SessionError> {
    let client = parse_public_key(client_public)?;
    let mut exponent = U1024::from_be_slice(private);
    let params = FixedMontyParams::new(MODULUS);
    let public = FixedMontyForm::new(&U1024::from_u8(2), &params)
        .pow(&exponent)
        .retrieve();
    let mut shared = FixedMontyForm::new(&client, &params)
        .pow(&exponent)
        .retrieve();
    exponent.zeroize();
    let mut shared_bytes = Zeroizing::new(shared.to_be_bytes());
    shared.zeroize();
    let mut key = Zeroizing::new([0_u8; KEY_LEN]);
    Hkdf::<Sha256>::new(None, shared_bytes.as_slice())
        .expand(&[], key.as_mut())
        .map_err(|_| SessionError::InvalidPublicKey)?;
    shared_bytes.zeroize();
    let public_bytes = public.to_be_bytes();
    let first = public_bytes
        .iter()
        .position(|byte| *byte != 0)
        .unwrap_or(PRIME_LEN - 1);
    Ok(Negotiated {
        key: SessionKey { key: Some(key) },
        output: public_bytes[first..].to_vec(),
    })
}

/// Reads a big-endian public key and checks `1 < key < p - 1`.
fn parse_public_key(bytes: &[u8]) -> Result<U1024, SessionError> {
    let first = bytes
        .iter()
        .position(|byte| *byte != 0)
        .unwrap_or(bytes.len());
    let significant = &bytes[first..];
    if significant.len() > PRIME_LEN {
        return Err(SessionError::InvalidPublicKey);
    }
    let mut padded = [0_u8; PRIME_LEN];
    padded[PRIME_LEN - significant.len()..].copy_from_slice(significant);
    let key = U1024::from_be_slice(&padded);
    let upper = PRIME.wrapping_sub(&U1024::ONE);
    if key <= U1024::ONE || key >= upper {
        return Err(SessionError::InvalidPublicKey);
    }
    Ok(key)
}

impl SessionKey {
    /// Whether secrets travel in clear.
    #[must_use]
    pub const fn is_plain(&self) -> bool {
        self.key.is_none()
    }

    /// Encrypts `plaintext`, returning the parameters (the IV, empty for
    /// `plain`) and the value to send.
    #[must_use]
    pub fn encrypt(&self, plaintext: &[u8]) -> (Vec<u8>, Vec<u8>) {
        let Some(key) = &self.key else {
            return (vec![], plaintext.to_vec());
        };
        let mut iv = [0_u8; IV_LEN];
        OsRng.fill_bytes(&mut iv);
        (iv.to_vec(), encrypt_with(key, &iv, plaintext))
    }

    /// Decrypts a value a client sent with its parameters.
    ///
    /// # Errors
    ///
    /// Returns [`SessionError::InvalidSecret`] when the parameters are not
    /// an IV or the value does not decrypt.
    pub fn decrypt(
        &self,
        parameters: &[u8],
        value: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, SessionError> {
        let Some(key) = &self.key else {
            return Ok(Zeroizing::new(value.to_vec()));
        };
        let iv: [u8; IV_LEN] = parameters
            .try_into()
            .map_err(|_| SessionError::InvalidSecret)?;
        Aes128CbcDec::new(key.as_ref().into(), &iv.into())
            .decrypt_padded_vec_mut::<Pkcs7>(value)
            .map(Zeroizing::new)
            .map_err(|_| SessionError::InvalidSecret)
    }
}

fn encrypt_with(key: &[u8; KEY_LEN], iv: &[u8; IV_LEN], plaintext: &[u8]) -> Vec<u8> {
    Aes128CbcEnc::new(key.into(), iv.into()).encrypt_padded_vec_mut::<Pkcs7>(plaintext)
}

#[cfg(test)]
mod tests {
    use super::*;

    // Computed outside this crate with Python's integer `pow`, HMAC-SHA256
    // for HKDF and `openssl enc -aes-128-cbc`; the private keys are
    // SHA-512 digests of fixed strings.
    const VECTOR_FILE: &str = include_str!("../tests/dh-vector.txt");

    fn vector(name: &str) -> Vec<u8> {
        let line = VECTOR_FILE
            .lines()
            .find(|line| line.starts_with(&format!("{name} ")))
            .unwrap();
        hex::decode(line.split_once(' ').unwrap().1).unwrap()
    }

    #[test]
    fn the_dh_session_matches_an_independently_computed_vector() {
        let private: [u8; PRIME_LEN] = vector("server_private").try_into().unwrap();
        let negotiated = negotiate_dh(&private, &vector("client_public")).unwrap();
        let server_public = vector("server_public");
        let first = server_public.iter().position(|b| *b != 0).unwrap();
        assert_eq!(negotiated.output, server_public[first..]);
        let key = negotiated.key.key.as_ref().unwrap();
        assert_eq!(key.as_slice(), vector("aes_key").as_slice());
        let iv: [u8; IV_LEN] = vector("iv").try_into().unwrap();
        assert_eq!(encrypt_with(key, &iv, b"hunter2"), vector("ciphertext"));
        assert_eq!(
            negotiated
                .key
                .decrypt(&vector("iv"), &vector("ciphertext"))
                .unwrap()
                .as_slice(),
            b"hunter2"
        );
    }

    #[test]
    fn both_sides_of_a_dh_exchange_derive_the_same_key() {
        let client_private = vector("client_private");
        let client: [u8; PRIME_LEN] = client_private.try_into().unwrap();
        let server = negotiate(DH, &vector("client_public")).unwrap();
        let client_side = negotiate_dh(&client, &server.output).unwrap();
        let (iv, ciphertext) = server.key.encrypt(b"a secret");
        assert_eq!(
            client_side
                .key
                .decrypt(&iv, &ciphertext)
                .unwrap()
                .as_slice(),
            b"a secret"
        );
    }

    #[test]
    fn plain_sessions_pass_values_through() {
        let negotiated = negotiate(PLAIN, &[]).unwrap();
        assert!(negotiated.output.is_empty());
        assert!(negotiated.key.is_plain());
        let (params, value) = negotiated.key.encrypt(b"value");
        assert!(params.is_empty());
        assert_eq!(value, b"value");
        assert_eq!(
            negotiated.key.decrypt(&[], b"value").unwrap().as_slice(),
            b"value"
        );
    }

    #[test]
    fn unknown_algorithms_are_refused() {
        assert_eq!(
            negotiate("dh-ietf2048-sha256-aes128-cbc-pkcs7", &[]).err(),
            Some(SessionError::UnsupportedAlgorithm)
        );
    }

    #[test]
    fn degenerate_public_keys_are_refused() {
        let p_minus_one = PRIME.wrapping_sub(&U1024::ONE).to_be_bytes();
        for key in [
            vec![],
            vec![0],
            vec![1],
            p_minus_one.to_vec(),
            PRIME.to_be_bytes().to_vec(),
            vec![1; 129],
        ] {
            assert_eq!(
                negotiate(DH, &key).err(),
                Some(SessionError::InvalidPublicKey),
                "{}",
                hex::encode(&key)
            );
        }
    }

    #[test]
    fn a_wrong_iv_or_ciphertext_is_an_invalid_secret() {
        let negotiated = negotiate(DH, &vector("client_public")).unwrap();
        let (iv, ciphertext) = negotiated.key.encrypt(b"value");
        assert_eq!(
            negotiated.key.decrypt(&iv[..8], &ciphertext).err(),
            Some(SessionError::InvalidSecret)
        );
        assert_eq!(
            negotiated.key.decrypt(&iv, &ciphertext[..8]).err(),
            Some(SessionError::InvalidSecret)
        );
    }
}
