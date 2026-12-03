// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! Wrappings deliver one epoch's keys to one device: age for CLI and bridge
//! devices, HPKE (RFC 9180) for browser devices.
//!
//! A wrapping is post-quantum when only a post-quantum key opens it
//! ([`post_quantum`]): an age file whose recipient stanzas are all
//! `mlkem768x25519` (X-Wing, age's `age1pq1…`) or `mlkem768p256tag`
//! (ML-KEM-768 with P-256, `age1tagpq1…`), or an HPKE wrapping to an X-Wing
//! key. The server tells them apart from the bytes alone, so it can refuse
//! classic wrappings and delete them without opening anything.

use hpke::aead::AesGcm256;
use hpke::kdf::HkdfSha256;
use hpke::kem::{X25519HkdfSha256, XWingRejectNonContrib};
use hpke::{Deserializable, Kem as _, OpModeR, OpModeS, Serializable};
use rand_core::{CryptoRng, OsRng, RngCore};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::Error;
use crate::crypto::{EpochKeys, Key, concat};
use crate::encoding::{Bytes, Id};

/// The plaintext of a wrapping.
#[derive(Serialize, Deserialize)]
struct Plain {
    store: Id,
    epoch: u64,
    names_key: Bytes,
    data_key: Option<Bytes>,
}

impl Plain {
    fn new(store: Id, epoch: u64, keys: &EpochKeys) -> Self {
        Self {
            store,
            epoch,
            names_key: Bytes(keys.names.0.to_vec()),
            data_key: keys.data.as_ref().map(|key| Bytes(key.0.to_vec())),
        }
    }

    fn into_keys(self, store: Id, epoch: u64) -> Result<EpochKeys, Error> {
        if self.store != store || self.epoch != epoch {
            return Err(Error::Decryption);
        }
        let names = to_key(&self.names_key.0)?;
        let data = self
            .data_key
            .as_ref()
            .map(|key| to_key(&key.0))
            .transpose()?;
        Ok(EpochKeys { names, data })
    }
}

impl Drop for Plain {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.names_key.0.zeroize();
        if let Some(data) = &mut self.data_key {
            data.0.zeroize();
        }
    }
}

fn to_key(bytes: &[u8]) -> Result<Key, Error> {
    let array: [u8; 32] = bytes.try_into().map_err(|_| Error::Decryption)?;
    Ok(Key(array))
}

fn plaintext(store: Id, epoch: u64, keys: &EpochKeys) -> Result<Zeroizing<Vec<u8>>, Error> {
    Ok(Zeroizing::new(serde_json::to_vec(&Plain::new(
        store, epoch, keys,
    ))?))
}

fn parse(bytes: &[u8], store: Id, epoch: u64) -> Result<EpochKeys, Error> {
    let plain: Plain = serde_json::from_slice(bytes).map_err(|_| Error::Decryption)?;
    plain.into_keys(store, epoch)
}

/// Encrypts `keys` to an age recipient.
///
/// # Errors
///
/// Fails when age cannot encrypt to the recipient.
#[cfg(feature = "age")]
pub fn wrap_age(
    store: Id,
    epoch: u64,
    keys: &EpochKeys,
    recipient: &dyn age::Recipient,
) -> Result<Vec<u8>, Error> {
    use std::io::Write;

    let plaintext = plaintext(store, epoch, keys)?;
    let encryptor = age::Encryptor::with_recipients(std::iter::once(recipient))
        .map_err(|error| Error::Age(error.to_string()))?;
    let mut wrapped = Vec::new();
    let mut writer = encryptor
        .wrap_output(&mut wrapped)
        .map_err(|error| Error::Age(error.to_string()))?;
    writer
        .write_all(&plaintext)
        .and_then(|()| writer.finish().map(|_| ()))
        .map_err(|error| Error::Age(error.to_string()))?;
    Ok(wrapped)
}

/// Decrypts an age wrapping and checks that it is for `store` and `epoch`.
/// Callers still check the keys against the epoch's commitments.
///
/// # Errors
///
/// Fails when no identity decrypts the wrapping or it names another store
/// or epoch.
#[cfg(feature = "age")]
pub fn unwrap_age(
    store: Id,
    epoch: u64,
    wrapped: &[u8],
    identities: &[Box<dyn age::Identity>],
) -> Result<EpochKeys, Error> {
    use std::io::Read;

    let decryptor = age::Decryptor::new_buffered(wrapped).map_err(|_| Error::Decryption)?;
    let mut reader = decryptor
        .decrypt(identities.iter().map(std::ops::Deref::deref))
        .map_err(|error| match error {
            age::DecryptError::NoMatchingKeys => Error::Decryption,
            other => Error::Age(other.to_string()),
        })?;
    let mut plaintext = Zeroizing::new(Vec::with_capacity(wrapped.len()));
    reader
        .read_to_end(&mut plaintext)
        .map_err(|_| Error::Decryption)?;
    parse(&plaintext, store, epoch)
}

const HPKE_INFO: &[u8] = b"pasejo wrapping v1";
const ENCAPPED_LEN: usize = 32;
/// The HPKE info of X-Wing wrappings, which also prefixes them followed by
/// a line feed, so their format shows in the bytes.
const XWING_INFO: &[u8] = b"pasejo wrapping v2";
/// Length of an X-Wing ciphertext: the ML-KEM-768 ciphertext followed by
/// the X25519 share (draft-connolly-cfrg-xwing-kem-11, section 5.4).
pub const XWING_ENCAPPED_LEN: usize = 1120;
const AEAD_TAG_LEN: usize = 16;

/// The age file header's first line.
const AGE_MAGIC: &[u8] = b"age-encryption.org/v1\n";
/// The stanza types whose file key only a post-quantum key unwraps.
const POST_QUANTUM_STANZAS: [&str; 3] = ["mlkem768x25519", "mlkem768p256tag", "mlkem768p256tagv2"];

fn xwing_prefix() -> Vec<u8> {
    let mut prefix = XWING_INFO.to_vec();
    prefix.push(b'\n');
    prefix
}

/// Whether only a post-quantum key opens `wrapped`.
///
/// That holds for an age file whose recipient stanzas all have a post-quantum
/// type (age adds stanzas whose type ends in `-grease`, which carry no key and
/// count for nothing), or an X-Wing HPKE wrapping. Anything else counts as
/// classic, including bytes that are neither.
#[must_use]
pub fn post_quantum(wrapped: &[u8]) -> bool {
    if wrapped.starts_with(&xwing_prefix()) {
        return wrapped.len() >= xwing_prefix().len() + XWING_ENCAPPED_LEN + AEAD_TAG_LEN;
    }
    age_stanza_types(wrapped).is_some_and(|types| {
        let keyed: Vec<&str> = types
            .iter()
            .map(String::as_str)
            .filter(|kind| !kind.ends_with("-grease"))
            .collect();
        !keyed.is_empty() && keyed.iter().all(|kind| POST_QUANTUM_STANZAS.contains(kind))
    })
}

/// The types of an age file's recipient stanzas, in header order.
///
/// `None` when `wrapped` does not start with an age header. Reads the header's
/// text only; whether the stanzas are well formed is age's concern.
#[must_use]
pub fn age_stanza_types(wrapped: &[u8]) -> Option<Vec<String>> {
    let header = wrapped.strip_prefix(AGE_MAGIC)?;
    let mut types = Vec::new();
    for line in header.split(|byte| *byte == b'\n') {
        if line.starts_with(b"---") {
            return Some(types);
        }
        if let Some(stanza) = line.strip_prefix(b"-> ") {
            let kind = stanza.split(|byte| *byte == b' ').next()?;
            types.push(String::from_utf8(kind.to_vec()).ok()?);
        }
    }
    None
}

fn hpke_aad(store: Id, epoch: u64, device: Id) -> Vec<u8> {
    concat(&[store.as_bytes(), &epoch.to_be_bytes(), device.as_bytes()])
}

/// Adapts a `rand_core` 0.6 generator to the 0.10 traits HPKE takes.
struct Rng<'a, R>(&'a mut R);

impl<R: RngCore + CryptoRng> hpke::rand_core::TryRng for Rng<'_, R> {
    type Error = core::convert::Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        Ok(self.0.next_u32())
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        Ok(self.0.next_u64())
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        self.0.fill_bytes(dst);
        Ok(())
    }
}

impl<R: RngCore + CryptoRng> hpke::rand_core::TryCryptoRng for Rng<'_, R> {}

/// Seals names-only `keys` to a browser device's public key: X25519 for
/// `pasejo wrapping v1`, X-Wing for `pasejo wrapping v2`. Browser devices
/// never receive a data key, so `keys` must be names-only.
///
/// # Errors
///
/// Fails for a data key or an invalid public key.
pub fn wrap_hpke(
    store: Id,
    epoch: u64,
    device: Id,
    public_key: &[u8],
    keys: &EpochKeys,
) -> Result<Vec<u8>, Error> {
    wrap_hpke_with_rng(store, epoch, device, public_key, keys, &mut OsRng)
}

/// [`wrap_hpke`] with a caller-chosen generator, for test vectors.
///
/// # Errors
///
/// See [`wrap_hpke`].
pub fn wrap_hpke_with_rng<R: RngCore + CryptoRng>(
    store: Id,
    epoch: u64,
    device: Id,
    public_key: &[u8],
    keys: &EpochKeys,
    rng: &mut R,
) -> Result<Vec<u8>, Error> {
    if keys.data.is_some() {
        return Err(Error::Invalid(
            "browser devices receive names-only wrappings",
        ));
    }
    let plaintext = plaintext(store, epoch, keys)?;
    let aad = hpke_aad(store, epoch, device);
    match public_key.len() {
        crate::device::X25519_PUBLIC_KEY_LEN => {
            let public = <X25519HkdfSha256 as hpke::Kem>::PublicKey::from_bytes(public_key)
                .map_err(|_| Error::Invalid("hpke recipient"))?;
            let (encapped, ciphertext) =
                hpke::single_shot_seal_with_rng::<AesGcm256, HkdfSha256, X25519HkdfSha256>(
                    &OpModeS::Base,
                    &public,
                    HPKE_INFO,
                    &plaintext,
                    &aad,
                    &mut Rng(rng),
                )
                .map_err(|_| Error::Invalid("hpke seal"))?;
            let mut wrapped = encapped.to_bytes().to_vec();
            wrapped.extend_from_slice(&ciphertext);
            Ok(wrapped)
        }
        crate::device::XWING_PUBLIC_KEY_LEN => {
            let public = <XWingRejectNonContrib as hpke::Kem>::PublicKey::from_bytes(public_key)
                .map_err(|_| Error::Invalid("hpke recipient"))?;
            let (encapped, ciphertext) =
                hpke::single_shot_seal_with_rng::<AesGcm256, HkdfSha256, XWingRejectNonContrib>(
                    &OpModeS::Base,
                    &public,
                    XWING_INFO,
                    &plaintext,
                    &aad,
                    &mut Rng(rng),
                )
                .map_err(|_| Error::Invalid("hpke seal"))?;
            let mut wrapped = xwing_prefix();
            wrapped.extend_from_slice(&encapped.to_bytes());
            wrapped.extend_from_slice(&ciphertext);
            Ok(wrapped)
        }
        _ => Err(Error::Invalid("hpke recipient")),
    }
}

fn names_only(plaintext: &[u8], store: Id, epoch: u64) -> Result<EpochKeys, Error> {
    let keys = parse(plaintext, store, epoch)?;
    if keys.data.is_some() {
        return Err(Error::Decryption);
    }
    Ok(keys)
}

/// Opens an X25519 HPKE wrapping with the device's private key. Browsers do
/// this with `WebCrypto`; this implementation serves tests and vectors.
///
/// # Errors
///
/// Fails when the wrapping does not open, carries a data key, or names
/// another store or epoch.
pub fn unwrap_hpke(
    store: Id,
    epoch: u64,
    device: Id,
    private_key: &[u8; 32],
    wrapped: &[u8],
) -> Result<EpochKeys, Error> {
    let (encapped, ciphertext) = wrapped
        .split_at_checked(ENCAPPED_LEN)
        .ok_or(Error::Decryption)?;
    let private = <X25519HkdfSha256 as hpke::Kem>::PrivateKey::from_bytes(private_key)
        .map_err(|_| Error::Decryption)?;
    let encapped = <X25519HkdfSha256 as hpke::Kem>::EncappedKey::from_bytes(encapped)
        .map_err(|_| Error::Decryption)?;
    let plaintext = Zeroizing::new(
        hpke::single_shot_open::<AesGcm256, HkdfSha256, X25519HkdfSha256>(
            &OpModeR::Base,
            &private,
            &encapped,
            HPKE_INFO,
            ciphertext,
            &hpke_aad(store, epoch, device),
        )
        .map_err(|_| Error::Decryption)?,
    );
    names_only(&plaintext, store, epoch)
}

/// Opens an X-Wing HPKE wrapping with the device's 32-byte X-Wing seed.
/// Browsers do this with their split key; this implementation serves tests
/// and vectors.
///
/// # Errors
///
/// Fails when the wrapping does not open, carries a data key, or names
/// another store or epoch.
pub fn unwrap_xwing(
    store: Id,
    epoch: u64,
    device: Id,
    seed: &[u8; 32],
    wrapped: &[u8],
) -> Result<EpochKeys, Error> {
    let rest = wrapped
        .strip_prefix(xwing_prefix().as_slice())
        .ok_or(Error::Decryption)?;
    let (encapped, ciphertext) = rest
        .split_at_checked(XWING_ENCAPPED_LEN)
        .ok_or(Error::Decryption)?;
    let private = <XWingRejectNonContrib as hpke::Kem>::PrivateKey::from_bytes(seed)
        .map_err(|_| Error::Decryption)?;
    let encapped = <XWingRejectNonContrib as hpke::Kem>::EncappedKey::from_bytes(encapped)
        .map_err(|_| Error::Decryption)?;
    let plaintext = Zeroizing::new(
        hpke::single_shot_open::<AesGcm256, HkdfSha256, XWingRejectNonContrib>(
            &OpModeR::Base,
            &private,
            &encapped,
            XWING_INFO,
            ciphertext,
            &hpke_aad(store, epoch, device),
        )
        .map_err(|_| Error::Decryption)?,
    );
    names_only(&plaintext, store, epoch)
}

/// Generates an X25519 key pair for HPKE: (private, public).
#[must_use]
pub fn hpke_keypair() -> ([u8; 32], [u8; 32]) {
    let (private, public) = X25519HkdfSha256::gen_keypair_with_rng(&mut Rng(&mut OsRng));
    let mut private_bytes = [0u8; 32];
    private_bytes.copy_from_slice(&private.to_bytes());
    let mut public_bytes = [0u8; 32];
    public_bytes.copy_from_slice(&public.to_bytes());
    (private_bytes, public_bytes)
}

/// The X-Wing public key of a 32-byte seed, expanded as
/// draft-connolly-cfrg-xwing-kem-11 section 5.2 does.
#[must_use]
pub fn xwing_public_key(seed: &[u8; 32]) -> Vec<u8> {
    <XWingRejectNonContrib as hpke::Kem>::PrivateKey::from_bytes(seed).map_or_else(
        |_| Vec::new(),
        |private| {
            XWingRejectNonContrib::sk_to_pk(&private)
                .to_bytes()
                .to_vec()
        },
    )
}

/// Generates an X-Wing key for HPKE: (32-byte seed, 1216-byte public key).
#[must_use]
pub fn xwing_keypair() -> (Zeroizing<[u8; 32]>, Vec<u8>) {
    let mut seed = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(seed.as_mut());
    let public = xwing_public_key(&seed);
    (seed, public)
}

#[cfg(test)]
mod tests {
    // Classic keys stay supported next to post-quantum ones.
    #![allow(deprecated)]

    use super::*;

    #[cfg(feature = "age")]
    #[test]
    fn age_wrappings_round_trip_to_a_post_quantum_recipient() {
        let identity = age::pq::Identity::generate();
        let store = Id::random();
        let keys = EpochKeys::generate();
        let recipient = identity.to_public();
        assert!(
            crate::device::validate_recipient(
                crate::device::DeviceKind::Age,
                &recipient.to_string()
            )
            .is_ok()
        );
        let wrapped = wrap_age(store, 1, &keys, &recipient).unwrap();
        let identities: Vec<Box<dyn age::Identity>> = vec![Box::new(identity)];
        assert_eq!(unwrap_age(store, 1, &wrapped, &identities).unwrap(), keys);
    }

    #[cfg(feature = "age")]
    #[test]
    fn age_wrappings_round_trip_and_check_store_and_epoch() {
        let identity = age::x25519::Identity::generate();
        let recipient = identity.to_public();
        let store = Id::random();
        let keys = EpochKeys::generate();
        let wrapped = wrap_age(store, 2, &keys, &recipient).unwrap();
        let identities: Vec<Box<dyn age::Identity>> = vec![Box::new(identity)];
        assert_eq!(unwrap_age(store, 2, &wrapped, &identities).unwrap(), keys);
        assert_eq!(
            unwrap_age(store, 3, &wrapped, &identities),
            Err(Error::Decryption)
        );
        assert_eq!(
            unwrap_age(Id::random(), 2, &wrapped, &identities),
            Err(Error::Decryption)
        );
        let stranger: Vec<Box<dyn age::Identity>> =
            vec![Box::new(age::x25519::Identity::generate())];
        assert_eq!(
            unwrap_age(store, 2, &wrapped, &stranger),
            Err(Error::Decryption)
        );
    }

    #[cfg(feature = "age")]
    #[test]
    fn age_wrappings_carry_names_only_keys() {
        let identity = age::x25519::Identity::generate();
        let store = Id::random();
        let keys = EpochKeys::generate().names_only();
        let wrapped = wrap_age(store, 0, &keys, &identity.to_public()).unwrap();
        let identities: Vec<Box<dyn age::Identity>> = vec![Box::new(identity)];
        assert_eq!(unwrap_age(store, 0, &wrapped, &identities).unwrap(), keys);
    }

    #[test]
    fn hpke_wrappings_round_trip_for_the_named_device() {
        let (private, public) = hpke_keypair();
        let (store, device) = (Id::random(), Id::random());
        let keys = EpochKeys::generate().names_only();
        let wrapped = wrap_hpke(store, 1, device, &public, &keys).unwrap();
        assert_eq!(
            unwrap_hpke(store, 1, device, &private, &wrapped).unwrap(),
            keys
        );
        assert!(unwrap_hpke(store, 1, Id::random(), &private, &wrapped).is_err());
        assert!(unwrap_hpke(store, 2, device, &private, &wrapped).is_err());
        let (other, _) = hpke_keypair();
        assert!(unwrap_hpke(store, 1, device, &other, &wrapped).is_err());
        assert!(unwrap_hpke(store, 1, device, &private, &wrapped[..20]).is_err());
    }

    #[test]
    fn x_wing_wrappings_round_trip_for_the_named_device() {
        let (seed, public) = xwing_keypair();
        assert_eq!(public.len(), crate::device::XWING_PUBLIC_KEY_LEN);
        let (store, device) = (Id::random(), Id::random());
        let keys = EpochKeys::generate().names_only();
        let wrapped = wrap_hpke(store, 1, device, &public, &keys).unwrap();
        assert!(wrapped.starts_with(b"pasejo wrapping v2\n"));
        assert!(post_quantum(&wrapped));
        assert_eq!(
            unwrap_xwing(store, 1, device, &seed, &wrapped).unwrap(),
            keys
        );
        assert!(unwrap_xwing(store, 1, Id::random(), &seed, &wrapped).is_err());
        assert!(unwrap_xwing(store, 2, device, &seed, &wrapped).is_err());
        let (other, _) = xwing_keypair();
        assert!(unwrap_xwing(store, 1, device, &other, &wrapped).is_err());
        assert!(unwrap_xwing(store, 1, device, &seed, &wrapped[..1200]).is_err());
        assert!(!post_quantum(&wrapped[..1100]));
    }

    #[test]
    fn x25519_hpke_wrappings_are_classic() {
        let (_, public) = hpke_keypair();
        let keys = EpochKeys::generate().names_only();
        let wrapped = wrap_hpke(Id::random(), 0, Id::random(), &public, &keys).unwrap();
        assert!(!post_quantum(&wrapped));
        assert!(wrap_hpke(Id::random(), 0, Id::random(), &[7; 100], &keys).is_err());
    }

    #[cfg(feature = "age")]
    #[test]
    fn the_x_wing_public_key_matches_the_one_age_derives_from_the_seed() {
        use age::secrecy::ExposeSecret;
        let identity = age::pq::Identity::generate();
        let text = identity.to_string();
        let (_, data) = bech32::decode(text.expose_secret()).unwrap();
        let seed: [u8; 32] = data.try_into().unwrap();
        // The recipient is longer than the checksum's code length, so its
        // data part is read without checking the checksum; age checked it.
        let recipient = identity.to_public().to_string();
        let unchecked = bech32::primitives::decode::UncheckedHrpstring::new(&recipient).unwrap();
        assert_eq!(unchecked.hrp().as_str(), "age1pq");
        let public: Vec<u8> = unchecked
            .remove_checksum::<bech32::Bech32>()
            .byte_iter()
            .collect();
        assert_eq!(xwing_public_key(&seed), public);
    }

    #[cfg(feature = "age")]
    #[test]
    fn age_wrappings_to_post_quantum_recipients_are_post_quantum() {
        let store = Id::random();
        let keys = EpochKeys::generate();
        let pq = age::pq::Identity::generate();
        let wrapped = wrap_age(store, 0, &keys, &pq.to_public()).unwrap();
        let types = age_stanza_types(&wrapped).unwrap();
        assert!(types.iter().any(|kind| kind == "mlkem768x25519"));
        assert!(post_quantum(&wrapped));
        let classic = wrap_age(
            store,
            0,
            &keys,
            &age::x25519::Identity::generate().to_public(),
        )
        .unwrap();
        assert!(!post_quantum(&classic));
        assert!(!post_quantum(b"not a wrapping"));
    }

    #[test]
    fn stanza_types_decide_and_grease_counts_for_nothing() {
        let header = |stanzas: &str| format!("age-encryption.org/v1\n{stanzas}--- mac\npayload");
        let pq = header("-> mlkem768x25519 enc\nbody\n-> x-grease a b\n\n");
        assert!(post_quantum(pq.as_bytes()));
        let tagged = header("-> mlkem768p256tagv2 tag enc\nbody\n");
        assert!(post_quantum(tagged.as_bytes()));
        let mixed = header("-> mlkem768x25519 enc\nbody\n-> X25519 share\nbody\n");
        assert!(!post_quantum(mixed.as_bytes()));
        let grease_only = header("-> x-grease\n\n");
        assert!(!post_quantum(grease_only.as_bytes()));
        assert!(!post_quantum(
            b"age-encryption.org/v1\n-> mlkem768x25519 enc\n"
        ));
        assert_eq!(
            age_stanza_types(header("-> piv-p256 tag share\nbody\n").as_bytes()),
            Some(vec!["piv-p256".to_owned()])
        );
    }

    #[test]
    fn browser_devices_never_receive_a_data_key() {
        let (_, public) = hpke_keypair();
        assert!(
            wrap_hpke(
                Id::random(),
                0,
                Id::random(),
                &public,
                &EpochKeys::generate()
            )
            .is_err()
        );
    }
}
