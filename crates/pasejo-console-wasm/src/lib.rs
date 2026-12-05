// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! The ML-KEM-768 half of the browser console's X-Wing device key
//! (draft-connolly-cfrg-xwing-kem-11), compiled to WebAssembly because
//! browsers offer no ML-KEM in `WebCrypto` yet.
//!
//! The console splits its X-Wing key the way the mobile core does: the
//! X25519 half is a non-extractable `WebCrypto` key, and the ML-KEM-768 half
//! is a 64-byte seed sealed by a non-extractable `WebCrypto` AES-GCM key.
//! Script computes the X25519 share itself; this module expands the seed,
//! decapsulates the ML-KEM-768 ciphertext and computes the draft's
//! combiner, because `WebCrypto` has no SHA3 either.
//!
//! The module has no imports and no allocator. Script and module exchange
//! bytes through one static buffer: script writes the inputs at the offsets
//! below, calls an export, reads the output, then calls [`wipe`].
//!
//! | Range       | [`public_key`]   | [`decapsulate`]  |
//! |-------------|------------------|------------------|
//! | 0..64       | seed (in)        | seed (in)        |
//! | 64..1248    | `pk_M` (out)     | -                |
//! | 64..1152    | -                | `ct_M` (in)      |
//! | 1152..1184  | -                | `ss_X` (in)      |
//! | 1184..1216  | -                | `ct_X` (in)      |
//! | 1216..1248  | -                | `pk_X` (in)      |
//! | 1248..1280  | -                | `ss` (out)       |
//!
//! It also verifies the ML-DSA-65 half of hybrid signatures (FIPS 204,
//! algorithm 3, with the context string of RFC 10073's
//! `id-MLDSA65-Ed25519-SHA512`), which `WebCrypto` lacks as well. Script
//! builds the message representative `M'` with `WebCrypto`'s SHA-512 and
//! writes key, signature and `M'` into a second buffer, [`verify_buffer`]:
//!
//! | Range        | [`verify_ml_dsa`]      |
//! |--------------|------------------------|
//! | 0..1952      | public key (in)        |
//! | 1952..5261   | signature (in)         |
//! | 5261..5643   | `M'` (in, `len` bytes) |
//!
//! Browser devices sign hybrid too. Their ML-DSA-65 key is a 32-byte seed
//! (FIPS 204, algorithm 6) that script keeps sealed by a non-extractable
//! `WebCrypto` key and writes into a third buffer, [`sign_buffer`], only for
//! one call. Signing is hedged: script draws `rnd` from
//! `crypto.getRandomValues` (FIPS 204, algorithm 2, line 5).
//!
//! | Range       | [`ml_dsa_public_key`] | [`sign_ml_dsa`]        |
//! |-------------|-----------------------|------------------------|
//! | 0..32       | seed (in)             | seed (in)              |
//! | 32..64      | -                     | `rnd` (in)             |
//! | 64..446     | -                     | `M'` (in, `len` bytes) |
//! | 446..2398   | public key (out)      | -                      |
//! | 446..3755   | -                     | signature (out)        |
//!
//! The composite signatures of RFC 10073's `id-MLDSA87-ECDSA-P384-SHA512`
//! carry an ML-DSA-87 half with that algorithm's label as context string.
//! Their ECDSA P-384 half is `WebCrypto`'s; the ML-DSA-87 half has buffers of
//! its own, laid out as the ML-DSA-65 ones. [`verify87_buffer`]:
//!
//! | Range        | [`verify_ml_dsa87`]    |
//! |--------------|------------------------|
//! | 0..2592      | public key (in)        |
//! | 2592..7219   | signature (in)         |
//! | 7219..7604   | `M'` (in, `len` bytes) |
//!
//! and [`sign87_buffer`]:
//!
//! | Range       | [`ml_dsa87_public_key`] | [`sign_ml_dsa87`]      |
//! |-------------|-------------------------|------------------------|
//! | 0..32       | seed (in)               | seed (in)              |
//! | 32..64      | -                       | `rnd` (in)             |
//! | 64..449     | -                       | `M'` (in, `len` bytes) |
//! | 449..3041   | public key (out)        | -                      |
//! | 449..5076   | -                       | signature (out)        |
//!
//! [`wipe`] zeroes the exchange buffer and both signing buffers.

#![cfg_attr(target_arch = "wasm32", no_std)]

use core::cell::UnsafeCell;

use ml_dsa::{EncodedVerifyingKey, MlDsa65, MlDsa87, SigningKey, VerifyingKey};
use ml_kem::kem::{Decapsulate, KeyExport};
use ml_kem::{Ciphertext, DecapsulationKey, MlKem768, Seed};
use sha3::{Digest, Sha3_256};
use zeroize::Zeroize;

/// Length of the ML-KEM-768 seed `d || z`.
pub const SEED_LEN: usize = 64;
/// Length of the ML-KEM-768 encapsulation key.
pub const MLKEM_PUBLIC_LEN: usize = 1184;
/// Length of the ML-KEM-768 ciphertext.
pub const MLKEM_CIPHERTEXT_LEN: usize = 1088;
const SHARE_LEN: usize = 32;

const SEED: usize = 0;
const PUBLIC: usize = SEED + SEED_LEN;
const CT_M: usize = SEED + SEED_LEN;
const SS_X: usize = CT_M + MLKEM_CIPHERTEXT_LEN;
const CT_X: usize = SS_X + SHARE_LEN;
const PK_X: usize = CT_X + SHARE_LEN;
const SS: usize = PK_X + SHARE_LEN;
/// Length of the exchange buffer.
pub const BUFFER_LEN: usize = SS + SHARE_LEN;

/// The X-Wing label, `\.//^\`.
const XWING_LABEL: &[u8] = b"\\.//^\\";

/// Status codes the exports return.
const OK: i32 = 0;
const INVALID: i32 = 1;

/// Length of an ML-DSA-65 public key.
pub const MLDSA_PUBLIC_LEN: usize = 1952;
/// Length of an ML-DSA-65 signature.
pub const MLDSA_SIGNATURE_LEN: usize = 3309;
/// Longest `M'`: prefix, label, context length, a 255-byte context and a
/// SHA-512 digest.
pub const MLDSA_MESSAGE_LEN: usize = 32 + 30 + 1 + 255 + 64;
const VERIFY_SIGNATURE: usize = MLDSA_PUBLIC_LEN;
const VERIFY_MESSAGE: usize = VERIFY_SIGNATURE + MLDSA_SIGNATURE_LEN;
/// Length of the verification buffer.
pub const VERIFY_BUFFER_LEN: usize = VERIFY_MESSAGE + MLDSA_MESSAGE_LEN;
/// ML-DSA's context string: the label of `id-MLDSA65-Ed25519-SHA512`.
const COMPOSITE_LABEL: &[u8] = b"COMPSIG-MLDSA65-Ed25519-SHA512";

struct VerifyBuffer(UnsafeCell<[u8; VERIFY_BUFFER_LEN]>);

// SAFETY: as for `Buffer`.
unsafe impl Sync for VerifyBuffer {}

static VERIFY: VerifyBuffer = VerifyBuffer(UnsafeCell::new([0; VERIFY_BUFFER_LEN]));

/// Where the verification buffer starts in linear memory.
#[unsafe(no_mangle)]
pub extern "C" fn verify_buffer() -> *mut u8 {
    VERIFY.0.get().cast()
}

/// Length of the verification buffer, so script can check the layout.
#[unsafe(no_mangle)]
pub const extern "C" fn verify_buffer_len() -> usize {
    VERIFY_BUFFER_LEN
}

/// Verifies the ML-DSA-65 signature in the verification buffer over its
/// first `len` message bytes. Returns `OK` only for a valid signature.
#[unsafe(no_mangle)]
pub extern "C" fn verify_ml_dsa(len: usize) -> i32 {
    if len > MLDSA_MESSAGE_LEN {
        return INVALID;
    }
    // SAFETY: the exports never call each other.
    let buffer = unsafe { &*VERIFY.0.get() };
    if verify_ml_dsa_in(buffer, len) {
        OK
    } else {
        INVALID
    }
}

fn verify_ml_dsa_in(buffer: &[u8; VERIFY_BUFFER_LEN], len: usize) -> bool {
    let Ok(encoded) = EncodedVerifyingKey::<MlDsa65>::try_from(&buffer[..VERIFY_SIGNATURE]) else {
        return false;
    };
    let key = VerifyingKey::<MlDsa65>::decode(&encoded);
    let Ok(signature) =
        ml_dsa::Signature::<MlDsa65>::try_from(&buffer[VERIFY_SIGNATURE..VERIFY_MESSAGE])
    else {
        return false;
    };
    key.verify_with_context(
        &buffer[VERIFY_MESSAGE..VERIFY_MESSAGE + len],
        COMPOSITE_LABEL,
        &signature,
    )
}

/// Length of an ML-DSA seed.
pub const MLDSA_SEED_LEN: usize = 32;
const SIGN_RND: usize = MLDSA_SEED_LEN;
const SIGN_MESSAGE: usize = SIGN_RND + 32;
const SIGN_OUTPUT: usize = SIGN_MESSAGE + MLDSA_MESSAGE_LEN;
/// Length of the signing buffer.
pub const SIGN_BUFFER_LEN: usize = SIGN_OUTPUT + MLDSA_SIGNATURE_LEN;

struct SignBuffer(UnsafeCell<[u8; SIGN_BUFFER_LEN]>);

// SAFETY: as for `Buffer`.
unsafe impl Sync for SignBuffer {}

static SIGN: SignBuffer = SignBuffer(UnsafeCell::new([0; SIGN_BUFFER_LEN]));

fn with_sign_buffer<T>(action: impl FnOnce(&mut [u8; SIGN_BUFFER_LEN]) -> T) -> T {
    // SAFETY: the exports never call each other, so no other reference to
    // the buffer exists while `action` runs.
    action(unsafe { &mut *SIGN.0.get() })
}

/// Where the signing buffer starts in linear memory.
#[unsafe(no_mangle)]
pub extern "C" fn sign_buffer() -> *mut u8 {
    SIGN.0.get().cast()
}

/// Length of the signing buffer, so script can check the layout.
#[unsafe(no_mangle)]
pub const extern "C" fn sign_buffer_len() -> usize {
    SIGN_BUFFER_LEN
}

fn ml_dsa_key(buffer: &[u8; SIGN_BUFFER_LEN]) -> SigningKey<MlDsa65> {
    let mut seed = ml_dsa::Seed::default();
    seed.copy_from_slice(&buffer[..MLDSA_SEED_LEN]);
    let key = SigningKey::<MlDsa65>::from_seed(&seed);
    seed.zeroize();
    key
}

/// Writes the ML-DSA-65 public key of the seed in the signing buffer.
#[unsafe(no_mangle)]
pub extern "C" fn ml_dsa_public_key() -> i32 {
    with_sign_buffer(|buffer| {
        let key = ml_dsa_key(buffer);
        buffer[SIGN_OUTPUT..SIGN_OUTPUT + MLDSA_PUBLIC_LEN]
            .copy_from_slice(&key.expanded_key().verifying_key().encode());
        OK
    })
}

/// Signs the first `len` message bytes of the signing buffer with the seed's
/// ML-DSA-65 key, the composite label as context string and the buffer's
/// `rnd`, and writes the signature.
#[unsafe(no_mangle)]
pub extern "C" fn sign_ml_dsa(len: usize) -> i32 {
    if len > MLDSA_MESSAGE_LEN {
        return INVALID;
    }
    with_sign_buffer(|buffer| {
        let key = ml_dsa_key(buffer);
        let mut rnd = ml_dsa::B32::default();
        rnd.copy_from_slice(&buffer[SIGN_RND..SIGN_MESSAGE]);
        // ML-DSA.Sign builds 0x00 ‖ len(ctx) ‖ ctx ‖ M before
        // ML-DSA.Sign_internal (FIPS 204, algorithm 2, line 10).
        #[allow(clippy::cast_possible_truncation)]
        let header = [0, COMPOSITE_LABEL.len() as u8];
        let signature = key.expanded_key().sign_internal(
            &[
                &header,
                COMPOSITE_LABEL,
                &buffer[SIGN_MESSAGE..SIGN_MESSAGE + len],
            ],
            &rnd,
        );
        rnd.zeroize();
        buffer[SIGN_OUTPUT..SIGN_OUTPUT + MLDSA_SIGNATURE_LEN].copy_from_slice(&signature.encode());
        OK
    })
}

/// Length of an ML-DSA-87 public key.
pub const MLDSA87_PUBLIC_LEN: usize = 2592;
/// Length of an ML-DSA-87 signature.
pub const MLDSA87_SIGNATURE_LEN: usize = 4627;
/// Longest composite `M'`: prefix, label, context length, a 255-byte context
/// and a SHA-512 digest.
pub const MLDSA87_MESSAGE_LEN: usize = 32 + 33 + 1 + 255 + 64;
/// ML-DSA-87's context string: the label of `id-MLDSA87-ECDSA-P384-SHA512`.
const COMPOSITE87_LABEL: &[u8] = b"COMPSIG-MLDSA87-ECDSA-P384-SHA512";
const VERIFY87_SIGNATURE: usize = MLDSA87_PUBLIC_LEN;
const VERIFY87_MESSAGE: usize = VERIFY87_SIGNATURE + MLDSA87_SIGNATURE_LEN;
/// Length of the ML-DSA-87 verification buffer.
pub const VERIFY87_BUFFER_LEN: usize = VERIFY87_MESSAGE + MLDSA87_MESSAGE_LEN;
const SIGN87_RND: usize = MLDSA_SEED_LEN;
const SIGN87_MESSAGE: usize = SIGN87_RND + 32;
const SIGN87_OUTPUT: usize = SIGN87_MESSAGE + MLDSA87_MESSAGE_LEN;
/// Length of the ML-DSA-87 signing buffer.
pub const SIGN87_BUFFER_LEN: usize = SIGN87_OUTPUT + MLDSA87_SIGNATURE_LEN;

struct Verify87Buffer(UnsafeCell<[u8; VERIFY87_BUFFER_LEN]>);

// SAFETY: as for `Buffer`.
unsafe impl Sync for Verify87Buffer {}

static VERIFY87: Verify87Buffer = Verify87Buffer(UnsafeCell::new([0; VERIFY87_BUFFER_LEN]));

/// Where the ML-DSA-87 verification buffer starts in linear memory.
#[unsafe(no_mangle)]
pub extern "C" fn verify87_buffer() -> *mut u8 {
    VERIFY87.0.get().cast()
}

/// Length of the ML-DSA-87 verification buffer, so script can check the
/// layout.
#[unsafe(no_mangle)]
pub const extern "C" fn verify87_buffer_len() -> usize {
    VERIFY87_BUFFER_LEN
}

/// Verifies the ML-DSA-87 signature in the ML-DSA-87 verification buffer
/// over its first `len` message bytes, with the composite label as context
/// string. Returns `OK` only for a valid signature.
#[unsafe(no_mangle)]
pub extern "C" fn verify_ml_dsa87(len: usize) -> i32 {
    if len > MLDSA87_MESSAGE_LEN {
        return INVALID;
    }
    // SAFETY: the exports never call each other.
    let buffer = unsafe { &*VERIFY87.0.get() };
    if verify_ml_dsa87_in(buffer, len) {
        OK
    } else {
        INVALID
    }
}

fn verify_ml_dsa87_in(buffer: &[u8; VERIFY87_BUFFER_LEN], len: usize) -> bool {
    let Ok(encoded) = EncodedVerifyingKey::<MlDsa87>::try_from(&buffer[..VERIFY87_SIGNATURE])
    else {
        return false;
    };
    let key = VerifyingKey::<MlDsa87>::decode(&encoded);
    let Ok(signature) =
        ml_dsa::Signature::<MlDsa87>::try_from(&buffer[VERIFY87_SIGNATURE..VERIFY87_MESSAGE])
    else {
        return false;
    };
    key.verify_with_context(
        &buffer[VERIFY87_MESSAGE..VERIFY87_MESSAGE + len],
        COMPOSITE87_LABEL,
        &signature,
    )
}

struct Sign87Buffer(UnsafeCell<[u8; SIGN87_BUFFER_LEN]>);

// SAFETY: as for `Buffer`.
unsafe impl Sync for Sign87Buffer {}

static SIGN87: Sign87Buffer = Sign87Buffer(UnsafeCell::new([0; SIGN87_BUFFER_LEN]));

fn with_sign87_buffer<T>(action: impl FnOnce(&mut [u8; SIGN87_BUFFER_LEN]) -> T) -> T {
    // SAFETY: the exports never call each other, so no other reference to
    // the buffer exists while `action` runs.
    action(unsafe { &mut *SIGN87.0.get() })
}

/// Where the ML-DSA-87 signing buffer starts in linear memory.
#[unsafe(no_mangle)]
pub extern "C" fn sign87_buffer() -> *mut u8 {
    SIGN87.0.get().cast()
}

/// Length of the ML-DSA-87 signing buffer, so script can check the layout.
#[unsafe(no_mangle)]
pub const extern "C" fn sign87_buffer_len() -> usize {
    SIGN87_BUFFER_LEN
}

fn ml_dsa87_key(buffer: &[u8; SIGN87_BUFFER_LEN]) -> SigningKey<MlDsa87> {
    let mut seed = ml_dsa::Seed::default();
    seed.copy_from_slice(&buffer[..MLDSA_SEED_LEN]);
    let key = SigningKey::<MlDsa87>::from_seed(&seed);
    seed.zeroize();
    key
}

/// Writes the ML-DSA-87 public key of the seed in the ML-DSA-87 signing
/// buffer.
#[unsafe(no_mangle)]
pub extern "C" fn ml_dsa87_public_key() -> i32 {
    with_sign87_buffer(|buffer| {
        let key = ml_dsa87_key(buffer);
        buffer[SIGN87_OUTPUT..SIGN87_OUTPUT + MLDSA87_PUBLIC_LEN]
            .copy_from_slice(&key.expanded_key().verifying_key().encode());
        OK
    })
}

/// Signs the first `len` message bytes of the ML-DSA-87 signing buffer with
/// the seed's ML-DSA-87 key, the composite label as context string and the
/// buffer's `rnd`, and writes the signature.
#[unsafe(no_mangle)]
pub extern "C" fn sign_ml_dsa87(len: usize) -> i32 {
    if len > MLDSA87_MESSAGE_LEN {
        return INVALID;
    }
    with_sign87_buffer(|buffer| {
        let key = ml_dsa87_key(buffer);
        let mut rnd = ml_dsa::B32::default();
        rnd.copy_from_slice(&buffer[SIGN87_RND..SIGN87_MESSAGE]);
        // ML-DSA.Sign builds 0x00 ‖ len(ctx) ‖ ctx ‖ M before
        // ML-DSA.Sign_internal (FIPS 204, algorithm 2, line 10).
        #[allow(clippy::cast_possible_truncation)]
        let header = [0, COMPOSITE87_LABEL.len() as u8];
        let signature = key.expanded_key().sign_internal(
            &[
                &header,
                COMPOSITE87_LABEL,
                &buffer[SIGN87_MESSAGE..SIGN87_MESSAGE + len],
            ],
            &rnd,
        );
        rnd.zeroize();
        buffer[SIGN87_OUTPUT..SIGN87_OUTPUT + MLDSA87_SIGNATURE_LEN]
            .copy_from_slice(&signature.encode());
        OK
    })
}

struct Buffer(UnsafeCell<[u8; BUFFER_LEN]>);

// SAFETY: WebAssembly runs the module on one thread, and native callers go
// through `with_buffer`, which tests serialize.
unsafe impl Sync for Buffer {}

static BUFFER: Buffer = Buffer(UnsafeCell::new([0; BUFFER_LEN]));

fn with_buffer<T>(action: impl FnOnce(&mut [u8; BUFFER_LEN]) -> T) -> T {
    // SAFETY: the exports never call each other, so no other reference to
    // the buffer exists while `action` runs.
    action(unsafe { &mut *BUFFER.0.get() })
}

/// Where the exchange buffer starts in linear memory.
#[unsafe(no_mangle)]
pub extern "C" fn buffer() -> *mut u8 {
    BUFFER.0.get().cast()
}

/// Length of the exchange buffer, so script can check the layout it expects.
#[unsafe(no_mangle)]
#[allow(clippy::cast_possible_truncation, clippy::cast_possible_wrap)]
pub const extern "C" fn buffer_len() -> i32 {
    BUFFER_LEN as i32
}

/// Writes the ML-KEM-768 encapsulation key of the seed.
#[unsafe(no_mangle)]
pub extern "C" fn public_key() -> i32 {
    with_buffer(|buffer| {
        let key = decapsulation_key(buffer);
        buffer[PUBLIC..PUBLIC + MLKEM_PUBLIC_LEN]
            .copy_from_slice(&key.encapsulation_key().to_bytes());
        OK
    })
}

/// Writes the X-Wing shared secret: the ML-KEM-768 shared secret of `ct_M`
/// combined with the X25519 share script computed.
///
/// Refuses an all-zero X25519 secret, as `XWingRejectNonContrib` does.
#[unsafe(no_mangle)]
pub extern "C" fn decapsulate() -> i32 {
    with_buffer(|buffer| {
        if buffer[SS_X..SS_X + SHARE_LEN].iter().all(|byte| *byte == 0) {
            return INVALID;
        }
        let Ok(ciphertext) = Ciphertext::<MlKem768>::try_from(&buffer[CT_M..SS_X]) else {
            return INVALID;
        };
        let key = decapsulation_key(buffer);
        let mut ss_m = key.decapsulate(&ciphertext);
        let mut hash = Sha3_256::new();
        hash.update(ss_m.as_slice());
        hash.update(&buffer[SS_X..CT_X]);
        hash.update(&buffer[CT_X..PK_X]);
        hash.update(&buffer[PK_X..SS]);
        hash.update(XWING_LABEL);
        ss_m.zeroize();
        buffer[SS..SS + SHARE_LEN].copy_from_slice(&hash.finalize());
        OK
    })
}

/// Zeroes the exchange buffer and both signing buffers.
#[unsafe(no_mangle)]
pub extern "C" fn wipe() {
    with_buffer(Zeroize::zeroize);
    with_sign_buffer(Zeroize::zeroize);
    with_sign87_buffer(Zeroize::zeroize);
}

fn decapsulation_key(buffer: &[u8; BUFFER_LEN]) -> DecapsulationKey<MlKem768> {
    let mut seed = Seed::default();
    seed.copy_from_slice(&buffer[SEED..SEED + SEED_LEN]);
    let key = DecapsulationKey::<MlKem768>::from_seed(seed);
    seed.zeroize();
    key
}

#[cfg(target_arch = "wasm32")]
#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    core::arch::wasm32::unreachable()
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use std::sync::Mutex;

    use hpke::kem::XWingRejectNonContrib;
    use hpke::{Deserializable, Kem, Serializable};
    use x25519_dalek::{PublicKey, StaticSecret};

    use super::*;

    static SERIAL: Mutex<()> = Mutex::new(());

    fn write(offset: usize, bytes: &[u8]) {
        with_buffer(|buffer| buffer[offset..offset + bytes.len()].copy_from_slice(bytes));
    }

    fn read(offset: usize, len: usize) -> Vec<u8> {
        with_buffer(|buffer| buffer[offset..offset + len].to_vec())
    }

    /// A split key: (ML-KEM seed, X25519 secret, X-Wing public key).
    fn split(byte: u8) -> ([u8; SEED_LEN], StaticSecret, Vec<u8>) {
        let seed = [byte; SEED_LEN];
        let secret = StaticSecret::from([byte.wrapping_add(1); 32]);
        write(SEED, &seed);
        assert_eq!(public_key(), OK);
        let mut public = read(PUBLIC, MLKEM_PUBLIC_LEN);
        public.extend_from_slice(PublicKey::from(&secret).as_bytes());
        wipe();
        (seed, secret, public)
    }

    fn decapsulate_with(
        seed: &[u8],
        secret: &StaticSecret,
        public: &[u8],
        ciphertext: &[u8],
    ) -> (i32, Vec<u8>) {
        let (ct_m, ct_x) = ciphertext.split_at(MLKEM_CIPHERTEXT_LEN);
        let share: [u8; 32] = ct_x.try_into().unwrap();
        let ss_x = secret.diffie_hellman(&PublicKey::from(share));
        write(SEED, seed);
        write(CT_M, ct_m);
        write(SS_X, ss_x.as_bytes());
        write(CT_X, ct_x);
        write(PK_X, &public[MLKEM_PUBLIC_LEN..]);
        let status = decapsulate();
        let secret = read(SS, SHARE_LEN);
        wipe();
        (status, secret)
    }

    #[test]
    fn the_layout_fits_the_buffer() {
        assert_eq!(BUFFER_LEN, 1280);
        assert_eq!(PK_X + SHARE_LEN, SS);
        assert_eq!(buffer_len(), 1280);
    }

    #[test]
    fn a_split_key_decapsulates_what_hpke_encapsulated_to_its_public_key() {
        let _serial = SERIAL.lock().unwrap();
        let (seed, secret, public) = split(7);
        let recipient = <XWingRejectNonContrib as Kem>::PublicKey::from_bytes(&public).unwrap();
        let (shared, encapped) = XWingRejectNonContrib::encap(&recipient, None).unwrap();
        let (status, decapsulated) =
            decapsulate_with(&seed, &secret, &public, &encapped.to_bytes());
        assert_eq!(status, OK);
        assert_eq!(decapsulated, shared.0.to_vec());
    }

    #[test]
    fn another_seed_derives_another_secret() {
        let _serial = SERIAL.lock().unwrap();
        let (_, secret, public) = split(7);
        let recipient = <XWingRejectNonContrib as Kem>::PublicKey::from_bytes(&public).unwrap();
        let (shared, encapped) = XWingRejectNonContrib::encap(&recipient, None).unwrap();
        let (status, decapsulated) =
            decapsulate_with(&[8; SEED_LEN], &secret, &public, &encapped.to_bytes());
        assert_eq!(status, OK);
        assert_ne!(decapsulated, shared.0.to_vec());
    }

    #[test]
    fn an_all_zero_share_is_refused_and_wipe_clears_the_buffer() {
        let _serial = SERIAL.lock().unwrap();
        write(SEED, &[7; SEED_LEN]);
        write(SS_X, &[0; SHARE_LEN]);
        assert_eq!(decapsulate(), INVALID);
        wipe();
        assert!(read(0, BUFFER_LEN).iter().all(|byte| *byte == 0));
    }

    #[test]
    fn ml_dsa_signatures_of_the_protocol_verify_and_tampered_ones_do_not() {
        use pasejo_protocol::hybrid::{MlDsaKey, message};

        let key = MlDsaKey::from_seed(&[5; 32]);
        let representative = message(b"pasejo:checkpoint/v1", b"payload");
        let signature = key.sign(&representative);
        let mut buffer = [0; super::VERIFY_BUFFER_LEN];
        buffer[..super::VERIFY_SIGNATURE].copy_from_slice(&key.public_key());
        buffer[super::VERIFY_SIGNATURE..super::VERIFY_MESSAGE].copy_from_slice(&signature);
        buffer[super::VERIFY_MESSAGE..super::VERIFY_MESSAGE + representative.len()]
            .copy_from_slice(&representative);
        assert!(super::verify_ml_dsa_in(&buffer, representative.len()));
        assert!(!super::verify_ml_dsa_in(&buffer, representative.len() - 1));
        buffer[super::VERIFY_MESSAGE] ^= 1;
        assert!(!super::verify_ml_dsa_in(&buffer, representative.len()));
    }

    fn sign_with_buffer(seed: &[u8; 32], rnd: &[u8; 32], message: &[u8]) -> (Vec<u8>, Vec<u8>) {
        with_sign_buffer(|buffer| {
            buffer[..32].copy_from_slice(seed);
            buffer[super::SIGN_RND..super::SIGN_MESSAGE].copy_from_slice(rnd);
            buffer[super::SIGN_MESSAGE..super::SIGN_MESSAGE + message.len()]
                .copy_from_slice(message);
        });
        assert_eq!(ml_dsa_public_key(), OK);
        let public = with_sign_buffer(|buffer| {
            buffer[super::SIGN_OUTPUT..super::SIGN_OUTPUT + MLDSA_PUBLIC_LEN].to_vec()
        });
        assert_eq!(sign_ml_dsa(message.len()), OK);
        let signature = with_sign_buffer(|buffer| {
            buffer[super::SIGN_OUTPUT..super::SIGN_OUTPUT + MLDSA_SIGNATURE_LEN].to_vec()
        });
        (public, signature)
    }

    #[test]
    fn the_signing_layout_fits_the_buffer() {
        assert_eq!(
            SIGN_BUFFER_LEN,
            32 + 32 + MLDSA_MESSAGE_LEN + MLDSA_SIGNATURE_LEN
        );
        assert_eq!(sign_buffer_len(), SIGN_BUFFER_LEN);
        assert_eq!(sign_ml_dsa(MLDSA_MESSAGE_LEN + 1), INVALID);
    }

    #[test]
    fn the_module_signs_as_the_protocol_does() {
        use pasejo_protocol::hybrid::{MlDsaKey, message, verify_ml_dsa};

        let _serial = SERIAL.lock().unwrap();
        let seed = [9; 32];
        let representative = message(b"pasejo:log-entry/v1", b"payload");
        let (public, signature) = sign_with_buffer(&seed, &[0; 32], &representative);
        let key = MlDsaKey::from_seed(&seed);
        assert_eq!(public, key.public_key());
        assert_eq!(signature, key.sign_with(&representative, &[0; 32]));
        verify_ml_dsa(&public, &representative, &signature).unwrap();

        let (_, hedged) = sign_with_buffer(&seed, &[1; 32], &representative);
        assert_ne!(hedged, signature);
        verify_ml_dsa(&public, &representative, &hedged).unwrap();

        wipe();
        with_sign_buffer(|buffer| assert!(buffer.iter().all(|byte| *byte == 0)));
    }

    fn sign87_with_buffer(seed: &[u8; 32], rnd: &[u8; 32], message: &[u8]) -> (Vec<u8>, Vec<u8>) {
        with_sign87_buffer(|buffer| {
            buffer[..32].copy_from_slice(seed);
            buffer[super::SIGN87_RND..super::SIGN87_MESSAGE].copy_from_slice(rnd);
            buffer[super::SIGN87_MESSAGE..super::SIGN87_MESSAGE + message.len()]
                .copy_from_slice(message);
        });
        assert_eq!(ml_dsa87_public_key(), OK);
        let public = with_sign87_buffer(|buffer| {
            buffer[super::SIGN87_OUTPUT..super::SIGN87_OUTPUT + MLDSA87_PUBLIC_LEN].to_vec()
        });
        assert_eq!(sign_ml_dsa87(message.len()), OK);
        let signature = with_sign87_buffer(|buffer| {
            buffer[super::SIGN87_OUTPUT..super::SIGN87_OUTPUT + MLDSA87_SIGNATURE_LEN].to_vec()
        });
        (public, signature)
    }

    fn verify87_buffer_of(public: &[u8], signature: &[u8], message: &[u8]) -> Vec<u8> {
        let mut buffer = vec![0; super::VERIFY87_BUFFER_LEN];
        buffer[..super::VERIFY87_SIGNATURE].copy_from_slice(public);
        buffer[super::VERIFY87_SIGNATURE..super::VERIFY87_MESSAGE].copy_from_slice(signature);
        buffer[super::VERIFY87_MESSAGE..super::VERIFY87_MESSAGE + message.len()]
            .copy_from_slice(message);
        buffer
    }

    #[test]
    fn the_ml_dsa87_layouts_fit_their_buffers() {
        use pasejo_protocol::composite;

        assert_eq!(MLDSA87_PUBLIC_LEN, composite::ML_DSA_PUBLIC_KEY_LEN);
        assert_eq!(MLDSA87_SIGNATURE_LEN, composite::ML_DSA_SIGNATURE_LEN);
        assert_eq!(MLDSA87_MESSAGE_LEN, composite::MAX_MESSAGE_LEN);
        assert_eq!(COMPOSITE87_LABEL, composite::LABEL);
        assert_eq!(
            SIGN87_BUFFER_LEN,
            32 + 32 + MLDSA87_MESSAGE_LEN + MLDSA87_SIGNATURE_LEN
        );
        assert_eq!(sign87_buffer_len(), 5076);
        assert_eq!(verify87_buffer_len(), 7604);
        assert_eq!(sign_ml_dsa87(MLDSA87_MESSAGE_LEN + 1), INVALID);
        assert_eq!(verify_ml_dsa87(MLDSA87_MESSAGE_LEN + 1), INVALID);
    }

    #[test]
    fn the_module_signs_ml_dsa87_halves_as_the_protocol_does() {
        use pasejo_protocol::composite::{MlDsaKey, message};

        let _serial = SERIAL.lock().unwrap();
        let seed = [11; 32];
        let representative = message(b"pasejo:log-entry/v1", b"payload");
        let (public, signature) = sign87_with_buffer(&seed, &[0; 32], &representative);
        let key = MlDsaKey::from_seed(&seed);
        assert_eq!(public, key.public_key());
        assert_eq!(signature, key.sign_with(&representative, &[0; 32]));

        let (_, hedged) = sign87_with_buffer(&seed, &[1; 32], &representative);
        assert_ne!(hedged, signature);
        assert_eq!(hedged, key.sign_with(&representative, &[1; 32]));

        wipe();
        with_sign87_buffer(|buffer| assert!(buffer.iter().all(|byte| *byte == 0)));
    }

    #[test]
    fn ml_dsa87_halves_of_the_protocol_verify_and_tampered_ones_do_not() {
        use pasejo_protocol::composite::{CompositeKey, ML_DSA_SIGNATURE_LEN, message};

        let key = CompositeKey::generate();
        let representative = message(b"pasejo:checkpoint/v1", b"payload");
        let composite = key.sign(b"pasejo:checkpoint/v1", b"payload");
        let half = &composite[..ML_DSA_SIGNATURE_LEN];
        let public = key.ml_dsa.public_key();
        let mut buffer: Box<[u8; super::VERIFY87_BUFFER_LEN]> =
            verify87_buffer_of(&public, half, &representative)
                .into_boxed_slice()
                .try_into()
                .unwrap();
        assert!(super::verify_ml_dsa87_in(&buffer, representative.len()));
        assert!(!super::verify_ml_dsa87_in(
            &buffer,
            representative.len() - 1
        ));
        buffer[super::VERIFY87_MESSAGE] ^= 1;
        assert!(!super::verify_ml_dsa87_in(&buffer, representative.len()));
        buffer[super::VERIFY87_MESSAGE] ^= 1;
        buffer[super::VERIFY87_SIGNATURE] ^= 1;
        assert!(!super::verify_ml_dsa87_in(&buffer, representative.len()));

        // A half by another key verifies under that key only.
        let other = pasejo_protocol::composite::MlDsaKey::from_seed(&[3; 32]);
        let signature = other.sign_with(&representative, &[0; 32]);
        let foreign: Box<[u8; super::VERIFY87_BUFFER_LEN]> =
            verify87_buffer_of(&public, &signature, &representative)
                .into_boxed_slice()
                .try_into()
                .unwrap();
        assert!(!super::verify_ml_dsa87_in(&foreign, representative.len()));
        let buffer: Box<[u8; super::VERIFY87_BUFFER_LEN]> =
            verify87_buffer_of(&other.public_key(), &signature, &representative)
                .into_boxed_slice()
                .try_into()
                .unwrap();
        assert!(super::verify_ml_dsa87_in(&buffer, representative.len()));
    }
}
