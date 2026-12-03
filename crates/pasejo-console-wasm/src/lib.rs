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
//! | 5261..5645   | `M'` (in, `len` bytes) |

#![cfg_attr(target_arch = "wasm32", no_std)]

use core::cell::UnsafeCell;

use ml_dsa::{EncodedVerifyingKey, MlDsa65, VerifyingKey};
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

/// Zeroes the exchange buffer.
#[unsafe(no_mangle)]
pub extern "C" fn wipe() {
    with_buffer(Zeroize::zeroize);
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
}
