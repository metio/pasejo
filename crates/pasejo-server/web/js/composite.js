// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

// Composite ML-DSA signatures: RFC 10073's id-MLDSA87-ECDSA-P384-SHA512,
// as crates/pasejo-protocol/src/composite.rs implements them.
//
// Both halves sign the message representative
//
//   M' = Prefix ‖ Label ‖ len(ctx) ‖ ctx ‖ SHA-512(M)
//
// ML-DSA-87 signs M' with Label as its context string, in xwing.wasm, from
// a 32-byte seed. ECDSA on P-384 signs M' with SHA-384 through WebCrypto,
// whose keys stay non-extractable. A composite public key is the ML-DSA-87
// key followed by the uncompressed P-384 point; a composite signature is
// the ML-DSA-87 signature followed by the DER encoding of (r, s).
//
// Verifiers require the ECDSA half in exact DER and accept a high s, as the
// RFC's own vectors carry one. Signers normalize s to the low half.

import { concat, random, utf8 } from "./encoding.js";
import { MLDSA87_PUBLIC_LEN, MLDSA87_SIGNATURE_LEN, mlDsa87PublicKey, signMlDsa87, verifyMlDsa87 } from "./xwing.js";

export const PREFIX = utf8("CompositeAlgorithmSignatures2025");
export const LABEL = utf8("COMPSIG-MLDSA87-ECDSA-P384-SHA512");
/** The name the wire format gives this algorithm in a tagged key. */
export const ALGORITHM = "mldsa87-p384";
export const ECDSA_PUBLIC_KEY_LEN = 97;
export const PUBLIC_KEY_LEN = MLDSA87_PUBLIC_LEN + ECDSA_PUBLIC_KEY_LEN;
/** A DER sequence of two 49-byte integers. */
const MAX_ECDSA_SIGNATURE_LEN = 104;
/** A DER sequence of two one-byte integers. */
const MIN_ECDSA_SIGNATURE_LEN = 8;
export const MAX_SIGNATURE_LEN = MLDSA87_SIGNATURE_LEN + MAX_ECDSA_SIGNATURE_LEN;

const SCALAR_LEN = 48;
const ECDSA = { name: "ECDSA", namedCurve: "P-384" };
const ECDSA_SIGN = { name: "ECDSA", hash: "SHA-384" };
/** The order of the P-384 group. */
const N = 0xffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973n;
const HALF_N = N >> 1n;

export class CompositeError extends Error {}

const bytesOf = (value) => (typeof value === "string" ? utf8(value) : value);

/**
 * The message representative M' both halves sign, for the application
 * context `ctx` (bytes, or a string taken as UTF-8). A context longer than
 * 255 bytes is cut to 255, as the Rust implementation cuts it.
 */
export async function message(ctx, payload) {
  const context = bytesOf(ctx).subarray(0, 255);
  const digest = new Uint8Array(await globalThis.crypto.subtle.digest("SHA-512", bytesOf(payload)));
  return concat(PREFIX, LABEL, new Uint8Array([context.length]), context, digest);
}

/** A fresh P-384 key pair whose private key never leaves WebCrypto. */
export function generateEcdsaKey() {
  return globalThis.crypto.subtle.generateKey(ECDSA, false, ["sign", "verify"]);
}

/** The 97-byte uncompressed point of a P-384 public key (or key pair). */
export async function ecdsaPublicKey(cryptoKey) {
  const key = cryptoKey.publicKey ?? cryptoKey;
  return new Uint8Array(await globalThis.crypto.subtle.exportKey("raw", key));
}

/** The composite public key of an ML-DSA-87 seed and a P-384 point. */
export async function publicKey(mlDsaSeed, ecdsaPublic97) {
  if (!(ecdsaPublic97 instanceof Uint8Array) || ecdsaPublic97.length !== ECDSA_PUBLIC_KEY_LEN || ecdsaPublic97[0] !== 4) {
    throw new CompositeError("not an uncompressed P-384 point");
  }
  return concat(await mlDsa87PublicKey(mlDsaSeed), ecdsaPublic97);
}

/**
 * The composite signature over `payload` for the context `ctx`, by the
 * ML-DSA-87 key with `mlDsaSeed` and the P-384 private key `ecdsaKey` (a
 * CryptoKey, or a pair). The ML-DSA half is hedged with `rnd`, fresh
 * randomness unless a test passes all zeros.
 */
export async function sign({ mlDsaSeed, ecdsaKey }, ctx, payload, rnd = random(32)) {
  const representative = await message(ctx, payload);
  const mlDsa = await signMlDsa87(mlDsaSeed, representative, rnd);
  const raw = new Uint8Array(
    await globalThis.crypto.subtle.sign(ECDSA_SIGN, ecdsaKey.privateKey ?? ecdsaKey, representative),
  );
  return concat(mlDsa, derFromRaw(raw));
}

/**
 * Whether `signature` is a composite signature over `payload` for the
 * context `ctx` by `publicKey`. Both halves must verify. Malformed keys
 * and signatures give false.
 */
export async function verify(publicKey, ctx, payload, signature) {
  try {
    if (
      !(publicKey instanceof Uint8Array) ||
      !(signature instanceof Uint8Array) ||
      publicKey.length !== PUBLIC_KEY_LEN ||
      publicKey[MLDSA87_PUBLIC_LEN] !== 4 ||
      signature.length < MLDSA87_SIGNATURE_LEN + MIN_ECDSA_SIGNATURE_LEN ||
      signature.length > MAX_SIGNATURE_LEN
    ) {
      return false;
    }
    const raw = rawFromDer(signature.subarray(MLDSA87_SIGNATURE_LEN));
    if (raw === null) {
      return false;
    }
    const representative = await message(ctx, payload);
    // Both halves are checked before the verdict, as the Rust verifier
    // checks them.
    const mlDsaOk = await verifyMlDsa87(
      publicKey.subarray(0, MLDSA87_PUBLIC_LEN),
      representative,
      signature.subarray(0, MLDSA87_SIGNATURE_LEN),
    );
    const ecdsaOk = await verifyEcdsa(publicKey.subarray(MLDSA87_PUBLIC_LEN), raw, representative);
    return mlDsaOk && ecdsaOk;
  } catch {
    return false;
  }
}

async function verifyEcdsa(point, raw, representative) {
  try {
    const key = await globalThis.crypto.subtle.importKey("raw", point, ECDSA, false, ["verify"]);
    return await globalThis.crypto.subtle.verify(ECDSA_SIGN, key, raw, representative);
  } catch {
    // WebCrypto refuses points off the curve.
    return false;
  }
}

function bigintOf(bytes) {
  let value = 0n;
  for (const byte of bytes) {
    value = (value << 8n) | BigInt(byte);
  }
  return value;
}

function bytesOfBigint(value, length) {
  const bytes = new Uint8Array(length);
  for (let index = length - 1; index >= 0; index -= 1) {
    bytes[index] = Number(value & 0xffn);
    value >>= 8n;
  }
  return bytes;
}

/** The minimal DER INTEGER of a positive value below 2^384. */
function derInteger(value) {
  const bytes = bytesOfBigint(value, SCALAR_LEN);
  let start = 0;
  while (start < bytes.length - 1 && bytes[start] === 0) {
    start += 1;
  }
  const body = bytes[start] & 0x80 ? concat(new Uint8Array([0]), bytes.subarray(start)) : bytes.subarray(start);
  return concat(new Uint8Array([0x02, body.length]), body);
}

/**
 * The DER `Ecdsa-Sig-Value` of a raw `r ‖ s` P-384 signature, as WebCrypto
 * returns it, with s normalized to the low half. Throws for r or s zero or
 * not below the group order.
 */
export function derFromRaw(raw) {
  if (!(raw instanceof Uint8Array) || raw.length !== 2 * SCALAR_LEN) {
    throw new CompositeError("not a raw P-384 signature");
  }
  const r = bigintOf(raw.subarray(0, SCALAR_LEN));
  let s = bigintOf(raw.subarray(SCALAR_LEN));
  if (r === 0n || s === 0n || r >= N || s >= N) {
    throw new CompositeError("not a raw P-384 signature");
  }
  if (s > HALF_N) {
    s = N - s;
  }
  const body = concat(derInteger(r), derInteger(s));
  return concat(new Uint8Array([0x30, body.length]), body);
}

/**
 * Reads one DER INTEGER at `offset`: [value, next offset], or null for any
 * encoding but the minimal one of a value in 1..n-1.
 */
function readInteger(der, offset) {
  if (offset + 2 > der.length || der[offset] !== 0x02) {
    return null;
  }
  const length = der[offset + 1];
  // Short-form lengths only; a P-384 integer takes at most 49 bytes.
  if (length < 1 || length > SCALAR_LEN + 1 || offset + 2 + length > der.length) {
    return null;
  }
  const body = der.subarray(offset + 2, offset + 2 + length);
  if (body[0] & 0x80) {
    return null;
  }
  if (body[0] === 0 && (length === 1 || !(body[1] & 0x80))) {
    return null;
  }
  const value = bigintOf(body);
  if (value === 0n || value >= N) {
    return null;
  }
  return [value, offset + 2 + length];
}

/**
 * The raw `r ‖ s` of a DER `Ecdsa-Sig-Value` on P-384, or null for any
 * other encoding of the same values (BER lengths, padded or negative
 * integers, trailing bytes) and for values zero or not below the group
 * order. A high s is kept as it is.
 */
export function rawFromDer(der) {
  if (!(der instanceof Uint8Array) || der.length < MIN_ECDSA_SIGNATURE_LEN || der.length > MAX_ECDSA_SIGNATURE_LEN) {
    return null;
  }
  if (der[0] !== 0x30 || der[1] >= 0x80 || der[1] !== der.length - 2) {
    return null;
  }
  const r = readInteger(der, 2);
  if (r === null) {
    return null;
  }
  const s = readInteger(der, r[1]);
  if (s === null || s[1] !== der.length) {
    return null;
  }
  return concat(bytesOfBigint(r[0], SCALAR_LEN), bytesOfBigint(s[0], SCALAR_LEN));
}
