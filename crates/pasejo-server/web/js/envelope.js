// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

// Signed envelopes: a JSON payload, kept as the bytes that were signed, with
// composite ML-DSA-87 + ECDSA P-384 signatures (composite.js) under a
// context label, as crates/pasejo-protocol/src/envelope.rs makes them.
//
// A signer is `{ mlDsaSeed, ecdsaKey }`: the 32-byte ML-DSA-87 seed, or a
// function returning it unsealed (wiped after each signature), and the
// non-extractable P-384 private CryptoKey.
//
// A public key is the 2689 bytes of a composite key: the ML-DSA-87 key,
// then the uncompressed P-384 point. On the wire it is tagged with its
// algorithm, `{"algorithm":"mldsa87-p384","key":"<base64url>"}`.

import { EncodingError, b64, fromUtf8, isId, unb64, utf8 } from "./encoding.js";
import * as composite from "./composite.js";

export const Context = Object.freeze({
  LogEntry: "log-entry/v1",
  Index: "index/v1",
  Request: "request/v1",
  Token: "token/v1",
  Checkpoint: "checkpoint/v1",
  TreeHead: "tree-head/v1",
});

/** The application context of `context`'s signatures: `pasejo:<label>`. */
export function contextBytes(context) {
  return utf8(`pasejo:${context}`);
}

/** The message representative both halves of a signature under `context` cover. */
export function message(context, payload) {
  return composite.message(contextBytes(context), payload);
}

/**
 * Parses a tagged public key, refusing other algorithms. The key's length
 * and point are checked by `checkPublicKey`, as the Rust implementation
 * checks them only where a key is validated.
 */
export function parsePublicKey(value, what = "public key") {
  if (typeof value !== "object" || value === null || value.algorithm !== composite.ALGORITHM) {
    throw new EncodingError(what);
  }
  if (typeof value.key !== "string") {
    throw new EncodingError(what);
  }
  return unb64(value.key);
}

/** A tagged public key and its parse, refusing keys `checkPublicKey` refuses. */
export async function parseCheckedPublicKey(value, what = "public key") {
  const key = parsePublicKey(value, what);
  if (!(await checkPublicKey(key))) {
    throw new EncodingError(what);
  }
  return key;
}

/** The wire form of a composite public key. */
export function publicKeyJson(key) {
  return { algorithm: composite.ALGORITHM, key: b64(key) };
}

/**
 * Whether `key` is a composite public key: 2689 bytes whose P-384 half is
 * an uncompressed point on the curve.
 */
export async function checkPublicKey(key) {
  if (!(key instanceof Uint8Array) || key.length !== composite.PUBLIC_KEY_LEN) {
    return false;
  }
  const point = key.subarray(key.length - composite.ECDSA_PUBLIC_KEY_LEN);
  if (point[0] !== 4) {
    return false;
  }
  try {
    await globalThis.crypto.subtle.importKey("raw", point, { name: "ECDSA", namedCurve: "P-384" }, false, ["verify"]);
    return true;
  } catch {
    return false;
  }
}

/** Whether `signature` by `key` covers `payload` under `context`. */
export function verify(context, payload, key, signature) {
  return composite.verify(key, contextBytes(context), payload, signature);
}

/** Signs `payload` under `context` with `signer`; returns the composite signature. */
export async function sign(context, payload, signer) {
  const sealed = typeof signer.mlDsaSeed === "function";
  const seed = sealed ? await signer.mlDsaSeed() : signer.mlDsaSeed;
  try {
    return await composite.sign({ mlDsaSeed: seed, ecdsaKey: signer.ecdsaKey }, contextBytes(context), payload);
  } finally {
    if (sealed) {
      seed.fill(0);
    }
  }
}

/** Parses an envelope from its JSON form, keeping the payload bytes. */
export function parseEnvelope(value) {
  if (typeof value !== "object" || value === null || !Array.isArray(value.signatures)) {
    throw new EncodingError("envelope");
  }
  return {
    payload: unb64(value.payload),
    signatures: value.signatures.map((signature) => {
      if (typeof signature !== "object" || signature === null || !isId(signature.device)) {
        throw new EncodingError("signature");
      }
      return { device: signature.device, signature: unb64(signature.signature) };
    }),
  };
}

export function envelopeJson(envelope) {
  return {
    payload: b64(envelope.payload),
    signatures: envelope.signatures.map((signature) => ({
      device: signature.device,
      signature: b64(signature.signature),
    })),
  };
}

/** Signs `payload` (serialized as JSON) as `device` with `signer`. */
export async function seal(context, payload, device, signer) {
  const bytes = utf8(JSON.stringify(payload));
  return {
    payload: bytes,
    signatures: [{ device, signature: await sign(context, bytes, signer) }],
  };
}

/** Adds the signature of `device` to an envelope. */
export async function addSignature(envelope, context, device, signer) {
  return {
    payload: envelope.payload,
    signatures: [...envelope.signatures, { device, signature: await sign(context, envelope.payload, signer) }],
  };
}

/** The payload, parsed as JSON. */
export function open(envelope) {
  try {
    return JSON.parse(fromUtf8(envelope.payload));
  } catch {
    throw new EncodingError("JSON");
  }
}

/** Verifies the signature of `device`, which must be among the signers. */
export async function verifyBy(envelope, context, device, key) {
  const found = envelope.signatures.find((signature) => signature.device === device);
  return found !== undefined && (await verify(context, envelope.payload, key, found.signature));
}
