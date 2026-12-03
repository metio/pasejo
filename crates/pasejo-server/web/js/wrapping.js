// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

// Wrappings of a store's epoch keys for browser devices. A browser device
// receives the names key only; a wrapping that carries a data key is
// refused, so script in the console never holds one.
//
// `pasejo wrapping v1` is HPKE with DHKEM(X25519) to a 32-byte key.
// `pasejo wrapping v2` starts with its info and a line feed, then holds an
// HPKE encapsulation to a 1216-byte X-Wing key (xwing.js).
//
// A recipient is { privateKey, publicKey, mlkemSeed }: the X25519
// CryptoKey, the public key (32 or 1216 bytes) and, for an X-Wing key, a
// function that unseals the 64-byte ML-KEM seed.

import { b64, be64, concat, equal, fromUtf8, idBytes, unb64, utf8 } from "./encoding.js";
import { DecryptionError } from "./crypto.js";
import * as hpke from "./hpke.js";
import * as xwing from "./xwing.js";

const INFO = utf8("pasejo wrapping v1");
const ENCAPPED_LEN = 32;
const XWING_INFO = utf8("pasejo wrapping v2");
const XWING_PREFIX = concat(XWING_INFO, utf8("\n"));

function aad(store, epoch, device) {
  return concat(idBytes(store), be64(epoch), idBytes(device));
}

/** Whether `wrapped` is an X-Wing wrapping (`pasejo wrapping v2`). */
export function isXWing(wrapped) {
  return wrapped.length >= XWING_PREFIX.length && equal(wrapped.subarray(0, XWING_PREFIX.length), XWING_PREFIX);
}

async function openV1(recipient, store, epoch, device, wrapped) {
  if (recipient.publicKey.length !== ENCAPPED_LEN || wrapped.length < ENCAPPED_LEN) {
    throw new DecryptionError();
  }
  return hpke.open(
    recipient.privateKey,
    recipient.publicKey,
    wrapped.subarray(0, ENCAPPED_LEN),
    INFO,
    aad(store, epoch, device),
    wrapped.subarray(ENCAPPED_LEN),
  );
}

async function openV2(recipient, store, epoch, device, wrapped) {
  const rest = wrapped.subarray(XWING_PREFIX.length);
  if (recipient.publicKey.length !== xwing.PUBLIC_KEY_LEN || !recipient.mlkemSeed || rest.length < xwing.CIPHERTEXT_LEN) {
    throw new DecryptionError();
  }
  const seed = await recipient.mlkemSeed();
  let secret;
  try {
    secret = await xwing.decapsulate(recipient.privateKey, recipient.publicKey, seed, rest.subarray(0, xwing.CIPHERTEXT_LEN));
  } finally {
    seed.fill(0);
  }
  try {
    return await hpke.openWithSecret(secret, hpke.KEM_XWING, XWING_INFO, aad(store, epoch, device), rest.subarray(xwing.CIPHERTEXT_LEN));
  } finally {
    secret.fill(0);
  }
}

/** Opens a names-only wrapping, v1 or v2, and returns the names key. */
export async function unwrapNames(store, epoch, device, recipient, wrapped) {
  let plain;
  try {
    const open = isXWing(wrapped) ? openV2 : openV1;
    const bytes = await open(recipient, store, epoch, device, wrapped);
    plain = JSON.parse(fromUtf8(bytes));
  } catch {
    throw new DecryptionError();
  }
  if (plain?.store !== store || plain.epoch !== epoch) {
    throw new DecryptionError();
  }
  if (plain.data_key !== null && plain.data_key !== undefined) {
    throw new DecryptionError();
  }
  let names;
  try {
    names = unb64(plain.names_key);
  } catch {
    throw new DecryptionError();
  }
  if (names.length !== 32) {
    throw new DecryptionError();
  }
  return names;
}

/** Wraps a names key for a browser device. */
export async function wrapNames(store, epoch, device, publicKey, names, ikm) {
  const plaintext = utf8(JSON.stringify({ store, epoch, names_key: b64(names), data_key: null }));
  const { enc, ciphertext } = await hpke.seal(publicKey, INFO, aad(store, epoch, device), plaintext, ikm);
  return concat(enc, ciphertext);
}
