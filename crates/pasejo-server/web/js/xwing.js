// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

// The browser's X-Wing key (ML-KEM-768 + X25519,
// draft-connolly-cfrg-xwing-kem-11), split as the mobile core splits it:
// the X25519 half is a non-extractable WebCrypto key, the ML-KEM-768 half a
// 64-byte seed. WebCrypto has neither ML-KEM nor SHA3, so xwing.wasm, built
// from crates/pasejo-console-wasm, expands the seed, decapsulates the
// ML-KEM-768 ciphertext and computes the draft's combiner.
//
// Encryptors read only the public key pk_M || pk_X, so a split key is an
// ordinary X-Wing key to the server and the CLI.
//
// WebCrypto has no ML-DSA either, so the module also verifies ML-DSA-65
// signatures and signs with the ML-DSA-65 half of a browser device's
// hybrid signing key, whose 32-byte seed script keeps sealed.

import { concat, random } from "./encoding.js";
import { dh } from "./hpke.js";

export const MLKEM_SEED_LEN = 64;
export const PUBLIC_KEY_LEN = 1216;
export const CIPHERTEXT_LEN = 1120;
const MLKEM_PUBLIC_LEN = 1184;
const MLKEM_CIPHERTEXT_LEN = 1088;
const SHARE_LEN = 32;

// The layout of the module's exchange buffer (crates/pasejo-console-wasm).
const SEED = 0;
const PUBLIC = 64;
const CT_M = 64;
const SS_X = CT_M + MLKEM_CIPHERTEXT_LEN;
const CT_X = SS_X + SHARE_LEN;
const PK_X = CT_X + SHARE_LEN;
const SS = PK_X + SHARE_LEN;
const BUFFER_LEN = SS + SHARE_LEN;

// The layout of the module's verification buffer.
export const MLDSA_PUBLIC_LEN = 1952;
export const MLDSA_SIGNATURE_LEN = 3309;
const MLDSA_MESSAGE_LEN = 32 + 30 + 1 + 255 + 64;
const VERIFY_SIGNATURE = MLDSA_PUBLIC_LEN;
const VERIFY_MESSAGE = VERIFY_SIGNATURE + MLDSA_SIGNATURE_LEN;
const VERIFY_BUFFER_LEN = VERIFY_MESSAGE + MLDSA_MESSAGE_LEN;

// The layout of the module's signing buffer: an ML-DSA-65 seed, the
// signature's randomness, the message representative, and the output.
export const MLDSA_SEED_LEN = 32;
const SIGN_RND = MLDSA_SEED_LEN;
const SIGN_MESSAGE = SIGN_RND + 32;
const SIGN_OUTPUT = SIGN_MESSAGE + MLDSA_MESSAGE_LEN;
const SIGN_BUFFER_LEN = SIGN_OUTPUT + MLDSA_SIGNATURE_LEN;

export class XWingError extends Error {}

let module = null;

async function instantiate(source) {
  const resolved = await source;
  const { instance } =
    resolved instanceof Response
      ? await WebAssembly.instantiateStreaming(resolved)
      : await WebAssembly.instantiate(resolved);
  const exports = instance.exports;
  if (
    exports.buffer_len() !== BUFFER_LEN ||
    exports.verify_buffer_len() !== VERIFY_BUFFER_LEN ||
    exports.sign_buffer_len() !== SIGN_BUFFER_LEN
  ) {
    throw new XWingError("xwing.wasm has an unexpected buffer layout");
  }
  return exports;
}

/**
 * Uses the module from `source`: a Response, or the module's bytes. Without
 * a call, the module is fetched next to this file on first use.
 */
export function provide(source) {
  module = instantiate(source);
  return module;
}

function exports() {
  module ??= instantiate(globalThis.fetch(new URL("./xwing.wasm", import.meta.url)));
  return module;
}

/**
 * Writes `inputs` ([offset, bytes] pairs) into the exchange buffer, runs
 * `name` and returns `length` bytes at `output`. The buffer is wiped
 * whatever happens.
 */
async function run(name, inputs, output, length) {
  const wasm = await exports();
  const buffer = () => new Uint8Array(wasm.memory.buffer, wasm.buffer(), BUFFER_LEN);
  try {
    for (const [offset, bytes] of inputs) {
      buffer().set(bytes, offset);
    }
    if (wasm[name]() !== 0) {
      throw new XWingError(`${name} refused its input`);
    }
    return buffer().slice(output, output + length);
  } finally {
    wasm.wipe();
  }
}

/**
 * Whether the ML-DSA-65 `signature` by `key` covers the message
 * representative `message`, with the context string of RFC 10073's
 * id-MLDSA65-Ed25519-SHA512.
 */
export async function verifyMlDsa(key, message, signature) {
  if (
    key.length !== MLDSA_PUBLIC_LEN ||
    signature.length !== MLDSA_SIGNATURE_LEN ||
    message.length > MLDSA_MESSAGE_LEN
  ) {
    return false;
  }
  const wasm = await exports();
  const buffer = new Uint8Array(wasm.memory.buffer, wasm.verify_buffer(), VERIFY_BUFFER_LEN);
  buffer.set(key, 0);
  buffer.set(signature, VERIFY_SIGNATURE);
  buffer.set(message, VERIFY_MESSAGE);
  return wasm.verify_ml_dsa(message.length) === 0;
}

function checkMlDsaSeed(seed) {
  if (!(seed instanceof Uint8Array) || seed.length !== MLDSA_SEED_LEN) {
    throw new XWingError("the ML-DSA seed is not 32 bytes");
  }
}

/**
 * Writes `inputs` into the signing buffer, runs `name` with `args` and
 * returns `length` bytes of output. The buffers are wiped whatever happens.
 */
async function runSigning(name, args, inputs, length) {
  const wasm = await exports();
  const buffer = () => new Uint8Array(wasm.memory.buffer, wasm.sign_buffer(), SIGN_BUFFER_LEN);
  try {
    for (const [offset, bytes] of inputs) {
      buffer().set(bytes, offset);
    }
    if (wasm[name](...args) !== 0) {
      throw new XWingError(`${name} refused its input`);
    }
    return buffer().slice(SIGN_OUTPUT, SIGN_OUTPUT + length);
  } finally {
    wasm.wipe();
  }
}

/** The ML-DSA-65 public key of a 32-byte seed (FIPS 204, algorithm 6). */
export function mlDsaPublicKey(seed) {
  checkMlDsaSeed(seed);
  return runSigning("ml_dsa_public_key", [], [[0, seed]], MLDSA_PUBLIC_LEN);
}

/**
 * The ML-DSA-65 signature of the key with `seed` over the message
 * representative `message`, with the context string of RFC 10073's
 * id-MLDSA65-Ed25519-SHA512. Hedged: `rnd` is fresh randomness from
 * crypto.getRandomValues unless a test passes all zeros, FIPS 204's
 * deterministic variant.
 */
export function signMlDsa(seed, message, rnd = random(32)) {
  checkMlDsaSeed(seed);
  if (message.length > MLDSA_MESSAGE_LEN || rnd.length !== 32) {
    throw new XWingError("the message representative is too long");
  }
  return runSigning(
    "sign_ml_dsa",
    [message.length],
    [
      [0, seed],
      [SIGN_RND, rnd],
      [SIGN_MESSAGE, message],
    ],
    MLDSA_SIGNATURE_LEN,
  );
}

function checkSeed(seed) {
  if (!(seed instanceof Uint8Array) || seed.length !== MLKEM_SEED_LEN) {
    throw new XWingError("the ML-KEM seed is not 64 bytes");
  }
}

/** The ML-KEM-768 encapsulation key of a 64-byte seed. */
export function mlkemPublicKey(seed) {
  checkSeed(seed);
  return run("public_key", [[SEED, seed]], PUBLIC, MLKEM_PUBLIC_LEN);
}

/** The X-Wing public key of an X25519 public key and an ML-KEM seed. */
export async function publicKey(x25519Public, seed) {
  return concat(await mlkemPublicKey(seed), x25519Public);
}

/**
 * The X-Wing shared secret of a 1120-byte ciphertext (the ML-KEM-768
 * ciphertext, then the X25519 share), for the key whose X25519 half is
 * `privateKey`, whose public key is `publicKeyBytes` and whose ML-KEM half
 * is `seed`. Refuses a share that gives an all-zero X25519 secret.
 */
export async function decapsulate(privateKey, publicKeyBytes, seed, ciphertext) {
  checkSeed(seed);
  if (publicKeyBytes.length !== PUBLIC_KEY_LEN || ciphertext.length !== CIPHERTEXT_LEN) {
    throw new XWingError("not an X-Wing key and ciphertext");
  }
  const share = ciphertext.subarray(MLKEM_CIPHERTEXT_LEN);
  let secret;
  try {
    secret = await dh(privateKey, share);
  } catch {
    // WebCrypto refuses an all-zero X25519 result.
    throw new XWingError("the X25519 share is not contributory");
  }
  try {
    return await run(
      "decapsulate",
      [
        [SEED, seed],
        [CT_M, ciphertext.subarray(0, MLKEM_CIPHERTEXT_LEN)],
        [SS_X, secret],
        [CT_X, share],
        [PK_X, publicKeyBytes.subarray(MLKEM_PUBLIC_LEN)],
      ],
      SS,
      SHARE_LEN,
    );
  } finally {
    secret.fill(0);
  }
}
