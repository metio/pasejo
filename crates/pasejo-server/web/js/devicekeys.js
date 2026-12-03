// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

// The browser's device keys: an Ed25519 key that signs requests and log
// entries, and the key names-only wrappings are sealed to. Private keys are
// generated non-extractable, so script can use them but never read them,
// and they are kept in IndexedDB as CryptoKey objects.
//
// A new device's wrapping key is X-Wing (xwing.js): its X25519 half is a
// non-extractable X25519 key, and its ML-KEM-768 half a 64-byte seed kept
// sealed by a non-extractable AES-GCM key bound to the device's identifier,
// so the seed exists in the clear only while one wrapping is opened. A
// device created before X-Wing holds a plain X25519 key (a 32-byte
// `hpkePublic` and no `mlkemSeed`) and keeps working with v1 wrappings.
//
// The signing key is hybrid: the Ed25519 half is a non-extractable WebCrypto
// key, and the ML-DSA-65 half a 32-byte seed sealed the same way, under its
// own non-extractable AES-GCM key and a label of its own, so it exists in
// the clear only while one signature is made. A device created before
// hybrid signing gains the seed on its next load (`withMlDsaKey`) and
// records it in each organization's log with `device.signing`.

import { b64, concat, idBytes, random, randomId, utf8 } from "./encoding.js";
import { fingerprint } from "./device.js";
import { Context, seal, envelopeJson } from "./envelope.js";
import * as xwing from "./xwing.js";

const subtle = () => globalThis.crypto.subtle;

const SEED_LABEL = utf8("pasejo browser ml-kem seed\n");
const SIGNING_SEED_LABEL = utf8("pasejo browser ml-dsa seed\n");

/**
 * Seals `seed` for device `id` under a new non-extractable AES-GCM key,
 * with `label || id` as associated data. Returns the key and the sealed
 * seed.
 */
async function sealUnder(label, id, seed) {
  const key = await subtle().generateKey({ name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
  const iv = random(12);
  const ciphertext = new Uint8Array(
    await subtle().encrypt({ name: "AES-GCM", iv, additionalData: concat(label, idBytes(id)) }, key, seed),
  );
  return { key, sealed: { iv, ciphertext } };
}

async function unsealUnder(label, id, key, { iv, ciphertext }) {
  return new Uint8Array(
    await subtle().decrypt({ name: "AES-GCM", iv, additionalData: concat(label, idBytes(id)) }, key, ciphertext),
  );
}

/**
 * Seals a 64-byte ML-KEM seed for device `id` under a new non-extractable
 * AES-GCM key. Returns the key and the sealed seed.
 */
export async function sealSeed(id, seed) {
  const { key, sealed } = await sealUnder(SEED_LABEL, id, seed);
  return { sealKey: key, mlkemSeed: sealed };
}

/** The ML-KEM seed of an X-Wing device, unsealed. */
export function unsealSeed(device) {
  return unsealUnder(SEED_LABEL, device.id, device.sealKey, device.mlkemSeed);
}

/** The ML-DSA seed of a hybrid device, unsealed. */
export function unsealSigningSeed(device) {
  return unsealUnder(SIGNING_SEED_LABEL, device.id, device.mlDsaSealKey, device.mlDsaSeed);
}

/**
 * `device` with an ML-DSA-65 signing half from a fresh 32-byte seed, sealed
 * under a new non-extractable AES-GCM key; a device that has one is
 * returned as it is.
 */
export async function withMlDsaKey(device, seed = random(xwing.MLDSA_SEED_LEN)) {
  if (device.mlDsaSeed) {
    return device;
  }
  try {
    const mlDsaPublic = await xwing.mlDsaPublicKey(seed);
    const { key, sealed } = await sealUnder(SIGNING_SEED_LABEL, device.id, seed);
    return { ...device, mlDsaPublic, mlDsaSealKey: key, mlDsaSeed: sealed };
  } finally {
    seed.fill(0);
  }
}

/** Whether the device signs hybrid. */
export function hybridDevice(device) {
  return device.mlDsaSeed !== undefined && device.mlDsaSeed !== null;
}

/**
 * The device's signer as envelope.js takes it: the Ed25519 CryptoKey of a
 * classic device, or the hybrid signer of one with an ML-DSA half.
 */
export function signerOf(device) {
  if (!hybridDevice(device)) {
    return device.signingKey;
  }
  return { ed25519: device.signingKey, mlDsaSeed: () => unsealSigningSeed(device) };
}

/**
 * The device's wrapping key as wrapping.js takes it: the X25519 CryptoKey,
 * the public key, and for an X-Wing device a function unsealing its seed.
 */
export function recipientOf(device) {
  return {
    privateKey: device.hpkeKey,
    publicKey: device.hpkePublic,
    mlkemSeed: device.mlkemSeed ? () => unsealSeed(device) : null,
  };
}

/**
 * The X-Wing parts of device `id` from an X25519 private CryptoKey and a
 * 64-byte ML-KEM seed, which is wiped.
 */
export async function xwingKeys(id, x25519Key, x25519Public, seed) {
  try {
    const hpkePublic = await xwing.publicKey(x25519Public, seed);
    return { hpkeKey: x25519Key, hpkePublic, ...(await sealSeed(id, seed)) };
  } finally {
    seed.fill(0);
  }
}

export async function createDevice(label) {
  const id = randomId();
  const signing = await subtle().generateKey({ name: "Ed25519" }, false, ["sign", "verify"]);
  const x25519 = await subtle().generateKey({ name: "X25519" }, false, ["deriveBits"]);
  const x25519Public = new Uint8Array(await subtle().exportKey("raw", x25519.publicKey));
  return withMlDsaKey({
    id,
    label,
    signingKey: signing.privateKey,
    signingPublic: new Uint8Array(await subtle().exportKey("raw", signing.publicKey)),
    ...(await xwingKeys(id, x25519.privateKey, x25519Public, random(xwing.MLKEM_SEED_LEN))),
  });
}

/**
 * The device kept in `store` under `name`, created on first use. A classic
 * device gains its ML-DSA half here, and is stored with it before anything
 * reaches the server, so every later step uses the same key.
 */
export async function loadOrCreateDevice(store, label, name = "device") {
  const existing = await store.get(name);
  if (existing) {
    if (hybridDevice(existing)) {
      return existing;
    }
    const upgraded = await withMlDsaKey(existing);
    await store.put(name, upgraded);
    return upgraded;
  }
  const device = await createDevice(label);
  await store.put(name, device);
  return device;
}

export function enrollmentRequest(device) {
  return { id: device.id, kind: "hpke", recipient: b64(device.hpkePublic), label: device.label };
}

/** The browser's record as a device of `user`, as the log carries it. */
export function deviceRecord(device, user) {
  return {
    id: device.id,
    user,
    kind: "hpke",
    recipient: b64(device.hpkePublic),
    signingKey: device.signingPublic,
    ...(device.mlDsaPublic ? { mlDsaKey: device.mlDsaPublic } : {}),
    label: device.label,
    protection: "browser",
  };
}

export function deviceFingerprint(device) {
  return fingerprint("hpke", b64(device.hpkePublic), device.signingPublic, device.mlDsaPublic);
}

/**
 * A signed session claim for `purpose`. A hybrid device's claim names its
 * ML-DSA key and carries both halves, so the session takes only hybrid
 * request proofs.
 */
export async function claim(device, purpose, value, time) {
  const payload = {
    purpose,
    value,
    signing_key: b64(device.signingPublic),
    ...(hybridDevice(device) ? { ml_dsa_key: b64(device.mlDsaPublic) } : {}),
    time,
  };
  return envelopeJson(await seal(Context.Token, payload, device.id, signerOf(device)));
}

/** A label naming the browser, such as "Firefox". */
export function browserName(userAgent) {
  const names = [
    [/Edg\//, "Edge"],
    [/OPR\//, "Opera"],
    [/Vivaldi\//, "Vivaldi"],
    [/Firefox\//, "Firefox"],
    [/Chrome\//, "Chrome"],
    [/Safari\//, "Safari"],
  ];
  return names.find(([pattern]) => pattern.test(userAgent))?.[1] ?? "Browser";
}
