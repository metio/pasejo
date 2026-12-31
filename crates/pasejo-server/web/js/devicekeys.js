// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

// The browser's device keys: a composite ML-DSA-87 + ECDSA P-384 key that
// signs requests and log entries, and the key names-only wrappings are
// sealed to. Private WebCrypto keys are generated non-extractable, so
// script can use them but never read them, and they are kept in IndexedDB
// as CryptoKey objects.
//
// A new device's wrapping key is X-Wing (xwing.js): its X25519 half is a
// non-extractable X25519 key, and its ML-KEM-768 half a 64-byte seed kept
// sealed by a non-extractable AES-GCM key bound to the device's identifier,
// so the seed exists in the clear only while one wrapping is opened. A
// device created before X-Wing holds a plain X25519 key (a 32-byte
// `hpkePublic` and no `mlkemSeed`) and keeps working with v1 wrappings.
//
// The signing key's P-384 half is a non-extractable WebCrypto key, and its
// ML-DSA-87 half a 32-byte seed sealed the same way, under its own
// non-extractable AES-GCM key and a label of its own, so it exists in the
// clear only while one signature is made.

import { b64, concat, idBytes, random, randomId, utf8 } from "./encoding.js";
import { approvalCode, fingerprint } from "./device.js";
import { Context, seal, envelopeJson, publicKeyJson } from "./envelope.js";
import * as composite from "./composite.js";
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

/**
 * Seals a 32-byte ML-DSA-87 seed for device `id` under a new
 * non-extractable AES-GCM key. Returns the key and the sealed seed.
 */
export async function sealSigningSeed(id, seed) {
  const { key, sealed } = await sealUnder(SIGNING_SEED_LABEL, id, seed);
  return { mlDsaSealKey: key, mlDsaSeed: sealed };
}

/** The ML-DSA-87 seed of a device's signing key, unsealed. */
export function unsealSigningSeed(device) {
  return unsealUnder(SIGNING_SEED_LABEL, device.id, device.mlDsaSealKey, device.mlDsaSeed);
}

/**
 * The signing parts of device `id`: a fresh non-extractable P-384 key pair,
 * and the 32-byte ML-DSA-87 `seed` sealed under a new non-extractable
 * AES-GCM key. The seed is wiped.
 */
export async function signingKeys(id, seed = random(xwing.MLDSA_SEED_LEN)) {
  try {
    const ecdsa = await composite.generateEcdsaKey();
    const signingPublic = await composite.publicKey(seed, await composite.ecdsaPublicKey(ecdsa));
    return { ecdsaKey: ecdsa.privateKey, signingPublic, ...(await sealSigningSeed(id, seed)) };
  } finally {
    seed.fill(0);
  }
}

/** The device's signer as envelope.js takes it. */
export function signerOf(device) {
  return { ecdsaKey: device.ecdsaKey, mlDsaSeed: () => unsealSigningSeed(device) };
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
  const x25519 = await subtle().generateKey({ name: "X25519" }, false, ["deriveBits"]);
  const x25519Public = new Uint8Array(await subtle().exportKey("raw", x25519.publicKey));
  return {
    id,
    label,
    ...(await signingKeys(id)),
    ...(await xwingKeys(id, x25519.privateKey, x25519Public, random(xwing.MLKEM_SEED_LEN))),
  };
}

/**
 * The device kept in `store` under `name`, created on first use. A stored
 * device without a composite signing key cannot sign for any server and is
 * replaced.
 */
export async function loadOrCreateDevice(store, label, name = "device") {
  const existing = await store.get(name);
  if (existing?.ecdsaKey && existing.mlDsaSeed) {
    return existing;
  }
  return replaceDevice(store, label, name);
}

/** Creates a device named `label` and keeps it in `store` in place of the one held there. */
export async function replaceDevice(store, label, name = "device") {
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
    label: device.label,
    protection: "browser",
  };
}

export function deviceFingerprint(device) {
  return fingerprint("hpke", b64(device.hpkePublic), device.signingPublic);
}

/** What a person types on another device to approve this one. */
export function deviceApprovalCode(device) {
  return approvalCode({ kind: "hpke", recipient: b64(device.hpkePublic), signingKey: device.signingPublic });
}

/** A signed session claim for `purpose`, naming the device's signing key. */
export async function claim(device, purpose, value, time) {
  const payload = { purpose, value, signing_key: publicKeyJson(device.signingPublic), time };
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
