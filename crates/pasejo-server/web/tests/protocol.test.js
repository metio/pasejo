// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

// Refusal paths of the protocol layer: what the console must not accept.

import assert from "node:assert/strict";
import { describe, test } from "node:test";
import { cosign, verifyChain, verifyCheckpoint, verifyCosignature } from "../js/audit.js";
import { DecryptionError, MIN_PADDED, open, openPadded, pad, padme, seal, sealPadded, unpad } from "../js/crypto.js";
import { blank, fingerprintMatches, hasControl, parseRecord, postQuantum, validName, validRecipient } from "../js/device.js";
import { b64, concat, unb64 } from "../js/encoding.js";
import { entryJson } from "../js/log.js";
import {
  Context,
  addSignature,
  checkPublicKey,
  message,
  open as openEnvelope,
  parseEnvelope,
  parsePublicKey,
  publicKeyJson,
  seal as sealEnvelope,
  sign,
  verify,
  verifyBy,
} from "../js/envelope.js";
import { MLDSA87_SIGNATURE_LEN } from "../js/xwing.js";
import * as hpke from "../js/hpke.js";
import { unwrapNames, wrapNames } from "../js/wrapping.js";
import { publicKey, signingKey, vectorKey, vectors } from "./helpers.js";

const seed = vectorKey;
const payload = new TextEncoder().encode("payload");

describe("signatures", () => {
  test("verify under the right context only", async () => {
    const key = await signingKey(seed(1));
    const envelope = await sealEnvelope(Context.LogEntry, { a: 1 }, "1".repeat(32), key);
    const raw = await publicKey(seed(1));
    assert.equal(await verifyBy(envelope, Context.LogEntry, "1".repeat(32), raw), true);
    assert.equal(await verifyBy(envelope, Context.Index, "1".repeat(32), raw), false);
    assert.equal(await verifyBy(envelope, Context.LogEntry, "2".repeat(32), raw), false);
    assert.equal(await verifyBy(envelope, Context.LogEntry, "1".repeat(32), await publicKey(seed(2))), false);
  });

  test("refuse a signature missing either half, and malformed keys", async () => {
    const key = await signingKey(seed(3));
    const signature = await sign(Context.Token, payload, key);
    const realKey = await publicKey(seed(3));
    assert.equal(await verify(Context.Token, payload, realKey, signature), true);
    assert.equal(await verify(Context.Token, payload, realKey, signature.subarray(0, MLDSA87_SIGNATURE_LEN)), false);
    assert.equal(await verify(Context.Token, payload, realKey, signature.subarray(MLDSA87_SIGNATURE_LEN)), false);
    const flipped = Uint8Array.from(signature);
    flipped[0] ^= 1;
    assert.equal(await verify(Context.Token, payload, realKey, flipped), false);
    const ecdsaFlipped = Uint8Array.from(signature);
    ecdsaFlipped[ecdsaFlipped.length - 1] ^= 1;
    assert.equal(await verify(Context.Token, payload, realKey, ecdsaFlipped), false);
    assert.equal(await verify(Context.Token, payload, realKey.subarray(1), signature), false);
    assert.equal(await verify(Context.Token, payload, new Uint8Array(32), new Uint8Array(64)), false);
  });

  test("a second signature leaves the payload bytes untouched", async () => {
    const first = await sealEnvelope(Context.LogEntry, { b: 2, a: 1 }, "1".repeat(32), await signingKey(seed(5)));
    const both = await addSignature(first, Context.LogEntry, "2".repeat(32), await signingKey(seed(6)));
    assert.equal(b64(both.payload), b64(first.payload));
    assert.equal(both.signatures.length, 2);
    assert.deepEqual(openEnvelope(both), { b: 2, a: 1 });
  });

  test("envelopes with malformed fields are refused", () => {
    assert.throws(() => parseEnvelope(null));
    assert.throws(() => parseEnvelope({ payload: "e30", signatures: {} }));
    assert.throws(() => parseEnvelope({ payload: "e30=", signatures: [] }));
    assert.throws(() => parseEnvelope({ payload: "e30", signatures: [{ device: "X".repeat(32), signature: b64(new Uint8Array(64)) }] }));
    assert.throws(() => parseEnvelope({ payload: "e30", signatures: [{ device: "1".repeat(32), signature: "!" }] }));
    assert.throws(() => openEnvelope({ payload: new Uint8Array([0xff]), signatures: [] }));
  });
});

describe("device records", () => {
  test("public keys are composite keys whose P-384 point lies on the curve", async () => {
    const key = await publicKey(seed(7));
    assert.equal(await checkPublicKey(key), true);
    const offCurve = Uint8Array.from(key);
    offCurve[offCurve.length - 1] ^= 1;
    assert.equal(await checkPublicKey(offCurve), false);
    const compressed = Uint8Array.from(key);
    compressed[compressed.length - 97] = 2;
    assert.equal(await checkPublicKey(compressed), false);
    assert.equal(await checkPublicKey(key.subarray(1)), false);
    assert.deepEqual(parsePublicKey(publicKeyJson(key)), key);
    assert.deepEqual(publicKeyJson(key), { algorithm: "mldsa87-p384", key: b64(key) });
    assert.throws(() => parsePublicKey({ algorithm: "ed25519", key: b64(new Uint8Array(32)) }));
    assert.throws(() => parsePublicKey(b64(key)));
  });

  test("names follow Rust's whitespace and control rules", () => {
    assert.equal(blank(" \t\u{3000}"), true);
    assert.equal(blank("\u{feff}"), false);
    assert.equal(hasControl("a\x85b"), true);
    assert.equal(validName("ops"), true);
    assert.equal(validName("   "), false);
    assert.equal(validName("a\nb"), false);
    assert.equal(validName("é".repeat(100)), true);
    assert.equal(validName("é".repeat(101)), false);
  });

  test("recipients match their kind", () => {
    assert.equal(validRecipient("hpke", b64(new Uint8Array(32))), true);
    assert.equal(validRecipient("hpke", b64(new Uint8Array(31))), false);
    assert.equal(validRecipient("age", "age1abc"), true);
    assert.equal(validRecipient("age", "ssh-ed25519 AAAA"), true);
    assert.equal(validRecipient("age", "pgp"), false);
    assert.equal(validRecipient("age", "age1\u{e9}"), false);
    assert.equal(validRecipient("ssh", "age1abc"), false);
  });

  test("post-quantum recipients are X-Wing keys and post-quantum age recipients", () => {
    assert.equal(validRecipient("hpke", b64(new Uint8Array(1216))), true);
    assert.equal(validRecipient("hpke", b64(new Uint8Array(1215))), false);
    assert.equal(postQuantum("hpke", b64(new Uint8Array(1216))), true);
    assert.equal(postQuantum("hpke", b64(new Uint8Array(32))), false);
    assert.equal(postQuantum("age", "age1pq1qqqqzzz"), true);
    assert.equal(postQuantum("age", "AGE1TAGPQ1QQQQZZZ"), true);
    assert.equal(postQuantum("age", "age1tag1qqqqzzz"), false);
    assert.equal(postQuantum("age", "age1yubikey1qqqqzzz"), false);
    assert.equal(postQuantum("age", "age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p"), false);
    assert.equal(postQuantum("age", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5"), false);
    assert.equal(postQuantum("age", "age1pq"), false);
  });

  test("records with malformed fields are refused", () => {
    const record = { id: "1".repeat(32), user: "2".repeat(32), kind: "hpke", recipient: "x", signing_key: publicKeyJson(new Uint8Array(32)), label: "l" };
    assert.equal(parseRecord(record).signingKey.length, 32);
    for (const change of [
      { id: "1" },
      { user: null },
      { kind: "pgp" },
      { recipient: 1 },
      { label: null },
      { signing_key: b64(new Uint8Array(32)) },
      { signing_key: { algorithm: "ed25519", key: b64(new Uint8Array(32)) } },
    ]) {
      assert.throws(() => parseRecord({ ...record, ...change }), JSON.stringify(change));
    }
  });

  test("records keep a protection they know and drop one they do not", () => {
    const record = { id: "1".repeat(32), user: "2".repeat(32), kind: "age", recipient: "x", signing_key: publicKeyJson(new Uint8Array(32)), label: "l" };
    assert.equal(parseRecord(record).protection, undefined);
    assert.equal(parseRecord({ ...record, protection: "hardware" }).protection, "hardware");
    assert.equal(parseRecord({ ...record, protection: "quantum" }).protection, undefined);
    const entry = { org: "3".repeat(32), seq: 1, prev: null, time: 0, author: "1".repeat(32), kind: "device.add" };
    const signed = (device) => entryJson({ ...entry, body: { device: parseRecord(device) } }).body.device;
    assert.equal(signed({ ...record, protection: "sealed" }).protection, "sealed");
    assert.equal("protection" in signed(record), false);
  });

  test("records keep their attestation when signed again and refuse a malformed one", () => {
    const record = { id: "1".repeat(32), user: "2".repeat(32), kind: "age", recipient: "x", signing_key: publicKeyJson(new Uint8Array(32)), label: "l" };
    const attestation = { platform: "android", signing: ["AA==", "AQ=="], agreement: ["Ag=="] };
    const entry = { org: "3".repeat(32), seq: 1, prev: null, time: 0, author: "1".repeat(32), kind: "device.add" };
    const signed = (device) => entryJson({ ...entry, body: { device: parseRecord(device) } }).body.device;
    assert.deepEqual(signed({ ...record, attestation }).attestation, attestation);
    assert.equal("attestation" in signed(record), false);
    for (const malformed of [{ platform: 1, signing: [], agreement: [] }, { platform: "android", signing: [1], agreement: [] }, "chain"]) {
      assert.throws(() => parseRecord({ ...record, attestation: malformed }), JSON.stringify(malformed));
    }
  });

  test("typed fingerprints ignore spacing and case, never match empty", () => {
    assert.equal(fingerprintMatches(" ABCD 1234 ", "abcd1234"), true);
    assert.equal(fingerprintMatches("abcd1235", "abcd1234"), false);
    assert.equal(fingerprintMatches("   ", ""), false);
  });
});

describe("symmetric encryption", () => {
  const key = new Uint8Array(32).fill(8);
  const aad = new Uint8Array([1, 2, 3]);

  test("opens what it sealed and refuses changes", async () => {
    const sealed = await seal(key, payload, aad);
    assert.deepEqual(await open(key, sealed, aad), payload);
    await assert.rejects(open(key, sealed, new Uint8Array([1, 2])), DecryptionError);
    const flipped = Uint8Array.from(sealed);
    flipped[flipped.length - 1] ^= 1;
    await assert.rejects(open(key, flipped, aad), DecryptionError);
    await assert.rejects(open(new Uint8Array(32), sealed, aad), DecryptionError);
    await assert.rejects(open(key, sealed.subarray(0, 5), aad), DecryptionError);
  });

  test("padding round-trips and refuses malformed padding", async () => {
    for (const length of [0, 1, 31, 32, 33, 1000]) {
      const plain = new Uint8Array(length).fill(5);
      assert.deepEqual(unpad(pad(plain)), plain);
    }
    assert.throws(() => unpad(new Uint8Array(3)));
    const sealed = await sealPadded(key, payload, aad);
    assert.deepEqual(await openPadded(key, sealed, aad), payload);
  });

  test("short plaintexts all pad to the floor", () => {
    for (const length of [0, 1, 40, 500, 1020]) {
      assert.equal(pad(new Uint8Array(length)).length, MIN_PADDED, String(length));
    }
    assert.equal(pad(new Uint8Array(1021)).length, padme(1025));
    const unfloored = new Uint8Array(padme(4 + 5));
    unfloored[3] = 5;
    assert.throws(() => unpad(unfloored));
  });

  test("signatures cover the hash of the payload, so large payloads sign short messages", async () => {
    const large = new Uint8Array(1 << 20).fill(97);
    const ctx = "pasejo:".length + Context.Index.length;
    assert.equal((await message(Context.Index, large)).length, 32 + 33 + 1 + ctx + 64);
    const privateKey = await signingKey(seed(9));
    const signature = await sign(Context.Index, large, privateKey);
    const publicBytes = await publicKey(seed(9));
    assert.equal(await verify(Context.Index, large, publicBytes, signature), true);
    const changed = Uint8Array.from(large);
    changed[0] = 98;
    assert.equal(await verify(Context.Index, changed, publicBytes, signature), false);
  });
});

describe("browser wrappings", () => {
  const store = "5".repeat(32);
  const device = "6".repeat(32);
  const names = new Uint8Array(32).fill(9);

  async function keys() {
    const { privateKey, publicKey: raw } = await hpke.deriveKeyPair(new Uint8Array(32).fill(1));
    return { privateKey, raw };
  }

  test("open only for the store, epoch and device they were sealed for", async () => {
    const { privateKey, raw } = await keys();
    const wrapped = await wrapNames(store, 3, device, raw, names);
    assert.deepEqual(await unwrapNames(store, 3, device, { privateKey, publicKey: raw }, wrapped), names);
    await assert.rejects(unwrapNames(store, 2, device, { privateKey, publicKey: raw }, wrapped), DecryptionError);
    await assert.rejects(unwrapNames("7".repeat(32), 3, device, { privateKey, publicKey: raw }, wrapped), DecryptionError);
    await assert.rejects(unwrapNames(store, 3, "8".repeat(32), { privateKey, publicKey: raw }, wrapped), DecryptionError);
    await assert.rejects(unwrapNames(store, 3, device, { privateKey, publicKey: raw }, wrapped.subarray(0, 20)), DecryptionError);
  });

  async function sealedPlain(plain) {
    const { privateKey, raw } = await keys();
    const aad = concat(unb64(b64(Uint8Array.from(Buffer.from(store, "hex")))), new Uint8Array(8), Uint8Array.from(Buffer.from(device, "hex")));
    const { enc, ciphertext } = await hpke.seal(raw, new TextEncoder().encode("pasejo wrapping v1"), aad, new TextEncoder().encode(JSON.stringify(plain)));
    return { privateKey, raw, wrapped: concat(enc, ciphertext) };
  }

  test("refuse a wrapping that carries a data key", async () => {
    const { privateKey, raw, wrapped } = await sealedPlain({ store, epoch: 0, names_key: b64(names), data_key: b64(names) });
    await assert.rejects(unwrapNames(store, 0, device, { privateKey, publicKey: raw }, wrapped), DecryptionError);
  });

  test("refuse a wrapping whose contents name another store or epoch", async () => {
    for (const plain of [
      { store: "9".repeat(32), epoch: 0, names_key: b64(names), data_key: null },
      { store, epoch: 1, names_key: b64(names), data_key: null },
      { store, epoch: 0, names_key: b64(new Uint8Array(16)), data_key: null },
      { store, epoch: 0, names_key: "!", data_key: null },
    ]) {
      const { privateKey, raw, wrapped } = await sealedPlain(plain);
      await assert.rejects(unwrapNames(store, 0, device, { privateKey, publicKey: raw }, wrapped), DecryptionError, JSON.stringify(plain));
    }
  });
});

describe("audit checkpoints", () => {
  test("refuse a checkpoint not signed by the pinned server key", async () => {
    await assert.rejects(verifyCheckpoint(vectors.audit.checkpoint, await publicKey(seed(9))), /not signed by the server/);
    const payload = await verifyCheckpoint(vectors.audit.checkpoint, parsePublicKey(vectors.audit.server_key));
    assert.equal(payload.seq, vectors.audit.checkpoint_payload.seq);
  });

  test("co-signatures verify for their device only", async () => {
    const key = await signingKey(seed(10));
    const signature = await cosign(vectors.audit.checkpoint, "a".repeat(32), key);
    const checkpoint = { ...vectors.audit.checkpoint, cosignatures: [signature] };
    assert.equal(await verifyCosignature(checkpoint, "a".repeat(32), await publicKey(seed(10))), true);
    assert.equal(await verifyCosignature(checkpoint, "b".repeat(32), await publicKey(seed(10))), false);
    assert.equal(await verifyCosignature(checkpoint, "a".repeat(32), await publicKey(seed(11))), false);
  });

  test("chains refuse gaps, broken links and altered events", async () => {
    const events = vectors.audit.events;
    const start = vectors.audit.start;
    assert.equal(await verifyChain(start, 1, events), events.at(-1).hash);
    await assert.rejects(verifyChain(start, 2, events), /gap/);
    await assert.rejects(verifyChain(start, 1, [events[0], events[2]]), /gap/);
    await assert.rejects(verifyChain(b64(new Uint8Array(32).fill(1)), 1, events), /broken/);
    const altered = structuredClone(events);
    altered[1].outcome = "denied";
    await assert.rejects(verifyChain(start, 1, altered), /altered/);
  });
});
