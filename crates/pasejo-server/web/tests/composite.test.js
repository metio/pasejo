// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

// RFC 10073 id-MLDSA87-ECDSA-P384-SHA512 composite signatures against the
// vectors crates/pasejo-protocol/tests/vectors.rs verifies too, and against
// the RFC's own test vector.

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { describe, test } from "node:test";
import {
  ALGORITHM,
  ECDSA_PUBLIC_KEY_LEN,
  LABEL,
  MAX_SIGNATURE_LEN,
  PREFIX,
  PUBLIC_KEY_LEN,
  derFromRaw,
  ecdsaPublicKey,
  generateEcdsaKey,
  message,
  publicKey,
  rawFromDer,
  sign,
  verify,
} from "../js/composite.js";
import { b64, concat, fromUtf8, unb64 } from "../js/encoding.js";
import { MLDSA87_PUBLIC_LEN, MLDSA87_SIGNATURE_LEN, mlDsa87PublicKey, signMlDsa87, verifyMlDsa87 } from "../js/xwing.js";
import { vectors } from "./helpers.js";

const N = 0xffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973n;
const ZEROS = new Uint8Array(32);
const vector = vectors.composite;

const standard = (text) => Uint8Array.from(Buffer.from(text, "base64"));
const rfc = JSON.parse(
  readFileSync(new URL("../../../pasejo-protocol/tests/rfc10073/mldsa87-p384.json", import.meta.url), "utf8"),
);

const bigintOf = (bytes) => bytes.reduce((value, byte) => (value << 8n) | BigInt(byte), 0n);
const sOf = (der) => bigintOf(rawFromDer(der).subarray(48));
const ecdsaHalf = (signature) => signature.subarray(MLDSA87_SIGNATURE_LEN);
const mlDsaHalf = (signature) => signature.subarray(0, MLDSA87_SIGNATURE_LEN);

function scalarBytes(value) {
  const bytes = new Uint8Array(48);
  for (let index = 47; index >= 0; index -= 1) {
    bytes[index] = Number(value & 0xffn);
    value >>= 8n;
  }
  return bytes;
}

/** The private CryptoKey of a vector's P-384 scalar and public point. */
function importScalar(scalar, point) {
  const jwk = {
    kty: "EC",
    crv: "P-384",
    x: b64(point.subarray(1, 49)),
    y: b64(point.subarray(49, 97)),
    d: b64(scalar),
  };
  return globalThis.crypto.subtle.importKey("jwk", jwk, { name: "ECDSA", namedCurve: "P-384" }, false, ["sign"]);
}

describe("composite constants", () => {
  test("follow RFC 10073 and the Rust implementation", () => {
    assert.equal(fromUtf8(PREFIX), "CompositeAlgorithmSignatures2025");
    assert.equal(fromUtf8(LABEL), "COMPSIG-MLDSA87-ECDSA-P384-SHA512");
    assert.equal(ALGORITHM, "mldsa87-p384");
    assert.equal(PUBLIC_KEY_LEN, 2689);
    assert.equal(ECDSA_PUBLIC_KEY_LEN, 97);
    assert.equal(MAX_SIGNATURE_LEN, 4731);
    assert.equal(MLDSA87_PUBLIC_LEN, 2592);
    assert.equal(MLDSA87_SIGNATURE_LEN, 4627);
  });
});

describe("composite vectors", () => {
  test("every case's message representative, public key and signature agree with the Rust ones", async () => {
    assert.ok(vector.cases.some((entry) => entry.high_s));
    for (const entry of vector.cases) {
      const ctx = unb64(entry.ctx);
      const payload = unb64(entry.payload);
      const signature = unb64(entry.signature);
      const point = unb64(entry.public_key).subarray(MLDSA87_PUBLIC_LEN);
      assert.equal(b64(await message(ctx, payload)), entry.message);
      assert.equal(b64(await publicKey(unb64(entry.ml_dsa_seed), point)), entry.public_key);
      assert.equal(await verify(unb64(entry.public_key), ctx, payload, signature), true, entry.message);
      assert.equal(sOf(ecdsaHalf(signature)) > N >> 1n, entry.high_s);
    }
  });

  test("the module's deterministic ML-DSA-87 half equals the Rust one", async () => {
    for (const entry of vector.cases) {
      const half = await signMlDsa87(unb64(entry.ml_dsa_seed), unb64(entry.message), ZEROS);
      assert.deepEqual(half, mlDsaHalf(unb64(entry.signature)));
    }
  });

  test("a high s normalizes to the Rust signer's low s", () => {
    const entry = vector.cases.find((candidate) => candidate.high_s);
    const high = ecdsaHalf(unb64(entry.signature));
    const low = ecdsaHalf(unb64(entry.low_s_signature));
    assert.deepEqual(derFromRaw(rawFromDer(high)), low);
    assert.deepEqual(derFromRaw(rawFromDer(low)), low);
  });

  test("every malformed or foreign signature is refused", async () => {
    const key = unb64(vector.invalid.public_key);
    assert.ok(vector.invalid.cases.length >= 11);
    for (const entry of vector.invalid.cases) {
      const verdict = await verify(key, unb64(entry.ctx), unb64(entry.payload), unb64(entry.signature));
      assert.equal(verdict, false, entry.name);
    }
  });

  test("a signature made in WebCrypto with a vector's key verifies under its public key", async () => {
    const entry = vector.cases[0];
    const composite = unb64(entry.public_key);
    const ecdsaKey = await importScalar(unb64(entry.ecdsa_scalar), composite.subarray(MLDSA87_PUBLIC_LEN));
    const ctx = unb64(entry.ctx);
    const payload = unb64(entry.payload);
    const signature = await sign({ mlDsaSeed: unb64(entry.ml_dsa_seed), ecdsaKey }, ctx, payload, ZEROS);
    assert.equal(await verify(composite, ctx, payload, signature), true);
    assert.deepEqual(mlDsaHalf(signature), mlDsaHalf(unb64(entry.signature)));
    assert.ok(sOf(ecdsaHalf(signature)) <= N >> 1n);
  });
});

describe("the RFC 10073 test vector", () => {
  const pk = standard(rfc.pk);
  const m = standard(rfc.m);
  const ctx = standard(rfc.ctx);

  test("both signatures verify, the one without context carrying a high s", async () => {
    assert.equal(rfc.tcId, "id-MLDSA87-ECDSA-P384-SHA512");
    const s = standard(rfc.s);
    assert.ok(sOf(ecdsaHalf(s)) > N >> 1n);
    assert.equal(await verify(pk, new Uint8Array(), m, s), true);
    assert.equal(await verify(pk, ctx, m, standard(rfc.sWithContext)), true);
  });

  test("the signatures do not verify under another context or message", async () => {
    assert.equal(await verify(pk, ctx, m, standard(rfc.s)), false);
    assert.equal(await verify(pk, new Uint8Array(), m, standard(rfc.sWithContext)), false);
    assert.equal(await verify(pk, new Uint8Array(), concat(m, new Uint8Array([0])), standard(rfc.s)), false);
  });

  test("the RFC private key's seed derives the RFC's ML-DSA-87 key", async () => {
    const sk = standard(rfc.sk);
    assert.deepEqual(await mlDsa87PublicKey(sk.subarray(0, 32)), pk.subarray(0, MLDSA87_PUBLIC_LEN));
  });
});

describe("signing in the console", () => {
  test("keeps the ECDSA key non-extractable and signs with a low s", async () => {
    const pair = await generateEcdsaKey();
    assert.equal(pair.privateKey.extractable, false);
    await assert.rejects(globalThis.crypto.subtle.exportKey("pkcs8", pair.privateKey));
    const point = await ecdsaPublicKey(pair.publicKey);
    assert.equal(point.length, ECDSA_PUBLIC_KEY_LEN);
    assert.equal(point[0], 4);
    assert.deepEqual(await ecdsaPublicKey(pair), point);

    const mlDsaSeed = globalThis.crypto.getRandomValues(new Uint8Array(32));
    const key = await publicKey(mlDsaSeed, point);
    assert.equal(key.length, PUBLIC_KEY_LEN);
    for (let round = 0; round < 8; round += 1) {
      const signature = await sign({ mlDsaSeed, ecdsaKey: pair.privateKey }, "pasejo:request/v1", new Uint8Array([round]));
      assert.ok(signature.length <= MAX_SIGNATURE_LEN);
      assert.ok(sOf(ecdsaHalf(signature)) <= N >> 1n);
      assert.equal(await verify(key, "pasejo:request/v1", new Uint8Array([round]), signature), true);
      assert.equal(await verify(key, "pasejo:request/v2", new Uint8Array([round]), signature), false);
    }
  });

  test("hedges the ML-DSA half unless rnd is all zeros", async () => {
    const pair = await generateEcdsaKey();
    const mlDsaSeed = new Uint8Array(32).fill(5);
    const first = await sign({ mlDsaSeed, ecdsaKey: pair }, "ctx", new Uint8Array(), ZEROS);
    const again = await sign({ mlDsaSeed, ecdsaKey: pair }, "ctx", new Uint8Array(), ZEROS);
    assert.deepEqual(mlDsaHalf(first), mlDsaHalf(again));
    const hedged = await sign({ mlDsaSeed, ecdsaKey: pair }, "ctx", new Uint8Array());
    assert.notDeepEqual(mlDsaHalf(hedged), mlDsaHalf(first));
    const key = await publicKey(mlDsaSeed, await ecdsaPublicKey(pair));
    assert.equal(await verify(key, "ctx", new Uint8Array(), hedged), true);
  });

  test("ML-DSA-87 halves verify only for their key, message representative and length", async () => {
    const seed = new Uint8Array(32).fill(9);
    const representative = await message("ctx", new Uint8Array([1]));
    const half = await signMlDsa87(seed, representative, ZEROS);
    const key = await mlDsa87PublicKey(seed);
    assert.equal(await verifyMlDsa87(key, representative, half), true);
    assert.equal(await verifyMlDsa87(key, representative.subarray(1), half), false);
    assert.equal(await verifyMlDsa87(key.subarray(1), representative, half), false);
    assert.equal(await verifyMlDsa87(key, representative, half.subarray(1)), false);
  });

  test("refuses a compressed or short ECDSA point as part of a public key", async () => {
    const seed = new Uint8Array(32);
    await assert.rejects(publicKey(seed, new Uint8Array(97).fill(2)));
    await assert.rejects(publicKey(seed, new Uint8Array(49)));
  });
});

describe("verifying input from the network", () => {
  const entry = vector.cases[0];
  const key = unb64(entry.public_key);
  const ctx = unb64(entry.ctx);
  const payload = unb64(entry.payload);
  const signature = unb64(entry.signature);

  test("gives false for malformed keys and signatures instead of throwing", async () => {
    const offCurve = key.slice();
    offCurve[PUBLIC_KEY_LEN - 1] ^= 1;
    const compressed = key.slice();
    compressed[MLDSA87_PUBLIC_LEN] = 2;
    for (const [candidateKey, candidateSignature] of [
      [offCurve, signature],
      [compressed, signature],
      [key.subarray(1), signature],
      [key, signature.subarray(0, MLDSA87_SIGNATURE_LEN + 7)],
      [key, concat(signature, new Uint8Array(MAX_SIGNATURE_LEN))],
      [key, new Uint8Array(0)],
      [null, signature],
      [key, "signature"],
      [key, undefined],
    ]) {
      assert.equal(await verify(candidateKey, ctx, payload, candidateSignature), false);
    }
    assert.equal(await verify(key, ctx, null, signature), false);
  });
});

describe("DER and raw ECDSA signatures", () => {
  const der = (body) => concat(new Uint8Array([0x30, body.length]), body);
  const integer = (bytes) => concat(new Uint8Array([0x02, bytes.length]), bytes);

  test("the smallest and largest values encode minimally and round-trip", () => {
    const one = derFromRaw(concat(scalarBytes(1n), scalarBytes(1n)));
    assert.deepEqual(one, Uint8Array.from([0x30, 6, 2, 1, 1, 2, 1, 1]));
    assert.deepEqual(rawFromDer(one), concat(scalarBytes(1n), scalarBytes(1n)));

    // r = n - 1 needs a leading zero; s = n - 1 normalizes to 1.
    const top = derFromRaw(concat(scalarBytes(N - 1n), scalarBytes(N - 1n)));
    assert.deepEqual(top.subarray(0, 5), Uint8Array.from([0x30, 54, 2, 49, 0]));
    assert.deepEqual(rawFromDer(top), concat(scalarBytes(N - 1n), scalarBytes(1n)));

    // s = (n - 1) / 2 is the largest low s and stays.
    const half = N >> 1n;
    assert.deepEqual(rawFromDer(derFromRaw(concat(scalarBytes(5n), scalarBytes(half)))).subarray(48), scalarBytes(half));
    assert.deepEqual(rawFromDer(derFromRaw(concat(scalarBytes(5n), scalarBytes(half + 1n)))).subarray(48), scalarBytes(half));
  });

  test("raw signatures with zero or out-of-range values are refused", () => {
    assert.throws(() => derFromRaw(new Uint8Array(96)));
    assert.throws(() => derFromRaw(concat(scalarBytes(N), scalarBytes(1n))));
    assert.throws(() => derFromRaw(concat(scalarBytes(1n), scalarBytes(0n))));
    assert.throws(() => derFromRaw(new Uint8Array(95)));
  });

  test("only the exact DER encoding parses", () => {
    const valid = der(concat(integer(Uint8Array.of(1)), integer(Uint8Array.of(2))));
    assert.notEqual(rawFromDer(valid), null);
    const cases = {
      "long-form sequence length": concat(Uint8Array.of(0x30, 0x81, 6), valid.subarray(2)),
      "long-form integer length": der(concat(Uint8Array.of(0x02, 0x81, 1, 1), integer(Uint8Array.of(2)))),
      "padded integer": der(concat(integer(Uint8Array.of(0, 1)), integer(Uint8Array.of(2)))),
      "negative integer": der(concat(integer(Uint8Array.of(0x81)), integer(Uint8Array.of(2)))),
      "zero r": der(concat(integer(Uint8Array.of(0)), integer(Uint8Array.of(2)))),
      "zero s": der(concat(integer(Uint8Array.of(1)), integer(Uint8Array.of(0)))),
      "r equal to n": der(concat(integer(concat(Uint8Array.of(0), scalarBytes(N))), integer(Uint8Array.of(2)))),
      "empty integer": der(concat(Uint8Array.of(0x02, 0), integer(Uint8Array.of(2)))),
      "trailing byte": concat(valid, Uint8Array.of(0)),
      "trailing byte inside the sequence": der(concat(integer(Uint8Array.of(1)), integer(Uint8Array.of(2)), Uint8Array.of(0))),
      "third integer": der(concat(integer(Uint8Array.of(1)), integer(Uint8Array.of(2)), integer(Uint8Array.of(3)))),
      "one integer": der(concat(integer(Uint8Array.of(1)), Uint8Array.of(5, 0))),
      "wrong sequence length": Uint8Array.of(0x30, 7, 2, 1, 1, 2, 1, 2),
      "truncated": valid.subarray(0, valid.length - 1),
      "set tag": concat(Uint8Array.of(0x31), valid.subarray(1)),
      "bit string tag": der(concat(Uint8Array.of(0x03, 1, 1), integer(Uint8Array.of(2)))),
      empty: new Uint8Array(0),
    };
    for (const [name, encoding] of Object.entries(cases)) {
      assert.equal(rawFromDer(encoding), null, name);
    }
    assert.equal(rawFromDer("30"), null);
  });
});
