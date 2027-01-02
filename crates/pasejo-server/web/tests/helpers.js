// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

import { createECDH } from "node:crypto";
import { readFileSync } from "node:fs";
import { publicKey as compositePublicKey } from "../js/composite.js";
import { sealSigningSeed } from "../js/devicekeys.js";
import { b64, unb64 } from "../js/encoding.js";
import * as core from "../js/core.js";
import { provide } from "../js/xwing.js";

// Node's fetch reads no file URLs, so the console's WebAssembly modules are
// handed over from disk for every script that imports these helpers.
provide(readFileSync(new URL("../js/xwing.wasm", import.meta.url)));
await core.provide(readFileSync(new URL("../js/core.wasm", import.meta.url)));
await core.load();

const VECTORS = new URL("../../../pasejo-protocol/vectors/console.json", import.meta.url);

/** The vectors the Rust test in crates/pasejo-protocol/tests/vectors.rs verifies too. */
export const vectors = JSON.parse(readFileSync(VECTORS, "utf8"));

/** Recovery recipients of each kind: age's own two, an SSH key and an age plugin's. */
export const RECIPIENTS = {
  postQuantum: JSON.stringify(vectors).match(/age1pq1[a-z0-9]{1952}(?![a-z0-9])/)[0],
  classic: "age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p",
  ssh: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHsKLqeplhpW+uObz5dvMgjz1OxfM/XXUB+VHtZ6isGN",
  plugin: "age1yubikey1qwsty007m06gpd0cky5ccern8v5tmg8m3n5ec7c64s9n8hzlaqrv6u3njvu",
};

/** The 97-byte uncompressed P-384 point of a 48-byte scalar. */
export function ecdsaPoint(scalar) {
  const ecdh = createECDH("secp384r1");
  ecdh.setPrivateKey(scalar);
  return new Uint8Array(ecdh.getPublicKey());
}

function keyBytes(key) {
  return {
    mlDsaSeed: typeof key.ml_dsa_seed === "string" ? unb64(key.ml_dsa_seed) : key.ml_dsa_seed,
    scalar: typeof key.ecdsa_scalar === "string" ? unb64(key.ecdsa_scalar) : key.ecdsa_scalar,
  };
}

/**
 * The signer of a vector key `{ml_dsa_seed, ecdsa_scalar}` (base64url or
 * bytes), as envelope.js takes it.
 */
export async function signingKey(key) {
  const { mlDsaSeed, scalar } = keyBytes(key);
  const point = ecdsaPoint(scalar);
  const jwk = {
    kty: "EC",
    crv: "P-384",
    x: b64(point.subarray(1, 49)),
    y: b64(point.subarray(49, 97)),
    d: b64(scalar),
  };
  const ecdsaKey = await globalThis.crypto.subtle.importKey("jwk", jwk, { name: "ECDSA", namedCurve: "P-384" }, false, [
    "sign",
  ]);
  return { mlDsaSeed, ecdsaKey };
}

/** The composite public key of a vector key. */
export function publicKey(key) {
  const { mlDsaSeed, scalar } = keyBytes(key);
  return compositePublicKey(mlDsaSeed, ecdsaPoint(scalar));
}

/**
 * The signing parts of browser device `id` from a vector key, as
 * devicekeys.js shapes them: the P-384 CryptoKey, the ML-DSA-87 seed sealed
 * under a non-extractable key, and the composite public key.
 */
export async function deviceKeys(id, key) {
  const signer = await signingKey(key);
  return {
    ecdsaKey: signer.ecdsaKey,
    ...(await sealSigningSeed(id, signer.mlDsaSeed)),
    signingPublic: await publicKey(key),
  };
}

/** A vector key whose bytes all are `byte`, as the Rust vectors derive them. */
export function vectorKey(byte) {
  return { ml_dsa_seed: new Uint8Array(32).fill(byte), ecdsa_scalar: new Uint8Array(48).fill(byte) };
}

/** A key-value store over a Map, with the interface of kv.js. */
export function memoryStore() {
  const values = new Map();
  return {
    values,
    get: async (key) => values.get(key),
    put: async (key, value) => void values.set(key, value),
    delete: async (key) => void values.delete(key),
  };
}

/**
 * A fetch that routes requests to `handlers` keyed by "METHOD /path" (the
 * path without its query) and records every request.
 */
export function fakeFetch(handlers) {
  const requests = [];
  const fetch = async (url, init = {}) => {
    const parsed = new URL(url, "http://console.test");
    const method = init.method ?? "GET";
    const body = init.body ? new TextDecoder().decode(init.body) : "";
    const request = { method, path: parsed.pathname, query: parsed.search, headers: init.headers ?? {}, body };
    requests.push(request);
    const handler = handlers[`${method} ${parsed.pathname}`];
    if (!handler) {
      return new Response(JSON.stringify({ code: "not_found", message: `no handler for ${method} ${parsed.pathname}` }), {
        status: 404,
      });
    }
    const answer = await handler(request);
    if (answer instanceof Response) {
      return answer;
    }
    return new Response(answer === undefined ? "" : JSON.stringify(answer), { status: 200 });
  };
  return { fetch, requests };
}

export function errorResponse(status, code, message = code) {
  return new Response(JSON.stringify({ code, message }), { status });
}
