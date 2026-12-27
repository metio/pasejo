// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

// The server's side of the audit tree, a Merkle tree after RFC 9162, for
// the fake server: the roots it signs and the proofs it answers. Hashes
// are base64url strings.

import { b64, concat, sha256, unb64, utf8 } from "../js/encoding.js";

async function leafHash(leaf) {
  const name = utf8(leaf.chain);
  const head = new Uint8Array(3);
  new DataView(head.buffer).setUint16(1, name.length);
  const seq = new Uint8Array(8);
  new DataView(seq.buffer).setBigUint64(0, BigInt(leaf.seq));
  return b64(await sha256(concat(head, name, seq, unb64(leaf.hash))));
}

async function node(left, right) {
  return b64(await sha256(concat(new Uint8Array([1]), unb64(left), unb64(right))));
}

/** The largest power of two below `n`, for `n` of at least 2. */
function split(n) {
  let k = 1;
  while (k * 2 < n) {
    k *= 2;
  }
  return k;
}

async function subtree(hashes) {
  if (hashes.length <= 1) {
    return hashes[0] ?? b64(await sha256(new Uint8Array(0)));
  }
  const k = split(hashes.length);
  return node(await subtree(hashes.slice(0, k)), await subtree(hashes.slice(k)));
}

async function path(index, hashes) {
  if (hashes.length <= 1) {
    return [];
  }
  const k = split(hashes.length);
  return index < k
    ? [...(await path(index, hashes.slice(0, k))), await subtree(hashes.slice(k))]
    : [...(await path(index - k, hashes.slice(k))), await subtree(hashes.slice(0, k))];
}

/** The root of the tree over `leaves`, in the order given. */
export async function root(leaves) {
  return subtree(await Promise.all(leaves.map(leafHash)));
}

/** The proof that `leaves[index]` is part of the tree over `leaves`. */
export async function prove(leaves, index) {
  const hashes = await Promise.all(leaves.map(leafHash));
  return { leaf: structuredClone(leaves[index]), index, path: await path(index, hashes) };
}

/** What the next tree head names as `prev`: SHA-256 of the payload's bytes. */
export async function digest(head) {
  return b64(await sha256(unb64(head.payload)));
}
