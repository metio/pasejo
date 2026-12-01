// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

// The audit tree: a Merkle tree over the heads of every audit chain on a
// server, after RFC 9162. The server signs each tree head together with
// the digest of the one before, so a browser holding a pin notices when a
// chain is rolled back or dropped, or when the tree heads fork.
//
// Hashes travel as base64url strings. Every hash is decoded to exactly 32
// bytes before it is compared, which makes its string form canonical.

import { b64, concat, fromUtf8, sha256, unb64, unb64Fixed, utf8 } from "./encoding.js";
import { Context, verify } from "./envelope.js";
import { ProtocolError } from "./log.js";

function hash32(text, what = "hash") {
  return b64(unb64Fixed(text, 32, what));
}

function seqOf(value, what) {
  if (!Number.isSafeInteger(value) || value < 0) {
    throw new ProtocolError(`malformed ${what}`);
  }
  return value;
}

function checkedLeaf(leaf) {
  if (typeof leaf !== "object" || leaf === null || typeof leaf.chain !== "string") {
    throw new ProtocolError("malformed audit tree leaf");
  }
  return { chain: leaf.chain, seq: seqOf(leaf.seq, "audit tree leaf"), hash: hash32(leaf.hash) };
}

/**
 * The leaf's bytes: the chain name's length as a big-endian u16, the name
 * in UTF-8, the sequence number as a big-endian u64 and the chain's hash.
 */
export function leafBytes(leaf) {
  const name = utf8(leaf.chain).subarray(0, 0xffff);
  const bytes = new Uint8Array(2 + name.length + 8 + 32);
  const view = new DataView(bytes.buffer);
  view.setUint16(0, name.length);
  bytes.set(name, 2);
  view.setBigUint64(2 + name.length, BigInt(leaf.seq));
  bytes.set(unb64Fixed(leaf.hash, 32, "hash"), 2 + name.length + 8);
  return bytes;
}

/** The leaf's hash in the tree: SHA-256 of 0x00 and its bytes. */
export async function leafHash(leaf) {
  return b64(await sha256(concat(new Uint8Array([0]), leafBytes(leaf))));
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

async function subtreeRoot(hashes) {
  if (hashes.length === 0) {
    return b64(await sha256(new Uint8Array(0)));
  }
  if (hashes.length === 1) {
    return hashes[0];
  }
  const k = split(hashes.length);
  return node(await subtreeRoot(hashes.slice(0, k)), await subtreeRoot(hashes.slice(k)));
}

/** The root of the tree over `leaves`, in the order given. */
export async function root(leaves) {
  return subtreeRoot(await Promise.all(leaves.map(leafHash)));
}

async function path(index, hashes, out) {
  if (hashes.length <= 1) {
    return;
  }
  const k = split(hashes.length);
  if (index < k) {
    await path(index, hashes.slice(0, k), out);
    out.push(await subtreeRoot(hashes.slice(k)));
  } else {
    await path(index - k, hashes.slice(k), out);
    out.push(await subtreeRoot(hashes.slice(0, k)));
  }
}

/**
 * The proof that `leaves[index]` is part of the tree over `leaves`:
 * `{leaf, index, path}`, or null when `index` is out of range.
 */
export async function prove(leaves, index) {
  if (!(index >= 0 && index < leaves.length)) {
    return null;
  }
  const hashes = await Promise.all(leaves.map(leafHash));
  const siblings = [];
  await path(index, hashes, siblings);
  return { leaf: structuredClone(leaves[index]), index, path: siblings };
}

const PROOF_REFUSED = "the inclusion proof does not match the tree head";

/**
 * Checks that `proof` places its leaf in the tree of `size` leaves with
 * `rootHash`, after RFC 9162 section 2.1.3.2. Positions are BigInts, since
 * JavaScript's bit operators truncate to 32 bits.
 */
export async function verifyInclusion(proof, size, rootHash) {
  if (
    typeof proof !== "object" ||
    proof === null ||
    !Number.isSafeInteger(proof.index) ||
    proof.index < 0 ||
    !Array.isArray(proof.path) ||
    !Number.isSafeInteger(size)
  ) {
    throw new ProtocolError(PROOF_REFUSED);
  }
  if (proof.index >= size) {
    throw new ProtocolError(PROOF_REFUSED);
  }
  let index = BigInt(proof.index);
  let last = BigInt(size) - 1n;
  let hash = await leafHash(checkedLeaf(proof.leaf));
  for (const sibling of proof.path) {
    if (last === 0n) {
      throw new ProtocolError(PROOF_REFUSED);
    }
    const other = hash32(sibling);
    if ((index & 1n) === 1n || index === last) {
      hash = await node(other, hash);
      if ((index & 1n) === 0n) {
        while ((index & 1n) === 0n && index !== 0n) {
          index >>= 1n;
          last >>= 1n;
        }
      }
    } else {
      hash = await node(hash, other);
    }
    index >>= 1n;
    last >>= 1n;
  }
  if (last !== 0n || hash !== hash32(rootHash)) {
    throw new ProtocolError(PROOF_REFUSED);
  }
}

/**
 * Parses a tree head's payload `{seq, time, size, root, prev}` after
 * checking the server's signature over it.
 */
export async function verifyTreeHead(head, serverKey) {
  const refused = () => new ProtocolError("the tree head is not signed by the server");
  let payload;
  let signature;
  try {
    payload = unb64(head.payload);
    signature = unb64Fixed(head.signature, 64, "signature");
  } catch {
    throw refused();
  }
  if (!(await verify(Context.TreeHead, payload, serverKey, signature))) {
    throw refused();
  }
  try {
    const parsed = JSON.parse(fromUtf8(payload));
    return {
      seq: seqOf(parsed.seq, "tree head"),
      time: seqOf(parsed.time, "tree head"),
      size: seqOf(parsed.size, "tree head"),
      root: hash32(parsed.root),
      prev: hash32(parsed.prev),
    };
  } catch {
    throw new ProtocolError("malformed tree head");
  }
}

/** The digest the next tree head names as `prev`: SHA-256 of the payload's bytes. */
export async function treeDigest(head) {
  return b64(await sha256(unb64(head.payload)));
}

function pinnedLeaf(pin) {
  if (!pin || pin.leaf === null || pin.leaf === undefined) {
    return null;
  }
  return [pin.leaf[0], hash32(pin.leaf[1])];
}

/**
 * Checks the tree heads received for `chain` and returns `{tree, leaf,
 * pin}`: the latest tree head's payload (null while the server has signed
 * none), the chain's leaf in it (null while the chain is younger than the
 * tree) and the pin `{tree, digest, leaf: [seq, hash] | null}` to keep.
 *
 * `heads` are the tree heads after the pinned one up to the latest, oldest
 * first; without a pin, the latest alone. Each must carry the server's
 * signature, follow its predecessor by sequence number and name its digest
 * as `prev`; the first must continue the pin or be the pinned tree head
 * itself. `proof` must place the chain's leaf in the latest tree head.
 * Once a pin holds a leaf, the chain may never leave the tree and its leaf
 * may only move forward: an equal sequence number must carry the same hash.
 */
export async function checkAnchor(chain, serverKey, pin, heads, proof) {
  if (heads.length === 0) {
    if (pin) {
      throw new ProtocolError("the server withholds the audit tree heads");
    }
    if (proof) {
      throw new ProtocolError("an inclusion proof without a tree head");
    }
    return { tree: null, leaf: null, pin: null };
  }
  let previous = pin ? { seq: pin.tree, digest: hash32(pin.digest) } : null;
  let latest = null;
  let latestDigest = null;
  for (const [offset, head] of heads.entries()) {
    let payload;
    try {
      payload = await verifyTreeHead(head, serverKey);
    } catch {
      throw new ProtocolError("an audit tree head is not signed by the server");
    }
    const digest = await treeDigest(head);
    if (previous && offset === 0 && payload.seq === previous.seq) {
      if (digest !== previous.digest) {
        throw new ProtocolError("the audit tree head contradicts the pinned one");
      }
    } else if (previous && (payload.seq !== previous.seq + 1 || payload.prev !== previous.digest)) {
      throw new ProtocolError("the audit tree heads do not continue the pinned one");
    }
    previous = { seq: payload.seq, digest };
    latest = payload;
    latestDigest = digest;
  }
  const pinned = pinnedLeaf(pin);
  let leaf = null;
  if (proof) {
    if (proof.leaf?.chain !== chain) {
      throw new ProtocolError("the inclusion proof is for another chain");
    }
    await verifyInclusion(proof, latest.size, latest.root);
    leaf = checkedLeaf(proof.leaf);
    if (pinned && (leaf.seq < pinned[0] || (leaf.seq === pinned[0] && leaf.hash !== pinned[1]))) {
      throw new ProtocolError("the audit tree rolled the chain back behind the pinned head");
    }
  } else if (pinned) {
    throw new ProtocolError("the audit tree head omits the chain");
  }
  return {
    tree: latest,
    leaf,
    pin: { tree: latest.seq, digest: latestDigest, leaf: leaf ? [leaf.seq, leaf.hash] : null },
  };
}

/**
 * Checks a chain's leaf against the events a browser verified: events
 * `firstSeq` through `last[0]` of the chain, ending in hash `last[1]`, and
 * `hashAt`, which answers the hash of a verified event by sequence number.
 *
 * A leaf beyond the last verified event means the server withholds events
 * the tree vouches for; a leaf within the verified range must name the
 * event's hash. A leaf before `firstSeq` names a pruned event and is not
 * checked.
 */
export function checkLeaf(leaf, firstSeq, last, hashAt) {
  if (leaf.seq > last[0]) {
    throw new ProtocolError("the server withholds events the audit tree includes");
  }
  if (leaf.seq < firstSeq) {
    return;
  }
  const hash = leaf.seq === last[0] ? last[1] : hashAt(leaf.seq);
  if (hash === undefined || hash === null) {
    return;
  }
  if (hash32(hash) !== hash32(leaf.hash)) {
    throw new ProtocolError("the audit tree contradicts the chain's events");
  }
}
