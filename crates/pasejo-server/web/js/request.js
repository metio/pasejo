// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

// Request proofs: every authenticated request is signed with the device key
// over its method, path, time, nonce, body hash and token hash. A hybrid
// signer's proof is the composite signature value mldsaSig || ed25519Sig
// of RFC 10073 (section 4.3), which a session bound to a hybrid key
// requires.

import { b64, concat, random, sha256, utf8 } from "./encoding.js";
import { Context, signWith } from "./envelope.js";

export const AUTHORIZATION_SCHEME = "Pasejo";

/** The bytes a request proof signs. */
export async function proofMessage(method, pathAndQuery, timestamp, nonce, body, token) {
  return utf8(
    [
      method.toUpperCase(),
      pathAndQuery,
      String(timestamp),
      nonce,
      b64(await sha256(body)),
      b64(await sha256(utf8(token))),
    ].join("\n"),
  );
}

/** The headers that authenticate a request. */
export async function prove(method, pathAndQuery, timestamp, body, token, signer, nonce = b64(random(16))) {
  const { signature: ed25519, mlDsa } = await signWith(
    Context.Request,
    await proofMessage(method, pathAndQuery, timestamp, nonce, body, token),
    signer,
  );
  const signature = mlDsa ? concat(mlDsa, ed25519) : ed25519;
  return {
    authorization: `${AUTHORIZATION_SCHEME} ${token}`,
    "pasejo-timestamp": String(timestamp),
    "pasejo-nonce": nonce,
    "pasejo-proof": b64(signature),
  };
}
