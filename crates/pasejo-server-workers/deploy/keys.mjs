// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * What the password store and the Worker hold of each key, and what follows
 * from it. Nothing here reads or writes either of them.
 */

import { createHash } from "node:crypto";

/** Base64url of 32 bytes, unpadded: the form the Worker parses its keys from. */
const KEY_SHAPE = /^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$/;

/**
 * The secrets whose source is an entry of the password store. A Worker secret
 * cannot be read back, so `replaceable` says whether setting the stored value
 * over an unknown one is safe: nothing was sealed under the operator token,
 * while a changed MASTER_KEY or SNAPSHOT_KEY would orphan what was.
 */
export const KEYS = [
  { secret: "MASTER_KEY", entry: "master-key", replaceable: false },
  { secret: "SNAPSHOT_KEY", entry: "snapshot-key", replaceable: false },
  { secret: "OPERATOR_TOKEN_SHA256", entry: "operator-token", replaceable: true },
];

/** The secrets a deployed Worker has to hold. */
export const SECRETS = [...KEYS.map((key) => key.secret), "TURNSTILE_SECRET"];

export function entryName(environment, key) {
  return `infrastructure/metio/pasejo-hosted/${environment}/${key.entry}`;
}

/**
 * Decides what a run does about one key.
 *
 * `store` and `worker` are `{ names }`, a set, when they were read, and
 * `{ unknown }`, the reason, when they were not. Answers `{ action, why }`
 * with the action `generate`, `set`, `keep` or `refuse`.
 */
export function decide(key, environment, store, worker) {
  const entry = entryName(environment, key);
  if (store.unknown) {
    return { action: "refuse", why: `${entry}: the password store could not be read: ${store.unknown}` };
  }
  if (worker.unknown) {
    return { action: "refuse", why: `${key.secret}: the secrets of the Worker could not be listed: ${worker.unknown}` };
  }
  const stored = store.names.has(entry);
  const held = worker.names.has(key.secret);
  if (stored && !held) {
    return { action: "set", why: `the Worker lacks ${key.secret} and gets the value of ${entry}` };
  }
  if (stored && key.replaceable) {
    return { action: "set", why: `${key.secret} is set again from ${entry}` };
  }
  if (stored) {
    return {
      action: "keep",
      why: `${key.secret} on the Worker stays as it is; Cloudflare does not hand it out, so it cannot be compared with ${entry}`,
    };
  }
  if (!held) {
    return { action: "generate", why: `${entry} is generated, stored and set as ${key.secret}` };
  }
  return {
    action: "refuse",
    why: key.replaceable
      ? `the Worker holds ${key.secret} and the store lacks ${entry}; add a token of your own to ${entry} and run the command again`
      : `the Worker holds ${key.secret} and the store lacks ${entry}; a new key would orphan what the old one protects, so restore the entry from a backup of the store`,
  };
}

/** Why a stored value cannot be used, or null. The reason never quotes it. */
export function shapeProblem(key, value) {
  if (key.secret === "OPERATOR_TOKEN_SHA256") {
    return value === "" ? "is empty" : null;
  }
  return KEY_SHAPE.test(value) ? null : "is not base64url of 32 bytes";
}

/** A new key or token from 32 random bytes. */
export function generate(randomBytes) {
  return randomBytes(32).toString("base64url");
}

/** What the Worker receives for a stored value. */
export function secretValue(key, value) {
  return key.secret === "OPERATOR_TOKEN_SHA256"
    ? createHash("sha256").update(value, "utf8").digest("hex")
    : value;
}
