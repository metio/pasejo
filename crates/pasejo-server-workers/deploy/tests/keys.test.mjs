// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

import assert from "node:assert/strict";
import { test } from "node:test";
import { KEYS, decide, entryName, generate, secretValue, shapeProblem } from "../keys.mjs";
import { KEY, sha256 } from "./world.mjs";

const [master, snapshot, operator] = KEYS;
const known = (...names) => ({ names: new Set(names) });
const unknown = { unknown: "it broke" };

/** The action for every row of the table: store, Worker, sealing keys, operator token. */
const TABLE = [
  ["lacks", "lacks", "generate", "generate"],
  ["has", "lacks", "set", "set"],
  ["has", "has", "keep", "set"],
  ["lacks", "has", "refuse", "refuse"],
  ["unreadable", "lacks", "refuse", "refuse"],
  ["unreadable", "has", "refuse", "refuse"],
  ["unreadable", "unknown", "refuse", "refuse"],
  ["lacks", "unknown", "refuse", "refuse"],
  ["has", "unknown", "refuse", "refuse"],
];

for (const [store, worker, sealing, token] of TABLE) {
  test(`a store that is or ${store} and a Worker that is or ${worker}`, () => {
    for (const [key, expected] of [
      [master, sealing],
      [snapshot, sealing],
      [operator, token],
    ]) {
      const stores = { lacks: known(), has: known(entryName("staging", key)), unreadable: unknown };
      const workers = { lacks: known(), has: known(key.secret), unknown };
      const { action, why } = decide(key, "staging", stores[store], workers[worker]);
      assert.equal(action, expected, key.secret);
      assert.ok(why.includes(key.secret) || why.includes(entryName("staging", key)), why);
    }
  });
}

test("an entry of the other environment does not count", () => {
  const { action } = decide(master, "staging", known(entryName("production", master)), known());
  assert.equal(action, "generate");
});

test("a lost operator token names the way out, a lost key does not offer a new one", () => {
  assert.match(decide(operator, "production", known(), known(operator.secret)).why, /add a token of your own/);
  assert.match(decide(master, "production", known(), known(master.secret)).why, /restore the entry/);
});

test("the shape of a stored key", () => {
  assert.equal(shapeProblem(master, KEY), null);
  for (const value of ["", KEY.slice(1), `${KEY}A`, `${KEY.slice(0, -1)}=`, `${KEY.slice(0, -1)}B`]) {
    const problem = shapeProblem(snapshot, value);
    assert.match(problem, /not base64url of 32 bytes/);
  }
  assert.equal(shapeProblem(operator, "any text of one's own"), null);
  assert.match(shapeProblem(operator, ""), /empty/);
});

test("a generated key has the shape, and the Worker gets the digest of the token only", () => {
  const value = generate((size) => Buffer.alloc(size, 0xff));
  assert.equal(shapeProblem(master, value), null);
  assert.equal(secretValue(master, value), value);
  assert.equal(secretValue(operator, "token"), sha256("token"));
});
