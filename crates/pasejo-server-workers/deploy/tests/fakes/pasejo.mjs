// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

/** pasejo's secret list, show and add over the entries in the state. */

import { readFileSync } from "node:fs";
import { args, fail, record, save, state } from "./shared.mjs";

const [group, action, ...rest] = args;
const store = rest.includes("--store") ? rest[rest.indexOf("--store") + 1] : undefined;
const entry = rest.at(-1);
const input = action === "add" ? readFileSync(0, "utf8") : undefined;
record(input);

if (group !== "secret") {
  fail(`unexpected ${group}`);
}
if (state.store.unreadable || store !== state.store.name) {
  fail("could not decrypt the store");
}
const { entries } = state.store;
if (action === "list") {
  Object.keys(entries).forEach((name) => console.log(name));
} else if (action === "show") {
  if (!(entry in entries)) {
    fail("no secret found");
  }
  console.log(entries[entry].split("\n")[0]);
} else if (action === "add") {
  if (entry in entries && !rest.includes("--force")) {
    fail("the secret exists already");
  }
  if (state.store.refuseAdd === entry) {
    fail("the store is read-only");
  }
  entries[entry] = state.store.corrupts ? `${input.slice(1)}A` : input;
  save();
  if (state.store.failsAfterAdd) {
    fail("the push hook failed");
  }
} else {
  fail(`unexpected ${action}`);
}
