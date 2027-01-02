// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { parse } from "../main.mjs";
import { PINS } from "../tools.mjs";

const read = (path) => readFileSync(new URL(path, import.meta.url), "utf8");

test("the command line", () => {
  assert.deepEqual(parse(["staging"]), {
    environment: "staging",
    check: false,
    teamDomain: undefined,
    infrastructure: undefined,
    store: undefined,
  });
  const options = parse(["--check", "production", "--team-domain", "a", "--store", "b", "--infrastructure", "/c"]);
  assert.deepEqual(options, {
    environment: "production",
    check: true,
    teamDomain: "a",
    infrastructure: "/c",
    store: "b",
  });
  assert.deepEqual(parse(["--help"]), { help: true });
  for (const args of [[], ["testing"], ["staging", "production"], ["staging", "--force"]]) {
    assert.throws(() => parse(args));
  }
});

test("breto installs the pinned tools, and worker-build fits the worker crate", () => {
  const breto = read("../../.breto.edn");
  for (const tool of ["wrangler", "worker-build"]) {
    assert.ok(breto.includes(`"${tool}@${PINS[tool]}"`), tool);
  }
  const [, worker] = /name = "worker"\nversion = "(\d+\.\d+)\./.exec(read("../../../../Cargo.lock"));
  assert.ok(PINS["worker-build"].startsWith(`${worker}.`), `worker ${worker}`);
});

test("the fakes answer as the pinned wrangler and worker-build do", () => {
  // Their texts, codes and output entries were read from these versions. Read
  // them again before moving the pins.
  assert.equal(PINS.wrangler, "4.177.0");
  assert.equal(PINS["worker-build"], "0.9.0");
});
