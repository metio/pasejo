// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

import assert from "node:assert/strict";
import { test } from "node:test";
import { createWorld, deployed, entry, refuses, stored } from "./world.mjs";

test("an unreadable store", async (t) => {
  const world = await createWorld(t);
  world.change((state) => {
    state.store.unreadable = true;
  });
  await refuses(world, "staging", /password store could not be read/);
});

test("every key the Worker holds and the store lacks is named at once", async (t) => {
  const world = await createWorld(t);
  deployed(world, "production");
  world.change((state) => {
    state.store.entries = {};
  });
  const output = await refuses(world, "production", /the Worker holds MASTER_KEY/);
  assert.match(output, /the Worker holds SNAPSHOT_KEY/);
  assert.match(output, /the Worker holds OPERATOR_TOKEN_SHA256 .*add a token of your own/);
});

test("a malformed stored key is named and not shown", async (t) => {
  const world = await createWorld(t);
  world.change((state) => {
    state.store.entries[entry("staging", "master-key")] = "too-short-a-key";
    state.store.entries[entry("staging", "operator-token")] = "";
  });
  const output = await refuses(world, "staging", /staging\/master-key is not base64url of 32 bytes/);
  assert.match(output, /staging\/operator-token is empty/);
  assert.ok(!output.includes("too-short-a-key"));
});

test("the two codes of a missing Worker mean that it holds no secrets", async (t) => {
  for (const code of [10007, 10090]) {
    const world = await createWorld(t);
    world.change((state) => {
      state.cloudflare.broken["/secrets"] = [404, code, "not found"];
    });
    const { code: exit, output } = await world.deploy("staging", { check: true });
    assert.equal(exit, 0, output);
    assert.match(output, /generate infrastructure\/metio\/pasejo-hosted\/staging\/master-key/);
  }
});

test("any other failure leaves the secrets of the Worker unknown", async (t) => {
  for (const failure of [[403, 10000, "no"], [500, 10013, "no"], [404, 7003, "no"], "network"]) {
    const world = await createWorld(t);
    world.change((state) => {
      state.cloudflare.broken["/secrets"] = failure;
    });
    await refuses(world, "staging", /MASTER_KEY: the secrets of the Worker could not be listed/);
  }
});

test("applied migrations that cannot be read", async (t) => {
  const world = await createWorld(t);
  world.change((state) => {
    state.cloudflare.broken["/query"] = [500, 7500, "internal error"];
  });
  await refuses(world, "staging", /applied migrations of pasejo-staging-directory could not be read/);
});

test("a hostname that belongs to somebody else", async (t) => {
  const world = await createWorld(t);
  world.change((state) => {
    state.cloudflare.domains = [{ hostname: "staging.pasejo.org", service: "website" }];
  });
  await refuses(world, "staging", /belongs to the Worker website/);

  world.change((state) => {
    state.cloudflare.domains = [];
  });
  world.world.resolve = async (_, type) => {
    if (type === "AAAA") {
      return ["2001:db8::1"];
    }
    throw Object.assign(new Error("no data"), { code: "ENODATA" });
  };
  await refuses(world, "staging", /resolves already although no Worker has it; remove its AAAA record/);

  world.world.resolve = async () => {
    throw Object.assign(new Error("queryA ESERVFAIL"), { code: "ESERVFAIL" });
  };
  await refuses(world, "staging", /could not be found out: queryA ESERVFAIL/);

  // The Worker's own domain resolves, and DNS is not asked.
  world.change((state) => {
    state.cloudflare.domains = [{ hostname: "staging.pasejo.org", service: "pasejo-staging" }];
  });
  assert.equal((await world.deploy("staging")).code, 0);
});

test("a damaged copy of a key the Worker keeps is reported", async (t) => {
  for (const check of [true, false]) {
    const world = await createWorld(t);
    deployed(world, "production");
    world.change((state) => {
      state.store.entries[entry("production", "master-key")] = "garbage";
      state.store.entries[entry("production", "snapshot-key")] = "";
    });
    const output = await refuses(world, "production", /production\/master-key is not base64url of 32 bytes/, { check });
    assert.match(output, /production\/snapshot-key is not base64url of 32 bytes/);
    assert.ok(!output.includes("garbage"));
  }
});
