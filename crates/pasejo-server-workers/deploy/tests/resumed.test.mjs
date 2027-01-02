// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

import assert from "node:assert/strict";
import { test } from "node:test";
import {
  NOTHING,
  OTHER_KEY,
  SECRETS,
  STAGING_ID,
  createWorld,
  deployed,
  entry,
  stored,
  worker,
} from "./world.mjs";

test("resumed after a migration Cloudflare refused", async (t) => {
  const world = await createWorld(t);
  world.change((state) => {
    state.migrationFails = state.migrations[2];
  });
  const { code, output } = await world.deploy("staging");
  assert.equal(code, 1);
  assert.match(output, /\[FAILED\] D1 migrations/);
  assert.match(output, /migrations of pasejo-staging-directory may have been applied/);
  assert.ok(!output.includes(NOTHING));
  assert.equal(stored(world, "staging", "master-key"), undefined);
  assert.equal(worker(world, "staging"), undefined);

  world.change((state) => {
    delete state.migrationFails;
  });
  const second = await world.deploy("staging");
  assert.equal(second.code, 0, second.output);
  assert.deepEqual(world.state().cloudflare.databases[STAGING_ID].migrations, world.state().migrations);
});

test("a migration that is still missing afterwards", async (t) => {
  const world = await createWorld(t);
  world.change((state) => {
    state.migrationSkips = state.migrations.at(-1);
  });
  const { code, output } = await world.deploy("staging");
  assert.equal(code, 1);
  assert.match(output, /still lacks 0005_billing\.sql/);
});

test("resumed after the store refused the second key", async (t) => {
  const world = await createWorld(t);
  world.change((state) => {
    state.store.refuseAdd = entry("staging", "snapshot-key");
  });
  const { code, output } = await world.deploy("staging");
  assert.equal(code, 1);
  assert.match(output, /\[FAILED\] keys/);
  assert.match(output, /staging\/master-key was added to the password store/);
  assert.equal(worker(world, "staging"), undefined);
  const first = stored(world, "staging", "master-key");

  world.change((state) => {
    delete state.store.refuseAdd;
  });
  assert.equal((await world.deploy("staging")).code, 0);
  assert.equal(stored(world, "staging", "master-key"), first);
  assert.equal(worker(world, "staging").secrets.MASTER_KEY, first);
});

test("a key that does not read back never reaches the Worker", async (t) => {
  const world = await createWorld(t);
  world.change((state) => {
    state.store.corrupts = true;
  });
  const { code, output } = await world.deploy("staging");
  assert.equal(code, 1);
  assert.match(output, /does not read back as it was stored|is not base64url/);
  assert.equal(worker(world, "staging"), undefined);
});

for (const how of ["refused", "stub", "fails after the upload"]) {
  test(`resumed after a deploy that ended as: ${how}`, async (t) => {
    const world = await createWorld(t);
    world.change((state) => {
      state.deploy = how;
    });
    const { code, output } = await world.deploy("production");
    assert.equal(code, 1);
    assert.match(output, /\[FAILED\] deploy/);
    assert.match(output, /the Worker pasejo may have been deployed/);
    const { entries } = world.state().store;

    world.change((state) => {
      delete state.deploy;
    });
    const second = await world.deploy("production");
    assert.equal(second.code, 0, second.output);
    assert.deepEqual(world.state().store.entries, entries);
    const { secrets } = worker(world, "production");
    assert.equal(secrets.MASTER_KEY, entries[entry("production", "master-key")]);
    assert.deepEqual(Object.keys(secrets).sort(), SECRETS);
  });
}

test("secrets that change during the run stop it before the upload", async (t) => {
  const world = await createWorld(t);
  const { randomBytes } = world.world;
  world.world.randomBytes = (size) => {
    world.change((state) => {
      state.cloudflare.workers["pasejo-staging"] = { secrets: { MASTER_KEY: OTHER_KEY }, deployments: [] };
    });
    return randomBytes(size);
  };
  const { code, output } = await world.deploy("staging");
  assert.equal(code, 1);
  assert.match(output, /changed during this run/);
  assert.equal(worker(world, "staging").secrets.MASTER_KEY, OTHER_KEY);
});

test("another version active at the end, and the run after it", async (t) => {
  const world = await createWorld(t);
  world.change((state) => {
    state.deploy = "overtaken";
  });
  const { code, output } = await world.deploy("staging");
  assert.equal(code, 1);
  assert.match(output, /\[FAILED\] confirmation/);
  assert.match(output, /deployed version version-1, but active is someone-else at 100 %/);
  world.change((state) => {
    delete state.deploy;
  });
  assert.equal((await world.deploy("staging")).code, 0);
});

test("a secret missing at the end", async (t) => {
  const world = await createWorld(t);
  world.change((state) => {
    state.deploy = "loses a secret";
  });
  const { code, output } = await world.deploy("staging");
  assert.equal(code, 1);
  assert.match(output, /pasejo-staging lacks TURNSTILE_SECRET/);
});

test("a deployment that shows up late is waited for", async (t) => {
  const world = await createWorld(t);
  world.change((state) => {
    state.deploy = "overtaken";
  });
  let waits = 0;
  world.world.sleep = async () => {
    waits += 1;
    world.change((state) => {
      state.cloudflare.workers["pasejo-staging"].deployments.shift();
    });
  };
  assert.equal((await world.deploy("staging")).code, 0);
  assert.equal(waits, 1);
});

test("a key another run stored meanwhile is not replaced", async (t) => {
  const world = await createWorld(t);
  const name = entry("staging", "master-key");
  const { randomBytes } = world.world;
  world.world.randomBytes = (size) => {
    world.change((state) => {
      state.store.entries[name] ??= OTHER_KEY;
    });
    return randomBytes(size);
  };
  const { code, output } = await world.deploy("staging");
  assert.equal(code, 1);
  assert.match(output, /staging\/master-key could not be stored/);
  assert.equal(stored(world, "staging", "master-key"), OTHER_KEY);
  assert.equal(worker(world, "staging"), undefined);
});

test("a store that fails after it wrote the key may have changed", async (t) => {
  const world = await createWorld(t);
  // No migration is left, so the key is the only change.
  world.change((state) => {
    state.cloudflare.databases[STAGING_ID].migrations = state.migrations;
    state.store.failsAfterAdd = true;
  });
  const { code, output } = await world.deploy("staging");
  assert.equal(code, 1);
  assert.match(output, /staging\/master-key may have been added to the password store/);
  assert.ok(!output.includes(NOTHING));
});

for (const [how, active] of [
  ["gradual", "version-1 at 50 %"],
  ["shared", "version-1 at 100 %, someone-else at 0 %"],
]) {
  test(`the version of this run is not the only active one: ${how}`, async (t) => {
    const world = await createWorld(t);
    world.change((state) => {
      state.deploy = how;
    });
    const { code, output } = await world.deploy("staging");
    assert.equal(code, 1);
    assert.ok(output.includes(`but active is ${active}`), output);
  });
}
