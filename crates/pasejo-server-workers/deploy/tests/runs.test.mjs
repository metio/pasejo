// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

import assert from "node:assert/strict";
import { join } from "node:path";
import { test } from "node:test";
import {
  PRODUCTION,
  SECRETS,
  STAGING,
  WORKER,
  createWorld,
  deployed,
  entry,
  refuses,
  sha256,
  stored,
  worker,
} from "./world.mjs";

for (const environment of ["staging", "production"]) {
  test(`a first run of ${environment}`, async (t) => {
    const world = await createWorld(t);
    const { code, output } = await world.deploy(environment);
    assert.equal(code, 0, output);

    const held = worker(world, environment);
    assert.deepEqual(Object.keys(held.secrets).sort(), SECRETS);
    assert.equal(held.secrets.MASTER_KEY, stored(world, environment, "master-key"));
    assert.equal(held.secrets.SNAPSHOT_KEY, stored(world, environment, "snapshot-key"));
    assert.equal(held.secrets.OPERATOR_TOKEN_SHA256, sha256(stored(world, environment, "operator-token")));
    assert.equal(held.secrets.TURNSTILE_SECRET, `turnstile-secret-${environment}`);
    assert.notEqual(held.secrets.MASTER_KEY, held.secrets.SNAPSHOT_KEY);
    for (const key of [held.secrets.MASTER_KEY, held.secrets.SNAPSHOT_KEY]) {
      assert.equal(Buffer.from(key, "base64url").length, 32);
    }

    const outputs = world.state().stacks[environment === "staging" ? STAGING : PRODUCTION];
    assert.ok(held.config.includes(`database_id = "${outputs.directory_database_id}"`));
    assert.ok(held.config.includes(`ACCESS_AUDIENCE = "${outputs.access_audience}"`));
    assert.ok(held.config.includes('ACCESS_TEAM_DOMAIN = "metio.cloudflareaccess.com"'));
    const database = world.state().cloudflare.databases[outputs.directory_database_id];
    assert.deepEqual(database.migrations, world.state().migrations);

    assert.match(output, /runs version version-1/);
    assert.equal(/answers on no hostname/.test(output), environment === "production");
    assert.equal(/Workers Routes Edit/.test(output), environment === "staging");
    assert.match(output, /Workers Scripts Edit \(account\): reading works, writing is unconfirmed/);
    assert.match(output, /Workers R2 Storage Read \(account\): confirmed/);
    assert.ok(output.includes(`commit ${world.git("rev-parse", "HEAD")}`));
  });

  test(`a second run of ${environment} keeps both keys and sets the rest again`, async (t) => {
    const world = await createWorld(t);
    assert.equal((await world.deploy(environment)).code, 0);
    const before = world.state().store.entries;
    world.change((state) => {
      state.cloudflare.workers[WORKER[environment]].secrets.OPERATOR_TOKEN_SHA256 = "changed elsewhere";
      state.cloudflare.workers[WORKER[environment]].secrets.TURNSTILE_SECRET = "changed elsewhere";
    });

    const { code, output } = await world.deploy(environment);
    assert.equal(code, 0, output);
    assert.deepEqual(world.state().store.entries, before);
    const uploads = world.calls().filter(({ args }) => args.includes("--secrets-file"));
    assert.deepEqual(Object.keys(JSON.parse(uploads.at(-1).input)).sort(), ["OPERATOR_TOKEN_SHA256", "TURNSTILE_SECRET"]);
    const { secrets } = worker(world, environment);
    assert.equal(secrets.OPERATOR_TOKEN_SHA256, sha256(before[entry(environment, "operator-token")]));
    assert.equal(secrets.TURNSTILE_SECRET, `turnstile-secret-${environment}`);
    assert.match(output, /MASTER_KEY on the Worker stays as it is; .* cannot be compared/);
    assert.match(output, /nothing to apply/);
  });
}

test("a changed operator token replaces the digest on the Worker", async (t) => {
  const world = await createWorld(t);
  deployed(world, "production");
  assert.equal((await world.deploy("production")).code, 0);
  assert.equal(worker(world, "production").secrets.OPERATOR_TOKEN_SHA256, sha256("the-operator-token"));
});

test("the chosen store is used for every call", async (t) => {
  const world = await createWorld(t);
  world.change((state) => {
    state.store.name = "ops";
  });
  await refuses(world, "staging", /password store could not be read/);
  assert.equal((await world.deploy("staging", { store: "ops" })).code, 0);
});

test("the calls that change Cloudflare carry every flag", async (t) => {
  const world = await createWorld(t);
  assert.equal((await world.deploy("staging")).code, 0);
  const target = ["--env", "staging", "--config", join(world.crate, "wrangler.staging.generated.toml")];
  const calls = world
    .calls()
    .filter(({ program, env }) => program === "wrangler.mjs" && "CLOUDFLARE_API_TOKEN" in env)
    .map(({ args }) => args);
  assert.deepEqual(calls, [
    ["d1", "migrations", "apply", "pasejo-staging-directory", "--remote", ...target],
    [
      "deploy",
      ...target,
      // Stops instead of overwriting settings changed elsewhere.
      "--strict",
      // Without it wrangler may create a database or bucket it does not find.
      "--no-experimental-auto-create",
      "--message",
      world.git("rev-parse", "HEAD"),
      "--secrets-file",
      "/dev/stdin",
    ],
  ]);
});
