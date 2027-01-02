// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

import assert from "node:assert/strict";
import { existsSync, readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";
import { NOTHING, TOKEN, createWorld, deployed, entry, sha256, writes } from "./world.mjs";

for (const environment of ["staging", "production"]) {
  test(`--check writes nothing for ${environment}, before and after a deployment`, async (t) => {
    const world = await createWorld(t);
    const fresh = world.state();
    const first = await world.deploy(environment, { check: true });
    assert.equal(first.code, 0, first.output);
    assert.match(first.output, /generate .*\/master-key and set MASTER_KEY/);
    assert.match(first.output, /apply 0001_directory\.sql/);
    assert.ok(first.output.includes(NOTHING));
    assert.deepEqual(world.state(), fresh);

    deployed(world, environment);
    const before = world.state();
    const second = await world.deploy(environment, { check: true });
    assert.equal(second.code, 0, second.output);
    assert.match(second.output, /leave SNAPSHOT_KEY as it is/);
    assert.match(second.output, /set OPERATOR_TOKEN_SHA256 from/);
    assert.deepEqual(world.state(), before);
    assert.deepEqual(writes(world), []);
  });
}

/** The files of a world, without git's and the fixture's own. */
function files(world) {
  const own = [/\.git\//, /origin\.git\//, /state\.json$/, /calls\.jsonl$/];
  return readdirSync(world.root, { recursive: true, withFileTypes: true })
    .filter((file) => file.isFile())
    .map((file) => join(file.parentPath, file.name))
    .filter((file) => !own.some((pattern) => pattern.test(file)));
}

for (const [how, edit] of [
  ["succeeds", () => {}],
  ["fails at the deploy", (state) => (state.deploy = "fails after the upload")],
  ["fails at the end", (state) => (state.deploy = "overtaken")],
]) {
  test(`no credential leaves its place in a run that ${how}`, async (t) => {
    const world = await createWorld(t);
    world.change((state) => {
      state.leaks = true;
      state.store.entries[entry("production", "operator-token")] = "the-operator-token";
      edit(state);
    });
    const { output } = await world.deploy("production");
    const { entries } = world.state().store;
    const values = [
      TOKEN,
      "turnstile-secret-production",
      "the-operator-token",
      sha256("the-operator-token"),
      entries[entry("production", "master-key")],
      entries[entry("production", "snapshot-key")],
    ];
    const calls = world.calls();
    for (const value of values) {
      assert.ok(value, "the run got far enough to have the value");
      assert.ok(!output.includes(value), "printed");
      for (const { program, args } of calls) {
        assert.ok(!args.some((argument) => argument.includes(value)), `an argument of ${program}`);
      }
      for (const file of files(world)) {
        assert.ok(!readFileSync(file, "latin1").includes(value), file);
      }
    }
    if (how === "succeeds") {
      assert.match(output, /Uploaded pasejo .*<redacted>/);
    }

    const secret = [...values, "crates-io-token", "state-bucket-key"];
    const builds = calls.filter(
      ({ program, args }) =>
        ["cargo.mjs", "worker-build.mjs"].includes(program) ||
        (program === "wrangler.mjs" && (args.includes("--dry-run") || args[0] === "--version")),
    );
    assert.ok(builds.length >= 5);
    for (const { program, env } of builds) {
      assert.ok(!Object.keys(env).some((name) => name.startsWith("CLOUDFLARE_")), program);
      assert.ok(!Object.values(env).some((value) => secret.includes(value)), program);
    }
    for (const { program, env } of calls.filter(({ program }) => ["breto.mjs", "pasejo.mjs"].includes(program))) {
      assert.ok(!Object.keys(env).some((name) => name.startsWith("CLOUDFLARE_")), program);
      assert.equal(env.AWS_SECRET_ACCESS_KEY, "state-bucket-key", program);
    }
    for (const { env } of calls.filter(({ args }) => args.includes("--secrets-file") || args[0] === "d1")) {
      assert.equal(env.CLOUDFLARE_API_TOKEN, TOKEN);
      assert.ok(!("AWS_SECRET_ACCESS_KEY" in env));
      assert.ok(!Object.values(env).some((value) => values.slice(1).includes(value)));
    }
    assert.ok(!existsSync(join(world.crate, "wrangler.production.generated.toml")));
  });
}
