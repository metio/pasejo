// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

import assert from "node:assert/strict";
import { readdirSync, rmSync, statSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";
import { createWorld, deployed, refuses } from "./world.mjs";

for (const program of ["git", "node", "cargo", "wrangler", "worker-build", "pasejo", "breto", "tar", "sh", "cat"]) {
  test(`without ${program}`, async (t) => {
    const world = await createWorld(t);
    rmSync(join(world.bin, program));
    // The other fakes are shell scripts, so without sh they fail as well.
    await refuses(world, "staging", new RegExp(`- ${program} is not on PATH`));
  });
}

test("every local problem is reported at once", async (t) => {
  const world = await createWorld(t);
  rmSync(join(world.bin, "pasejo"));
  delete world.environment.CLOUDFLARE_API_TOKEN;
  delete world.environment.CLOUDFLARE_ACCOUNT_ID;
  world.change((state) => {
    state.versions.wrangler = "4.178.0";
    state.versions["worker-build"] = "0.10.0";
  });
  const options = { teamDomain: undefined, infrastructure: join(world.root, "nowhere") };
  const output = await refuses(world, "staging", /pasejo is not on PATH/, options);
  assert.match(output, /wrangler is 4\.178\.0, this command needs 4\.177\.0/);
  assert.match(output, /worker-build is 0\.10\.0, this command needs 0\.9\.0/);
  assert.match(output, /CLOUDFLARE_API_TOKEN is not set/);
  assert.match(output, /CLOUDFLARE_ACCOUNT_ID is not set/);
  assert.match(output, /pass --team-domain/);
  assert.match(output, /nowhere does not exist/);
  assert.equal(world.requests.length, 0);
});

test("a malformed account id or team domain", async (t) => {
  const world = await createWorld(t);
  world.environment.CLOUDFLARE_ACCOUNT_ID = "metio/../other";
  const output = await refuses(world, "staging", /no account id/, { teamDomain: "https://metio.cloudflareaccess.com" });
  assert.match(output, /no team domain/);
});

test("production is deployed from a clean commit of main only", async (t) => {
  const world = await createWorld(t);
  writeFileSync(join(world.crate, "new.rs"), "");
  await refuses(world, "production", /uncommitted changes/);
  world.git("add", ".");
  world.git("commit", "--quiet", "--message", "second");
  await refuses(world, "production", /is not on origin\/main/);

  // Somebody else's merge, which this checkout has not fetched.
  world.git("push", "--quiet", "origin", "HEAD:main");
  world.git("update-ref", "refs/remotes/origin/main", "HEAD~1");
  assert.equal((await world.deploy("production")).code, 0);

  world.git("remote", "set-url", "origin", join(world.root, "gone.git"));
  const { code, output } = await world.deploy("production");
  assert.equal(code, 1);
  assert.match(output, /origin\/main could not be fetched/);
});

test("staging is deployed from any tree, and says so", async (t) => {
  const world = await createWorld(t);
  writeFileSync(join(world.crate, "new.rs"), "");
  const { code, output } = await world.deploy("staging");
  assert.equal(code, 0, output);
  assert.match(output, /commit [0-9a-f]{40} with uncommitted changes/);
});

test("a failed build, dry run or installation of a build tool", async (t) => {
  for (const [edit, message] of [
    [(state) => (state.buildFails = true), /the build exited with 1/],
    [(state) => (state.dryRunFails = true), /--dry-run exited with 1/],
    [(state) => (state.cargoFails = true), /wasm-bindgen-cli 0\.2\.130 exited with 1/],
  ]) {
    const world = await createWorld(t);
    world.change(edit);
    await refuses(world, "staging", message);
  }
});

test("a download with another checksum is not unpacked", async (t) => {
  const world = await createWorld(t);
  const [archive] = Object.values(world.world.pins.binaryen.archives);
  archive.sha256 = "0".repeat(64);
  await refuses(world, "staging", /has the SHA-256 [0-9a-f]{64} instead of 0{64}/);
  assert.ok(!readdirSync(join(world.checkout, "target", "deploy-tools")).some((name) => name.startsWith("binaryen")));
});

test("the build tools are fetched once and named to worker-build", async (t) => {
  const world = await createWorld(t);
  assert.equal((await world.deploy("staging")).code, 0);
  assert.equal((await world.deploy("staging")).code, 0);
  assert.equal(world.downloads.length, 1);
  assert.equal(world.calls().filter(({ program }) => program === "cargo.mjs").length, 1);
  const build = world.calls().find(({ program, args }) => program === "worker-build.mjs" && args[0] === "--release");
  for (const name of ["ESBUILD_BIN", "WASM_BINDGEN_BIN", "WASM_OPT_BIN"]) {
    assert.ok(statSync(build.env[name]).isFile(), name);
  }
  assert.equal(build.cwd, world.crate);
});

test("an esbuild of another version than worker-build asks for", async (t) => {
  const world = await createWorld(t);
  writeFileSync(join(world.esbuild, "package.json"), JSON.stringify({ version: "0.29.0" }));
  await refuses(world, "staging", /the esbuild of wrangler is 0\.29\.0, worker-build needs 0\.28\.2/);
});

/** Lets `edit` change the checkout while the Worker is built. */
function duringBuild(world, edit) {
  const { run } = world.world;
  world.world.run = async (program, args, options) => {
    const result = await run(program, args, options);
    if (program === "sh" && args.at(-1).includes("worker-build")) {
      edit();
    }
    return result;
  };
}

for (const environment of ["staging", "production"]) {
  test(`a checkout of ${environment} that moves during the build`, async (t) => {
    const world = await createWorld(t);
    duringBuild(world, () => {
      world.git("switch", "--quiet", "--create", "other");
      world.git("commit", "--quiet", "--allow-empty", "--message", "unmerged");
    });
    await refuses(world, environment, /the checkout changed during the build/);
  });

  test(`a tree of ${environment} that gets dirty during the build`, async (t) => {
    const world = await createWorld(t);
    duringBuild(world, () => writeFileSync(join(world.crate, "new.rs"), ""));
    await refuses(world, environment, /and is at [0-9a-f]{40} with uncommitted changes/);
  });
}
