// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

import assert from "node:assert/strict";
import { test } from "node:test";
import { PRODUCTION, STAGING, STAGING_ID, createWorld, refuses } from "./world.mjs";

test("a token Cloudflare does not call active", async (t) => {
  for (const token of [{}, { user: "disabled" }, { account: "expired" }]) {
    const world = await createWorld(t);
    world.change((state) => {
      state.cloudflare.token = token;
    });
    await refuses(world, "staging", /does not call CLOUDFLARE_API_TOKEN active/);
  }
});

test("a token of the account is active as well", async (t) => {
  const world = await createWorld(t);
  world.change((state) => {
    state.cloudflare.token = { account: "active" };
  });
  assert.equal((await world.deploy("staging")).code, 0);
});

const READS = {
  "Workers Scripts Edit": "/workers/scripts",
  "D1 Edit": `/d1/database/${STAGING_ID}`,
  "Workers R2 Storage Read": "/r2/buckets/",
  "Zone Read": "/zones?name=pasejo.org",
  "Workers Routes Edit": "/workers/routes",
};
for (const [permission, path] of Object.entries(READS)) {
  test(`a token that may not read for ${permission}`, async (t) => {
    const world = await createWorld(t);
    world.change((state) => {
      state.cloudflare.broken[path] = [403, 10000, "Authentication error"];
    });
    const output = await refuses(world, "staging", new RegExp(`${permission} \\(.*\\): HTTP 403, Authentication error`));
    assert.match(output, new RegExp(`${permission} \\(.*\\): could not be confirmed`));
  });
}

test("a zone the token does not see, a missing bucket and a database of another name", async (t) => {
  for (const [edit, message] of [
    [(state) => (state.cloudflare.noZone = true), /sees no zone pasejo\.org/],
    [(state) => (state.cloudflare.buckets = []), /bucket does not exist/],
    [(state) => (state.cloudflare.databases[STAGING_ID].name = "other"), /is named other, not pasejo-staging-directory/],
  ]) {
    const world = await createWorld(t);
    world.change(edit);
    await refuses(world, "staging", message);
  }
});

test("a missing stack shows what the stacks command said", async (t) => {
  const world = await createWorld(t);
  world.change((state) => {
    delete state.stacks[STAGING];
  });
  const output = await refuses(world, "staging", /directory_database_id of stacks\/projects\/pasejo-hosted-staging/);
  assert.match(output, /\[ERROR\] stacks\/projects\/pasejo-hosted-staging is no stack/);
});

for (const name of ["directory_database_id", "access_audience", "turnstile_sitekey", "turnstile_secret"]) {
  test(`a stack without ${name}`, async (t) => {
    for (const edit of [(outputs) => delete outputs[name], (outputs) => (outputs[name] = "")]) {
      const world = await createWorld(t);
      world.change((state) => {
        edit(state.stacks[PRODUCTION]);
      });
      await refuses(world, "production", new RegExp(`the output ${name} of stacks/projects/pasejo-hosted `));
    }
  });
}

test("a database id that is none", async (t) => {
  for (const id of ["00000000-0000-0000-0000-000000000000", "pasejo-directory"]) {
    const world = await createWorld(t);
    world.change((state) => {
      state.stacks[STAGING].directory_database_id = id;
    });
    await refuses(world, "staging", /is no database id/);
  }
});

test("a production database other than the committed one", async (t) => {
  const world = await createWorld(t);
  world.change((state) => {
    state.stacks[PRODUCTION].directory_database_id = "99999999-2222-4333-8444-555555555555";
  });
  await refuses(world, "production", /while wrangler\.toml names/);
});

for (const [name, what] of [
  ["directory_database_id", "database"],
  ["access_audience", "Access audience"],
  ["turnstile_sitekey", "Turnstile widget"],
]) {
  test(`staging with the ${what} of production`, async (t) => {
    const world = await createWorld(t);
    world.change((state) => {
      state.stacks[STAGING][name] = state.stacks[PRODUCTION][name];
    });
    await refuses(world, "staging", new RegExp(`production's ${what}`));
  });
}

test("staging while the stack of production cannot be read", async (t) => {
  const world = await createWorld(t);
  world.change((state) => {
    delete state.stacks[PRODUCTION];
  });
  await refuses(world, "staging", /of stacks\/projects\/pasejo-hosted in/);
});
