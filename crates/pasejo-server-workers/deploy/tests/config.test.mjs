// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

import assert from "node:assert/strict";
import { test } from "node:test";
import { derive, describe } from "../config.mjs";
import { Refusal } from "../refusal.mjs";
import { STAGING_ID, TEAM, committed } from "./world.mjs";

const VALUES = { databaseId: STAGING_ID, teamDomain: TEAM, audience: "audience-tag" };

/** The lines only one of the two texts has, in order. */
function difference(before, after) {
  const [left, right] = [before.split("\n"), after.split("\n")];
  const removed = [];
  const added = [];
  let index = 0;
  for (const line of right) {
    const next = left.indexOf(line, index);
    if (next === -1) {
      added.push(line);
    } else {
      removed.push(...left.slice(index, next));
      index = next + 1;
    }
  }
  return { removed: [...removed, ...left.slice(index)], added };
}

const BUILD = ["[build]", 'command = "sh dev/assets.sh && worker-build --release"'];

for (const environment of ["staging", "production"]) {
  test(`the configuration of ${environment} differs in the three edits only`, () => {
    const { databaseId } = describe(committed, environment);
    assert.deepEqual(difference(committed, derive(committed, environment, VALUES)), {
      removed: [...BUILD, `database_id = "${databaseId}"`],
      added: [
        `ACCESS_TEAM_DOMAIN = "${TEAM}"`,
        'ACCESS_AUDIENCE = "audience-tag"',
        `database_id = "${STAGING_ID}"`,
      ],
    });
  });

  test(`the values land in the tables of ${environment}`, () => {
    const derived = derive(committed, environment, VALUES);
    const other = environment === "staging" ? "production" : "staging";
    const withBuild = `${BUILD.join("\n")}\n${derived}`;
    assert.equal(describe(withBuild, environment).databaseId, STAGING_ID);
    assert.equal(describe(withBuild, environment).teamDomain, TEAM);
    assert.equal(describe(withBuild, other).databaseId, describe(committed, other).databaseId);
    assert.equal(describe(withBuild, other).teamDomain, describe(committed, other).teamDomain);
  });
}

test("a committed team domain is read and replaced", () => {
  const text = committed.replace(
    "[env.production.vars]",
    '[env.production.vars]\nACCESS_TEAM_DOMAIN = "old.cloudflareaccess.com" # public',
  );
  assert.equal(describe(text, "production").teamDomain, "old.cloudflareaccess.com");
  const derived = derive(text, "production", VALUES);
  assert.ok(!derived.includes("old.cloudflareaccess.com"));
  assert.ok(derived.includes(`ACCESS_TEAM_DOMAIN = "${TEAM}"`));
});

test("what wrangler.toml says of each environment", () => {
  assert.deepEqual(
    ["staging", "production"].map((environment) => {
      const { worker, hostname, database, bucket, jurisdiction } = describe(committed, environment);
      return [worker, hostname, database, bucket, jurisdiction];
    }),
    [
      ["pasejo-staging", "staging.pasejo.org", "pasejo-staging-directory", "pasejo-staging-snapshots", "eu"],
      ["pasejo", undefined, "pasejo-directory", "pasejo-snapshots", "eu"],
    ],
  );
});

const twice = (line) => committed.replace(`\n${line}\n`, `\n${line}\n${line}\n`);

test("a file where an edit has no place or two is refused", () => {
  const files = [
    committed.replace("\n[build]\n", "\n[built]\n"),
    twice("[build]"),
    committed.replace("[[env.staging.d1_databases]]", "[[env.staging.databases]]"),
    twice("[[env.staging.d1_databases]]"),
    twice(`database_id = "${describe(committed, "staging").databaseId}"`).replace(
      // The same id stands at the top level; the doubled line has to be staging's.
      /(\[\[env\.staging\.d1_databases\]\][^[]*?)(database_id = "[^"]+")/,
      "$1$2\n$2",
    ),
    committed.replace("[env.staging.vars]", "[env.staging.variables]"),
    committed.replace("[env.staging.vars]", '[env.staging.vars]\nACCESS_AUDIENCE = "a"\nACCESS_AUDIENCE = "b"'),
    committed.replace("\n[build]\n", '\n[build]\ncommand = [\n  "a",\n]\n'),
  ];
  for (const [index, text] of files.entries()) {
    assert.notEqual(text, committed, `case ${index} changes the file`);
    assert.throws(() => derive(text, "staging", VALUES), Refusal, `case ${index}`);
  }
});
