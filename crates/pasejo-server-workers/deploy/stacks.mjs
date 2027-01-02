// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

/** The outputs of the OpenTofu stacks in a checkout of metio/infrastructure. */

import { STACKS } from "./config.mjs";
import { Refusal } from "./refusal.mjs";

const UUID = /^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i;
const ZERO = /^[0-]+$/;

/** The outputs that must differ between staging and production. */
const DISTINCT = {
  directory_database_id: "database",
  access_audience: "Access audience",
  turnstile_sitekey: "Turnstile widget",
};

async function output(run, infrastructure, stack, name) {
  const result = await run("breto", ["run", "--dir", infrastructure, "stacks", "output", stack, name]);
  const value = result.stdout.trim();
  if (result.code !== 0 || value === "") {
    const said = result.code === 0 ? "it is empty" : `the command exited with ${result.code}, its messages are above`;
    throw new Refusal(`the output ${name} of ${stack} in ${infrastructure} could not be read: ${said}`);
  }
  if (/\s/.test(value)) {
    throw new Refusal(`the output ${name} of ${stack} is not a single word`);
  }
  return value;
}

/**
 * Reads what a deployment needs. `run` is bound to an environment without
 * Cloudflare's variables and shows what the stacks command writes to its
 * standard error, which a failure here only points to. Staging is refused
 * while it shares a resource with production, or while production's cannot be
 * read to compare.
 */
export async function readOutputs({ run, infrastructure, environment, committedId, redactor }) {
  const stack = STACKS[environment];
  const read = (name) => output(run, infrastructure, stack, name);
  const values = {
    directory_database_id: await read("directory_database_id"),
    access_audience: await read("access_audience"),
    turnstile_sitekey: await read("turnstile_sitekey"),
  };
  const databaseId = values.directory_database_id;
  if (!UUID.test(databaseId) || ZERO.test(databaseId)) {
    throw new Refusal(`directory_database_id of ${stack} is ${databaseId}, which is no database id`);
  }
  if (environment === "production" && databaseId !== committedId) {
    throw new Refusal(
      `directory_database_id of ${stack} is ${databaseId}, while wrangler.toml names ${committedId} for production`,
    );
  }
  if (environment === "staging") {
    const shared = [];
    for (const [name, what] of Object.entries(DISTINCT)) {
      if ((await output(run, infrastructure, STACKS.production, name)) === values[name]) {
        shared.push(`staging would use production's ${what}: ${name} is the same in both stacks`);
      }
    }
    if (shared.length > 0) {
      throw new Refusal(...shared);
    }
  }
  return {
    databaseId,
    audience: values.access_audience,
    turnstileSecret: redactor.add(await read("turnstile_secret")),
  };
}
