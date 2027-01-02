// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * Reads the values of one environment out of `wrangler.toml` and derives the
 * configuration a run deploys with. The file is edited as text, so a derived
 * configuration differs from it in the named places only, and every place has
 * to be found exactly once.
 */

import { Refusal } from "./refusal.mjs";

/** The OpenTofu stack in metio/infrastructure that owns each environment. */
export const STACKS = {
  production: "stacks/projects/pasejo-hosted",
  staging: "stacks/projects/pasejo-hosted-staging",
};

const ANY_HEADER = /^\s*\[/;

/** The line numbers `[start, end)` of the one table under `header`. */
function table(lines, header) {
  const starts = lines.flatMap((line, index) => (line.trim() === header ? [index] : []));
  if (starts.length !== 1) {
    throw new Refusal(`wrangler.toml holds ${header} ${starts.length} times instead of once`);
  }
  const next = lines.findIndex((line, index) => index > starts[0] && ANY_HEADER.test(line));
  return [starts[0], next === -1 ? lines.length : next];
}

/** The line numbers assigning `key` in the table under `header`. */
function assignments(lines, header, key) {
  const [start, end] = table(lines, header);
  const found = [];
  for (let index = start + 1; index < end; index += 1) {
    if (new RegExp(`^${key}\\s*=`).test(lines[index])) {
      found.push(index);
    }
  }
  return found;
}

/** The one string `key` holds in the table under `header`; undefined when absent. */
function string(lines, header, key) {
  const found = assignments(lines, header, key);
  if (found.length > 1) {
    throw new Refusal(`wrangler.toml assigns ${key} in ${header} ${found.length} times`);
  }
  if (found.length === 0) {
    return undefined;
  }
  const value = /=\s*("(?:[^"\\]|\\.)*")\s*(?:#.*)?$/.exec(lines[found[0]]);
  if (!value) {
    throw new Refusal(`${key} in ${header} of wrangler.toml is no one-line string`);
  }
  return JSON.parse(value[1]);
}

function required(lines, header, key) {
  const value = string(lines, header, key);
  if (!value) {
    throw new Refusal(`wrangler.toml lacks ${key} in ${header}`);
  }
  return value;
}

/** What `wrangler.toml` says about an environment. */
export function describe(text, environment) {
  const lines = text.split("\n");
  const main = `[env.${environment}]`;
  const database = `[[env.${environment}.d1_databases]]`;
  const bucket = `[[env.${environment}.r2_buckets]]`;
  const routes = assignments(lines, main, "routes").map((index) => lines[index]);
  const hostnames = routes.flatMap((line) =>
    [...line.matchAll(/pattern\s*=\s*"([^"]+)"/g)].map((match) => match[1]),
  );
  if (hostnames.length > 1 || hostnames.length !== routes.length) {
    throw new Refusal(`routes in ${main} of wrangler.toml name no single hostname`);
  }
  return {
    worker: required(lines, main, "name"),
    hostname: hostnames[0],
    database: required(lines, database, "database_name"),
    databaseId: required(lines, database, "database_id"),
    bucket: required(lines, bucket, "bucket_name"),
    jurisdiction: required(lines, bucket, "jurisdiction"),
    teamDomain: string(lines, `[env.${environment}.vars]`, "ACCESS_TEAM_DOMAIN"),
    buildCommand: required(lines, "[build]", "command"),
  };
}

/**
 * The configuration of a run: `text` without its `[build]` table, which
 * wrangler would run with its whole environment, the API token included, and
 * with the stack's database and the Access application filled in.
 */
export function derive(text, environment, { databaseId, teamDomain, audience }) {
  const lines = text.split("\n");

  const [build, buildEnd] = table(lines, "[build]");
  let afterBuild = build + 1;
  while (afterBuild < buildEnd && /^[A-Za-z_]+\s*=/.test(lines[afterBuild])) {
    afterBuild += 1;
  }
  const rest = lines.slice(afterBuild, buildEnd);
  if (rest.some((line) => line.trim() !== "" && !line.trim().startsWith("#"))) {
    throw new Refusal("the [build] table of wrangler.toml holds more than one-line values");
  }
  lines.splice(build, afterBuild - build);

  const header = `[[env.${environment}.d1_databases]]`;
  const ids = assignments(lines, header, "database_id");
  if (ids.length !== 1) {
    throw new Refusal(`wrangler.toml assigns database_id in ${header} ${ids.length} times instead of once`);
  }
  lines[ids[0]] = `database_id = ${JSON.stringify(databaseId)}`;

  const vars = `[env.${environment}.vars]`;
  for (const [name, value] of [
    ["ACCESS_AUDIENCE", audience],
    ["ACCESS_TEAM_DOMAIN", teamDomain],
  ]) {
    const line = `${name} = ${JSON.stringify(value)}`;
    const found = assignments(lines, vars, name);
    if (found.length > 1) {
      throw new Refusal(`wrangler.toml assigns ${name} in ${vars} ${found.length} times`);
    }
    if (found.length === 1) {
      lines[found[0]] = line;
    } else {
      lines.splice(table(lines, vars)[0] + 1, 0, line);
    }
  }
  return lines.join("\n");
}
