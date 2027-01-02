// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

/** The command line of the deployment; deploy.mjs holds its steps. */

import { randomBytes } from "node:crypto";
import { realpathSync } from "node:fs";
import { resolve as resolveDns } from "node:dns/promises";
import { dirname, isAbsolute, resolve } from "node:path";
import { setTimeout as sleep } from "node:timers/promises";
import { fileURLToPath } from "node:url";
import { parseArgs } from "node:util";
import { deploy } from "./deploy.mjs";
import { run } from "./env.mjs";
import { PINS } from "./tools.mjs";

const USAGE = `Usage: deploy staging|production [--check] [--team-domain TEAM.cloudflareaccess.com]
                                 [--infrastructure DIR] [--store NAME]

Deploys the Worker with its D1 migrations and secrets, for the first time and
again later. Missing keys are generated into the password store first.

  --check           run every check and the build, and change nothing at
                    Cloudflare or in the password store
  --team-domain     the Zero Trust team domain; by default ACCESS_TEAM_DOMAIN
                    of the environment in wrangler.toml
  --infrastructure  the absolute path of a checkout of metio/infrastructure;
                    by default infrastructure beside the main checkout
  --store           the pasejo store of the keys; by default pasejo's own

CLOUDFLARE_API_TOKEN and CLOUDFLARE_ACCOUNT_ID come from the environment.`;

/** The options of a run; throws for a command line that is no valid one. */
export function parse(args) {
  const { values, positionals } = parseArgs({
    args,
    allowPositionals: true,
    options: {
      check: { type: "boolean", default: false },
      help: { type: "boolean", default: false },
      infrastructure: { type: "string" },
      store: { type: "string" },
      "team-domain": { type: "string" },
    },
  });
  if (values.help) {
    return { help: true };
  }
  if (positionals.length !== 1 || !["staging", "production"].includes(positionals[0])) {
    throw new Error("name one environment, staging or production");
  }
  // breto starts this program in the crate's directory, so a relative path
  // would not mean what the caller typed.
  if (values.infrastructure !== undefined && !isAbsolute(values.infrastructure)) {
    throw new Error("--infrastructure takes an absolute path");
  }
  return {
    environment: positionals[0],
    check: values.check,
    teamDomain: values["team-domain"],
    infrastructure: values.infrastructure,
    store: values.store,
  };
}

async function main(args) {
  let options;
  try {
    options = parse(args);
  } catch (error) {
    console.error(`${error.message}\n\n${USAGE}`);
    return 2;
  }
  if (options.help) {
    console.log(USAGE);
    return 0;
  }
  return deploy(options, {
    crate: resolve(dirname(fileURLToPath(import.meta.url)), ".."),
    environment: process.env,
    platform: `${process.platform}-${process.arch}`,
    pins: PINS,
    print: (line) => console.log(line),
    run,
    fetch,
    resolve: resolveDns,
    randomBytes,
    sleep,
  });
}

// The tests import this file for its command line.
if (realpathSync(process.argv[1]) === fileURLToPath(import.meta.url)) {
  process.exitCode = await main(process.argv.slice(2));
}
