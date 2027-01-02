// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * The parts of wrangler 4.177.0 the command uses, with its texts and the
 * entries of its output file.
 */

import { appendFileSync, readFileSync } from "node:fs";
import { args, fail, record, save, state } from "./shared.mjs";

const option = (name) => args[args.indexOf(name) + 1];
const secrets = args.includes("--secrets-file") ? readFileSync(option("--secrets-file"), "utf8") : undefined;
record(secrets);

function report(entry) {
  const file = process.env.WRANGLER_OUTPUT_FILE_PATH;
  if (file) {
    appendFileSync(file, `${JSON.stringify({ ...entry, version: 1, timestamp: "2027-01-01T00:00:00.000Z" })}\n`);
  }
}

function failed(message, code) {
  report({ type: "command-failed", message, code });
  fail(`✘ [ERROR] ${message}`);
}

const cloudflare = state.cloudflare;
if (args[0] === "--version") {
  console.log(state.versions.wrangler);
} else if (args[0] === "deploy") {
  const config = readFileSync(option("--config"), "utf8");
  if (config.includes("\n[build]")) {
    failed("the configuration runs a build");
  }
  if (args.includes("--dry-run")) {
    report({ type: "deploy", version_id: null });
    console.log("--dry-run: exiting now.");
    process.exit(state.dryRunFails ? 1 : 0);
  }
  if (!process.env.CLOUDFLARE_API_TOKEN) {
    failed("In a non-interactive environment, it's necessary to set a CLOUDFLARE_API_TOKEN environment variable for Wrangler to work.");
  }
  const worker = { production: "pasejo", staging: "pasejo-staging" }[option("--env")];
  if (state.deploy === "refused") {
    failed("A request to the Cloudflare API failed. Authentication error", 10000);
  }
  if (state.deploy === "stub") {
    // A Worker without code or secrets, as `wrangler secret put` leaves one.
    cloudflare.workers[worker] ??= { secrets: {}, deployments: [[{ version_id: "stub", percentage: 100 }]] };
    save();
    failed("A request to the Cloudflare API failed.", 10013);
  }
  const held = (cloudflare.workers[worker] ??= { secrets: {}, deployments: [] });
  const received = JSON.parse(secrets);
  if (state.deploy === "loses a secret") {
    delete received.TURNSTILE_SECRET;
  }
  Object.assign(held.secrets, received);
  held.config = config;
  const version = `version-${held.deployments.length + 1}`;
  held.deployments.unshift([{ version_id: version, percentage: 100 }]);
  if (state.deploy === "overtaken") {
    held.deployments.unshift([{ version_id: "someone-else", percentage: 100 }]);
  }
  if (state.deploy === "gradual") {
    held.deployments[0] = [{ version_id: version, percentage: 50 }];
  }
  if (state.deploy === "shared") {
    held.deployments[0].push({ version_id: "someone-else", percentage: 0 });
  }
  save();
  if (state.deploy === "fails after the upload") {
    failed("A request to the Cloudflare API (/zones/z/workers/routes) failed.", 10000);
  }
  report({ type: "deploy", worker_name: worker, version_id: version });
  // wrangler prints none of this; the line shows that the command filters.
  console.log(`Uploaded ${worker} ${state.leaks ? secrets : ""}`);
} else if (args.slice(0, 3).join(" ") === "d1 migrations apply") {
  if (!args.includes("--remote")) {
    // Applied to the database of `wrangler dev`, not to Cloudflare's.
    process.exit(0);
  }
  const config = readFileSync(option("--config"), "utf8");
  const database = Object.entries(cloudflare.databases).find(
    ([id, { name }]) => name === args[3] && config.includes(`database_id = "${id}"`),
  )?.[1];
  if (database === undefined) {
    failed(`Couldn't find a D1 DB with the name or binding '${args[3]}' in your wrangler.toml file.`);
  }
  database.migrations ??= [];
  for (const name of state.migrations) {
    if (state.migrationFails === name) {
      save();
      failed(`Migration ${name} failed with the following errors`, 7500);
    }
    if (!database.migrations.includes(name) && state.migrationSkips !== name) {
      database.migrations.push(name);
    }
  }
  save();
} else {
  failed(`unexpected ${args.join(" ")}`);
}
