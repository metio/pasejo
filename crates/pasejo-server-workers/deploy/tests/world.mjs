// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * A world for the deployment command: a git checkout with the committed
 * wrangler.toml, fake programs on a PATH of their own, and Cloudflare as a
 * local HTTP server over the same state file the fake wrangler writes.
 */

import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import {
  chmodSync,
  copyFileSync,
  cpSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  realpathSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { gzipSync } from "node:zlib";
import { deploy } from "../deploy.mjs";
import { run, which } from "../env.mjs";

const CRATE = fileURLToPath(new URL("../..", import.meta.url));
const FAKES = fileURLToPath(new URL("fakes", import.meta.url));
const PLATFORM = `${process.platform}-${process.arch}`;

export const ACCOUNT = "0123456789abcdef0123456789abcdef";
export const TOKEN = "cloudflare-deployment-token";
export const TEAM = "metio.cloudflareaccess.com";
export const PRODUCTION = "stacks/projects/pasejo-hosted";
export const STAGING = "stacks/projects/pasejo-hosted-staging";
export const STAGING_ID = "11111111-2222-4333-8444-555555555555";
export const KEY = Buffer.alloc(32, 7).toString("base64url");
export const OTHER_KEY = Buffer.alloc(32, 9).toString("base64url");

export const entry = (environment, name) => `infrastructure/metio/pasejo-hosted/${environment}/${name}`;
export const sha256 = (value) => createHash("sha256").update(value).digest("hex");
export const committed = readFileSync(join(CRATE, "wrangler.toml"), "utf8");
const PRODUCTION_ID = /database_id = "([^0"][^"]+)"/.exec(committed)[1];

/** The state of a world in which a first run of either environment succeeds. */
function initialState(migrations) {
  return {
    versions: { wrangler: "4.177.0", "worker-build": "0.9.0" },
    migrations,
    store: { entries: { "api/unrelated": "value" } },
    stacks: {
      [PRODUCTION]: {
        directory_database_id: PRODUCTION_ID,
        access_audience: "a".repeat(64),
        turnstile_sitekey: "0xPRODUCTION",
        turnstile_secret: "turnstile-secret-production",
      },
      [STAGING]: {
        directory_database_id: STAGING_ID,
        access_audience: "b".repeat(64),
        turnstile_sitekey: "0xSTAGING",
        turnstile_secret: "turnstile-secret-staging",
      },
    },
    cloudflare: {
      token: { user: "active" },
      databases: {
        [PRODUCTION_ID]: { name: "pasejo-directory" },
        [STAGING_ID]: { name: "pasejo-staging-directory" },
      },
      buckets: ["pasejo-snapshots", "pasejo-staging-snapshots"],
      workers: {},
      domains: [],
      /** Answers by path fragment in place of the usual ones. */
      broken: {},
    },
  };
}

/** Cloudflare's API over the state file. */
function cloudflare(read, requests) {
  return createServer((request, response) => {
    const chunks = [];
    request.on("data", (chunk) => chunks.push(chunk));
    request.on("end", () => {
      const body = Buffer.concat(chunks).toString();
      requests.push({ method: request.method, url: request.url, body });
      const state = read().cloudflare;
      const answer = (status, content) => {
        response.writeHead(status, { "content-type": "application/json" });
        response.end(JSON.stringify(content));
      };
      const ok = (result) => answer(200, { success: true, errors: [], result });
      const error = (status, code, message) =>
        answer(status, { success: false, errors: [{ code, message }], result: null });

      const broken = Object.entries(state.broken).find(([part]) => request.url.includes(part))?.[1];
      if (broken === "network") {
        request.socket.destroy();
        return;
      }
      if (broken) {
        error(...broken);
        return;
      }
      if (request.headers.authorization !== `Bearer ${TOKEN}`) {
        error(401, 10000, "Authentication error");
        return;
      }
      const url = new URL(request.url, "http://cloudflare");
      const account = `/accounts/${ACCOUNT}`;
      const path = url.pathname;
      const verified = (status) => (status ? ok({ status }) : error(401, 1000, "Invalid API Token"));
      let match;
      if (path === "/user/tokens/verify") {
        verified(state.token.user);
      } else if (path === `${account}/tokens/verify`) {
        verified(state.token.account);
      } else if (path === `${account}/workers/scripts`) {
        ok(Object.keys(state.workers).map((id) => ({ id })));
      } else if ((match = /\/workers\/scripts\/([^/]+)\/(secrets|deployments)$/.exec(path))) {
        const worker = state.workers[match[1]];
        if (worker === undefined) {
          error(404, 10007, "This Worker does not exist on your account.");
        } else if (match[2] === "secrets") {
          ok(Object.keys(worker.secrets).map((name) => ({ name, type: "secret_text" })));
        } else {
          ok({ deployments: worker.deployments.map((versions) => ({ versions })) });
        }
      } else if ((match = /\/d1\/database\/([^/]+)(\/query)?$/.exec(path))) {
        const database = state.databases[match[1]];
        if (database === undefined) {
          error(404, 7404, "The database could not be found");
        } else if (match[2] === undefined) {
          ok({ uuid: match[1], name: database.name });
        } else if (JSON.parse(body).sql.includes("sqlite_master")) {
          ok([{ success: true, results: database.migrations ? [{ name: "d1_migrations" }] : [] }]);
        } else {
          ok([{ success: true, results: database.migrations.map((name) => ({ name })) }]);
        }
      } else if ((match = /\/r2\/buckets\/([^/]+)$/.exec(path))) {
        // A bucket answers under its own jurisdiction only.
        if (state.buckets.includes(match[1]) && request.headers["cf-r2-jurisdiction"] === "eu") {
          ok({ name: match[1] });
        } else {
          error(404, 10006, "The specified bucket does not exist.");
        }
      } else if (path === "/zones") {
        ok(state.noZone ? [] : [{ id: "zone", name: url.searchParams.get("name") }]);
      } else if (path === "/zones/zone/workers/routes") {
        ok([]);
      } else if (path === `${account}/workers/domains`) {
        ok(state.domains.filter((domain) => domain.hostname === url.searchParams.get("hostname")));
      } else {
        error(404, 7003, `No route for ${path}`);
      }
    });
  });
}

export async function createWorld(t) {
  // Resolved, since git and node name a link in the temporary path differently.
  const root = realpathSync(mkdtempSync(join(tmpdir(), "pasejo-deploy-test-")));
  const checkout = join(root, "pasejo");
  const crate = join(checkout, "crates", "pasejo-server-workers");
  const bin = join(root, "bin");
  const programs = join(root, "npm", "node_modules", "wrangler");
  const stateFile = join(root, "state.json");
  const callsFile = join(root, "calls.jsonl");
  for (const directory of [crate, bin, programs, join(root, "infrastructure"), join(root, "home")]) {
    mkdirSync(directory, { recursive: true });
  }

  for (const file of readdirSync(FAKES)) {
    copyFileSync(join(FAKES, file), join(programs, file));
  }
  writeFileSync(join(programs, "world"), root);
  for (const program of ["breto", "cargo", "pasejo", "worker-build", "wrangler"]) {
    const file = join(programs, `${program}.mjs`);
    writeFileSync(join(bin, program), `#!/bin/sh\nexec '${process.execPath}' '${file}' "$@"\n`);
    chmodSync(join(bin, program), 0o755);
  }
  // As breto lays them out: the script above, and a link to the program.
  mkdirSync(join(root, "targets"));
  symlinkSync(join(programs, "wrangler.mjs"), join(root, "targets", "wrangler"));
  for (const program of ["cat", "git", "node", "sh", "tar"]) {
    symlinkSync(which(program, process.env.PATH), join(bin, program));
  }
  const esbuild = join(root, "npm", "node_modules", "@esbuild", PLATFORM);
  mkdirSync(join(esbuild, "bin"), { recursive: true });
  writeFileSync(join(esbuild, "package.json"), JSON.stringify({ version: "0.28.2" }));
  writeFileSync(join(esbuild, "bin", "esbuild"), "", { mode: 0o755 });

  const packing = join(root, "packing");
  mkdirSync(join(packing, "binaryen-version_133", "bin"), { recursive: true });
  writeFileSync(join(packing, "binaryen-version_133", "bin", "wasm-opt"), "", { mode: 0o755 });
  execFileSync("tar", ["-cf", join(root, "binaryen.tar"), "-C", packing, "binaryen-version_133"]);
  const archive = gzipSync(readFileSync(join(root, "binaryen.tar")));

  copyFileSync(join(CRATE, "wrangler.toml"), join(crate, "wrangler.toml"));
  cpSync(join(CRATE, "migrations"), join(crate, "migrations"), { recursive: true });
  mkdirSync(join(crate, "dev"));
  writeFileSync(join(crate, "dev", "assets.sh"), "echo assets laid out\n");
  writeFileSync(
    join(checkout, "Cargo.lock"),
    '[[package]]\nname = "wasm-bindgen"\nversion = "0.2.130"\nsource = "registry"\n',
  );
  writeFileSync(join(checkout, ".gitignore"), "target/\n*.generated.toml\n");

  const gitEnvironment = {
    PATH: process.env.PATH,
    HOME: join(root, "home"),
    GIT_CONFIG_NOSYSTEM: "1",
    GIT_AUTHOR_NAME: "a",
    GIT_AUTHOR_EMAIL: "a@example.org",
    GIT_COMMITTER_NAME: "a",
    GIT_COMMITTER_EMAIL: "a@example.org",
  };
  const git = (...args) =>
    execFileSync("git", args, { cwd: checkout, env: gitEnvironment, encoding: "utf8", stdio: "pipe" }).trim();
  git("init", "--quiet", "--initial-branch", "main");
  git("add", ".");
  git("commit", "--quiet", "--message", "first");
  git("init", "--quiet", "--bare", join(root, "origin.git"));
  git("remote", "add", "origin", join(root, "origin.git"));
  git("push", "--quiet", "origin", "main");

  const read = () => JSON.parse(readFileSync(stateFile, "utf8"));
  const write = (state) => writeFileSync(stateFile, JSON.stringify(state));
  write(initialState(readdirSync(join(crate, "migrations")).sort()));

  const requests = [];
  const server = cloudflare(read, requests);
  await new Promise((listening) => server.listen(0, "127.0.0.1", listening));
  const api = `http://127.0.0.1:${server.address().port}`;
  t.after(() => {
    server.closeAllConnections();
    server.close();
    rmSync(root, { recursive: true, force: true });
  });

  const environment = {
    ...gitEnvironment,
    PATH: bin,
    CLOUDFLARE_API_TOKEN: TOKEN,
    CLOUDFLARE_ACCOUNT_ID: ACCOUNT,
    CARGO_HOME: join(root, "home", ".cargo"),
    CARGO_REGISTRY_TOKEN: "crates-io-token",
    AWS_SECRET_ACCESS_KEY: "state-bucket-key",
  };
  const downloads = [];
  const world = {
    crate,
    environment,
    platform: PLATFORM,
    cloudflareApi: api,
    pins: {
      wrangler: "4.177.0",
      "worker-build": "0.9.0",
      esbuild: "0.28.2",
      binaryen: {
        version: "133",
        archives: { [PLATFORM]: { name: "test", sha256: sha256(archive) } },
      },
    },
    fetch: async (url, options) => {
      if (url.startsWith("https://github.com/")) {
        downloads.push(url);
        return new Response(archive);
      }
      return fetch(url, options);
    },
    resolve: async () => {
      throw Object.assign(new Error("queryA ENOTFOUND"), { code: "ENOTFOUND" });
    },
    randomBytes,
    sleep: async () => {},
    run,
  };

  return {
    root,
    esbuild,
    crate,
    checkout,
    bin,
    world,
    environment,
    requests,
    downloads,
    git,
    state: read,
    /** Changes the state in place. */
    change(edit) {
      const state = read();
      edit(state);
      write(state);
    },
    calls: () =>
      existsSync(callsFile)
        ? readFileSync(callsFile, "utf8").trim().split("\n").map((line) => JSON.parse(line))
        : [],
    /** One run: its exit code and everything it printed. */
    async deploy(environment, options = {}) {
      const lines = [];
      const code = await deploy(
        { environment, check: false, teamDomain: TEAM, ...options },
        { ...world, print: (line) => lines.push(line) },
      );
      return { code, output: lines.join("\n") };
    },
  };
}

export const SECRETS = ["MASTER_KEY", "OPERATOR_TOKEN_SHA256", "SNAPSHOT_KEY", "TURNSTILE_SECRET"];
export const WORKER = { production: "pasejo", staging: "pasejo-staging" };
export const NOTHING = "Nothing was changed at Cloudflare or in the password store.";

export const stored = (world, environment, name) => world.state().store.entries[entry(environment, name)];
export const worker = (world, environment) => world.state().cloudflare.workers[WORKER[environment]];

/** Every call that writes outside the machine, by program or request. */
export function writes(world) {
  const programs = world
    .calls()
    .filter(
      ({ program, args }) =>
        (program === "wrangler.mjs" && args[0] !== "--version" && !args.includes("--dry-run")) ||
        (program === "pasejo.mjs" && !["list", "show"].includes(args[1])),
    )
    .map(({ program, args }) => `${program} ${args.join(" ")}`);
  const requests = world.requests
    .filter(({ method, body }) => method !== "GET" && !JSON.parse(body).sql.startsWith("SELECT "))
    .map(({ method, url }) => `${method} ${url}`);
  return [...programs, ...requests];
}

/** Keys on both sides, as an earlier run leaves it. */
export function deployed(world, environment) {
  world.change((state) => {
    Object.assign(state.store.entries, {
      [entry(environment, "master-key")]: KEY,
      [entry(environment, "snapshot-key")]: OTHER_KEY,
      [entry(environment, "operator-token")]: "the-operator-token",
    });
    state.cloudflare.workers[WORKER[environment]] = {
      secrets: {
        MASTER_KEY: KEY,
        SNAPSHOT_KEY: OTHER_KEY,
        OPERATOR_TOKEN_SHA256: sha256("an older token"),
        TURNSTILE_SECRET: "an older secret",
      },
      deployments: [[{ version_id: "version-1", percentage: 100 }]],
    };
  });
}

/** A run that has to refuse before it writes anything. */
export async function refuses(world, environment, message, options) {
  const { code, output } = await world.deploy(environment, options);
  assert.equal(code, 1, output);
  assert.match(output, message);
  assert.ok(output.includes(NOTHING), output);
  assert.deepEqual(writes(world), []);
  return output;
}
