// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * The steps of a deployment. Everything that reaches outside the process comes
 * in through `world`, so the tests run the same steps against fakes.
 */

import { existsSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve as absolute } from "node:path";
import { Cloudflare } from "./cloudflare.mjs";
import { STACKS, derive, describe } from "./config.mjs";
import { Redactor, buildEnvironment, personalEnvironment, wranglerEnvironment } from "./env.mjs";
import { KEYS, SECRETS, decide, entryName, generate, secretValue, shapeProblem } from "./keys.mjs";
import { Refusal } from "./refusal.mjs";
import { readOutputs } from "./stacks.mjs";
import { Store } from "./store.mjs";
import { buildBinaries, toolProblems } from "./tools.mjs";

const ACCOUNT = /^[0-9a-f]{32}$/;
const TEAM_DOMAIN = /^[a-z0-9]([a-z0-9-]*[a-z0-9])?\.cloudflareaccess\.com$/;

/** How often the end of a run asks for the new deployment, two seconds apart. */
const CONFIRMATIONS = 5;

/** DNS answers that say a name holds no record of the asked type. */
const NO_RECORD = new Set(["ENOTFOUND", "ENODATA"]);

/** One run. The fields are what earlier steps found out for later ones. */
class Run {
  constructor(options, world) {
    this.options = options;
    this.world = world;
    this.environment = options.environment;
    this.redactor = new Redactor();
    this.redactor.add(world.environment.CLOUDFLARE_API_TOKEN);
    this.print = (line) => world.print(this.redactor.filter(line));
    this.step = "start";
    /** What may have changed outside this machine, by subject. */
    this.changes = new Map();

    const root = absolute(world.crate, "..", "..");
    this.lockFile = join(root, "Cargo.lock");
    this.toolCache = join(root, "target", "deploy-tools");
    this.generated = join(world.crate, `wrangler.${options.environment}.generated.toml`);

    const live = { cwd: world.crate, onError: this.print };
    const personal = personalEnvironment(world.environment);
    this.personal = (program, args, more) => world.run(program, args, { env: personal, ...live, ...more });
    this.building = (binaries, more) => (program, args) =>
      world.run(program, args, { env: buildEnvironment(world.environment, binaries), ...live, ...more });
    this.wrangler = (program, args, { additions, ...more } = {}) =>
      world.run(program, args, {
        env: wranglerEnvironment(world.environment, additions),
        ...live,
        onOutput: this.print,
        ...more,
      });
  }

  begin(step) {
    this.step = step;
    this.print(`── ${step} ──`);
  }

  async git(...args) {
    const result = await this.personal("git", args);
    return { code: result.code, text: result.stdout.trim() };
  }

  async localChecks() {
    this.begin("local checks");
    const { world, options } = this;
    const text = readFileSync(join(world.crate, "wrangler.toml"), "utf8");
    this.config = describe(text, this.environment);
    this.configText = text;

    const problems = await toolProblems(this.building({}), world.environment.PATH, world.pins);
    if (!world.environment.CLOUDFLARE_API_TOKEN) {
      problems.push("CLOUDFLARE_API_TOKEN is not set");
    }
    const account = world.environment.CLOUDFLARE_ACCOUNT_ID;
    if (!account) {
      problems.push("CLOUDFLARE_ACCOUNT_ID is not set");
    } else if (!ACCOUNT.test(account)) {
      problems.push("CLOUDFLARE_ACCOUNT_ID is no account id of 32 hexadecimal digits");
    }
    this.teamDomain = options.teamDomain ?? this.config.teamDomain;
    if (this.teamDomain === undefined) {
      problems.push(
        `the Zero Trust team domain is unknown: pass --team-domain or set ACCESS_TEAM_DOMAIN in [env.${this.environment}.vars] of wrangler.toml`,
      );
    } else if (!TEAM_DOMAIN.test(this.teamDomain)) {
      problems.push(`${this.teamDomain} is no team domain of the form <team>.cloudflareaccess.com`);
    }
    // Everything after this needs git.
    if (!problems.some((problem) => problem.startsWith("git "))) {
      problems.push(...(await this.sourceProblems()));
      const common = await this.git("rev-parse", "--path-format=absolute", "--git-common-dir");
      this.infrastructure = options.infrastructure ?? join(dirname(common.text), "..", "infrastructure");
      if (!existsSync(this.infrastructure)) {
        problems.push(`${this.infrastructure} does not exist; pass --infrastructure with a checkout of metio/infrastructure`);
      }
    }
    if (problems.length > 0) {
      throw new Refusal(...problems);
    }
    this.cloudflare = new Cloudflare({
      fetch: world.fetch,
      base: world.cloudflareApi,
      token: world.environment.CLOUDFLARE_API_TOKEN,
      account,
    });
    this.store = new Store(this.personal, options.store);
  }

  /** What the checkout holds as `{ head, dirty, commit }`, or null when git fails. */
  async source() {
    const head = await this.git("rev-parse", "HEAD");
    const status = await this.git("status", "--porcelain");
    if (head.code !== 0 || status.code !== 0) {
      return null;
    }
    const dirty = status.text !== "";
    return { head: head.text, dirty, commit: `${head.text}${dirty ? " with uncommitted changes" : ""}` };
  }

  /** Names the commit, and why production must not be deployed from this tree. */
  async sourceProblems() {
    const source = await this.source();
    if (source === null) {
      return ["git could not name the commit and the state of this checkout"];
    }
    const { head, dirty } = source;
    this.commit = source.commit;
    this.print(`commit ${this.commit}`);
    if (this.environment !== "production") {
      return [];
    }
    const problems = dirty ? ["production is deployed from a clean tree only, this one has uncommitted changes"] : [];
    const fetched = await this.git("fetch", "--quiet", "origin", "+refs/heads/main:refs/remotes/origin/main");
    if (fetched.code !== 0) {
      problems.push("origin/main could not be fetched to compare the commit with it");
    } else if ((await this.git("merge-base", "--is-ancestor", "HEAD", "refs/remotes/origin/main")).code !== 0) {
      problems.push(`production is deployed from main only, and ${head} is not on origin/main`);
    }
    return problems;
  }

  /**
   * What the token has to be allowed. `read` shows that the product answers,
   * which for a `write` permission proves only half of it.
   */
  permissions() {
    const { hostname, database, bucket, jurisdiction } = this.config;
    const list = [
      {
        name: "Workers Scripts Edit",
        scope: "account",
        write: true,
        read: () => this.cloudflare.scripts(),
      },
      {
        name: "Workers R2 Storage Read",
        scope: "account",
        read: () => this.cloudflare.bucket(bucket, jurisdiction),
      },
      {
        name: "D1 Edit",
        scope: "account",
        write: true,
        needsOutputs: true,
        read: async () => {
          const answer = await this.cloudflare.database(this.outputs.databaseId);
          const name = answer.result?.name;
          return answer.failure === undefined && name !== database
            ? { failure: `the database ${this.outputs.databaseId} is named ${name}, not ${database}` }
            : answer;
        },
      },
    ];
    if (hostname !== undefined) {
      // The zone of a hostname directly below a registrable domain.
      const zone = hostname.split(".").slice(-2).join(".");
      let id;
      list.push(
        {
          name: "Zone Read",
          scope: zone,
          read: async () => {
            const answer = await this.cloudflare.zones(zone);
            id = answer.result?.[0]?.id;
            return answer.failure === undefined && id === undefined
              ? { failure: `the token sees no zone ${zone}` }
              : answer;
          },
        },
        {
          name: "Workers Routes Edit",
          scope: zone,
          write: true,
          read: async () =>
            id === undefined ? { failure: "not asked, since the zone is unknown" } : this.cloudflare.routes(id),
        },
      );
    }
    return list;
  }

  async tokenChecks() {
    this.begin("token");
    const problem = await this.cloudflare.tokenProblem();
    if (problem !== null) {
      throw new Refusal(`Cloudflare does not call CLOUDFLARE_API_TOKEN active: ${problem}`);
    }
    this.proofs = this.permissions().map((permission) => ({ ...permission, answer: undefined }));
    await this.prove((permission) => !permission.needsOutputs);
  }

  async prove(wanted) {
    for (const proof of this.proofs.filter(wanted)) {
      proof.answer = await proof.read();
    }
    const failed = this.proofs.filter((proof) => proof.answer?.failure !== undefined);
    if (failed.length === 0 && this.proofs.some((proof) => proof.answer === undefined)) {
      return;
    }
    this.print(`permissions the token needs for ${this.environment}:`);
    for (const { name, scope, write, answer } of this.proofs) {
      const state =
        answer === undefined
          ? "not checked"
          : answer.failure !== undefined
            ? "could not be confirmed"
            : write
              ? "reading works, writing is unconfirmed until it is used"
              : "confirmed";
      this.print(`  ${name} (${scope}): ${state}`);
    }
    if (failed.length > 0) {
      throw new Refusal(...failed.map(({ name, scope, answer }) => `${name} (${scope}): ${answer.failure}`));
    }
  }

  async stackOutputs() {
    this.begin(`outputs of ${STACKS[this.environment]}`);
    this.outputs = await readOutputs({
      run: this.personal,
      infrastructure: this.infrastructure,
      environment: this.environment,
      committedId: this.config.databaseId,
      redactor: this.redactor,
    });
    await this.prove((permission) => permission.needsOutputs);
  }

  async state() {
    this.begin("state of the Worker, the database and the password store");
    const problems = [];

    this.workerSecrets = await this.cloudflare.secretNames(this.config.worker);
    const stored = await this.store.names();
    this.decisions = KEYS.map((key) => ({
      key,
      entry: entryName(this.environment, key),
      ...decide(key, this.environment, stored, this.workerSecrets),
    }));
    for (const { key, entry, action, why } of this.decisions) {
      if (action === "refuse") {
        problems.push(why);
        continue;
      }
      this.print(why);
      // A key the Worker keeps is read too: the store holds its only readable
      // copy, so a damaged one has to be noticed while the Worker still works.
      if (action !== "generate") {
        const problem = (await this.readKey(key, entry)).failure;
        if (problem !== undefined) {
          problems.push(problem);
        }
      }
    }

    this.migrations = readdirSync(join(this.world.crate, "migrations"))
      .filter((name) => name.endsWith(".sql"))
      .sort();
    const applied = await this.cloudflare.appliedMigrations(this.outputs.databaseId);
    if (applied.failure !== undefined) {
      problems.push(`the applied migrations of ${this.config.database} could not be read: ${applied.failure}`);
    } else {
      this.pending = this.migrations.filter((name) => !applied.names.has(name));
      this.print(
        this.pending.length === 0
          ? `${this.config.database} has every migration`
          : `${this.config.database} lacks ${this.pending.join(", ")}`,
      );
    }

    if (this.config.hostname !== undefined) {
      const problem = await this.hostnameProblem(this.config.hostname);
      if (problem !== null) {
        problems.push(problem);
      }
    }
    if (problems.length > 0) {
      throw new Refusal(...problems);
    }
  }

  /** Reads a stored key as `{ value }`, or `{ failure }` when it cannot be used. */
  async readKey(key, entry) {
    const { value, failure } = await this.store.read(entry);
    if (failure !== undefined) {
      return { failure: `${entry} could not be read: ${failure}` };
    }
    this.redactor.add(value);
    const problem = shapeProblem(key, value);
    return problem === null ? { value } : { failure: `${entry} ${problem}` };
  }

  /**
   * Why this Worker must not take the hostname, or null. Without a terminal
   * wrangler takes a custom domain from another Worker or DNS record without
   * asking.
   */
  async hostnameProblem(hostname) {
    const answer = await this.cloudflare.domains(hostname);
    if (answer.failure !== undefined || !Array.isArray(answer.result)) {
      return `the Worker behind ${hostname} could not be looked up: ${answer.failure ?? "Cloudflare answered no list"}`;
    }
    const attached = answer.result.filter((domain) => domain.hostname === hostname);
    const other = attached.find((domain) => domain.service !== this.config.worker);
    if (other !== undefined) {
      return `${hostname} belongs to the Worker ${other.service}`;
    }
    if (attached.length > 0) {
      return null;
    }
    for (const type of ["A", "AAAA", "CNAME"]) {
      try {
        if ((await this.world.resolve(hostname, type)).length > 0) {
          return `${hostname} resolves already although no Worker has it; remove its ${type} record first`;
        }
      } catch (error) {
        if (!NO_RECORD.has(error.code)) {
          return `whether ${hostname} resolves could not be found out: ${error.message}`;
        }
      }
    }
    return null;
  }

  async build() {
    this.begin("build, without credentials");
    const { world } = this;
    const install = this.building({}, { onOutput: this.print });
    const binaries = await buildBinaries({
      run: install,
      fetch: world.fetch,
      path: world.environment.PATH,
      platform: world.platform,
      lockFile: this.lockFile,
      cache: this.toolCache,
      pins: world.pins,
    });
    const build = this.building(binaries, { onOutput: this.print });
    const built = await build("sh", ["-c", this.config.buildCommand]);
    if (built.code !== 0) {
      throw new Refusal(`the build exited with ${built.code}`);
    }
    writeFileSync(
      this.generated,
      derive(this.configText, this.environment, {
        databaseId: this.outputs.databaseId,
        teamDomain: this.teamDomain,
        audience: this.outputs.audience,
      }),
    );
    const dry = await build("wrangler", ["deploy", "--dry-run", "--strict", ...this.target()]);
    if (dry.code !== 0) {
      throw new Refusal(`wrangler deploy --dry-run exited with ${dry.code}`);
    }
    // The build takes minutes, in which somebody may have moved the checkout.
    const commit = (await this.source())?.commit;
    if (commit !== this.commit) {
      throw new Refusal(
        `the checkout changed during the build: it was at ${this.commit} and is at ${commit ?? "a commit git could not name"}`,
      );
    }
  }

  target() {
    return ["--env", this.environment, "--config", this.generated];
  }

  async migrate() {
    this.begin("D1 migrations");
    const { database } = this.config;
    if (this.pending.length === 0) {
      this.print("nothing to apply");
      return;
    }
    this.changes.set("database", `migrations of ${database} may have been applied`);
    const result = await this.wrangler("wrangler", [
      "d1",
      "migrations",
      "apply",
      database,
      "--remote",
      ...this.target(),
    ]);
    if (result.code !== 0) {
      throw new Refusal(`wrangler d1 migrations apply exited with ${result.code}`);
    }
    const applied = await this.cloudflare.appliedMigrations(this.outputs.databaseId);
    if (applied.failure !== undefined) {
      throw new Refusal(`the applied migrations could not be read: ${applied.failure}`);
    }
    const left = this.migrations.filter((name) => !applied.names.has(name));
    if (left.length > 0) {
      throw new Refusal(`${database} still lacks ${left.join(", ")}`);
    }
    this.changes.set("database", `the migrations of ${database} were applied`);
  }

  /** Stores missing keys and collects what the Worker receives. */
  async keys() {
    this.begin("keys");
    this.upload = { TURNSTILE_SECRET: this.outputs.turnstileSecret };
    const fresh = new Map();
    for (const { key, entry, action } of this.decisions) {
      if (action !== "generate") {
        continue;
      }
      const value = this.redactor.add(generate(this.world.randomBytes));
      // pasejo may fail after it wrote the entry, when its push hook does.
      this.changes.set(entry, `${entry} may have been added to the password store`);
      const failure = await this.store.add(entry, value);
      if (failure !== null) {
        throw new Refusal(`${entry} could not be stored: ${failure}`);
      }
      this.changes.set(entry, `${entry} was added to the password store`);
      fresh.set(entry, value);
    }
    for (const { key, entry, action } of this.decisions) {
      if (action === "keep") {
        continue;
      }
      const { value, failure } = await this.readKey(key, entry);
      if (failure !== undefined) {
        throw new Refusal(failure);
      }
      if (fresh.has(entry) && fresh.get(entry) !== value) {
        throw new Refusal(`${entry} does not read back as it was stored, so the Worker does not get it`);
      }
      this.upload[key.secret] = this.redactor.add(secretValue(key, value));
    }
    this.print(`the Worker receives ${Object.keys(this.upload).sort().join(", ")}`);
  }

  async send() {
    this.begin("deploy");
    const { worker } = this.config;
    const before = [...this.workerSecrets.names].sort().join();
    const held = await this.cloudflare.secretNames(worker);
    if (held.unknown !== undefined) {
      throw new Refusal(`the secrets of the Worker could not be listed again: ${held.unknown}`);
    }
    if ([...held.names].sort().join() !== before) {
      throw new Refusal(`the secrets of ${worker} changed during this run, so its decisions no longer hold`);
    }
    const work = mkdtempSync(join(tmpdir(), "pasejo-deploy-"));
    try {
      const report = join(work, "wrangler.jsonl");
      this.changes.set("worker", `the Worker ${worker} may have been deployed`);
      // Node hands a child a socket as standard input, which Linux does not
      // open again under /dev/stdin; the pipe from cat can be.
      const result = await this.wrangler(
        "sh",
        [
          "-c",
          'cat | "$@"',
          "sh",
          "wrangler",
          "deploy",
          ...this.target(),
          "--strict",
          "--no-experimental-auto-create",
          "--message",
          this.commit,
          "--secrets-file",
          "/dev/stdin",
        ],
        {
          input: JSON.stringify(this.upload),
          additions: { WRANGLER_OUTPUT_FILE_PATH: report },
        },
      );
      if (result.code !== 0) {
        throw new Refusal(`wrangler deploy exited with ${result.code}`);
      }
      this.version = deployedVersion(report);
      this.changes.set("worker", `the Worker ${worker} was deployed`);
    } finally {
      rmSync(work, { recursive: true, force: true });
    }
  }

  async confirm() {
    this.begin("confirmation");
    const { worker, hostname } = this.config;
    let problem;
    for (let attempt = 1; attempt <= CONFIRMATIONS; attempt += 1) {
      problem = await this.confirmationProblem(worker);
      if (problem === null) {
        break;
      }
      if (attempt < CONFIRMATIONS) {
        await this.world.sleep(2000);
      }
    }
    if (problem !== null) {
      throw new Refusal(problem);
    }
    this.print(`${worker} runs version ${this.version} of commit ${this.commit} and holds ${SECRETS.join(", ")}`);
    this.print(
      hostname === undefined
        ? "It answers on no hostname until OpenTofu attaches app.pasejo.org."
        : `It answers on https://${hostname} once Cloudflare has issued the certificate.`,
    );
  }

  async confirmationProblem(worker) {
    const newest = await this.cloudflare.newestDeployment(worker);
    if (newest.failure !== undefined) {
      return `the active deployment of ${worker} could not be read: ${newest.failure}`;
    }
    const [only, ...others] = newest.versions;
    if (others.length > 0 || only?.version_id !== this.version || only?.percentage !== 100) {
      const active = newest.versions.map((version) => `${version.version_id} at ${version.percentage} %`);
      return `this run deployed version ${this.version}, but active is ${active.join(", ") || "nothing"}`;
    }
    const held = await this.cloudflare.secretNames(worker);
    if (held.unknown !== undefined) {
      return `the secrets of ${worker} could not be listed: ${held.unknown}`;
    }
    const missing = SECRETS.filter((name) => !held.names.has(name));
    return missing.length > 0 ? `${worker} lacks ${missing.join(", ")}` : null;
  }

  summary() {
    this.begin("what a run would do");
    this.print(
      this.pending.length === 0 ? "apply no migration" : `apply ${this.pending.join(", ")} to ${this.config.database}`,
    );
    for (const { key, entry, action } of this.decisions) {
      this.print(
        {
          generate: `generate ${entry} and set ${key.secret}`,
          set: `set ${key.secret} from ${entry}`,
          keep: `leave ${key.secret} as it is`,
        }[action],
      );
    }
    this.print("set TURNSTILE_SECRET from the stack");
    this.print(`deploy commit ${this.commit} as ${this.config.worker}`);
    this.print("Nothing was changed at Cloudflare or in the password store.");
  }
}

/** The version in the last deploy entry of wrangler's output file. */
function deployedVersion(report) {
  const entries = existsSync(report)
    ? readFileSync(report, "utf8")
        .split("\n")
        .filter((line) => line.trim() !== "")
        .map((line) => JSON.parse(line))
    : [];
  const version = entries.filter((entry) => entry.type === "deploy").at(-1)?.version_id;
  if (!version) {
    throw new Refusal("wrangler reported no version for this deployment");
  }
  return version;
}

/** Runs the steps and answers the exit code: 0 done, 1 refused or failed. */
export async function deploy(options, world) {
  const run = new Run(options, world);
  try {
    await run.localChecks();
    await run.tokenChecks();
    await run.stackOutputs();
    await run.state();
    await run.build();
    if (options.check) {
      run.summary();
      return 0;
    }
    await run.migrate();
    await run.keys();
    await run.send();
    await run.confirm();
    return 0;
  } catch (error) {
    const reasons = error instanceof Refusal ? error.reasons : [error.stack ?? String(error)];
    run.print(`[FAILED] ${run.step}`);
    reasons.forEach((reason) => run.print(`  - ${reason}`));
    if (run.changes.size === 0) {
      run.print("Nothing was changed at Cloudflare or in the password store.");
    } else {
      run.changes.forEach((change) => run.print(`  * ${change}`));
      run.print("Once the cause is gone, the same command completes the deployment.");
    }
    return 1;
  } finally {
    rmSync(run.generated, { force: true });
  }
}
