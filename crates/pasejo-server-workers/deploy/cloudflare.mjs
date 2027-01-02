// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

/** Cloudflare's API as the command uses it: reads, and SELECT on the D1 directory. */

/** The codes wrangler 4.177.0 reads as "this Worker does not exist". */
const WORKER_NOT_FOUND = new Set([10007, 10090]);

export const API = "https://api.cloudflare.com/client/v4";

export class Cloudflare {
  #fetch;
  #base;
  #token;
  #account;

  constructor({ fetch, base = API, token, account }) {
    this.#fetch = fetch;
    this.#base = base;
    this.#token = token;
    this.#account = `/accounts/${encodeURIComponent(account)}`;
  }

  /** Answers `{ result }`, or `{ failure, codes }` with what Cloudflare said. */
  async #call(path, { headers = {}, sql } = {}) {
    let response;
    let body;
    try {
      response = await this.#fetch(`${this.#base}${path}`, {
        method: sql === undefined ? "GET" : "POST",
        headers: {
          authorization: `Bearer ${this.#token}`,
          ...(sql === undefined ? {} : { "content-type": "application/json" }),
          ...headers,
        },
        body: sql === undefined ? undefined : JSON.stringify({ sql }),
        signal: AbortSignal.timeout(30_000),
      });
      body = await response.json();
    } catch (error) {
      const status = response ? `HTTP ${response.status}, ` : "";
      return { failure: `${status}${error.cause?.message ?? error.message}`, codes: [] };
    }
    if (response.ok && body?.success === true) {
      return { result: body.result };
    }
    const errors = Array.isArray(body?.errors) ? body.errors : [];
    const said = errors.map((error) => `${error.message} [code: ${error.code}]`).join("; ");
    return {
      failure: `HTTP ${response.status}${said && `, ${said}`}`,
      codes: errors.map((error) => error.code),
    };
  }

  /** Null for an active token, else why it is not known to be one. */
  async tokenProblem() {
    // A token belongs to a user or to the account, and each kind verifies at
    // its own address only.
    const failures = [];
    for (const path of ["/user/tokens/verify", `${this.#account}/tokens/verify`]) {
      const answer = await this.#call(path);
      if (answer.result?.status === "active") {
        return null;
      }
      failures.push(answer.failure ?? `the token is ${answer.result?.status ?? "of an unknown status"}`);
    }
    return failures.join("; ");
  }

  scripts() {
    return this.#call(`${this.#account}/workers/scripts`);
  }

  database(id) {
    return this.#call(`${this.#account}/d1/database/${encodeURIComponent(id)}`);
  }

  bucket(name, jurisdiction) {
    return this.#call(`${this.#account}/r2/buckets/${encodeURIComponent(name)}`, {
      headers: { "cf-r2-jurisdiction": jurisdiction },
    });
  }

  zones(name) {
    return this.#call(`/zones?name=${encodeURIComponent(name)}`);
  }

  routes(zone) {
    return this.#call(`/zones/${encodeURIComponent(zone)}/workers/routes`);
  }

  /** The custom domains attached for `hostname`. */
  domains(hostname) {
    return this.#call(`${this.#account}/workers/domains?hostname=${encodeURIComponent(hostname)}`);
  }

  /**
   * The names of the secrets a Worker holds as `{ names }`, or `{ unknown }`
   * with the reason. A Worker that does not exist holds none.
   */
  async secretNames(worker) {
    const answer = await this.#call(
      `${this.#account}/workers/scripts/${encodeURIComponent(worker)}/secrets`,
    );
    if (answer.failure !== undefined) {
      return answer.codes.some((code) => WORKER_NOT_FOUND.has(code))
        ? { names: new Set() }
        : { unknown: answer.failure };
    }
    if (!Array.isArray(answer.result)) {
      return { unknown: "Cloudflare answered no list" };
    }
    return { names: new Set(answer.result.map((secret) => secret.name)) };
  }

  /** The newest deployment of a Worker as `{ versions }`, or `{ failure }`. */
  async newestDeployment(worker) {
    const answer = await this.#call(
      `${this.#account}/workers/scripts/${encodeURIComponent(worker)}/deployments`,
    );
    if (answer.failure !== undefined) {
      return answer;
    }
    const newest = answer.result?.deployments?.[0];
    return newest ? { versions: newest.versions ?? [] } : { failure: "the Worker has no deployment" };
  }

  /**
   * The migrations a database has applied as `{ names }`, or `{ failure }`.
   * `wrangler d1 migrations list` creates the table it reads, so it cannot
   * serve a run that must not write.
   */
  async appliedMigrations(id) {
    const path = `${this.#account}/d1/database/${encodeURIComponent(id)}/query`;
    const table = await this.#call(path, {
      sql: "SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'd1_migrations'",
    });
    if (table.failure !== undefined) {
      return table;
    }
    const rows = (answer) => answer.result?.[0]?.results;
    if (!Array.isArray(rows(table))) {
      return { failure: "Cloudflare answered no rows" };
    }
    if (rows(table).length === 0) {
      return { names: new Set() };
    }
    const applied = await this.#call(path, { sql: "SELECT name FROM d1_migrations ORDER BY id" });
    if (applied.failure !== undefined) {
      return applied;
    }
    if (!Array.isArray(rows(applied))) {
      return { failure: "Cloudflare answered no rows" };
    }
    return { names: new Set(rows(applied).map((row) => row.name)) };
  }
}
