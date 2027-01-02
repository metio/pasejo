// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * The environments of child processes, the filter for what the command prints,
 * and the function that starts the children.
 *
 * Each child gets only the variables listed for it, so no credential reaches a
 * build script through its environment. This is no sandbox: a build script runs
 * as the same user and could read that user's files.
 */

import { spawn } from "node:child_process";
import { accessSync, constants, statSync } from "node:fs";
import { delimiter, join } from "node:path";

const COMMON = new Set([
  "PATH",
  "HOME",
  "LANG",
  "LANGUAGE",
  "TMPDIR",
  "TMP",
  "TEMP",
  "HTTP_PROXY",
  "HTTPS_PROXY",
  "ALL_PROXY",
  "NO_PROXY",
  "SSL_CERT_FILE",
  "SSL_CERT_DIR",
  "NODE_EXTRA_CA_CERTS",
]);

/** cargo reads registry tokens and credential providers from CARGO_* too. */
const CREDENTIAL = /TOKEN|SECRET|PASSWORD|CREDENTIAL|_KEY/;

function pick(environment, wanted) {
  return Object.fromEntries(
    Object.entries(environment).filter(([name, value]) => value !== undefined && wanted(name)),
  );
}

function common(name) {
  return COMMON.has(name) || COMMON.has(name.toUpperCase()) || name.startsWith("LC_");
}

const QUIET = {
  WRANGLER_SEND_METRICS: "false",
  WRANGLER_SEND_ERROR_REPORTS: "false",
  WRANGLER_HIDE_BANNER: "true",
};

/** For the build, the dry run and the installation of build tools. */
export function buildEnvironment(environment, binaries = {}) {
  const inherited = pick(
    environment,
    (name) => common(name) || (/^(CARGO|RUSTUP)_/.test(name) && !CREDENTIAL.test(name)),
  );
  return { ...inherited, ...QUIET, ...binaries };
}

/** For wrangler when it talks to Cloudflare. */
export function wranglerEnvironment(environment, additions = {}) {
  return {
    ...pick(environment, common),
    ...QUIET,
    CLOUDFLARE_API_TOKEN: environment.CLOUDFLARE_API_TOKEN,
    CLOUDFLARE_ACCOUNT_ID: environment.CLOUDFLARE_ACCOUNT_ID,
    ...additions,
  };
}

/**
 * For pasejo, git and breto, which need the person's own settings. breto keeps
 * a variable that is set already, so an inherited CLOUDFLARE_API_TOKEN would
 * replace the one the stacks read their state with.
 */
export function personalEnvironment(environment) {
  return pick(environment, (name) => !name.startsWith("CLOUDFLARE_"));
}

/** Replaces every value it was told about. */
export class Redactor {
  #values = new Set();

  add(value) {
    if (value) {
      this.#values.add(value);
    }
    return value;
  }

  filter(text) {
    // The longest first, so a value inside another leaves no remainder.
    const values = [...this.#values].sort((a, b) => b.length - a.length);
    return values.reduce((line, value) => line.replaceAll(value, "<redacted>"), text);
  }
}

/** The path of a program on `path`, or null. */
export function which(program, path = "") {
  for (const directory of path.split(delimiter).filter(Boolean)) {
    const candidate = join(directory, program);
    try {
      accessSync(candidate, constants.X_OK);
      if (statSync(candidate).isFile()) {
        return candidate;
      }
    } catch {
      // Not in this directory.
    }
  }
  return null;
}

/** Hands on whole lines, so a value split across two reads is still filtered. */
function lineSplitter(onLine) {
  let pending = "";
  return {
    write(text) {
      const lines = (pending + text).split("\n");
      pending = lines.pop();
      lines.forEach(onLine);
    },
    end() {
      if (pending !== "") {
        onLine(pending);
      }
    },
  };
}

/**
 * Runs a program to its end and answers `{ code, stdout, stderr }`; a program
 * that cannot be started or dies of a signal has a code of its own, never 0.
 * `onOutput` and `onError` see the lines of each stream as they arrive. The
 * child never gets the terminal as its standard input.
 */
export function run(program, args, { env, cwd, input, onOutput, onError } = {}) {
  return new Promise((resolve) => {
    const child = spawn(program, args, {
      env,
      cwd,
      stdio: [input === undefined ? "ignore" : "pipe", "pipe", "pipe"],
    });
    const result = { code: 127, stdout: "", stderr: "" };
    for (const [stream, name, onLine] of [
      [child.stdout, "stdout", onOutput],
      [child.stderr, "stderr", onError],
    ]) {
      const lines = onLine && lineSplitter(onLine);
      stream?.setEncoding("utf8");
      stream?.on("data", (text) => {
        result[name] += text;
        lines?.write(text);
      });
      stream?.on("end", () => lines?.end());
    }
    child.on("error", (error) => {
      result.stderr += error.message;
      resolve(result);
    });
    child.on("close", (code) => resolve({ ...result, code: code ?? 128 }));
    if (input !== undefined) {
      // A child that ends without reading closes the pipe; its exit code says why.
      child.stdin.on("error", () => {});
      child.stdin.end(input);
    }
  });
}
