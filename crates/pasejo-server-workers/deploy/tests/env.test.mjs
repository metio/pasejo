// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

import assert from "node:assert/strict";
import { test } from "node:test";
import {
  Redactor,
  buildEnvironment,
  personalEnvironment,
  run,
  wranglerEnvironment,
} from "../env.mjs";

const CALLER = {
  PATH: process.env.PATH,
  HOME: "/home/a",
  LC_ALL: "C",
  https_proxy: "http://proxy",
  CARGO_HOME: "/cargo",
  RUSTUP_TOOLCHAIN: "1.100.0",
  CARGO_REGISTRY_TOKEN: "crates-io",
  CARGO_REGISTRIES_X_CREDENTIAL_PROVIDER: "p",
  CLOUDFLARE_API_TOKEN: "token",
  CLOUDFLARE_ACCOUNT_ID: "account",
  CLOUDFLARE_API_KEY: "global key",
  PASEJO_CONFIG: "/config",
  GITHUB_TOKEN: "github",
};

const names = (environment) => Object.keys(environment).sort();

test("the build gets toolchain variables and no credential", () => {
  assert.deepEqual(names(buildEnvironment(CALLER, { ESBUILD_BIN: "/esbuild" })), [
    "CARGO_HOME",
    "ESBUILD_BIN",
    "HOME",
    "LC_ALL",
    "PATH",
    "RUSTUP_TOOLCHAIN",
    "WRANGLER_HIDE_BANNER",
    "WRANGLER_SEND_ERROR_REPORTS",
    "WRANGLER_SEND_METRICS",
    "https_proxy",
  ]);
});

test("wrangler gets the token and the account and nothing else of Cloudflare's", () => {
  const environment = wranglerEnvironment(CALLER);
  assert.equal(environment.CLOUDFLARE_API_TOKEN, "token");
  assert.equal(environment.CLOUDFLARE_ACCOUNT_ID, "account");
  for (const name of ["CLOUDFLARE_API_KEY", "GITHUB_TOKEN", "CARGO_HOME", "PASEJO_CONFIG"]) {
    assert.ok(!(name in environment), name);
  }
});

test("pasejo, git and breto get everything but Cloudflare's variables", () => {
  assert.deepEqual(
    names(personalEnvironment(CALLER)),
    names(CALLER).filter((name) => !name.startsWith("CLOUDFLARE_")),
  );
});

test("the filter replaces a value that holds another one whole", () => {
  const redactor = new Redactor();
  ["abc", "abcdef", "", undefined].forEach((value) => redactor.add(value));
  assert.equal(redactor.filter("x abcdef y abc z"), "x <redacted> y <redacted> z");
});

test("lines arrive whole, and the exit code is that of the program", async () => {
  const lines = [];
  const script = "printf 'on'; sleep 0.1; printf 'e\\ntwo'; printf 'err\\n' >&2; exit 3";
  const result = await run("sh", ["-c", script], { env: CALLER, onOutput: (line) => lines.push(line) });
  assert.deepEqual(lines, ["one", "two"]);
  assert.deepEqual(result, { code: 3, stdout: "one\ntwo", stderr: "err\n" });
});

test("a program that does not start or is killed has failed", async () => {
  assert.notEqual((await run("no-such-program", [], { env: CALLER })).code, 0);
  assert.notEqual((await run("sh", ["-c", "kill -9 $$"], { env: CALLER })).code, 0);
});

test("standard input through cat can be opened as a file", async () => {
  // How the secrets reach wrangler; the size is more than a pipe holds.
  const input = "s".repeat(200_000);
  const result = await run("sh", ["-c", 'cat | "$@"', "sh", process.execPath, "-e",
    'process.stdout.write(String(require("fs").readFileSync("/dev/stdin", "utf8").length))'], { env: CALLER, input });
  assert.deepEqual([result.code, result.stdout], [0, "200000"]);
});
