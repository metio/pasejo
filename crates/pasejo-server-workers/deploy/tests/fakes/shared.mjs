// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * What the fake programs share. Each records its arguments, environment and
 * standard input in calls.jsonl, and keeps the state of its outside world in
 * state.json, both in the directory the fixture names in a file beside the
 * program, since the command under test hands on no variable it does not know.
 */

import { appendFileSync, readFileSync, writeFileSync } from "node:fs";
import { basename, dirname, join } from "node:path";

const program = basename(process.argv[1]);
const world = readFileSync(join(dirname(process.argv[1]), "world"), "utf8");
const stateFile = join(world, "state.json");

export const args = process.argv.slice(2);
export const state = JSON.parse(readFileSync(stateFile, "utf8"));

export function save() {
  writeFileSync(stateFile, JSON.stringify(state));
}

export function record(input) {
  appendFileSync(
    join(world, "calls.jsonl"),
    `${JSON.stringify({ program, args, env: process.env, input, cwd: process.cwd() })}\n`,
  );
}

export function fail(message, code = 1) {
  process.stderr.write(`${message}\n`);
  process.exit(code);
}
