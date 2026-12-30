// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD
//
// Tests traces.sh with a stand-in for quint that answers from a plan, so the
// outcome of every search is fixed.
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

const SEED = 0x2ea3d4dd;
const SEEDS = [0, 1, 2, 3, 4].map((n) => `0x${(SEED + n * 2 ** 32).toString(16)}`);

// The target of a call is its witness, `allInvariants` or `test`. Its answers
// are taken in order, the last one repeating; a witness without a plan is
// reached and everything else passes. `ok` and `violation` are quint's two
// verdicts, `error` leaves a trace of another status and `crash` leaves none.
const QUINT = `#!/usr/bin/env node
const fs = require("node:fs");
const path = require("node:path");
const args = process.argv.slice(2);
const option = (name) => args[args.indexOf(name) + 1];
const witness = args[0] === "run" && /^not\\((.*)\\)$/.exec(option("--invariant"));
const target = witness ? witness[1] : args[0] === "test" ? "test" : option("--invariant");
const root = path.join(__dirname, "..", "..");
const log = path.join(root, "calls.json");
const calls = JSON.parse(fs.readFileSync(log, "utf8"));
const answers = JSON.parse(fs.readFileSync(path.join(root, "plan.json"), "utf8"))[target]
  ?? [witness ? "violation" : "ok"];
const answer = answers[Math.min(calls.filter((call) => call.target === target).length, answers.length - 1)];
calls.push({ target, seed: args.includes("--seed") ? option("--seed") : null });
fs.writeFileSync(log, JSON.stringify(calls));
if (answer !== "crash") {
  fs.writeFileSync(option("--out-itf"), JSON.stringify({ "#meta": { status: answer }, states: [] }));
}
process.exit(answer === "ok" ? 0 : 1);
`;

function traces(t, model, plan, { samples = 0, stale } = {}) {
  const root = mkdtempSync(join(tmpdir(), "pasejo-traces-test."));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const bin = join(root, "node_modules", ".bin");
  const dir = join(root, "out");
  mkdirSync(bin, { recursive: true });
  mkdirSync(dir);
  copyFileSync(join(import.meta.dirname, "traces.sh"), join(root, "traces.sh"));
  writeFileSync(join(bin, "quint"), QUINT, { mode: 0o755 });
  writeFileSync(join(root, "plan.json"), JSON.stringify(plan));
  writeFileSync(join(root, "calls.json"), "[]");
  const trace = (witness) => join(dir, `witness-${witness}.itf.json`);
  if (stale) {
    writeFileSync(trace(stale), JSON.stringify({ "#meta": { status: "violation" }, states: [] }));
  }
  const run = spawnSync(join(root, "traces.sh"), [model, dir, SEEDS[0], String(samples)], { encoding: "utf8" });
  const calls = JSON.parse(readFileSync(join(root, "calls.json"), "utf8"));
  return {
    ...run,
    seeds: (target) => calls.filter((call) => call.target === target).map((call) => call.seed),
    hasTrace: (witness) => existsSync(trace(witness)),
  };
}

for (const [model, witness, other] of [
  ["device", "readOfPurgedVersion", "offlineUnlock"],
  ["files", "conflicted", "releasedCode"],
]) {
  test(`${model}: a witness the seed misses is searched with the next one`, (t) => {
    const run = traces(t, model, { [witness]: ["ok", "violation"] }, { samples: 5 });
    assert.equal(run.status, 0, run.stderr);
    assert.deepEqual(run.seeds(witness), SEEDS.slice(0, 2));
    assert.ok(run.hasTrace(witness));
    assert.match(run.stdout, new RegExp(`^${witness}: seed ${SEEDS[1]}$`, "m"));
    assert.match(run.stdout, new RegExp(`^${other}: seed ${SEEDS[0]}$`, "m"));
    assert.deepEqual(run.seeds("allInvariants"), SEEDS.slice(0, 1));
  });

  test(`${model}: a witness no seed reaches fails the run`, (t) => {
    const run = traces(t, model, { [witness]: ["ok"] }, { samples: 5 });
    assert.equal(run.status, 1);
    assert.deepEqual(run.seeds(witness), SEEDS);
    assert.ok(!run.hasTrace(witness));
    assert.ok(run.stderr.includes(`no run reached ${witness} with any of the seeds ${SEEDS.join(" ")}\n`), run.stderr);
    assert.deepEqual(run.seeds("allInvariants"), []);
  });
}

test("a witness only the last seed reaches passes", (t) => {
  const run = traces(t, "device", { offlineRead: ["ok", "ok", "ok", "ok", "violation"] });
  assert.equal(run.status, 0, run.stderr);
  assert.deepEqual(run.seeds("offlineRead"), SEEDS);
  assert.ok(run.hasTrace("offlineRead"));
});

for (const answer of ["error", "crash"]) {
  test(`a quint ${answer} fails the run without another seed`, (t) => {
    const run = traces(t, "device", { offlineRead: [answer, "violation"] }, { stale: "offlineRead" });
    assert.equal(run.status, 1);
    assert.deepEqual(run.seeds("offlineRead"), SEEDS.slice(0, 1));
    assert.ok(!run.hasTrace("offlineRead"));
    assert.ok(run.stderr.includes(`quint failed while searching for offlineRead with seed ${SEEDS[0]}\n`), run.stderr);
  });
}

test("a violated invariant fails the run without another seed", (t) => {
  const run = traces(t, "device", { allInvariants: ["violation", "ok"] }, { samples: 5 });
  assert.equal(run.status, 1);
  assert.deepEqual(run.seeds("allInvariants"), SEEDS.slice(0, 1));
});

test("a failing fixed run fails the run", (t) => {
  const run = traces(t, "device", { test: ["violation", "ok"] }, { samples: 5 });
  assert.equal(run.status, 1);
  assert.equal(run.seeds("test").length, 1);
  assert.deepEqual(run.seeds("allInvariants"), []);
});
