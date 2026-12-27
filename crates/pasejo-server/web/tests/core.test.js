// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { afterEach, describe, test } from "node:test";
import { ProtocolError, Refused, Rejection, call, callForLog, load, provide } from "../js/core.js";
import { parseEnvelope } from "../js/envelope.js";
import { OrgLog } from "../js/log.js";
import "./helpers.js";
import { ADMIN, NOW, browserDevice, logEnvelopes } from "./server.js";

const BYTES = readFileSync(new URL("../js/core.wasm", import.meta.url));

// A module with core.wasm's exports whose `call` is `unreachable`.
const TRAPPING = Uint8Array.from([
  0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
  // Types: (i32) -> i32, (i32, i32) -> i32, () -> i32.
  0x01, 0x10, 0x03, 0x60, 0x01, 0x7f, 0x01, 0x7f, 0x60, 0x02, 0x7f, 0x7f, 0x01, 0x7f, 0x60, 0x00, 0x01, 0x7f,
  0x03, 0x04, 0x03, 0x00, 0x01, 0x02,
  0x05, 0x03, 0x01, 0x00, 0x01,
  // Exports: memory, alloc, call, answer.
  0x07, 0x22, 0x04,
  0x06, 0x6d, 0x65, 0x6d, 0x6f, 0x72, 0x79, 0x02, 0x00,
  0x05, 0x61, 0x6c, 0x6c, 0x6f, 0x63, 0x00, 0x00,
  0x04, 0x63, 0x61, 0x6c, 0x6c, 0x00, 0x01,
  0x06, 0x61, 0x6e, 0x73, 0x77, 0x65, 0x72, 0x00, 0x02,
  // Bodies: 1024, unreachable, 0.
  0x0a, 0x10, 0x03, 0x05, 0x00, 0x41, 0x80, 0x08, 0x0b, 0x03, 0x00, 0x00, 0x0b, 0x04, 0x00, 0x41, 0x00, 0x0b,
]);

// A module importing one function, `a.b`.
const IMPORTING = Uint8Array.from([
  0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, 0x01, 0x04, 0x01, 0x60, 0x00, 0x00,
  0x02, 0x07, 0x01, 0x01, 0x61, 0x01, 0x62, 0x00, 0x00,
]);

describe("core.wasm", () => {
  afterEach(async () => {
    await provide(BYTES);
    await load();
  });

  test("imports nothing", () => {
    assert.deepEqual(WebAssembly.Module.imports(new WebAssembly.Module(BYTES)), []);
  });

  test("a module with imports is refused, and the next load starts over", async () => {
    await assert.rejects(provide(IMPORTING), ProtocolError);
    await assert.rejects(load(), ProtocolError);
    assert.throws(() => call("settings.default"), /not running/);
  });

  test("answers requests of any size and names what it refuses", () => {
    assert.equal(call("settings.default").device_approval, "manual");
    const name = "é".repeat(200_000);
    assert.throws(() => call(name), (error) => error instanceof ProtocolError && error.message.includes("unknown variant"));
    assert.throws(() => call("log.replay", { entries: [] }), (error) => error instanceof Rejection && error.code === "Genesis" && error.seq === 0);
  });

  test("a refused change names its check", async () => {
    const log = await OrgLog.replay(logEnvelopes().map(parseEnvelope));
    const device = await browserDevice();
    const actor = { device: device.id, now: NOW, client: { version: "2026.12.20", protection: "browser", machine: false } };
    const unchanged = { operation: "change_settings", settings: {} };
    assert.throws(() => log.draft(actor, unchanged), (error) => error instanceof Refused && error.refusal === "unchanged");
    const demote = { operation: "set_role", user: ADMIN, role: "member" };
    assert.throws(() => log.draft(actor, demote), Rejection);
  });

  test("a freed handle is refused", () => {
    const handle = callForLog("log.replay", { entries: logEnvelopes() });
    call("log.free", { log: handle });
    assert.throws(() => call("log.view", { log: handle }), ProtocolError);
  });

  test("a trap ends the instance and every handle it gave out", async () => {
    const log = await OrgLog.replay(logEnvelopes().map(parseEnvelope));
    await provide(TRAPPING);
    await load();
    assert.throws(() => log.state, /ended instance/);
    assert.throws(() => call("settings.default"), (error) => error instanceof ProtocolError && /core\.wasm failed/.test(error.message));
    assert.throws(() => call("settings.default"), /not running/);
    await provide(BYTES);
    await load();
    assert.equal(call("settings.default").two_admin, false);
    assert.throws(() => log.clone(), /ended instance/);
  });

  test("a clone and its origin change apart", async () => {
    const envelopes = logEnvelopes().map(parseEnvelope);
    const log = await OrgLog.replay(envelopes.slice(0, -1));
    const copy = log.clone();
    await copy.append(envelopes.at(-1));
    assert.equal(copy.entries.length, log.entries.length + 1);
    assert.equal(copy.state.nextSeq, log.state.nextSeq + 1);
    assert.equal(copy.parsed.length, copy.entries.length);
    assert.equal(log.stateAt(0).nextSeq, 1);
    assert.equal(log.seqOf(copy.head), undefined);
  });
});
