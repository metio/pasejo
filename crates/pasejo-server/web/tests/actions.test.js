// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

import assert from "node:assert/strict";
import { before, describe, test } from "node:test";
import { parseEnvelope } from "../js/envelope.js";
import { recordJson } from "../js/device.js";
import { OrgLog } from "../js/log.js";
import { change, consoleFacts } from "../js/session.js";
import { NOW, READER, STORE, WRITER, browserDevice, logEnvelopes, strangerDevice } from "./server.js";

let log;

before(async () => {
  log = await OrgLog.replay(logEnvelopes().map(parseEnvelope));
});

const enrollmentOf = (record) => ({ device: record, fingerprint: "", requested: 0, user_name: "", user_email: "" });

describe("planning actions", () => {
  test("a device approval needs a person in manual mode", async () => {
    const { record } = await strangerDevice(50, WRITER);
    const planned = log.plan({ action: "approve-device", enrollment: enrollmentOf(record) });
    assert.equal(planned.type, "approve");
    assert.equal(planned.device.id, record.id);
    assert.equal(planned.fingerprint, undefined);
  });

  test("a device approval is appended directly in automatic mode", async () => {
    const { record } = await strangerDevice(51, WRITER);
    const api = { now: () => NOW, post: async () => {} };
    const { log: automatic } = await change(api, log, await browserDevice(), consoleFacts("2026.12.20"), {
      operation: "change_settings",
      settings: { device_approval: "automatic" },
    });
    const planned = automatic.plan({ action: "approve-device", enrollment: enrollmentOf(record) });
    assert.equal(planned.type, "changes");
    assert.equal(planned.operations[0].operation, "approve_device");
    assert.equal(planned.operations[0].device.id, record.id);
  });

  test("a device approval is skipped for non-members and known devices", async () => {
    const { record } = await strangerDevice(52, "a9".repeat(16));
    assert.deepEqual(log.plan({ action: "approve-device", enrollment: enrollmentOf(record) }), {
      type: "skip",
      reason: "not-member",
    });
    const known = log.state.devices.values().next().value.record;
    assert.deepEqual(log.plan({ action: "approve-device", enrollment: enrollmentOf(recordJson(known)) }), { type: "skip", reason: "done" });
  });

  test("a plan that asks for a comparison holds the approval only once somebody compared", async () => {
    const { record } = await strangerDevice(53, WRITER);
    const { record: other } = await strangerDevice(54, WRITER);
    const action = { action: "approve-device", enrollment: enrollmentOf(record) };
    const approve = (device) => ({ operation: "approve_device", device });
    assert.equal(log.plans(action, approve(record), true), true);
    assert.equal(log.plans(action, approve(record), false), false);
    assert.equal(log.plans(action, approve(other), true), false);
  });

  test("a malformed enrollment record is refused", () => {
    assert.throws(() => log.plan({ action: "approve-device", enrollment: enrollmentOf({ id: "x" }) }));
  });

  test("joins and removals become role changes", () => {
    assert.deepEqual(log.plan({ action: "join-member", user: READER, name: "", email: "" }).operations, [
      { operation: "set_role", user: READER, role: "member" },
    ]);
    assert.deepEqual(log.plan({ action: "remove-member", user: READER }).operations, [
      { operation: "set_role", user: READER, role: "none" },
    ]);
  });

  test("a team sync creates a missing team before changing members", () => {
    const team = "7".repeat(32);
    const planned = log.plan({ action: "sync-team", team, name: "ops", exists: false, add: [WRITER], remove: [READER] });
    assert.deepEqual(
      planned.operations.map((operation) => [operation.operation, operation.member]),
      [["create_synced_team", undefined], ["set_team_member", true], ["set_team_member", false]],
    );
    const existing = log.plan({ action: "sync-team", team, name: "ops", exists: true, add: [], remove: [] });
    assert.deepEqual(existing.operations, []);
  });

  test("grant revocations set the role to none without expiry", () => {
    for (const action of ["revoke-expired", "revoke-grant"]) {
      const planned = log.plan({ action, store: STORE, principal: { team: "7".repeat(32) }, review: "1".repeat(32) });
      assert.deepEqual(planned.operations, [
        { operation: "grant_store", store: STORE, principal: { team: "7".repeat(32) }, role: "none", expires: null },
      ]);
    }
  });

  test("checkpoints are co-signed, key actions need full keys, unknown ones are skipped", () => {
    assert.deepEqual(log.plan({ action: "cosign-checkpoint", seq: 4 }), { type: "cosign", seq: 4 });
    assert.deepEqual(log.plan({ action: "rotate-epoch", store: STORE, epoch: 2 }), { type: "needs-keys" });
    assert.deepEqual(log.plan({ action: "wrap-keys", store: STORE, epoch: 1, devices: [] }), { type: "needs-keys" });
    assert.deepEqual(log.plan({ action: "future" }), { type: "skip", reason: "unknown" });
    assert.deepEqual(log.plan({ action: "replace-device", device: "7".repeat(32), user: WRITER, reason: "future" }), { type: "skip", reason: "unknown" });
  });
});
