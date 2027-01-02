// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

import assert from "node:assert/strict";
import { describe, test } from "node:test";
import { approvalCode, digestText, parseRecord, recordFingerprint } from "../js/device.js";
import { b64 } from "../js/encoding.js";
import { findAll } from "../js/view.js";
import { appends, changesShown, elsewhere, opened, openedAfter, t } from "./console.js";
import { deviceKeys, vectorKey } from "./helpers.js";
import { NOW, ORG, READER, USERS, WRITER, postedEntry, strangerDevice } from "./server.js";
import { alerts, buttons, click, clickInRow, dialog, fill, rowOf, submit, text } from "./tree.js";

const MACHINE = "b1".repeat(16);
const OTHER = "b2".repeat(16);
const DOMAIN = "example.org";
const ID = `spiffe://${DOMAIN}/ci`;
const ENROLLMENTS = `GET /v1/orgs/${ORG}/enrollments`;

const machineUser = (id, name) => ({ id, name, email: "", machine: true, active: true });
const WITH_MACHINES = [...USERS, machineUser(MACHINE, "ci"), machineUser(OTHER, "deploy")];

const setRole = (user, role) => ({ operation: "set_role", user, role });
const trust = (trust_domain = DOMAIN) => ({ operation: "trust_domain", trust_domain });
const bind = (user = MACHINE, spiffe_id = ID, add = []) => ({ operation: "bind_workload", user, spiffe_id, add, remove: [] });
const approve = ({ record }) => ({ operation: "approve_device", device: record });
const settings = (changes) => ({ operation: "change_settings", settings: changes });

/** The digest of no device, as the log carries it. */
const digest = (byte) => b64(new Uint8Array(32).fill(byte));

/** A device of `user` the log does not know, with what a person reads off it. */
async function machineDevice(seed, user = MACHINE) {
  const { record } = await strangerDevice(seed, user);
  const parsed = parseRecord(record);
  const enrollment = { device: record, fingerprint: "", requested: NOW, user_name: "ci", user_email: "" };
  return { record, enrollment, fingerprint: await recordFingerprint(parsed), code: await approvalCode(parsed) };
}

const digestOf = ({ server }, { record, enrollment, fingerprint }) => server.state.log.resolveDevice(record.user, [enrollment], fingerprint);

/** The workloads tab after `operations`, with the machine users `ci` and `deploy` as members. */
async function openedWorkloads(operations = [], options = {}) {
  const context = await openedAfter([setRole(MACHINE, "member"), setRole(OTHER, "member"), ...operations], { users: WITH_MACHINES, ...options });
  await click(context.view(), "Workloads");
  return context;
}

const posted = ({ server }) => appends(server).map(postedEntry);
const record = ({ server }, user = MACHINE) => server.state.log.state.workloads.get(user);
const fieldText = (tree, name) => findAll(tree, (node) => node.attributes.name === name)[0].attributes.value;
const says = (tree, key, args) => text(tree).includes(t(key, args));
const openForm = ({ view }, name, label) => clickInRow(view(), name, label);

/** Confirms the open review and returns the entry it made. */
async function confirmed(context) {
  await click(context.view(), "Confirm");
  assert.deepEqual(alerts(context.view()), []);
  assert.ok(says(context.view(), "action-done"));
  return posted(context).at(-1);
}

/** Confirms a review that no longer holds: nothing is signed and the review is shown again. */
async function shownAgain({ server, view }, attempts = 0) {
  const before = server.state.envelopes.length;
  const sent = appends(server).length;
  await click(view(), "Confirm");
  assert.deepEqual(alerts(view()), [t("change-moved")]);
  assert.equal(appends(server).length, sent + attempts);
  assert.equal(server.state.envelopes.length, before + attempts);
}

describe("the workloads tab", () => {
  test("every member reads domains, records and digests in full, without controls", async () => {
    const { view } = await openedWorkloads([trust(), bind(MACHINE, ID, [digest(0xab)])], { user: WRITER });
    for (const part of [DOMAIN, ID, "ab".repeat(32), MACHINE, t("workload-machine"), t("workload-no-device")]) {
      assert.ok(text(view()).includes(part), part);
    }
    const controls = ["Trust a domain", "Distrust", "Bind", "Change", "Unbind"];
    assert.ok(!buttons(view()).some((node) => controls.includes(text(node))));
    assert.ok(!says(view(), "workload-candidates"));
  });

  test("a member's row names the bound ID and offers no other role", async () => {
    const { view } = await openedWorkloads([trust(), bind()]);
    await click(view(), "Members");
    assert.ok(text(rowOf(view(), "machine:ci")).includes(ID));
    assert.deepEqual(buttons(rowOf(view(), "machine:ci")).map(text), ["Remove"]);
    assert.deepEqual(buttons(rowOf(view(), "machine:deploy")).map(text), ["Change role", "Remove"]);
  });

  test("a failed and an empty list of users each say why nobody is offered", async () => {
    const failed = await openedWorkloads([], { forbid: new Set([`GET /v1/orgs/${ORG}/users`]) });
    assert.ok(says(failed.view(), "workload-candidates-unknown"));
    const none = await openedWorkloads([], { users: USERS });
    assert.ok(says(none.view(), "workload-candidates-none"));
    for (const { view } of [failed, none]) {
      assert.ok(!buttons(view()).some((node) => text(node) === "Bind"));
    }
  });
});

describe("trusting a domain", () => {
  test("the first trust is reviewed with its effect and the releases it locks out", async () => {
    const context = await openedWorkloads();
    const { view } = context;
    await click(view(), "Trust a domain");
    await fill(view(), { trust_domain: DOMAIN });
    assert.deepEqual(changesShown(view()), [`${DOMAIN}: not trusted → trusted`]);
    assert.ok(says(view(), "trust-effect-on"));
    assert.ok(says(view(), "warning-older-releases"));
    assert.deepEqual(posted(context), []);
    const { kind, body } = await confirmed(context);
    assert.deepEqual([kind, body], ["spiffe.trust", { trust_domain: DOMAIN, trusted: true }]);
    assert.ok(rowOf(view(), `${DOMAIN}Distrust`));
  });

  test("a refused domain keeps the typed text, and Cancel drops it", async () => {
    const { view } = await openedWorkloads([trust()]);
    await click(view(), "Trust a domain");
    await fill(view(), { trust_domain: "https://Example.org" });
    assert.deepEqual(alerts(view()), [t("refusal-invalid-trust-domain", { name: "https://Example.org" })]);
    assert.equal(fieldText(view(), "trust_domain"), "https://Example.org");
    await fill(view(), { trust_domain: DOMAIN });
    assert.deepEqual(alerts(view()), [t("refusal-unchanged")]);
    await fill(view(), { trust_domain: "other.example" });
    assert.ok(!says(view(), "warning-older-releases"), "the log holds such entries already");
    click(view(), "Cancel");
    assert.equal(fieldText(view(), "trust_domain"), "other.example", "the review leads back to the form");
    click(view(), "Cancel");
    click(view(), "Trust a domain");
    assert.equal(fieldText(view(), "trust_domain"), "");
  });

  test("a first entry somebody else made meanwhile changes the warning, so the review is shown again", async () => {
    const context = await openedWorkloads();
    await click(context.view(), "Trust a domain");
    await fill(context.view(), { trust_domain: DOMAIN });
    context.server.state.compete = trust("other.example");
    await shownAgain(context, 1);
    assert.ok(!says(context.view(), "warning-older-releases"));
    await confirmed(context);
  });

  test("a distrust names the bindings it ends, one added meanwhile included", async () => {
    const context = await openedWorkloads([trust(), trust(`${DOMAIN}.evil`), bind(OTHER, `spiffe://${DOMAIN}.evil/x`)]);
    const { server, view } = context;
    await openForm(context, `${DOMAIN}Distrust`, "Distrust");
    const line = `${DOMAIN}: trusted → not trusted`;
    assert.deepEqual(changesShown(view()), [line]);
    await server.record(bind());
    await shownAgain(context);
    assert.deepEqual(changesShown(view()), [line, `machine:ci (${MACHINE}): ${ID} → No SPIFFE ID`]);
    assert.ok(says(view(), "trust-effect-off"));
    const { body } = await confirmed(context);
    assert.deepEqual(body, { trust_domain: DOMAIN, trusted: false });
    assert.equal(record(context).spiffeId, null);
    assert.ok(record(context, OTHER).spiffeId);
    assert.ok(text(rowOf(view(), MACHINE)).includes(t("workload-no-id")));
  });
});

describe("recording a machine", () => {
  test("a machine is bound without a device, and the longest ID is shown in full", async () => {
    const longest = `${ID}/`.padEnd(2048, "a");
    const context = await openedWorkloads([trust()]);
    const { server, view } = context;
    await openForm(context, "machine:ci", "Bind");
    assert.ok(text(view()).includes(MACHINE));
    const lists = () => server.requests.filter((request) => `${request.method} ${request.path}` === ENROLLMENTS).length;
    const before = lists();
    await fill(view(), { spiffe_id: ` ${longest} ` });
    assert.deepEqual(changesShown(view()), [`SPIFFE ID: No SPIFFE ID → ${longest}`]);
    assert.equal(lists(), before, "no device was typed");
    assert.ok(says(view(), "review-subject", { name: "machine:ci", role: "Member" }));
    assert.ok(says(view(), "workload-effect-bind"));
    assert.ok(!says(view(), "workload-effect-rebind"));
    const { kind, body } = await confirmed(context);
    assert.deepEqual([kind, body], ["member.workload", { user: MACHINE, spiffe_id: longest, devices: [] }]);
    assert.ok(text(rowOf(view(), MACHINE)).includes(longest));
  });

  test("digests, fingerprints and approval codes are listed once each", async () => {
    const [first, second] = [await machineDevice(60), await machineDevice(61)];
    const context = await openedWorkloads([trust()], { pendingDevices: [first.enrollment, second.enrollment] });
    const { view } = context;
    await openForm(context, "machine:ci", "Bind");
    await fill(view(), { spiffe_id: ID, devices: `${first.fingerprint}\n\n  ${second.code.toLowerCase()}\n${"AB".repeat(32)}\n${first.code}\n` });
    const listed = [digestOf(context, first), digestOf(context, second), digest(0xab)].sort();
    assert.deepEqual(changesShown(view()).slice(1), listed.map((hash) => `Device to list: ${digestText(hash)}`));
    assert.ok(says(view(), "workload-effect-listed"));
    const { body } = await confirmed(context);
    assert.deepEqual([...body.devices].sort(), listed);
  });

  test("a device that cannot be read, or a list that cannot be fetched, drafts nothing and keeps the form", async () => {
    const stranger = await machineDevice(60, WRITER);
    const context = await openedWorkloads([trust()], { pendingDevices: [stranger.enrollment] });
    const { app, server, view } = context;
    await openForm(context, "machine:ci", "Bind");
    await fill(view(), { spiffe_id: ID, devices: stranger.code });
    assert.deepEqual(alerts(view()), [t("refusal-unknown-fingerprint", { name: stranger.code })]);
    server.state.forbid.add(ENROLLMENTS);
    await fill(view());
    assert.deepEqual(alerts(view()), [t("forbidden")]);
    assert.deepEqual([fieldText(view(), "spiffe_id"), fieldText(view(), "devices")], [ID, stranger.code]);
    assert.equal(app.model.review, null);
    assert.equal(app.model.busy, false);
    assert.deepEqual(posted(context), []);
  });

  test("active devices are listed along, one approved meanwhile after another review", async () => {
    const [first, second] = [await machineDevice(60), await machineDevice(61)];
    const context = await openedWorkloads([trust(), approve(first)]);
    const { server, view } = context;
    await openForm(context, "machine:ci", "Bind");
    const own = digestText(digestOf(context, first));
    assert.ok(says(view(), "workload-listed-along"));
    assert.ok(text(view()).includes(own));
    await fill(view(), { spiffe_id: ID });
    assert.deepEqual(changesShown(view()).slice(1), [`Device to list: ${own} Chrome`]);
    assert.ok(!says(view(), "workload-effect-listed"), "the device is in already");
    await server.record(approve(second));
    await shownAgain(context);
    assert.equal(changesShown(view()).length, 3);
    const { body } = await confirmed(context);
    assert.deepEqual([...body.devices].sort(), [digestOf(context, first), digestOf(context, second)].sort());
  });

  test("a record changes its ID and its list, but keeps active devices", async () => {
    const device = await machineDevice(60);
    const context = await openedWorkloads([trust(), approve(device)]);
    const { server, view } = context;
    const active = digestOf(context, device);
    await server.record(bind(MACHINE, ID, [active, digest(0xab)]));
    await context.app.refreshLog();
    await openForm(context, MACHINE, "Change");
    const boxes = findAll(view(), (node) => node.attributes.type === "checkbox").map((node) => node.attributes.name);
    assert.deepEqual(boxes, [`remove:${digest(0xab)}`]);
    assert.ok(says(view(), "workload-active-stays"));
    await fill(view(), { spiffe_id: `${ID}/2`, [boxes[0]]: true, devices: "cd".repeat(32) });
    assert.deepEqual(changesShown(view()), [
      `SPIFFE ID: ${ID} → ${ID}/2`,
      `Device to list: ${"cd".repeat(32)}`,
      `Device to take off: ${"ab".repeat(32)}`,
      `Device that stays listed: ${digestText(active)} Chrome`,
    ]);
    for (const effect of ["bind", "rebind", "listed", "unlisted"]) {
      assert.ok(says(view(), `workload-effect-${effect}`), effect);
    }
    click(view(), "Cancel");
    assert.equal(findAll(view(), (node) => node.attributes.name === boxes[0])[0].attributes.checked, true);
    await fill(view(), { spiffe_id: `${ID}/2`, [boxes[0]]: true, devices: "cd".repeat(32) });
    await confirmed(context);
    assert.equal(record(context).spiffeId, `${ID}/2`);
    assert.deepEqual([...record(context).devices].sort(), [active, digest(0xcd)].sort());
  });

  test("an emptied ID points to Unbind, which keeps the list", async () => {
    const context = await openedWorkloads([trust(), bind(MACHINE, ID, [digest(0xab)])]);
    const { view } = context;
    await openForm(context, MACHINE, "Change");
    await fill(view(), { spiffe_id: " " });
    assert.deepEqual(alerts(view()), [t("workload-unbind-instead")]);
    click(view(), "Cancel");
    await openForm(context, MACHINE, "Unbind");
    assert.equal(changesShown(view())[0], `SPIFFE ID: ${ID} → No SPIFFE ID`);
    assert.ok(says(view(), "workload-effect-unbind"));
    const { body } = await confirmed(context);
    assert.deepEqual(body, { user: MACHINE, spiffe_id: null, devices: [digest(0xab)] });
    assert.deepEqual(buttons(rowOf(view(), MACHINE)).map(text), ["Change"]);
  });

  test("a first record needs an ID", async () => {
    const context = await openedWorkloads([trust()]);
    await openForm(context, "machine:ci", "Bind");
    await fill(context.view(), {});
    assert.deepEqual(alerts(context.view()), [t("workload-id-missing")]);
  });

  test("automatic approval is said where devices are listed, and turning it on meanwhile shows the review again", async () => {
    const context = await openedWorkloads([trust()]);
    const { server, view } = context;
    await openForm(context, "machine:ci", "Bind");
    assert.ok(!says(view(), "workload-automatic"));
    await fill(view(), { spiffe_id: ID, devices: "ab".repeat(32) });
    await server.record(settings({ device_approval: "automatic" }));
    await shownAgain(context);
    assert.ok(says(view(), "workload-effect-listed-automatic"));
    click(view(), "Cancel");
    assert.ok(says(view(), "workload-automatic"));
  });

  test("refusals are worded and keep what was typed", async () => {
    const device = await machineDevice(60);
    const context = await openedWorkloads([trust(), bind(OTHER, `${ID}/other`), approve(device)]);
    const { server, view } = context;
    const gone = digestText(digestOf(context, device));
    await server.record({ operation: "revoke_device", device: device.record.id });
    await context.app.refreshLog();
    await openForm(context, "machine:ci", "Bind");
    const many = Array.from({ length: 65 }, (_, index) => index.toString(16).padStart(2, "0").repeat(32)).join("\n");
    for (const [typed, expected] of [
      [{ spiffe_id: "example.org/ci" }, t("refusal-invalid-spiffe-id", { name: "example.org/ci" })],
      [{ spiffe_id: "spiffe://other.example/ci", devices: "" }, t("change-refused-untrusted-domain")],
      [{ spiffe_id: `${ID}/other` }, t("change-refused-spiffe-id-in-use")],
      [{ spiffe_id: ID, devices: gone }, t("refusal-revoked-device", { name: gone })],
      [{ spiffe_id: ID, devices: many }, t("workload-too-many")],
    ]) {
      await fill(view(), typed);
      assert.deepEqual(alerts(view()), [expected]);
      assert.equal(fieldText(view(), "spiffe_id"), typed.spiffe_id);
    }
    await fill(view(), { spiffe_id: ID, devices: "" });
    server.state.refuseOnce = { status: 400, code: "rejected", message: "only a machine user has a SPIFFE ID" };
    await click(view(), "Confirm");
    assert.deepEqual(alerts(view()), [t("workload-person")]);
    assert.equal(fieldText(view(), "spiffe_id"), ID);
  });
});

describe("co-signing a change about SPIFFE", () => {
  const TWO = settings({ two_admin: true });

  /** The console of `WRITER`, an admin too, on `server`. */
  async function secondAdmin(server) {
    Object.assign(server.state, { user: WRITER, cookie: true });
    const id = "02".repeat(16);
    const own = { ...(await strangerDevice(31, WRITER)).device, id, ...(await deviceKeys(id, vectorKey(2))) };
    const context = await opened({}, { server, device: own });
    await click(context.view(), "Pending actions");
    return context;
  }

  async function proposed() {
    const first = await openedWorkloads([setRole(WRITER, "admin"), TWO]);
    await click(first.view(), "Trust a domain");
    await fill(first.view(), { trust_domain: DOMAIN });
    assert.ok(says(first.view(), "change-second-admin"));
    await click(first.view(), "Confirm");
    assert.ok(says(first.view(), "action-proposed"));
    return first.server;
  }

  test("the co-signer reviews the same change before signing it", async () => {
    const server = await proposed();
    const { view } = await secondAdmin(server);
    assert.deepEqual(changesShown(view()), [`${DOMAIN}: not trusted → trusted`]);
    assert.ok(says(view(), "warning-older-releases"));
    await click(view(), "Review and co-sign");
    assert.ok(says(view(), "trust-effect-on"));
    assert.ok(says(view(), "warning-older-releases"));
    assert.ok(!says(view(), "change-second-admin"));
    assert.equal(server.state.log.state.trustDomains.size, 0);
    await click(view(), "Co-sign");
    assert.deepEqual(alerts(view()), []);
    assert.deepEqual([...server.state.log.state.trustDomains], [DOMAIN]);
    assert.ok(!says(view(), "proposals-title"));
  });

  test("a proposal whose place another entry took is not co-signed", async () => {
    const server = await proposed();
    const { view } = await secondAdmin(server);
    await click(view(), "Review and co-sign");
    await server.record(setRole(READER, "auditor"));
    const before = server.state.envelopes.length;
    await click(view(), "Co-sign");
    assert.deepEqual(alerts(view()), [t("proposal-stale")]);
    await click(view(), "Review and co-sign");
    assert.deepEqual(alerts(view()), [t("proposal-stale")]);
    assert.equal(server.state.envelopes.length, before);
    assert.ok(!server.requests.some(({ path }) => path.endsWith("/cosign")));
  });
});

describe("a recorded machine elsewhere in the console", () => {
  test("its removal says that the record goes too", async () => {
    const context = await openedWorkloads([trust(), bind()]);
    const { server, view } = context;
    await click(view(), "Members");
    await click(rowOf(view(), "machine:ci"), "Remove");
    assert.ok(says(dialog(view()), "warning-drops-workload"));
    await click(dialog(view()), "Remove");
    assert.deepEqual(alerts(view()), []);
    assert.equal(record(context), undefined);
    assert.equal(server.state.log.state.members.has(MACHINE), false);
  });

  test("a machine recorded while its removal was confirmed is not removed", async () => {
    const context = await openedWorkloads([trust()]);
    const { server, view } = context;
    await click(view(), "Members");
    await click(rowOf(view(), "machine:ci"), "Remove");
    assert.ok(!says(dialog(view()), "warning-drops-workload"));
    server.state.compete = bind();
    await click(dialog(view()), "Remove");
    assert.deepEqual(alerts(view()), [t("change-refused-meanwhile")]);
    assert.equal(server.state.log.state.members.has(MACHINE), true);
  });

  test("only a listed device is approved, in either mode", async () => {
    const device = await machineDevice(60);
    for (const mode of ["manual", "automatic"]) {
      const context = await openedWorkloads([trust(), bind(), settings({ device_approval: mode })].slice(0, mode === "manual" ? 2 : 3), {
        actions: [{ action: "approve-device", enrollment: device.enrollment }],
        pendingDevices: [device.enrollment],
      });
      const { server, view } = context;
      await click(view(), "Pending actions");
      assert.ok(says(view(), "action-skip-unlisted-device"));
      await click(view(), "Workloads");
      await openForm(context, MACHINE, "Change");
      await fill(view(), { devices: device.code });
      await confirmed(context);
      await click(view(), "Pending actions");
      if (mode === "automatic") {
        await click(view(), "Run");
      } else {
        await submit(view(), { fingerprint: "wrong" });
        assert.deepEqual(alerts(view()), [t("approve-mismatch")]);
        await submit(view(), { fingerprint: device.fingerprint });
      }
      assert.deepEqual(alerts(view()), []);
      assert.equal(server.state.log.state.devices.get(device.record.id)?.active, true);
    }
  });

  test("a device whose user was recorded without it meanwhile is not approved", async () => {
    const device = await machineDevice(60);
    for (const automatic of [false, true]) {
      const { server, view } = await openedWorkloads([trust(), ...(automatic ? [settings({ device_approval: "automatic" })] : [])], {
        actions: [{ action: "approve-device", enrollment: device.enrollment }],
      });
      await click(view(), "Pending actions");
      server.state.compete = bind();
      await (automatic ? click(view(), "Run") : submit(view(), { fingerprint: device.fingerprint }));
      assert.deepEqual(alerts(view()), [t("refusal-unlisted-device", { tab: "Workloads" })]);
      assert.equal(appends(server).length, 1);
      assert.equal(server.state.log.state.devices.has(device.record.id), false);
    }
  });
});
