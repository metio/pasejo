// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

// Drives the console against a running server. crates/pasejo-server/tests/console.rs
// starts the server, prepares an organization and passes everything this
// script needs in PASEJO_CONSOLE_E2E; the script fails with a non-zero exit
// code when the console misbehaves.

import assert from "node:assert/strict";
import { Api } from "../js/api.js";
import { Console } from "../js/app.js";
import { BreakGlass, sessionKey } from "../js/break-glass.js";
import { parseRecord, recordFingerprint } from "../js/device.js";
import { signerOf } from "../js/devicekeys.js";
import { unb64 } from "../js/encoding.js";
import { importPrivate } from "../js/hpke.js";
import { translator } from "../js/i18n.js";
import { deviceKeys, memoryStore } from "./helpers.js";
import { alerts, click, submit, text } from "./tree.js";

const config = JSON.parse(process.env.PASEJO_CONSOLE_E2E);
const device = {
  id: config.device.id,
  label: "Firefox console",
  ...(await deviceKeys(config.device.id, config.device.signing_seed)),
  hpkeKey: await importPrivate(unb64(config.device.hpke_private)),
  hpkePublic: unb64(config.device.hpke_public),
};

// Node's fetch keeps no cookies, so the single-use console cookie is added
// to the one request the server reads it on.
const fetchWithCookie = (url, init) =>
  new URL(url).pathname === "/v1/auth/web"
    ? fetch(url, { ...init, headers: { ...init.headers, cookie: config.cookie } })
    : fetch(url, init);

const api = new Api({ base: config.url, signingKey: signerOf(device), fetch: fetchWithCookie });
let tree = null;
const kv = memoryStore();
const app = new Console({ t: translator("en"), api, kv, device, show: (next) => (tree = next) });
const step = (name) => process.stdout.write(`${name}\n`);
const expectScreen = (screen) => assert.equal(app.model.screen, screen, `${app.model.message ?? ""} ${alerts(tree).join(" ")}`);

await app.start();
expectScreen("orgs");
assert.ok(text(tree).includes("Signed in as Alice"));
step("signed in");

await click(tree, "Sessions");
expectScreen("sessions");
assert.equal(app.model.sessions.state, "done", alerts(tree).join());
const current = app.model.sessions.rows.filter((row) => row.current);
assert.equal(current.length, 1);
assert.ok(current[0].own);
assert.match(text(tree), /This browser – this session/);
const spare = app.model.sessions.rows.find((row) => row.id === config.spare_session);
assert.equal(spare.source, "device-code");
await app.handlers.endSession(spare);
assert.match(text(tree), /Sessions ended: 1/);
assert.ok(!app.model.sessions.rows.some((row) => row.id === config.spare_session));
await click(tree, "← Organizations");
expectScreen("orgs");
step("listed the account's sessions and ended one");

await click(tree, "Open");
expectScreen("confirm");
await click(tree, "The fingerprints match");
expectScreen("org");
assert.equal(app.model.labels.get(config.store), config.label);
assert.equal(app.model.indexes.get(config.store).secrets.size, 1);
step("opened the organization and the store's names");

await click(tree, "Members");
assert.ok(text(tree).includes("Bob"));
await click(tree, "Devices");
assert.ok(text(tree).includes("Firefox console (this browser)"));

await click(tree, "Pending actions");
const approval = app.model.actions.find((item) => item.action.action === "approve-device");
assert.ok(approval, JSON.stringify(app.model.actions));
assert.equal(approval.plan.type, "approve");
await submit(tree, { fingerprint: "0000 0000" });
assert.match(alerts(tree).join(), /does not match/);
const fingerprint = await recordFingerprint(parseRecord(approval.action.enrollment.device));
await submit(tree, { fingerprint });
assert.ok(app.model.log.state.devices.get(config.approve)?.active, alerts(tree).join());
assert.match(text(tree), /Done\./);
step("approved a device after comparing its fingerprint");

await click(tree, "Stores");
await submit(tree, { user: config.bob });
assert.equal(app.model.rotation.error, null, String(app.model.rotation.error?.message));
step("read a rotation list");

await click(tree, "Access reviews");
const tomorrow = new Date(Date.now() + 86_400_000).toISOString().slice(0, 10);
await submit(tree, { store: config.store, [`reviewer:${config.bob}`]: true, due: tomorrow });
assert.deepEqual(alerts(tree), []);
assert.ok(text(tree).includes(app.t("review-title", { store: config.label, date: app.t.utcDay(Date.parse(tomorrow)) })));
const [opened] = app.model.reviews;
assert.deepEqual([opened.store, opened.reviewers, opened.due], [config.store, [config.bob], Date.parse(tomorrow) + 86_400_000]);
step("opened an access review");

await click(tree, "Audit log");
await click(tree, "Load and verify");
assert.equal(app.model.audit.state, "done", alerts(tree).join());
assert.ok(app.model.audit.result.events.length > 0);
assert.ok(app.model.audit.result.events.some((event) => event.action === "log.append" || event.action.startsWith("log")));
assert.match(text(tree), /audit tree head/);
step("verified the audit chain");

await click(tree, "Account audit log");
expectScreen("account");
for (const read of ["first", "second"]) {
  await click(tree, "Load and verify");
  assert.equal(app.model.accountAudit.state, "done", `${read}: ${alerts(tree).join()}`);
}
const own = app.model.accountAudit.result;
assert.ok(own.events.some((event) => event.action.startsWith("auth.")));
assert.ok(own.events.some((event) => event.action === "audit.read"));
assert.ok(own.checkpoints > 0);
step("verified the account audit chain");

await click(tree, "Sign out");
expectScreen("sign-in");
step("signed out");

const breakGlassKey = await sessionKey();
const breakGlassApi = new Api({ base: config.url, signingKey: breakGlassKey.signer });
const pins = memoryStore();
let breakGlassTree = null;
const page = new BreakGlass({
  t: translator("en"),
  api: breakGlassApi,
  key: breakGlassKey,
  kv: pins,
  show: (next) => (breakGlassTree = next),
});
page.start();
await submit(breakGlassTree, config.break_glass);
assert.equal(page.model.screen, "dashboard", alerts(breakGlassTree).join(" "));
await click(breakGlassTree, "Load and verify");
assert.ok(page.model.audit, alerts(breakGlassTree).join(" "));
assert.ok(page.model.audit.checkpoints > 0, JSON.stringify(page.model.audit.checkpoints));
assert.ok(page.model.audit.events.some((event) => event.action === "break-glass.login"));
assert.match(text(breakGlassTree), /Verified \d+ events, \d+ checkpoints/);
assert.ok(text(breakGlassTree).includes("pinned in this browser"));
assert.ok(await pins.get("server-key"));
assert.match(text(breakGlassTree), /audit tree head/);
step("verified the server audit chain");

await submit(breakGlassTree, { hours: "1" });
assert.ok(page.model.emergencyUntil > Date.now(), alerts(breakGlassTree).join(" "));

// The console cookie is spent, so only the device key signs this browser in.
let emergencyTree = null;
const emergency = new Console({
  t: translator("en"),
  api: new Api({ base: config.url, signingKey: signerOf(device), fetch: fetchWithCookie }),
  kv,
  device,
  show: (next) => (emergencyTree = next),
});
const expectEmergency = (screen) =>
  assert.equal(emergency.model.screen, screen, `${emergency.model.message ?? ""} ${alerts(emergencyTree).join(" ")}`);
await emergency.start();
expectEmergency("sign-in");
assert.ok(text(emergencyTree).includes("Emergency sign-in"));
await click(emergencyTree, "Sign in with this browser's device key");
expectEmergency("orgs");
assert.ok(text(emergencyTree).includes("Emergency session"));
await click(emergencyTree, "Open");
expectEmergency("org");
assert.equal(emergency.model.labels.get(config.store), config.label);
step("signed in through the emergency window");

await click(breakGlassTree, "Close the window");
assert.equal(page.model.emergencyUntil, null, alerts(breakGlassTree).join(" "));
await click(emergencyTree, "Audit log");
await click(emergencyTree, "Load and verify");
expectEmergency("sign-in");
assert.ok(!text(emergencyTree).includes("Sign in with this browser's device key"));
step("closing the window ended the emergency session");
