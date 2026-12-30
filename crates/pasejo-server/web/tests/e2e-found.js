// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

// Drives the console through founding an organization against a running
// server. crates/pasejo-server/tests/console.rs runs it three times with
// PASEJO_CONSOLE_E2E: phase "found" signs in an account without
// organization and founds one, printing its identifier and the join command
// the console shows; phase "approve" signs in again and approves the
// founder's next device; phase "plan" opens the organization once its
// lapsed subscription disabled it.

import assert from "node:assert/strict";
import { Api } from "../js/api.js";
import { Console } from "../js/app.js";
import { parseRecord, recordFingerprint } from "../js/device.js";
import { signerOf } from "../js/devicekeys.js";
import { unb64 } from "../js/encoding.js";
import { importPrivate } from "../js/hpke.js";
import { translator } from "../js/i18n.js";
import { deviceKeys, memoryStore } from "./helpers.js";
import { findAll } from "../js/view.js";
import { alerts, click, submit, text } from "./tree.js";

const config = JSON.parse(process.env.PASEJO_CONSOLE_E2E);
const device = {
  id: config.device.id,
  label: "Firefox console",
  ...(await deviceKeys(config.device.id, config.device.signing_seed)),
  hpkeKey: await importPrivate(unb64(config.device.hpke_private)),
  hpkePublic: unb64(config.device.hpke_public),
};

const fetchWithCookie = (url, init) =>
  new URL(url).pathname === "/v1/auth/web"
    ? fetch(url, { ...init, headers: { ...init.headers, cookie: config.cookie } })
    : fetch(url, init);

const api = new Api({ base: config.url, signingKey: signerOf(device), fetch: fetchWithCookie });
let tree = null;
const app = new Console({ t: translator("en"), api, kv: memoryStore(), device, origin: config.url, show: (next) => (tree = next) });
const step = (name) => process.stdout.write(`${name}\n`);
const expectScreen = (screen) => assert.equal(app.model.screen, screen, `${app.model.message ?? ""} ${alerts(tree).join(" ")}`);

await app.start();
if (config.phase === "found") {
  expectScreen("start");
  await submit(tree, { name: config.name });
  expectScreen("org");
  assert.equal(app.model.org.name, config.name);
  assert.match(text(tree), /is ready/);
  const [commands] = findAll(tree, (node) => node.tag === "pre").map(text);
  step(commands.split("\n").find((line) => line.startsWith("pasejo org join ")));
  await click(tree, "Devices");
  assert.ok(text(tree).includes("Firefox console (this browser)"));
  step(`founded ${app.model.org.id}`);
} else {
  expectScreen("orgs");
  await click(tree, "Open");
  expectScreen("confirm");
  await click(tree, "The fingerprints match");
  expectScreen("org");
}
if (config.phase === "plan") {
  assert.match(text(tree), /The organization is disabled since/);
  assert.deepEqual(alerts(tree), []);
  await click(tree, "Plan");
  assert.match(text(tree), /Plan: team/);
  const limits = findAll(tree, (node) => node.tag === "tr").slice(1).map((row) => text(row.children[2]));
  assert.deepEqual(limits, config.limits);
  step("read the disabled organization's plan");
}
if (config.phase === "approve") {
  await click(tree, "Pending actions");
  const approval = app.model.actions.find(
    (item) => item.action.action === "approve-device" && item.action.enrollment.device.id === config.approve,
  );
  assert.ok(approval, JSON.stringify(app.model.actions));
  await submit(tree, { fingerprint: await recordFingerprint(parseRecord(approval.action.enrollment.device)) });
  assert.ok(app.model.log.state.devices.get(config.approve)?.active, alerts(tree).join());
  step("approved the founder's next device");
}
