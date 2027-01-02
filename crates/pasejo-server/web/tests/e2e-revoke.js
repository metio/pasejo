// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

// Drives the console through revoking devices against a running server: a
// colleague's phone first, then this browser itself, which signs in with its
// revoked keys, takes new ones, signs in again and waits until crates/pasejo-server/tests/console.rs
// approves them. The test passes one console cookie per sign-in in
// PASEJO_CONSOLE_E2E.

import assert from "node:assert/strict";
import { setTimeout as sleep } from "node:timers/promises";
import { Api } from "../js/api.js";
import { Console } from "../js/app.js";
import { signerOf } from "../js/devicekeys.js";
import { unb64 } from "../js/encoding.js";
import { importPrivate } from "../js/hpke.js";
import { translator } from "../js/i18n.js";
import { deviceKeys, memoryStore } from "./helpers.js";
import { alerts, click, clickInRow, text } from "./tree.js";

const config = JSON.parse(process.env.PASEJO_CONSOLE_E2E);
const device = {
  id: config.device.id,
  label: "Firefox console",
  ...(await deviceKeys(config.device.id, config.device.signing_seed)),
  hpkeKey: await importPrivate(unb64(config.device.hpke_private)),
  hpkePublic: unb64(config.device.hpke_public),
};

const cookies = [...config.cookies];
const fetchWithCookie = (url, init) =>
  new URL(url).pathname === "/v1/auth/web"
    ? fetch(url, { ...init, headers: { ...init.headers, cookie: cookies.shift() } })
    : fetch(url, init);

const kv = memoryStore();
const api = new Api({ base: config.url, signingKey: signerOf(device), fetch: fetchWithCookie });
let tree = null;
const app = new Console({ t: translator("en"), api, kv, device, show: (next) => (tree = next) });
const step = (name) => process.stdout.write(`${name}\n`);
const expectScreen = (screen) => assert.equal(app.model.screen, screen, `${app.model.message ?? ""} ${alerts(tree).join(" ")}`);

await app.start();
expectScreen("orgs");
await click(tree, "Open");
await click(tree, "The fingerprints match");
expectScreen("org");
await click(tree, "Devices");
await clickInRow(tree, config.revoke, "Revoke");
await click(tree, "Revoke this device");
expectScreen("org");
assert.deepEqual(alerts(tree), []);
assert.ok(text(tree).includes(`Revoked ${config.revoke}.`));
step("revoked a colleague's device");

await clickInRow(tree, "(this browser)", "Revoke");
await click(tree, "Revoke this device");
expectScreen("revoked");
await click(tree, "Organizations");
expectScreen("sign-in");
step("revoked this browser, which ended its session");

await app.start();
expectScreen("orgs");
await click(tree, "Open");
expectScreen("revoked");
step("signed in with the revoked keys, which the organization refuses");

await click(tree, "Create new device keys");
expectScreen("sign-in");
assert.notEqual((await kv.get("device")).id, device.id);
await app.start();
expectScreen("orgs");
await click(tree, "Open");
for (let tries = 0; app.model.screen === "pending" && tries < 300; tries += 1) {
  await sleep(100);
  await click(tree, "Check again");
}
expectScreen("org");
assert.equal(app.model.device, (await kv.get("device")).id);
step("returned with new device keys");
