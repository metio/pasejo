// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

// Trusts a SPIFFE domain, binds a machine, approves its device, unbinds it
// and distrusts the domain through an admin's console, against a running
// server. crates/pasejo-server/tests/console.rs creates the machine, passes
// what a person would read off it in PASEJO_CONSOLE_E2E, enrolls its device
// once the binding is in the log and reads the server's log afterwards.

import assert from "node:assert/strict";
import { Api } from "../js/api.js";
import { Console } from "../js/app.js";
import { signerOf } from "../js/devicekeys.js";
import { unb64 } from "../js/encoding.js";
import { importPrivate } from "../js/hpke.js";
import { translator } from "../js/i18n.js";
import { deviceKeys, memoryStore } from "./helpers.js";
import { alerts, click, clickInRow, fill, submit, text } from "./tree.js";

const config = JSON.parse(process.env.PASEJO_CONSOLE_E2E);
const t = translator("en");
const step = (name) => process.stdout.write(`${name}\n`);
const { machine } = config;
const id = "spiffe://example.org/ci";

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
  new URL(url).pathname === "/v1/auth/web" ? fetch(url, { ...init, headers: { ...init.headers, cookie: config.cookie } }) : fetch(url, init);
const api = new Api({ base: config.url, signingKey: signerOf(device), fetch: fetchWithCookie });
let tree = null;
// The unlock timer would keep the process alive.
const app = new Console({ t, api, kv: memoryStore(), device, schedule: () => null, cancel: () => {}, show: (next) => (tree = next) });

/** Confirms the open review, which the server and the log accept. */
async function confirm() {
  await click(tree, "Confirm");
  assert.deepEqual(alerts(tree), []);
  assert.ok(text(tree).includes(t("action-done")), text(tree));
}

/** The plan of the machine's approval once the server asks for it. */
async function approval() {
  for (let attempt = 0; attempt < 600; attempt += 1) {
    await app.loadActions();
    const item = app.model.actions.find(({ action }) => action.action === "approve-device");
    if (item) {
      return item.plan;
    }
    await new Promise((done) => setTimeout(done, 100));
  }
  throw new Error("the machine's device never asked to join");
}

await app.start();
await click(tree, "Open");
await click(tree, "The fingerprints match");
assert.equal(app.model.screen, "org", `${app.model.message ?? ""} ${alerts(tree).join(" ")}`);

await click(tree, "Workloads");
await click(tree, "Trust a domain");
await fill(tree, { trust_domain: "example.org" });
assert.ok(text(tree).includes(t("warning-older-releases")));
await confirm();
step("trusted the domain");

await clickInRow(tree, machine.user, "Bind");
await fill(tree, { spiffe_id: id });
await confirm();
step("bound the machine");

await click(tree, "Pending actions");
assert.deepEqual(await approval(), { type: "skip", reason: "unlisted-device" });
await click(tree, "Workloads");
await clickInRow(tree, machine.user, "Change");
await fill(tree, { devices: machine.code });
assert.ok(text(tree).includes(machine.digest));
await confirm();
step("listed the device");

await click(tree, "Pending actions");
assert.equal((await approval()).type, "approve");
await submit(tree, { fingerprint: machine.fingerprint });
assert.deepEqual(alerts(tree), []);
step("approved the device");

await click(tree, "Workloads");
await clickInRow(tree, machine.user, "Unbind");
await confirm();
await clickInRow(tree, `example.org${t("trust-remove")}`, "Distrust");
await confirm();
assert.ok(text(tree).includes(t("trust-none")));
assert.ok(text(tree).includes(machine.digest), "the list of devices stays");
step("unbound the machine and distrusted the domain");
