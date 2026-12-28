// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

// Changes an organization's settings and policies through the console of
// two admins, against a running server whose operator holds a policy layer
// of its own. crates/pasejo-server/tests/console.rs prepares the
// organization, passes both browsers in PASEJO_CONSOLE_E2E and reads the
// server's log afterwards. The refusals here come from the real server, so
// they check the answers the fake one gives in app.test.js.

import assert from "node:assert/strict";
import { Api } from "../js/api.js";
import { Console } from "../js/app.js";
import { signerOf } from "../js/devicekeys.js";
import { unb64 } from "../js/encoding.js";
import { importPrivate } from "../js/hpke.js";
import { translator } from "../js/i18n.js";
import { findAll } from "../js/view.js";
import { deviceKeys, memoryStore } from "./helpers.js";
import { alerts, click, fill, text } from "./tree.js";

const config = JSON.parse(process.env.PASEJO_CONSOLE_E2E);
const t = translator("en");
const step = (name) => process.stdout.write(`${name}\n`);

/** Signs `admin` in with their browser and opens the organization. */
async function openConsole(admin) {
  const device = {
    id: admin.device.id,
    label: "Firefox console",
    ...(await deviceKeys(admin.device.id, admin.device.signing_seed)),
    hpkeKey: await importPrivate(unb64(admin.device.hpke_private)),
    hpkePublic: unb64(admin.device.hpke_public),
  };
  // Node's fetch keeps no cookies, so the single-use console cookie is
  // added to the one request the server reads it on.
  const fetchWithCookie = (url, init) =>
    new URL(url).pathname === "/v1/auth/web" ? fetch(url, { ...init, headers: { ...init.headers, cookie: admin.cookie } }) : fetch(url, init);
  const api = new Api({ base: config.url, signingKey: signerOf(device), fetch: fetchWithCookie });
  let tree = null;
  // The unlock timer would keep the process alive.
  const app = new Console({ t, api, kv: memoryStore(), device, schedule: () => null, cancel: () => {}, show: (next) => (tree = next) });
  await app.start();
  await click(tree, "Open");
  await click(tree, "The fingerprints match");
  assert.equal(app.model.screen, "org", `${app.model.message ?? ""} ${alerts(tree).join(" ")}`);
  return { app, view: () => tree };
}

const changesShown = (tree) => findAll(tree, (node) => node.attributes.class === "changes").flatMap((list) => findAll(list, (node) => node.tag === "li").map(text));

const alice = await openConsole(config.alice);
await click(alice.view(), "Settings");
await fill(alice.view(), { auto_join: "yes" });
await click(alice.view(), "Confirm");
assert.deepEqual(alerts(alice.view()), []);
assert.equal(alice.app.model.log.state.settings.auto_join, true);
step("changed a setting");

for (const [values, setting] of [
  [{ offline_reads: "yes" }, "setting-offline-reads"],
  [{ offline_reads: "no", device_approval: "automatic" }, "setting-device-approval"],
]) {
  await fill(alice.view(), values);
  await click(alice.view(), "Confirm");
  assert.deepEqual(alerts(alice.view()), [t("change-operator-stricter", { key: t(setting) })]);
}

await click(alice.view(), "Policies");
for (const [values, expected] of [
  [{ clipboard_clear_seconds: "60" }, t("change-operator-stricter", { key: "clipboard_clear_seconds" })],
  [{ clipboard_clear_seconds: "", allowed_networks: "somewhere" }, t("change-server-value", { keys: "allowed_networks" })],
  [{ allowed_networks: "192.0.2.0/24" }, t("change-own-address")],
]) {
  await fill(alice.view(), values);
  assert.deepEqual(alerts(alice.view()), []);
  await click(alice.view(), "Confirm");
  assert.deepEqual(alerts(alice.view()), [expected]);
}
step("read the server's refusals");

await fill(alice.view(), { allowed_networks: "127.0.0.0/8\n192.0.2.0/24", clipboard_clear_seconds: "20", export_allowed: "no" });
await click(alice.view(), "Confirm");
assert.deepEqual(alerts(alice.view()), []);
assert.equal(alice.app.model.log.state.policy.size, 3);
step("set policies");

await click(alice.view(), "Settings");
await fill(alice.view(), { two_admin: "yes" });
assert.ok(text(alice.view()).includes(t("change-second-admin")));
await click(alice.view(), "Confirm");
assert.deepEqual(alerts(alice.view()), []);
assert.ok(text(alice.view()).includes(t("action-proposed")));
assert.equal(alice.app.model.log.state.settings.two_admin, false);

const bob = await openConsole(config.bob);
await click(bob.view(), "Pending actions");
assert.deepEqual(changesShown(bob.view()), ["Second admin: no → yes"]);
await click(bob.view(), "Co-sign");
assert.deepEqual(alerts(bob.view()), []);
assert.equal(bob.app.model.log.state.settings.two_admin, true);
step("co-signed a proposal");
