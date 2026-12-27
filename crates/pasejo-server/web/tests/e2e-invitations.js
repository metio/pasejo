// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

// Drives the console through an organization's invitations against a running
// server. crates/pasejo-server/tests/console.rs runs it twice with
// PASEJO_CONSOLE_E2E: phase "create" creates two invitations, revokes the
// first and prints the token of the second, which the test redeems; phase
// "used" finds that one listed as used.

import assert from "node:assert/strict";
import { Api } from "../js/api.js";
import { Console } from "../js/app.js";
import { signerOf } from "../js/devicekeys.js";
import { unb64 } from "../js/encoding.js";
import { importPrivate } from "../js/hpke.js";
import { translator } from "../js/i18n.js";
import { deviceKeys, memoryStore } from "./helpers.js";
import { alerts, buttons, click, clickInRow, rows, text } from "./tree.js";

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
const rowOf = (id) => rows(tree).find((row) => text(row).includes(id));

await app.start();
await click(tree, "Open");
await click(tree, "The fingerprints match");
expectScreen("org");
await click(tree, "Integrations");
assert.equal(app.model.integrations.invitationsError, null, String(app.model.integrations.invitationsError?.message));

if (config.phase === "create") {
  await click(tree, "Create invitation");
  assert.deepEqual(alerts(tree), []);
  const [first] = app.model.integrations.invitations;
  await click(tree, "Create invitation");
  const { value: token, message } = app.model.integrations.secret;
  assert.ok(message.includes(`pasejo org join ${config.url} ${config.org} --fingerprint "${config.fingerprint}" --invitation ${token}`), message);
  assert.equal(app.model.integrations.invitations.length, 2);
  for (const { id } of app.model.integrations.invitations) {
    assert.match(text(rowOf(id)), /Open/);
    assert.match(text(rowOf(id)), /Alice/);
  }
  await clickInRow(tree, first.id, "Revoke");
  assert.deepEqual(alerts(tree), []);
  assert.match(text(rowOf(first.id)), /Revoked/);
  assert.equal(buttons(rowOf(first.id)).length, 0);
  step(`token ${token}`);
} else {
  const states = app.model.integrations.invitations.map(({ id }) => text(rowOf(id)));
  assert.equal(states.filter((state) => state.includes("Used by Bob")).length, 1, states.join("\n"));
  assert.equal(states.filter((state) => state.includes("Revoked")).length, 1, states.join("\n"));
  step("listed the redeemed invitation as used");
}
