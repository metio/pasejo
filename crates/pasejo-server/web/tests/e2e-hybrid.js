// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

// Drives the console's hybrid (Ed25519 + ML-DSA-65) signing against a
// running server. crates/pasejo-server/tests/console.rs runs it with
// PASEJO_CONSOLE_E2E:
//
// - phase "found": a device created as the console creates one founds an
//   organization, which is hybrid from its genesis;
// - phase "upgrade": a classic browser admin signs in, then gains its
//   ML-DSA half as the console's next load gives it one, binds it to the
//   stored session, records it with device.signing, requires hybrid
//   signatures with org.hybrid and changes a member's role afterwards.

import assert from "node:assert/strict";
import { Api } from "../js/api.js";
import { Console } from "../js/app.js";
import { createDevice, hybridDevice, loadOrCreateDevice, signerOf } from "../js/devicekeys.js";
import { unb64 } from "../js/encoding.js";
import { importPrivate } from "../js/hpke.js";
import { translator } from "../js/i18n.js";
import { appendFresh } from "../js/session.js";
import { memoryStore, publicKey, signingKey } from "./helpers.js";
import { alerts, click, submit } from "./tree.js";

const config = JSON.parse(process.env.PASEJO_CONSOLE_E2E);
const step = (name) => process.stdout.write(`${name}\n`);

const fetchWithCookie = (url, init) =>
  new URL(url).pathname === "/v1/auth/web"
    ? fetch(url, { ...init, headers: { ...init.headers, cookie: config.cookie } })
    : fetch(url, init);

/** A console over `kv` for `device`, with the device's signer on its API. */
function consoleFor(device, kv) {
  const api = new Api({ base: config.url, signingKey: signerOf(device), fetch: fetchWithCookie });
  const state = { tree: null };
  const app = new Console({ t: translator("en"), api, kv, device, show: (next) => (state.tree = next) });
  const expectScreen = (screen) =>
    assert.equal(app.model.screen, screen, `${app.model.message ?? ""} ${alerts(state.tree).join(" ")}`);
  return { api, app, state, expectScreen };
}

if (config.phase === "found") {
  const device = structuredClone(await createDevice("Firefox console"));
  assert.ok(hybridDevice(device));
  assert.equal(device.mlDsaSealKey.extractable, false);
  const { app, state, expectScreen } = consoleFor(device, memoryStore());
  await app.start();
  expectScreen("start");
  await submit(state.tree, { name: config.name });
  expectScreen("org");
  assert.equal(app.model.log.state.hybridSince, 0);
  assert.equal(app.model.log.state.devices.get(device.id).record.mlDsaKey.length, 1952);
  step(`founded ${app.model.org.id} by ${device.id}`);
} else {
  const kv = memoryStore();
  const classic = {
    id: config.device.id,
    label: "Firefox console",
    signingKey: await signingKey(config.device.signing_seed),
    signingPublic: await publicKey(config.device.signing_seed),
    hpkeKey: await importPrivate(unb64(config.device.hpke_private)),
    hpkePublic: unb64(config.device.hpke_public),
  };
  await kv.put("device", classic);

  // The console as it ran before the device had an ML-DSA half: a classic
  // session ends up in the store.
  const before = consoleFor(classic, kv);
  await before.app.start();
  before.expectScreen("orgs");
  await click(before.state.tree, "Open");
  before.expectScreen("confirm");
  await click(before.state.tree, "The fingerprints match");
  before.expectScreen("org");
  assert.equal((await kv.get("session")).hybrid, false);

  // The next load gives the device its ML-DSA half; the stored session
  // takes it on and the organization records it.
  const device = await loadOrCreateDevice(kv, "unused");
  assert.ok(hybridDevice(device));
  assert.equal(device.id, classic.id);
  const after = consoleFor(device, kv);
  await after.app.start();
  assert.equal((await kv.get("session")).hybrid, true);
  after.expectScreen("orgs");
  await click(after.state.tree, "Open");
  after.expectScreen("org");
  const record = after.app.model.log.state.devices.get(device.id).record;
  assert.equal(record.mlDsaKey.length, 1952);
  step("recorded the device's ML-DSA key");

  // The cutover, then an admin action only a hybrid signature can make.
  const { log } = await appendFresh(after.api, after.app.model.log, device, "org.hybrid", {});
  assert.notEqual(log.state.hybridSince, null);
  const { log: changed } = await appendFresh(after.api, log, device, "member.role", {
    user: config.promote,
    role: "admin",
  });
  assert.equal(changed.state.members.get(config.promote), "admin");
  step("acted after the cutover");
}
