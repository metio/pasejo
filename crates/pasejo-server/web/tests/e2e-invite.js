// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

// Drives the console of an invited person against a running server.
// crates/pasejo-server/tests/console.rs runs it twice with
// PASEJO_CONSOLE_E2E: phase "redeem" redeems a token on the start screen;
// phase "signed-up" opens the organization whose invitation the account's
// sign-up redeemed. Both end waiting for an admin's approval.

import assert from "node:assert/strict";
import { Api } from "../js/api.js";
import { Console } from "../js/app.js";
import { signerOf } from "../js/devicekeys.js";
import { unb64 } from "../js/encoding.js";
import { importPrivate } from "../js/hpke.js";
import { translator } from "../js/i18n.js";
import { findAll } from "../js/view.js";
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
if (config.phase === "redeem") {
  expectScreen("start");
  const forms = findAll(tree, (node) => node.tag === "form");
  await submit(tree, { invitation: config.invitation }, forms.length - 1);
} else {
  expectScreen("orgs");
  assert.deepEqual(app.model.me.orgs.map(({ id }) => id), [config.org]);
  await click(tree, "Open");
}
expectScreen("confirm");
assert.ok(text(tree).includes(config.fingerprint), text(tree));
await click(tree, "The fingerprints match");
expectScreen("pending");
step(config.phase === "redeem" ? "joined by invitation" : "opened the organization of the sign-up");
