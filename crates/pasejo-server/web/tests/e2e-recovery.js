// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

// Sets the recovery recipient and downloads the organization's archive
// through the console, against a running server.
// crates/pasejo-server/tests/console.rs prepares the organization, passes
// the browser and the archive's path in PASEJO_CONSOLE_E2E and imports the
// file on another server with the key this script prints.

import assert from "node:assert/strict";
import { writeFileSync } from "node:fs";
import { Api } from "../js/api.js";
import { Console } from "../js/app.js";
import { signerOf } from "../js/devicekeys.js";
import { concat, unb64 } from "../js/encoding.js";
import { importPrivate } from "../js/hpke.js";
import { translator } from "../js/i18n.js";
import { deviceKeys, memoryStore } from "./helpers.js";
import { alerts, click, fill, text } from "./tree.js";

const config = JSON.parse(process.env.PASEJO_CONSOLE_E2E);
const t = translator("en");
const step = (name) => process.stdout.write(`${name}\n`);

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
let copied = null;
const app = new Console({
  t,
  api,
  kv: memoryStore(),
  device,
  // The unlock timer would keep the process alive.
  schedule: () => null,
  cancel: () => {},
  show: (next) => (tree = next),
  copy: async (value) => (copied = value),
  save: (name, chunks) => {
    assert.equal(name, `pasejo-${config.org}.json`);
    writeFileSync(config.archive, concat(...chunks));
  },
});
await app.start();
await click(tree, "Open");
await click(tree, "The fingerprints match");
assert.equal(app.model.screen, "org", `${app.model.message ?? ""} ${alerts(tree).join(" ")}`);

await click(tree, "Recovery");
await fill(tree, { recipient: `${config.recipient.slice(0, -1)}${config.recipient.endsWith("q") ? "p" : "q"}` });
assert.deepEqual(alerts(tree), [t("recovery-invalid")]);
await fill(tree, { recipient: `${config.recipient}\n` });
assert.ok(text(tree).includes(config.recipient));
await click(tree, "Confirm");
assert.deepEqual(alerts(tree), []);
assert.equal(app.model.log.state.recovery, config.recipient);
step("set the recovery recipient");

await click(tree, "Download archive");
assert.deepEqual(alerts(tree), []);
await click(tree, "Copy import key");
assert.ok(text(tree).includes(copied));
step(`import-key ${copied}`);
