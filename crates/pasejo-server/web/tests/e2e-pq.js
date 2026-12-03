// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

// Drives the console with an X-Wing browser device against a running
// server, in an organization that requires post-quantum wrappings.
// crates/pasejo-server/tests/console.rs prepares the organization and a
// store wrapped to the device's split key, and passes the key's halves in
// PASEJO_CONSOLE_E2E. The device is rebuilt as the console builds one: the
// X25519 half as a non-extractable key, the ML-KEM seed sealed, and the
// whole kept in a store that clones it the way IndexedDB does.

import assert from "node:assert/strict";
import { Api } from "../js/api.js";
import { Console } from "../js/app.js";
import { xwingKeys } from "../js/devicekeys.js";
import { unb64 } from "../js/encoding.js";
import { importPrivate, publicOf } from "../js/hpke.js";
import { translator } from "../js/i18n.js";
import { memoryStore, publicKey, signingKey } from "./helpers.js";
import { alerts, click } from "./tree.js";
import { isXWing } from "../js/wrapping.js";

const config = JSON.parse(process.env.PASEJO_CONSOLE_E2E);
const x25519 = await importPrivate(unb64(config.device.x25519_private));
const created = {
  id: config.device.id,
  label: "Firefox console",
  signingKey: await signingKey(config.device.signing_seed),
  signingPublic: await publicKey(config.device.signing_seed),
  ...(await xwingKeys(config.device.id, x25519, await publicOf(x25519), unb64(config.device.mlkem_seed))),
};
assert.equal(created.hpkePublic.length, 1216);
assert.equal(created.sealKey.extractable, false);
const device = structuredClone(created);

const fetchWithCookie = (url, init) =>
  new URL(url).pathname === "/v1/auth/web"
    ? fetch(url, { ...init, headers: { ...init.headers, cookie: config.cookie } })
    : fetch(url, init);

const api = new Api({ base: config.url, signingKey: device.signingKey, fetch: fetchWithCookie });
let tree = null;
const app = new Console({ t: translator("en"), api, kv: memoryStore(), device, show: (next) => (tree = next) });
const expectScreen = (screen) => assert.equal(app.model.screen, screen, `${app.model.message ?? ""} ${alerts(tree).join(" ")}`);

await app.start();
expectScreen("orgs");
await click(tree, "Open");
expectScreen("confirm");
await click(tree, "The fingerprints match");
expectScreen("org");
assert.equal(app.model.labels.get(config.store), config.label, alerts(tree).join(" "));
assert.deepEqual([...app.model.indexes.get(config.store).secrets.keys()], ["db/password"]);
const keys = await api.get(`/v1/orgs/${config.org}/stores/${config.store}/keys`);
assert.ok(keys.wrappings.length > 0 && keys.wrappings.every((wrapping) => isXWing(unb64(wrapping.ciphertext))), JSON.stringify(keys.wrappings.length));
process.stdout.write("read the store's names\n");
