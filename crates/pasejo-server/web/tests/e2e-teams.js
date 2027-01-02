// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

// Creates a team with a store grant and a member through the console against
// a running server, up to deleting it. crates/pasejo-server/tests/console.rs
// starts the server and reads the entries this script leaves in the log.

import assert from "node:assert/strict";
import { Api } from "../js/api.js";
import { Console } from "../js/app.js";
import { signerOf } from "../js/devicekeys.js";
import { unb64 } from "../js/encoding.js";
import { importPrivate } from "../js/hpke.js";
import { translator } from "../js/i18n.js";
import { deviceKeys, memoryStore } from "./helpers.js";
import { alerts, click, dialog, rowOf, submit, text } from "./tree.js";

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

const t = translator("en");
const api = new Api({ base: config.url, signingKey: signerOf(device), fetch: fetchWithCookie });
let tree = null;
const app = new Console({ t, api, kv: memoryStore(), device, show: (next) => (tree = next) });
const step = (name) => {
  assert.deepEqual(alerts(tree), []);
  process.stdout.write(`${name}\n`);
};

await app.start();
await click(tree, "Open");
await click(tree, "The fingerprints match");
assert.equal(app.model.screen, "org", `${app.model.message ?? ""} ${alerts(tree).join(" ")}`);

await click(tree, "Teams");
click(tree, "Create a team");
await submit(tree, { name: "Operations" });
const [team] = app.model.log.state.teams.keys();
step("created the team");

await click(tree, "Stores");
click(tree, "Grant access");
await submit(tree, { who: `team:${team}`, role: "writer", day: "" });
step("granted the team a store");

await click(tree, "Teams");
click(rowOf(tree, "Operations"), "Add a member");
await submit(tree, { user: config.bob });
assert.ok(text(rowOf(tree, "Operations")).includes("Bob"), text(tree));
assert.ok(text(tree).includes(`can open ${config.label}`), text(tree));
step("added the member");

await click(rowOf(tree, "Operations"), "Remove");
await click(dialog(tree), "Remove");
assert.equal(app.model.log.state.teams.get(team).members.size, 0);
step("removed the member");

await click(rowOf(tree, "Operations"), "Delete");
assert.ok(text(dialog(tree)).includes(`grants end: ${config.label}`), text(tree));
await click(dialog(tree), "Delete");
assert.equal(app.model.log.state.teams.size, 0);
step("deleted the team");
