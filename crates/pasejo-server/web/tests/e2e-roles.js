// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

// Changes a member's role and store grant through the console against a
// running server, up to removing the member. crates/pasejo-server/tests/console.rs
// starts the server and reads the entries this script leaves in the log.

import assert from "node:assert/strict";
import { Api } from "../js/api.js";
import { Console } from "../js/app.js";
import { signerOf } from "../js/devicekeys.js";
import { unb64 } from "../js/encoding.js";
import { importPrivate } from "../js/hpke.js";
import { translator } from "../js/i18n.js";
import { findAll } from "../js/view.js";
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
const bobsGrant = () => findAll(tree, (node) => node.tag === "li" && text(node).startsWith("Bob"))[0];

await app.start();
await click(tree, "Open");
await click(tree, "The fingerprints match");
assert.equal(app.model.screen, "org", `${app.model.message ?? ""} ${alerts(tree).join(" ")}`);

click(rowOf(tree, "Bob"), "Change role");
await submit(tree, { role: "auditor" });
assert.equal(app.model.log.state.members.get(config.bob), "auditor");
assert.ok(text(tree).includes(`can open ${config.label}`), text(tree));
step("made the member an auditor");

await click(tree, "Stores");
click(tree, "Grant access");
await submit(tree, { who: `user:${config.bob}`, role: "reader", day: config.day });
assert.ok(text(bobsGrant()).includes("Reader (until Dec 31, 2099)"), text(tree));
step("granted a role with a last day");

click(bobsGrant(), "Change");
await submit(tree, { role: "writer", day: config.day });
assert.ok(text(bobsGrant()).includes("Writer (until Dec 31, 2099)"), text(tree));
step("changed the role of the grant");

await click(bobsGrant(), "Remove");
await click(dialog(tree), "Remove");
assert.equal(bobsGrant(), undefined);
step("took the grant away");

await click(tree, "Members");
await click(rowOf(tree, "Bob"), "Remove");
await click(dialog(tree), "Remove");
assert.equal(app.model.log.state.members.has(config.bob), false);
step("removed the member");
