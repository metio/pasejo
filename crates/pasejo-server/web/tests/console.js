// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

// A console over the fake server, and what its tests read from both.

import assert from "node:assert/strict";
import { Api } from "../js/api.js";
import { Console } from "../js/app.js";
import { signerOf } from "../js/devicekeys.js";
import { translator } from "../js/i18n.js";
import { change, consoleFacts } from "../js/session.js";
import { findAll } from "../js/view.js";
import { memoryStore } from "./helpers.js";
import { NOW, ORG, browserDevice, fakeServer, keyedDevice } from "./server.js";
import { alerts, click, text } from "./tree.js";

export const t = translator("en");

export const ORIGIN = "https://pasejo.example";

export const FACTS = consoleFacts("2026.12.20");

export async function setup(options = {}, { kv = memoryStore(), device, schedule, server: running, now = () => NOW, fragment, clearFragment } = {}) {
  const server = running ?? (await fakeServer(options));
  const own = device ?? (await browserDevice());
  const api = new Api({ signingKey: signerOf(own), fetch: server.fetch, now: () => NOW });
  let tree = null;
  const shown = [];
  const app = new Console({
    t,
    api,
    kv,
    device: own,
    now,
    origin: ORIGIN,
    fragment,
    clearFragment,
    ...(schedule ? { schedule, cancel: () => {} } : {}),
    show: (next) => {
      tree = next;
      shown.push(next);
    },
  });
  return { server, api, kv, device: own, app, view: () => tree, shown };
}

/** Starts the console and opens the organization, confirming its fingerprint. */
export async function opened(options, extra) {
  const context = await setup(options, extra);
  await context.app.start();
  await click(context.view(), "Open");
  await click(context.view(), "The fingerprints match");
  assert.equal(context.app.model.screen, "org", alerts(context.view()).join());
  return context;
}

/**
 * Opens the organization with `operations` recorded beforehand, the ones
 * needing a second admin co-signed by the device of `WRITER`.
 */
export async function openedAfter(operations, options, extra) {
  const context = await setup(options, extra);
  const writer = await keyedDevice("02".repeat(16), 2);
  for (const operation of operations) {
    await context.server.record(operation, operation.operation === "change_settings" ? writer : null);
  }
  await context.app.start();
  await click(context.view(), "Open");
  await click(context.view(), "The fingerprints match");
  assert.equal(context.app.model.screen, "org", alerts(context.view()).join());
  return { ...context, writer };
}

/** The entries this browser tried to append, with those answered by a conflict. */
export const appends = (server) => server.requests.filter((request) => request.method === "POST" && request.path === `/v1/orgs/${ORG}/log`);

/** Makes `operation` as this browser's device behind the open console's back. */
export const elsewhere = ({ server, api, device }, operation) => change(api, server.state.log.clone(), device, FACTS, operation);

/** The items of the lists of changes shown. */
export const changesShown = (tree) => findAll(tree, (node) => node.attributes.class === "changes").flatMap((list) => findAll(list, (node) => node.tag === "li").map(text));
