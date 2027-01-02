// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

import assert from "node:assert/strict";
import { describe, test } from "node:test";
import { Api } from "../js/api.js";
import { change, consoleFacts, cosignProposal, proposals } from "../js/session.js";
import { Console } from "../js/app.js";
import { approvalCode, orgFingerprint, parseRecord, recordFingerprint } from "../js/device.js";
import { deviceApprovalCode, deviceFingerprint, signerOf } from "../js/devicekeys.js";
import { Context, envelopeJson, parsePublicKey, publicKeyJson, sign } from "../js/envelope.js";
import { b64, concat, fromUtf8, unb64, utf8 } from "../js/encoding.js";
import { translator } from "../js/i18n.js";
import { Refused } from "../js/log.js";
import { changeErrorText } from "../js/views.js";
import { findAll } from "../js/view.js";
import { RECIPIENTS, deviceKeys, errorResponse, memoryStore, publicKey, vectorKey, vectors } from "./helpers.js";
import { ADMIN, NOW, NO_PLAN, ORG, OTHER_LEAVES, OWN_SESSION, READER, STORE, WRITER, accountSession, archiveOf, browserDevice, fakeServer, keyedDevice, leafOf, postedEntry, strangerDevice } from "./server.js";
import { alerts, buttons, click, clickInRow, dialog, fill, rowOf, rows, saveDisabled, submit, text } from "./tree.js";

const t = translator("en");

const ORIGIN = "https://pasejo.example";

async function setup(options = {}, { kv = memoryStore(), device, schedule, server: running, now = () => NOW, fragment, clearFragment } = {}) {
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
async function opened(options, extra) {
  const context = await setup(options, extra);
  await context.app.start();
  await click(context.view(), "Open");
  await click(context.view(), "The fingerprints match");
  assert.equal(context.app.model.screen, "org", alerts(context.view()).join());
  return context;
}

const LABEL = vectors.store.index_plain.label;

const connectSection = (tree) => findAll(tree, (node) => node.attributes.class === "connect")[0];
const connectToggle = (tree) => buttons(connectSection(tree))[0];
/** The address, identifier and fingerprint the open section shows. */
const connectValues = (tree) => findAll(connectSection(tree), (node) => node.tag === "dd").map((node) => text(node.children[0]));
const connectCommands = (tree) => findAll(connectSection(tree), (node) => node.tag === "pre").map(text);

const FACTS = consoleFacts("2026.12.20");

/** The forms that found an organization or ask to, without the one for an invitation. */
const foundingForms = (tree) =>
  findAll(
    tree,
    (node) => node.tag === "form" && findAll(node, (field) => field.attributes?.name === "invitation").length === 0,
  );

describe("signing in", () => {
  test("exchanges the console cookie for a session bound to the device key", async () => {
    const { app, server, kv, device, view } = await setup();
    await app.start();
    assert.equal(app.model.screen, "orgs");
    assert.match(text(view()), /Signed in as Ada/);
    assert.deepEqual(b64(server.state.sessionKey), b64(device.signingPublic));
    assert.equal((await kv.get("session")).token, server.state.token);
    assert.deepEqual(server.paths().slice(0, 3), ["GET /v1/server", "POST /v1/auth/web", "GET /v1/me"]);
  });

  test("shows the sign-in link when no console sign-in is waiting", async () => {
    const { app, view } = await setup({ cookie: false });
    await app.start();
    assert.equal(app.model.screen, "sign-in");
    const links = findAll(view(), (node) => node.tag === "a").map((node) => node.attributes.href);
    assert.ok(links.includes("/auth/web/start"));
    assert.ok(links.includes("break-glass.html"));
  });

  test("reuses a stored session that is not about to expire", async () => {
    const kv = memoryStore();
    const first = await setup({}, { kv });
    await first.app.start();
    const second = await setup({ cookie: false }, { kv });
    second.server.state.token = first.server.state.token;
    second.server.state.sessionKey = first.server.state.sessionKey;
    await second.app.start();
    assert.equal(second.app.model.screen, "orgs");
    assert.ok(!second.server.paths().includes("POST /v1/auth/web"));
  });

  test("signs in again instead of reusing a session about to expire", async () => {
    const kv = memoryStore();
    await kv.put("session", { token: "old", expires: NOW + 30_000, user: ADMIN });
    const { app, server } = await setup({}, { kv });
    await app.start();
    assert.ok(server.paths().includes("POST /v1/auth/web"));
    assert.notEqual((await kv.get("session")).token, "old");
  });

  test("a session the server no longer knows leads back to the sign-in screen", async () => {
    const kv = memoryStore();
    await kv.put("session", { token: "revoked", expires: NOW + 3_600_000, user: ADMIN });
    const { app } = await setup({ cookie: false }, { kv });
    await app.start();
    assert.equal(app.model.screen, "sign-in");
    assert.equal(await kv.get("session"), undefined);
  });

  test("pins the server's checkpoint key and refuses a different one", async () => {
    const kv = memoryStore();
    const first = await setup({}, { kv });
    await first.app.start();
    assert.equal(b64(await kv.get("server-key")), vectors.audit.server_key.key);
    const second = await setup({ serverKey: publicKeyJson(await publicKey(vectorKey(9))) }, { kv });
    await second.app.start();
    assert.equal(second.app.model.screen, "failure");
    assert.match(second.app.model.message, /Verification failed.*checkpoint key/);
  });

  test("signing out ends the session on the server and forgets it", async () => {
    const { app, server, kv, view } = await setup();
    await app.start();
    await click(view(), "Sign out");
    assert.equal(app.model.screen, "sign-in");
    assert.equal(server.state.token, null);
    assert.equal(await kv.get("session"), undefined);
  });
});

describe("emergency sign-in", () => {
  const BUTTON = "Sign in with this browser's device key";
  const POST = "POST /v1/auth/emergency";
  const UNTIL = NOW + 600_000;
  const offered = (view) => buttons(view()).some((node) => text(node) === BUTTON);

  test("is not offered without an open window", async () => {
    for (const emergencyUntil of [null, NOW - 1]) {
      const { app, view } = await setup({ cookie: false, emergencyUntil });
      await app.start();
      assert.equal(app.model.screen, "sign-in");
      assert.ok(!offered(view));
    }
  });

  test("shows the window's end and signs the device in", async () => {
    const { app, server, kv, device, view } = await setup({ cookie: false, emergencyUntil: UNTIL });
    await app.start();
    assert.ok(text(view()).includes(t.date(UNTIL)));
    await click(view(), BUTTON);
    assert.equal(server.state.emergencyClaims.length, 1);
    const [claim] = server.state.emergencyClaims;
    assert.equal(claim.purpose, "emergency");
    assert.equal(claim.value, "");
    assert.deepEqual(claim.signing_key, publicKeyJson(device.signingPublic));
    assert.equal(app.model.screen, "orgs");
    assert.ok(text(view()).includes(`Emergency session, ends ${t.date(UNTIL)}`));
    const stored = await kv.get("session");
    assert.equal(stored.emergency, true);
    assert.ok(stored.expires <= UNTIL);
    for (const screen of ["Account audit log", "Sessions"]) {
      await click(view(), screen);
      assert.match(text(view()), /Emergency session/);
      await app.organizations();
    }
    await click(view(), "Open");
    await click(view(), "The fingerprints match");
    assert.equal(app.model.screen, "org");
    assert.match(text(view()), /Emergency session/);
  });

  test("an ordinary session is not marked", async () => {
    const { app, view } = await setup({ emergencyUntil: UNTIL });
    await app.start();
    assert.equal(app.model.screen, "orgs");
    assert.doesNotMatch(text(view()), /Emergency session/);
  });

  test("reads the server again before signing", async () => {
    const { app, server, view } = await setup({ cookie: false, emergencyUntil: UNTIL });
    await app.start();
    server.state.emergencyUntil = null;
    await click(view(), BUTTON);
    assert.ok(!server.paths().includes(POST));
    assert.match(alerts(view()).join(), /The emergency window is closed/);
    assert.ok(!offered(view));
  });

  test("a refusal by the server reads as a closed window", async () => {
    const { app, server, view } = await setup({ cookie: false, emergencyUntil: UNTIL, forbid: new Set([POST]) });
    await app.start();
    await click(view(), BUTTON);
    assert.ok(server.paths().includes(POST));
    assert.match(alerts(view()).join(), /The emergency window is closed/);
    assert.ok(!offered(view));
  });

  test("a refusal by a network policy names the policy and keeps the offer", async () => {
    const { app, api, view } = await setup({ cookie: false, emergencyUntil: UNTIL });
    await app.start();
    const { fetch } = api;
    api.fetch = (url, init) =>
      String(url).endsWith("/v1/auth/emergency")
        ? Promise.resolve(new Response(JSON.stringify({ code: "policy", message: "x", policy: "allowed_networks" }), { status: 403 }))
        : fetch(url, init);
    await click(view(), BUTTON);
    assert.match(alerts(view()).join(), /allowed_networks/);
    assert.ok(offered(view));
  });

  test("a browser without an active device learns why it is not admitted", async () => {
    const { device } = await strangerDevice();
    const { app, kv, view } = await setup({ cookie: false, emergencyUntil: UNTIL }, { device });
    await app.start();
    await click(view(), BUTTON);
    assert.equal(app.model.screen, "sign-in");
    assert.deepEqual(alerts(view()), [t("sign-in-emergency-not-admitted")]);
    assert.equal(await kv.get("session"), undefined);
  });

  test("a claim refused for its time does not read as a missing device", async () => {
    const { app, server, view } = await setup({ cookie: false, emergencyUntil: UNTIL });
    await app.start();
    server.route(POST, () => errorResponse(401, "invalid_proof", "the claim's time is off"), { anonymous: true });
    await click(view(), BUTTON);
    assert.equal(app.model.screen, "sign-in");
    assert.deepEqual(alerts(view()), [t("error", { message: "the claim's time is off" })]);
    assert.ok(offered(view));
  });

  test("an answer that a later read overtook does not bring the offer back", async () => {
    const { app, server, view } = await setup({ cookie: false, emergencyUntil: UNTIL });
    await app.start();
    const answer = await (await server.fetch("/v1/server")).json();
    const slow = Promise.withResolvers();
    let reads = 0;
    server.route("GET /v1/server", () => (++reads === 1 ? slow.promise : { ...answer, emergency_until: null }), { anonymous: true });
    const showing = app.showSignIn();
    await click(view(), BUTTON);
    assert.ok(!offered(view));
    slow.resolve(answer);
    await showing;
    assert.equal(reads, 2);
    assert.ok(!offered(view));
    assert.match(alerts(view()).join(), /The emergency window is closed/);
  });

  test("an unanswered read before signing keeps the offer", async () => {
    const { app, server, view } = await setup({ cookie: false, emergencyUntil: UNTIL });
    await app.start();
    server.route("GET /v1/server", () => errorResponse(500, "internal", "broken"), { anonymous: true });
    await click(view(), BUTTON);
    assert.equal(alerts(view()).length, 1);
    assert.ok(!server.paths().includes(POST));
    assert.ok(offered(view));
  });

  test("an action whose reload loses the session reports nothing on the sign-in screen", async () => {
    const user = "a4".repeat(16);
    const { app, server, view } = await opened({ actions: [{ action: "join-member", user, name: "Edsger", email: "edsger@example.com" }] });
    await app.selectTab("actions");
    server.on(`GET /v1/orgs/${ORG}/actions`, () => errorResponse(401, "unauthorized", "no session"));
    await app.runAction(0);
    assert.ok(server.state.log.state.members.has(user));
    assert.equal(app.model.screen, "sign-in");
    assert.equal(app.model.notice, null);
    assert.doesNotMatch(text(view()), /Done\./);
  });

  test("a changed checkpoint key stops the sign-in before anything is signed", async () => {
    const { app, server, view } = await setup({ cookie: false, emergencyUntil: UNTIL });
    await app.start();
    server.state.serverKey = publicKeyJson(await publicKey(vectorKey(9)));
    await click(view(), BUTTON);
    assert.match(alerts(view()).join(), /Verification failed.*checkpoint key/);
    assert.ok(!server.paths().includes(POST));
  });

  test("a session that ended with the window leads back to a sign-in screen without the offer", async () => {
    const { app, server, kv, view } = await setup({ cookie: false, emergencyUntil: UNTIL });
    await app.start();
    await click(view(), BUTTON);
    server.state.emergencyUntil = null;
    server.state.token = null;
    await click(view(), "Open");
    assert.equal(app.model.screen, "sign-in");
    assert.equal(await kv.get("session"), undefined);
    assert.ok(!offered(view));
  });
});

describe("the account's sessions", () => {
  const logReads = (server) => server.paths().filter((path) => path === `GET /v1/orgs/${ORG}/log`).length;
  /** Two other sessions: one of a device in the organization's log, one of an unknown key. */
  async function others() {
    const log = await fakeServer();
    const laptop = [...log.state.log.state.devices.values()].find(({ record }) => record.kind === "age").record;
    return {
      laptop,
      sessions: [accountSession("laptop", laptop.signingKey, { last_used: NOW - 5000 }), accountSession("stranger", await publicKey(vectorKey(77)), { source: "carrier-pigeon" })],
    };
  }
  const row = (view, id, app) => findAll(view(), (node) => node.tag === "tr")[1 + app.model.sessions.rows.findIndex((each) => each.id === id)];

  test("open from the organization list, the start screen and an organization", async () => {
    const list = await setup();
    await list.app.start();
    await click(list.view(), "Sessions");
    assert.equal(list.app.model.screen, "sessions");
    await click(list.view(), "← Organizations");
    assert.equal(list.app.model.screen, "orgs");

    const start = await setup({ orgs: [] });
    await start.app.start();
    await click(start.view(), "Sessions");
    assert.equal(start.app.model.sessions.state, "done");

    const inside = await opened();
    await click(inside.view(), "Sessions");
    assert.equal(inside.app.model.sessions.state, "done");
  });

  test("are named from the logs of confirmed organizations", async () => {
    const { laptop, sessions } = await others();
    const { app, view } = await opened({ sessions });
    await app.openSessions();
    assert.match(text(row(view, OWN_SESSION, app)), /^This browser – this session.*console.*Sign out here$/);
    assert.ok(text(row(view, "laptop", app)).startsWith(`${laptop.label} (store)`));
    assert.match(text(row(view, "laptop", app)), /device code/);
    const stranger = text(row(view, "stranger", app));
    assert.match(stranger, /^Unknown devicePerson, unknown sign-in/);
    assert.match(stranger, /Not used yet/);
    assert.doesNotMatch(text(view()), /are not named/);
  });

  test("an organization this browser has not confirmed names no device and is not read", async () => {
    const { sessions } = await others();
    const { app, server, view } = await setup({ sessions });
    await app.start();
    await click(view(), "Sessions");
    assert.equal(logReads(server), 0);
    assert.match(text(row(view, "laptop", app)), /^Unknown device/);
    assert.match(text(view()), /are not named.*: store/);
  });

  test("ending another session reloads the list", async () => {
    const { sessions } = await others();
    const { app, server, view } = await setup({ sessions });
    await app.start();
    await app.openSessions();
    const [button] = buttons(row(view, "laptop", app));
    await button.attributes.on.click();
    assert.ok(server.paths().includes("DELETE /v1/me/sessions/laptop"));
    assert.deepEqual(app.model.sessions.rows.map((each) => each.id), [OWN_SESSION, "stranger"]);
    assert.match(text(view()), /Sessions ended: 1/);
  });

  test("ending this session signs out", async () => {
    const { app, server, kv, view } = await setup();
    await app.start();
    await app.openSessions();
    await click(view(), "Sign out here");
    assert.equal(app.model.screen, "sign-in");
    assert.equal(server.state.token, null);
    assert.equal(await kv.get("session"), undefined);
  });

  test("all others end at once while there are any", async () => {
    const { sessions } = await others();
    const { app, view } = await setup({ sessions });
    await app.start();
    await app.openSessions();
    await click(view(), "End all other sessions");
    assert.match(text(view()), /Sessions ended: 2/);
    assert.ok(!buttons(view()).some((node) => text(node) === "End all other sessions"));
  });

  test("a server without the routes is no error", async () => {
    const { app, view } = await setup({ sessions: null });
    await app.start();
    await app.openSessions();
    assert.match(text(view()), /does not list sessions/);
    assert.deepEqual(alerts(view()), []);
  });

  test("a refusal and an unreachable server show as errors", async () => {
    const { app, api, view } = await setup({ forbid: new Set(["GET /v1/me/sessions"]) });
    await app.start();
    await app.openSessions();
    assert.equal(app.model.sessions.state, "error");
    assert.equal(alerts(view()).length, 1);
    api.fetch = () => Promise.reject(new TypeError("connection refused"));
    await app.openSessions();
    assert.equal(app.model.sessions.state, "error");
  });

  test("a session ended elsewhere leads to the sign-in screen", async () => {
    const { app, server } = await setup();
    await app.start();
    server.state.token = "another";
    await app.openSessions();
    assert.equal(app.model.screen, "sign-in");
  });

  test("a list arriving after the person left changes nothing", async () => {
    const { app, server } = await setup();
    await app.start();
    const list = Promise.withResolvers();
    server.on("GET /v1/me/sessions", () => list.promise);
    const loading = app.openSessions();
    await app.organizations();
    list.resolve({ sessions: [] });
    await loading;
    assert.equal(app.model.screen, "orgs");
    assert.equal(app.model.sessions, undefined);
  });

  const endLaptop = (view, app) => buttons(row(view, "laptop", app))[0].attributes.on.click();
  const endOthers = (view) => click(view(), "End all other sessions");
  const lists = (server) => server.paths().filter((path) => path === "GET /v1/me/sessions").length;
  for (const [name, route, end, answer] of [
    ["one session", "DELETE /v1/me/sessions/laptop", endLaptop, () => new Response(null, { status: 204 })],
    ["all others", "POST /v1/me/sessions/revoke-others", endOthers, () => ({ ended: 2 })],
    ["a session that fails to end", "DELETE /v1/me/sessions/laptop", endLaptop, () => errorResponse(500, "internal", "broken")],
  ]) {
    test(`leaving while ending ${name} changes nothing on the next screen`, async () => {
      const { sessions } = await others();
      const { app, server, view } = await setup({ sessions });
      await app.start();
      await app.openSessions();
      const ended = Promise.withResolvers();
      server.on(route, () => ended.promise);
      const ending = end(view, app);
      await app.organizations();
      const before = lists(server);
      ended.resolve(answer());
      await ending;
      assert.ok(server.paths().includes(route));
      assert.equal(app.model.screen, "orgs");
      assert.equal(app.model.sessions, undefined);
      assert.equal(app.model.notice, null);
      assert.equal(lists(server), before);
    });
  }

  test("leaving while the list is read again shows no notice on the next screen", async () => {
    const { sessions } = await others();
    const { app, server, view } = await setup({ sessions });
    await app.start();
    await app.openSessions();
    const list = Promise.withResolvers();
    const asked = Promise.withResolvers();
    server.on("GET /v1/me/sessions", () => {
      asked.resolve();
      return list.promise;
    });
    const ending = endLaptop(view, app);
    await asked.promise;
    await app.organizations();
    list.resolve({ sessions: [] });
    await ending;
    assert.equal(app.model.screen, "orgs");
    assert.equal(app.model.notice, null);
  });

  test("a session that already ended leaves the list and is named as ended", async () => {
    const { sessions } = await others();
    const { app, server, view } = await setup({ sessions });
    await app.start();
    await app.openSessions();
    const [button] = buttons(row(view, "laptop", app));
    server.state.sessions = server.state.sessions.filter(({ id }) => id !== "laptop");
    await button.attributes.on.click();
    assert.deepEqual(app.model.sessions.rows.map(({ id }) => id), [OWN_SESSION, "stranger"]);
    assert.deepEqual(app.model.notice, { text: "This session had already ended.", error: true });
  });
});

describe("founding an organization", () => {
  const postedGenesis = (server) => {
    const request = server.requests.find((candidate) => candidate.method === "POST" && candidate.path === "/v1/orgs");
    return request ? JSON.parse(fromUtf8(unb64(JSON.parse(request.body).genesis.payload))) : null;
  };

  test("an account without organization founds one with this browser as its first device", async () => {
    const { app, server, kv, device, view } = await setup({ orgs: [] });
    await app.start();
    assert.equal(app.model.screen, "start");
    assert.match(text(view()), /Create your organization/);
    await submit(view(), { name: "  Acme  " });
    assert.equal(app.model.screen, "org", alerts(view()).join());
    assert.equal(app.model.org.name, "Acme");
    const genesis = postedGenesis(server);
    assert.equal(genesis.kind, "org.genesis");
    assert.equal(genesis.body.name, "Acme");
    assert.equal(genesis.body.founder, ADMIN);
    assert.deepEqual(genesis.body.device, {
      id: device.id,
      user: ADMIN,
      kind: "hpke",
      recipient: b64(device.hpkePublic),
      signing_key: publicKeyJson(device.signingPublic),
      label: device.label,
      protection: "browser",
    });
    const { log } = app.model;
    assert.equal(log.state.members.get(ADMIN), "admin");
    assert.ok(log.state.devices.get(device.id).active);
    assert.equal(await kv.get(`genesis:${log.state.org}`), log.genesisHash);
    assert.match(text(view()), /Acme is ready\. Connect the CLI next: .* under Connect a device\./);
  });

  test("a founder sees what the next device needs on every tab, and again after reopening", async () => {
    const { app, view } = await setup({ orgs: [] });
    await app.start();
    await submit(view(), { name: "Acme" });
    const { log } = app.model;
    const values = [ORIGIN, log.state.org, orgFingerprint(unb64(log.fingerprintHash))];
    assert.deepEqual(connectValues(view()), values);
    await click(view(), "Devices");
    assert.deepEqual(connectValues(view()), values);
    await app.openOrg(app.model.org);
    assert.equal(connectToggle(view()).attributes["aria-expanded"], "false");
    assert.deepEqual(connectValues(view()), []);
    await click(view(), "Connect a device");
    assert.equal(connectToggle(view()).attributes["aria-expanded"], "true");
    assert.deepEqual(connectValues(view()), values);
  });

  test("a founded organization opens again without asking for its fingerprint", async () => {
    const { app, view } = await setup({ orgs: [] });
    await app.start();
    await submit(view(), { name: "Acme" });
    await app.organizations();
    assert.equal(app.model.screen, "orgs");
    const open = buttons(view()).filter((node) => text(node) === "Open");
    assert.equal(open.length, 1);
    await open[0].attributes.on.click();
    assert.equal(app.model.screen, "org", alerts(view()).join());
    assert.equal(app.model.org.name, "Acme");
  });

  test("an account the server does not let found an organization sees why and no form", async () => {
    const { app, view } = await setup({ orgs: [], orgCreation: "forbidden" });
    await app.start();
    assert.equal(app.model.screen, "start");
    assert.match(text(view()), /does not let your account create organizations/);
    assert.equal(foundingForms(view()).length, 0);
  });

  test("an account that may not found an organization copies its identifier for the operator", async () => {
    const copied = [];
    const context = await setup({ orgs: [], orgCreation: "forbidden" });
    context.app.copy = async (value) => {
      copied.push(value);
    };
    await context.app.start();
    assert.ok(findAll(context.view(), (node) => node.tag === "code" && text(node) === ADMIN).length === 1);
    await click(context.view(), "Copy");
    assert.deepEqual(copied, [ADMIN]);
    assert.match(text(context.view()), /Copied your account identifier/);

    context.app.copy = () => Promise.reject(new Error("denied"));
    await click(context.view(), "Copy");
    assert.match(alerts(context.view()).join(), /did not allow copying/);
    assert.ok(text(context.view()).includes(ADMIN));
  });

  test("an account on an invite-only server requests early access with a note", async () => {
    const { app, server, view } = await setup({ orgs: [], orgCreation: "forbidden", foundingRequest: "none" });
    await app.start();
    assert.match(text(view()), /organizations are created by invitation/);
    assert.doesNotMatch(text(view()), /does not let your account create organizations/);
    await submit(view(), { note: "  a team of five  " });
    assert.deepEqual(server.state.foundingNotes, ["a team of five"]);
    assert.match(text(view()), /Requested early access/);
    assert.match(text(view()), /waiting for the operator/);
    assert.equal(foundingForms(view()).length, 0);
    assert.ok(findAll(view(), (node) => node.tag === "code" && text(node) === ADMIN).length === 1);
  });

  test("a request for early access without a note sends none, and an overlong note is refused", async () => {
    const { app, server, view } = await setup({ orgs: [], orgCreation: "forbidden", foundingRequest: "declined" });
    await app.start();
    assert.match(text(view()), /was declined\. You can ask again/);
    await submit(view(), { note: "x".repeat(281) });
    assert.match(alerts(view()).join(), /at most 280 characters/);
    assert.deepEqual(server.state.foundingNotes, []);
    await submit(view(), { note: "   " });
    assert.deepEqual(server.state.foundingNotes, [null]);
  });

  test("a waiting request shows its state and offers neither form", async () => {
    const { app, view } = await setup({ orgs: [], orgCreation: "forbidden", foundingRequest: "pending" });
    await app.start();
    assert.match(text(view()), /waiting for the operator/);
    assert.equal(foundingForms(view()).length, 0);
  });

  test("a granted request leads to the form founding an organization", async () => {
    const { app, view } = await setup({ orgs: [], foundingRequest: "granted" });
    await app.start();
    assert.match(text(view()), /was granted/);
    assert.equal(foundingForms(view()).length, 1);
    assert.match(text(view()), /Create organization/);
  });

  test("an account that may not found one is offered the server's checkout for its own account", async () => {
    const context = await setup({ orgs: [], orgCreation: "forbidden", checkout: true });
    const navigated = [];
    context.app.navigate = (location) => navigated.push(location);
    await context.app.start();
    assert.match(text(context.view()), /You can buy an organization/);
    assert.doesNotMatch(text(context.view()), /does not let your account create organizations/);
    await click(context.view(), "Buy an organization");
    assert.deepEqual(navigated, [`/checkout?account=${ADMIN}`]);

    // Once the payment is recorded, looking again leads to the form.
    context.server.state.orgCreation = "allowed";
    await click(context.view(), "Check again");
    assert.equal(foundingForms(context.view()).length, 1);
    assert.doesNotMatch(text(context.view()), /Buy an organization/);
  });

  test("no checkout is offered on a server that sells nothing or admits by invitation only", async () => {
    const plain = await setup({ orgs: [], orgCreation: "forbidden" });
    await plain.app.start();
    assert.doesNotMatch(text(plain.view()), /Buy an organization/);
    const invited = await setup({ orgs: [], orgCreation: "forbidden", foundingRequest: "none", checkout: true });
    await invited.app.start();
    assert.doesNotMatch(text(invited.view()), /Buy an organization/);
    assert.match(text(invited.view()), /organizations are created by invitation/);
  });

  test("a refusal of the server is explained on the start screen", async () => {
    const { app, server, view } = await setup({ orgs: [], forbid: new Set(["POST /v1/orgs"]) });
    await app.start();
    await submit(view(), { name: "Acme" });
    assert.equal(app.model.screen, "start");
    assert.match(alerts(view()).join(), /does not let your account create organizations/);
    assert.deepEqual(server.state.founded.size, 0);
  });

  test("a blank or overlong name is refused before anything is signed", async () => {
    const { app, server, view } = await setup({ orgs: [] });
    await app.start();
    await submit(view(), { name: "   " });
    assert.match(alerts(view()).join(), /at most 200 bytes/);
    await submit(view(), { name: "é".repeat(101) });
    assert.match(alerts(view()).join(), /at most 200 bytes/);
    assert.equal(postedGenesis(server), null);
    await submit(view(), { name: "é".repeat(100) });
    assert.equal(app.model.screen, "org", alerts(view()).join());
  });
});

describe("joining by invitation", () => {
  const TOKEN = "pasejo-invite-Ab_9-z";
  const NEWCOMER = "b7".repeat(16);
  const redemptions = (server) =>
    server.requests.filter((request) => request.path === "/v1/invitations/redeem").map((request) => JSON.parse(request.body));

  /** A console signed in as an account that belongs to no organization. */
  async function newcomer(options = {}, extra = {}) {
    const { device } = await strangerDevice(40, NEWCOMER);
    const context = await setup({ user: NEWCOMER, orgs: [], redeemable: { [TOKEN]: { id: ORG, name: "Acme" } }, ...options }, { device, ...extra });
    await context.app.start();
    return context;
  }
  const join = (view, invitation) => submit(view(), { invitation }, findAll(view(), (node) => node.tag === "form").length - 1);
  const shownToken = (view) => findAll(view(), (node) => node.attributes.name === "invitation")[0].attributes.value;

  test("a token enrolls this browser, and only the confirmed fingerprint is pinned", async () => {
    const { app, server, kv, device, view } = await newcomer();
    assert.equal(app.model.screen, "start");
    await join(view, ` ${TOKEN} `);
    assert.deepEqual(redemptions(server), [{ token: TOKEN }]);
    assert.equal(app.model.screen, "confirm", app.model.message);
    assert.match(text(view()), /Acme/);
    assert.deepEqual(server.state.enrolled.map(({ id }) => id), [device.id]);
    assert.equal(await kv.get(`genesis:${ORG}`), undefined);
    await click(view(), "The fingerprints match");
    assert.equal(await kv.get(`genesis:${ORG}`), server.state.log.genesisHash);
    assert.equal(app.model.screen, "pending");
    assert.ok(text(view()).includes(t("pending-newcomer")));
  });

  test("a pasted link joins as its token does, also next to other organizations", async () => {
    const { app, server, view } = await newcomer({ orgs: [{ id: "c".repeat(32), name: "Other" }] });
    assert.equal(app.model.screen, "orgs");
    await join(view, `${ORIGIN}/auth/signup?invitation=${TOKEN}`);
    assert.deepEqual(redemptions(server), [{ token: TOKEN }]);
    assert.equal(app.model.screen, "confirm", app.model.message);
  });

  test("an organization the server does not list opens by its identifier", async () => {
    const { app, server, view } = await newcomer();
    server.on("POST /v1/invitations/redeem", () => ({ org: ORG }));
    await join(view, TOKEN);
    assert.equal(app.model.screen, "confirm", app.model.message);
    assert.deepEqual(app.model.org, { id: ORG, name: ORG });
  });

  test("a second submission waits for the first", async () => {
    const { app, server, view } = await newcomer();
    await Promise.all([join(view, TOKEN), join(view, TOKEN)]);
    assert.equal(redemptions(server).length, 1);
    assert.equal(app.model.screen, "confirm", app.model.message);
  });

  test("text without a token is refused without a request and stays in the form", async () => {
    const { server, view } = await newcomer();
    await join(view, "hello");
    assert.deepEqual(alerts(view()), [t("invite-token-invalid")]);
    assert.equal(shownToken(view), "hello");
    assert.deepEqual(redemptions(server), []);
  });

  test("a spent token is forgotten", async () => {
    const kv = memoryStore();
    const { app, view } = await newcomer({ redeemable: {} }, { kv, fragment: `#invitation=${TOKEN}` });
    await join(view, TOKEN);
    assert.equal(app.model.screen, "start");
    assert.deepEqual(alerts(view()), [t("invite-not-working")]);
    assert.equal(await kv.get("invitation"), undefined);
    assert.equal(shownToken(view), "");
  });

  test("a member is sent to the list without an error", async () => {
    const kv = memoryStore();
    const { app, server, view } = await newcomer({ redeemable: { [TOKEN]: { status: 400, code: "bad_request" } } }, { kv, fragment: `#invitation=${TOKEN}` });
    server.state.orgs = [{ id: ORG, name: "Acme" }];
    await join(view, TOKEN);
    assert.equal(app.model.screen, "orgs");
    assert.deepEqual(alerts(view()), []);
    assert.ok(text(view()).includes(t("invite-member-already")));
    assert.equal(await kv.get("invitation"), undefined);
  });

  test("refusals that may pass keep the token", async () => {
    for (const [refusal, message] of [
      [{ status: 503, code: "unavailable" }, "invite-unavailable"],
      [{ status: 402, code: "plan_limit" }, "plan-limit"],
    ]) {
      const kv = memoryStore();
      const { view } = await newcomer({ redeemable: { [TOKEN]: refusal } }, { kv, fragment: `#invitation=${TOKEN}` });
      await join(view, TOKEN);
      assert.deepEqual(alerts(view()), [t(message)]);
      assert.equal(await kv.get("invitation"), TOKEN);
      assert.equal(shownToken(view), TOKEN);
    }
  });

  test("a link's token survives the sign-in, waits in the form and leaves with the account", async () => {
    const kv = memoryStore();
    let cleared = 0;
    const link = { fragment: `#invitation=${TOKEN}`, clearFragment: () => (cleared += 1) };
    const before = await newcomer({ cookie: false }, { kv, ...link });
    assert.equal(before.app.model.screen, "sign-in");
    assert.equal(cleared, 1);
    const { app, server, view } = await newcomer({}, { kv });
    assert.equal(app.model.screen, "start");
    assert.equal(shownToken(view), TOKEN);
    assert.deepEqual(redemptions(server), []);
    await click(view(), "Sign out");
    assert.equal(await kv.get("invitation"), undefined);
  });

  test("a fragment without a token stays where it is", async () => {
    let cleared = 0;
    const { kv } = await newcomer({}, { fragment: "#other", clearFragment: () => (cleared += 1) });
    assert.equal(cleared, 0);
    assert.equal(await kv.get("invitation"), undefined);
  });
});

describe("opening an organization", () => {
  test("asks to compare the organization's fingerprint before trusting it", async () => {
    const { app, server, kv, view } = await setup();
    await app.start();
    await click(view(), "Open");
    assert.equal(app.model.screen, "confirm");
    const expected = orgFingerprint(unb64(server.state.log.genesisHash));
    assert.ok(text(view()).includes(expected));
    assert.equal(await kv.get(`genesis:${ORG}`), undefined);
    await click(view(), "The fingerprints match");
    assert.equal(await kv.get(`genesis:${ORG}`), server.state.log.genesisHash);
  });

  test("cancelling the comparison pins nothing", async () => {
    const { app, kv, view } = await setup();
    await app.start();
    await click(view(), "Open");
    await click(view(), "Cancel");
    assert.equal(app.model.screen, "orgs");
    assert.equal(await kv.get(`genesis:${ORG}`), undefined);
  });

  test("an active device does not enroll again", async () => {
    const { app, server, view, device } = await setup();
    await app.start();
    await click(view(), "Open");
    assert.ok(server.paths().includes(`GET /v1/orgs/${ORG}/enrollments/${device.id}`));
    assert.ok(!server.paths().includes(`POST /v1/orgs/${ORG}/enrollments`));
  });

  test("a new device enrolls before reading the log, and only once", async () => {
    const { device } = await strangerDevice();
    const { app, server, view } = await setup({}, { device });
    await app.start();
    await click(view(), "Open");
    const paths = server.paths();
    assert.ok(paths.indexOf(`POST /v1/orgs/${ORG}/enrollments`) < paths.indexOf(`GET /v1/orgs/${ORG}/log`));
    assert.equal(server.state.enrolled[0].kind, "hpke");
    assert.equal(server.state.enrolled[0].id, device.id);
    await click(view(), "The fingerprints match");
    await click(view(), "Check again");
    assert.equal(server.paths().filter((path) => path === `POST /v1/orgs/${ORG}/enrollments`).length, 1);
  });

  test("refuses a log whose genesis differs from the pinned one", async () => {
    const kv = memoryStore();
    await kv.put(`genesis:${ORG}`, b64(new Uint8Array(32)));
    const { app, view } = await setup({}, { kv });
    await app.start();
    await click(view(), "Open");
    assert.equal(app.model.screen, "failure");
    assert.match(app.model.message, /genesis differs/);
  });

  test("skips the comparison once the genesis is pinned", async () => {
    const kv = memoryStore();
    const first = await opened({}, { kv });
    const { app, server, view } = await setup({ cookie: false }, { kv });
    server.state.token = first.server.state.token;
    server.state.sessionKey = first.server.state.sessionKey;
    await app.start();
    await click(view(), "Open");
    assert.equal(app.model.screen, "org");
  });

  test("a device the log does not know waits for approval with its fingerprint", async () => {
    const { device } = await strangerDevice();
    const { app, view } = await setup({}, { device });
    await app.start();
    await click(view(), "Open");
    await click(view(), "The fingerprints match");
    assert.equal(app.model.screen, "pending");
    const fingerprint = await deviceFingerprint(device);
    assert.ok(text(view()).includes(fingerprint));
    const code = await deviceApprovalCode(device);
    assert.match(code, /^([0-9A-HJKMNP-TV-Z]{4}-){3}[0-9A-HJKMNP-TV-Z]{4}$/);
    assert.ok(text(view()).includes(`pasejo org approve --org ${ORG} --fingerprint ${code}`));
    assert.ok(text(view()).includes(t("pending-own")));
    await click(view(), "Check again");
    assert.equal(app.model.screen, "pending");
  });

  test("a newcomer learns that an admin has to add them first", async () => {
    const newcomer = "e7".repeat(16);
    const { device } = await strangerDevice(30, newcomer);
    const { app, view } = await setup({ user: newcomer }, { device });
    await app.start();
    await click(view(), "Open");
    await click(view(), "The fingerprints match");
    assert.equal(app.model.screen, "pending");
    assert.ok(text(view()).includes(t("pending-newcomer")));
    assert.ok(text(view()).includes(t("pending-approver")));
    assert.ok(!text(view()).includes(t("pending-own")));
  });

  test("a refused device says so and enrolls again only when asked to", async () => {
    const { device } = await strangerDevice();
    const kv = memoryStore();
    const { app, server, view } = await setup({}, { device, kv });
    const enrollments = () => server.paths().filter((path) => path === `POST /v1/orgs/${ORG}/enrollments`).length;
    await app.start();
    await click(view(), "Open");
    await click(view(), "The fingerprints match");
    assert.equal(enrollments(), 1);
    server.state.enrolled = [];
    await click(view(), "Check again");
    assert.equal(app.model.screen, "refused");
    assert.match(text(view()), /refused or withdrawn/);
    // Neither does opening the organization anew.
    await app.organizations();
    await click(view(), "Open");
    assert.equal(app.model.screen, "refused");
    assert.equal(enrollments(), 1);
    await click(view(), "Ask again");
    assert.equal(app.model.screen, "pending");
    assert.equal(enrollments(), 2);
  });
});

describe("the organization", () => {
  test("opens the store's names and pins its index version", async () => {
    const { app, kv } = await opened();
    assert.equal(app.model.labels.get(STORE), LABEL);
    const pin = await kv.get(`pin:${ORG}:${STORE}`);
    assert.equal(pin.version, 1);
    assert.equal(app.model.indexes.get(STORE).secrets.size, Object.keys(vectors.store.index_plain.secrets).length);
  });

  test("refuses an index older than the pinned version and shows no label", async () => {
    const kv = memoryStore();
    await kv.put(`pin:${ORG}:${STORE}`, { version: 2, hash: b64(new Uint8Array(32)) });
    const { app, view } = await opened({}, { kv });
    await click(view(), "Stores");
    assert.equal(app.model.labels.get(STORE), undefined);
    assert.match(alerts(view()).join(), /Verification failed, so nothing is shown: index went backwards/);
    assert.ok(text(view()).includes(STORE));
  });

  test("a store without a readable label shows its identifier as wrapping code and copies it", async () => {
    const kv = memoryStore();
    await kv.put(`pin:${ORG}:${STORE}`, { version: 2, hash: b64(new Uint8Array(32)) });
    const context = await opened({}, { kv });
    const copied = [];
    context.app.copy = async (value) => {
      copied.push(value);
    };
    await click(context.view(), "Stores");
    const [card] = findAll(context.view(), (node) => node.tag === "section" && node.attributes.class === "card");
    const [heading] = findAll(card, (node) => node.tag === "h3");
    const [identifier] = heading.children;
    assert.equal(identifier.tag, "code");
    assert.equal(identifier.attributes.class, "code");
    assert.equal(text(identifier), STORE);
    await click(context.view(), "Copy identifier");
    assert.deepEqual(copied, [STORE]);
    assert.match(text(context.view()), /Copied the store identifier/);

    context.app.copy = () => Promise.reject(new Error("denied"));
    await click(context.view(), "Copy identifier");
    assert.match(alerts(context.view()).join(), /did not allow copying/);
  });

  test("a store with a readable label offers no identifier to copy", async () => {
    const { view } = await opened();
    await click(view(), "Stores");
    assert.ok(!buttons(view()).some((node) => text(node) === "Copy identifier"));
  });

  test("device fingerprints render as wrapping code", async () => {
    const { app, view, device } = await opened();
    await click(view(), "Devices");
    const fingerprint = await recordFingerprint(app.model.log.state.devices.get(device.id).record);
    const cells = findAll(view(), (node) => node.tag === "code" && text(node) === fingerprint);
    assert.equal(cells.length, 1);
    assert.equal(cells[0].attributes.class, "code");
  });

  test("lists members with names from the directory and their roles", async () => {
    const { view } = await opened();
    const body = text(view());
    assert.ok(body.includes("Ada"));
    assert.ok(body.includes("Grace"));
    assert.ok(body.includes("linus@example.com"));
    assert.ok(body.includes("Admin"));
  });

  test("warns while the organization approves devices automatically", async () => {
    const { app, view } = await opened();
    assert.ok(!text(view()).includes("approves devices automatically"));
    app.model.log.state.settings = { ...app.model.log.state.settings, device_approval: "automatic" };
    app.set({});
    assert.ok(text(view()).includes("This organization approves devices automatically"));
    assert.ok(text(view()).includes("compromised server or identity provider"));
  });

  test("warns while the organization allows offline reads", async () => {
    const { app, view } = await opened();
    assert.ok(!text(view()).includes("allows offline reads"));
    app.model.log.state.settings = { ...app.model.log.state.settings, offline_reads: true };
    app.set({});
    assert.ok(text(view()).includes("This organization allows offline reads"));
    assert.ok(text(view()).includes("a lost or compromised device reports nothing"));
  });

  test("marks this browser among the devices and shows fingerprints", async () => {
    const { app, view, device } = await opened();
    await click(view(), "Devices");
    const body = text(view());
    assert.ok(body.includes("Firefox (this browser)"));
    const record = app.model.log.state.devices.get(device.id).record;
    assert.ok(body.includes(await recordFingerprint(record)));
  });

  test("shows the store's grants by name", async () => {
    const { view } = await opened();
    await click(view(), "Stores");
    const body = text(view());
    assert.ok(body.includes(LABEL));
    assert.ok(body.includes("Grace: Writer"));
    assert.ok(body.includes("linus@example.com: Reader"));
    assert.ok(body.includes("Key epoch 1"));
  });

  test("a failing directory still shows the log, with identifiers", async () => {
    const forbid = new Set([`GET /v1/orgs/${ORG}/users`]);
    const { view } = await opened({ forbid });
    assert.ok(text(view()).includes(WRITER));
    assert.match(alerts(view()).join(), /may not see this/);
  });

  test("shows the rotation list with object names from the index", async () => {
    const object = Object.values(vectors.store.index_plain.secrets)[0].id;
    const name = Object.keys(vectors.store.index_plain.secrets)[0];
    const rotation = { user: WRITER, ended: NOW - 1000, items: [{ id: object, fetched: true, rewritten: false }] };
    const { server, view } = await opened({ rotation });
    await click(view(), "Stores");
    await submit(view(), { user: WRITER });
    const request = server.requests.find((candidate) => candidate.path.endsWith("/rotation"));
    assert.equal(request.query, `?user=${WRITER}`);
    assert.ok(text(view()).includes(`${name} — unchanged, was read`));
  });
});

describe("pending actions", () => {
  test("adds a member who asked to join and reports it done", async () => {
    const user = "a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5";
    const actions = [{ action: "join-member", user, name: "Edsger", email: "edsger@example.com" }];
    const { app, server, view, device } = await opened({ actions });
    await click(view(), "Pending actions");
    assert.ok(text(view()).includes("Add Edsger (edsger@example.com) as a member"));
    server.state.actions = [];
    await click(view(), "Run");
    const posted = server.requests.filter((request) => request.path === `/v1/orgs/${ORG}/log` && request.method === "POST");
    assert.equal(posted.length, 1);
    const entry = postedEntry(posted[0]);
    assert.equal(entry.kind, "member.role");
    assert.deepEqual(entry.body, { user, role: "member" });
    assert.equal(entry.author, device.id);
    assert.equal(server.state.log.state.members.get(user), "member");
    assert.equal(app.model.log.state.members.get(user), "member");
    assert.match(text(view()), /Done\./);
  });

  test("synchronizes groups that share a name", async () => {
    const teams = ["7".repeat(32), "8".repeat(32)];
    const actions = teams.map((team) => ({ action: "sync-team", team, name: "ops", exists: false, add: [WRITER], remove: [] }));
    const { server, view } = await opened({ actions: [actions[0]] });
    await click(view(), "Pending actions");
    for (const next of [[actions[1]], []]) {
      server.state.actions = next;
      await click(view(), "Run");
      assert.deepEqual(alerts(view()), []);
    }
    for (const team of teams) {
      assert.equal(server.state.log.state.teams.get(team).name, "ops");
      assert.ok(server.state.log.state.teams.get(team).members.has(WRITER));
    }
  });

  test("retries once when another entry took the next slot", async () => {
    const actions = [{ action: "remove-member", user: READER }];
    const { server, view } = await opened({ actions, conflictOnce: true });
    await click(view(), "Pending actions");
    await click(view(), "Run");
    assert.equal(server.state.log.state.members.has(READER), false);
  });

  test("approves a device only when the typed fingerprint matches the record", async () => {
    const { record } = await strangerDevice(40, WRITER);
    const enrollment = { device: record, fingerprint: "server supplied", requested: NOW, user_name: "Grace", user_email: "grace@example.com" };
    const { server, view } = await opened({ actions: [{ action: "approve-device", enrollment }] });
    await click(view(), "Pending actions");
    await submit(view(), { fingerprint: "server supplied" });
    assert.match(alerts(view()).join(), /does not match/);
    assert.equal(server.state.log.state.devices.has(record.id), false);

    const fingerprint = await recordFingerprint({ ...record, signingKey: parsePublicKey(record.signing_key) });
    await submit(view(), { fingerprint: fingerprint.toUpperCase().replaceAll(" ", "") });
    assert.equal(server.state.log.state.devices.get(record.id)?.active, true);
  });

  test("an approval tells that the device still waits for its store keys", async () => {
    const { record } = await strangerDevice(42, WRITER);
    const enrollment = { device: record, fingerprint: "server supplied", requested: NOW, user_name: "Grace", user_email: "grace@example.com" };
    const { server, view } = await opened({ actions: [{ action: "approve-device", enrollment }] });
    await click(view(), "Pending actions");
    server.state.actions = [{ action: "wrap-keys", store: STORE, epoch: 1, devices: [record.id] }];
    const fingerprint = await recordFingerprint({ ...record, signingKey: parsePublicKey(record.signing_key) });
    await submit(view(), { fingerprint });
    assert.equal(server.state.log.state.devices.get(record.id)?.active, true);
    assert.match(text(view()), /gets its store keys once a device holding them runs pasejo org actions --run/);
  });

  test("an approval with no keys waiting reports it done", async () => {
    const { record } = await strangerDevice(43, WRITER);
    const enrollment = { device: record, fingerprint: "server supplied", requested: NOW, user_name: "Grace", user_email: "grace@example.com" };
    const { server, view } = await opened({ actions: [{ action: "approve-device", enrollment }] });
    await click(view(), "Pending actions");
    server.state.actions = [{ action: "wrap-keys", store: STORE, epoch: 1, devices: ["b".repeat(32)] }];
    const fingerprint = await recordFingerprint({ ...record, signingKey: parsePublicKey(record.signing_key) });
    await submit(view(), { fingerprint });
    assert.ok(text(view()).includes("Done."));
    assert.ok(!text(view()).includes("gets its store keys"));
  });

  test("refuses to approve a device short of the attestation the organization requires", async () => {
    const { record } = await strangerDevice(41, WRITER);
    const enrollment = { device: record, fingerprint: "server supplied", requested: NOW, user_name: "Grace", user_email: "grace@example.com" };
    const { app, api, device, server, view } = await opened({ actions: [{ action: "approve-device", enrollment }] });
    await change(api, app.model.log, device, FACTS, {
      operation: "set_policy",
      set: { attestation_required: { scope: "server", value: "hardware" } },
    });
    await click(view(), "Pending actions");
    const fingerprint = await recordFingerprint({ ...record, signingKey: parsePublicKey(record.signing_key) });
    await submit(view(), { fingerprint });
    assert.match(alerts(view()).join(), /carries no attestation of its keys/);
    assert.equal(server.state.log.state.devices.has(record.id), false);
  });

  test("leaves key actions to a device with full keys", async () => {
    const actions = [{ action: "rotate-epoch", store: STORE, epoch: 2 }];
    const { view } = await opened({ actions });
    await click(view(), "Pending actions");
    assert.ok(text(view()).includes(`Rotate the keys of ${LABEL}`));
    assert.ok(text(view()).includes("pasejo org actions --run"));
    assert.ok(!buttons(view()).some((node) => text(node) === "Run"));
  });

  test("an append the log refuses is reported and not sent", async () => {
    const actions = [{ action: "revoke-grant", store: STORE, principal: { user: "a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9" }, review: "1".repeat(32) }];
    const { server, view } = await opened({ actions });
    await click(view(), "Pending actions");
    const before = server.state.envelopes.length;
    await click(view(), "Run");
    assert.equal(server.state.envelopes.length, before);
    assert.equal(alerts(view()).length, 1);
  });

  test("a forbidden action list is reported in its tab", async () => {
    const { view } = await opened({ forbid: new Set([`GET /v1/orgs/${ORG}/actions`]) });
    await click(view(), "Pending actions");
    assert.match(alerts(view()).join(), /may not see this/);
  });
});

const setRole = (user, role) => ({ operation: "set_role", user, role });

/** The entries this browser tried to append, with those answered by a conflict. */
const appends = (server) => server.requests.filter((request) => request.method === "POST" && request.path === `/v1/orgs/${ORG}/log`);

/**
 * Opens the organization with `operations` recorded beforehand, the ones
 * needing a second admin co-signed by the device of `WRITER`.
 */
async function openedAfter(operations, options, extra) {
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

describe("organization roles", () => {
  test("an admin changes a member's role", async () => {
    const { app, server, view } = await opened({ forbid: new Set([`GET /v1/orgs/${ORG}/actions`]) });
    click(rowOf(view(), "Grace"), "Change role");
    assert.match(text(view()), /Change the role of Grace/);
    assert.equal(saveDisabled(view(), { role: "member" }), true);
    assert.equal(saveDisabled(view(), { role: "approver" }), false);
    await submit(view(), { role: "approver" });
    assert.deepEqual(postedEntry(appends(server)[0]).body, { user: WRITER, role: "approver" });
    assert.equal(app.model.log.state.members.get(WRITER), "approver");
    assert.equal(app.model.editing, null);
    assert.equal(app.model.busy, false);
    assert.match(text(view()), /Done\./);
    assert.deepEqual(alerts(view()), []);
  });

  test("an unchanged role is not recorded", async () => {
    const { server, view } = await opened();
    click(rowOf(view(), "Grace"), "Change role");
    await submit(view(), { role: "member" });
    assert.match(alerts(view()).join(), /Nothing changes/);
    assert.equal(appends(server).length, 0);
  });

  test("a member sees roles without controls", async () => {
    const { view } = await opened({ user: WRITER });
    assert.match(text(view()), /linus@example\.com/);
    assert.ok(!buttons(view()).some((node) => ["Change role", "Remove"].includes(text(node))));
  });

  test("a removal is confirmed with what it takes, and Cancel sends nothing", async () => {
    const { app, server, view } = await opened();
    await click(rowOf(view(), "linus"), "Remove");
    const asked = text(dialog(view()));
    assert.match(asked, /Remove linus@example\.com from the organization\?/);
    assert.match(asked, /lose access: 1/);
    assert.ok(asked.includes(`own grant ends: ${LABEL}`));
    assert.match(asked, /identity provider/);
    assert.match(asked, /already fetched/);
    click(dialog(view()), "Cancel");
    assert.equal(dialog(view()), undefined);
    assert.equal(appends(server).length, 0);

    await click(rowOf(view(), "linus"), "Remove");
    await click(dialog(view()), "Remove");
    assert.equal(server.state.log.state.members.has(READER), false);
    assert.equal(app.model.log.state.members.has(READER), false);
    assert.ok(text(view()).includes(`${LABEL} need new keys`));
  });

  test("two clicks make one change", async () => {
    const { server, view } = await opened();
    await click(rowOf(view(), "linus"), "Remove");
    const card = dialog(view());
    await Promise.all([click(card, "Remove"), click(card, "Remove")]);
    assert.equal(appends(server).length, 1);
    assert.deepEqual(alerts(view()), []);
  });

  test("a person removed meanwhile is not added back", async () => {
    const { app, server, view } = await opened({ compete: setRole(READER, "none") });
    click(rowOf(view(), "linus"), "Change role");
    await submit(view(), { role: "auditor" });
    assert.match(alerts(view()).join(), /Somebody changed this meanwhile/);
    assert.equal(appends(server).length, 1);
    assert.equal(server.state.log.state.members.has(READER), false);
    assert.equal(app.model.log.state.members.has(READER), false);
    assert.equal(app.model.editing, null);
  });

  test("actions opened while a change is on its way load again once it is made", async () => {
    const { app, server, view } = await opened();
    await click(view(), "Pending actions");
    await click(view(), "Members");
    await click(rowOf(view(), "linus"), "Remove");
    const made = click(dialog(view()), "Remove");
    await click(view(), "Pending actions");
    assert.equal(app.model.busy, true);
    server.state.actions = [{ action: "wrap-keys", store: STORE, epoch: 1, devices: [app.device.id] }];
    await made;
    assert.equal(app.model.tab, "actions");
    assert.deepEqual(app.model.actions.map(({ action }) => action), server.state.actions);
    assert.doesNotMatch(text(view()), /Nothing to do\./);
    assert.ok(text(view()).includes(`${LABEL} need new keys`));
  });

  test("a change proposed while the actions are open is listed there", async () => {
    const { app, view } = await openedAfter([
      setRole(WRITER, "admin"),
      { operation: "change_settings", settings: { two_admin: true } },
    ]);
    click(rowOf(view(), "linus"), "Change role");
    const proposed = submit(view(), { role: "admin" });
    await click(view(), "Pending actions");
    assert.equal(app.model.busy, true);
    await proposed;
    assert.equal(app.model.proposals.length, 1);
    assert.match(text(view()), /Proposed; another admin co-signs it/);
  });

  test("a server that lists no actions leaves a change made while they are open", async () => {
    const { app, server, view } = await opened({ forbid: new Set([`GET /v1/orgs/${ORG}/actions`]) });
    await click(rowOf(view(), "linus"), "Remove");
    const made = click(dialog(view()), "Remove");
    await click(view(), "Pending actions");
    assert.equal(app.model.busy, true);
    await made;
    assert.equal(server.state.log.state.members.has(READER), false);
    assert.equal(app.model.screen, "org");
    assert.equal(app.model.notice.error, false);
    assert.ok(text(view()).includes(`${LABEL} need new keys`));
  });

  test("a list of actions requested before a change does not replace the one after it", async () => {
    const { app, server, view } = await opened();
    const stale = Promise.withResolvers();
    const late = [{ action: "remove-member", user: READER }];
    const current = [{ action: "wrap-keys", store: STORE, epoch: 1, devices: [app.device.id] }];
    let requests = 0;
    server.on(`GET /v1/orgs/${ORG}/actions`, () => (requests++ === 0 ? stale.promise : { actions: current }));
    await click(rowOf(view(), "linus"), "Remove");
    const made = click(dialog(view()), "Remove");
    const first = click(view(), "Pending actions");
    await made;
    stale.resolve({ actions: late });
    await first;
    assert.equal(requests, 2);
    assert.deepEqual(app.model.actions.map(({ action }) => action), current);
  });

  test("making an admin waits for a second admin where two are required", async () => {
    const { api, app, server, view, writer } = await openedAfter([
      setRole(WRITER, "admin"),
      { operation: "change_settings", settings: { two_admin: true } },
    ]);
    click(rowOf(view(), "linus"), "Change role");
    await submit(view(), { role: "admin" });
    assert.match(text(view()), /Proposed; another admin co-signs it/);
    assert.equal(app.model.log.state.members.get(READER), "member");
    assert.equal(appends(server).length, 0);
    const [proposal] = await proposals(api, ORG);
    await cosignProposal(api, app.model.log, writer, proposal);
    assert.equal(server.state.log.state.members.get(READER), "admin");
  });

  test("the only admin cannot step down", async () => {
    const { server, view } = await opened();
    click(rowOf(view(), "Ada"), "Change role");
    await submit(view(), { role: "member" });
    assert.match(alerts(view()).join(), /this is its only one/);
    assert.equal(appends(server).length, 0);
  });

  test("an admin who steps down loses the admin's controls at once", async () => {
    const { app, view } = await openedAfter([setRole(WRITER, "admin")]);
    await click(view(), "Plan");
    assert.notEqual(app.model.plan, null);
    await click(view(), "Members");
    click(rowOf(view(), "Ada"), "Change role");
    await submit(view(), { role: "member" });
    assert.match(text(dialog(view())), /Change your own role to Member\?.*your own membership/);
    await click(dialog(view()), "Confirm");
    assert.equal(app.model.log.state.members.get(ADMIN), "member");
    assert.equal(app.model.plan, null);
    const labels = buttons(view()).map(text);
    for (const label of ["Plan", "Change role", "Remove"]) {
      assert.ok(!labels.includes(label), label);
    }
    assert.match(text(view()), /Done\./);
  });

  test("an admin who leaves while the emergency window is open may sign in through it", async () => {
    const { server, view } = await openedAfter([setRole(WRITER, "admin")], { emergencyUntil: NOW + 600_000 });
    await click(rowOf(view(), "Ada"), "Remove");
    await click(dialog(view()), "Remove");
    assert.match(text(view()), /no longer a member of Example/);
    assert.match(text(view()), /Emergency sign-in/);
    assert.equal(server.requests.at(-1), appends(server)[0]);
  });

  test("an admin who leaves is signed out without another request", async () => {
    const { app, api, kv, server, view } = await openedAfter([setRole(WRITER, "admin")]);
    await click(rowOf(view(), "Ada"), "Remove");
    assert.match(text(dialog(view())), new RegExp(`Nobody administers ${LABEL} afterwards`));
    await click(dialog(view()), "Remove");
    assert.equal(server.state.log.state.members.has(ADMIN), false);
    assert.equal(app.model.screen, "sign-in");
    assert.match(text(view()), /no longer a member of Example/);
    assert.equal(server.requests.at(-1), appends(server)[0]);
    assert.equal(api.session, null);
    assert.equal(await kv.get("session"), undefined);
  });
});

const TEAM = "7".repeat(32);
const DAY = 86_400_000;
const grantStore = (principal, role, expires = null) => ({ operation: "grant_store", store: STORE, principal, role, expires });
const createTeam = { operation: "create_team", team: TEAM, name: "ops" };

/** The list entry of the grant whose text contains `content`. */
const grantOf = (tree, content) => {
  const found = findAll(tree, (node) => node.tag === "li" && text(node).includes(content));
  assert.equal(found.length, 1, content);
  return found[0];
};

async function openedStores(operations = [], options = {}, extra) {
  const context = await openedAfter(operations, options, extra);
  await click(context.view(), "Stores");
  return context;
}

const granted = (server, key) => server.state.log.state.stores.get(STORE).grants.get(key);

describe("store grants", () => {
  test("a store admin changes a role and keeps the exact expiry", async () => {
    const expires = NOW + 10 * DAY + 12_345;
    const { app, server, view } = await openedStores([grantStore({ user: READER }, "reader", expires)], {
      forbid: new Set([`GET /v1/orgs/${ORG}/actions`]),
    });
    const day = new Date(expires - 1).toISOString().slice(0, 10);
    assert.ok(text(grantOf(view(), "linus")).includes(`until ${t.utcDay(expires - 1)}`));
    click(grantOf(view(), "linus"), "Change");
    const [field] = findAll(view(), (node) => node.tag === "input" && node.attributes.name === "day");
    assert.equal(field.attributes.value, day);
    assert.equal(saveDisabled(view(), { role: "reader", day }), true);
    assert.equal(saveDisabled(view(), { role: "writer", day }), false);
    assert.equal(saveDisabled(view(), { role: "reader", day: "" }), false);
    await submit(view(), { role: "writer", day });
    assert.deepEqual(granted(server, `user:${READER}`), { role: "writer", expires });
    assert.equal(app.model.editing, null);
    assert.ok(text(view()).includes(`Done. Last day: ${t.utcDay(expires - 1)} (UTC).`));
    assert.deepEqual(alerts(view()), []);
  });

  test("a last day is set, moved and cleared", async () => {
    const { server, view } = await openedStores();
    const day = new Date(NOW + 5 * DAY).toISOString().slice(0, 10);
    const key = `user:${READER}`;
    for (const [entered, expires] of [
      [day, Date.parse(day) + DAY],
      ["2028-02-29", Date.UTC(2028, 2, 1)],
      ["", null],
    ]) {
      click(grantOf(view(), "linus"), "Change");
      await submit(view(), { role: "reader", day: entered });
      assert.deepEqual(granted(server, key), { role: "reader", expires });
    }
  });

  test("a past day and no day at all are refused in the form", async () => {
    const { app, server, view } = await openedStores();
    click(grantOf(view(), "linus"), "Change");
    await submit(view(), { role: "reader", day: "2020-01-01" });
    assert.match(alerts(view()).join(), /last day has passed/);
    await submit(view(), { role: "reader", day: "tomorrow" });
    assert.match(alerts(view()).join(), /This is no date/);
    await submit(view(), { role: "reader", day: "" });
    assert.match(alerts(view()).join(), /Nothing changes/);
    assert.equal(app.model.editing.kind, "grant");
    assert.equal(appends(server).length, 0);
  });

  test("a team gets a grant, and its member keeps access without a direct one", async () => {
    const { server, view } = await openedStores([createTeam, { operation: "set_team_member", team: TEAM, user: READER, member: true }]);
    click(view(), "Grant access");
    const options = findAll(view(), (node) => node.tag === "option").map((node) => node.attributes.value);
    assert.deepEqual(options.slice(0, 1), [`team:${TEAM}`]);
    await submit(view(), { who: `team:${TEAM}`, role: "writer", day: "" });
    assert.deepEqual(granted(server, `team:${TEAM}`), { role: "writer", expires: null });

    await click(grantOf(view(), "linus"), "Remove");
    assert.match(text(dialog(view())), /linus@example\.com keeps the role Writer through a team/);
    await click(dialog(view()), "Remove");
    assert.equal(granted(server, `user:${READER}`), undefined);
    assert.ok(!text(view()).includes("need new keys"));
  });

  test("ending access names the store whose keys have to change, and granting it who hands them out", async () => {
    const { server, view } = await openedStores();
    await click(grantOf(view(), "linus"), "Remove");
    assert.match(text(dialog(view())), /already fetched/);
    await click(dialog(view()), "Remove");
    assert.ok(text(view()).includes(`${LABEL} need new keys`));
    click(view(), "Grant access");
    await submit(view(), { who: `user:${READER}`, role: "reader", day: "" });
    assert.ok(text(view()).includes(`can open ${LABEL} once a device with full keys`));
    assert.equal(appends(server).length, 2);
  });

  test("the only admin's grant may expire after a warning", async () => {
    const { server, view } = await openedStores();
    click(grantOf(view(), "Ada"), "Change");
    await submit(view(), { role: "admin", day: "2028-01-01" });
    assert.match(text(dialog(view())), /your own access.*Once they lapse, nobody administers the store/);
    click(dialog(view()), "Cancel");
    assert.equal(appends(server).length, 0);
    await submit(view(), { role: "admin", day: "2028-01-01" });
    await click(dialog(view()), "Confirm");
    assert.deepEqual(granted(server, `user:${ADMIN}`), { role: "admin", expires: Date.UTC(2028, 0, 2) });
  });

  test("a change of somebody else's grant asks first when it leaves only a lapsing admin", async () => {
    const { server, view } = await openedStores([
      grantStore({ user: WRITER }, "admin"),
      grantStore({ user: ADMIN }, "admin", NOW + 10 * DAY),
    ]);
    click(grantOf(view(), "Grace"), "Change");
    await submit(view(), { role: "writer", day: "" });
    assert.match(text(dialog(view())), /Once they lapse, nobody administers the store/);
    assert.equal(appends(server).length, 0);
    await click(dialog(view()), "Confirm");
    assert.deepEqual(granted(server, `user:${WRITER}`), { role: "writer", expires: null });
  });

  test("the last admin grant cannot be taken away", async () => {
    const { server, view } = await openedStores();
    await click(grantOf(view(), "Ada"), "Remove");
    assert.match(alerts(view()).join(), /only admin grant/);
    assert.equal(appends(server).length, 0);
  });

  test("an admin leaving a store to an empty team is warned, and may still rescue it", async () => {
    const { server, view } = await openedStores([createTeam, grantStore({ team: TEAM }, "admin")]);
    await click(grantOf(view(), "Ada"), "Remove");
    assert.ok(text(dialog(view())).includes(`Nobody administers ${LABEL} afterwards`));
    await click(dialog(view()), "Remove");
    assert.equal(granted(server, `user:${ADMIN}`), undefined);
    click(view(), "Grant access");
    await submit(view(), { who: `user:${ADMIN}`, role: "admin", day: "" });
    assert.deepEqual(granted(server, `user:${ADMIN}`), { role: "admin", expires: null });
  });

  test("an organization admin without the store's admin role reads who may change its grants", async () => {
    const { view } = await openedStores([grantStore({ user: WRITER }, "admin"), grantStore({ user: ADMIN }, "none")]);
    assert.match(text(view()), /Only admins of this store change its grants/);
    const labels = buttons(view()).map(text);
    for (const label of ["Grant access", "Change", "Remove"]) {
      assert.ok(!labels.includes(label), label);
    }
  });

  test("a grant somebody else changed meanwhile is not overwritten", async () => {
    const { app, server, view } = await openedStores([], { compete: grantStore({ user: READER }, "writer") });
    click(grantOf(view(), "linus"), "Change");
    await submit(view(), { role: "admin", day: "" });
    assert.match(alerts(view()).join(), /Somebody changed this meanwhile/);
    assert.equal(appends(server).length, 1);
    assert.deepEqual(granted(server, `user:${READER}`), { role: "writer", expires: null });
    assert.match(text(grantOf(view(), "linus")), /Writer/);
    assert.equal(app.model.editing, null);
  });
});

describe("teams", () => {
  const member = (user, joined = true) => ({ operation: "set_team_member", team: TEAM, user, member: joined });
  const deleteTeam = { operation: "delete_team", team: TEAM };
  const teamOf = (server) => server.state.log.state.teams.get(TEAM);
  /** What every entry this browser posted since the organization was opened changes. */
  const posted = (server) => appends(server).map((request) => postedEntry(request)).map(({ kind, body }) => ({ kind, body }));
  const chosen = (tree) => findAll(tree, (node) => node.tag === "option").map((node) => node.attributes.value);

  async function openedTeams(operations = [], options = {}) {
    const context = await openedAfter(operations, options);
    await click(context.view(), "Teams");
    return context;
  }

  /** Expects the change to be refused with `message`, and only somebody else's entry in the log. */
  async function refused({ app, server, view }, entries, message) {
    assert.match(alerts(view()).join(), message);
    assert.equal(appends(server).length, 1);
    assert.equal(server.state.envelopes.length, entries + 1);
    assert.equal(app.model.log.state.nextSeq, server.state.log.state.nextSeq);
    assert.equal(app.model.editing, null);
    assert.equal(app.model.confirming, null);
    assert.equal(app.model.busy, false);
  }

  test("an admin creates a team, adds a member, removes them and deletes the team", async () => {
    const { app, server, view } = await openedTeams();
    assert.ok(text(view()).includes("No teams."));
    assert.ok(text(view()).includes(t("team-provider")));

    click(view(), "Create a team");
    assert.equal(saveDisabled(view(), { name: "  " }), true);
    assert.equal(saveDisabled(view(), { name: "é".repeat(101) }), true);
    assert.equal(saveDisabled(view(), { name: "ops" }), false);
    await submit(view(), { name: " ops " });
    const [team] = app.model.log.state.teams.keys();
    assert.match(team, /^[0-9a-f]{32}$/);
    assert.equal(app.model.editing, null);
    assert.match(text(view()), /Done\./);

    click(rowOf(view(), "ops"), "Add a member");
    assert.match(text(view()), /Add a member to the team ops/);
    assert.deepEqual(chosen(view()), [ADMIN, WRITER, READER]);
    await submit(view(), { user: WRITER });
    assert.ok(text(rowOf(view(), "ops")).includes("Grace"));

    click(rowOf(view(), "ops"), "Add a member");
    assert.deepEqual(chosen(view()), [ADMIN, READER]);
    click(view(), "Cancel");

    await click(grantOf(view(), "Grace"), "Remove");
    assert.match(text(dialog(view())), /Remove Grace from the team ops\?.*already fetched/);
    await click(dialog(view()), "Remove");
    await click(rowOf(view(), "ops"), "Delete");
    await click(dialog(view()), "Delete");
    assert.ok(text(view()).includes("No teams."));
    assert.deepEqual(alerts(view()), []);
    assert.deepEqual(posted(server), [
      { kind: "team.create", body: { team, name: "ops" } },
      { kind: "team.member", body: { team, user: WRITER, member: true } },
      { kind: "team.member", body: { team, user: WRITER, member: false } },
      { kind: "team.delete", body: { team } },
    ]);
  });

  test("a name that is no name or is taken is refused and stays in the form", async () => {
    const { server, view } = await openedTeams([createTeam]);
    click(view(), "Create a team");
    for (const [name, message] of [
      ["   ", /A name needs a visible character/],
      ["é".repeat(101), /A name needs a visible character/],
      ["a\u0007b", /A name needs a visible character/],
      ["OPS", /A team named OPS already exists/],
    ]) {
      await submit(view(), { name });
      assert.match(alerts(view()).join(), message);
      const [field] = findAll(view(), (node) => node.tag === "input" && node.attributes.name === "name");
      assert.equal(field.attributes.value, name);
    }
    assert.equal(appends(server).length, 0);
  });

  test("nobody is offered once everybody is in the team", async () => {
    const { server, view } = await openedTeams([createTeam, member(ADMIN), member(WRITER), member(READER)]);
    click(rowOf(view(), "ops"), "Add a member");
    assert.ok(text(view()).includes(t("team-member-nobody")));
    assert.deepEqual(chosen(view()), []);
    click(view(), "Cancel");
    assert.ok(!text(view()).includes(t("team-member-nobody")));
    assert.equal(appends(server).length, 0);
  });

  test("a deletion is confirmed with what it ends, Cancel sends nothing and two clicks delete once", async () => {
    const { server, view } = await openedTeams([createTeam, member(WRITER), member(READER), grantStore({ team: TEAM }, "reader")]);
    await click(rowOf(view(), "ops"), "Delete");
    const asked = text(dialog(view()));
    assert.match(asked, /Delete the team ops\?/);
    assert.match(asked, /Members: 2/);
    assert.ok(asked.includes(`Stores on which its grants end: ${LABEL}`));
    assert.ok(asked.includes(t("team-delete-provider")));
    assert.ok(asked.includes(t("team-delete-known")));
    click(dialog(view()), "Cancel");
    assert.equal(dialog(view()), undefined);
    assert.equal(appends(server).length, 0);

    await click(rowOf(view(), "ops"), "Delete");
    const card = dialog(view());
    await Promise.all([click(card, "Delete"), click(card, "Delete")]);
    assert.equal(appends(server).length, 1);
    assert.equal(teamOf(server), undefined);
    assert.equal(granted(server, `team:${TEAM}`), undefined);
    assert.deepEqual(alerts(view()), []);
  });

  test("losing a store's only admins through a team is warned about", async () => {
    const { server, view } = await openedTeams([createTeam, member(ADMIN), grantStore({ team: TEAM }, "admin"), grantStore({ user: ADMIN }, "none")]);
    const warning = new RegExp(`Nobody administers ${LABEL} afterwards`);
    await click(rowOf(view(), "ops"), "Delete");
    assert.match(text(dialog(view())), warning);
    click(dialog(view()), "Cancel");
    await click(grantOf(view(), "Ada"), "Remove");
    assert.match(text(dialog(view())), warning);
    assert.equal(appends(server).length, 0);
    await click(dialog(view()), "Remove");
    assert.equal(teamOf(server).members.size, 0);
  });

  test("adding the first member asks first when it leaves a store only lapsing admins", async () => {
    const { server, view } = await openedTeams([
      createTeam,
      grantStore({ team: TEAM }, "admin", NOW + 10 * DAY),
      grantStore({ user: ADMIN }, "none"),
    ]);
    click(rowOf(view(), "ops"), "Add a member");
    await submit(view(), { user: WRITER });
    assert.match(text(dialog(view())), /Add Grace to the team ops\?.*Once they lapse, nobody administers the store/);
    assert.equal(appends(server).length, 0);
    await click(dialog(view()), "Confirm");
    assert.ok(teamOf(server).members.has(WRITER));
  });

  test("a member coming or going names the stores whose keys follow", async () => {
    const { view } = await openedTeams([createTeam, grantStore({ team: TEAM }, "reader"), grantStore({ user: READER }, "none")]);
    click(rowOf(view(), "ops"), "Add a member");
    await submit(view(), { user: READER });
    assert.ok(text(view()).includes(`can open ${LABEL} once a device with full keys`));
    await click(grantOf(view(), "linus"), "Remove");
    await click(dialog(view()), "Remove");
    assert.ok(text(view()).includes(`${LABEL} need new keys`));
  });

  test("no keys follow a member whose own grant gives the same access", async () => {
    const { view } = await openedTeams([createTeam, grantStore({ team: TEAM }, "reader")]);
    click(rowOf(view(), "ops"), "Add a member");
    await submit(view(), { user: READER });
    assert.match(text(view()), /Done\./);
    assert.ok(!text(view()).includes("once a device with full keys"));
    await click(grantOf(view(), "linus"), "Remove");
    await click(dialog(view()), "Remove");
    assert.match(text(view()), /Done\./);
    assert.ok(!text(view()).includes("need new keys"));
  });

  test("a person somebody else removed first is named as outside the team", async () => {
    for (const [language, message] of [
      ["en", /This person is not in the team/],
      ["de", /Diese Person ist nicht im Team/],
    ]) {
      const context = await openedTeams([createTeam, member(READER)], { compete: member(READER, false) });
      const { app, server, view } = context;
      const entries = server.state.envelopes.length;
      await click(grantOf(view(), "linus"), "Remove");
      const card = dialog(view());
      app.t = translator(language);
      await click(card, "Remove");
      await refused(context, entries, message);
      assert.ok(!text(rowOf(view(), "ops")).includes("linus"));
    }
  });

  test("a person somebody else added first is not added again", async () => {
    const context = await openedTeams([createTeam], { compete: member(READER) });
    const { server, view } = context;
    const entries = server.state.envelopes.length;
    click(rowOf(view(), "ops"), "Add a member");
    await submit(view(), { user: READER });
    await refused(context, entries, /Somebody changed this meanwhile/);
    assert.ok(text(rowOf(view(), "ops")).includes("linus"));
  });

  test("a person who left the organization first is not added to the team", async () => {
    const context = await openedTeams([createTeam], { compete: setRole(READER, "none") });
    const { server, view } = context;
    const entries = server.state.envelopes.length;
    click(rowOf(view(), "ops"), "Add a member");
    await submit(view(), { user: READER });
    await refused(context, entries, /no longer a member of the organization/);
  });

  test("a name somebody else took first is refused", async () => {
    const context = await openedTeams([], { compete: createTeam });
    const { app, server, view } = context;
    const entries = server.state.envelopes.length;
    click(view(), "Create a team");
    await submit(view(), { name: "Ops" });
    await refused(context, entries, /A team named Ops already exists/);
    assert.deepEqual([...app.model.log.state.teams.keys()], [TEAM]);
  });

  test("a team somebody else deleted first is neither deleted nor joined", async () => {
    const deleting = await openedTeams([createTeam], { compete: deleteTeam });
    let entries = deleting.server.state.envelopes.length;
    await click(rowOf(deleting.view(), "ops"), "Delete");
    await click(dialog(deleting.view()), "Delete");
    await refused(deleting, entries, /The organization has no such team/);
    assert.ok(text(deleting.view()).includes("No teams."));

    const joining = await openedTeams([createTeam], { compete: deleteTeam });
    entries = joining.server.state.envelopes.length;
    click(rowOf(joining.view(), "ops"), "Add a member");
    await submit(joining.view(), { user: READER });
    await refused(joining, entries, /This team no longer exists/);
    assert.ok(text(joining.view()).includes("No teams."));
  });

  test("a team that got a grant since its deletion was shown is kept", async () => {
    const context = await openedTeams([createTeam], { compete: grantStore({ team: TEAM }, "writer") });
    const { server, view } = context;
    const entries = server.state.envelopes.length;
    await click(rowOf(view(), "ops"), "Delete");
    assert.ok(!text(dialog(view())).includes("grants end"));
    await click(dialog(view()), "Delete");
    await refused(context, entries, /Somebody changed this meanwhile/);
    assert.ok(teamOf(server));
    await click(rowOf(view(), "ops"), "Delete");
    assert.ok(text(dialog(view())).includes(`grants end: ${LABEL}`));
  });

  test("a member who is no admin sees the teams without controls", async () => {
    const { view } = await openedTeams([createTeam, member(READER), member(WRITER)], { user: WRITER });
    assert.ok(text(rowOf(view(), "ops")).includes("Grace, linus@example.com"));
    assert.ok(!text(view()).includes(t("team-provider")));
    const labels = buttons(view()).map(text);
    for (const label of ["Create a team", "Add a member", "Remove", "Delete"]) {
      assert.ok(!labels.includes(label), label);
    }
  });
});

describe("pending devices of the same person", () => {
  const enrollment = (record) => ({ device: record, fingerprint: "", requested: NOW, user_name: "Ada", user_email: "ada@example.com" });

  test("announces only this person's other devices", async () => {
    const own = await strangerDevice();
    const other = await strangerDevice(40, WRITER);
    other.record.label = "Foreign";
    const { app, view } = await opened({ pendingDevices: [enrollment(own.record), enrollment(other.record)] });
    assert.deepEqual(app.model.pendingDevices.map(({ record }) => record.id), [own.record.id]);
    assert.match(text(view()), /Your device Chrome waits for approval/);
    assert.doesNotMatch(text(view()), /Foreign/);
    await click(view(), "Review");
    assert.equal(app.model.tab, "actions");
  });

  test("announces nothing without pending devices or when the server lists none", async () => {
    const quiet = await opened();
    assert.doesNotMatch(text(quiet.view()), /waits for approval/);
    const forbidden = await opened({ forbid: new Set([`GET /v1/orgs/${ORG}/enrollments`]) });
    assert.deepEqual(forbidden.app.model.pendingDevices, []);
    assert.deepEqual(alerts(forbidden.view()), []);
  });

  test("a device that is not theirs is refused after a confirmation", async () => {
    const { record } = await strangerDevice();
    const { server, view } = await opened({ pendingDevices: [enrollment(record)] });
    const refusal = `DELETE /v1/orgs/${ORG}/enrollments/${record.id}`;
    await click(view(), "Not mine");
    assert.match(text(view()), /somebody else signed in as you/);
    await click(view(), "Cancel");
    assert.ok(!server.paths().includes(refusal));
    await click(view(), "Not mine");
    await click(view(), "Refuse the device");
    assert.ok(server.paths().includes(refusal));
    assert.match(text(view()), /The device was refused\./);
    assert.doesNotMatch(text(view()), /waits for approval/);
  });

  test("is approved by its code, which ends the announcement", async () => {
    const { record } = await strangerDevice();
    const pending = enrollment(record);
    const { app, server, view } = await opened({ pendingDevices: [pending], actions: [{ action: "approve-device", enrollment: pending }] });
    await click(view(), "Review");
    const code = await approvalCode(parseRecord(record));
    await submit(view(), { fingerprint: code.slice(0, 14) });
    assert.match(text(view()), /does not match/);
    server.state.actions = [];
    server.state.pendingDevices = [];
    await submit(view(), { fingerprint: code.toLowerCase() });
    assert.ok(app.model.log.state.devices.get(record.id).active);
    assert.doesNotMatch(text(view()), /waits for approval/);
  });
});

describe("revoking devices", () => {
  const laptopOf = (server) => [...server.state.log.state.devices.values()].find(({ record }) => record.user === WRITER).record;
  /** Opens the confirmation of the device with `fingerprint` through the button in its row. */
  const ask = (view, fingerprint) => clickInRow(view(), fingerprint, "Revoke");
  const posts = (server) => server.paths().filter((path) => path === `POST /v1/orgs/${ORG}/log`);

  test("another device is revoked after a confirmation naming it", async () => {
    const { app, server, view } = await opened();
    const record = laptopOf(server);
    const fingerprint = await recordFingerprint(record);
    await click(view(), "Devices");
    ask(view, fingerprint);
    const card = findAll(view(), (node) => node.tag === "section" && node.attributes.class === "card")[0];
    assert.ok(text(card).includes(`Revoke ${record.label} of Grace?`));
    assert.ok(text(card).includes(fingerprint));
    assert.match(text(card), /Grace has no other active device/);
    assert.match(text(card), /already fetched stay/);
    assert.doesNotMatch(text(card), /browser you are using/);
    await click(view(), "Cancel");
    assert.equal(app.model.revoking, null);
    assert.deepEqual(posts(server), []);

    ask(view, fingerprint);
    server.state.actions = [{ action: "rotate-epoch", store: STORE, epoch: 2 }];
    await click(view(), "Revoke this device");
    const entry = postedEntry(server.requests.find((request) => request.method === "POST" && request.path === `/v1/orgs/${ORG}/log`));
    assert.equal(entry.kind, "device.revoke");
    assert.deepEqual(entry.body, { device: record.id });
    assert.equal(server.state.log.state.devices.get(record.id).active, false);
    assert.equal(app.model.log.state.devices.get(record.id).active, false);
    assert.equal(app.model.screen, "org");
    assert.equal(app.model.actions.length, 1);
    assert.match(text(view()), /Stores whose keys it held need new keys/);
    assert.equal(buttons(view()).filter((node) => text(node) === "Revoke this device").length, 0);
  });

  test("leaving the tab drops the confirmation", async () => {
    const { app, server, view } = await opened();
    await click(view(), "Devices");
    ask(view, await recordFingerprint(laptopOf(server)));
    await click(view(), "Members");
    assert.equal(app.model.revoking, null);
  });

  test("a member may revoke their own devices only", async () => {
    const { app, server, view } = await opened();
    await click(view(), "Devices");
    app.set({ user: WRITER });
    const offered = rows(view()).filter((row) => buttons(row).length > 0);
    assert.equal(offered.length, 1);
    assert.ok(text(offered[0]).includes(await recordFingerprint(laptopOf(server))));
  });

  test("a device somebody else revoked meanwhile is shown revoked with the refusal", async () => {
    const { api, app, device, server, view } = await opened();
    const record = laptopOf(server);
    await click(view(), "Devices");
    ask(view, await recordFingerprint(record));
    await change(api, app.model.log, device, FACTS, { operation: "revoke_device", device: record.id });
    await click(view(), "Revoke this device");
    assert.deepEqual(alerts(view()), ["The log holds no active device of this identifier."]);
    assert.equal(posts(server).length, 1);
    assert.equal(app.model.log.state.devices.get(record.id).active, false);
    assert.equal(buttons(view()).filter((node) => text(node) === "Revoke this device").length, 0);
  });

  test("revoking this browser ends in the revoked screen without a further request", async () => {
    const { app, device, kv, server, view } = await opened();
    await click(view(), "Devices");
    ask(view, await deviceFingerprint(device));
    assert.match(text(view()), /browser you are using/);
    await click(view(), "Revoke this device");
    assert.equal(app.model.screen, "revoked");
    assert.equal(server.state.log.state.devices.get(device.id).active, false);
    assert.equal(await kv.get("session"), undefined);
    assert.equal(server.paths().at(-1), `POST /v1/orgs/${ORG}/log`);
    assert.equal(app.model.labels, undefined);
  });

  /** The revocation of Ada's only other device, after which this browser's locks everybody out. */
  const OTHER_ADMIN_DEVICE = { operation: "revoke_device", device: "01".repeat(16) };
  const LOCKED_OUT = /no active device of an admin or approver remains/;

  for (const [path, meanwhile] of [
    ["before the click", (server) => server.record(OTHER_ADMIN_DEVICE)],
    ["as a conflict", (server) => { server.state.compete = OTHER_ADMIN_DEVICE; }],
  ]) {
    test(`a lockout that arises ${path} is shown before anything is signed`, async () => {
      const { app, device, server, view } = await opened();
      const active = () => server.state.log.state.devices.get(device.id).active;
      await click(view(), "Devices");
      ask(view, await deviceFingerprint(device));
      assert.doesNotMatch(text(view()), LOCKED_OUT);
      await meanwhile(server);
      const sent = posts(server).length;
      await click(view(), "Revoke this device");
      assert.equal(active(), true);
      assert.equal(posts(server).length - sent, path === "as a conflict" ? 1 : 0);
      assert.equal(app.model.screen, "org");
      assert.equal(app.model.busy, false);
      assert.match(alerts(view()).join(), /Somebody changed this meanwhile/);
      assert.match(text(view()), LOCKED_OUT);

      await click(view(), "Revoke this device");
      assert.equal(active(), false);
      assert.equal(app.model.screen, "revoked");
    });
  }

  test("a second click while the revocation is on its way sends nothing", async () => {
    const { app, device, server, view } = await opened();
    await click(view(), "Devices");
    ask(view, await deviceFingerprint(device));
    const tree = view();
    await Promise.all([click(tree, "Revoke this device"), click(tree, "Revoke this device")]);
    assert.equal(posts(server).length, 1);
    assert.equal(app.model.screen, "revoked");
    assert.equal(app.model.notice, undefined);
  });

  test("leaving the organization while a revocation is on its way reports no failure", async () => {
    const { app, server, view } = await opened();
    const record = laptopOf(server);
    await click(view(), "Devices");
    ask(view, await recordFingerprint(record));
    const made = click(view(), "Revoke this device");
    await app.organizations();
    await made;
    assert.equal(server.state.log.state.devices.get(record.id).active, false);
    assert.equal(app.model.screen, "orgs");
    assert.deepEqual(alerts(view()), []);
    assert.equal(app.model.notice, null);
  });

  test("leaving the organization while this browser is revoked still ends in the revoked screen", async () => {
    const { app, device, kv, view } = await opened();
    await click(view(), "Devices");
    ask(view, await deviceFingerprint(device));
    const made = click(view(), "Revoke this device");
    await app.organizations();
    await made;
    assert.equal(app.model.screen, "revoked");
    assert.equal(app.model.org.id, ORG);
    assert.equal(await kv.get("session"), undefined);
  });
});

describe("a revoked browser", () => {
  /** A browser whose device was revoked elsewhere, signed in again with its old keys. */
  async function revokedElsewhere({ pinned = true } = {}) {
    const context = await opened();
    const { api, app, device, kv, server } = context;
    await change(api, app.model.log, device, FACTS, { operation: "revoke_device", device: device.id });
    await kv.delete("session");
    if (!pinned) {
      await kv.delete(`genesis:${ORG}`);
    }
    server.state.cookie = true;
    await app.start();
    assert.equal(app.model.screen, "orgs");
    return context;
  }

  for (const pinned of [true, false]) {
    test(`says so ${pinned ? "with" : "without"} a pinned genesis instead of waiting for an approval`, async () => {
      const { app, server, view } = await revokedElsewhere({ pinned });
      await click(view(), "Open");
      assert.equal(app.model.screen, "revoked");
      assert.match(text(view()), /revoked in store, or your membership there ended/);
      assert.deepEqual(server.state.enrolled, []);
      await click(view(), "Organizations");
      assert.equal(app.model.screen, "orgs");
    });
  }

  test("says so without reading the log, which the server refuses to a removed member", async () => {
    const { app, server, view } = await revokedElsewhere();
    const before = server.paths().length;
    await click(view(), "Open");
    assert.equal(app.model.screen, "revoked");
    const asked = server.paths().slice(before);
    assert.ok(asked.includes(`POST /v1/orgs/${ORG}/enrollments`), asked.join());
    assert.ok(!asked.some((path) => path.startsWith(`GET /v1/orgs/${ORG}/log`)), asked.join());
  });

  test("a verified log holding the device as revoked decides, whatever the server says of the enrollment", async () => {
    const { app, device, server, view } = await revokedElsewhere();
    server.on(`GET /v1/orgs/${ORG}/enrollments/${device.id}`, () => ({ pending: true, active: false }));
    await click(view(), "Open");
    assert.equal(app.model.screen, "revoked");
  });

  test("new keys enroll again under a new identifier once the person signs in", async () => {
    const { api, app, device, kv, server, view } = await revokedElsewhere();
    const pins = [`genesis:${ORG}`, "server-key", `pin:${ORG}:${STORE}`];
    const before = await Promise.all(pins.map((key) => kv.get(key)));
    assert.ok(before.every((value) => value !== undefined));
    await click(view(), "Open");
    await click(view(), "Create new device keys");
    assert.equal(app.model.screen, "sign-in");
    assert.equal(server.state.token, null);
    assert.equal(await kv.get("session"), undefined);
    const renewed = await kv.get("device");
    assert.notEqual(renewed.id, device.id);
    assert.equal(renewed.label, device.label);
    assert.equal(app.device, renewed);
    assert.deepEqual(await Promise.all(pins.map((key) => kv.get(key))), before);

    server.state.cookie = true;
    await app.start();
    assert.deepEqual(b64(server.state.sessionKey), b64(renewed.signingPublic));
    assert.ok(api.session);
    await click(view(), "Open");
    assert.equal(app.model.screen, "pending");
    assert.deepEqual(server.state.enrolled.map(({ id }) => id), [renewed.id]);
  });
});

describe("access reviews", () => {
  const review = (decision = null) => ({
    id: "7".repeat(32),
    store: STORE,
    reviewers: [ADMIN],
    due: NOW + 86_400_000,
    created: NOW,
    created_by: ADMIN,
    items: [{ principal: { user: WRITER }, role: "writer", decision, decided_by: decision ? ADMIN : null }],
    complete: decision !== null,
  });

  test("a reviewer decides each grant", async () => {
    const { server, view } = await opened({ reviews: [review()] });
    server.on(`POST /v1/orgs/${ORG}/reviews/${"7".repeat(32)}/decisions`, (request, body) => {
      server.state.decisions.push(body);
      server.state.reviews = [review(body.decision)];
      return undefined;
    });
    await click(view(), "Access reviews");
    assert.ok(text(view()).includes(`Review of ${LABEL}`));
    await click(view(), "Revoke");
    assert.deepEqual(server.state.decisions, [{ principal: { user: WRITER }, decision: "revoke" }]);
    assert.ok(text(view()).includes("Revoke by Ada"));
  });

  test("shows that there are none", async () => {
    const { view } = await opened();
    await click(view(), "Access reviews");
    assert.ok(text(view()).includes("No access reviews."));
  });

  const TODAY = new Date(NOW).toISOString().slice(0, 10);
  const TOMORROW = new Date(NOW + DAY).toISOString().slice(0, 10);
  const END_OF_TOMORROW = Date.parse(TOMORROW) + DAY;
  const field = (tree, name) => findAll(tree, (node) => node.attributes.name === name)[0];
  const entered = { store: STORE, [`reviewer:${WRITER}`]: true, [`reviewer:${READER}`]: false, due: TOMORROW };

  async function openedReviews(operations = [], options = {}, extra) {
    const context = await openedAfter(operations, options, extra);
    await click(context.view(), "Access reviews");
    return context;
  }

  test("an admin opens a review and sees it listed for the day they chose", async () => {
    const { app, server, view } = await openedReviews();
    assert.equal(field(view(), "due").attributes.min, TODAY);
    assert.deepEqual(findAll(field(view(), "store"), (node) => node.tag === "option").map(text), [LABEL]);
    assert.deepEqual(
      findAll(view(), (node) => node.tag === "label" && findAll(node, (input) => input.attributes.type === "checkbox").length > 0).map((node) => text(node).trim()),
      ["Ada", "Grace", "linus@example.com"],
    );
    const first = submit(view(), entered);
    await submit(view(), entered);
    await first;
    assert.deepEqual(server.state.openedReviews, [{ store: STORE, reviewers: [WRITER], due: END_OF_TOMORROW }]);
    const day = t.utcDay(Date.parse(TOMORROW));
    assert.ok(text(view()).includes(t("review-title", { store: LABEL, date: day })));
    assert.ok(text(view()).includes(t("review-opened", { store: LABEL, date: day })));
    assert.equal(app.model.busy, false);
    assert.equal(field(view(), `reviewer:${WRITER}`).attributes.checked, false);
  });

  test("what cannot be a review is refused before it is sent, and stays in the form", async () => {
    const { server, view } = await openedReviews();
    for (const [change, message] of [
      [{ [`reviewer:${WRITER}`]: false }, "review-reviewers-required"],
      [{ due: "" }, "review-due-invalid"],
      [{ due: "2027-02-29" }, "review-due-invalid"],
      [{ due: new Date(NOW - DAY).toISOString().slice(0, 10) }, "review-due-past"],
    ]) {
      const values = { ...entered, ...change };
      await submit(view(), values);
      assert.deepEqual(alerts(view()), [t(message)]);
      assert.equal(field(view(), "due").attributes.value, values.due);
      assert.equal(field(view(), `reviewer:${WRITER}`).attributes.checked, values[`reviewer:${WRITER}`]);
    }
    assert.deepEqual(server.state.openedReviews, []);
    await submit(view(), { ...entered, due: TODAY });
    assert.equal(server.state.openedReviews[0].due, Date.parse(TODAY) + DAY);
  });

  test("the server's refusals are worded and leave the form as it was", async () => {
    const { app, server, view } = await openedReviews();
    for (const [status, code, message] of [
      [403, "forbidden", "review-open-forbidden"],
      [400, "bad_request", "review-open-invalid"],
      [404, "unknown_store", "review-open-unknown-store"],
      [402, "plan_lapsed", "plan-lapsed"],
    ]) {
      server.on(`POST /v1/orgs/${ORG}/reviews`, () => errorResponse(status, code, "refused"));
      await submit(view(), entered);
      assert.deepEqual(alerts(view()), [t(message)]);
      assert.equal(app.model.busy, false);
      assert.equal(field(view(), `reviewer:${WRITER}`).attributes.checked, true);
    }
  });

  test("a store admin opens reviews, through a team as well, while the grant lasts", async () => {
    const demoted = [setRole(WRITER, "admin"), setRole(ADMIN, "member")];
    const viaTeam = [
      createTeam,
      { operation: "set_team_member", team: TEAM, user: ADMIN, member: true },
      grantStore({ team: TEAM }, "admin", NOW + DAY),
      grantStore({ user: WRITER }, "admin"),
      grantStore({ user: ADMIN }, "reader"),
      ...demoted,
    ];
    assert.ok(field((await openedReviews(demoted)).view(), "due"));
    const { api, view } = await openedReviews(viaTeam);
    assert.ok(field(view(), "due"));
    api.now = () => NOW + 2 * DAY;
    await click(view(), "Members");
    await click(view(), "Access reviews");
    assert.equal(field(view(), "due"), undefined);
  });

  test("nobody else sees the form, nor anybody while the list is unavailable", async () => {
    const reader = [grantStore({ user: WRITER }, "admin"), grantStore({ user: ADMIN }, "reader"), setRole(WRITER, "admin"), setRole(ADMIN, "member")];
    const { view } = await openedReviews(reader);
    assert.ok(text(view()).includes("No access reviews."));
    assert.equal(field(view(), "due"), undefined);
    const refused = await openedReviews([], { forbid: new Set([`GET /v1/orgs/${ORG}/reviews`]) });
    assert.equal(field(refused.view(), "due"), undefined);
    assert.equal(alerts(refused.view()).length, 1);
  });
});

describe("connecting a device", () => {
  const COMMANDS = (fingerprint) => `pasejo server login ${ORIGIN}\npasejo org join ${ORIGIN} ${ORG} --fingerprint "${fingerprint}"`;
  const plan = (phase) => ({ ...NO_PLAN, plan: "team", status: "lapsed", phase, lapsed_at: NOW - 1, disabled_from: NOW, deletable_from: NOW + 1 });

  test("each button copies exactly its value, and a refused clipboard leaves the values on screen", async () => {
    const { app, view } = await opened();
    await click(view(), "Connect a device");
    const fingerprint = orgFingerprint(unb64(app.model.log.fingerprintHash));
    const copied = [];
    app.copy = async (value) => copied.push(value);
    for (const label of ["Copy address", "Copy organization id", "Copy fingerprint", "Copy commands"]) {
      await click(view(), label);
      assert.ok(text(view()).includes(t("connect-copied")), label);
    }
    assert.deepEqual(copied, [ORIGIN, ORG, fingerprint, COMMANDS(fingerprint)]);

    app.copy = () => Promise.reject(new Error("denied"));
    await click(view(), "Copy commands");
    assert.match(alerts(view()).join(), /did not allow copying\. Select the text/);
    assert.deepEqual(connectValues(view()), [ORIGIN, ORG, fingerprint]);
    assert.deepEqual(connectCommands(view()), [COMMANDS(fingerprint)]);
  });

  test("a member who is no admin sees the values and the commands", async () => {
    const { view } = await opened({ user: READER });
    await click(view(), "Connect a device");
    assert.equal(connectValues(view()).length, 3);
    assert.equal(connectCommands(view()).length, 1);
  });

  test("a member of a disabled organization sees the values without commands", async () => {
    const { app, view } = await opened({ user: READER, plan: plan("disabled") });
    assert.equal(app.model.plan, null);
    await click(view(), "Connect a device");
    assert.equal(connectValues(view()).length, 3);
    assert.deepEqual(connectCommands(view()), []);
    assert.ok(text(view()).includes(t("connect-plan")));
  });

  test("says what happens to the new device by the organization's approval setting", async () => {
    const { app, view } = await opened();
    await click(view(), "Connect a device");
    const manual = t("connect-approval-manual", { tab: "Pending actions" });
    assert.ok(text(view()).includes(manual));
    assert.ok(!text(view()).includes(t("connect-approval-automatic")));
    app.model.log.state.settings = { ...app.model.log.state.settings, device_approval: "automatic" };
    app.set({});
    assert.ok(!text(view()).includes(manual));
    assert.ok(text(view()).includes(t("connect-approval-automatic")));
  });

  test("a lapsed or disabled organization shows the values without commands", async () => {
    for (const phase of ["lapsed", "disabled"]) {
      const { view } = await opened({ plan: plan(phase) });
      await click(view(), "Connect a device");
      assert.equal(connectValues(view()).length, 3, phase);
      assert.deepEqual(connectCommands(view()), [], phase);
      assert.ok(text(view()).includes(t("connect-plan")), phase);
    }
  });

  test("the confirm screen names where to find the fingerprint to compare with", async () => {
    const { app, view } = await setup();
    await app.start();
    await click(view(), "Open");
    assert.equal(app.model.screen, "confirm");
    assert.match(text(view()), /under Connect a device in the console .* or with pasejo server status/);
  });
});

describe("integrations", () => {
  test("a SCIM token is shown once, listed without its secret and revoked", async () => {
    const context = await opened();
    const { server, view } = context;
    await click(view(), "Integrations");
    assert.ok(text(view()).includes("No SCIM tokens."));
    await click(view(), "Create token");
    assert.ok(text(view()).includes("pasejo-scim-secret-1"));
    assert.ok(text(view()).includes("never shows it again"));
    let copied = null;
    context.app.copy = async (value) => {
      copied = value;
    };
    await click(view(), "Copy");
    assert.equal(copied, "pasejo-scim-secret-1");
    await click(view(), "Members");
    await click(view(), "Integrations");
    assert.ok(!text(view()).includes("pasejo-scim-secret-1"));
    assert.ok(text(view()).includes("1".repeat(32)));
    await click(view(), "Revoke");
    assert.deepEqual(server.state.scimTokens, []);
    assert.ok(text(view()).includes("Token revoked."));
    assert.ok(text(view()).includes("No SCIM tokens."));
  });

  test("the audit webhook is set, changed, rotated and removed, its secret shown only when generated", async () => {
    const { server, view } = await opened();
    await click(view(), "Integrations");
    assert.ok(text(view()).includes("The organization has no audit webhook."));
    await submit(view(), { url: " https://audit.example.com/hook " });
    assert.equal(server.state.webhook.url, "https://audit.example.com/hook");
    assert.ok(text(view()).includes("whsec-first"));
    await submit(view(), { url: "https://audit.example.com/other" });
    assert.ok(text(view()).includes("the signing secret stays the same"));
    assert.ok(text(view()).includes("https://audit.example.com/other"));
    await click(view(), "Rotate secret");
    assert.ok(text(view()).includes("whsec-second"));
    assert.ok(!text(view()).includes("whsec-first"));
    await click(view(), "Hide");
    assert.ok(!text(view()).includes("whsec-second"));
    await click(view(), "Remove webhook");
    assert.equal(server.state.webhook, null);
    assert.ok(text(view()).includes("The organization has no audit webhook."));
  });

  test("a member who is no admin sees the server's refusal", async () => {
    const { view } = await opened({ forbid: new Set([`GET /v1/orgs/${ORG}/scim-tokens`, `GET /v1/orgs/${ORG}/webhook`]) });
    await click(view(), "Integrations");
    assert.deepEqual(alerts(view()), ["You may not see this.", "You may not see this."]);
  });
});

describe("invitations", () => {
  const OLD = { id: "a".repeat(32), created_by: WRITER, created: NOW - 5, expires: NOW + 1000, revoked: false };
  const LIST = `GET /v1/orgs/${ORG}/invitations`;
  const CREATE = `POST /v1/orgs/${ORG}/invitations`;

  test("a new one is shown once with what to pass on, and copied as token or message", async () => {
    const context = await opened({ passkeys: true });
    const { app, server, view } = context;
    const copied = [];
    app.copy = async (value) => void copied.push(value);
    await click(view(), "Integrations");
    assert.ok(text(view()).includes("No invitations."));
    await click(view(), "Create invitation");
    assert.deepEqual(alerts(view()), []);
    assert.ok(text(view()).includes(`expires on ${t.date(NOW + 7 * 86_400_000)}`));
    await click(view(), "Copy");
    await click(view(), "Copy message");
    assert.equal(copied[0], "pasejo-invite-1");
    const fingerprint = orgFingerprint(unb64(server.state.log.genesisHash));
    assert.ok(copied[1].includes(`pasejo org join https://pasejo.example ${ORG} --fingerprint "${fingerprint}" --invitation pasejo-invite-1`));
    assert.ok(copied[1].includes("https://pasejo.example/auth/signup?invitation=pasejo-invite-1"));
    assert.ok(text(view()).includes(copied[1]));

    await click(view(), "Members");
    await click(view(), "Integrations");
    assert.ok(!text(view()).includes("pasejo-invite-1"));
    assert.ok(text(view()).includes("1".repeat(32)));
    await click(view(), "Create token");
    assert.equal(buttons(view()).filter((node) => text(node) === "Copy message").length, 0);
  });

  test("only open ones are revoked", async () => {
    const used = { ...OLD, id: "b".repeat(32), used: NOW - 1, used_by: READER };
    const expired = { ...OLD, id: "c".repeat(32), expires: NOW };
    const { server, view } = await opened({ invitations: [{ ...OLD }, used, expired] });
    await click(view(), "Integrations");
    const row = (id) => rows(view()).find((node) => text(node).includes(id));
    assert.match(text(row(used.id)), /Used by linus@example.com/);
    assert.match(text(row(expired.id)), /Expired/);
    assert.equal(buttons(row(used.id)).length + buttons(row(expired.id)).length, 0);
    await clickInRow(view(), OLD.id, "Revoke");
    assert.equal(server.state.invitations[0].revoked, true);
    assert.match(text(view()), /Invitation revoked\./);
    assert.equal(buttons(row(OLD.id)).length, 0);
  });

  test("one used in the meantime is shown as such instead of revoked", async () => {
    const { server, view } = await opened({ invitations: [{ ...OLD }] });
    await click(view(), "Integrations");
    Object.assign(server.state.invitations[0], { used: NOW, used_by: READER });
    await clickInRow(view(), OLD.id, "Revoke");
    assert.deepEqual(alerts(view()), ["The invitation was used or revoked in the meantime."]);
    assert.match(text(view()), /Used by linus@example.com/);
  });

  test("a server without invitations says so and offers none", async () => {
    const { server, view } = await opened({ invitations: null });
    await click(view(), "Integrations");
    assert.match(text(view()), /does not offer invitations yet/);
    assert.deepEqual(alerts(view()), []);
    assert.equal(buttons(view()).filter((node) => text(node) === "Create invitation").length, 0);
    assert.ok(server.paths().includes(LIST));
  });

  test("a refused creation names the reason", async () => {
    const { server, view } = await opened();
    await click(view(), "Integrations");
    const answers = [
      ["forbidden", 403, "Only admins with an active device create invitations."],
      ["plan_limit", 402, t("plan-limit")],
      ["unavailable", 503, "This server does not offer invitations yet."],
    ];
    for (const [code, status, expected] of answers) {
      server.on(CREATE, () => new Response(JSON.stringify({ code, message: code }), { status }));
      await click(view(), "Create invitation");
      assert.deepEqual(alerts(view()), [expected]);
    }
  });

  test("a server that cannot be reached is an error, not a missing offer", async () => {
    const { api, server, view } = await opened();
    await click(view(), "Integrations");
    api.fetch = (url, init) => (url.endsWith("/invitations") ? Promise.reject(new Error("offline")) : server.fetch(url, init));
    await click(view(), "Create invitation");
    assert.deepEqual(alerts(view()), [t("error", { message: "offline" })]);
  });

  test("a member sees no invitations and the console asks for none", async () => {
    const { server, view } = await opened({ user: WRITER });
    await click(view(), "Integrations");
    assert.ok(!text(view()).includes("Invitations"));
    assert.ok(!server.paths().includes(LIST));
  });
});

describe("the audit log", () => {
  test("verifies the hash chain before showing events", async () => {
    const { view } = await opened({ events: vectors.audit.events });
    await click(view(), "Audit log");
    await click(view(), "Load and verify");
    assert.match(text(view()), new RegExp(`Verified ${vectors.audit.events.length} events`));
    assert.ok(text(view()).includes("object.read"));
  });

  test("names the periods in which offline reads went unrecorded", async () => {
    const { app, view } = await opened({ events: vectors.audit.events });
    await click(view(), "Audit log");
    await click(view(), "Load and verify");
    assert.ok(!text(view()).includes("Offline reads"));
    app.model.log.offlineReadPeriods = () => [
      { from: 1_700_000_000_000, until: 1_700_086_400_000 },
      { from: 1_710_000_000_000, until: null },
    ];
    app.set({});
    const body = text(view());
    assert.match(body, /Offline reads were allowed from .+ until .+\. Reads from offline copies in that time/);
    assert.match(body, /Offline reads have been allowed since .+\. Reads from offline copies appear here only/);
  });

  test("shows nothing of a tampered chain", async () => {
    const events = structuredClone(vectors.audit.events);
    events[2].detail = "changed";
    const { view } = await opened({ events });
    await click(view(), "Audit log");
    await click(view(), "Load and verify");
    assert.match(alerts(view()).join(), /Verification failed/);
    assert.ok(!text(view()).includes("object.read"));
  });

  test("refuses a checkpoint naming a log head this browser never saw", async () => {
    const checkpoints = [{ seq: vectors.audit.checkpoint_payload.seq, checkpoint: vectors.audit.checkpoint }];
    const { view } = await opened({ events: vectors.audit.events, checkpoints });
    await click(view(), "Audit log");
    await click(view(), "Load and verify");
    assert.match(alerts(view()).join(), /log head this client never saw/);
  });

  test("says so while no audit tree head includes the chain", async () => {
    const { view, kv } = await opened({ events: vectors.audit.events });
    await click(view(), "Audit log");
    await click(view(), "Load and verify");
    assert.ok(text(view()).includes("The server has signed no audit tree head that includes this chain yet."));
    assert.equal(await kv.get(`audit-tree:${ORG}`), undefined);
  });

  test("anchors the chain in the latest audit tree head and pins it", async () => {
    const events = vectors.audit.events;
    const context = await opened({ events });
    await context.server.signTree([leafOf(ORG, events.at(-1)), ...OTHER_LEAVES]);
    await click(context.view(), "Audit log");
    await click(context.view(), "Load and verify");
    assert.ok(text(context.view()).includes(`The chain up to event ${events.length} is part of audit tree head 1.`), alerts(context.view()).join());
    const pin = await context.kv.get(`audit-tree:${ORG}`);
    assert.deepEqual([pin.tree, pin.leaf], [1, [events.length, events.at(-1).hash]]);
  });

  test("follows the tree heads since the pinned one as the chain grows", async () => {
    const events = vectors.audit.events;
    const context = await opened({ events: events.slice(0, 4) });
    await context.server.signTree([leafOf(ORG, events[3]), ...OTHER_LEAVES]);
    await click(context.view(), "Audit log");
    await click(context.view(), "Load and verify");
    context.server.state.events = events;
    await context.server.signTree([leafOf(ORG, events[4]), ...OTHER_LEAVES]);
    await context.server.signTree([leafOf(ORG, events[5]), ...OTHER_LEAVES]);
    await click(context.view(), "Load and verify");
    assert.ok(text(context.view()).includes("The chain up to event 6 is part of audit tree head 3."), alerts(context.view()).join());
    const fetched = context.server.requests.filter((request) => request.path === "/v1/audit/trees").map((request) => request.query);
    assert.deepEqual(fetched, ["?since=1&until=3"]);
    assert.equal((await context.kv.get(`audit-tree:${ORG}`)).tree, 3);
  });

  /** Loads the audit log once against a tree holding the full chain, then applies `change` and loads it again. */
  async function againstPin(change) {
    const events = vectors.audit.events;
    const context = await opened({ events });
    await context.server.signTree([leafOf(ORG, events.at(-1)), ...OTHER_LEAVES]);
    await click(context.view(), "Audit log");
    await click(context.view(), "Load and verify");
    assert.ok(text(context.view()).includes("audit tree head 1."), alerts(context.view()).join());
    await change(context.server, events);
    await click(context.view(), "Load and verify");
    return context;
  }

  test("refuses a tree head that rolls the chain back behind the pinned one", async () => {
    const { view } = await againstPin((server, events) => server.signTree([leafOf(ORG, events[4]), ...OTHER_LEAVES]));
    assert.match(alerts(view()).join(), /Verification failed.*rolled the chain back/);
    assert.ok(!text(view()).includes("object.read"));
  });

  test("refuses a tree head that omits the pinned chain", async () => {
    const { view } = await againstPin((server) => server.signTree(OTHER_LEAVES));
    assert.match(alerts(view()).join(), /Verification failed.*omits the chain/);
  });

  test("refuses a forged inclusion proof", async () => {
    const { view } = await againstPin(async (server, events) => {
      await server.signTree([leafOf(ORG, events.at(-1)), ...OTHER_LEAVES]);
      server.state.tamperProof = (proof) => ({ ...proof, path: [b64(new Uint8Array(32).fill(0xee)), ...proof.path.slice(1)] });
    });
    assert.match(alerts(view()).join(), /Verification failed.*inclusion proof does not match/);
  });

  test("refuses a tree head that names events the server withholds", async () => {
    const events = vectors.audit.events;
    const context = await opened({ events: events.slice(0, 4) });
    await context.server.signTree([leafOf(ORG, events.at(-1)), ...OTHER_LEAVES]);
    await click(context.view(), "Audit log");
    await click(context.view(), "Load and verify");
    assert.match(alerts(context.view()).join(), /Verification failed.*withholds events/);
    assert.equal(await context.kv.get(`audit-tree:${ORG}`), undefined);
  });

  test("tells members without access who reads it", async () => {
    const { view } = await opened({ forbid: new Set([`GET /v1/orgs/${ORG}/audit/checkpoints`]) });
    await click(view(), "Audit log");
    await click(view(), "Load and verify");
    assert.match(alerts(view()).join(), /Only admins and auditors/);
  });
});

describe("rendering", () => {
  test("every shown tree carries text only, never markup from the server", async () => {
    const actions = [{ action: "join-member", user: "a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5", name: "<img src=x onerror=alert(1)>", email: "x@example.com" }];
    const { view } = await opened({ actions });
    await click(view(), "Pending actions");
    assert.ok(text(view()).includes("<img src=x onerror=alert(1)>"));
    assert.equal(findAll(view(), (node) => node.tag === "img").length, 0);
  });
});

const LOG = `POST /v1/orgs/${ORG}/log`;
const PROPOSALS = `${LOG}/proposals`;

/** Makes `operation` as this browser's device behind the open console's back. */
const elsewhere = ({ server, api, device }, operation) => change(api, server.state.log.clone(), device, FACTS, operation);

const posted = ({ server }) => server.requests.filter((request) => [LOG, PROPOSALS].includes(`${request.method} ${request.path}`));

/** The items of the lists of changes shown. */
const changesShown = (tree) => findAll(tree, (node) => node.attributes.class === "changes").flatMap((list) => findAll(list, (node) => node.tag === "li").map(text));

const NOTHING_CHANGES = t("refusal-unchanged");

describe("settings", () => {
  test("an admin changes one setting after reviewing it, and only that one", async () => {
    const context = await opened();
    const { server, view } = context;
    await click(view(), "Settings");
    await fill(view(), { auto_join: "yes" });
    assert.deepEqual(changesShown(view()), ["Auto-join: no → yes"]);
    assert.equal(findAll(view(), (node) => node.tag === "form").length, 0);
    assert.equal(posted(context).length, 0);

    // The second click finds no review to confirm.
    const { confirmReview } = context.app.handlers;
    await Promise.all([confirmReview(), confirmReview()]);
    assert.deepEqual(alerts(view()), []);
    assert.match(text(view()), /Done\./);
    assert.equal(posted(context).length, 1);
    const { kind, body } = postedEntry(posted(context)[0]);
    assert.equal(kind, "org.settings");
    assert.deepEqual(body.settings, { device_approval: "manual", two_admin: false, auto_join: true });
    assert.equal(server.state.log.state.settings.auto_join, true);

    await fill(view());
    assert.ok(text(view()).includes(NOTHING_CHANGES), "the form shows the new value");
    assert.equal(posted(context).length, 1);
  });

  test("cancelling sends nothing and keeps the choice, which another tab drops", async () => {
    const context = await opened();
    const { app, view } = context;
    await click(view(), "Settings");
    await fill(view(), { offline_reads: "yes" });
    await click(view(), "Cancel");
    assert.deepEqual(changesShown(view()), []);
    await fill(view());
    assert.deepEqual(changesShown(view()), ["Offline reads: no → yes"]);
    await click(view(), "Members");
    await app.handlers.confirmReview();
    await click(view(), "Settings");
    await fill(view());
    assert.ok(text(view()).includes(NOTHING_CHANGES));
    assert.equal(posted(context).length, 0);
  });

  test("every warning is shown before anything is sent", async () => {
    const context = await opened();
    const { view } = context;
    await click(view(), "Settings");
    await fill(view(), { device_approval: "automatic", two_admin: "yes", offline_reads: "yes", pq_wrappings: "yes" });
    const shown = text(view());
    for (const warning of [t("org-automatic-approval"), t("org-offline-reads"), t("warning-classic-devices", { count: 4 }), t("warning-no-second-admin"), t("change-second-admin")]) {
      assert.ok(shown.includes(warning), warning);
    }
    assert.equal(posted(context).length, 0);
  });

  test("a change nobody could co-sign is made again once another admin can sign", async () => {
    const first = await opened();
    const { server, view } = first;
    const propose = async () => {
      await click(view(), "Settings");
      await fill(view(), { two_admin: "yes" });
      const warned = text(view()).includes(t("warning-no-second-admin"));
      await click(view(), "Confirm");
      assert.match(text(view()), /Proposed; another admin co-signs it/);
      return warned;
    };
    assert.equal(await propose(), true);
    await elsewhere(first, { operation: "set_role", user: WRITER, role: "admin" });
    await first.app.refreshLog();
    assert.equal(await propose(), false);
    const [stale, again] = posted(first).map(postedEntry).filter(({ kind }) => kind === "org.settings");
    assert.equal(stale.seq, server.state.log.state.nextSeq - 1, "the appointment took the first proposal's place");
    assert.equal(again.seq, server.state.log.state.nextSeq);
  });

  test("a second admin reads the old and new values on the proposal and co-signs it", async () => {
    const first = await opened();
    await elsewhere(first, { operation: "set_role", user: WRITER, role: "admin" });
    await click(first.view(), "Settings");
    await fill(first.view(), { two_admin: "yes" });
    // The first admin's log was one entry short, and nobody could co-sign.
    assert.ok(text(first.view()).includes(t("warning-no-second-admin")));
    await click(first.view(), "Confirm");
    assert.deepEqual(alerts(first.view()), [t("change-moved")]);
    assert.ok(!text(first.view()).includes(t("warning-no-second-admin")));
    assert.equal(posted(first).length, 1, "only the role change");
    await click(first.view(), "Confirm");
    assert.match(text(first.view()), /Proposed; another admin co-signs it/);
    assert.equal(first.server.state.log.state.settings.two_admin, false);

    const { server } = first;
    Object.assign(server.state, { user: WRITER, cookie: true });
    const id = "02".repeat(16);
    const second = await opened({}, { server, device: { ...(await strangerDevice(31, WRITER)).device, id, ...(await deviceKeys(id, vectorKey(2))) } });
    await click(second.view(), "Pending actions");
    assert.deepEqual(changesShown(second.view()), ["Second admin: no → yes"]);
    await click(second.view(), "Co-sign");
    assert.deepEqual(alerts(second.view()), []);
    assert.equal(server.state.log.state.settings.two_admin, true);
    await click(second.view(), "Settings");
    assert.ok(text(second.view()).includes(t("settings-two-admin-on")));
  });

  test("a conflict keeps another admin's change to a different setting", async () => {
    const context = await opened();
    const { server, view } = context;
    server.state.compete = { operation: "change_settings", settings: { offline_reads: true } };
    await click(view(), "Settings");
    await fill(view(), { auto_join: "yes" });
    await click(view(), "Confirm");
    assert.deepEqual(alerts(view()), []);
    const { settings } = server.state.log.state;
    assert.deepEqual([settings.auto_join, settings.offline_reads], [true, true]);
  });

  test("a change somebody else made meanwhile is not made again", async () => {
    const context = await opened();
    const { view } = context;
    await click(view(), "Settings");
    await fill(view(), { auto_join: "yes" });
    await elsewhere(context, { operation: "change_settings", settings: { auto_join: true } });
    await click(view(), "Confirm");
    assert.deepEqual(alerts(view()), [NOTHING_CHANGES]);
    assert.equal(posted(context).length, 1);
  });

  test("the operator's stricter value is named, and its refusal says which setting", async () => {
    const context = await opened({ operatorPolicy: { offline_reads: { scope: "client", value: false }, device_approval: { scope: "client", value: "compared" } } });
    const { server, view } = context;
    await click(view(), "Settings");
    assert.ok(text(view()).includes(t("setting-operator", { value: t("approval-compared") })));
    server.state.refuseOnce = { status: 403, code: "policy", message: "the server's operator requires a stricter value", policy: "offline_reads" };
    await fill(view(), { offline_reads: "yes" });
    await click(view(), "Confirm");
    assert.deepEqual(alerts(view()), [t("change-operator-stricter", { key: "Offline reads" })]);
    await fill(view());
    assert.deepEqual(changesShown(view()), ["Offline reads: no → yes"], "the refused choice stays in the form");
  });

  test("a classic recovery recipient is named as what stands in the way", async () => {
    const context = await opened();
    await elsewhere(context, { operation: "set_recovery", recipient: "age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p" });
    const { app, view } = context;
    await app.refreshLog();
    await click(view(), "Settings");
    await fill(view(), { pq_wrappings: "yes" });
    assert.deepEqual(alerts(view()), [t("change-classic-recovery")]);
    assert.equal(app.model.review, null);
  });

  test("anybody else reads the values without a form", async () => {
    const { view } = await opened({ user: READER });
    await click(view(), "Settings");
    assert.match(text(view()), /Auto-join/);
    assert.match(text(view()), /manual/);
    assert.equal(findAll(view(), (node) => ["form", "select"].includes(node.tag)).length, 0);
  });
});

describe("the recovery recipient", () => {
  const { postQuantum, classic, ssh, plugin } = RECIPIENTS;
  const setRecovery = (recipient) => ({ operation: "set_recovery", recipient });
  const recoveryOf = ({ server }) => server.state.log.state.recovery;
  const typed = (tree) => findAll(tree, (node) => node.tag === "textarea")[0].attributes.value;

  /** An open Recovery tab after `operations`. */
  async function recoveryTab(...operations) {
    const context = await opened();
    for (const operation of operations) {
      await elsewhere(context, operation);
    }
    await context.app.refreshLog();
    context.server.requests.length = 0;
    await click(context.view(), "Recovery");
    return context;
  }

  test("an admin sets it after reviewing it in full, and learns who hands out the keys", async () => {
    const context = await recoveryTab();
    const { app, view } = context;
    assert.ok(text(view()).includes(t("recovery-none")));
    await fill(view(), { recipient: `  ${postQuantum}\n` });
    assert.deepEqual(changesShown(view()), [`Current recipient: none`, `New recipient: ${postQuantum}`]);
    assert.ok(text(view()).includes(t("recovery-effect-first")));
    assert.ok(!text(view()).includes(t("recovery-classic")));
    assert.equal(posted(context).length, 0);

    // The second click finds no review to confirm.
    await Promise.all([app.handlers.confirmReview(), app.handlers.confirmReview()]);
    assert.deepEqual(alerts(view()), []);
    assert.equal(posted(context).length, 1);
    assert.deepEqual(postedEntry(posted(context)[0]).body, { recipient: postQuantum });
    assert.equal(recoveryOf(context), postQuantum);
    assert.equal(app.model.notice.text, `${t("action-done")} ${t("recovery-effect-first")}`);
    assert.ok(text(view()).includes(t("recovery-kind-post-quantum")));
    assert.equal(typed(view()), "");
    assert.ok(!context.server.paths().includes(`GET /v1/orgs/${ORG}/actions`));
  });

  test("it is replaced and removed with what each means for the stores", async () => {
    const context = await recoveryTab(setRecovery(classic));
    const { view } = context;
    assert.ok(text(view()).includes(classic) && text(view()).includes(t("recovery-kind-classic")));
    await fill(view(), { recipient: postQuantum });
    assert.deepEqual(changesShown(view()), [`Current recipient: ${classic}`, `New recipient: ${postQuantum}`]);
    assert.ok(text(view()).includes(t("recovery-effect-replace")));
    await click(view(), "Confirm");
    assert.equal(recoveryOf(context), postQuantum);

    await click(view(), "Remove recovery recipient");
    assert.deepEqual(changesShown(view()), [`Current recipient: ${postQuantum}`, "New recipient: none"]);
    assert.ok(text(view()).includes(t("recovery-effect-remove")));
    await click(view(), "Cancel");
    assert.equal(recoveryOf(context), postQuantum);
    await click(view(), "Remove recovery recipient");
    await click(view(), "Confirm");
    assert.equal(recoveryOf(context), null);
    assert.equal(buttons(view()).filter((node) => text(node) === "Remove recovery recipient").length, 0);
  });

  test("a recipient that is mistyped, unchanged or for the CLI is refused and stays in the form", async () => {
    const context = await recoveryTab(setRecovery(postQuantum));
    const { view } = context;
    for (const [recipient, expected] of [
      [`${classic.slice(0, -1)}q`, "recovery-invalid"],
      [`${classic.slice(0, 30)}\n${classic.slice(30)}`, "recovery-invalid"],
      ["age1hello, this is not a key", "recovery-invalid"],
      ["", "recovery-invalid"],
      [postQuantum, "recovery-unchanged"],
      [ssh, "recovery-cli-only"],
      [plugin, "recovery-cli-only"],
    ]) {
      await fill(view(), { recipient });
      assert.deepEqual(alerts(view()), [t(expected)], recipient);
      assert.equal(typed(view()), recipient);
    }
    assert.equal(posted(context).length, 0);
  });

  test("a pasted secret key is told apart, kept nowhere and sent nowhere", async () => {
    const context = await recoveryTab();
    const { app, view, shown, server } = context;
    const secret = "AGE-SECRET-KEY-1QYQSZQGPQYQSZQGPQYQSZQGPQYQSZQGPQYQSZQGPQYQSZQGPQY";
    await fill(view(), { recipient: "age1typo" });
    for (const pasted of [secret, secret.toLowerCase(), `# public key: ${classic}\n${secret}\n`]) {
      await fill(view(), { recipient: pasted });
      assert.deepEqual(alerts(view()), [t("recovery-secret")]);
      assert.equal(typed(view()), "");
    }
    const kept = JSON.stringify([shown, app.model.typed, app.model.notice, app.model.review, server.requests]).toLowerCase();
    assert.ok(!kept.includes(secret.toLowerCase().slice(16)));
    assert.equal(server.requests.length, 0);
  });

  test("a classic key takes a confirmation of its own", async () => {
    const context = await recoveryTab();
    const { app, view } = context;
    await fill(view(), { recipient: classic });
    assert.ok(text(view()).includes(t("recovery-classic")));
    assert.ok(!buttons(view()).some((node) => text(node) === "Confirm"));
    await app.handlers.confirmReview();
    assert.equal(posted(context).length, 0);
    await click(view(), "Use this classic key anyway");
    assert.equal(posted(context).length, 0);
    await click(view(), "Confirm");
    assert.equal(recoveryOf(context), classic);
  });

  test("a classic key is refused where only post-quantum keys are allowed", async () => {
    const context = await recoveryTab({ operation: "change_settings", settings: { pq_wrappings: true } });
    const { view } = context;
    assert.ok(text(view()).includes(t("recovery-post-quantum-only")));
    await fill(view(), { recipient: classic });
    assert.deepEqual(alerts(view()), [t("recovery-classic-refused")]);
  });

  test("a recipient somebody else set meanwhile is reviewed again", async () => {
    const context = await recoveryTab();
    const { view } = context;
    await fill(view(), { recipient: postQuantum });
    await elsewhere(context, setRecovery(classic));
    await click(view(), "Confirm");
    assert.deepEqual(alerts(view()), [t("change-moved")]);
    assert.deepEqual(changesShown(view()), [`Current recipient: ${classic}`, `New recipient: ${postQuantum}`]);
    assert.equal(recoveryOf(context), classic);
  });

  test("a second admin reads both recipients in full before co-signing", async () => {
    const context = await recoveryTab(setRecovery(postQuantum));
    const { server, view } = context;
    const writer = (await keyedDevice("02".repeat(16), 2));
    await server.record({ operation: "set_role", user: WRITER, role: "admin" });
    await server.record({ operation: "change_settings", settings: { two_admin: true } }, writer);
    await context.app.refreshLog();
    await click(view(), "Recovery");
    assert.ok(text(view()).includes(t("settings-two-admin-on")));
    await fill(view(), { recipient: classic });
    assert.ok(text(view()).includes(t("change-second-admin")));
    await click(view(), "Use this classic key anyway");
    await click(view(), "Confirm");
    assert.match(text(view()), /Proposed; another admin co-signs it/);
    assert.ok(!text(view()).includes(t("recovery-effect-replace")));

    await click(view(), "Pending actions");
    assert.deepEqual(changesShown(view()), [`Current recipient: ${postQuantum}`, `New recipient: ${classic}`]);
    assert.ok(text(view()).includes(t("recovery-classic")));
  });

  test("a member reads it without controls", async () => {
    const context = await recoveryTab(setRecovery(postQuantum));
    Object.assign(context.server.state, { user: READER, cookie: true });
    const { view } = await opened({}, { server: context.server });
    await click(view(), "Recovery");
    assert.ok(text(view()).includes(postQuantum));
    assert.equal(findAll(view(), (node) => ["form", "textarea"].includes(node.tag)).length, 0);
    assert.equal(buttons(view()).filter((node) => text(node) === "Remove recovery recipient").length, 0);
  });
});

describe("the organization archive", () => {
  const FILE = `pasejo-${ORG}.json`;

  /** An open Recovery tab whose saved files are kept in `saved`. */
  async function archiveTab(options = {}) {
    const context = await opened(options);
    context.saved = [];
    context.app.save = (name, chunks) => context.saved.push({ name, text: fromUtf8(concat(...chunks)) });
    await click(context.view(), "Recovery");
    return context;
  }

  test("is saved as the server sent it, once per click", async () => {
    const { app, server, view, saved } = await archiveTab();
    server.requests.length = 0;
    await Promise.all([app.handlers.downloadArchive(), app.handlers.downloadArchive()]);
    assert.deepEqual(server.paths(), [`GET /v1/orgs/${ORG}/export`]);
    assert.deepEqual(saved, [{ name: FILE, text: archiveOf(server.state.serverKey) }]);
    assert.deepEqual(alerts(view()), []);
    assert.ok(text(view()).includes(t("archive-saved", { name: FILE })));
    const [button] = buttons(view()).filter((node) => text(node) === "Download archive");
    assert.equal(button.attributes.disabled, false);
  });

  test("shows and copies the import key of the pinned server key", async () => {
    const { app, server, view } = await archiveTab();
    const { key } = server.state.serverKey;
    assert.ok(text(view()).includes(key));
    const copied = [];
    app.copy = async (value) => copied.push(value);
    await click(view(), "Copy import key");
    assert.deepEqual(copied, [key]);
    assert.ok(text(view()).includes(t("archive-key-copied")));
  });

  test("is not saved when it cannot be, and the tab says why", async () => {
    const context = await archiveTab();
    const { server, view, saved } = context;
    const refusal = (status, code) => () => new Response(JSON.stringify({ code, message: "no" }), { status });
    const other = { ...server.state.serverKey, key: b64(await publicKey(vectorKey(9))) };
    for (const [archive, expected] of [
      [() => new Response(archiveOf(other)), t("archive-other-key")],
      [() => new Response("<html></html>"), t("archive-invalid")],
      [() => new Response("", { headers: { "content-length": String(256 * 1024 * 1024 + 1) } }), t("archive-too-large", { limit: t.bytes(256 * 1024 * 1024) })],
      [refusal(403, "forbidden"), t("archive-forbidden")],
      [refusal(409, "conflict"), t("archive-conflict")],
      [refusal(503, "unavailable"), t("archive-unoffered")],
    ]) {
      server.state.archive = archive;
      await click(view(), "Download archive");
      assert.deepEqual(alerts(view()), [expected]);
    }
    context.app.api.fetch = () => Promise.reject(new Error("offline"));
    await click(view(), "Download archive");
    assert.equal(alerts(view()).length, 1);
    assert.notEqual(alerts(view())[0], t("archive-unoffered"));
    assert.deepEqual(saved, []);
  });

  test("is dropped when the person left the organization or signed out meanwhile", async () => {
    for (const leave of [(app) => app.handlers.back(), (app) => app.handlers.signOut()]) {
      const { app, server, view, saved } = await archiveTab();
      let answer;
      const asked = new Promise((resolve) => {
        server.state.archive = () => {
          resolve();
          return new Promise((respond) => (answer = respond));
        };
      });
      const download = app.handlers.downloadArchive();
      await asked;
      assert.ok(text(view()).includes(t("archive-running")));
      await leave(app);
      const { screen } = app.model;
      answer(new Response(archiveOf(server.state.serverKey)));
      await download;
      assert.deepEqual(saved, []);
      assert.equal(app.model.screen, screen);
      assert.ok(!app.model.notice);
    }
  });

  test("can be saved while the organization is disabled", async () => {
    const { view, saved } = await archiveTab({ plan: { ...NO_PLAN, plan: "team", status: "lapsed", phase: "disabled", lapsed_at: NOW - 1, disabled_from: NOW, deletable_from: NOW + 1 } });
    await click(view(), "Download archive");
    assert.deepEqual(alerts(view()), []);
    assert.equal(saved.length, 1);
  });

  test("is for admins only", async () => {
    const { view } = await archiveTab({ user: READER });
    assert.ok(!text(view()).includes(t("archive-title")));
  });
});

describe("policies", () => {
  test("shows each policy in force with who set it, and the changes", async () => {
    const { app, api, device, view } = await opened({ operatorPolicy: { clipboard_clear_seconds: { scope: "client", value: 30 } } });
    await change(api, app.model.log, device, FACTS, {
      operation: "set_policy",
      set: { clipboard_allowed: { scope: "client", value: false }, min_client_version: { scope: "client", value: "2026.12.7" } },
    });
    await click(view(), "← Organizations");
    await click(view(), "Open");
    await click(view(), "Policies");
    const shown = text(view());
    assert.match(shown, /clipboard_allowed\s*no\s*entry 11 by [0-9a-f]{32}, /);
    assert.match(shown, /clipboard_clear_seconds\s*30\s*the server's operator/);
    assert.match(shown, /min_client_version\s*2026\.12\.7/);
    assert.match(shown, /unlock_max_seconds\s*not set\s*default/);
    assert.match(shown, /clipboard_allowed set to no; min_client_version set to 2026\.12\.7/);
  });

  test("hides the store names once the unlock period ends and unwraps them again on request", async () => {
    const timers = [];
    const { app, view } = await opened(
      { operatorPolicy: { unlock_max_seconds: { scope: "client", value: 60 } } },
      { schedule: (step, ms) => timers.push({ step, ms }) },
    );
    assert.deepEqual(timers.map((timer) => timer.ms), [60_000]);
    await click(view(), "Stores");
    assert.match(text(view()), new RegExp(LABEL));
    timers.shift().step();
    assert.equal(app.model.namesLocked, true);
    assert.doesNotMatch(text(view()), new RegExp(LABEL));
    assert.match(text(view()), /unlock period ended/);
    await click(view(), "Show store names");
    assert.equal(app.model.namesLocked, false);
    assert.match(text(view()), new RegExp(LABEL));
    assert.deepEqual(timers.map((timer) => timer.ms), [60_000]);
  });

  test("keeps the store names without an unlock period", async () => {
    const timers = [];
    await opened({}, { schedule: (step, ms) => timers.push({ step, ms }) });
    assert.deepEqual(timers, []);
  });
});

describe("changing policies", () => {
  const setPolicy = (set) => ({ operation: "set_policy", set });
  const client = (value) => ({ scope: "client", value });
  const removeButton = (tree, key) => buttons(tree).find((node) => node.attributes["aria-label"] === `Remove: ${key}`);
  const policiesOf = (server) => Object.fromEntries([...server.state.log.state.policy].map(([key, { scope, value }]) => [key, [scope, value]]));

  test("an admin sets policies of every kind in one entry and removes one", async () => {
    const context = await opened();
    const { server, view } = context;
    await click(view(), "Policies");
    await fill(view(), {
      unlock_max_seconds: "60",
      key_protection: "verified",
      clipboard_allowed: "no",
      approval_compare: "yes",
      min_client_version: "2026.12.20",
      allowed_networks: "10.0.0.0/8\n2001:db8::/32",
      attestation_required: "none",
    });
    assert.deepEqual(changesShown(view()), [
      'allowed_networks: not set → ["10.0.0.0/8","2001:db8::/32"]',
      "approval_compare: not set → yes",
      "attestation_required: not set → none",
      "clipboard_allowed: not set → no",
      "key_protection: not set → verified",
      "min_client_version: not set → 2026.12.20",
      "unlock_max_seconds: not set → 60",
    ]);
    assert.ok(text(view()).includes(t("warning-short-devices", { count: 3 })));
    assert.equal(posted(context).length, 0);
    await click(view(), "Confirm");
    assert.deepEqual(alerts(view()), []);
    assert.equal(posted(context).length, 1);
    assert.deepEqual(policiesOf(server), {
      allowed_networks: ["server", ["10.0.0.0/8", "2001:db8::/32"]],
      approval_compare: ["client", true],
      attestation_required: ["server", "none"],
      clipboard_allowed: ["client", false],
      key_protection: ["client", "verified"],
      min_client_version: ["client", "2026.12.20"],
      unlock_max_seconds: ["client", 60],
    });
    assert.match(text(view()), /approval_compare\s*yes\s*entry 11 by/);

    await removeButton(view(), "clipboard_allowed").attributes.on.click();
    assert.deepEqual(changesShown(view()), ["clipboard_allowed: no → not set"]);
    await click(view(), "Confirm");
    assert.equal(server.state.log.state.policy.has("clipboard_allowed"), false);
    assert.equal(removeButton(view(), "clipboard_allowed"), undefined);
  });

  test("a policy the console does not know can be removed", async () => {
    const context = await setup();
    const { server, app, view } = context;
    await app.start();
    // core.wasm drafts no unknown client key, so the log gets one signed by hand.
    const entry = { org: ORG, seq: 11, prev: server.state.log.head, time: 1200, author: context.device.id, kind: "org.policy", body: { set: { org_future: client(7) } } };
    const payload = utf8(JSON.stringify(entry));
    const envelope = { payload, signatures: [{ device: context.device.id, signature: await sign(Context.LogEntry, payload, signerOf(context.device)) }] };
    await server.state.log.append(envelope);
    server.state.envelopes.push(envelopeJson(envelope));
    await click(view(), "Open");
    await click(view(), "The fingerprints match");
    await click(view(), "Policies");
    assert.ok(text(view()).includes(t("policy-remove-lifts")));
    await removeButton(view(), "org_future").attributes.on.click();
    assert.deepEqual(changesShown(view()), ["org_future: 7 → not set"]);
    await click(view(), "Confirm");
    assert.deepEqual(alerts(view()), []);
    assert.equal(server.state.log.state.policy.size, 0);
    assert.ok(!text(view()).includes(t("policy-remove-lifts")));
  });

  test("the form refuses a release newer than the server's and a cleared policy, and keeps what was typed", async () => {
    const context = await opened();
    await elsewhere(context, setPolicy({ unlock_max_seconds: client(600) }));
    const { app, view } = context;
    await app.refreshLog();
    await click(view(), "Policies");
    await fill(view(), { min_client_version: "2099.1.1", export_allowed: "no" });
    assert.deepEqual(alerts(view()), [t("policy-version-newer", { version: "2026.12.20" })]);
    await fill(view(), { min_client_version: "", unlock_max_seconds: "" });
    assert.deepEqual(alerts(view()), [t("policy-clear-remove", { key: "unlock_max_seconds" })]);
    await fill(view(), { unlock_max_seconds: "600" });
    assert.deepEqual(changesShown(view()), ["export_allowed: not set → no"]);
    assert.equal(posted(context).length, 1);
  });

  test("a log that moved before the confirmation is reviewed again", async () => {
    const context = await opened();
    const { server, view } = context;
    await click(view(), "Policies");
    await fill(view(), { unlock_max_seconds: "60" });
    await elsewhere(context, setPolicy({ unlock_max_seconds: client(600), export_allowed: client(false) }));
    await click(view(), "Confirm");
    assert.deepEqual(alerts(view()), [t("change-moved")]);
    assert.deepEqual(changesShown(view()), ["unlock_max_seconds: 600 → 60"]);
    assert.equal(posted(context).length, 1);
    await click(view(), "Confirm");
    assert.deepEqual(policiesOf(server), { export_allowed: ["client", false], unlock_max_seconds: ["client", 60] });
  });

  test("a change keeps the deadline of the store names, and a shorter period moves it", async () => {
    let at = NOW;
    const timers = [];
    const context = await opened(
      { operatorPolicy: { unlock_max_seconds: { scope: "client", value: 60 } } },
      { schedule: (step, ms) => timers.push(ms), now: () => at },
    );
    const { app, view } = context;
    await click(view(), "Policies");
    at += 20_000;
    await fill(view(), { export_allowed: "no" });
    await click(view(), "Confirm");
    assert.deepEqual(timers, [60_000, 40_000]);
    await fill(view(), { unlock_max_seconds: "30" });
    await click(view(), "Confirm");
    assert.deepEqual(timers, [60_000, 40_000, 10_000]);
    assert.equal(app.model.namesLocked, false);

    at += 5_000;
    await fill(view(), { unlock_max_seconds: "10" });
    await click(view(), "Confirm");
    assert.deepEqual(alerts(view()), []);
    assert.equal(app.model.namesLocked, true);
    assert.equal(app.model.labels.size, 0);
    assert.equal(timers.length, 3);

    // Changes made while the names are locked arm nothing; opening them starts a new period.
    await fill(view(), { export_allowed: "yes" });
    await click(view(), "Confirm");
    assert.equal(timers.length, 3);
    await click(view(), "Stores");
    await click(view(), "Show store names");
    assert.deepEqual(timers.slice(3), [10_000]);
  });

  test("a co-signature keeps the deadline of the store names", async () => {
    let at = NOW;
    const timers = [];
    const first = await opened();
    const { server } = first;
    await elsewhere(first, setPolicy({ unlock_max_seconds: client(60) }));
    await elsewhere(first, { operation: "set_role", user: WRITER, role: "admin" });
    await elsewhere(first, { operation: "change_settings", settings: { two_admin: true } });
    const id = "02".repeat(16);
    const keys = { ...(await strangerDevice(31, WRITER)).device, id, ...(await deviceKeys(id, vectorKey(2))) };
    Object.assign(server.state, { user: WRITER, cookie: true });
    const { view } = await opened({}, { server, device: keys, schedule: (step, ms) => timers.push(ms), now: () => at });
    await click(view(), "Pending actions");
    at += 50_000;
    await click(view(), "Co-sign");
    assert.deepEqual(alerts(view()), []);
    assert.deepEqual(timers, [60_000, 10_000]);
  });

  test("leaving the tab during a confirmation that moved leaves no button disabled and says where to go", async () => {
    const context = await opened();
    const { app, view } = context;
    await click(view(), "Policies");
    await fill(view(), { unlock_max_seconds: "60" });
    await elsewhere(context, setPolicy({ unlock_max_seconds: client(600) }));
    const confirming = click(view(), "Confirm");
    await click(view(), "Members");
    await confirming;
    assert.deepEqual(alerts(view()), [t("change-moved-away", { tab: "Policies" })]);
    assert.equal(app.model.review, null);
    assert.ok(buttons(view()).some((node) => text(node) === "Change role"));
    assert.deepEqual(buttons(view()).filter((node) => node.attributes.disabled).map(text), []);
    assert.equal(posted(context).length, 1);
  });

  test("a new unlock period holds at once, set or co-signed", async () => {
    const timers = [];
    const schedule = (step, ms) => timers.push(ms);
    const first = await opened({}, { schedule });
    await click(first.view(), "Policies");
    await fill(first.view(), { unlock_max_seconds: "60" });
    await click(first.view(), "Confirm");
    assert.deepEqual(timers, [60_000]);

    const { server } = first;
    await elsewhere(first, { operation: "set_role", user: WRITER, role: "admin" });
    await elsewhere(first, { operation: "change_settings", settings: { two_admin: true } });
    const id = "02".repeat(16);
    const keys = { ...(await strangerDevice(31, WRITER)).device, id, ...(await deviceKeys(id, vectorKey(2))) };
    Object.assign(server.state, { user: WRITER, cookie: true });
    const second = await opened({}, { server, device: keys });
    await click(second.view(), "Pending actions");
    await click(second.view(), "Co-sign");
    await change(second.api, server.state.log.clone(), keys, FACTS, setPolicy({ unlock_max_seconds: client(30) }));

    Object.assign(server.state, { user: ADMIN, cookie: true });
    const third = await opened({}, { server, schedule });
    await click(third.view(), "Pending actions");
    assert.deepEqual(changesShown(third.view()), ["unlock_max_seconds: 60 → 30"]);
    timers.length = 0;
    await click(third.view(), "Co-sign");
    assert.deepEqual(alerts(third.view()), []);
    assert.deepEqual(timers, [30_000]);
  });

  test("each refusal says what is wrong with the change", async () => {
    const { server, view } = await opened();
    await click(view(), "Policies");
    await fill(view(), { unlock_max_seconds: "5" });
    assert.deepEqual(alerts(view()), [t("change-invalid-value", { key: "unlock_max_seconds" })]);
    await fill(view(), { unlock_max_seconds: "" });

    const policy = (key) => ({ status: 403, code: "policy", message: "refused", policy: key });
    const looser = (key) => t("change-operator-stricter", { key });
    let values = { unlock_max_seconds: "" };
    for (const [change, answer, expected] of [
      [{ attestation_required: "hardware", allowed_networks: "nowhere", export_allowed: "yes" }, { status: 400, code: "rejected", message: "refused" }, t("change-server-value", { keys: "allowed_networks, attestation_required" })],
      [{ allowed_networks: "10.0.0.0/8" }, policy("allowed_networks"), t("change-own-address")],
      [{ export_allowed: "yes" }, policy("export_allowed"), looser("export_allowed")],
      [{ approval_compare: "no" }, policy("device_approval"), looser("approval_compare")],
      [{ export_allowed: "yes" }, policy("min_client_version"), t("policy-forbidden", { policy: "min_client_version" })],
      [{ export_allowed: "yes" }, { status: 402, code: "plan_lapsed", message: "refused" }, t("plan-lapsed")],
    ]) {
      values = { ...Object.fromEntries(Object.keys(values).map((key) => [key, ""])), ...change };
      await fill(view(), values);
      server.state.refuseOnce = answer;
      await click(view(), "Confirm");
      assert.deepEqual(alerts(view()), [expected]);
    }
    assert.equal(server.state.log.state.policy.size, 0);
  });

  test("a refusal of the key itself is worded too", () => {
    const operation = setPolicy({ org_future: client(1) });
    const refused = (refusal) => changeErrorText(t, new Refused(refusal, "org_future", "refused"), operation);
    assert.equal(refused("unknown_policy_key"), t("change-unknown-key", { key: "org_future" }));
    assert.equal(refused("invalid_policy_key"), t("change-invalid-key", { key: "org_future" }));
  });

  test("a member who is no admin sees the policies, no form and no Remove", async () => {
    const context = await opened();
    await elsewhere(context, setPolicy({ approval_compare: client(true) }));
    Object.assign(context.server.state, { user: READER, cookie: true });
    const { view } = await opened({}, { server: context.server });
    await click(view(), "Policies");
    assert.match(text(view()), /approval_compare\s*yes/);
    assert.equal(findAll(view(), (node) => node.tag === "form").length, 0);
    assert.equal(removeButton(view(), "approval_compare"), undefined);
  });
});

describe("the plan", () => {
  const DAY = 86_400_000;
  const PLAN = {
    ...NO_PLAN,
    plan: "team",
    status: "active",
    updated: NOW - 90 * DAY,
    limits: { seats: 3, devices_per_person: 5, stores: 10, storage_bytes: 1024 ** 3 },
  };
  const lapsed = (days, phase) => {
    const lapsed_at = NOW - days * DAY;
    return { ...PLAN, status: "lapsed", phase, lapsed_at, disabled_from: lapsed_at + 7 * DAY, deletable_from: lapsed_at + 37 * DAY };
  };
  const PLAN_PATH = `GET /v1/orgs/${ORG}/plan`;
  const tabNames = (tree) => findAll(tree, (node) => String(node.attributes.class ?? "").split(" ").includes("tab")).map(text);
  const cells = (tree) => findAll(tree, (node) => node.tag === "tr").slice(1).map((row) => row.children.map(text));

  test("an admin reads the plan's limits and what is used of them", async () => {
    const { view } = await opened({ plan: PLAN });
    assert.doesNotMatch(text(view()), /overdue|lapsed/);
    await click(view(), "Plan");
    assert.match(text(view()), /Plan: team The plan is active\./);
    assert.deepEqual(cells(view()), [
      ["Seats", "3", "3", "limit reached"],
      ["Most devices of one person", "2", "5", ""],
      ["Stores", "1", "10", ""],
      ["Storage", "1.5\u00a0KiB", "1\u00a0GiB", ""],
    ]);
    assert.deepEqual(alerts(view()), []);
  });

  test("an organization without a plan record reads as unlimited", async () => {
    const { view } = await opened();
    await click(view(), "Plan");
    assert.match(text(view()), /No plan: this server sets the organization no limits/);
    assert.deepEqual(cells(view()).map((row) => row[2]), Array(4).fill("unlimited"));
  });

  test("a plan the catalog lacks explains its zero limits", async () => {
    const { view } = await opened({ plan: { ...PLAN, unknown_plan: true, limits: { seats: 0, devices_per_person: 0, stores: 0, storage_bytes: 0 } } });
    await click(view(), "Plan");
    assert.match(alerts(view()).join(), /catalog does not contain this plan/);
    assert.deepEqual(cells(view()).map((row) => row[3]), Array(4).fill(""));
  });

  test("users at the device limit are named", async () => {
    const usage = { ...PLAN.usage, devices_per_person: { most: 5, at_limit: [WRITER] } };
    const { view } = await opened({ plan: { ...PLAN, usage } });
    await click(view(), "Plan");
    assert.match(text(view()), /At the device limit: Grace/);
  });

  test("an overdue payment and a lapsed subscription are announced outside the tab", async () => {
    const due = await opened({ plan: { ...PLAN, status: "past_due", phase: "past_due" } });
    assert.equal(due.app.model.tab, "members");
    assert.match(text(due.view()), /A payment for this organization is overdue\. Nothing is restricted yet\./);

    const plan = lapsed(2, "lapsed");
    const { view } = await opened({ plan });
    await click(view(), "Devices");
    assert.ok(text(view()).includes(t("plan-phase-lapsed", { lapsed: t.date(plan.lapsed_at), disabled: t.date(plan.disabled_from), deletable: t.date(plan.deletable_from) })));
  });

  test("an admin opens a disabled organization, reads its plan and reaches the billing portal", async () => {
    const plan = lapsed(8, "disabled");
    const kv = memoryStore();
    const first = await opened({ plan, billingPortal: true }, { kv });
    const again = await setup({ plan, billingPortal: true, cookie: false }, { kv });
    again.server.state.token = first.server.state.token;
    again.server.state.sessionKey = first.server.state.sessionKey;
    await again.app.start();
    await click(again.view(), "Open");
    for (const { app, server, view } of [first, again]) {
      assert.equal(app.model.screen, "org", alerts(view()).join());
      assert.ok(text(view()).includes(t("plan-phase-disabled", { lapsed: t.date(plan.lapsed_at), disabled: t.date(plan.disabled_from), deletable: t.date(plan.deletable_from) })));
      assert.deepEqual(alerts(view()), []);
      assert.ok(buttons(view()).some((node) => text(node) === "Manage billing"));
      await click(view(), "Plan");
      assert.equal(cells(view())[0][2], "3");
      const refused = server.paths().filter((path) => path.includes(ORG) && !path.endsWith("/log") && path !== PLAN_PATH);
      assert.deepEqual(refused, [`GET /v1/orgs/${ORG}/enrollments/${app.device.id}`]);
    }
  });

  test("a browser that asked to join before still opens a disabled organization", async () => {
    const context = await opened();
    await context.kv.put(`enrolled:${ORG}`, context.device.id);
    context.server.state.plan = lapsed(8, "disabled");
    await context.app.organizations();
    await click(context.view(), "Open");
    assert.equal(context.app.model.screen, "org", alerts(context.view()).join());
    assert.match(text(context.view()), /The organization is disabled since/);
  });

  test("a disabled organization names its state to a device it does not know and enrolls nothing", async () => {
    const { device } = await strangerDevice();
    const { app, server, view } = await setup({ plan: lapsed(8, "disabled") }, { device });
    await app.start();
    await click(view(), "Open");
    assert.equal(app.model.screen, "failure");
    assert.deepEqual(alerts(view()), [t("plan-disabled")]);
    assert.ok(!server.paths().includes(`POST /v1/orgs/${ORG}/enrollments`));
  });

  test("anyone but an admin gets no tab and no notice, and asks for no plan", async () => {
    const { server, view } = await opened({ user: READER, plan: { ...PLAN, status: "past_due", phase: "past_due" } });
    assert.ok(!tabNames(view()).includes("Plan"));
    assert.ok(tabNames(view()).includes("Policies"));
    assert.doesNotMatch(text(view()), /overdue/);
    assert.ok(!server.paths().includes(PLAN_PATH));
  });

  test("a member of a disabled organization still learns why nothing loads", async () => {
    const { view } = await opened({ user: READER, plan: lapsed(8, "disabled") });
    assert.deepEqual(alerts(view()), [t("plan-disabled")]);
  });

  test("a failing plan request leaves the organization open and shows in its tab", async () => {
    const { app, server, view } = await opened({ forbid: new Set([PLAN_PATH]) });
    assert.deepEqual(alerts(view()), []);
    await click(view(), "Plan");
    assert.equal(app.model.screen, "org");
    assert.deepEqual(alerts(view()), ["You may not see this."]);
    server.state.forbid.clear();
    await click(view(), "Plan");
    assert.deepEqual(alerts(view()), []);
    assert.equal(cells(view()).length, 4);
  });

  test("the tab shows the figures after a device approval", async () => {
    const { record } = await strangerDevice(44, WRITER);
    const enrollment = { device: record, fingerprint: "", requested: NOW, user_name: "Grace", user_email: "grace@example.com" };
    const { server, view } = await opened({ plan: PLAN, actions: [{ action: "approve-device", enrollment }] });
    await click(view(), "Pending actions");
    server.state.actions = [];
    await submit(view(), { fingerprint: await recordFingerprint(parseRecord(record)) });
    assert.equal(server.state.log.state.devices.get(record.id)?.active, true, alerts(view()).join());
    server.state.plan = { ...PLAN, usage: { ...PLAN.usage, devices_per_person: { most: 4, at_limit: [] } } };
    await click(view(), "Plan");
    assert.equal(cells(view())[1][1], "4");
  });

  test("an answer that arrives after the organization was left changes nothing", async () => {
    const { app, server, view } = await opened({ plan: PLAN });
    let answer;
    server.on(PLAN_PATH, () => new Promise((resolve) => (answer = resolve)));
    const reading = click(view(), "Plan");
    while (!answer) {
      await new Promise((resolve) => setImmediate(resolve));
    }
    await app.organizations();
    answer(PLAN);
    await reading;
    assert.equal(app.model.screen, "orgs");
    assert.equal(app.model.plan, undefined);
  });
});

describe("billing", () => {
  test("an admin leaves for the customer portal the server opens", async () => {
    const context = await opened({ billingPortal: true });
    const navigated = [];
    context.app.navigate = (location) => navigated.push(location);
    assert.match(text(context.view()), /customer portal/);
    await click(context.view(), "Manage billing");
    assert.deepEqual(navigated, ["https://customer-portal.paddle.com/cpl_1?action=overview"]);
    assert.ok(context.server.paths().includes(`POST /v1/orgs/${ORG}/billing/portal`));
  });

  test("no portal is offered on a server without one or to anyone but an admin", async () => {
    const plain = await opened();
    assert.doesNotMatch(text(plain.view()), /Manage billing/);
    const billed = await opened({ billingPortal: true });
    billed.app.set({ user: READER });
    assert.doesNotMatch(text(billed.view()), /Manage billing/);
  });

  test("an organization no subscription pays for says so and goes nowhere", async () => {
    const context = await opened({ billingPortal: true, portal: null });
    const navigated = [];
    context.app.navigate = (location) => navigated.push(location);
    await click(context.view(), "Manage billing");
    assert.deepEqual(navigated, []);
    assert.deepEqual(alerts(context.view()), ["No subscription pays for this organization."]);
  });

  test("a portal link that is not https is never opened", async () => {
    const context = await opened({ billingPortal: true, portal: { overview: "javascript:alert(1)" } });
    const navigated = [];
    context.app.navigate = (location) => navigated.push(location);
    await click(context.view(), "Manage billing");
    assert.deepEqual(navigated, []);
    assert.deepEqual(alerts(context.view()), ["The customer portal could not be opened. Try again later."]);
  });
});

describe("the account's audit log", () => {
  const { events, checkpoint } = vectors.audit.account;
  const SERVED = { accountEvents: events, accountCheckpoints: [{ seq: events.length, checkpoint }] };
  const OPEN = "Account audit log";

  async function onAccount(options = {}) {
    const context = await setup({ ...SERVED, ...options });
    await context.app.start();
    await click(context.view(), OPEN);
    assert.equal(context.app.model.screen, "account");
    return context;
  }

  test("opens from the organization list, the start screen and an organization, and leads back", async () => {
    const list = await onAccount();
    await click(list.view(), "← Organizations");
    assert.equal(list.app.model.screen, "orgs");
    const start = await onAccount({ orgs: [] });
    await click(start.view(), "← Organizations");
    assert.equal(start.app.model.screen, "start");
    const { app, view } = await opened(SERVED);
    await click(view(), OPEN);
    assert.equal(app.model.screen, "account");
  });

  test("shows the verified events newest first with address and client", async () => {
    const { server, view } = await onAccount();
    await server.signTree([leafOf(`account:${ADMIN}`, events.at(-1)), OTHER_LEAVES[1]]);
    await click(view(), "Load and verify");
    assert.deepEqual(alerts(view()), []);
    assert.ok(text(view()).includes("Verified 3 events and 1 checkpoints."));
    assert.ok(text(view()).includes("The chain up to event 3 is part of audit tree head 1."));
    const cells = findAll(view(), (node) => node.tag === "tr").map((row) => findAll(row, (node) => node.tag === "td").map(text)).slice(1);
    assert.deepEqual(cells.map((row) => row[1]), ["audit.read", "auth.session", "auth.device"]);
    assert.deepEqual(cells[0].slice(2), ["2001:db8::1", "pasejo/1.0 (Linux)", "ok", "2 events"]);
  });

  test("a server without the routes shows a notice instead of a failure", async () => {
    const unavailable = await onAccount({ accountAudit: false });
    await click(unavailable.view(), "Load and verify");
    const missing = await onAccount();
    missing.server.on("GET /v1/me/audit/checkpoints", () => new Response(JSON.stringify({ code: "not_found", message: "no" }), { status: 404 }));
    await click(missing.view(), "Load and verify");
    for (const { view } of [unavailable, missing]) {
      assert.deepEqual(alerts(view()), []);
      assert.ok(text(view()).includes("This server does not offer the account's audit log."));
    }
  });

  test("a server that cannot be reached is a failure, not a missing offer", async () => {
    const { api, app, view } = await onAccount();
    api.fetch = () => Promise.reject(new TypeError("network down"));
    await click(view(), "Load and verify");
    assert.equal(app.model.accountAudit.state, "error");
    assert.match(alerts(view()).join(), /network down/);
  });

  test("a forged checkpoint is a failed verification", async () => {
    const forged = { ...checkpoint, server_signature: vectors.audit.checkpoint.server_signature };
    const { view } = await onAccount({ accountCheckpoints: [{ seq: events.length, checkpoint: forged }] });
    await click(view(), "Load and verify");
    assert.match(alerts(view()).join(), /Verification failed/);
  });

  test("a lost session returns to the sign-in screen", async () => {
    const { app, server, view } = await onAccount();
    server.state.token = null;
    await click(view(), "Load and verify");
    assert.equal(app.model.screen, "sign-in");
  });
});
