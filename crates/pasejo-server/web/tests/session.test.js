// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

import assert from "node:assert/strict";
import { describe, test } from "node:test";
import { Api, ApiError } from "../js/api.js";
import {
  browserName,
  claim,
  createDevice,
  deviceFingerprint,
  enrollmentRequest,
  hybridDevice,
  loadOrCreateDevice,
  signerOf,
  unsealSeed,
  unsealSigningSeed,
  withMlDsaKey,
} from "../js/devicekeys.js";
import { postQuantum, recordFingerprint } from "../js/device.js";
import { b64, unb64, utf8 } from "../js/encoding.js";
import { Context, hybridMessage, parseEnvelope, verify, verifyBy, verifyWith } from "../js/envelope.js";
import * as hpke from "../js/hpke.js";
import { proofMessage } from "../js/request.js";
import { MLDSA_PUBLIC_LEN, MLDSA_SIGNATURE_LEN, mlDsaPublicKey, mlkemPublicKey } from "../js/xwing.js";
import {
  append,
  appendFresh,
  auditEvents,
  bindSessionKeys,
  cosignProposal,
  fetchLog,
  proposals,
  recordSigningKey,
  serverKey,
  treeHeads,
} from "../js/session.js";
import { errorResponse, fakeFetch, memoryStore, signingKey } from "./helpers.js";
import { ADMIN, NOW, ORG, READER, WRITER, browserDevice, fakeServer } from "./server.js";

async function signedApi(server, device) {
  const api = new Api({ signingKey: device.signingKey, fetch: server.fetch, now: () => NOW });
  server.state.sessionKey = device.signingPublic;
  server.state.token = "token";
  api.session = { token: "token", expires: NOW + 1000, user: ADMIN };
  return api;
}

describe("the API", () => {
  test("signs the exact method, path, query and body bytes", async () => {
    const device = await browserDevice();
    const { fetch, requests } = fakeFetch({ "POST /v1/x": () => ({ ok: true }) });
    const api = new Api({ signingKey: device.signingKey, fetch, now: () => 1234 });
    api.session = { token: "secret", expires: 0, user: null };
    assert.deepEqual(await api.post("/v1/x?a=1", { b: "ü" }), { ok: true });
    const [request] = requests;
    assert.equal(request.headers.authorization, "Pasejo secret");
    assert.equal(request.headers["pasejo-timestamp"], "1234");
    assert.equal(request.headers["content-type"], "application/json");
    const message = await proofMessage("POST", "/v1/x?a=1", "1234", request.headers["pasejo-nonce"], utf8(request.body), "secret");
    assert.equal(await verify(Context.Request, message, device.signingPublic, unb64(request.headers["pasejo-proof"])), true);
    assert.equal(request.body, '{"b":"ü"}');
  });

  test("proves requests of a hybrid device with both halves, and with Ed25519 alone when asked", async () => {
    const device = await createDevice("Firefox console");
    const { fetch, requests } = fakeFetch({ "POST /v1/x": () => ({}) });
    const api = new Api({ signingKey: signerOf(device), fetch, now: () => 1234 });
    api.session = { token: "secret", expires: 0, user: null };
    await api.post("/v1/x", {});
    await api.request("POST", "/v1/x", {}, { classic: true });
    const message = async (request) =>
      proofMessage("POST", "/v1/x", "1234", request.headers["pasejo-nonce"], utf8(request.body), "secret");
    const hybrid = unb64(requests[0].headers["pasejo-proof"]);
    assert.equal(hybrid.length, MLDSA_SIGNATURE_LEN + 64);
    const keys = { ed25519: device.signingPublic, mlDsa: device.mlDsaPublic };
    assert.ok(
      await verifyWith(
        Context.Request,
        await message(requests[0]),
        keys,
        hybrid.subarray(MLDSA_SIGNATURE_LEN),
        hybrid.subarray(0, MLDSA_SIGNATURE_LEN),
      ),
    );
    const classic = unb64(requests[1].headers["pasejo-proof"]);
    assert.equal(classic.length, 64);
    assert.ok(await verify(Context.Request, await message(requests[1]), device.signingPublic, classic));
    assert.equal((await hybridMessage(Context.Request, utf8("m"))).length, 32 + 30 + 1 + 17 + 64);
  });

  test("uses a fresh nonce per request", async () => {
    const device = await browserDevice();
    const { fetch, requests } = fakeFetch({ "GET /v1/me": () => ({}) });
    const api = new Api({ signingKey: device.signingKey, fetch });
    api.session = { token: "t", expires: 0, user: null };
    await api.get("/v1/me");
    await api.get("/v1/me");
    assert.notEqual(requests[0].headers["pasejo-nonce"], requests[1].headers["pasejo-nonce"]);
  });

  test("refuses to send an authenticated request without a session", async () => {
    const { fetch, requests } = fakeFetch({});
    const api = new Api({ signingKey: null, fetch });
    await assert.rejects(api.get("/v1/me"), (error) => error instanceof ApiError && error.status === 401);
    assert.equal(requests.length, 0);
  });

  test("anonymous requests carry no credentials", async () => {
    const { fetch, requests } = fakeFetch({ "GET /v1/server": () => ({}) });
    const api = new Api({ signingKey: null, fetch });
    api.session = { token: "t" };
    await api.anonymous("GET", "/v1/server");
    assert.equal(requests[0].headers.authorization, undefined);
  });

  test("reports server errors with their code, and other failures plainly", async () => {
    const { fetch } = fakeFetch({
      "GET /v1/a": () => new Response(JSON.stringify({ code: "conflict", message: "taken", current_version: 4 }), { status: 409 }),
      "GET /v1/b": () => new Response("<html>bad gateway</html>", { status: 502 }),
      "GET /v1/c": () => new Response("not json", { status: 200 }),
      "GET /v1/d": () => new Response(null, { status: 204 }),
    });
    const api = new Api({ signingKey: null, fetch });
    await assert.rejects(api.anonymous("GET", "/v1/a"), { status: 409, code: "conflict", message: "taken", currentVersion: 4 });
    await assert.rejects(api.anonymous("GET", "/v1/b"), { status: 502, code: null, message: "<html>bad gateway</html>" });
    await assert.rejects(api.anonymous("GET", "/v1/c"), { code: "malformed" });
    assert.equal(await api.anonymous("GET", "/v1/d"), null);
  });

  test("a network failure is reported as unavailable", async () => {
    const api = new Api({ signingKey: null, fetch: async () => { throw new TypeError("offline"); } });
    await assert.rejects(api.anonymous("GET", "/v1/server"), { status: 0, code: "unavailable" });
  });

  test("never follows redirects and never caches", async () => {
    let init;
    const api = new Api({ signingKey: null, fetch: async (url, options) => { init = options; return new Response("{}"); } });
    await api.anonymous("GET", "/v1/server");
    assert.equal(init.redirect, "error");
    assert.equal(init.cache, "no-store");
    assert.equal(init.credentials, "same-origin");
  });
});

describe("device keys", () => {
  test("private keys cannot be exported", async () => {
    const device = await createDevice("Firefox console");
    assert.equal(device.signingKey.extractable, false);
    assert.equal(device.hpkeKey.extractable, false);
    await assert.rejects(globalThis.crypto.subtle.exportKey("pkcs8", device.signingKey));
    await assert.rejects(globalThis.crypto.subtle.exportKey("pkcs8", device.hpkeKey));
    assert.equal(device.signingPublic.length, 32);
    assert.match(device.id, /^[0-9a-f]{32}$/);
  });

  test("are X-Wing keys whose ML-KEM seed is sealed by a non-extractable key bound to the device", async () => {
    const device = await createDevice("Firefox console");
    assert.equal(device.hpkePublic.length, 1216);
    assert.ok(postQuantum("hpke", b64(device.hpkePublic)));
    assert.equal(device.sealKey.extractable, false);
    await assert.rejects(globalThis.crypto.subtle.exportKey("raw", device.sealKey));
    const seed = await unsealSeed(device);
    assert.equal(seed.length, 64);
    assert.deepEqual(await mlkemPublicKey(seed), device.hpkePublic.subarray(0, 1184));
    const x25519 = await hpke.publicOf(device.hpkeKey);
    assert.deepEqual(device.hpkePublic.subarray(1184), x25519);
    await assert.rejects(unsealSeed({ ...device, id: "0".repeat(32) }));
  });

  test("survive a structured clone, as IndexedDB stores them", async () => {
    const device = structuredClone(await createDevice("Firefox console"));
    assert.equal((await unsealSeed(device)).length, 64);
    assert.equal(device.hpkeKey.extractable, false);
  });

  test("are created once and then reused", async () => {
    const kv = memoryStore();
    const first = await loadOrCreateDevice(kv, "one");
    const second = await loadOrCreateDevice(kv, "two");
    assert.equal(second.id, first.id);
    assert.equal(second.label, "one");
  });

  test("enroll as an hpke device whose fingerprint matches its record", async () => {
    const device = await createDevice("Chrome console");
    const request = enrollmentRequest(device);
    assert.deepEqual(request, { id: device.id, kind: "hpke", recipient: b64(device.hpkePublic), label: "Chrome console" });
    const record = { ...request, user: ADMIN, signingKey: device.signingPublic, mlDsaKey: device.mlDsaPublic };
    assert.equal(await deviceFingerprint(device), await recordFingerprint(record));
  });

  test("sign hybrid with an ML-DSA seed sealed by a non-extractable key bound to the device", async () => {
    const device = structuredClone(await createDevice("Firefox console"));
    assert.ok(hybridDevice(device));
    assert.equal(device.mlDsaPublic.length, MLDSA_PUBLIC_LEN);
    assert.equal(device.mlDsaSealKey.extractable, false);
    await assert.rejects(globalThis.crypto.subtle.exportKey("raw", device.mlDsaSealKey));
    const seed = await unsealSigningSeed(device);
    assert.equal(seed.length, 32);
    assert.deepEqual(await mlDsaPublicKey(seed), device.mlDsaPublic);
    await assert.rejects(unsealSigningSeed({ ...device, id: "0".repeat(32) }));
    // The ML-KEM seed's key opens nothing of the signing seed.
    await assert.rejects(unsealSigningSeed({ ...device, mlDsaSealKey: device.sealKey }));

    const sealed = parseEnvelope(await claim(device, "web", "", NOW));
    const keys = { ed25519: device.signingPublic, mlDsa: device.mlDsaPublic };
    assert.equal(sealed.signatures[0].mlDsa.length, MLDSA_SIGNATURE_LEN);
    assert.ok(await verifyBy(sealed, Context.Token, device.id, keys));
    assert.equal(await verifyBy(sealed, Context.Token, device.id, device.signingPublic), false);
    const payload = JSON.parse(new TextDecoder().decode(sealed.payload));
    assert.equal(payload.ml_dsa_key, b64(device.mlDsaPublic));
  });

  test("a classic device gains an ML-DSA half once, on its next load", async () => {
    const created = await createDevice("Firefox console");
    const classic = { ...created, mlDsaPublic: undefined, mlDsaSealKey: undefined, mlDsaSeed: undefined };
    assert.equal(hybridDevice(classic), false);
    assert.equal(signerOf(classic), classic.signingKey);
    const kv = memoryStore();
    await kv.put("device", classic);
    const upgraded = await loadOrCreateDevice(kv, "unused");
    assert.ok(hybridDevice(upgraded));
    assert.equal(upgraded.id, classic.id);
    assert.equal(upgraded.signingKey, classic.signingKey);
    assert.deepEqual(await kv.get("device"), upgraded);
    assert.equal(await loadOrCreateDevice(kv, "unused"), upgraded);
    assert.equal(await withMlDsaKey(upgraded), upgraded);
  });

  test("name the browser from its user agent", () => {
    assert.equal(browserName("Mozilla/5.0 (X11; Linux x86_64; rv:145.0) Gecko/20100101 Firefox/145.0"), "Firefox");
    assert.equal(browserName("Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0 Safari/537.36 Edg/142.0"), "Edge");
    assert.equal(browserName("Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0 Safari/537.36"), "Chrome");
    assert.equal(browserName("Mozilla/5.0 (Macintosh) AppleWebKit/605.1.15 Version/18.0 Safari/605.1.15"), "Safari");
    assert.equal(browserName("curl/8"), "Browser");
  });
});

describe("the server key", () => {
  test("is pinned on first use", async () => {
    const server = await fakeServer();
    const api = new Api({ signingKey: null, fetch: server.fetch });
    const kv = memoryStore();
    const first = await serverKey(api, kv);
    assert.equal(b64(await kv.get("server-key")), b64(first.key));
    server.state.serverKey = b64(new Uint8Array(32).fill(1));
    await assert.rejects(serverKey(api, kv), /differs from the pinned one/);
  });
});

describe("the membership log", () => {
  test("continues a known log from its last entry", async () => {
    const server = await fakeServer();
    const api = await signedApi(server, await browserDevice());
    const log = await fetchLog(api, ORG);
    const again = await fetchLog(api, ORG, log);
    assert.equal(again.head, log.head);
    const continued = server.requests.at(-1);
    assert.equal(continued.query, `?since=${log.entries.length - 1}`);
  });

  test("refuses a log of another organization", async () => {
    const server = await fakeServer();
    const api = await signedApi(server, await browserDevice());
    const other = "e".repeat(32);
    server.on(`GET /v1/orgs/${other}/log`, () => ({ entries: server.state.envelopes }));
    await assert.rejects(fetchLog(api, other), /another organization/);
  });

  test("refuses an entry its own replay refuses, without sending it", async () => {
    const server = await fakeServer();
    const api = await signedApi(server, await browserDevice());
    const log = await fetchLog(api, ORG);
    await assert.rejects(append(api, log, await browserDevice(), "member.role", { user: ADMIN, role: "member" }));
    assert.ok(!server.paths().includes(`POST /v1/orgs/${ORG}/log`));
  });

  test("refetches once on conflict and gives up on a second", async () => {
    const server = await fakeServer({ conflictOnce: true });
    const device = await browserDevice();
    const api = await signedApi(server, device);
    const log = await fetchLog(api, ORG);
    const { log: after } = await appendFresh(api, log, device, "member.role", { user: READER, role: "auditor" });
    assert.equal(after.state.members.get(READER), "auditor");
    server.on(`POST /v1/orgs/${ORG}/log`, () => errorResponse(409, "conflict", "taken"));
    await assert.rejects(appendFresh(api, after, device, "member.role", { user: READER, role: "member" }), { code: "conflict" });
  });

  test("settings entries open and close the periods of offline reads", async () => {
    const server = await fakeServer();
    const device = await browserDevice();
    const api = await signedApi(server, device);
    let log = await fetchLog(api, ORG);
    assert.equal(log.state.settings.offline_reads, false);
    assert.deepEqual(log.offlineReadPeriods(), []);
    const settings = { ...log.state.settings, offline_reads: true };
    ({ log } = await append(api, log, device, "org.settings", { settings }));
    const opened = log.parsed.at(-1).time;
    assert.equal(log.state.settings.offline_reads, true);
    assert.equal(server.state.log.state.settings.offline_reads, true);
    assert.deepEqual(log.offlineReadPeriods(), [{ from: opened, until: null }]);
    ({ log } = await append(api, log, device, "org.settings", { settings: { ...settings, auto_join: true } }));
    assert.deepEqual(log.offlineReadPeriods(), [{ from: opened, until: null }]);
    ({ log } = await append(api, log, device, "org.settings", { settings: { ...settings, offline_reads: false } }));
    assert.deepEqual(log.offlineReadPeriods(), [{ from: opened, until: log.parsed.at(-1).time }]);
    assert.equal(server.state.log.offlineReadPeriods().length, 1);
  });

  test("an entry needing a second admin becomes a proposal that another admin co-signs", async () => {
    const server = await fakeServer();
    const device = await browserDevice();
    const api = await signedApi(server, device);
    let log = await fetchLog(api, ORG);
    ({ log } = await append(api, log, device, "member.role", { user: WRITER, role: "admin" }));
    const settings = { device_approval: "manual", two_admin: true, auto_join: false };

    const result = await append(api, log, device, "org.settings", { settings });
    assert.notEqual(result.proposal, null);
    assert.equal(result.log, log);
    assert.equal(server.state.log.state.settings.two_admin, false);

    const [proposal, ...rest] = await proposals(api, ORG);
    assert.deepEqual(rest, []);
    assert.equal(proposal.entry.kind, "org.settings");

    const reader = { id: "03".repeat(16), signingKey: await signingKey(new Uint8Array(32).fill(3)) };
    const posts = () => server.paths().filter((path) => path.endsWith("/cosign")).length;
    await assert.rejects(cosignProposal(api, log, reader, proposal));
    assert.equal(posts(), 0);

    const writer = { id: "02".repeat(16), signingKey: await signingKey(new Uint8Array(32).fill(2)) };
    const after = await cosignProposal(api, log, writer, proposal);
    assert.equal(posts(), 1);
    assert.equal(after.state.settings.two_admin, true);
    assert.equal(server.state.log.state.settings.two_admin, true);
  });
});

describe("audit pages", () => {
  test("follow the cursor until a short page", async () => {
    const events = Array.from({ length: 1203 }, (_, index) => ({ seq: index + 1 }));
    const server = await fakeServer({ events });
    const api = await signedApi(server, await browserDevice());
    const all = await auditEvents(api, `/v1/orgs/${ORG}/audit`, 0);
    assert.equal(all.length, 1203);
    assert.deepEqual(
      server.requests.filter((request) => request.path.endsWith("/audit")).map((request) => request.query),
      ["?since=0&limit=500", "?since=500&limit=500", "?since=1000&limit=500"],
    );
  });

  test("tree heads follow the cursor until it reaches the requested end", async () => {
    const server = await fakeServer();
    for (let count = 0; count < 5; count++) {
      await server.signTree([{ chain: ORG, seq: count + 1, hash: b64(new Uint8Array(32).fill(count)) }]);
    }
    server.on("GET /v1/audit/trees", (request) => {
      const params = new URLSearchParams(request.query);
      const since = Number(params.get("since"));
      const until = Number(params.get("until"));
      const heads = server.state.trees.slice(since, Math.min(since + 2, until)).map((tree) => tree.head);
      return { heads, next: heads.length === 2 ? since + 2 : null };
    });
    const api = await signedApi(server, await browserDevice());
    const heads = await treeHeads(api, 0, 5);
    assert.deepEqual(heads, server.state.trees.map((tree) => tree.head));
    assert.deepEqual(
      server.requests.filter((request) => request.path === "/v1/audit/trees").map((request) => request.query),
      ["?since=0&until=5", "?since=2&until=5", "?since=4&until=5"],
    );
  });
});

describe("hybrid signing keys", () => {
  test("a session takes on the device's ML-DSA half through a claim sent with a classic proof", async () => {
    const device = await createDevice("Firefox console");
    const { fetch, requests } = fakeFetch({
      "POST /v1/auth/session/keys": () => new Response(null, { status: 204 }),
    });
    const api = new Api({ signingKey: signerOf(device), fetch, now: () => NOW });
    api.session = { token: "t", expires: NOW + 1000, user: ADMIN };
    assert.equal(await bindSessionKeys(api, device), true);
    const [request] = requests;
    assert.equal(unb64(request.headers["pasejo-proof"]).length, 64);
    const sent = parseEnvelope(JSON.parse(request.body).claim);
    const payload = JSON.parse(new TextDecoder().decode(sent.payload));
    assert.equal(payload.purpose, "session-keys");
    assert.equal(payload.ml_dsa_key, b64(device.mlDsaPublic));
  });

  test("a session that has the key already counts as bound, and other refusals fail", async () => {
    const device = await createDevice("Firefox console");
    let status = 403;
    const { fetch } = fakeFetch({
      "POST /v1/auth/session/keys": () => errorResponse(status, status === 403 ? "forbidden" : "unavailable"),
    });
    const api = new Api({ signingKey: signerOf(device), fetch, now: () => NOW });
    api.session = { token: "t", expires: NOW + 1000, user: ADMIN };
    assert.equal(await bindSessionKeys(api, device), true);
    status = 503;
    await assert.rejects(bindSessionKeys(api, device), { status: 503 });
    const classic = { ...device, mlDsaSeed: undefined };
    assert.equal(await bindSessionKeys(api, classic), false);
  });

  test("a device records its signing key only while active, classic in the log and before the cutover", async () => {
    const device = await createDevice("Firefox console");
    const record = { mlDsaKey: undefined };
    const log = { state: { hybridSince: null, devices: new Map([[device.id, { active: false, record }]]) } };
    assert.equal(await recordSigningKey(null, log, device), log);
    log.state.devices.set(device.id, { active: true, record: { mlDsaKey: device.mlDsaPublic } });
    assert.equal(await recordSigningKey(null, log, device), log);
    log.state.devices.set(device.id, { active: true, record });
    log.state.hybridSince = 3;
    assert.equal(await recordSigningKey(null, log, device), log);
  });
});
