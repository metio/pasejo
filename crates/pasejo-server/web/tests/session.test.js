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
  loadOrCreateDevice,
  signerOf,
  unsealSeed,
  unsealSigningSeed,
} from "../js/devicekeys.js";
import { postQuantum, recordFingerprint } from "../js/device.js";
import { b64, unb64, utf8 } from "../js/encoding.js";
import { Context, parseEnvelope, parsePublicKey, publicKeyJson, sign, verify, verifyBy } from "../js/envelope.js";
import { PUBLIC_KEY_LEN } from "../js/composite.js";
import * as hpke from "../js/hpke.js";
import { proofMessage } from "../js/request.js";
import { MLDSA87_PUBLIC_LEN, MLDSA87_SIGNATURE_LEN, mlDsa87PublicKey, mlkemPublicKey } from "../js/xwing.js";
import {
  change,
  consoleFacts,
  cosignCheckpoint,
  cosignProposal,
  emergencySignIn,
  enroll,
  endOtherSessions,
  endSession,
  eventPages,
  fetchLog,
  listSessions,
  proposals,
  serverKey,
  treeHeadPages,
  verifyAccountAudit,
  verifyAudit,
} from "../js/session.js";
import { errorResponse, fakeFetch, memoryStore, publicKey, signingKey, vectorKey, vectors } from "./helpers.js";
import { digest } from "./merkle.js";
import { Refused, Rejection } from "../js/log.js";
import { ADMIN, NOW, ORG, OWN_SESSION, READER, SERVER_SEED, WRITER, accountSession, browserDevice, fakeServer, keyedDevice } from "./server.js";

async function signedApi(server, device) {
  const api = new Api({ signingKey: signerOf(device), fetch: server.fetch, now: () => NOW });
  server.state.sessionKey = device.signingPublic;
  server.state.token = "token";
  api.session = { token: "token", expires: NOW + 1000, user: ADMIN };
  return api;
}

test("the emergency sign-in needs no session and marks the one it gets", async () => {
  const device = await browserDevice();
  const server = await fakeServer({ emergencyUntil: NOW + 1000 });
  const api = new Api({ signingKey: signerOf(device), fetch: server.fetch, now: () => NOW });
  const session = await emergencySignIn(api, device);
  assert.deepEqual(session, { token: "emergency-token", expires: NOW + 1000, user: ADMIN, emergency: true });
  assert.equal(api.session, session);
  const [request] = server.requests;
  assert.equal(request.path, "/v1/auth/emergency");
  assert.equal(request.headers.authorization, undefined);
});

describe("the API", () => {
  test("signs the exact method, path, query and body bytes", async () => {
    const device = await browserDevice();
    const { fetch, requests } = fakeFetch({ "POST /v1/x": () => ({ ok: true }) });
    const api = new Api({ signingKey: signerOf(device), fetch, now: () => 1234 });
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

  test("proves requests of a new device with a composite signature", async () => {
    const device = await createDevice("Firefox console");
    const { fetch, requests } = fakeFetch({ "POST /v1/x": () => ({}) });
    const api = new Api({ signingKey: signerOf(device), fetch, now: () => 1234 });
    api.session = { token: "secret", expires: 0, user: null };
    await api.post("/v1/x", {});
    const message = await proofMessage("POST", "/v1/x", "1234", requests[0].headers["pasejo-nonce"], utf8(requests[0].body), "secret");
    const proof = unb64(requests[0].headers["pasejo-proof"]);
    assert.ok(proof.length > MLDSA87_SIGNATURE_LEN);
    assert.ok(await verify(Context.Request, message, device.signingPublic, proof));
    assert.equal(await verify(Context.Request, message, device.signingPublic, proof.subarray(0, MLDSA87_SIGNATURE_LEN)), false);
  });

  test("uses a fresh nonce per request", async () => {
    const device = await browserDevice();
    const { fetch, requests } = fakeFetch({ "GET /v1/me": () => ({}) });
    const api = new Api({ signingKey: signerOf(device), fetch });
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
    assert.equal(device.ecdsaKey.extractable, false);
    assert.equal(device.hpkeKey.extractable, false);
    await assert.rejects(globalThis.crypto.subtle.exportKey("pkcs8", device.ecdsaKey));
    await assert.rejects(globalThis.crypto.subtle.exportKey("pkcs8", device.hpkeKey));
    assert.equal(device.signingPublic.length, PUBLIC_KEY_LEN);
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
    const record = { ...request, user: ADMIN, signingKey: device.signingPublic };
    assert.equal(await deviceFingerprint(device), await recordFingerprint(record));
  });

  test("sign with a composite key whose ML-DSA-87 seed is sealed by a non-extractable key bound to the device", async () => {
    const device = structuredClone(await createDevice("Firefox console"));
    assert.equal(device.mlDsaSealKey.extractable, false);
    await assert.rejects(globalThis.crypto.subtle.exportKey("raw", device.mlDsaSealKey));
    const seed = await unsealSigningSeed(device);
    assert.equal(seed.length, 32);
    assert.deepEqual(await mlDsa87PublicKey(seed), device.signingPublic.subarray(0, MLDSA87_PUBLIC_LEN));
    await assert.rejects(unsealSigningSeed({ ...device, id: "0".repeat(32) }));
    // The ML-KEM seed's key opens nothing of the signing seed.
    await assert.rejects(unsealSigningSeed({ ...device, mlDsaSealKey: device.sealKey }));

    const sealed = parseEnvelope(await claim(device, "web", "", NOW));
    assert.ok(await verifyBy(sealed, Context.Token, device.id, device.signingPublic));
    assert.equal(await verifyBy(sealed, Context.Token, device.id, await publicKey(vectorKey(1))), false);
    const payload = JSON.parse(new TextDecoder().decode(sealed.payload));
    assert.deepEqual(payload.signing_key, publicKeyJson(device.signingPublic));
    assert.deepEqual(Object.keys(payload), ["purpose", "value", "signing_key", "time"]);
  });

  test("a stored device without a composite signing key is replaced", async () => {
    const kv = memoryStore();
    await kv.put("device", { id: "1".repeat(32), label: "old", signingKey: {}, signingPublic: new Uint8Array(32) });
    const replaced = await loadOrCreateDevice(kv, "new");
    assert.notEqual(replaced.id, "1".repeat(32));
    assert.equal(replaced.label, "new");
    assert.equal(replaced.signingPublic.length, PUBLIC_KEY_LEN);
    assert.deepEqual(await kv.get("device"), replaced);
  });

  test("name the browser from its user agent", () => {
    assert.equal(browserName("Mozilla/5.0 (X11; Linux x86_64; rv:145.0) Gecko/20100101 Firefox/145.0"), "Firefox");
    assert.equal(browserName("Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0 Safari/537.36 Edg/142.0"), "Edge");
    assert.equal(browserName("Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0 Safari/537.36"), "Chrome");
    assert.equal(browserName("Mozilla/5.0 (Macintosh) AppleWebKit/605.1.15 Version/18.0 Safari/605.1.15"), "Safari");
    assert.equal(browserName("curl/8"), "Browser");
  });
});

describe("the account's sessions", () => {
  async function withSessions() {
    const other = await publicKey(vectorKey(9));
    const server = await fakeServer({ sessions: [accountSession("one", other), accountSession("two", other)] });
    return { server, api: await signedApi(server, await browserDevice()) };
  }
  const ids = async (api) => (await listSessions(api)).map((session) => session.id);

  test("are listed and ended by their identifier", async () => {
    const { server, api } = await withSessions();
    assert.deepEqual(await ids(api), [OWN_SESSION, "one", "two"]);
    await endSession(api, "one");
    assert.ok(server.paths().includes("DELETE /v1/me/sessions/one"));
    assert.deepEqual(await ids(api), [OWN_SESSION, "two"]);
    await assert.rejects(endSession(api, "one"), (error) => error instanceof ApiError && error.status === 404);
  });

  test("end all but this one, answering how many", async () => {
    const { api } = await withSessions();
    assert.equal(await endOtherSessions(api), 2);
    assert.deepEqual(await ids(api), [OWN_SESSION]);
  });
});

describe("the server key", () => {
  test("is pinned on first use", async () => {
    const server = await fakeServer();
    const api = new Api({ signingKey: null, fetch: server.fetch });
    const kv = memoryStore();
    const first = await serverKey(api, kv);
    assert.equal(b64(await kv.get("server-key")), b64(first.key));
    server.state.serverKey = publicKeyJson(await publicKey(vectorKey(1)));
    await assert.rejects(serverKey(api, kv), /differs from the pinned one/);
    server.state.serverKey = { algorithm: "ed25519", key: b64(new Uint8Array(32)) };
    await assert.rejects(serverKey(api, kv), /checkpoint key/);
  });
});

describe("enrolling", () => {
  const status = `GET /v1/orgs/${ORG}/enrollments/`;
  /** Enrolls the browser against a server refusing its keys, answering its status from `answers` in turn. */
  async function refusedWith(answers) {
    const server = await fakeServer();
    const device = await browserDevice();
    const api = await signedApi(server, device);
    server.on(`${status}${device.id}`, () => answers.shift());
    server.on(`POST /v1/orgs/${ORG}/enrollments`, () => errorResponse(409, "conflict", "taken"));
    const answer = await enroll(api, ORG, device);
    assert.equal(answers.length, 0);
    return answer;
  }
  const unknown = () => errorResponse(404, "not_found", "no such enrollment");

  test("a request that raced with another is taken as the server holds it", async () => {
    const pending = { pending: true, active: false };
    const active = { pending: false, active: true };
    assert.deepEqual(await refusedWith([unknown(), pending]), pending);
    assert.deepEqual(await refusedWith([unknown(), active]), active);
  });

  test("keys the server refuses without holding a request of them are retired", async () => {
    assert.deepEqual(await refusedWith([unknown(), unknown()]), { pending: false, active: false, retired: true });
  });
});

const FACTS = consoleFacts("2026.12.20");
const setRole = (user, role) => ({ operation: "set_role", user, role });
const changeSettings = (settings) => ({ operation: "change_settings", settings });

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
    await assert.rejects(
      change(api, log, await browserDevice(), FACTS, setRole(ADMIN, "member")),
      (error) => error instanceof Refused && error.refusal === "log" && error.data.code === "LastAdmin",
    );
    assert.ok(!server.paths().includes(`POST /v1/orgs/${ORG}/log`));
  });

  test("refetches once on conflict and gives up on a second", async () => {
    const server = await fakeServer({ conflictOnce: true });
    const device = await browserDevice();
    const api = await signedApi(server, device);
    const log = await fetchLog(api, ORG);
    const { log: after } = await change(api, log, device, FACTS, setRole(READER, "auditor"));
    assert.equal(after.state.members.get(READER), "auditor");
    server.on(`POST /v1/orgs/${ORG}/log`, () => errorResponse(409, "conflict", "taken"));
    await assert.rejects(change(api, after, device, FACTS, setRole(READER, "member")), { code: "conflict" });
  });

  test("asks the expectation about every draft, before anything is signed or sent", async () => {
    const server = await fakeServer({ compete: setRole(READER, "none") });
    const device = await browserDevice();
    const api = await signedApi(server, device);
    const log = await fetchLog(api, ORG);
    const seen = [];
    const expect = (current, draft) => {
      seen.push([current.state.members.get(READER), Array.isArray(draft.consequences)]);
      if (!current.state.members.has(READER)) {
        throw new Refused("meanwhile", null, "changed");
      }
    };
    await assert.rejects(change(api, log, device, FACTS, setRole(READER, "auditor"), {}, expect), { refusal: "meanwhile" });
    assert.deepEqual(seen, [["member", true], [undefined, true]]);
    assert.equal(server.state.log.state.members.has(READER), false);
    assert.equal(server.paths().filter((path) => path === `POST /v1/orgs/${ORG}/log`).length, 1);
  });

  test("a forged entry fetched after a conflict stays a verification failure", async () => {
    const server = await fakeServer({ conflictOnce: true });
    const device = await browserDevice();
    const api = await signedApi(server, device);
    const log = await fetchLog(api, ORG);
    server.state.envelopes.push(server.state.envelopes.at(-1));
    await assert.rejects(change(api, log, device, FACTS, setRole(READER, "auditor")), (error) => error instanceof Rejection);
  });

  test("a server forbidding a change is told apart from a policy or a plan refusing it", async () => {
    const server = await fakeServer();
    const device = await browserDevice();
    const api = await signedApi(server, device);
    const log = await fetchLog(api, ORG);
    const refusedWith = (status, code) => {
      server.on(`POST /v1/orgs/${ORG}/log`, () => errorResponse(status, code, "no"));
      return change(api, log, device, FACTS, setRole(READER, "auditor"));
    };
    await assert.rejects(refusedWith(403, "forbidden"), (error) => error instanceof Refused && error.refusal === "denied");
    await assert.rejects(refusedWith(403, "policy"), (error) => error instanceof ApiError && error.code === "policy");
    await assert.rejects(refusedWith(402, "plan_limit"), (error) => error instanceof ApiError && error.code === "plan_limit");
  });

  test("settings entries open and close the periods of offline reads", async () => {
    const server = await fakeServer();
    const device = await browserDevice();
    const api = await signedApi(server, device);
    let log = await fetchLog(api, ORG);
    assert.equal(log.state.settings.offline_reads, false);
    assert.deepEqual(log.offlineReadPeriods(), []);
    ({ log } = await change(api, log, device, FACTS, changeSettings({ offline_reads: true })));
    const opened = log.parsed.at(-1).time;
    assert.equal(log.state.settings.offline_reads, true);
    assert.equal(server.state.log.state.settings.offline_reads, true);
    assert.deepEqual(log.offlineReadPeriods(), [{ from: opened, until: null }]);
    ({ log } = await change(api, log, device, FACTS, changeSettings({ auto_join: true })));
    assert.deepEqual(log.offlineReadPeriods(), [{ from: opened, until: null }]);
    ({ log } = await change(api, log, device, FACTS, changeSettings({ offline_reads: false })));
    assert.deepEqual(log.offlineReadPeriods(), [{ from: opened, until: log.parsed.at(-1).time }]);
    assert.equal(server.state.log.offlineReadPeriods().length, 1);
  });

  test("an entry needing a second admin becomes a proposal that another admin co-signs", async () => {
    const server = await fakeServer();
    const device = await browserDevice();
    const api = await signedApi(server, device);
    let log = await fetchLog(api, ORG);
    ({ log } = await change(api, log, device, FACTS, setRole(WRITER, "admin")));
    const result = await change(api, log, device, FACTS, changeSettings({ two_admin: true }));
    assert.notEqual(result.proposal, null);
    assert.equal(result.log, log);
    assert.equal(server.state.log.state.settings.two_admin, false);

    const [proposal, ...rest] = await proposals(api, ORG);
    assert.deepEqual(rest, []);
    assert.equal(proposal.entry.kind, "org.settings");

    const reader = await keyedDevice("03".repeat(16), 3);
    const posts = () => server.paths().filter((path) => path.endsWith("/cosign")).length;
    await assert.rejects(cosignProposal(api, log, reader, proposal));
    assert.equal(posts(), 0);

    const writer = await keyedDevice("02".repeat(16), 2);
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
    const all = (await Array.fromAsync(eventPages(api, `/v1/orgs/${ORG}/audit`))).flat();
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
    const heads = (await Array.fromAsync(treeHeadPages(api, 0, 5))).flat();
    assert.deepEqual(heads, server.state.trees.map((tree) => tree.head));
    assert.deepEqual(
      server.requests.filter((request) => request.path === "/v1/audit/trees").map((request) => request.query),
      ["?since=0&until=5", "?since=2&until=5", "?since=4&until=5"],
    );
  });
});

describe("checkpoints", () => {
  /** The context of a signed-in admin device, with a checkpoint of the organization's chain at event 4. */
  async function checkpointed(changes = {}, seed = SERVER_SEED) {
    const server = await fakeServer({ events: vectors.audit.events });
    const device = await browserDevice();
    const api = await signedApi(server, device);
    const log = await fetchLog(api, ORG, null);
    const payload = utf8(
      JSON.stringify({ org: ORG, seq: 4, hash: vectors.audit.events[3].hash, log_head: log.genesisHash, time: NOW, ...changes }),
    );
    const checkpoint = {
      payload: b64(payload),
      server_signature: b64(await sign(Context.Checkpoint, payload, await signingKey(seed))),
      cosignatures: [],
    };
    server.state.checkpoints = [{ seq: 4, checkpoint }];
    let signature = null;
    server.on(`POST /v1/orgs/${ORG}/audit/checkpoints/4/cosign`, (request, body) => {
      signature = (body ?? JSON.parse(request.body)).signature;
      return {};
    });
    const key = parsePublicKey(vectors.audit.server_key);
    return { server, api, log, device, key, checkpoint, cosigned: () => signature };
  }

  test("a co-signature is by this device and verifies with the trail", async () => {
    const { api, log, device, key, checkpoint, cosigned } = await checkpointed();
    await cosignCheckpoint(api, log, device, key, 4);
    assert.equal(cosigned().device, device.id);
    checkpoint.cosignatures.push(cosigned());
    const result = await verifyAudit(api, log, key);
    assert.deepEqual([result.events.length, result.checkpoints, result.cosignatures], [vectors.audit.events.length, 1, 1]);
    checkpoint.cosignatures = [{ ...cosigned(), device: "9".repeat(32) }];
    await assert.rejects(verifyAudit(api, log, key), /co-signature by an unknown device/);
  });

  test("a checkpoint the module refuses is not co-signed", async () => {
    const cases = [
      [{ log_head: b64(new Uint8Array(32)) }, SERVER_SEED, /never saw/],
      [{ seq: 5 }, SERVER_SEED, /another chain or position/],
      [{}, vectorKey(9), /not signed by the server/],
    ];
    for (const [changes, seed, message] of cases) {
      const { api, log, device, key, cosigned } = await checkpointed(changes, seed);
      await assert.rejects(cosignCheckpoint(api, log, device, key, 4), message);
      assert.equal(cosigned(), null);
    }
  });

  test("a pin a browser already stores is read, verified and moved forward", async () => {
    const { server, api, log, key } = await checkpointed();
    const kv = memoryStore();
    const event = vectors.audit.events[3];
    const first = await server.signTree([{ chain: ORG, seq: 4, hash: event.hash }]);
    await kv.put(`audit-tree:${ORG}`, { tree: 1, digest: await digest(first), leaf: [4, event.hash] });
    const last = vectors.audit.events.at(-1);
    await server.signTree([{ chain: ORG, seq: last.seq, hash: last.hash }]);
    const result = await verifyAudit(api, log, key, kv);
    assert.equal(result.tree, 2);
    assert.deepEqual((await kv.get(`audit-tree:${ORG}`)).leaf, [last.seq, last.hash]);
  });
});

describe("the account's audit chain", () => {
  const { user, events, checkpoint, checkpoint_payload: payload } = vectors.audit.account;
  const CHAIN = `account:${user}`;
  const KEY = parsePublicKey(vectors.audit.server_key);
  const last = events.at(-1);

  async function signedCheckpoint(changes = {}, seed = SERVER_SEED) {
    const bytes = utf8(JSON.stringify({ ...payload, ...changes }));
    return {
      payload: b64(bytes),
      server_signature: b64(await sign(Context.Checkpoint, bytes, await signingKey(seed))),
      cosignatures: [],
    };
  }

  async function reading(options = {}) {
    const server = await fakeServer({ accountEvents: events, accountCheckpoints: [{ seq: last.seq, checkpoint }], ...options });
    const api = await signedApi(server, await browserDevice());
    return { server, api, kv: memoryStore() };
  }

  test("verifies from its first event", async () => {
    const { api } = await reading();
    const result = await verifyAccountAudit(api, user, KEY);
    assert.deepEqual([result.events, result.checkpoints, result.cosignatures], [events, 1, 0]);
    assert.equal(result.leaf, null);
  });

  test("verifies from the checkpoint before a pruned start", async () => {
    const before = await signedCheckpoint({ seq: 1, hash: events[0].hash });
    const { api } = await reading({ accountEvents: events.slice(1), accountCheckpoints: [{ seq: 1, checkpoint: before }, { seq: last.seq, checkpoint }] });
    const result = await verifyAccountAudit(api, user, KEY);
    assert.equal(result.events.length, events.length - 1);
  });

  test("refuses checkpoints that are not the server's or not about this chain", async () => {
    const cosignature = { device: "9".repeat(32), signature: checkpoint.server_signature };
    const cases = [
      [await signedCheckpoint({ chain: `account:${WRITER}` }), /another chain or position/],
      [await signedCheckpoint({ chain: undefined, org: ORG }), /another chain or position/],
      [await signedCheckpoint({ chain: undefined }), /another chain or position/],
      [await signedCheckpoint({ seq: 2 }), /another chain or position/],
      [await signedCheckpoint({}, vectorKey(9)), /not signed by the server/],
      [{ ...checkpoint, cosignatures: [cosignature] }, /checkpoint 3 carries a co-signature by an unknown device/],
    ];
    for (const [candidate, message] of cases) {
      const { api } = await reading({ accountCheckpoints: [{ seq: last.seq, checkpoint: candidate }] });
      await assert.rejects(verifyAccountAudit(api, user, KEY), (error) => error.name === "ProtocolError" && message.test(error.message));
    }
  });

  test("refuses altered and missing events", async () => {
    const altered = events.map((event, index) => (index === 1 ? { ...event, ip: "192.0.2.1" } : event));
    for (const accountEvents of [altered, [events[0], events[2]]]) {
      const { api } = await reading({ accountEvents });
      await assert.rejects(verifyAccountAudit(api, user, KEY), { name: "ProtocolError" });
    }
  });

  test("is pinned per account in the audit tree and may not roll back", async () => {
    const { server, api, kv } = await reading();
    const other = { chain: "server", seq: 1, hash: events[0].hash };
    await server.signTree([other, { chain: CHAIN, seq: last.seq, hash: last.hash }]);
    const result = await verifyAccountAudit(api, user, KEY, kv);
    assert.deepEqual([result.tree, result.leaf.seq], [1, last.seq]);
    const pin = await kv.get(`audit-tree:${CHAIN}`);
    assert.deepEqual(pin.leaf, [last.seq, last.hash]);
    await server.signTree([other, { chain: CHAIN, seq: 2, hash: events[1].hash }]);
    await assert.rejects(verifyAccountAudit(api, user, KEY, kv), /rolled the chain back/);
    assert.deepEqual(await kv.get(`audit-tree:${CHAIN}`), pin);
  });

  test("refuses a tampered inclusion proof", async () => {
    const { server, api } = await reading({ tamperProof: (proof) => ({ ...proof, path: proof.path.map(() => b64(new Uint8Array(32))) }) });
    await server.signTree([{ chain: "server", seq: 1, hash: events[0].hash }, { chain: CHAIN, seq: last.seq, hash: last.hash }]);
    await assert.rejects(verifyAccountAudit(api, user, KEY), /inclusion proof/);
  });
});
