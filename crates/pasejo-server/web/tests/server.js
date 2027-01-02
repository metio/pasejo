// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

// A fake pasejo server over the store vectors: the membership log, the
// browser device's wrappings and an index version, all produced by the Rust
// implementation. It checks every request proof and replays every appended
// entry with the console's own log rules, so tests see what a real server
// would refuse.

import { signerOf } from "../js/devicekeys.js";
import { b64, fromUtf8, unb64, utf8 } from "../js/encoding.js";
import { Context, addSignature, envelopeJson, open, parseEnvelope, parsePublicKey, publicKeyJson, sign, verify } from "../js/envelope.js";
import { importPrivate } from "../js/hpke.js";
import { OrgLog } from "../js/log.js";
import { proofMessage } from "../js/request.js";
import { deviceKeys, errorResponse, fakeFetch, signingKey, vectorKey, vectors } from "./helpers.js";
import { digest, prove, root } from "./merkle.js";

export const ORG = vectors.store.log.state.org;
export const STORE = vectors.store.store;
export const ADMIN = "a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1";
export const WRITER = "a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2";
export const READER = "a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3";
export const NOW = 1_800_000_000_000;

/** The identifier of the caller's own session. */
export const OWN_SESSION = "own-session-0000000000";

/** A session of the account bound to `signingKey`, from the device flow. */
export function accountSession(id, signingKey, changes = {}) {
  return {
    id,
    kind: "person",
    source: "device-code",
    signing_key: publicKeyJson(signingKey),
    created: NOW - 7_200_000,
    expires: NOW + 1_800_000,
    current: false,
    ...changes,
  };
}

/** The server key the audit vectors are signed with. */
export const SERVER_SEED = vectorKey(0x5e);

/** The tree leaf of a chain whose last event is `event`. */
export function leafOf(chain, event) {
  return { chain, seq: event.seq, hash: event.hash };
}

/** Leaves of chains other than the ones under test, to fill a tree. */
export const OTHER_LEAVES = [
  { chain: `account:${ADMIN}`, seq: 4, hash: b64(new Uint8Array(32).fill(4)) },
  { chain: `account:${WRITER}`, seq: 2, hash: b64(new Uint8Array(32).fill(2)) },
];

/** The browser device of the store vectors, as devicekeys.js shapes a device. */
export async function browserDevice() {
  const browser = vectors.store.browser;
  return {
    id: browser.id,
    label: "Firefox",
    ...(await deviceKeys(browser.id, browser.signing_seed)),
    hpkeKey: await importPrivate(unb64(browser.hpke_private)),
    hpkePublic: unb64(browser.hpke_public),
  };
}

/** The signing parts of device `id` with vector key `byte`, as devicekeys.js shapes them. */
export async function keyedDevice(id, byte) {
  return { id, ...(await deviceKeys(id, vectorKey(byte))) };
}

/** A device of `user` the log does not know, with its record. */
export async function strangerDevice(seed = 30, user = ADMIN) {
  const id = seed.toString(16).padStart(2, "0").repeat(16);
  const hpke = await importPrivate(new Uint8Array(32).fill(seed + 1), true);
  const jwk = await globalThis.crypto.subtle.exportKey("jwk", hpke);
  const device = {
    id,
    label: "Chrome",
    ...(await deviceKeys(id, vectorKey(seed))),
    hpkeKey: hpke,
    hpkePublic: unb64(jwk.x),
  };
  const record = {
    id,
    user,
    kind: "hpke",
    recipient: b64(device.hpkePublic),
    signing_key: publicKeyJson(device.signingPublic),
    label: "Chrome",
  };
  return { device, record };
}

export function logEnvelopes() {
  const log = vectors.store.log;
  return [log.genesis, ...log.steps.filter((step) => step.result === "ok").map((step) => step.envelope)];
}

export const USERS = [
  { id: ADMIN, name: "Ada", email: "ada@example.com", machine: false, active: true },
  { id: WRITER, name: "Grace", email: "grace@example.com", machine: false, active: true },
  { id: READER, name: "", email: "linus@example.com", machine: false, active: true },
];

/** The plan view of an organization without a plan record. */
export const NO_PLAN = {
  plan: null,
  status: null,
  updated: null,
  phase: "active",
  lapsed_at: null,
  disabled_from: null,
  deletable_from: null,
  limits: { seats: null, devices_per_person: null, stores: null, storage_bytes: null },
  usage: { seats: 3, stores: 1, storage_bytes: 1536, devices_per_person: { most: 2, at_limit: [] } },
};

/** An organization archive as the server writes it, naming `key`; only its start is real. */
export function archiveOf(key, format = "pasejo-org-export/v1") {
  // Written out again as JSON, the numbers of the body would change.
  return `{"format":${JSON.stringify(format)},"key":${JSON.stringify(key)},"signature":"c2ln","archive":{"org":"${ORG}", "ratio":1.0}}`;
}

/** What a disabled organization still answers, as the server's `route_gate` has it. */
const DISABLED_ROUTES = new Set(["GET log", "GET recovery", "GET export", "GET plan", "POST billing/portal"]);

const json = (status, body) => new Response(JSON.stringify(body), { status });

/**
 * A fake server. `options` override its state: `cookie` (whether a console
 * sign-in is waiting), `user` (who signs in), `plan` (the organization's
 * plan view; while its phase is `disabled` the server refuses what the real
 * one refuses), `actions`, `pendingDevices` (the enrollments listed), `reviews`, `rotation`, `events`,
 * `checkpoints`, `accountEvents`, `accountCheckpoints`, `accountAudit` (`false` answers the account's audit routes as the hosted Worker does), `scimTokens`, `webhook`, `invitations` (as the server lists them, `null` answers their routes as the hosted Worker does), `redeemable` (what redeeming each token answers: the organization joined, `{id, name}`, or a refusal, `{status, code}`), `passkeys`, `serverCheckpoints`, `serverKey`, `operatorPolicy`, `checkout`, `billingPortal` (whether the server opens a customer portal), `portal` (its answer, `null` for an organization no subscription pays for), `index`, `forbid` (a set of "METHOD /path"
 * answered with 403), `conflictOnce` (the next append answers conflict), `compete` (an operation the browser
 * device records before the next append, which then answers conflict),
 * `sessions` (the account's sessions beside the caller's; `null` for a server without the routes),
 * `refuseOnce` (`{status, code, message, policy}`, the answer to the next append or proposal),
 * `archive` (a function answering the export with a `Response`) and
 * `tamperProof` (rewrites every inclusion proof served). `signTree(leaves)`
 * on the returned server signs the next audit tree head over `leaves`, which
 * it sorts by chain name.
 */
export async function fakeServer(options = {}) {
  const state = {
    cookie: true,
    user: ADMIN,
    plan: NO_PLAN,
    actions: [],
    reviews: [],
    openedReviews: [],
    proposals: [],
    rotation: { user: WRITER, ended: NOW - 1000, items: [] },
    events: [],
    checkpoints: [],
    accountEvents: [],
    accountCheckpoints: [],
    accountAudit: true,
    serverCheckpoints: [],
    serverKey: vectors.audit.server_key,
    index: vectors.store.checks[0].index,
    forbid: new Set(),
    conflictOnce: false,
    compete: null,
    refuseOnce: null,
    enrolled: [],
    pendingDevices: [],
    decisions: [],
    sessions: [],
    sessionKey: null,
    token: null,
    emergencyUntil: null,
    emergencyClaims: [],
    operatorPolicy: {},
    users: structuredClone(USERS),
    orgs: [{ id: ORG, name: "store" }],
    orgCreation: "allowed",
    checkout: false,
    billingPortal: false,
    portal: { overview: "https://customer-portal.paddle.com/cpl_1?action=overview" },
    foundingRequest: undefined,
    foundingNotes: [],
    founded: new Map(),
    scimTokens: [],
    webhook: null,
    invitations: [],
    redeemable: {},
    passkeys: false,
    trees: [],
    tamperProof: (proof) => proof,
    archive: () => new Response(archiveOf(state.serverKey)),
    ...options,
  };
  const treeKey = await signingKey(SERVER_SEED);

  async function signTree(leaves) {
    const sorted = [...leaves].sort((a, b) => (a.chain < b.chain ? -1 : a.chain > b.chain ? 1 : 0));
    const previous = state.trees.at(-1);
    const payload = utf8(
      JSON.stringify({
        seq: state.trees.length + 1,
        time: NOW,
        size: sorted.length,
        root: await root(sorted),
        prev: previous ? await digest(previous.head) : b64(new Uint8Array(32)),
      }),
    );
    const head = { payload: b64(payload), signature: b64(await sign(Context.TreeHead, payload, treeKey)) };
    state.trees.push({ head, leaves: sorted });
    return head;
  }

  async function anchorOf(chain) {
    const latest = state.trees.at(-1);
    if (!latest) {
      return { head: null, proof: null };
    }
    const index = latest.leaves.findIndex((leaf) => leaf.chain === chain);
    const proof = index < 0 ? null : await prove(latest.leaves, index);
    return { head: latest.head, proof: proof && state.tamperProof(proof) };
  }
  state.envelopes = logEnvelopes();
  state.log = await OrgLog.replay(state.envelopes.map(parseEnvelope));

  /**
   * Records `operation` by the browser device in the log, with the
   * signature of `cosigner` when it needs a second admin.
   */
  async function record(operation, cosigner = null) {
    const device = await browserDevice();
    const client = { version: "2026.12.20", protection: "browser", machine: false };
    const draft = state.log.draft({ device: device.id, now: NOW, client }, operation);
    const signature = await sign(Context.LogEntry, unb64(draft.payload), signerOf(device));
    let { envelope } = state.log.finish(draft, signature);
    if (cosigner) {
      envelope = await addSignature(envelope, Context.LogEntry, cosigner.id, signerOf(cosigner));
    }
    await state.log.append(envelope);
    state.envelopes.push(envelopeJson(envelope));
  }

  async function authenticate(request) {
    const authorization = request.headers.authorization ?? "";
    if (!state.token || authorization !== `Pasejo ${state.token}`) {
      return errorResponse(401, "unauthorized", "no session");
    }
    const message = await proofMessage(
      request.method,
      request.path + request.query,
      request.headers["pasejo-timestamp"],
      request.headers["pasejo-nonce"],
      utf8(request.body),
      state.token,
    );
    if (!(await verify(Context.Request, message, state.sessionKey, unb64(request.headers["pasejo-proof"])))) {
      return errorResponse(401, "unauthorized", "bad proof");
    }
    return null;
  }

  const routes = {};
  const route = (key, handler, { anonymous = false } = {}) => {
    routes[key] = async (request) => {
      if (state.forbid.has(key)) {
        return errorResponse(403, "forbidden", "forbidden");
      }
      if (!anonymous) {
        const refused = await authenticate(request);
        if (refused) {
          return refused;
        }
      }
      if (state.plan.phase === "disabled" && key.includes(` /v1/orgs/${ORG}/`) && !DISABLED_ROUTES.has(key.replace(`/v1/orgs/${ORG}/`, ""))) {
        return errorResponse(402, "plan_disabled", "the organization is disabled");
      }
      return handler(request, request.body ? JSON.parse(request.body) : undefined);
    };
  };

  route(
    "GET /v1/server",
    () => ({
      version: "2026.12.20",
      checkpoint_key: state.serverKey,
      oidc: true,
      passkeys: state.passkeys,
      break_glass: true,
      emergency_until: state.emergencyUntil,
      policy: state.operatorPolicy,
      checkout: state.checkout,
      billing_portal: state.billingPortal,
    }),
    { anonymous: true },
  );
  route(
    "POST /v1/auth/web",
    (request, body) => {
      if (!state.cookie) {
        return errorResponse(401, "unauthorized", "no console sign-in");
      }
      state.cookie = false;
      const claim = open(parseEnvelope(body.claim));
      state.sessionKey = parsePublicKey(claim.signing_key);
      state.token = `token-${state.sessionKey[0]}`;
      return { token: state.token, expires: NOW + 3_600_000, user: state.user };
    },
    { anonymous: true },
  );
  route(
    "POST /v1/auth/emergency",
    (request, body) => {
      const claim = open(parseEnvelope(body.claim));
      if (claim.purpose !== "emergency") {
        return errorResponse(400, "bad_request", "the claim has another purpose");
      }
      state.emergencyClaims.push(claim);
      if (state.emergencyUntil === null || state.emergencyUntil <= NOW) {
        return errorResponse(403, "forbidden", "no emergency window is open");
      }
      const key = parsePublicKey(claim.signing_key);
      const known = [...state.log.state.devices.values()].some((device) => device.active && b64(device.record.signingKey) === b64(key));
      if (!known) {
        return errorResponse(401, "unauthorized", "no active device has this key");
      }
      state.sessionKey = key;
      state.token = "emergency-token";
      return { token: state.token, expires: Math.min(NOW + 3_600_000, state.emergencyUntil), user: ADMIN };
    },
    { anonymous: true },
  );
  route("POST /v1/auth/logout", () => {
    state.token = null;
    return undefined;
  });
  const noSessions = () => errorResponse(503, "unavailable", "this server does not serve this route yet");
  route("GET /v1/me/sessions", () =>
    state.sessions === null
      ? noSessions()
      : {
          sessions: [
            {
              id: OWN_SESSION,
              kind: "person",
              source: "console",
              signing_key: publicKeyJson(state.sessionKey),
              created: NOW - 60_000,
              expires: NOW + 3_600_000,
              last_used: NOW,
              current: true,
            },
            ...state.sessions,
          ],
        },
  );
  route("POST /v1/me/sessions/revoke-others", () => {
    const ended = state.sessions.length;
    state.sessions = [];
    return { ended };
  });
  route("GET /v1/me", () => ({
    user: state.user,
    name: "Ada",
    email: "ada@example.com",
    machine: false,
    orgs: state.orgs,
    org_creation: state.orgCreation,
    founding_request: state.foundingRequest,
    invite_only: state.foundingRequest !== undefined,
  }));
  // Redeeming spends the token and leaves a join request, which lists the
  // organization.
  route("POST /v1/invitations/redeem", (request, { token }) => {
    const answer = state.redeemable[token] ?? { status: 404, code: "not_found" };
    if (answer.status) {
      return errorResponse(answer.status, answer.code);
    }
    delete state.redeemable[token];
    state.orgs = [...state.orgs, answer];
    return { org: answer.id };
  });
  // One waiting request per account, as the hosted Worker keeps it.
  route("POST /v1/founding/request", (request, body) => {
    if (state.foundingRequest === "pending" || state.foundingRequest === "granted") {
      return errorResponse(409, "conflict", "your request is waiting for the operator");
    }
    state.foundingRequest = "pending";
    state.foundingNotes.push(body.note ?? null);
    return { status: "pending" };
  });
  // Founding checks what the real server checks: the seam's verdict, a
  // genesis that replays, naming the session's user and device key.
  route("POST /v1/orgs", async (request, body) => {
    if (state.orgCreation !== "allowed") {
      return errorResponse(403, "forbidden", "you may not create organizations");
    }
    let log;
    try {
      log = await OrgLog.genesis(parseEnvelope(body.genesis));
    } catch (error) {
      return errorResponse(400, "invalid", error.message);
    }
    const founder = log.state.devices.values().next().value.record;
    if (founder.user !== ADMIN || b64(founder.signingKey) !== b64(state.sessionKey)) {
      return errorResponse(403, "forbidden", "the genesis must name your user and this device");
    }
    const org = log.state.org;
    state.founded.set(org, { log, envelopes: [body.genesis] });
    state.orgs = [...state.orgs, { id: org, name: log.state.name }];
    route(`GET /v1/orgs/${org}/log`, () => ({ entries: state.founded.get(org).envelopes }));
    route(`GET /v1/orgs/${org}/plan`, () => NO_PLAN);
    route(`GET /v1/orgs/${org}/users`, () => ({ users: [USERS[0]] }));
    route(`GET /v1/orgs/${org}/enrollments/${founder.id}`, () => ({ pending: false, active: true }));
    return json(201, { id: org, name: log.state.name });
  });
  const activeSession = () =>
    [...state.log.state.devices.values()].some(
      (device) => device.active && b64(device.record.signingKey) === b64(state.sessionKey),
    );
  route(`POST /v1/orgs/${ORG}/enrollments`, (request, body) => {
    if (activeSession()) {
      return errorResponse(400, "bad_request", "this device is already active");
    }
    const held = [...state.log.state.devices.values()].some((device) => b64(device.record.signingKey) === b64(state.sessionKey));
    if (held) {
      return errorResponse(409, "conflict", "this signing key belonged to a revoked device; create new device keys");
    }
    if (state.log.state.devices.has(body.id) || state.enrolled.some((enrollment) => enrollment.id === body.id)) {
      return errorResponse(409, "conflict", "the device identifier is taken");
    }
    state.enrolled.push(body);
    return json(201, {});
  });
  route(`GET /v1/orgs/${ORG}/enrollments`, () => ({ enrollments: state.pendingDevices }));
  route(`GET /v1/orgs/${ORG}/log`, (request) => {
    const since = new URLSearchParams(request.query).get("since");
    const from = since === null ? 0 : Number(since) + 1;
    return { entries: state.envelopes.slice(from) };
  });
  const refusedOnce = () => {
    const { status, ...body } = state.refuseOnce;
    state.refuseOnce = null;
    return json(status, body);
  };
  route(`POST /v1/orgs/${ORG}/log`, async (request, body) => {
    if (state.compete) {
      const operation = state.compete;
      state.compete = null;
      await record(operation);
      return errorResponse(409, "conflict", "another entry took the slot");
    }
    if (state.conflictOnce) {
      state.conflictOnce = false;
      return errorResponse(409, "conflict", "another entry took the slot");
    }
    if (state.refuseOnce) {
      return refusedOnce();
    }
    try {
      await state.log.append(parseEnvelope(body.entry));
    } catch (error) {
      return errorResponse(400, "invalid", error.message);
    }
    state.envelopes.push(body.entry);
    const { kind, body: change } = state.log.parsed.at(-1);
    if (kind === "device.revoke" && b64(state.log.state.devices.get(change.device).record.signingKey) === b64(state.sessionKey)) {
      state.token = null;
    }
    return { seq: state.envelopes.length - 1 };
  });
  route(`POST /v1/orgs/${ORG}/billing/portal`, () =>
    state.portal === null ? errorResponse(404, "not_found", "no subscription pays for this organization") : state.portal,
  );
  route(`GET /v1/orgs/${ORG}/plan`, () =>
    state.log.state.members.get(state.user) === "admin" ? state.plan : errorResponse(403, "forbidden", "only admins read the plan"),
  );
  route(`GET /v1/orgs/${ORG}/export`, () => state.archive());
  route(`GET /v1/orgs/${ORG}/log/proposals`, () => ({ proposals: state.proposals }));
  route(`POST /v1/orgs/${ORG}/log/proposals`, (request, body) => {
    if (state.refuseOnce) {
      return refusedOnce();
    }
    const proposal = { id: "9".repeat(32), entry: body.entry, created: NOW };
    state.proposals.push(proposal);
    return { id: proposal.id };
  });
  route(`POST /v1/orgs/${ORG}/log/proposals/${"9".repeat(32)}/cosign`, async (request, body) => {
    const proposal = state.proposals.find((candidate) => candidate.id === "9".repeat(32));
    if (!proposal) {
      return errorResponse(404, "not_found", "no such proposal");
    }
    const entry = { payload: proposal.entry.payload, signatures: [...proposal.entry.signatures, body.signature] };
    try {
      await state.log.append(parseEnvelope(entry));
    } catch (error) {
      return errorResponse(400, "invalid", error.message);
    }
    state.envelopes.push(entry);
    state.proposals = state.proposals.filter((candidate) => candidate !== proposal);
    return undefined;
  });
  route(`GET /v1/orgs/${ORG}/users`, () => ({ users: state.users }));
  route(`GET /v1/orgs/${ORG}/stores/${STORE}/keys`, () => vectors.store.keys);
  route(`GET /v1/orgs/${ORG}/stores/${STORE}/index`, () => ({ index: state.index }));
  route(`GET /v1/orgs/${ORG}/actions`, () => ({ actions: state.actions }));
  route(`GET /v1/orgs/${ORG}/scim-tokens`, () => ({ tokens: state.scimTokens }));
  route(`POST /v1/orgs/${ORG}/scim-tokens`, () => {
    const id = String(state.scimTokens.length + 1).repeat(32);
    state.scimTokens.push({ id, created: NOW });
    return json(201, { id, token: `pasejo-scim-secret-${id.slice(0, 1)}` });
  });
  route(`DELETE /v1/orgs/${ORG}/scim-tokens/${"1".repeat(32)}`, () => {
    state.scimTokens = state.scimTokens.filter((token) => token.id !== "1".repeat(32));
    return undefined;
  });
  const invitationRoute = (method, path, answer) =>
    route(`${method} /v1/orgs/${ORG}/invitations${path}`, () => {
      if (state.invitations === null) {
        return errorResponse(503, "unavailable", "this server does not serve the route yet");
      }
      if (state.log.state.members.get(state.user) !== "admin") {
        return errorResponse(403, "forbidden", "only admins");
      }
      return answer();
    });
  const revocable = (id) =>
    invitationRoute("DELETE", `/${id}`, () => {
      const open = state.invitations.find((invitation) => invitation.id === id && !invitation.used && !invitation.revoked);
      if (!open) {
        return errorResponse(404, "not_found", "no such open invitation");
      }
      open.revoked = true;
      return new Response(null, { status: 204 });
    });
  state.invitations?.forEach(({ id }) => revocable(id));
  invitationRoute("GET", "", () => ({ invitations: state.invitations }));
  invitationRoute("POST", "", () => {
    const id = String(state.invitations.length + 1).repeat(32);
    const expires = NOW + 7 * 86_400_000;
    state.invitations.unshift({ id, created_by: ADMIN, created: NOW, expires, revoked: false });
    revocable(id);
    return json(201, { id, token: `pasejo-invite-${id.slice(0, 1)}`, expires });
  });
  route(`GET /v1/orgs/${ORG}/webhook`, () => state.webhook ?? errorResponse(404, "not_found", "the organization has no webhook"));
  route(`PUT /v1/orgs/${ORG}/webhook`, (request, body) => {
    const fresh = state.webhook === null;
    state.webhook = { url: body.url, created: state.webhook?.created ?? NOW, rotated: state.webhook?.rotated ?? NOW };
    return fresh ? { url: body.url, secret: "whsec-first" } : { url: body.url };
  });
  route(`POST /v1/orgs/${ORG}/webhook/rotate`, () => (state.webhook ? { url: state.webhook.url, secret: "whsec-second" } : errorResponse(404, "not_found", "the organization has no webhook")));
  route(`DELETE /v1/orgs/${ORG}/webhook`, () => {
    state.webhook = null;
    return undefined;
  });
  route(`GET /v1/orgs/${ORG}/reviews`, () => ({ reviews: state.reviews }));
  route(`POST /v1/orgs/${ORG}/reviews`, (request, body) => {
    state.openedReviews.push(body);
    const items = [...state.log.state.stores.get(body.store).grants].map(([key, grant]) => {
      const [kind, id] = key.split(":");
      return { principal: { [kind]: id }, role: grant.role, decision: null, decided_by: null };
    });
    const review = { ...body, id: "8".repeat(32), created: NOW, created_by: state.user, items, complete: items.length === 0 };
    state.reviews = [...state.reviews, review];
    return json(201, review);
  });
  route(`GET /v1/orgs/${ORG}/stores/${STORE}/rotation`, () => state.rotation);
  const auditPage = (all, request) => {
    const params = new URLSearchParams(request.query);
    const since = Number(params.get("since"));
    const limit = Number(params.get("limit"));
    const events = all.filter((event) => event.seq > since).slice(0, limit);
    return { events, next: events.length === limit ? events.at(-1).seq : null };
  };
  route(`GET /v1/orgs/${ORG}/audit`, (request) => auditPage(state.events, request));
  const accountRoute = (path, answer) =>
    route(`GET /v1/me/audit${path}`, (request) =>
      state.accountAudit ? answer(request) : errorResponse(503, "unavailable", "this server does not serve the route yet"),
    );
  accountRoute("", (request) => auditPage(state.accountEvents, request));
  accountRoute("/checkpoints", () => ({ checkpoints: state.accountCheckpoints }));
  accountRoute("/tree", () => anchorOf(`account:${ADMIN}`));
  route(`GET /v1/orgs/${ORG}/audit/checkpoints`, () => ({ checkpoints: state.checkpoints }));
  route(`GET /v1/orgs/${ORG}/audit/tree`, () => anchorOf(ORG));
  route("GET /v1/audit/tree", (request) => anchorOf(new URLSearchParams(request.query).get("chain") ?? "server"));
  route("GET /v1/audit/trees", (request) => {
    const params = new URLSearchParams(request.query);
    const since = Number(params.get("since"));
    const until = params.has("until") ? Number(params.get("until")) : Number.MAX_SAFE_INTEGER;
    const heads = state.trees.slice(since, until).map((tree) => tree.head);
    return { heads, next: null };
  });
  route("POST /v1/break-glass/login", (request, body) => {
    if (body.password !== "correct horse" || body.totp !== "123456") {
      return errorResponse(401, "unauthorized", "invalid credentials");
    }
    state.sessionKey = parsePublicKey(body.signing_key);
    state.token = "break-glass-token";
    return { token: state.token, expires: NOW + 900_000 };
  }, { anonymous: true });
  route("GET /v1/break-glass/users", () => ({ users: state.users }));
  route("GET /v1/break-glass/orgs", () => ({ orgs: [{ id: ORG, name: "store" }] }));
  route("POST /v1/break-glass/emergency", (request, body) => {
    state.emergencyUntil = body.duration === 0 ? null : NOW + body.duration;
    return { until: state.emergencyUntil };
  });
  route("GET /v1/audit/checkpoints", () => ({ checkpoints: state.serverCheckpoints }));
  route("GET /v1/audit", (request) => {
    const since = Number(new URLSearchParams(request.query).get("since"));
    return { events: state.events.filter((event) => event.seq > since), next: null };
  });
  for (const action of ["suspend", "reactivate", "sessions/revoke"]) {
    route(`POST /v1/break-glass/users/${WRITER}/${action}`, () => {
      state.decisions.push(action);
      const user = state.users.find((candidate) => candidate.id === WRITER);
      if (action !== "sessions/revoke") {
        user.active = action === "reactivate";
      }
      return new Response(null, { status: 204 });
    });
  }

  const statusOf = (device) => {
    const known = state.log.state.devices.get(device);
    const active = Boolean(known?.active);
    const pending = !active && state.enrolled.some((enrollment) => enrollment.id === device);
    return active || pending ? { pending, active } : errorResponse(404, "not_found", "no such enrollment");
  };
  const server = fakeFetch(
    new Proxy(routes, {
      get(target, key) {
        const refused = typeof key === "string" && key.match(new RegExp(`^DELETE /v1/orgs/${ORG}/enrollments/([0-9a-f]{32})$`));
        if (refused && !Object.hasOwn(target, key)) {
          route(key, () => {
            const before = state.pendingDevices.length;
            state.pendingDevices = state.pendingDevices.filter((enrollment) => enrollment.device.id !== refused[1]);
            return state.pendingDevices.length < before ? new Response(null, { status: 204 }) : errorResponse(404, "not_found", "no such enrollment");
          });
        }
        const ended = typeof key === "string" && key.match(/^DELETE \/v1\/me\/sessions\/([\w-]+)$/);
        if (ended && !Object.hasOwn(target, key)) {
          route(key, () => {
            const before = state.sessions.length;
            state.sessions = state.sessions.filter((session) => session.id !== ended[1]);
            return state.sessions.length < before ? new Response(null, { status: 204 }) : errorResponse(404, "not_found", "no live session of this account has this identifier");
          });
        }
        const match = typeof key === "string" && key.match(new RegExp(`^GET /v1/orgs/${ORG}/enrollments/([0-9a-f]{32})$`));
        if (match && !Object.hasOwn(target, key)) {
          route(key, () => statusOf(match[1]));
        }
        return target[key];
      },
    }),
  );
  return {
    ...server,
    state,
    route,
    signTree,
    record,
    /** Adds a route answered by `handler` once authenticated. */
    on: (key, handler) => route(key, handler),
    paths: () => server.requests.map((request) => `${request.method} ${request.path}`),
  };
}

/** Decodes a request body that carried a log entry. */
export function postedEntry(request) {
  const body = JSON.parse(request.body);
  return JSON.parse(fromUtf8(unb64(body.entry.payload)));
}

export { envelopeJson };
