// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

// What the console does with the server: sign in, enroll, keep the
// membership log verified, sign changes, read store labels and verify the
// audit trail. Every function takes the API and what it needs explicitly,
// so the views stay independent of the transport.

import { ApiError } from "./api.js";
import { b64, randomId, sha256, unb64 } from "./encoding.js";
import { addSignature, Context, envelopeJson, parseCheckedPublicKey, parseEnvelope, publicKeyJson, sign } from "./envelope.js";
import { claim, deviceRecord, enrollmentRequest, recipientOf, signerOf } from "./devicekeys.js";
import { OrgLog, ProtocolError, Refused, Rejection, foundingSettings, genesisPayload, parseEntry } from "./log.js";
import { call, hold, load } from "./core.js";
import { openNames } from "./keys.js";
import { checkChain, openIndex } from "./store.js";

/** Exchanges the single-use console cookie for a session bound to the device key. */
export async function signIn(api, device) {
  const response = await api.anonymous("POST", "/v1/auth/web", {
    claim: await claim(device, "web", "", api.now()),
  });
  api.session = { token: response.token, expires: response.expires, user: response.user };
  return api.session;
}

/**
 * Signs in with the device key alone, which the server admits for an active
 * device while its operator holds the emergency window open. The session
 * ends after an hour or with the window, whichever comes first; `emergency`
 * marks it for the console.
 */
export async function emergencySignIn(api, device) {
  const response = await api.anonymous("POST", "/v1/auth/emergency", {
    claim: await claim(device, "emergency", "", api.now()),
  });
  api.session = { token: response.token, expires: response.expires, user: response.user, emergency: true };
  return api.session;
}

export async function signOut(api) {
  try {
    await api.post("/v1/auth/logout");
  } finally {
    api.session = null;
  }
}

/** The live sessions of the signed-in account, this one first. */
export async function listSessions(api) {
  return (await api.get("/v1/me/sessions")).sessions;
}

/** Ends the account's session `id`; its device has to sign in again. */
export async function endSession(api, id) {
  await api.delete(`/v1/me/sessions/${encodeURIComponent(id)}`);
}

/** Ends every session of the account but this one and answers how many. */
export async function endOtherSessions(api) {
  return (await api.post("/v1/me/sessions/revoke-others")).ended;
}

/**
 * The server's checkpoint key, pinned in `store` on first use. A later
 * change is refused, as the CLI refuses it.
 */
export async function serverKey(api, store) {
  const info = await api.anonymous("GET", "/v1/server");
  const key = await parseCheckedPublicKey(info.checkpoint_key, "checkpoint key");
  const pinned = await store.get("server-key");
  if (pinned && b64(pinned) !== b64(key)) {
    throw new ProtocolError("the server's checkpoint key differs from the pinned one");
  }
  if (!pinned) {
    await store.put("server-key", key);
  }
  return { key, info };
}

/**
 * Founds an organization named `name` with this browser as its founder's
 * first device and returns its summary and log. The genesis is replayed
 * locally before it is sent, so the console never sends one its own rules
 * refuse.
 */
export async function createOrg(api, device, name, org = randomId()) {
  await load();
  const record = deviceRecord(device, api.session.user);
  const payload = await genesisPayload(org, name, record, foundingSettings(record), api.now());
  const signature = await sign(Context.LogEntry, payload, signerOf(device));
  const envelope = { payload, signatures: [{ device: device.id, signature }] };
  const log = await OrgLog.genesis(envelope);
  const summary = await api.post("/v1/orgs", { genesis: envelopeJson(envelope) });
  return { org: summary, log };
}

/**
 * The device's enrollment in `org`: `{pending, active}`, or null when the
 * server knows of none.
 */
export async function enrollmentStatus(api, org, device) {
  try {
    return await api.get(`/v1/orgs/${org}/enrollments/${device}`);
  } catch (error) {
    if (error instanceof ApiError && (error.status === 404 || error.status === 403)) {
      return null;
    }
    throw error;
  }
}

/**
 * Enrolls the device unless it is active or waiting for approval already.
 * An enrollment that races with another counts as success. `retired` is
 * true when the server refuses the device's keys without holding a request
 * of it: the log held them before, so they can never be approved again.
 */
export async function enroll(api, org, device) {
  const status = await enrollmentStatus(api, org, device.id);
  if (status) {
    return status;
  }
  try {
    await api.post(`/v1/orgs/${org}/enrollments`, enrollmentRequest(device));
  } catch (error) {
    if (!(error instanceof ApiError && error.code === "conflict")) {
      throw error;
    }
    return (await enrollmentStatus(api, org, device.id)) ?? { pending: false, active: false, retired: true };
  }
  return { pending: true, active: false };
}

/**
 * Fetches and verifies the log of `org`, continuing `known` when given and
 * checking the genesis against `pinnedGenesis` when given.
 */
export async function fetchLog(api, org, known = null, pinnedGenesis = null) {
  const path = known ? `/v1/orgs/${org}/log?since=${known.entries.length - 1}` : `/v1/orgs/${org}/log`;
  const page = await api.get(path);
  const envelopes = page.entries.map(parseEnvelope);
  let log;
  if (known) {
    log = known.clone();
    for (const envelope of envelopes) {
      await log.append(envelope);
    }
  } else {
    log = await OrgLog.replay(envelopes);
  }
  if (log.state.org !== org) {
    throw new ProtocolError("the log belongs to another organization");
  }
  if (pinnedGenesis && log.genesisHash !== pinnedGenesis) {
    throw new ProtocolError("the organization's genesis differs from the pinned one");
  }
  return log;
}

/** What this console is, as the policy sees it; `version` is the server's, which serves the console. */
export function consoleFacts(version) {
  return { version, protection: "browser", machine: false };
}

/**
 * Runs a step of a change of this browser's own. The log's rules refusing
 * it means the change is not allowed, not that something the server sent
 * fails verification, so their `Rejection` becomes a `Refused`.
 */
function ownChange(step) {
  try {
    return step();
  } catch (error) {
    if (error instanceof Rejection) {
      throw new Refused("log", { code: error.code, detail: error.detail }, error.message);
    }
    throw error;
  }
}

/** Checks and drafts `operation` as `device` without signing or sending anything. */
export function draftChange(api, log, device, facts, operation, operator = {}) {
  return ownChange(() => log.draft({ device: device.id, now: api.now(), client: facts }, operation, operator));
}

/** Sends a signed change; a refusal that names no policy says the person may not make it. */
async function send(api, path, envelope) {
  try {
    return await api.post(path, { entry: envelopeJson(envelope) });
  } catch (error) {
    if (error instanceof ApiError && error.status === 403 && error.code !== "policy") {
      throw new Refused("denied", null, error.message);
    }
    throw error;
  }
}

async function changeOnce(api, log, device, facts, operation, operator, expect) {
  const draft = draftChange(api, log, device, facts, operation, operator);
  expect(log, draft);
  const signature = await sign(Context.LogEntry, unb64(draft.payload), signerOf(device));
  const { envelope, log: extended } = ownChange(() => log.finish(draft, signature));
  const org = log.state.org;
  if (extended === null) {
    return { log, proposal: await send(api, `/v1/orgs/${org}/log/proposals`, envelope) };
  }
  await send(api, `/v1/orgs/${org}/log`, envelope);
  return { log: extended, proposal: null };
}

/**
 * Makes `operation` as `device`: checked against the log, the policy with
 * the server's `operator` layer and the log's rules, signed and appended,
 * or proposed when it needs a second admin. When another entry took the
 * slot, the log is refetched and the operation checked and drafted again,
 * once. `expect(log, draft)` runs on every draft before it is signed, the
 * second one included, and throws to stop the change: a role or grant that
 * somebody else changed meanwhile is not the one the person decided about.
 */
export async function change(api, log, device, facts, operation, operator = {}, expect = () => {}) {
  try {
    return await changeOnce(api, log, device, facts, operation, operator, expect);
  } catch (error) {
    if (error instanceof ApiError && error.code === "conflict") {
      const fresh = await fetchLog(api, log.state.org, log);
      return changeOnce(api, fresh, device, facts, operation, operator, expect);
    }
    throw error;
  }
}

/** Pending proposals, each with its parsed entry. */
export async function proposals(api, org) {
  const answer = await api.get(`/v1/orgs/${org}/log/proposals`);
  return answer.proposals.map((proposal) => {
    const envelope = parseEnvelope(proposal.entry);
    return { id: proposal.id, created: proposal.created, envelope, entry: parseEntry(envelope.payload) };
  });
}

/**
 * Co-signs a proposal after checking that, with this device's signature,
 * the entry appends to the current log.
 */
export async function cosignProposal(api, log, device, proposal) {
  const signed = await addSignature(proposal.envelope, Context.LogEntry, device.id, signerOf(device));
  await log.clone().append(signed);
  const signature = signed.signatures.at(-1);
  await api.post(`/v1/orgs/${log.state.org}/log/proposals/${proposal.id}/cosign`, {
    signature: { device: signature.device, signature: b64(signature.signature) },
  });
  return fetchLog(api, log.state.org, log);
}

/**
 * Opens a store's current index with the device's names-only keys and
 * returns it with the new pin. `pin` is the last version seen, or null.
 */
export async function loadStore(api, log, device, store, pin) {
  const org = log.state.org;
  const keys = await api.get(`/v1/orgs/${org}/stores/${store}/keys`);
  const ring = await openNames(log, store, device.id, keys, recipientOf(device));
  const answer = await api.get(`/v1/orgs/${org}/stores/${store}/index`);
  if (!answer.index) {
    return { index: null, pin };
  }
  const envelope = parseEnvelope(answer.index);
  const payload = await log.checkIndex(envelope);
  await checkChain(envelope, payload, store, pin);
  const names = ring.get(payload.epoch);
  if (!names) {
    throw new ProtocolError("this device holds no key of the index's epoch");
  }
  const index = await openIndex(store, payload.epoch, payload.version, names, payload.index);
  return { index, pin: { version: payload.version, hash: b64(await sha256(envelope.payload)) } };
}

const PAGE = 500;

/** The audit events at `path` from the first kept one on, page by page. */
export async function* eventPages(api, path) {
  let cursor = 0;
  for (;;) {
    const page = await api.get(`${path}?since=${cursor}&limit=${PAGE}`);
    yield page.events;
    if (page.next === null || page.next === undefined || page.next <= cursor) {
      return;
    }
    cursor = page.next;
  }
}

/** Signed audit tree heads after `since` up to `until`, oldest first, page by page. */
export async function* treeHeadPages(api, since, until) {
  let cursor = since;
  for (;;) {
    const page = await api.get(`/v1/audit/trees?since=${cursor}&until=${until}`);
    yield page.heads;
    if (page.next === null || page.next === undefined || page.next <= cursor || page.next >= until) {
      return;
    }
    cursor = page.next;
  }
}

/**
 * Fetches the audit chain `name`, served under `path`, and has core.wasm
 * verify it: every checkpoint, the chain's place in the latest audit tree
 * head, and the hash chain of the events from the first kept one. `start`
 * begins the verification against a pin. The pin is kept in `store` under
 * `audit-tree:<name>`; without a store every check trusts the first tree
 * head it sees. With `cosigned` false, a checkpoint carrying a
 * co-signature is refused. Returns the events with what the module verified.
 */
async function verifyChain(api, { name, path, store, start, cosigned = true }) {
  const pinKey = `audit-tree:${name}`;
  const pin = store ? ((await store.get(pinKey)) ?? null) : null;
  await load();
  const audit = hold(start(pin), "audit");
  const { checkpoints } = await api.get(`${path}/checkpoints?since=0`);
  const foreign = cosigned ? undefined : checkpoints.find(({ checkpoint }) => checkpoint.cosignatures?.length > 0);
  if (foreign) {
    throw new ProtocolError(`checkpoint ${foreign.seq} carries a co-signature by an unknown device`);
  }
  call("audit.checkpoints", { audit, checkpoints });
  const wanted = call("audit.anchor", { audit, anchor: await api.get(`${path}/tree`) });
  if (wanted) {
    for await (const heads of treeHeadPages(api, wanted.since, wanted.until)) {
      call("audit.heads", { audit, heads });
    }
  }
  call("audit.tree_done", { audit });
  const kept = [];
  for await (const events of eventPages(api, path)) {
    call("audit.events", { audit, events });
    kept.push(...events);
  }
  const verified = call("audit.finish", { audit });
  if (store && verified.pin) {
    await store.put(pinKey, verified.pin);
  }
  return { ...verified, events: kept };
}

/**
 * Verifies the audit trail of the log's organization as `pasejo audit
 * verify` does, including the devices' co-signatures. The tree head is
 * pinned in `store` when given.
 */
export async function verifyAudit(api, log, key, store = null) {
  const org = log.state.org;
  const start = (pin) => log.ask("audit.start", { chain: { org }, server_key: publicKeyJson(key), pin });
  return verifyChain(api, { name: org, path: `/v1/orgs/${org}/audit`, store, start });
}

/**
 * Verifies the audit chain of the signed-in account `user`, which holds
 * its sign-ins and what else it did outside organizations, as `pasejo
 * audit account` does. No device co-signs its checkpoints, so a
 * co-signature fails the verification. Reading the chain adds an
 * `audit.read` event to it.
 */
export async function verifyAccountAudit(api, user, key, store = null) {
  const start = (pin) => call("audit.start", { chain: { account: user }, server_key: publicKeyJson(key), pin });
  return verifyChain(api, { name: `account:${user}`, path: "/v1/me/audit", store, start, cosigned: false });
}

/** Verifies the operator's own audit chain, which break-glass sessions read. */
export async function verifyServerAudit(api, key, store = null) {
  const start = (pin) => call("audit.start", { chain: "server", server_key: publicKeyJson(key), pin });
  return verifyChain(api, { name: "server", path: "/v1/audit", store, start });
}

/**
 * Co-signs checkpoint `seq` after checking the server's signature and that
 * it names a log head this browser verified.
 */
export async function cosignCheckpoint(api, log, device, key, seq) {
  const org = log.state.org;
  const { checkpoints } = await api.get(`/v1/orgs/${org}/audit/checkpoints?since=${Math.max(0, seq - 1)}`);
  const entry = checkpoints.find((candidate) => candidate.seq === seq);
  if (!entry) {
    throw new ProtocolError(`checkpoint ${seq} is gone`);
  }
  log.ask("audit.cosignable", { server_key: publicKeyJson(key), entry });
  const signature = await sign(Context.Checkpoint, unb64(entry.checkpoint.payload), signerOf(device));
  await api.post(`/v1/orgs/${org}/audit/checkpoints/${seq}/cosign`, {
    signature: { device: device.id, signature: b64(signature) },
  });
}
