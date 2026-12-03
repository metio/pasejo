// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

// What the console does with the server: sign in, enroll, keep the
// membership log verified, sign changes, read store labels and verify the
// audit trail. Every function takes the API and what it needs explicitly,
// so the views stay independent of the transport.

import { ApiError } from "./api.js";
import { b64, randomId, sha256, unb64Fixed } from "./encoding.js";
import { addSignature, Context, envelopeJson, parseEnvelope, seal } from "./envelope.js";
import { claim, deviceRecord, enrollmentRequest, hybridDevice, recipientOf, signerOf } from "./devicekeys.js";
import { OrgLog, ProtocolError, Rejection, defaultSettings, entryJson, genesisEntry, nextEntry, parseEntry } from "./log.js";
import { openNames } from "./keys.js";
import { checkChain, openIndex } from "./store.js";
import { cosign, endorsedKeys, verifyCheckpoint, verifyTrail } from "./audit.js";
import { recordKeys } from "./device.js";
import { checkAnchor, checkLeaf, verifyTreeHead } from "./tree.js";

/** Exchanges the single-use console cookie for a session bound to the device key. */
export async function signIn(api, device) {
  const response = await api.anonymous("POST", "/v1/auth/web", {
    claim: await claim(device, "web", "", api.now()),
  });
  api.session = { token: response.token, expires: response.expires, user: response.user };
  return api.session;
}

/**
 * Binds the ML-DSA half of a hybrid device's key to a session claimed
 * before the device had one: a hybrid claim of purpose `session-keys`, sent
 * with a classic proof. A session that took on the key already refuses it
 * as forbidden, which counts as success. Returns whether the session is
 * hybrid now.
 */
export async function bindSessionKeys(api, device) {
  if (!hybridDevice(device)) {
    return false;
  }
  try {
    await api.request(
      "POST",
      "/v1/auth/session/keys",
      { claim: await claim(device, "session-keys", "", api.now()) },
      { classic: true },
    );
  } catch (error) {
    if (!(error instanceof ApiError && error.status === 403)) {
      throw error;
    }
  }
  return true;
}

/**
 * Records the device's ML-DSA key in the log of `log`'s organization with
 * `device.signing`, signed by the hybrid key as proof of possession, when
 * the device is active there with a classic record and the organization
 * still admits classic devices. Returns the log, with the entry when one
 * was appended.
 */
export async function recordSigningKey(api, log, device) {
  const known = log.state.devices.get(device.id);
  if (
    !hybridDevice(device) ||
    !known?.active ||
    known.record.mlDsaKey ||
    log.state.hybridSince !== null
  ) {
    return log;
  }
  const appended = await appendFresh(api, log, device, "device.signing", {
    device: device.id,
    ml_dsa_key: b64(device.mlDsaPublic),
  });
  return appended.log;
}

export async function signOut(api) {
  try {
    await api.post("/v1/auth/logout");
  } finally {
    api.session = null;
  }
}

/**
 * The server's checkpoint key, pinned in `store` on first use. A later
 * change is refused, as the CLI refuses it.
 */
export async function serverKey(api, store) {
  const info = await api.anonymous("GET", "/v1/server");
  const key = unb64Fixed(info.checkpoint_key, 32, "checkpoint key");
  const pinned = await store.get("server-key");
  if (pinned && b64(pinned) !== b64(key)) {
    throw new ProtocolError("the server's checkpoint key differs from the pinned one");
  }
  if (!pinned) {
    await store.put("server-key", key);
  }
  // The ML-DSA half is pinned once the pinned Ed25519 key endorsed it, and
  // a server that drops or changes it afterwards is refused.
  const keys = await endorsedKeys(key, info.checkpoint_endorsement);
  const pinnedMlDsa = await store.get("server-ml-dsa-key");
  if (pinnedMlDsa && (!keys.mlDsa || b64(pinnedMlDsa) !== b64(keys.mlDsa))) {
    throw new ProtocolError("the server's checkpoint key differs from the pinned one");
  }
  if (!pinnedMlDsa && keys.mlDsa) {
    await store.put("server-ml-dsa-key", keys.mlDsa);
  }
  return { key, keys, info };
}

/**
 * Founds an organization named `name` with this browser as its founder's
 * first device and returns its summary and log. The genesis is replayed
 * locally before it is sent, so the console never sends one its own rules
 * refuse.
 */
export async function createOrg(api, device, name, org = randomId()) {
  const entry = genesisEntry(org, name, deviceRecord(device, api.session.user), defaultSettings(), api.now());
  const envelope = await seal(Context.LogEntry, entryJson(entry), device.id, signerOf(device));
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
 * An enrollment that races with another counts as success.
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

/**
 * Signs and appends an entry. The entry is first appended to a copy of the
 * log, so the console never sends what its own replay refuses; an entry
 * that needs a second admin becomes a proposal instead.
 */
export async function append(api, log, device, kind, body) {
  const entry = nextEntry(log, device.id, api.now(), kind, body);
  const envelope = await seal(Context.LogEntry, entryJson(entry), device.id, signerOf(device));
  const trial = log.clone();
  try {
    await trial.append(envelope);
  } catch (error) {
    if (error instanceof Rejection && error.code === "SecondAdminRequired") {
      const proposal = await api.post(`/v1/orgs/${log.state.org}/log/proposals`, {
        entry: envelopeJson(envelope),
      });
      return { log, proposal };
    }
    throw error;
  }
  await api.post(`/v1/orgs/${log.state.org}/log`, { entry: envelopeJson(envelope) });
  return { log: trial, proposal: null };
}

/** `append`, refetching the log and retrying once when another entry took the slot. */
export async function appendFresh(api, log, device, kind, body) {
  try {
    return await append(api, log, device, kind, body);
  } catch (error) {
    if (error instanceof ApiError && error.code === "conflict") {
      const fresh = await fetchLog(api, log.state.org, log);
      return append(api, fresh, device, kind, body);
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

/** Every audit event at `path` after `since`, following the pages. */
export async function auditEvents(api, path, since) {
  const events = [];
  let cursor = since;
  for (;;) {
    const page = await api.get(`${path}?since=${cursor}&limit=${PAGE}`);
    events.push(...page.events);
    if (page.next === null || page.next === undefined || page.next <= cursor) {
      return events;
    }
    cursor = page.next;
  }
}

function checkPayload(org, seq, payload, log) {
  if (payload.org !== org || payload.seq !== seq) {
    throw new ProtocolError(`checkpoint ${seq} names another chain or position`);
  }
  if (!payload.log_head || log.seqOf(payload.log_head) === undefined) {
    throw new ProtocolError(`checkpoint ${seq} names a membership log head this client never saw`);
  }
}

/** Signed audit tree heads after `since` up to `until`, oldest first, following the pages. */
export async function treeHeads(api, since, until) {
  const heads = [];
  let cursor = since;
  for (;;) {
    const page = await api.get(`/v1/audit/trees?since=${cursor}&until=${until}`);
    heads.push(...page.heads);
    if (page.next === null || page.next === undefined || page.next <= cursor || page.next >= until) {
      return heads;
    }
    cursor = page.next;
  }
}

/**
 * Checks the place of `chain` in the latest audit tree head, served at
 * `route`, against the pin kept in `store` under `audit-tree:<chain>` and
 * against `events`, the chain's events verified from the first kept one.
 * Without a store nothing is pinned and every check trusts the first tree
 * head it sees. Returns `{tree, leaf}`: the latest tree head's sequence
 * number (null while the server has signed none) and the chain's leaf in
 * it (null while the chain is younger than the tree).
 */
export async function verifyAnchor(api, { route, chain, key, store, events }) {
  // Tree heads carry a classic signature by the Ed25519 half of the
  // server's checkpoint key.
  const treeKey = key instanceof Uint8Array ? key : key.ed25519;
  const pinKey = `audit-tree:${chain}`;
  const pin = store ? ((await store.get(pinKey)) ?? null) : null;
  const anchor = await api.get(route);
  let heads = [];
  if (anchor.head && pin) {
    let until;
    try {
      until = (await verifyTreeHead(anchor.head, treeKey)).seq;
    } catch {
      throw new ProtocolError("an audit tree head is not signed by the server");
    }
    heads = until <= pin.tree ? [anchor.head] : await treeHeads(api, pin.tree, until);
  } else if (anchor.head) {
    heads = [anchor.head];
  }
  const checked = await checkAnchor(chain, treeKey, pin, heads, anchor.proof ?? null);
  if (checked.leaf) {
    const zero = b64(new Uint8Array(32));
    const last = events.length === 0 ? [0, zero] : [events.at(-1).seq, events.at(-1).hash];
    const firstSeq = events.length === 0 ? 0 : events[0].seq;
    const hashes = new Map(events.map((event) => [event.seq, event.hash]));
    checkLeaf(checked.leaf, firstSeq, last, (seq) => hashes.get(seq));
  }
  if (store && checked.pin) {
    await store.put(pinKey, checked.pin);
  }
  return { tree: checked.tree?.seq ?? null, leaf: checked.leaf };
}

/**
 * Fetches and verifies the audit trail of `org`, as `pasejo audit verify`
 * does: every checkpoint's server signature and co-signatures, the hash
 * chain of the events from the first kept one, and the chain's place in the
 * latest audit tree head, pinned in `store` when given.
 */
export async function verifyAudit(api, log, key, store = null) {
  const org = log.state.org;
  const { checkpoints } = await api.get(`/v1/orgs/${org}/audit/checkpoints?since=0`);
  const events = await auditEvents(api, `/v1/orgs/${org}/audit`, 0);
  const result = await verifyTrail({
    checkpoints,
    events,
    serverKey: key,
    check: (seq, payload) => checkPayload(org, seq, payload, log),
    cosigner: (device) => {
      const record = log.state.devices.get(device)?.record;
      return record && recordKeys(record);
    },
  });
  const anchor = await verifyAnchor(api, { route: `/v1/orgs/${org}/audit/tree`, chain: org, key, store, events });
  return { events, ...result, ...anchor };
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
  const payload = await verifyCheckpoint(entry.checkpoint, key);
  checkPayload(org, seq, payload, log);
  await api.post(`/v1/orgs/${org}/audit/checkpoints/${seq}/cosign`, {
    signature: await cosign(entry.checkpoint, device.id, signerOf(device)),
  });
}
