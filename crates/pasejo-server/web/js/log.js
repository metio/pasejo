// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

// The membership log of an organization. core.wasm replays it with the
// rules every client shares and holds it; this module hands it envelopes
// and shapes what it answers for the console: Maps and Sets for the parts
// looked up by key, camel-case names for the state's fields.

import { Refused, Rejection, call, callForLog, hold, load } from "./core.js";
import { b64, unb64 } from "./encoding.js";
import { envelopeJson, parseEnvelope } from "./envelope.js";
import { parseRecord, postQuantum, recordJson } from "./device.js";

export { ProtocolError, Refused, Rejection } from "./core.js";

const STORE_ROLES = ["reader", "writer", "admin"];

export function storeRoleRank(role) {
  return STORE_ROLES.indexOf(role);
}

/** The key a store's grants hold `principal` under. */
export function principalKey(principal) {
  return principal.team ? `team:${principal.team}` : `user:${principal.user}`;
}

export function parsePrincipalKey(key) {
  const [kind, id] = key.split(":");
  return kind === "user" ? { user: id } : { team: id };
}

// ---------------------------------------------------------------------------
// Entries and state

/** Settings with the flags the wire form leaves out while they are false. */
function settingsOf(settings) {
  return { ...settings, offline_reads: settings.offline_reads ?? false, pq_wrappings: settings.pq_wrappings ?? false };
}

const BODIES = {
  "org.genesis": (body) => ({ ...body, device: parseRecord(body.device), settings: settingsOf(body.settings) }),
  "org.settings": (body) => ({ settings: settingsOf(body.settings) }),
  // A Map, so a key such as `__proto__` stays data.
  "org.policy": (body) => ({ set: new Map(Object.entries(body.set ?? {})), unset: body.unset ?? [] }),
  "device.add": (body) => ({ device: parseRecord(body.device) }),
  "device.keys": (body) => ({ ...body, attestation: body.attestation ?? null }),
  "store.grant": (body) => ({ ...body, expires: body.expires ?? null }),
};

function entryOf(entry) {
  const shape = BODIES[entry.kind];
  return shape ? { ...entry, body: shape(entry.body) } : entry;
}

/** Parses the payload of a log entry, refusing anything of the wrong shape. */
export function parseEntry(payload) {
  return entryOf(call("entry.parse", { payload: b64(payload) }));
}

const mapOf = (object, value) => new Map(Object.entries(object).map(([key, held]) => [key, value(held)]));

function epochOf(epoch) {
  return {
    namesCommit: epoch.names_commit,
    dataCommit: epoch.data_commit,
    full: new Set(epoch.full),
    namesOnly: new Set(epoch.names_only),
    seq: epoch.seq,
    time: epoch.time,
  };
}

function stateOf(state) {
  return {
    org: state.org,
    name: state.name,
    settings: settingsOf(state.settings),
    members: mapOf(state.members, (role) => role),
    devices: mapOf(state.devices, (device) => ({
      record: parseRecord(device.record),
      digest: device.digest,
      active: device.active,
      added: device.added,
      keysSeq: device.keys_seq,
    })),
    recovery: state.recovery,
    recoveryDevice: state.recovery_device,
    teams: mapOf(state.teams, (team) => ({ name: team.name, members: new Set(team.members) })),
    stores: mapOf(state.stores, (store) => ({
      grants: mapOf(store.grants, (grant) => grant),
      epochs: store.epochs.map(epochOf),
      deleted: store.deleted,
      createdSeq: store.created_seq,
    })),
    policy: mapOf(state.policy, (held) => held),
    trustDomains: new Set(state.trust_domains),
    workloads: mapOf(state.workloads, (workload) => ({
      spiffeId: workload.spiffe_id,
      devices: new Set(workload.devices),
      boundSeq: workload.bound_seq,
    })),
    spiffeSince: state.spiffe_since,
    nextSeq: state.next_seq,
    head: state.head,
    lastTime: state.last_time,
  };
}

/** Whether two parsed records are the same in every field. */
const sameRecord = (left, right) => JSON.stringify(recordJson(left)) === JSON.stringify(recordJson(right));

/** The active device `device`, if any. */
export function activeDevice(state, device) {
  const found = state.devices.get(device);
  return found?.active ? found.record : undefined;
}

// ---------------------------------------------------------------------------
// The log

export class OrgLog {
  #handle;
  #entries;
  /** The module's view of the log, read when first asked for after a change. */
  #view = null;

  constructor(handle, entries) {
    this.#handle = handle;
    this.#entries = entries;
  }

  /** Starts a log from its genesis entry. */
  static async genesis(envelope) {
    await load();
    return new OrgLog(callForLog("log.genesis", { envelope: envelopeJson(envelope) }), [envelope]);
  }

  /** Replays a whole log; a failure names the sequence number of the entry. */
  static async replay(envelopes) {
    await load();
    return new OrgLog(callForLog("log.replay", { entries: envelopes.map(envelopeJson) }), [...envelopes]);
  }

  /** An independent copy; appending to it leaves this log unchanged. */
  clone() {
    return new OrgLog(callForLog("log.clone", { log: this.#handle }), [...this.#entries]);
  }

  /** What the module knows of the log, as `name` with `args` answers it. */
  ask(name, args = {}) {
    return call(name, { ...args, log: this.#handle });
  }

  #read() {
    if (this.#view === null) {
      const view = this.ask("log.view");
      this.#view = { state: stateOf(view.state), parsed: view.entries.map(entryOf), genesisHash: view.genesis_hash };
    }
    return this.#view;
  }

  get state() {
    return this.#read().state;
  }

  /** The envelopes, in sequence. */
  get entries() {
    return this.#entries;
  }

  /** The parsed entries, in sequence. */
  get parsed() {
    return this.#read().parsed;
  }

  get head() {
    return this.state.head;
  }

  get genesisHash() {
    return this.#read().genesisHash;
  }

  /** The hash joining members compare: the genesis entry's. */
  get fingerprintHash() {
    return this.genesisHash;
  }

  /**
   * The periods in which the organization allowed offline reads, from the
   * time of the entry that allowed them to the time of the entry that stopped
   * them; `until` is null while they are still allowed.
   */
  offlineReadPeriods() {
    return this.ask("log.offline_read_periods");
  }

  /** The sequence number of the entry with hash `hash`, or undefined. */
  seqOf(hash) {
    return this.ask("log.seq_of", { hash }) ?? undefined;
  }

  /** The state after entry `seq`. */
  stateAt(seq) {
    return stateOf(this.ask("log.state_at", { seq }));
  }

  /**
   * Appends an entry after checking its chain, signatures and the author's
   * rights. A refused entry leaves the log unchanged.
   */
  async append(envelope) {
    const entry = this.ask("log.append", { envelope: envelopeJson(envelope) });
    this.#entries.push(envelope);
    this.#view = null;
    return entryOf(entry);
  }

  /**
   * Checks an index version against the log: its signature by an author
   * device that was active and held a writer or admin grant at the log head
   * the version names, and its epoch.
   */
  async checkIndex(envelope) {
    const payload = this.ask("log.check_index", { envelope: envelopeJson(envelope) });
    return { ...payload, index: unb64(payload.index) };
  }

  /** The epoch record that commits to a store's keys of `epoch`. */
  epoch(store, epoch) {
    const found = this.ask("log.epoch", { store, epoch });
    return found === null ? undefined : epochOf(found);
  }

  /**
   * Checks `operation` against this log, the policy in force and the log's
   * rules. `actor` is `{device, now, client}`. Answers the draft: the
   * `payload` the device signs, the `route` (`append`, or `propose` when a
   * second admin has to sign), the `consequences` that say what the change
   * brings about for the access to stores, and the `warnings` a person
   * should read before a settings or policy change, each `{warning, count?}`.
   * Throws a `Refused` or `Rejection`.
   */
  draft(actor, operation, operator = {}) {
    return this.ask("admin.draft", { actor, operation, operator: operator ?? {} });
  }

  /**
   * The signed envelope of `draft`, and the log it extends, or null when
   * the change waits for a second admin.
   */
  finish(draft, signature) {
    const signed = this.ask("admin.finish", { draft: { payload: draft.payload, route: draft.route }, signature: b64(signature) });
    const envelope = parseEnvelope(signed.envelope);
    return { envelope, log: signed.log === null ? null : new OrgLog(hold(signed.log), [...this.#entries, envelope]) };
  }

  /**
   * The warnings, as `draft` answers them, that the entry of `payload`
   * carries for an admin who co-signs it. What only the author's operation
   * tells, such as a loosened setting, is not among them.
   */
  entryWarnings(payload) {
    return this.ask("entry.warnings", { payload: b64(payload) });
  }

  /**
   * The digest of the device of `user` a person typed as 64 hexadecimal
   * digits, a fingerprint or an approval code. The short forms are compared
   * with the user's active devices and the ones waiting in the server's
   * `enrollments`. Throws a `Refused` when none of them matches.
   */
  resolveDevice(user, enrollments, typed) {
    return this.ask("workload.resolve", { user, enrollments, typed });
  }

  /**
   * What running the pending `action` means:
   * - `{type: "changes", operations}`: operations to make, in order;
   * - `{type: "approve", device}`: a device to add once a person compared
   *   its fingerprint, which the console computes from the record itself;
   * - `{type: "cosign", seq}`: an audit checkpoint to co-sign;
   * - `{type: "needs-keys"}`: needs a device with full keys;
   * - `{type: "skip", reason}`: nothing the console does.
   */
  plan(action) {
    const plan = this.ask("actions.plan", { action });
    return plan.type === "approve" ? { ...plan, device: parseRecord(plan.device) } : plan;
  }

  /**
   * Whether running `action` on this log still means making `operation`.
   * A plan that asks a person to compare the device's fingerprint holds its
   * approval only when somebody `compared` it.
   */
  plans(action, operation, compared) {
    const plan = this.plan(action);
    if (plan.type === "approve") {
      return compared && operation.operation === "approve_device" && sameRecord(plan.device, parseRecord(operation.device));
    }
    return (
      plan.type === "changes" &&
      plan.operations.some((planned) =>
        planned.operation === "approve_device" && operation.operation === "approve_device"
          ? sameRecord(parseRecord(planned.device), parseRecord(operation.device))
          : JSON.stringify(planned) === JSON.stringify(operation),
      )
    );
  }
}

/**
 * Whether the person at `actor` may change the grants of `store`, as the
 * log's own rules decide it: a reader grant for that person is drafted, and
 * neither signed nor sent. Only a missing right or a policy counts; a grant
 * refused for what it would do, such as taking the last admin away, needed
 * the right first.
 */
export function mayGrant(log, store, actor, operator = {}) {
  const viewer = activeDevice(log.state, actor.device);
  if (!viewer) {
    return false;
  }
  try {
    log.draft(actor, { operation: "grant_store", store, principal: { user: viewer.user }, role: "reader", expires: null }, operator);
    return true;
  } catch (error) {
    if (error instanceof Rejection) {
      return error.code !== "Unauthorized";
    }
    if (error instanceof Refused) {
      return false;
    }
    throw error;
  }
}

/** The settings an organization is founded with, as every client founds one. */
export function defaultSettings() {
  return settingsOf(call("settings.default"));
}

/**
 * The settings a browser founds an organization with: `defaultSettings()`, or
 * with `pq_wrappings` off when the founding device is classic, since the log
 * refuses a genesis naming a classic device under `pq_wrappings` and the
 * console cannot change a device's keys.
 */
export function foundingSettings(device) {
  const settings = defaultSettings();
  return { ...settings, pq_wrappings: settings.pq_wrappings && postQuantum(device.kind, device.recipient) };
}

/** The payload of the genesis founding `org`, with `device` as its founder's first device. */
export async function genesisPayload(org, name, device, settings, time) {
  await load();
  return unb64(call("entry.genesis", { org, name, device: recordJson(device), settings, time }));
}

/**
 * The policy the organization is held to: its log's, merged with the server
 * operator's layer.
 */
export function effective(log, operator = {}) {
  const policy = log.ask("policy.effective", { operator: operator ?? {} });
  return {
    ...policy,
    min_client_version: policy.min_client_version === null ? null : policy.min_client_version.split(".").map(Number),
    unsupported: new Set(policy.unsupported),
    server_only: new Map(Object.entries(policy.server_only)),
    sources: new Map(Object.entries(policy.sources)),
  };
}
