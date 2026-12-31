// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

// Cross-language parity: the same vectors file is verified by the Rust
// implementation, so every assertion here pins the console to it.

import assert from "node:assert/strict";
import { describe, test } from "node:test";
import { b64, unb64 } from "../js/encoding.js";
import { parseEnvelope, parsePublicKey, Context, envelopeJson, sign, verify } from "../js/envelope.js";
import { call, hold, load } from "../js/core.js";
import { OrgLog, defaultSettings, effective, foundingSettings, genesisPayload } from "../js/log.js";
import { deviceRecord } from "../js/devicekeys.js";
import { dataCommitment, derive, namesCommitment, padme } from "../js/crypto.js";
import { approvalCode, confirmedBy, fingerprint, orgFingerprint, recoveryId, parseRecord } from "../js/device.js";
import { importPrivate, publicOf } from "../js/hpke.js";
import { DecryptionError } from "../js/crypto.js";
import { XWingError, decapsulate, publicKey as xwingPublicKey } from "../js/xwing.js";
import { unwrapNames, wrapNames } from "../js/wrapping.js";
import { openNames } from "../js/keys.js";
import { checkChain, openIndex } from "../js/store.js";
import { proofMessage } from "../js/request.js";
import { deviceKeys, vectors, publicKey, signingKey } from "./helpers.js";
import { prove, root } from "./merkle.js";
import { translator } from "../js/i18n.js";
import { attestationRows } from "../js/orgview.js";
import { claim, signerOf } from "../js/devicekeys.js";

const sorted = (set) => [...set].sort();

/**
 * Asserts that `ours` (envelope JSON) carries the payload and signers of
 * `theirs` and that both signatures verify under `key`. WebCrypto's ECDSA
 * draws a fresh nonce, so the signatures themselves differ from the Rust
 * implementation's RFC 6979 ones.
 */
async function assertSameEnvelope(ours, theirs, context, key) {
  assert.equal(ours.payload, theirs.payload);
  assert.deepEqual(
    ours.signatures.map((signature) => signature.device),
    theirs.signatures.map((signature) => signature.device),
  );
  for (const envelope of [ours, theirs]) {
    for (const signature of envelope.signatures) {
      assert.equal(await verify(context, unb64(envelope.payload), key, unb64(signature.signature)), true);
    }
  }
}

/** The state summary of crates/pasejo-protocol/tests/vectors.rs. */
function summary(state) {
  const sortedObject = (entries) => Object.fromEntries(entries.sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)));
  return {
    org: state.org,
    name: state.name,
    settings: state.settings,
    members: sortedObject([...state.members]),
    devices: sortedObject(
      [...state.devices].map(([id, device]) => [
        id,
        { active: device.active, user: device.record.user, kind: device.record.kind },
      ]),
    ),
    recovery: state.recovery,
    teams: sortedObject([...state.teams].map(([id, team]) => [id, { name: team.name, members: sorted(team.members) }])),
    stores: sortedObject(
      [...state.stores].map(([id, store]) => {
        return [
          id,
          {
            deleted: store.deleted,
            created_seq: store.createdSeq,
            grants: sortedObject([...store.grants].map(([key, grant]) => [key, { role: grant.role, expires: grant.expires }])),
            epochs: store.epochs.map((epoch) => ({
              names_commit: epoch.namesCommit,
              data_commit: epoch.dataCommit,
              full: sorted(epoch.full),
              names_only: sorted(epoch.namesOnly),
              seq: epoch.seq,
              time: epoch.time,
            })),
          },
        ];
      }),
    ),
    policy: sortedObject(
      [...state.policy].map(([key, held]) => [key, { scope: held.scope, value: held.value, seq: held.seq, time: held.time, author: held.author }]),
    ),
    next_seq: state.nextSeq,
    head: state.head,
    last_time: state.lastTime,
  };
}

/** The vectors' summary as the console holds it: every settings flag, and no computed rights. */
function expected(state) {
  const stores = Object.entries(state.stores).map(([id, { entitled: _, ...store }]) => [id, store]);
  return { ...state, settings: { offline_reads: false, pq_wrappings: false, ...state.settings }, stores: Object.fromEntries(stores) };
}

/** The policy the console holds a log to, in the vectors' summary form. */
function policySummary(policy) {
  return {
    ...policy,
    min_client_version: policy.min_client_version?.join(".") ?? null,
    unsupported: [...policy.unsupported],
    server_only: Object.fromEntries(policy.server_only),
    sources: Object.fromEntries(policy.sources),
  };
}

async function verdict(promise) {
  try {
    await promise;
    return "ok";
  } catch (error) {
    return error.code ?? error.message;
  }
}

async function replay(scenario) {
  const log = await OrgLog.genesis(parseEnvelope(scenario.genesis));
  for (const step of scenario.steps) {
    assert.equal(await verdict(log.append(parseEnvelope(step.envelope))), step.result, `${scenario.name}: ${step.note}`);
  }
  return log;
}

describe("membership log scenarios", () => {
  for (const scenario of vectors.scenarios) {
    test(`${scenario.name}: every verdict and the final state match`, async () => {
      const log = await replay(scenario);
      assert.deepEqual(summary(log.state), expected(scenario.state));
      assert.deepEqual(policySummary(effective(log)), scenario.policy);
    });

    test(`${scenario.name}: replay reaches the state of appending and reconstructs earlier states`, async () => {
      const accepted = [
        scenario.genesis,
        ...scenario.steps.filter((step) => step.result === "ok").map((step) => step.envelope),
      ].map(parseEnvelope);
      const log = await OrgLog.replay(accepted);
      assert.deepEqual(summary(log.state), expected(scenario.state));
      for (let seq = 0; seq < accepted.length; seq++) {
        const prefix = await OrgLog.replay(accepted.slice(0, seq + 1));
        assert.deepEqual(summary(log.stateAt(seq)), summary(prefix.state), `state after ${seq}`);
      }
    });
  }
});

describe("geneses", () => {
  for (const genesis of vectors.geneses) {
    test(genesis.name, async () => {
      assert.equal(await verdict(OrgLog.genesis(parseEnvelope(genesis.genesis))), genesis.result);
    });
  }
});

describe("store keys and indexes", () => {
  const store = vectors.store;

  test("the browser's wrappings open to the committed names keys and the chain reaches back", async () => {
    const log = await replay(store.log);
    const privateKey = await importPrivate(unb64(store.browser.hpke_private));
    const ring = await openNames(log, store.store, store.browser.id, store.keys, { privateKey, publicKey: unb64(store.browser.hpke_public) });
    assert.deepEqual([...ring.keys()].sort(), [0, 1]);
    assert.equal(b64(ring.get(0)), store.names_keys[0]);
    assert.equal(b64(ring.get(1)), store.names_keys[1]);
  });

  for (const check of store.checks) {
    test(`index check: ${check.name}`, async () => {
      const log = await replay(store.log);
      const envelope = parseEnvelope(check.index);
      const result = await verdict(
        (async () => {
          const payload = await log.checkIndex(envelope);
          await checkChain(envelope, payload, store.store, check.pin);
          const index = await openIndex(store.store, payload.epoch, payload.version, unb64(store.names_keys[payload.epoch]), payload.index);
          assert.equal(index.label, store.index_plain.label);
          assert.deepEqual(Object.fromEntries(index.secrets), store.index_plain.secrets);
          assert.deepEqual(Object.fromEntries(index.otp), store.index_plain.otp);
          assert.deepEqual(Object.fromEntries(index.passkeys), store.index_plain.passkeys ?? {});
          assert.deepEqual(index.settings, store.index_plain.settings);
        })(),
      );
      assert.equal(result, check.result);
    });
  }
});

describe("audit", () => {
  const audit = vectors.audit;
  const unsigned = { head: null, proof: null };

  async function started(checkpoints = []) {
    await load();
    const handle = hold(call("audit.start", { chain: "server", server_key: audit.server_key }), "audit");
    call("audit.checkpoints", { audit: handle, checkpoints });
    assert.equal(call("audit.anchor", { audit: handle, anchor: unsigned }), null);
    call("audit.tree_done", { audit: handle });
    return handle;
  }

  test("the chain verifies, including escapes and non-ASCII details", async () => {
    const handle = await started();
    call("audit.events", { audit: handle, events: audit.events });
    const verified = call("audit.finish", { audit: handle });
    assert.deepEqual(verified.last, [audit.checkpoint_payload.seq, audit.checkpoint_payload.hash]);
    assert.equal(verified.events, audit.events.length);
  });

  test("gaps, broken links and altered events are refused", async () => {
    const [first, second, third] = audit.events;
    const cases = [
      [[first, third], /gap/],
      [[{ ...first, prev_hash: b64(new Uint8Array(32).fill(1)) }], /broken/],
      [[first, { ...second, outcome: "denied" }], /altered/],
    ];
    for (const [events, message] of cases) {
      const handle = await started();
      assert.throws(() => call("audit.events", { audit: handle, events }), message);
    }
  });

  test("the organization's checkpoint is refused for the operator's chain", async () => {
    await assert.rejects(started([{ seq: audit.checkpoint_payload.seq, checkpoint: audit.checkpoint }]), /another chain/);
  });

  test("an account's chain verifies for its user and for nobody else", async () => {
    await load();
    const { user, events, checkpoint, checkpoint_payload: payload } = audit.account;
    const start = (account) => hold(call("audit.start", { chain: { account }, server_key: audit.server_key }), "audit");
    const checkpoints = [{ seq: payload.seq, checkpoint }];
    const own = start(user);
    call("audit.checkpoints", { audit: own, checkpoints });
    call("audit.anchor", { audit: own, anchor: { head: null, proof: null } });
    call("audit.tree_done", { audit: own });
    call("audit.events", { audit: own, events });
    assert.deepEqual(call("audit.finish", { audit: own }).last, [payload.seq, payload.hash]);
    assert.throws(() => call("audit.checkpoints", { audit: start("f".repeat(32)), checkpoints }), /another chain/);
  });
});

describe("tree", () => {
  const tree = vectors.tree;

  test("the fake server's roots and proofs are the Rust implementation's", async () => {
    for (const entry of tree.roots) {
      assert.equal(await root(tree.leaves.slice(0, entry.size)), entry.root, String(entry.size));
    }
    for (const [index, proof] of tree.proofs.entries()) {
      assert.deepEqual(await prove(tree.leaves, index), proof);
    }
  });

  for (const vector of tree.anchors) {
    test(`anchor: ${vector.name}`, async () => {
      const { seed, device } = vectors.browser_genesis;
      const browser = await vectorDevice(device.id, seed, { label: device.label, hpkePublic: unb64(device.recipient) });
      const record = deviceRecord(browser, device.user);
      const payload = await genesisPayload(tree.chain, "vectors", record, foundingSettings(record), 1);
      const signature = await sign(Context.LogEntry, payload, signerOf(browser));
      const log = await OrgLog.genesis({ payload, signatures: [{ device: browser.id, signature }] });
      // The vectors hold no events for these heads, so the leaf's own event
      // is trusted and the tree's checks alone decide.
      const leaf = vector.proof?.leaf;
      const trusted = leaf ? [leaf.seq, leaf.hash] : null;
      const audit = hold(log.ask("audit.start", { chain: { org: tree.chain }, server_key: tree.server_key, trusted, pin: vector.pin }), "audit");
      let verdict;
      try {
        call("audit.checkpoints", { audit, checkpoints: [] });
        if (call("audit.anchor", { audit, anchor: { head: vector.heads.at(-1) ?? null, proof: vector.proof } })) {
          call("audit.heads", { audit, heads: vector.heads });
        }
        call("audit.tree_done", { audit });
        verdict = { ok: call("audit.finish", { audit }).pin };
      } catch (error) {
        verdict = { error: error.message };
      }
      assert.deepEqual(verdict, vector.verdict);
    });
  }
});

test("request proofs: the message matches and both signatures verify", async () => {
  const request = vectors.request;
  const message = await proofMessage(request.method, request.path, request.timestamp, request.nonce, unb64(request.body), request.token);
  assert.equal(b64(message), request.message);
  const key = await publicKey(request.seed);
  assert.equal(await verify(Context.Request, message, key, unb64(request.signature)), true);
  const ours = await sign(Context.Request, message, await signingKey(request.seed));
  assert.equal(await verify(Context.Request, message, key, ours), true);
  assert.equal(await verify(Context.Token, message, key, unb64(request.signature)), false);
});

/** A browser device of a vector key. */
async function vectorDevice(id, seed, extra = {}) {
  return { id, ...(await deviceKeys(id, seed)), ...extra };
}

test("session claims: the sealed claim matches the Rust one", async () => {
  const { claim: fields, device, seed, envelope } = vectors.claim;
  const browser = await vectorDevice(device, seed);
  const ours = await claim(browser, fields.purpose, fields.value, fields.time);
  await assertSameEnvelope(ours, envelope, Context.Token, browser.signingPublic);
});

test("founding settings: the console founds with the settings of `org create`", () => {
  assert.deepEqual(defaultSettings(), { offline_reads: false, pq_wrappings: false, ...vectors.founding_settings });
  assert.equal(foundingSettings({ kind: "age", recipient: "age1pq1qyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqs3290gq" }).pq_wrappings, true);
});

test("browser genesis: the console's genesis matches the Rust one and founds the log", async () => {
  const { seed, device, org, name, time, envelope } = vectors.browser_genesis;
  const browser = await vectorDevice(device.id, seed, { label: device.label, hpkePublic: unb64(device.recipient) });
  assert.deepEqual(parsePublicKey(device.signing_key), browser.signingPublic);
  const record = deviceRecord(browser, device.user);
  assert.equal(foundingSettings(record).pq_wrappings, false);
  const payload = await genesisPayload(org, name, record, foundingSettings(record), time);
  const sealed = { payload, signatures: [{ device: browser.id, signature: await sign(Context.LogEntry, payload, signerOf(browser)) }] };
  await assertSameEnvelope(envelopeJson(sealed), envelope, Context.LogEntry, browser.signingPublic);
  const log = await OrgLog.genesis(sealed);
  assert.equal(log.state.members.get(device.user), "admin");
  assert.equal(log.state.devices.get(device.id).record.protection, "browser");
});

test("padding lengths match", () => {
  for (const [length, padded] of vectors.padding) {
    assert.equal(padme(length), padded, String(length));
  }
});

test("key derivation and commitments match", async () => {
  const vector = vectors.derive;
  for (const derived of vector.derived) {
    assert.equal(b64(await derive(unb64(vector.ikm), vector.store, unb64(derived.info))), derived.okm);
  }
  assert.equal(b64(await namesCommitment(vector.store, 7, unb64(vector.names_key))), vector.names_commitment);
  assert.equal(b64(await dataCommitment(vector.store, 7, unb64(vector.names_key))), vector.data_commitment);
});

test("HPKE: a wrapping from the same ephemeral key matches byte for byte and opens", async () => {
  const vector = vectors.hpke;
  const wrapped = await wrapNames(vector.store, vector.epoch, vector.device, unb64(vector.public), unb64(vector.names_key), unb64(vector.ikm));
  assert.equal(b64(wrapped), vector.wrapped);
  const privateKey = await importPrivate(unb64(vector.private));
  const names = await unwrapNames(vector.store, vector.epoch, vector.device, { privateKey, publicKey: unb64(vector.public) }, unb64(vector.wrapped));
  assert.equal(b64(names), vector.names_key);
});

describe("X-Wing", () => {
  const vector = vectors.xwing;

  async function recipient(vector, mlkemSeed = vector.mlkem_seed) {
    return {
      privateKey: await importPrivate(unb64(vector.x25519_private)),
      publicKey: unb64(vector.public),
      mlkemSeed: async () => unb64(mlkemSeed),
    };
  }

  test("the split halves of the seed give the committed public key", async () => {
    const x25519 = await publicOf(await importPrivate(unb64(vector.x25519_private)));
    assert.equal(b64(await xwingPublicKey(x25519, unb64(vector.mlkem_seed))), vector.public);
  });

  test("a v2 wrapping opens to the committed names key", async () => {
    const names = await unwrapNames(vector.store, vector.epoch, vector.device, await recipient(vector), unb64(vector.wrapped));
    assert.equal(b64(names), vector.names_key);
  });

  test("a v2 wrapping opens only for its store, epoch and device, and only with its key", async () => {
    const wrapped = unb64(vector.wrapped);
    const key = await recipient(vector);
    await assert.rejects(unwrapNames(vector.store, vector.epoch + 1, vector.device, key, wrapped), DecryptionError);
    await assert.rejects(unwrapNames("7".repeat(32), vector.epoch, vector.device, key, wrapped), DecryptionError);
    await assert.rejects(unwrapNames(vector.store, vector.epoch, "8".repeat(32), key, wrapped), DecryptionError);
    await assert.rejects(unwrapNames(vector.store, vector.epoch, vector.device, key, wrapped.subarray(0, 600)), DecryptionError);
    const otherSeed = b64(new Uint8Array(64).fill(3));
    await assert.rejects(unwrapNames(vector.store, vector.epoch, vector.device, await recipient(vector, otherSeed), wrapped), DecryptionError);
    const classic = { privateKey: key.privateKey, publicKey: key.publicKey.subarray(1184), mlkemSeed: null };
    await assert.rejects(unwrapNames(vector.store, vector.epoch, vector.device, classic, wrapped), DecryptionError);
  });

  test("a v2 wrapping that carries a data key is refused", async () => {
    await assert.rejects(
      unwrapNames(vector.store, vector.epoch, vector.device, await recipient(vector), unb64(vector.with_data_key)),
      DecryptionError,
    );
  });

  test("an all-zero X25519 share is refused", async () => {
    const key = await recipient(vector);
    const ciphertext = new Uint8Array(1120);
    await assert.rejects(decapsulate(key.privateKey, key.publicKey, unb64(vector.mlkem_seed), ciphertext), XWingError);
  });
});

test("fingerprints and the recovery identifier match", async () => {
  const vector = vectors.fingerprints;
  const record = parseRecord(vector.device);
  assert.equal(await fingerprint(record.kind, record.recipient, record.signingKey), vector.fingerprint);
  assert.equal(await approvalCode(record), vector.approval_code);
  assert.equal(await confirmedBy(vector.approval_code, record), true);
  assert.equal(await confirmedBy(vector.approval_link.split(":").at(-1), record), true);
  assert.equal(orgFingerprint(unb64(vector.genesis)), vector.org_fingerprint);
  assert.equal(await recoveryId(vector.recovery), vector.recovery_id);
});

describe("attestation reports", () => {
  const t = translator("en");
  const lines = (report) =>
    attestationRows(report).map(({ subject, key, args }) => {
      for (const name of [key, ...(subject ? [subject] : [])]) {
        assert.notEqual(t(name, args), name, `${name} has no message`);
      }
      return t(key, args);
    });

  for (const { name, report } of vectors.attestation.cases) {
    test(`${name} is worded`, () => {
      const shown = lines(report);
      assert.ok(shown.length > 0);
      for (const { boot_key: key } of report.boots ?? []) {
        assert.ok(!key || shown.some((line) => line.includes(key)), shown.join("\n"));
      }
    });
  }

  test("the vectors hold a report of every kind", () => {
    const kinds = new Set(vectors.attestation.cases.map(({ report }) => report.evidence));
    assert.deepEqual([...kinds].sort(), ["exempt", "foreign", "invalid", "none", "phone", "unbound", "yubikey"]);
  });
});
