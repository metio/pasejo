// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

import assert from "node:assert/strict";
import { before, describe, test } from "node:test";
import { orgFingerprint } from "../js/device.js";
import { b64, unb64, utf8 } from "../js/encoding.js";
import { parseEnvelope } from "../js/envelope.js";
import { OrgLog, parseEntry } from "../js/log.js";
import {
  approvalStanding,
  atDeviceLimit,
  auditRows,
  bindable,
  bringsClassic,
  connection,
  describeAction,
  describeEntry,
  deviceAdmission,
  deviceRows,
  directory,
  dueDay,
  entryChanges,
  entrySubject,
  expiryOf,
  grantable,
  heldAfter,
  heldBefore,
  invitationMessage,
  invitationRows,
  invitationToken,
  joinable,
  isAdmin,
  joinCommand,
  lastDay,
  memberRows,
  newerThanServer,
  planRows,
  policiesChange,
  policyProblem,
  policyRows,
  principalName,
  readableStores,
  recoveryEffect,
  recoveryInput,
  removalOf,
  reviewableStores,
  reviewers,
  revocationWarnings,
  settingRows,
  settingsChange,
  storeName,
  sessionRows,
  storeRows,
  teamRows,
  typedPolicies,
  userDisplay,
  workloadChange,
  workloadEffects,
  workloadRows,
} from "../js/orgview.js";
import { translator } from "../js/i18n.js";
import { RECIPIENTS, vectors } from "./helpers.js";
import { ADMIN, NO_PLAN, ORG, READER, STORE, USERS, WRITER, logEnvelopes } from "./server.js";

let state;
let teams;

const replay = async (scenario) =>
  (await OrgLog.replay([scenario.genesis, ...scenario.steps.filter((step) => step.result === "ok").map((step) => step.envelope)].map(parseEnvelope))).state;

before(async () => {
  state = (await OrgLog.replay(logEnvelopes().map(parseEnvelope))).state;
  teams = await replay(vectors.scenarios.find((scenario) => Object.keys(scenario.state.teams).length > 0));
});

describe("connecting a device", () => {
  test("the join command quotes the grouped fingerprint", () => {
    assert.equal(joinCommand("https://pasejo.example", "0a1b", "0011 2233"), 'pasejo org join https://pasejo.example 0a1b --fingerprint "0011 2233"');
  });

  test("the values come from the verified log and the page's origin", async () => {
    const log = await OrgLog.replay(logEnvelopes().map(parseEnvelope));
    const fingerprint = orgFingerprint(unb64(log.fingerprintHash));
    assert.match(fingerprint, / /);
    assert.deepEqual(connection(log, "https://pasejo.example"), {
      url: "https://pasejo.example",
      org: ORG,
      fingerprint,
      commands: `pasejo server login https://pasejo.example\npasejo org join https://pasejo.example ${ORG} --fingerprint "${fingerprint}"`,
    });
  });

  test("a lapsed or disabled plan admits no device, and a refused user list shows a disabled one without the plan", () => {
    const admission = (phase) => deviceAdmission({ plan: { ...NO_PLAN, phase }, usersError: null });
    assert.deepEqual(["active", "past_due", "lapsed", "disabled"].map(admission), ["open", "open", "lapsed", "disabled"]);
    assert.equal(deviceAdmission({ plan: null, usersError: null }), "open");
    assert.equal(deviceAdmission({ plan: null, usersError: { code: "forbidden" } }), "open");
    assert.equal(deviceAdmission({ plan: null, usersError: { code: "plan_disabled" } }), "disabled");
  });
});

describe("approvalStanding", () => {
  const devicesOf = (of, user) => [...of.devices.values()].filter(({ record }) => record.user === user);

  test("a member with an active device can approve on it", () => {
    assert.deepEqual(approvalStanding(state, ADMIN), { member: true, own: true, paper: false, automatic: false });
  });

  test("a user the log does not know is no member and has no device", () => {
    assert.deepEqual(approvalStanding(state, "f".repeat(32)), { member: false, own: false, paper: false, automatic: false });
  });

  test("revoked devices do not count", () => {
    const changed = structuredClone(state);
    for (const device of devicesOf(changed, WRITER)) {
      device.active = false;
    }
    assert.equal(approvalStanding(state, WRITER).own, true);
    assert.deepEqual(approvalStanding(changed, WRITER), { member: true, own: false, paper: false, automatic: false });
  });

  test("an active paper device counts and is named", () => {
    const changed = structuredClone(state);
    const [first, ...others] = devicesOf(changed, ADMIN);
    first.record.protection = "paper";
    for (const device of others) {
      device.active = false;
    }
    assert.deepEqual(approvalStanding(changed, ADMIN), { member: true, own: true, paper: true, automatic: false });
    first.active = false;
    assert.equal(approvalStanding(changed, ADMIN).paper, false);
  });

  test("follows the approval setting", () => {
    const changed = structuredClone(state);
    changed.settings.device_approval = "automatic";
    assert.equal(approvalStanding(changed, ADMIN).automatic, true);
  });
});

describe("names", () => {
  test("machines are marked, people named by name then email", () => {
    assert.equal(userDisplay({ id: "x", name: "ci", email: "", machine: true }), "machine:ci");
    assert.equal(userDisplay({ id: "x", name: "", email: "a@b", machine: false }), "a@b");
    assert.equal(userDisplay({ id: "x", name: "", email: "", machine: false }), "x");
    assert.equal(directory(USERS).get(READER), "linus@example.com");
  });

  test("stores are named by label when readable", () => {
    assert.equal(storeName(STORE, new Map([[STORE, "prod"]])), "prod");
    assert.equal(storeName(STORE, new Map()), STORE);
  });

  test("teams are named by the log, users by the directory", () => {
    const team = [...teams.teams.keys()][0];
    assert.equal(principalName({ team }, teams, new Map()), teams.teams.get(team).name);
    assert.equal(principalName({ team: "f".repeat(32) }, teams, new Map()), "f".repeat(32));
    assert.equal(principalName({ user: ADMIN }, state, directory(USERS)), "Ada");
  });
});

describe("invitations", () => {
  const invitation = (fields) => ({ id: "1".repeat(32), created_by: ADMIN, created: 1, expires: 100, revoked: false, ...fields });
  const stateOf = (fields, now) => invitationRows([invitation(fields)], USERS, now)[0].state;

  test("are open until the millisecond they expire", () => {
    assert.equal(stateOf({}, 99), "open");
    assert.equal(stateOf({}, 100), "expired");
  });

  test("are used before revoked before expired, as the server decides", () => {
    assert.equal(stateOf({ used: 5, used_by: WRITER, revoked: true }, 200), "used");
    assert.equal(stateOf({ revoked: true }, 200), "revoked");
    assert.equal(stateOf({ revoked: true }, 50), "revoked");
  });

  test("name who created and used them, in the server's order", () => {
    const rows = invitationRows([invitation({ id: "b", used: 5, used_by: WRITER }), invitation({ id: "a", created_by: "gone" })], USERS, 50);
    assert.deepEqual(rows.map(({ id, createdBy, usedBy }) => [id, createdBy, usedBy]), [
      ["b", "Ada", "Grace"],
      ["a", "gone", null],
    ]);
  });

  test("a token is read alone or out of a link", () => {
    const token = "pasejo-invite-Ab_9-z";
    for (const given of [
      token,
      `  ${token}\n`,
      `https://pasejo.example/auth/signup?invitation=${token}`,
      `https://pasejo.example/console/#invitation=${token}`,
      `#invitation=${token}&x=1`,
      `https://pasejo.example/auth/signup?x=1&invitation=${token}`,
    ]) {
      assert.equal(invitationToken(given), token, given);
    }
  });

  test("anything else is no token", () => {
    for (const given of ["", "pasejo-invite-", "other-T", "pasejo-invite-a/b", "pasejo-invite-a%20", `pasejo-invite-${"a".repeat(200)}`, "#invitation=", "https://pasejo.example/#invitation=other-T"]) {
      assert.equal(invitationToken(given), null, given);
    }
  });

  test("the message quotes the fingerprint and names a sign-up only with passkeys", () => {
    const facts = { origin: "https://pasejo.example", org: ORG, name: "Acme", fingerprint: "abcd ef01", token: "pasejo-invite-x" };
    const join = `pasejo org join https://pasejo.example ${ORG} --fingerprint "abcd ef01"`;
    const without = invitationMessage(translator("en"), { ...facts, passkeys: false }).split("\n");
    assert.ok(without[0].includes("Acme"));
    for (const line of ["Server: https://pasejo.example", `Organization: ${ORG}`, "Fingerprint: abcd ef01", `${join} --invitation pasejo-invite-x`]) {
      assert.ok(without.includes(line), line);
    }
    assert.ok(!without.some((line) => line.includes("/auth/signup")));
    const withPasskeys = invitationMessage(translator("en"), { ...facts, passkeys: true }).split("\n");
    assert.deepEqual(withPasskeys.slice(0, without.length), without);
    assert.ok(withPasskeys.includes("https://pasejo.example/auth/signup?invitation=pasejo-invite-x"));
    assert.equal(withPasskeys.at(-1), join);
  });
});

describe("what a revocation costs", () => {
  const APPROVER = "e".repeat(32);
  /** An organization of `members` (user to role) and `devices` as `[id, user, protection, active]`. */
  const organization = (members, devices) => ({
    members: new Map(Object.entries(members)),
    devices: new Map(devices.map(([id, user, protection, active = true]) => [id, { record: { id, user, protection }, active }])),
  });

  test("nothing more while the owner and the admins keep other devices", () => {
    const org = organization({ [ADMIN]: "admin" }, [["a", ADMIN], ["b", ADMIN]]);
    assert.deepEqual(revocationWarnings(org, "a", "b"), []);
  });

  test("the only admin's last device locks everybody out", () => {
    const org = organization({ [ADMIN]: "admin", [WRITER]: "member", [READER]: "auditor" }, [["a", ADMIN], ["w", WRITER], ["r", READER], ["old", ADMIN, undefined, false]]);
    assert.deepEqual(revocationWarnings(org, "a", "w"), ["locks-out"]);
    assert.deepEqual(revocationWarnings(org, "a", "a"), ["locks-out", "this-browser"]);
  });

  test("a paper device of the only admin or an approver prevents the lockout", () => {
    const paper = organization({ [ADMIN]: "admin" }, [["a", ADMIN], ["p", ADMIN, "paper"]]);
    assert.deepEqual(revocationWarnings(paper, "a", "x"), ["last-device"]);
    const approver = organization({ [ADMIN]: "admin", [APPROVER]: "approver" }, [["a", ADMIN], ["e", APPROVER]]);
    assert.deepEqual(revocationWarnings(approver, "a", "x"), ["last-device"]);
  });

  test("a member's last device, this browser, a paper device and a machine", () => {
    const org = organization({ [ADMIN]: "admin", [WRITER]: "member", [READER]: "member" }, [
      ["a", ADMIN],
      ["b", ADMIN],
      ["p", ADMIN, "paper"],
      ["w", WRITER],
      ["m", READER, "machine"],
      ["n", READER, "machine"],
    ]);
    assert.deepEqual(revocationWarnings(org, "w", "a"), ["last-device"]);
    assert.deepEqual(revocationWarnings(org, "a", "a"), ["this-browser"]);
    assert.deepEqual(revocationWarnings(org, "p", "a"), ["paper"]);
    assert.deepEqual(revocationWarnings(org, "m", "a"), ["machine"]);
  });
});

describe("who reviews access", () => {
  const OTHER = "5".repeat(32);
  const withStores = () => ({ ...state, stores: new Map([...state.stores, [OTHER, { ...state.stores.get(STORE), deleted: true }]]) });

  test("admins open reviews of every live store, others of those they administer", () => {
    assert.deepEqual(reviewableStores(withStores(), ADMIN, new Set()), [STORE]);
    assert.deepEqual(reviewableStores(withStores(), WRITER, new Set([STORE, OTHER])), [STORE]);
    assert.deepEqual(reviewableStores(withStores(), WRITER, new Set()), []);
  });

  test("every member may review, sorted by name", () => {
    assert.deepEqual(reviewers(state, USERS).map(({ name }) => name), ["Ada", "Grace", "linus@example.com"]);
    assert.ok(reviewers(state, []).some(({ id, name }) => id === WRITER && name === WRITER));
  });
});

describe("a grant's last day", () => {
  test("ends with the UTC day it names, and only days that exist count", () => {
    for (const [text, expected] of [
      ["1970-01-01", 86400000],
      ["2000-02-29", 951868800000],
      ["2026-11-16", 1794873600000],
    ]) {
      assert.equal(dueDay(text), expected);
      assert.equal(lastDay(expected), text);
    }
    for (const text of ["2026-02-29", "2026-13-01", "2026-1", "x-1-1", "1969-12-31", "2026-01-01-01", ""]) {
      assert.equal(dueDay(text), null, text);
    }
  });

  test("keeps the exact moment while the day is the same", () => {
    const noon = Date.UTC(2026, 10, 16, 12);
    assert.equal(expiryOf("2026-11-16", noon), noon);
    assert.equal(expiryOf("2026-11-17", noon), Date.UTC(2026, 10, 18));
    assert.equal(expiryOf("", noon), null);
    assert.equal(expiryOf("", null), null);
    assert.equal(expiryOf("soon", noon), undefined);
    assert.equal(lastDay(null), "");
    assert.equal(expiryOf(lastDay(Number.MAX_SAFE_INTEGER), Number.MAX_SAFE_INTEGER), Number.MAX_SAFE_INTEGER);
  });
});

const TEAM = "7".repeat(32);

describe("changes", () => {
  test("compare a role or a direct grant before and after", () => {
    const role = { operation: "set_role", user: WRITER, role: "none" };
    assert.equal(heldBefore(state, role), "member");
    assert.equal(heldAfter(role), null);
    assert.equal(heldBefore(state, { ...role, user: "f".repeat(32) }), null);
    const grant = { operation: "grant_store", store: STORE, principal: { user: WRITER }, role: "writer", expires: null };
    assert.deepEqual(heldBefore(state, grant), heldAfter(grant));
    assert.equal(heldBefore(state, { ...grant, principal: { team: WRITER } }), null);
    assert.equal(heldAfter({ ...grant, role: "none" }), null);
  });

  test("compare a team's name, membership, members and grants", () => {
    const create = { operation: "create_team", team: TEAM, name: "ops" };
    assert.equal(heldBefore(state, create), null);
    assert.equal(heldAfter(create), "ops");

    const store = state.stores.get(STORE);
    const held = (grant, deleted = false) => ({
      ...state,
      teams: new Map([[TEAM, { name: "ops", members: new Set([WRITER, READER]) }]]),
      stores: new Map([[STORE, { ...store, deleted, grants: new Map([...store.grants, [`team:${TEAM}`, grant]]) }]]),
    });
    const ops = held({ role: "reader", expires: null });

    const join = { operation: "set_team_member", team: TEAM, user: ADMIN, member: true };
    assert.equal(heldBefore(ops, join), false);
    assert.equal(heldBefore(ops, { ...join, user: WRITER }), true);
    assert.equal(heldBefore(state, join), null);
    assert.equal(heldAfter(join), true);
    assert.equal(heldAfter({ ...join, member: false }), false);

    const remove = { operation: "delete_team", team: TEAM };
    const members = [WRITER, READER].sort();
    assert.deepEqual(heldBefore(ops, remove), { name: "ops", members, grants: [[STORE, "reader", null]] });
    assert.deepEqual(heldBefore(held({ role: "writer", expires: null }), remove).grants, [[STORE, "writer", null]]);
    assert.deepEqual(heldBefore(held({ role: "reader", expires: 7 }), remove).grants, [[STORE, "reader", 7]]);
    assert.deepEqual(heldBefore(held({ role: "reader", expires: null }, true), remove).grants, []);
    assert.equal(heldBefore(state, remove), null);
    assert.equal(heldAfter(remove), null);
  });

  test("offer members and teams without a direct grant", () => {
    assert.deepEqual(grantable(state, USERS, STORE), []);
    const grants = new Map(state.stores.get(STORE).grants);
    grants.delete(`user:${WRITER}`);
    const open = { ...state, teams: teams.teams, stores: new Map([[STORE, { ...state.stores.get(STORE), grants }]]) };
    const [person, ...others] = grantable(open, USERS, STORE);
    assert.deepEqual(person, { key: `user:${WRITER}`, team: false, name: "Grace" });
    assert.equal(others.length, teams.teams.size);
    assert.ok(others.every((row) => row.team));
  });
});

describe("rows", () => {
  test("members are sorted by name with their active devices counted", () => {
    const rows = memberRows(state, USERS);
    assert.deepEqual(rows.map((row) => row.name), ["Ada", "Grace", "linus@example.com"]);
    assert.equal(rows[0].role, "admin");
    assert.equal(rows[0].devices, 2);
  });

  test("members missing from the directory show their identifier", () => {
    const rows = memberRows(state, []);
    assert.ok(rows.some((row) => row.name === WRITER && row.email === ""));
  });

  test("a removal takes the active devices, the teams and the direct grants", () => {
    assert.deepEqual(removalOf(state, ADMIN), { devices: 2, teams: [], stores: [STORE] });
    const ops = { name: "ops", members: new Set([WRITER]) };
    const joined = { ...state, teams: new Map([["7".repeat(32), ops], ["8".repeat(32), { ...ops, name: "dev" }]]) };
    assert.deepEqual(removalOf(joined, WRITER), { devices: 1, teams: ["dev", "ops"], stores: [STORE] });
    assert.deepEqual(removalOf(joined, READER).teams, []);
    assert.deepEqual(removalOf(state, "f".repeat(32)), { devices: 0, teams: [], stores: [] });
  });

  test("devices list active ones first and mark this browser", () => {
    const browser = vectors.store.browser.id;
    const rows = deviceRows(state, USERS, new Map([[browser, "abcd"]]), browser, ADMIN);
    assert.equal(rows.length, 4);
    const mine = rows.find((row) => row.mine);
    assert.equal(mine.id, browser);
    assert.equal(mine.kind, "hpke");
    assert.equal(mine.fingerprint, "abcd");
    assert.ok(rows.every((row) => row.active));
  });

  test("a device is revocable by its owner and by admins while it is active", () => {
    const revocable = (from, user) =>
      deviceRows(from, USERS, new Map(), "", user)
        .filter((row) => row.revocable)
        .map((row) => row.id)
        .sort();
    const all = [...state.devices.keys()].sort();
    const own = [...state.devices.values()].filter(({ record }) => record.user === WRITER).map(({ record }) => record.id);
    assert.deepEqual(revocable(state, ADMIN), all);
    assert.ok(own.length > 0);
    assert.deepEqual(revocable(state, WRITER), own);
    assert.deepEqual(revocable(state, "f".repeat(32)), []);

    const copy = structuredClone(state);
    copy.devices.get(own[0]).active = false;
    assert.deepEqual(revocable(copy, ADMIN), all.filter((id) => id !== own[0]));
    copy.members.delete(WRITER);
    copy.devices.get(own[0]).active = true;
    assert.deepEqual(revocable(copy, WRITER), []);
    assert.equal(isAdmin(state, ADMIN), true);
    assert.equal(isAdmin(state, WRITER), false);
  });

  test("paper and machine devices are marked, others are not", () => {
    const copy = structuredClone(state);
    const [first, second, third] = copy.devices.values();
    first.record.protection = "paper";
    second.record.protection = "machine";
    third.record.protection = "hardware";
    const marks = new Map(deviceRows(copy, USERS, new Map(), "", ADMIN).map((row) => [row.id, row.mark]));
    assert.equal(marks.get(first.record.id), "paper");
    assert.equal(marks.get(second.record.id), "machine");
    assert.equal(marks.get(third.record.id), null);
  });

  test("teams list their members by name", () => {
    const rows = teamRows(teams, []);
    assert.equal(rows.length, teams.teams.size);
    assert.ok(rows.length > 0);
    for (const row of rows) {
      const ids = row.members.map(({ id }) => id);
      assert.deepEqual(new Set(ids), teams.teams.get(row.id).members);
      assert.deepEqual(row.members.map(({ name }) => name), [...ids].sort());
    }
    const ops = { ...state, teams: new Map([[TEAM, { name: "ops", members: new Set([READER, WRITER]) }]]) };
    assert.deepEqual(teamRows(ops, USERS), [
      { id: TEAM, name: "ops", members: [{ id: WRITER, name: "Grace" }, { id: READER, name: "linus@example.com" }] },
    ]);
  });

  test("a team can be joined by the organization's other members", () => {
    const ops = { ...state, teams: new Map([[TEAM, { name: "ops", members: new Set([WRITER]) }]]) };
    assert.deepEqual(joinable(ops, USERS, TEAM), [{ id: ADMIN, name: "Ada" }, { id: READER, name: "linus@example.com" }]);
    const full = { ...state, teams: new Map([[TEAM, { name: "ops", members: new Set(state.members.keys()) }]]) };
    assert.deepEqual(joinable(full, USERS, TEAM), []);
  });

  test("stores list grants by rank, mark expired ones and show the epoch", () => {
    const [row] = storeRows(state, USERS, new Map([[STORE, "prod"]]), state.lastTime);
    assert.equal(row.label, "prod");
    assert.equal(row.epoch, 1);
    assert.deepEqual(row.grants.map((grant) => [grant.name, grant.role]), [
      ["Ada", "admin"],
      ["Grace", "writer"],
      ["linus@example.com", "reader"],
    ]);

    const expiring = structuredClone(state);
    expiring.stores.get(STORE).grants.get(`user:${READER}`).expires = 10;
    const [later] = storeRows(expiring, USERS, new Map(), 11);
    assert.equal(later.label, null);
    assert.equal(later.grants.find((grant) => grant.name === "linus@example.com").expired, true);
    assert.equal(later.grants.find((grant) => grant.name === "Grace").expired, false);
  });

  test("deleted stores sort last", () => {
    const copy = structuredClone(state);
    copy.stores.set("0".repeat(32), { ...copy.stores.get(STORE), deleted: true });
    const rows = storeRows(copy, USERS, new Map(), copy.lastTime);
    assert.equal(rows.at(-1).deleted, true);
  });

  test("only stores whose current epoch wraps names for this device are readable", () => {
    assert.deepEqual(readableStores(state, vectors.store.browser.id), [STORE]);
    assert.deepEqual(readableStores(state, ADMIN), []);
    const copy = structuredClone(state);
    copy.stores.get(STORE).deleted = true;
    assert.deepEqual(readableStores(copy, vectors.store.browser.id), []);
  });

  test("audit rows are newest first with names resolved where possible", () => {
    const events = [
      { seq: 1, time: 1, actor_user: ADMIN, action: "object.read", store: STORE, object: "o1", outcome: "ok", detail: null },
      { seq: 2, time: 2, actor_user: null, action: "auth.oidc", store: null, object: null, outcome: "denied", detail: "bad" },
    ];
    const rows = auditRows(events, directory(USERS), new Map([[STORE, "prod"]]), new Map([["o1", { name: "db/password" }]]));
    assert.deepEqual(rows.map((row) => row.seq), [2, 1]);
    assert.deepEqual([rows[1].actor, rows[1].store, rows[1].object], ["Ada", "prod", "db/password"]);
    assert.deepEqual([rows[0].actor, rows[0].store, rows[0].object, rows[0].detail], ["", "", "", "bad"]);
    assert.deepEqual([rows[0].storeNamed, rows[0].objectNamed, rows[1].storeNamed, rows[1].objectNamed], [true, true, true, true]);
  });

  test("audit rows mark a store or object this browser cannot name", () => {
    const events = [{ seq: 1, time: 1, actor_user: ADMIN, action: "object.read", store: STORE, object: "o1", outcome: "ok", detail: null }];
    const [row] = auditRows(events, directory(USERS), new Map(), new Map());
    assert.deepEqual([row.store, row.storeNamed, row.object, row.objectNamed], [STORE, false, "o1", false]);
  });
});

describe("sessions", () => {
  const session = (key, changes = {}) => ({
    id: key,
    kind: "person",
    signing_key: { algorithm: "mldsa87-p384", key },
    created: 1,
    expires: 3,
    current: false,
    ...changes,
  });

  test("are named by the device holding their key and keep the server's order", () => {
    const devices = new Map([["laptop", { label: "Laptop", org: "Acme" }]]);
    const rows = sessionRows(
      [session("browser", { current: true, source: "console", last_used: 2 }), session("stranger"), session("laptop"), session("browser")],
      devices,
      "browser",
    );
    assert.deepEqual(
      rows.map((row) => [row.device, row.org, row.own, row.current]),
      [
        [null, "", true, true],
        [null, "", false, false],
        ["Laptop", "Acme", false, false],
        [null, "", true, false],
      ],
    );
    assert.equal(rows[0].source, "console");
    assert.equal(rows[0].lastUsed, 2);
    assert.equal(rows[1].source, null);
    assert.equal(rows[1].lastUsed, null);
  });
});

describe("the plan", () => {
  const limited = {
    ...NO_PLAN,
    plan: "team",
    limits: { seats: 4, devices_per_person: 2, stores: 0, storage_bytes: 2048 },
    usage: { ...NO_PLAN.usage, devices_per_person: { most: 2, at_limit: [WRITER, "f".repeat(32), ADMIN] } },
  };

  test("only admins by the log are admins", () => {
    assert.equal(isAdmin(state, ADMIN), true);
    assert.equal(isAdmin(state, READER), false);
    assert.equal(isAdmin(state, "f".repeat(32)), false);
  });

  test("rows tell usage below, at and above a limit apart", () => {
    assert.deepEqual(planRows(limited), [
      { key: "seats", used: 3, limit: 4, bytes: false, state: null },
      { key: "devices", used: 2, limit: 2, bytes: false, state: "reached" },
      { key: "stores", used: 1, limit: 0, bytes: false, state: "over" },
      { key: "storage", used: 1536, limit: 2048, bytes: true, state: null },
    ]);
  });

  test("rows without limits have no state", () => {
    assert.ok(planRows(NO_PLAN).every((row) => row.limit === null && row.state === null));
  });

  test("the zero limits of an unknown plan mark nothing", () => {
    const unknown = { ...limited, unknown_plan: true, limits: { seats: 0, devices_per_person: 0, stores: 0, storage_bytes: 0 } };
    assert.ok(planRows(unknown).every((row) => row.limit === 0 && row.state === null));
    assert.deepEqual(atDeviceLimit(unknown, USERS), []);
  });

  test("users at the device limit are named, unknown ones by identifier", () => {
    assert.deepEqual(atDeviceLimit(limited, USERS), ["Ada", "f".repeat(32), "Grace"]);
    assert.deepEqual(atDeviceLimit(NO_PLAN, USERS), []);
  });
});

/** An entry of `kind` as the console holds it, parsed from its wire form. */
const entryOf = (kind, body) =>
  parseEntry(utf8(JSON.stringify({ org: state.org, seq: 11, prev: state.head, time: 1200, author: vectors.store.browser.id, kind, body })));

/** The state with `policy`, a map of key to value, in its log. */
const holding = (policy) => ({
  ...state,
  policy: new Map(Object.entries(policy).map(([key, value]) => [key, { scope: "client", value, seq: 11, time: 1, author: ADMIN }])),
});

describe("settings", () => {
  test("rows show the organization's own values and name the operator's only where it is stricter", () => {
    const own = { ...state, settings: { ...state.settings, offline_reads: true } };
    const operator = { offline_reads: { scope: "client", value: false }, device_approval: { scope: "client", value: "manual" } };
    const rows = new Map(settingRows(own, operator).map((row) => [row.key, row]));
    assert.deepEqual([...rows.keys()], ["device_approval", "two_admin", "auto_join", "offline_reads", "pq_wrappings"]);
    assert.deepEqual([rows.get("offline_reads").value, rows.get("offline_reads").operator], [true, false]);
    assert.deepEqual([rows.get("device_approval").value, rows.get("device_approval").operator], ["manual", null]);
    assert.ok(settingRows(own, {}).every((row) => row.operator === null));
    const looser = { offline_reads: { scope: "client", value: true }, device_approval: { scope: "client", value: "automatic" } };
    assert.ok(settingRows(state, looser).every((row) => row.operator === null));
  });

  test("an operator that has fingerprints compared is stricter than manual approval", () => {
    for (const operator of [{ device_approval: { scope: "client", value: "compared" } }, { approval_compare: { scope: "client", value: true } }]) {
      assert.equal(settingRows(state, operator)[0].operator, "compared");
    }
  });

  test("a change carries only what differs", () => {
    const form = new Map(settingRows(state, {}).map((row) => [row.key, row.text]));
    assert.equal(settingsChange(state, form), null);
    assert.equal(settingsChange(state, new Map()), null);
    form.set("auto_join", "yes").set("device_approval", "automatic");
    assert.deepEqual(settingsChange(state, form), {
      operation: "change_settings",
      settings: { device_approval: "automatic", auto_join: true },
    });
  });
});

describe("policies", () => {
  const row = (rows, key) => rows.find((candidate) => candidate.key === key);
  const formOf = (own, changes = {}) => new Map([...policyRows(own, {}).map(({ key, text }) => [key, text]), ...Object.entries(changes)]);

  test("rows show the organization's own values beside the operator's, and every held key", () => {
    const own = holding({ unlock_max_seconds: 600, allowed_networks: ["10.0.0.0/8", "::1/128"], org_future: 7, clipboard_allowed: "maybe" });
    const rows = policyRows(own, { unlock_max_seconds: { scope: "client", value: 60 }, clipboard_allowed: { scope: "client", value: false } });
    assert.equal(rows.length, 15);
    const unlock = row(rows, "unlock_max_seconds");
    assert.deepEqual([unlock.held.value, unlock.text, unlock.operator], [600, "600", 60]);
    assert.equal(row(rows, "allowed_networks").text, "10.0.0.0/8\n::1/128");
    assert.deepEqual([row(rows, "org_future").field, row(rows, "org_future").held.value], [null, 7]);
    const clipboard = row(rows, "clipboard_allowed");
    assert.deepEqual([clipboard.text, clipboard.operator], ["", false], "a value no choice names shows as none chosen");
    assert.deepEqual([row(rows, "export_allowed").held, row(rows, "export_allowed").operator], [null, null]);
  });

  test("a change sets only what differs, each key in its scope and type", () => {
    const own = holding({ unlock_max_seconds: 600, export_allowed: false, allowed_networks: ["10.0.0.0/8"], org_future: 7, clipboard_allowed: "maybe" });
    assert.equal(policiesChange(own, formOf(own)), null);
    assert.equal(policiesChange(own, formOf(own, { unlock_max_seconds: " 0600 ", allowed_networks: "\n 10.0.0.0/8 \r\n\n" })), null);
    const form = formOf(own, {
      unlock_max_seconds: "60",
      export_allowed: "yes",
      key_protection: "any",
      min_client_version: " 2026.12.7 ",
      clipboard_clear_seconds: "soon",
      attestation_required: "none",
      attestation_boot_keys: "aa\n\n  bb\n",
      attestation_max_age_seconds: "86400",
      machine_sign_in: "spiffe",
    });
    assert.deepEqual(policiesChange(own, form), {
      operation: "set_policy",
      set: {
        unlock_max_seconds: { scope: "client", value: 60 },
        key_protection: { scope: "client", value: "any" },
        clipboard_clear_seconds: { scope: "client", value: "soon" },
        export_allowed: { scope: "client", value: true },
        min_client_version: { scope: "client", value: "2026.12.7" },
        attestation_required: { scope: "server", value: "none" },
        attestation_boot_keys: { scope: "server", value: ["aa", "bb"] },
        attestation_max_age_seconds: { scope: "server", value: 86_400 },
        machine_sign_in: { scope: "server", value: "spiffe" },
      },
    });
    assert.equal(typedPolicies(own, form).size, 9);
  });

  test("a cleared held key and a release newer than the server's are problems", () => {
    const own = holding({ unlock_max_seconds: 600, min_client_version: "2099.1.1" });
    const problem = (changes) => policyProblem(own, formOf(own, changes), "2026.12.20");
    assert.equal(problem({}), null, "a value the form leaves alone is no problem");
    assert.deepEqual(problem({ unlock_max_seconds: " " }), { key: "policy-clear-remove", args: { key: "unlock_max_seconds" } });
    assert.deepEqual(problem({ min_client_version: "2026.12.21" }), { key: "policy-version-newer", args: { version: "2026.12.20" } });
    assert.equal(problem({ min_client_version: "2026.12.20" }), null);
  });

  test("releases compare number by number with the server's", () => {
    for (const [version, server, newer] of [
      ["2026.12.19", "2026.12.20", false],
      ["2026.12.20", "2026.12.20", false],
      ["2026.12.21", "2026.12.20", true],
      ["2027.1.1", "2026.12.20", true],
      ["2026.9.30", "2026.12.20", false],
      ["2026.12.7", "1.0.0", true],
      ["2026.12.7", "", true],
      ["latest", "2026.12.20", false],
    ]) {
      assert.equal(newerThanServer(version, server), newer, `${version} on ${server}`);
    }
  });
});

describe("what an entry changes", () => {
  test("a settings entry lists the settings that differ, though it carries all of them", () => {
    const entry = entryOf("org.settings", { settings: { device_approval: "manual", two_admin: true, auto_join: false, offline_reads: true } });
    assert.deepEqual(entryChanges(entry, state), [
      { key: "two_admin", from: false, to: true },
      { key: "offline_reads", from: false, to: true },
    ]);
  });

  test("a policy entry lists set, removed and unknown keys with their old value", () => {
    const entry = entryOf("org.policy", {
      set: { export_allowed: { scope: "client", value: false }, org_future: { scope: "client", value: 7 } },
      unset: ["unlock_max_seconds", "clipboard_allowed"],
    });
    const held = holding({ export_allowed: true, unlock_max_seconds: 60 });
    assert.deepEqual(entryChanges(entry, held), [
      { key: "export_allowed", from: true, to: false },
      { key: "org_future", from: null, to: 7 },
      { key: "unlock_max_seconds", from: 60, to: null },
      { key: "clipboard_allowed", from: null, to: null },
    ]);
    assert.deepEqual(describeEntry(entry, held, new Map(), new Map()), {
      key: "entry-org-policy",
      args: { keys: "export_allowed, org_future, unlock_max_seconds, clipboard_allowed" },
    });
  });

  test("a recovery entry lists the old and the new recipient", () => {
    const { postQuantum, classic } = RECIPIENTS;
    const changes = (from, to) => entryChanges(entryOf("recovery.set", { recipient: to }), { ...state, recovery: from });
    assert.deepEqual(changes(null, classic), [{ key: "recovery", from: null, to: classic }]);
    assert.deepEqual(changes(classic, null), [{ key: "recovery", from: classic, to: null }]);
    assert.equal(bringsClassic(changes(null, classic)), true);
    assert.equal(bringsClassic(changes(classic, postQuantum)), false);
    assert.equal(bringsClassic(changes(classic, null)), false);
    assert.equal(recoveryEffect(changes(null, classic)[0]), "recovery-effect-first");
    assert.equal(recoveryEffect(changes(classic, postQuantum)[0]), "recovery-effect-replace");
    assert.equal(recoveryEffect(changes(classic, null)[0]), "recovery-effect-remove");
  });

  test("a new recovery recipient is read from what a person pastes", () => {
    const { postQuantum, classic, ssh, plugin } = RECIPIENTS;
    assert.deepEqual(recoveryInput(` ${postQuantum}\n`), { recipient: postQuantum });
    assert.deepEqual(recoveryInput(`\t${classic} `), { recipient: classic });
    for (const other of [ssh, plugin, "age1tag1qqqqqq"]) {
      assert.deepEqual(recoveryInput(other), { problem: "recovery-cli-only" }, other);
    }
    for (const secret of ["AGE-SECRET-KEY-1QQQ", "age-secret-key-pq-1qqq", `# public key: ${classic}\nAGE-SECRET-KEY-1QQQ\n`]) {
      assert.deepEqual(recoveryInput(secret), { problem: "recovery-secret" });
    }
    // Two recipients in one paste are no plugin's, and core.wasm refuses them.
    assert.deepEqual(recoveryInput(classic + classic), { recipient: classic + classic });
  });

  test("an entry of another kind lists nothing", () => {
    assert.deepEqual(entryChanges({ kind: "member.role", body: { user: WRITER, role: "none" } }, state), []);
  });
});

describe("machines", () => {
  const MACHINE = "b1".repeat(16);
  const NEW = "b2".repeat(16);
  const ID = "spiffe://example.org/ci";
  const digest = (byte) => b64(new Uint8Array(32).fill(byte));
  const device = (id, user, byte, active = true) => [id, { record: { id, user, label: `laptop ${byte}` }, digest: digest(byte), active }];
  const machine = (id, name) => ({ id, name, email: "", machine: true });
  const users = [...USERS, machine(NEW, "new")];
  const workload = (spiffeId, ...bytes) => ({ spiffeId, devices: new Set(bytes.map(digest)), boundSeq: spiffeId && 3 });
  /** Two recorded machines, `MACHINE` bound and unknown to the server and `READER` without an ID. */
  const recorded = () => ({
    ...state,
    members: new Map([...state.members, [MACHINE, "member"], [NEW, "member"]]),
    devices: new Map([device("d1", MACHINE, 1), device("d2", MACHINE, 2, false), device("d3", WRITER, 3), device("d4", NEW, 4)]),
    trustDomains: new Set(["other.example", "example.org"]),
    workloads: new Map([[MACHINE, workload(ID, 3, 2, 1)], [READER, workload(null)]]),
  });

  test("rows label a digest only with an active device of the same user", () => {
    const { domains, machines } = workloadRows(recorded(), users);
    assert.deepEqual(domains, ["example.org", "other.example"]);
    const [bound, unbound] = machines;
    assert.deepEqual([bound.user, bound.name, bound.machine, bound.spiffeId], [MACHINE, MACHINE, false, ID]);
    assert.deepEqual(bound.devices.map(({ text, label }) => [text, label]), [
      ["01".repeat(32), "laptop 1"],
      ["02".repeat(32), null],
      ["03".repeat(32), null],
    ]);
    assert.deepEqual([unbound.user, unbound.spiffeId, unbound.devices], [READER, null, []]);
  });

  test("only plain members without a record, whom the server marks as machines, are bindable", () => {
    const from = recorded();
    const others = [machine(MACHINE, "recorded"), machine("b3".repeat(16), "no member"), machine("b4".repeat(16), "approver")];
    from.members.set("b4".repeat(16), "approver");
    const rows = bindable(from, [...users, ...others]);
    assert.deepEqual(rows, [{ user: NEW, name: "machine:new", role: "member", devices: [{ id: "d4", label: "laptop 4", digest: digest(4) }] }]);
  });

  test("a trust lists the domain, and a distrust the bindings of exactly that domain", () => {
    const from = recorded();
    from.workloads.set(NEW, workload("spiffe://example.org.evil/x"));
    const changes = (trust_domain, trusted) => entryChanges(entryOf("spiffe.trust", { trust_domain, trusted }), from);
    assert.deepEqual(changes("new.example", true), [{ part: "trust", domain: "new.example", from: false, to: true }]);
    assert.deepEqual(changes("example.org", false), [
      { part: "trust", domain: "example.org", from: true, to: false },
      { part: "binding", user: MACHINE, from: ID, to: null },
    ]);
    assert.deepEqual(workloadEffects(changes("new.example", true), null), ["trust-effect-on"]);
    assert.deepEqual(workloadEffects(changes("example.org", false), null), ["trust-effect-off"]);
  });

  test("a record lists its ID and devices from and to, and whom it is about", () => {
    const from = recorded();
    const entry = (user, spiffe_id, ...bytes) => entryOf("member.workload", { user, spiffe_id, devices: bytes.map(digest) });
    assert.deepEqual(entryChanges(entry(MACHINE, null, 1, 5), from), [
      { part: "spiffe_id", from: ID, to: null },
      { part: "devices", from: [1, 2, 3].map(digest), to: [1, 5].map(digest) },
    ]);
    const first = entry(NEW, ID, 4);
    assert.deepEqual(entryChanges(first, from), [
      { part: "spiffe_id", from: null, to: ID },
      { part: "devices", from: [], to: [digest(4)] },
    ]);
    const subject = entrySubject(first, from);
    assert.deepEqual(subject, { user: NEW, role: "member", devices: [{ id: "d4", label: "laptop 4", digest: digest(4) }], automatic: false });
    assert.deepEqual(workloadEffects(entryChanges(first, from), subject), ["workload-effect-bind"]);
    assert.equal(entrySubject(entryOf("spiffe.trust", { trust_domain: "a", trusted: true }), from), null);
    const automatic = { ...subject, automatic: true };
    assert.deepEqual(workloadEffects(entryChanges(entry(MACHINE, ID, 1, 5), from), automatic), ["workload-effect-listed-automatic", "workload-effect-unlisted"]);
  });

  test("a form keeps an unchanged ID and refuses to empty one", () => {
    const from = recorded();
    const change = (user, spiffeId, add = [], remove = []) => workloadChange(from, { user, spiffeId, add, remove });
    assert.deepEqual(change(MACHINE, ` ${ID} `, [digest(5), digest(5)], [digest(2)]), {
      operation: { operation: "bind_workload", user: MACHINE, spiffe_id: null, add: [digest(5)], remove: [digest(2)] },
    });
    assert.deepEqual(change(MACHINE, ""), { problem: "workload-unbind-instead" });
    assert.deepEqual(change(READER, "").operation.spiffe_id, null);
    assert.deepEqual(change(NEW, " "), { problem: "workload-id-missing" });
    assert.deepEqual(change(NEW, ID).operation, { operation: "bind_workload", user: NEW, spiffe_id: ID, add: [digest(4)], remove: [] });
  });
});

describe("descriptions", () => {
  const names = directory(USERS);
  const labels = new Map([[STORE, "prod"]]);

  test("every entry kind of the vectors has a description with resolved names", () => {
    for (const scenario of vectors.scenarios) {
      for (const step of scenario.steps) {
        if (step.result !== "ok") {
          continue;
        }
        const entry = parseEntry(parseEnvelope(step.envelope).payload);
        const description = describeEntry(entry, state, names, labels);
        assert.notEqual(description.key, "entry-unknown", entry.kind);
      }
    }
  });

  test("role changes to none read as removals", () => {
    assert.deepEqual(describeEntry({ kind: "member.role", body: { user: WRITER, role: "none" } }, state, names, labels), {
      key: "entry-member-remove",
      args: { user: "Grace" },
    });
    assert.equal(
      describeEntry({ kind: "store.grant", body: { store: STORE, principal: { user: WRITER }, role: "none" } }, state, names, labels).key,
      "entry-store-revoke",
    );
  });

  test("an unknown entry kind is named, not hidden", () => {
    assert.deepEqual(describeEntry({ kind: "org.future", body: {} }, state, names, labels), { key: "entry-unknown", args: { kind: "org.future" } });
  });

  test("every action kind has a description", () => {
    const enrollment = { device: { label: "Chrome" }, user_email: "grace@example.com", user_name: "Grace" };
    const actions = [
      { action: "approve-device", enrollment },
      { action: "join-member", user: "a5".repeat(16), name: "", email: "e@example.com" },
      { action: "remove-member", user: WRITER },
      { action: "sync-team", team: "7".repeat(32), name: "ops", exists: false, add: [], remove: [] },
      { action: "rotate-epoch", store: STORE, epoch: 2 },
      { action: "wrap-keys", store: STORE, epoch: 1, devices: ["1".repeat(32), "2".repeat(32)] },
      { action: "revoke-expired", store: STORE, principal: { user: READER } },
      { action: "revoke-grant", store: STORE, principal: { user: READER }, review: "3".repeat(32) },
      { action: "cosign-checkpoint", seq: 7 },
    ];
    const keys = actions.map((action) => describeAction(action, state, names, labels));
    assert.ok(keys.every((description) => description.key !== "action-unknown"));
    assert.deepEqual(keys[1].args, { name: "e@example.com", email: "e@example.com" });
    assert.deepEqual(keys[5].args, { count: 2, store: "prod" });
    assert.equal(describeAction({ action: "future" }, state, names, labels).key, "action-unknown");
  });
});
