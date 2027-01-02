// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

// Rows the console shows, computed from the verified log state, the user
// directory and the store indexes this browser could open. Pure functions:
// they take data and return data.

import { digestText, orgFingerprint, parseRecord, postQuantum, validRecord } from "./device.js";
import { unb64 } from "./encoding.js";
import { activeDevice, parsePrincipalKey, principalKey, storeRoleRank } from "./log.js";

/** How a user is named: `machine:NAME` for machines, else name or email. */
export function userDisplay(user) {
  if (user.machine) {
    return `machine:${user.name}`;
  }
  return user.name || user.email || user.id;
}

/** A map from user identifier to display name. */
export function directory(users) {
  return new Map(users.map((user) => [user.id, userDisplay(user)]));
}

function nameOf(names, id) {
  return names.get(id) ?? id;
}

const byText = (key) => (left, right) => key(left).localeCompare(key(right));

/** Whether `user` is an admin in the verified log. */
export function isAdmin(state, user) {
  return state.members.get(user) === "admin";
}

/** The command that joins an organization; the quotes hold the spaces of the grouped fingerprint. */
export function joinCommand(origin, org, fingerprint) {
  return `pasejo org join ${origin} ${org} --fingerprint "${fingerprint}"`;
}

/**
 * What another device needs to join the organization of the verified `log`
 * on the server at `origin`. The CLI signs in to a server before it joins
 * an organization there.
 */
export function connection(log, origin) {
  const { org } = log.state;
  const fingerprint = orgFingerprint(unb64(log.fingerprintHash));
  return { url: origin, org, fingerprint, commands: `pasejo server login ${origin}\n${joinCommand(origin, org, fingerprint)}` };
}

/**
 * Whether the server lets a new device ask to join: `open`, or the plan
 * phase, `lapsed` or `disabled`, that refuses it. Only admins read the
 * plan; anybody else learns of a disabled organization from the refused
 * user list.
 */
export function deviceAdmission({ plan, usersError }) {
  if (plan?.phase === "disabled" || usersError?.code === "plan_disabled") {
    return "disabled";
  }
  return plan?.phase === "lapsed" ? "lapsed" : "open";
}

/**
 * What the organization uses of each limit of its plan, from the server's
 * plan view. `limit` is `null` when unlimited; `state` is `reached` or
 * `over`, which a change to a smaller plan leads to. The limits of a plan
 * the server's catalog lacks are all zero and say nothing about the usage,
 * so its rows carry no state.
 */
export function planRows({ limits, usage, unknown_plan }) {
  const row = (key, used, limit, bytes = false) => {
    const reached = unknown_plan || limit === null || used < limit ? null : "reached";
    return { key, used, limit, bytes, state: reached && used > limit ? "over" : reached };
  };
  return [
    row("seats", usage.seats, limits.seats),
    row("devices", usage.devices_per_person.most, limits.devices_per_person),
    row("stores", usage.stores, limits.stores),
    row("storage", usage.storage_bytes, limits.storage_bytes, true),
  ];
}

/** The names of the users who cannot add another device. */
export function atDeviceLimit(plan, users) {
  if (plan.unknown_plan) {
    return [];
  }
  const names = directory(users);
  return plan.usage.devices_per_person.at_limit.map((user) => nameOf(names, user)).sort(byText((name) => name));
}

export function memberRows(state, users) {
  const names = directory(users);
  const emails = new Map(users.map((user) => [user.id, user.email]));
  return [...state.members]
    .map(([id, role]) => ({
      id,
      name: nameOf(names, id),
      email: emails.get(id) ?? "",
      role,
      devices: [...state.devices.values()].filter((device) => device.active && device.record.user === id).length,
      recorded: state.workloads.has(id),
      spiffeId: state.workloads.get(id)?.spiffeId ?? null,
    }))
    .sort(byText((row) => row.name));
}

/** The active devices of `user` in the verified log, each with the digest a machine's record lists. */
function activeDevices(state, user) {
  return [...state.devices.values()]
    .filter((device) => device.active && device.record.user === user)
    .map(({ record, digest }) => ({ id: record.id, label: record.label, digest }))
    .sort(byText((device) => device.label));
}

/**
 * The trusted SPIFFE domains and the recorded machines. Both, and the
 * devices of a machine, come from the verified log; its `name` and whether
 * it is a `machine` are the server's word. A listed device has the `label`
 * of the user's active device with its digest, or null for none.
 */
export function workloadRows(state, users) {
  const names = directory(users);
  const machines = new Set(users.filter(({ machine }) => machine).map(({ id }) => id));
  return {
    domains: [...state.trustDomains].sort(),
    machines: [...state.workloads]
      .map(([user, { spiffeId, devices }]) => {
        const labels = new Map(activeDevices(state, user).map(({ digest, label }) => [digest, label]));
        return {
          user,
          name: nameOf(names, user),
          machine: machines.has(user),
          spiffeId,
          devices: [...devices]
            .map((digest) => ({ digest, text: digestText(digest), label: labels.get(digest) ?? null }))
            .sort(byText(({ text }) => text)),
        };
      })
      .sort(byText((row) => row.name)),
  };
}

/**
 * The members an admin may record as a machine: plain members in the log
 * without a record, whom the server marks as machines.
 */
export function bindable(state, users) {
  return users
    .filter(({ id, machine }) => machine && state.members.get(id) === "member" && !state.workloads.has(id))
    .map((user) => ({ user: user.id, name: userDisplay(user), role: state.members.get(user.id), devices: activeDevices(state, user.id) }))
    .sort(byText((row) => row.name));
}

/**
 * `operation` listing the active devices of its user as well, which the log
 * demands of a first record. Any other operation stays as it is.
 */
export function listingActive(state, operation) {
  if (operation.operation !== "bind_workload" || state.workloads.has(operation.user)) {
    return operation;
  }
  const active = activeDevices(state, operation.user).map(({ digest }) => digest);
  return { ...operation, add: [...new Set([...active, ...operation.add])] };
}

/**
 * The `operation` that records what `form` holds for `user`, or the message
 * key of the `problem` that keeps it from being drafted. `add` and `remove`
 * are digests. core.wasm reads the SPIFFE ID.
 */
export function workloadChange(state, { user, spiffeId, add, remove }) {
  const held = state.workloads.get(user);
  const typed = spiffeId.trim();
  if (typed === "" && held?.spiffeId) {
    return { problem: "workload-unbind-instead" };
  }
  if (typed === "" && !held) {
    return { problem: "workload-id-missing" };
  }
  const kept = typed === "" || typed === held?.spiffeId;
  return { operation: listingActive(state, { operation: "bind_workload", user, spiffe_id: kept ? null : typed, add: [...new Set(add)], remove }) };
}

/** What removing `user` takes from them, besides the membership. */
export function removalOf(state, user) {
  return {
    devices: [...state.devices.values()].filter((device) => device.active && device.record.user === user).length,
    teams: [...state.teams.values()]
      .filter((team) => team.members.has(user))
      .map((team) => team.name)
      .sort(byText((name) => name)),
    stores: [...state.stores].filter(([, store]) => !store.deleted && store.grants.has(`user:${user}`)).map(([id]) => id),
  };
}

/**
 * A team as its deletion ends it: name, member identifiers and the grants
 * on stores that still exist as `[store, role, expires]`, both sorted so
 * that equal teams compare equal. Null for a team that does not exist.
 */
function heldTeam(state, id) {
  const team = state.teams.get(id);
  if (!team) {
    return null;
  }
  const grants = [...state.stores]
    .filter(([, store]) => !store.deleted && store.grants.has(`team:${id}`))
    .map(([store, { grants: held }]) => {
      const { role, expires } = held.get(`team:${id}`);
      return [store, role, expires];
    })
    .sort(([left], [right]) => (left < right ? -1 : 1));
  return { name: team.name, members: [...team.members].sort(), grants };
}

/**
 * What `operation` changes, as `state` holds it: a member's role, the
 * direct grant of a person or team as `{role, expires}`, whether a person
 * is in a team, or a team with its members and grants; null for none.
 */
export function heldBefore(state, operation) {
  if (operation.operation === "create_team") {
    return null;
  }
  if (operation.operation === "set_team_member") {
    return state.teams.get(operation.team)?.members.has(operation.user) ?? null;
  }
  if (operation.operation === "delete_team") {
    return heldTeam(state, operation.team);
  }
  if (operation.operation === "grant_store") {
    const grant = state.stores.get(operation.store)?.grants.get(principalKey(operation.principal));
    return grant ? { role: grant.role, expires: grant.expires } : null;
  }
  return state.members.get(operation.user) ?? null;
}

/** What `operation` leaves in place of `heldBefore`. */
export function heldAfter(operation) {
  if (operation.operation === "create_team") {
    return operation.name;
  }
  if (operation.operation === "set_team_member") {
    return operation.member;
  }
  if (operation.operation === "delete_team") {
    return null;
  }
  if (operation.role === "none") {
    return null;
  }
  return operation.operation === "grant_store" ? { role: operation.role, expires: operation.expires } : operation.role;
}

/**
 * When something whose last day is `text` (YYYY-MM-DD) ends, such as a grant
 * or the time to decide a review: the end of that UTC day, in milliseconds.
 * Null for anything but a day that exists.
 */
export function dueDay(text) {
  const match = /^(\d{4})-(\d{2})-(\d{2})$/.exec(text);
  if (!match) {
    return null;
  }
  const [year, month, day] = match.slice(1).map(Number);
  const start = new Date(Date.UTC(year, month - 1, day));
  const exists = year >= 1970 && start.getUTCFullYear() === year && start.getUTCMonth() === month - 1 && start.getUTCDate() === day;
  return exists ? Date.UTC(year, month - 1, day + 1) : null;
}

/** The last UTC day before `expires` as a date field holds it, empty for no expiry. */
export function lastDay(expires) {
  return expires === null ? "" : new Date(Math.min(expires - 1, Date.UTC(9999, 11, 31))).toISOString().slice(0, 10);
}

/**
 * The expiry the date field's `text` asks for, given the one `before`: the
 * same moment while the day is the same, null for no expiry, and undefined
 * for text that names no day.
 */
export function expiryOf(text, before) {
  if (text === lastDay(before)) {
    return before;
  }
  return text === "" ? null : (dueDay(text) ?? undefined);
}

/** The members and teams without a direct grant on `store`, people first. */
export function grantable(state, users, store) {
  const { grants } = state.stores.get(store);
  const names = directory(users);
  const free = (principals) =>
    principals
      .map((principal) => ({ key: principalKey(principal), team: Boolean(principal.team), name: principalName(principal, state, names) }))
      .filter(({ key }) => !grants.has(key))
      .sort(byText((row) => row.name));
  return [...free([...state.members.keys()].map((user) => ({ user }))), ...free([...state.teams.keys()].map((team) => ({ team })))];
}

/** The consequences of a draft a person confirms before the change is made. */
const WARNINGS = new Set(["store_without_admin", "store_admins_expire", "team_access"]);

/** What a person reads before confirming `draft`: the consequences for stores, then the core's own warnings. */
export function warningsOf({ consequences, warnings }) {
  return [...consequences.filter(({ consequence }) => WARNINGS.has(consequence)), ...warnings];
}

/** The protections that set a device apart from the ones people work on. */
const MARKS = new Set(["paper", "machine"]);

/**
 * The organization's devices as `user` sees them on device `me`. A row is
 * `revocable` where the log lets `user` revoke the device: members their
 * own, admins every one.
 */
export function deviceRows(state, users, fingerprints, me, user) {
  const names = directory(users);
  const admin = isAdmin(state, user);
  return [...state.devices.values()]
    .map(({ record, active }) => ({
      id: record.id,
      label: record.label,
      kind: record.kind,
      user: nameOf(names, record.user),
      userId: record.user,
      mark: MARKS.has(record.protection) ? record.protection : null,
      active,
      revocable: active && state.members.has(user) && (admin || record.user === user),
      fingerprint: fingerprints.get(record.id) ?? "",
      mine: record.id === me,
    }))
    .sort((left, right) => Number(right.active) - Number(left.active) || left.user.localeCompare(right.user));
}

/**
 * What revoking `device` from the browser `me` costs beyond the device
 * itself, most severe first: `locks-out` when no active device of an admin
 * or approver remains, `last-device` when its owner keeps none but paper
 * devices, `this-browser`, `paper` and `machine`. An admin's paper device
 * approves a device of its owner, so it prevents a lockout.
 */
export function revocationWarnings(state, device, me) {
  const { record } = state.devices.get(device);
  const others = [...state.devices.values()].filter((held) => held.active && held.record.id !== device).map((held) => held.record);
  const lockedOut = !others.some((other) => ["admin", "approver"].includes(state.members.get(other.user)));
  const last = !others.some((other) => other.user === record.user && other.protection !== "paper");
  return [
    lockedOut ? "locks-out" : null,
    last && !lockedOut ? "last-device" : null,
    device === me ? "this-browser" : null,
    MARKS.has(record.protection) ? record.protection : null,
  ].filter((warning) => warning !== null);
}

/** The people `ids` as `{id, name}`, by name. */
function people(ids, users) {
  const names = directory(users);
  return [...ids].map((id) => ({ id, name: nameOf(names, id) })).sort(byText((person) => person.name));
}

export function teamRows(state, users) {
  return [...state.teams]
    .map(([id, team]) => ({ id, name: team.name, members: people(team.members, users) }))
    .sort(byText((row) => row.name));
}

/** The members of the organization who are not in `team`. */
export function joinable(state, users, team) {
  const members = state.teams.get(team)?.members ?? new Set();
  return people([...state.members.keys()].filter((user) => !members.has(user)), users);
}

/** Everybody who may review access: the members of the organization. */
export function reviewers(state, users) {
  return people([...state.members.keys()], users);
}

/** How a grant's holder is named. */
export function principalName(principal, state, names) {
  if (principal.user) {
    return nameOf(names, principal.user);
  }
  return state.teams.get(principal.team)?.name ?? principal.team;
}

/** The label of a store, or its identifier when this browser cannot read it. */
export function storeName(store, labels) {
  return labels.get(store) ?? store;
}

export function storeRows(state, users, labels, now) {
  const names = directory(users);
  return [...state.stores]
    .map(([id, store]) => ({
      id,
      label: labels.get(id) ?? null,
      deleted: store.deleted,
      epoch: store.epochs.length > 0 ? store.epochs.length - 1 : null,
      grants: [...store.grants]
        .map(([key, grant]) => {
          const principal = parsePrincipalKey(key);
          return {
            principal,
            name: principalName(principal, state, names),
            team: Boolean(principal.team),
            role: grant.role,
            expires: grant.expires,
            expired: grant.expires !== null && grant.expires <= now,
          };
        })
        .sort((left, right) => storeRoleRank(right.role) - storeRoleRank(left.role) || left.name.localeCompare(right.name)),
    }))
    .sort((left, right) => Number(left.deleted) - Number(right.deleted) || (left.label ?? left.id).localeCompare(right.label ?? right.id));
}

/**
 * The stores `user` may open an access review of, as the server decides it:
 * an organization admin of every store, anybody else of those they
 * administer, which `administered` holds.
 */
export function reviewableStores(state, user, administered) {
  const admin = isAdmin(state, user);
  return [...state.stores].filter(([id, store]) => !store.deleted && (admin || administered.has(id))).map(([id]) => id);
}

/** Stores whose current epoch gave this device a names-only wrapping. */
export function readableStores(state, device) {
  return [...state.stores]
    .filter(([, store]) => !store.deleted && store.epochs.length > 0 && store.epochs.at(-1).namesOnly.has(device))
    .map(([id]) => id);
}

const YES_NO = ["yes", "no"];

/** The organization's settings and the choices each offers, in the order they are shown. */
export const SETTINGS = [
  { key: "device_approval", options: ["manual", "automatic"] },
  { key: "two_admin", options: YES_NO },
  { key: "auto_join", options: YES_NO },
  { key: "offline_reads", options: YES_NO },
  { key: "pq_wrappings", options: YES_NO },
];

/** What the server's operator may require of a setting, loosest first. */
const STRICTNESS = {
  device_approval: ["automatic", "manual", "compared"],
  offline_reads: [true, false],
};

/** How a form control writes a value: `yes` and `no`, one list item per line, anything else as text. */
function controlText(value) {
  if (typeof value === "boolean") {
    return value ? "yes" : "no";
  }
  return Array.isArray(value) ? value.join("\n") : String(value ?? "");
}

/** The value a choice of a yes or no control stands for; any other text is itself. */
const chosen = (text) => (YES_NO.includes(text) ? text === "yes" : text);

/**
 * The settings with the organization's own value, as `text` in its form
 * control too, and in `operator` the value the server's operator requires
 * instead when it is stricter, else `null`.
 */
export function settingRows(state, operator) {
  return SETTINGS.map(({ key, options }) => {
    const value = state.settings[key];
    const order = STRICTNESS[key] ?? [];
    const required = key === "device_approval" && operator.approval_compare?.value === true ? "compared" : operator[key]?.value;
    return { key, options, value, text: controlText(value), operator: order.indexOf(required) > order.indexOf(value) ? required : null };
  });
}

/**
 * The operation that changes the settings whose choice in `form`, a map
 * from key to control text, differs from the organization's own value, or
 * `null` when none does. Settings the form leaves alone stay out of the
 * operation, so it keeps what another admin changed meanwhile.
 */
export function settingsChange(state, form) {
  const changed = settingRows(state, {}).filter((row) => form.has(row.key) && form.get(row.key) !== row.text);
  return changed.length === 0
    ? null
    : { operation: "change_settings", settings: Object.fromEntries(changed.map(({ key }) => [key, chosen(form.get(key))])) };
}

/**
 * The policies the console sets: the scope each takes and the control that
 * writes it. core.wasm checks the values of client policies and the server
 * those of its own, so the ranges here are hints for the person.
 */
export const POLICY_FIELDS = [
  { key: "unlock_max_seconds", scope: "client", input: "integer", min: 10, max: 86_400 },
  { key: "key_protection", scope: "client", input: "choice", options: ["any", "verified", "hardware"] },
  { key: "clipboard_allowed", scope: "client", input: "choice", options: YES_NO },
  { key: "clipboard_clear_seconds", scope: "client", input: "integer", min: 5, max: 3600 },
  { key: "export_allowed", scope: "client", input: "choice", options: YES_NO },
  { key: "file_stores_allowed", scope: "client", input: "choice", options: YES_NO },
  { key: "stdout_reveal_allowed", scope: "client", input: "choice", options: YES_NO },
  { key: "approval_compare", scope: "client", input: "choice", options: YES_NO },
  { key: "min_client_version", scope: "client", input: "version" },
  { key: "allowed_networks", scope: "server", input: "list" },
  { key: "attestation_required", scope: "server", input: "choice", options: ["none", "hardware", "verified_boot"] },
  { key: "attestation_boot_keys", scope: "server", input: "list" },
  { key: "attestation_max_age_seconds", scope: "server", input: "integer", min: 3600, max: 31_536_000 },
  { key: "machine_sign_in", scope: "server", input: "choice", options: ["spiffe"] },
];

const WHOLE_NUMBER = /^\d+$/;

/** The text of a policy's control without the differences that change no value. */
function writtenText({ input }, text) {
  const trimmed = text.trim();
  if (input === "list") {
    return trimmed.split(/\s*\n\s*/).join("\n");
  }
  return input === "integer" && WHOLE_NUMBER.test(trimmed) ? String(Number(trimmed)) : trimmed;
}

/** The value a policy control's text stands for; a text that is no number stays one for the check to refuse. */
function writtenValue({ input }, text) {
  switch (input) {
    case "list":
      return text.split("\n");
    case "integer":
      return WHOLE_NUMBER.test(text) ? Number(text) : text;
    case "choice":
      return chosen(text);
    default:
      return text;
  }
}

/**
 * The policies the console sets and any other the organization holds, each
 * with the organization's own `held` record or `null`, that value as the
 * `text` of its control, and the `operator`'s value or `null`. `field` is
 * `null` for a policy the console does not know.
 */
export function policyRows(state, operator) {
  const known = new Set(POLICY_FIELDS.map(({ key }) => key));
  const row = (key, field) => {
    const held = state.policy.get(key) ?? null;
    const text = held === null ? "" : controlText(held.value);
    const fits = field?.input !== "choice" || field.options.includes(text);
    return { key, field, held, text: fits ? text : "", operator: operator[key]?.value ?? null };
  };
  return [
    ...POLICY_FIELDS.map((field) => row(field.key, field)),
    ...[...state.policy.keys()].filter((key) => !known.has(key)).sort().map((key) => row(key, null)),
  ];
}

/** The rows whose text in `form`, a map from key to control text, differs from the own value, with it as `typed`. */
function typedRows(state, form) {
  return policyRows(state, {})
    .filter(({ key, field }) => field !== null && form.has(key))
    .map((row) => ({ ...row, typed: writtenText(row.field, form.get(row.key)) }))
    .filter((row) => row.typed !== row.text);
}

/** The control texts of `form` that differ from the organization's own values. */
export function typedPolicies(state, form) {
  return new Map(typedRows(state, form).map(({ key, typed }) => [key, typed]));
}

/**
 * The operation that sets the policies whose text in `form` differs from
 * the organization's own value, or `null` when none does. A cleared control
 * is no value; `policyProblem` tells the person about it.
 */
export function policiesChange(state, form) {
  const set = typedRows(state, form)
    .filter(({ typed }) => typed !== "")
    .map(({ key, field, typed }) => [key, { scope: field.scope, value: writtenValue(field, typed) }]);
  return set.length === 0 ? null : { operation: "set_policy", set: Object.fromEntries(set) };
}

const RELEASE = /^\d+\.\d+\.\d+$/;

/**
 * Whether the release `version` is newer than the server's. A server whose
 * version is no release accepts none; a `version` that is none is left to
 * the check of its value.
 */
export function newerThanServer(version, serverVersion) {
  if (!RELEASE.test(version)) {
    return false;
  }
  if (!RELEASE.test(serverVersion)) {
    return true;
  }
  const server = serverVersion.split(".").map(Number);
  const differing = version.split(".").map((part, index) => Number(part) - server[index]).find((difference) => difference !== 0);
  return (differing ?? 0) > 0;
}

/**
 * Why the console does not draft what `form` asks for, as a message key and
 * arguments, or `null`. A `min_client_version` newer than the server's, which
 * is the version this console declares, would refuse every client that could
 * take it back.
 */
export function policyProblem(state, form, serverVersion) {
  for (const { key, typed } of typedRows(state, form)) {
    if (typed === "") {
      return { key: "policy-clear-remove", args: { key } };
    }
    if (key === "min_client_version" && newerThanServer(typed, serverVersion)) {
      return { key: "policy-version-newer", args: { version: serverVersion } };
    }
  }
  return null;
}

/** The key under which `entryChanges` lists the recovery recipient. */
const RECOVERY = "recovery";

/** An age secret key of any kind, as an identity file holds it. */
const SECRET_KEY = /age-secret-key-/i;

/** An SSH key, or a Bech32 recipient of any age plugin: `age1NAME1DATA`. */
const OTHER_RECIPIENT = /^(ssh-|age1(?!pq1)[a-z0-9+._-]{1,20}1[02-9ac-hj-np-z]*$)/;

/**
 * The recovery recipient `text` names, as `{recipient}`, or why the console
 * does not draft it, as `{problem}`, a message key. core.wasm checks that
 * the recipient decodes. An SSH key carries no checksum, and only a machine
 * with the plugin can wrap keys to a plugin's recipient, so the CLI, which
 * checks both, takes those.
 */
export function recoveryInput(text) {
  if (SECRET_KEY.test(text)) {
    return { problem: "recovery-secret" };
  }
  const recipient = text.trim();
  return OTHER_RECIPIENT.test(recipient) ? { problem: "recovery-cli-only" } : { recipient };
}

/** Whether a recovery change brings in a classic key, which a person accepts explicitly. */
export function bringsClassic(changes) {
  return changes.some(({ key, to }) => key === RECOVERY && to !== null && !postQuantum("age", to));
}

/** The message key of what follows from changing the recovery recipient. */
export function recoveryEffect({ from, to }) {
  if (to === null) {
    return "recovery-effect-remove";
  }
  return from === null ? "recovery-effect-first" : "recovery-effect-replace";
}

/** The entries about SPIFFE, whose review says what follows from each change. */
export const WORKLOAD_KINDS = new Set(["spiffe.trust", "member.workload"]);

/** What trusting or distrusting `body.trust_domain` changes: the trust, and every binding that ends with it. */
function trustChanges(body, state) {
  const domain = body.trust_domain;
  const ending = body.trusted ? [] : [...state.workloads].filter(([, { spiffeId }]) => spiffeId?.startsWith(`spiffe://${domain}/`));
  return [
    { part: "trust", domain, from: state.trustDomains.has(domain), to: body.trusted },
    ...ending.map(([user, { spiffeId }]) => ({ part: "binding", user, from: spiffeId, to: null })).sort(byText(({ from }) => from)),
  ];
}

/** What the record `body` of a machine changes: its SPIFFE ID and the digests of its listed devices. */
function recordChanges(body, state) {
  const held = state.workloads.get(body.user);
  return [
    { part: "spiffe_id", from: held?.spiffeId ?? null, to: body.spiffe_id ?? null },
    { part: "devices", from: [...(held?.devices ?? [])].sort(), to: [...body.devices].sort() },
  ];
}

/**
 * Whom a reviewed entry is about: for a machine's record its user, their
 * role and active devices, and whether listing a device lets it in without
 * a comparison. Null for every other entry.
 */
export function entrySubject(entry, state) {
  if (entry.kind !== "member.workload") {
    return null;
  }
  const { user } = entry.body;
  return { user, role: state.members.get(user) ?? null, devices: activeDevices(state, user), automatic: state.settings.device_approval === "automatic" };
}

/** The message keys of what follows from the `changes` of an entry about SPIFFE. */
export function workloadEffects(changes, subject) {
  const [first, second] = changes;
  if (first.part === "trust") {
    return [first.to ? "trust-effect-on" : "trust-effect-off"];
  }
  const rebound = first.from !== first.to;
  const active = new Set(subject.devices.map(({ digest }) => digest));
  const listed = second.to.some((digest) => !second.from.includes(digest) && !active.has(digest));
  return [
    rebound && first.to !== null && "workload-effect-bind",
    rebound && first.to !== null && first.from !== null && "workload-effect-rebind",
    rebound && first.to === null && "workload-effect-unbind",
    listed && (subject.automatic ? "workload-effect-listed-automatic" : "workload-effect-listed"),
    second.from.some((digest) => !second.to.includes(digest)) && "workload-effect-unlisted",
  ].filter(Boolean);
}

/**
 * What an entry about settings, policies, recovery or SPIFFE changes in
 * `state`, as `{key, from, to}` with `null` for a policy or recipient that
 * is not set. Entries about SPIFFE name a `part` instead of a `key`.
 * Every policy key the entry names is listed, also one that keeps its value.
 * Entries of other kinds have no list.
 */
export function entryChanges(entry, state) {
  const { body } = entry;
  switch (entry.kind) {
    case "org.settings":
      return SETTINGS.filter(({ key }) => state.settings[key] !== body.settings[key]).map(({ key }) => ({
        key,
        from: state.settings[key],
        to: body.settings[key],
      }));
    case "org.policy": {
      const held = (key) => state.policy.get(key)?.value ?? null;
      return [
        ...[...body.set].map(([key, setting]) => ({ key, from: held(key), to: setting.value })),
        ...body.unset.map((key) => ({ key, from: held(key), to: null })),
      ];
    }
    case "recovery.set":
      return [{ key: RECOVERY, from: state.recovery ?? null, to: body.recipient ?? null }];
    case "spiffe.trust":
      return trustChanges(body, state);
    case "member.workload":
      return recordChanges(body, state);
    default:
      return [];
  }
}

/** A message key and arguments describing a log entry. */
export function describeEntry(entry, state, names, labels) {
  const body = entry.body;
  const user = (id) => nameOf(names, id);
  const team = (id) => state.teams.get(id)?.name ?? id;
  switch (entry.kind) {
    case "org.settings":
      return { key: "entry-org-settings", args: {} };
    case "org.policy":
      return { key: "entry-org-policy", args: { keys: [...body.set.keys(), ...body.unset].join(", ") } };
    case "member.role":
      return body.role === "none"
        ? { key: "entry-member-remove", args: { user: user(body.user) } }
        : { key: "entry-member-role", args: { user: user(body.user), role: body.role } };
    case "device.add":
      return { key: "entry-device-add", args: { label: body.device.label, user: user(body.device.user) } };
    case "device.revoke":
      return { key: "entry-device-revoke", args: { device: state.devices.get(body.device)?.record.label ?? body.device } };
    case "device.keys":
      return { key: "entry-device-keys", args: { device: state.devices.get(body.device)?.record.label ?? body.device } };
    case "recovery.set":
      return { key: body.recipient === null ? "entry-recovery-clear" : "entry-recovery-set", args: {} };
    case "team.create":
      return { key: "entry-team-create", args: { name: body.name } };
    case "team.member":
      return { key: body.member ? "entry-team-member-add" : "entry-team-member-remove", args: { user: user(body.user), team: team(body.team) } };
    case "team.delete":
      return { key: "entry-team-delete", args: { team: team(body.team) } };
    case "store.create":
      return { key: "entry-store-create", args: { store: storeName(body.store, labels) } };
    case "store.grant":
      return body.role === "none"
        ? { key: "entry-store-revoke", args: { principal: principalName(body.principal, state, names), store: storeName(body.store, labels) } }
        : {
            key: "entry-store-grant",
            args: { principal: principalName(body.principal, state, names), role: body.role, store: storeName(body.store, labels) },
          };
    case "store.epoch":
      return { key: "entry-store-epoch", args: { store: storeName(body.store, labels) } };
    case "store.delete":
      return { key: "entry-store-delete", args: { store: storeName(body.store, labels) } };
    case "spiffe.trust":
      return { key: body.trusted ? "entry-spiffe-trust" : "entry-spiffe-distrust", args: { domain: body.trust_domain } };
    case "member.workload":
      return body.spiffe_id === null
        ? { key: "entry-workload-unbind", args: { user: user(body.user), count: body.devices.length } }
        : { key: "entry-workload-bind", args: { user: user(body.user), id: body.spiffe_id, count: body.devices.length } };
    default:
      return { key: "entry-unknown", args: { kind: entry.kind } };
  }
}

/**
 * What `user`'s place in the organization means for approving a new device
 * of theirs: whether they are a `member`, hold an active device of their
 * `own` (paper devices included) and a `paper` device among those, and
 * whether the organization approves devices in `automatic` mode.
 */
export function approvalStanding(state, user) {
  const active = [...state.devices.values()].filter((device) => device.active && device.record.user === user);
  return {
    member: state.members.has(user),
    own: active.length > 0,
    paper: active.some(({ record }) => record.protection === "paper"),
    automatic: state.settings.device_approval === "automatic",
  };
}

/**
 * The pending devices of the person `device` belongs to, other than
 * `device` itself, as `pasejo_admin::view::own_pending` picks them. Empty
 * while `device` is not active, and without records the log would refuse.
 */
export function ownPending(state, device, enrollments) {
  const current = activeDevice(state, device);
  if (!current) {
    return [];
  }
  return enrollments.flatMap(({ device: value, requested }) => {
    let record;
    try {
      record = parseRecord(value);
    } catch {
      return [];
    }
    return record.user === current.user && record.id !== device && validRecord(record) ? [{ record, requested }] : [];
  });
}

/** What the server's invitation tokens look like: a prefix and base64url. */
const INVITATION_TOKEN = /^pasejo-invite-[A-Za-z0-9_-]{1,128}$/;

/**
 * The invitation token in `text`, which is the token itself or holds a
 * link carrying it as `invitation=` in its query or fragment; `null` when
 * there is none.
 */
export function invitationToken(text) {
  const token = text.match(/[?#&]invitation=([^&#\s]*)/)?.[1] ?? text.trim();
  return INVITATION_TOKEN.test(token) ? token : null;
}

/** What an invitation is at `now`, decided in the server's order. */
function invitationState(invitation, now) {
  if (invitation.used !== undefined && invitation.used !== null) {
    return "used";
  }
  if (invitation.revoked) {
    return "revoked";
  }
  return now >= invitation.expires ? "expired" : "open";
}

/** The invitations in the server's order, newest first, with their state at `now`. */
export function invitationRows(invitations, users, now) {
  const names = directory(users);
  return invitations.map((invitation) => ({
    id: invitation.id,
    createdBy: nameOf(names, invitation.created_by),
    created: invitation.created,
    expires: invitation.expires,
    state: invitationState(invitation, now),
    usedBy: invitation.used_by ? nameOf(names, invitation.used_by) : null,
  }));
}

/**
 * What an admin passes on to the invited person: the organization, the
 * fingerprint this browser verified, and the ways to use the token. A
 * sign-up spends the token, so whoever signs up joins without it. The
 * server does not publish whether it admits invited sign-ups, so that way
 * is worded as a condition.
 */
export function invitationMessage(t, { origin, org, name, fingerprint, token, passkeys }) {
  const join = joinCommand(origin, org, fingerprint);
  return [
    t("invitation-message-intro", { org: name }),
    t("invitation-message-server", { url: origin }),
    t("invitation-message-org", { id: org }),
    t("invitation-message-fingerprint", { fingerprint }),
    "",
    t("invitation-message-account"),
    `${join} --invitation ${token}`,
    ...(passkeys
      ? ["", t("invitation-message-sign-up"), `${origin}/auth/signup?invitation=${token}`, t("invitation-message-signed-up"), join]
      : []),
  ].join("\n");
}

/** A message key and arguments describing a pending action. */
export function describeAction(action, state, names, labels) {
  const user = (id) => nameOf(names, id);
  const store = (id) => storeName(id, labels);
  switch (action.action) {
    case "approve-device":
      return {
        key: "action-approve-device",
        args: { label: action.enrollment.device.label, user: action.enrollment.user_email || action.enrollment.user_name },
      };
    case "join-member":
      return { key: "action-join-member", args: { name: action.name || action.email, email: action.email } };
    case "remove-member":
      return { key: "action-remove-member", args: { user: user(action.user) } };
    case "sync-team":
      return { key: "action-sync-team", args: { name: action.name } };
    case "rotate-epoch":
      return { key: "action-rotate-epoch", args: { store: store(action.store) } };
    case "wrap-keys":
      return { key: "action-wrap-keys", args: { count: action.devices.length, store: store(action.store) } };
    case "revoke-expired":
      return { key: "action-revoke-expired", args: { principal: principalName(action.principal, state, names), store: store(action.store) } };
    case "revoke-grant":
      return { key: "action-revoke-grant", args: { principal: principalName(action.principal, state, names), store: store(action.store) } };
    case "cosign-checkpoint":
      return { key: "action-cosign-checkpoint", args: { seq: action.seq } };
    default:
      return { key: "action-unknown", args: { action: action.action } };
  }
}

/**
 * The account's sessions in the server's order, each with the device its
 * signing key belongs to. `devices` maps a base64url signing key to
 * `{label, org}`; `ownKey` is this browser's.
 */
export function sessionRows(sessions, devices, ownKey) {
  return sessions.map((session) => {
    const { key } = session.signing_key;
    const known = devices.get(key);
    return {
      id: session.id,
      current: session.current,
      own: key === ownKey,
      device: known?.label ?? null,
      org: known?.org ?? "",
      kind: session.kind,
      source: session.source ?? null,
      created: session.created,
      expires: session.expires,
      lastUsed: session.last_used ?? null,
    };
  });
}

/**
 * The events of an account's own audit chain, newest first, with the
 * address and client that let a person recognise a foreign sign-in.
 */
export function accountAuditRows(events) {
  return [...events].reverse().map((event) => ({
    seq: event.seq,
    time: event.time,
    action: event.action,
    ip: event.ip ?? "",
    userAgent: event.user_agent ?? "",
    outcome: event.outcome,
    detail: event.detail ?? "",
  }));
}

/** Audit events with actors, stores and objects named where this browser can. */
export function auditRows(events, names, labels, objects) {
  return [...events].reverse().map((event) => ({
    seq: event.seq,
    time: event.time,
    actor: event.actor_user ? nameOf(names, event.actor_user) : "",
    action: event.action,
    store: event.store ? storeName(event.store, labels) : "",
    storeNamed: !event.store || labels.has(event.store),
    object: event.object ? (objects.get(event.object)?.name ?? event.object) : "",
    objectNamed: !event.object || objects.get(event.object)?.name !== undefined,
    outcome: event.outcome,
    detail: event.detail ?? "",
  }));
}
