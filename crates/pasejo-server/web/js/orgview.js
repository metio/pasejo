// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

// Rows the console shows, computed from the verified log state, the user
// directory and the store indexes this browser could open. Pure functions:
// they take data and return data.

import { parseRecord, validRecord } from "./device.js";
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
    }))
    .sort(byText((row) => row.name));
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
 * What `operation` changes, as `state` holds it: a member's role or the
 * direct grant of a person or team as `{role, expires}`; null for none.
 */
export function heldBefore(state, operation) {
  if (operation.operation === "grant_store") {
    const grant = state.stores.get(operation.store)?.grants.get(principalKey(operation.principal));
    return grant ? { role: grant.role, expires: grant.expires } : null;
  }
  return state.members.get(operation.user) ?? null;
}

/** What `operation` leaves in place of `heldBefore`. */
export function heldAfter(operation) {
  if (operation.role === "none") {
    return null;
  }
  return operation.operation === "grant_store" ? { role: operation.role, expires: operation.expires } : operation.role;
}

/**
 * When a grant whose last day is `text` (YYYY-MM-DD) expires: the end of
 * that UTC day, in milliseconds. Null for anything but a day that exists.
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

export function warningsOf(consequences) {
  return consequences.filter(({ consequence }) => WARNINGS.has(consequence));
}

export function deviceRows(state, users, fingerprints, me) {
  const names = directory(users);
  return [...state.devices.values()]
    .map(({ record, active }) => ({
      id: record.id,
      label: record.label,
      kind: record.kind,
      user: nameOf(names, record.user),
      active,
      fingerprint: fingerprints.get(record.id) ?? "",
      mine: record.id === me,
    }))
    .sort((left, right) => Number(right.active) - Number(left.active) || left.user.localeCompare(right.user));
}

export function teamRows(state, users) {
  const names = directory(users);
  return [...state.teams]
    .map(([id, team]) => ({ id, name: team.name, members: [...team.members].map((user) => nameOf(names, user)).sort() }))
    .sort(byText((row) => row.name));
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
 * What a settings or policy entry changes in `state`, as
 * `{key, from, to}` with `null` for a policy that is not set. Every policy
 * key the entry names is listed, also one that keeps its value. Entries of
 * other kinds have no list.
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
    default:
      return { key: "entry-unknown", args: { kind: entry.kind } };
  }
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
