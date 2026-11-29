// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

// The port of crates/pasejo-protocol/src/policy.rs: parsing policy values,
// merging layers and deciding actions. tests/vectors.test.js pins it to the
// Rust implementation through the `policy` vectors.

const PROTECTIONS = ["any", "verified", "hardware"];
const APPROVALS = ["automatic", "manual", "compared"];

/** A parsed `a.b.c` version as three numbers, or null. */
export function parseVersion(text) {
  if (typeof text !== "string") {
    return null;
  }
  const parts = text.split(".");
  if (parts.length !== 3 || parts.some((part) => !/^[0-9]+$/.test(part))) {
    return null;
  }
  const numbers = parts.map(Number);
  return numbers.every((number) => number <= 0xffffffff) ? numbers : null;
}

/** A calendar version `YYYY.M.D`, as a policy names one, or null. */
export function parseRelease(text) {
  const version = parseVersion(text);
  if (version === null) {
    return null;
  }
  const [year, month, day] = version;
  return year >= 2000 && year <= 9999 && month >= 1 && month <= 12 && day >= 1 && day <= 31 ? version : null;
}

export function compareVersions(a, b) {
  for (let index = 0; index < 3; index += 1) {
    if (a[index] !== b[index]) {
      return a[index] < b[index] ? -1 : 1;
    }
  }
  return 0;
}

export const versionText = (version) => version.join(".");

function whole(value, low, high) {
  return typeof value === "number" && Number.isInteger(value) && value >= low && value <= high ? value : null;
}

const bool = (value) => (typeof value === "boolean" ? value : null);
const oneOf = (value, values) => (values.includes(value) ? value : null);

/** Mirrors `parse`: `[name, value]` for a known key, or null. */
export function parse(key, scope, value) {
  if (scope !== "client") {
    return null;
  }
  const known = (name, parsed) => (parsed === null ? null : [name, parsed]);
  switch (key) {
    case "unlock_max_seconds":
      return known(key, whole(value, 10, 86_400));
    case "key_protection":
      return known(key, oneOf(value, PROTECTIONS));
    case "clipboard_allowed":
    case "export_allowed":
    case "file_stores_allowed":
    case "stdout_reveal_allowed":
      return known(key, bool(value));
    case "clipboard_clear_seconds":
      return known(key, whole(value, 5, 3600));
    case "approval_compare":
      return known(key, bool(value));
    case "min_client_version":
      return known(key, parseRelease(value));
    default:
      return null;
  }
}

/** Mirrors `parse_layer`: `parse` plus the two keys the log keeps in settings. */
export function parseLayer(key, scope, value) {
  if (scope === "client" && key === "offline_reads") {
    const parsed = bool(value);
    return parsed === null ? null : [key, parsed];
  }
  if (scope === "client" && key === "device_approval") {
    const parsed = oneOf(value, APPROVALS);
    return parsed === null ? null : [key, parsed];
  }
  return parse(key, scope, value);
}

/** The order of `Source`: organization entries by seq, time and author, then device, then operator. */
export function compareSources(a, b) {
  const rank = (source) => (source.organization ? 0 : source === "device" ? 1 : 2);
  if (rank(a) !== rank(b)) {
    return rank(a) - rank(b);
  }
  if (!a.organization) {
    return 0;
  }
  for (const field of ["seq", "time", "author"]) {
    if (a.organization[field] !== b.organization[field]) {
      return a.organization[field] < b.organization[field] ? -1 : 1;
    }
  }
  return 0;
}

/** serde_json's compact form with sorted keys, for ordering server-only values. */
function canonical(value) {
  if (Array.isArray(value)) {
    return `[${value.map(canonical).join(",")}]`;
  }
  if (value !== null && typeof value === "object") {
    const keys = Object.keys(value).sort();
    return `{${keys.map((key) => `${JSON.stringify(key)}:${canonical(value[key])}`).join(",")}}`;
  }
  return JSON.stringify(value);
}

/** The most permissive policy and the identity of `merge`. */
export function defaultPolicy() {
  return {
    unlock_max_seconds: null,
    key_protection: "any",
    clipboard_allowed: true,
    clipboard_clear_seconds: null,
    export_allowed: true,
    file_stores_allowed: true,
    stdout_reveal_allowed: true,
    offline_reads: true,
    device_approval: "automatic",
    min_client_version: null,
    unsupported: new Set(),
    server_only: new Map(),
    sources: new Map(),
  };
}

function apply(policy, key, scope, value, source, parser) {
  const known = parser(key, scope, value);
  if (known === null) {
    if (scope === "server") {
      policy.server_only.set(key, value);
    } else {
      policy.unsupported.add(key);
    }
    return;
  }
  const [name, parsed] = known;
  if (name === "approval_compare") {
    if (parsed) {
      policy.device_approval = "compared";
    }
    policy.sources.set("device_approval", source);
    return;
  }
  policy[name] = parsed;
  policy.sources.set(name, source);
}

/** Mirrors `Policy::from_log` over a replayed `OrgLog`. */
export function fromLog(log) {
  const { state } = log;
  const policy = defaultPolicy();
  for (const [key, held] of [...state.policy].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))) {
    const source = { organization: { seq: held.seq, time: held.time, author: held.author } };
    apply(policy, key, held.scope, held.value, source, parse);
  }
  policy.offline_reads = state.settings.offline_reads;
  const compare = policy.device_approval === "compared";
  policy.device_approval =
    state.settings.device_approval === "automatic" ? "automatic" : compare ? "compared" : "manual";
  const settingsEntry = [...log.parsed].reverse().find((entry) => entry.kind === "org.genesis" || entry.kind === "org.settings");
  if (settingsEntry) {
    const source = { organization: { seq: settingsEntry.seq, time: settingsEntry.time, author: settingsEntry.author } };
    policy.sources.set("offline_reads", source);
    if (policy.device_approval !== "compared") {
      policy.sources.set("device_approval", source);
    }
  }
  return policy;
}

/** Mirrors `Policy::from_entries`: a layer from `{key: {scope, value}}`. */
export function fromEntries(entries, source) {
  const policy = defaultPolicy();
  for (const key of Object.keys(entries).sort()) {
    apply(policy, key, entries[key].scope, entries[key].value, source, parseLayer);
  }
  return policy;
}

const minOption = (a, b) => (a === null ? b : b === null ? a : Math.min(a, b));
const maxOf = (order) => (a, b) => (order.indexOf(a) >= order.indexOf(b) ? a : b);

function valueOf(policy, key) {
  const value = policy[key];
  return value === undefined ? "" : JSON.stringify(value);
}

function mergeTwo(a, b) {
  const merged = {
    unlock_max_seconds: minOption(a.unlock_max_seconds, b.unlock_max_seconds),
    key_protection: maxOf(PROTECTIONS)(a.key_protection, b.key_protection),
    clipboard_allowed: a.clipboard_allowed && b.clipboard_allowed,
    clipboard_clear_seconds: minOption(a.clipboard_clear_seconds, b.clipboard_clear_seconds),
    export_allowed: a.export_allowed && b.export_allowed,
    file_stores_allowed: a.file_stores_allowed && b.file_stores_allowed,
    stdout_reveal_allowed: a.stdout_reveal_allowed && b.stdout_reveal_allowed,
    offline_reads: a.offline_reads && b.offline_reads,
    device_approval: maxOf(APPROVALS)(a.device_approval, b.device_approval),
    min_client_version:
      a.min_client_version === null
        ? b.min_client_version
        : b.min_client_version === null || compareVersions(a.min_client_version, b.min_client_version) >= 0
          ? a.min_client_version
          : b.min_client_version,
    unsupported: new Set([...a.unsupported, ...b.unsupported]),
    server_only: new Map(a.server_only),
    sources: new Map(),
  };
  for (const [key, value] of b.server_only) {
    const held = merged.server_only.get(key);
    if (held === undefined || canonical(value) < canonical(held)) {
      merged.server_only.set(key, value);
    }
  }
  for (const key of new Set([...a.sources.keys(), ...b.sources.keys()])) {
    const candidates = [a, b]
      .filter((layer) => layer.sources.has(key) && valueOf(layer, key) === valueOf(merged, key))
      .map((layer) => layer.sources.get(key))
      .sort(compareSources);
    if (candidates.length > 0) {
      merged.sources.set(key, candidates[0]);
    }
  }
  return merged;
}

/** The strictest value of every key across `layers`. */
export function merge(layers) {
  return layers.reduce(mergeTwo, defaultPolicy());
}

/** The time after which a copied value is cleared: `wanted`, capped by the policy. */
export function clipboardClear(policy, wanted) {
  return policy.clipboard_clear_seconds === null ? wanted : Math.min(wanted, policy.clipboard_clear_seconds);
}

const RELEASES = new Set(["reveal", "copy", "fill", "export", "print", "offline_write", "offline_read", "unlock"]);

/** Whether a device protection meets a required level. */
export function meets(protection, required) {
  if (required === "any" || protection === "browser" || protection === "hardware") {
    return true;
  }
  return required === "verified" && (protection === "passphrase" || protection === "sealed");
}

/**
 * Mirrors `Policy::decide`. `action` is `{action, seconds?, compared?}` and
 * `client` is `{version: [a, b, c], protection, machine}`. Returns null when
 * allowed, else `{key, reason, source}` with the reason in the vectors' form.
 */
export function decide(policy, action, client) {
  const deny = (key, reason) => ({ key, reason, source: policy.sources.get(key) ?? null });
  const releases = RELEASES.has(action.action);
  if (releases && policy.unsupported.size > 0) {
    return { ...deny([...policy.unsupported].sort()[0], "unsupported"), source: null };
  }
  if (policy.min_client_version !== null && compareVersions(client.version, policy.min_client_version) < 0) {
    return deny("min_client_version", { outdated: versionText(policy.min_client_version) });
  }
  if (releases && !client.machine && !meets(client.protection, policy.key_protection)) {
    return deny("key_protection", { protection: policy.key_protection });
  }
  switch (action.action) {
    case "copy":
      return !client.machine && !policy.clipboard_allowed ? deny("clipboard_allowed", "forbidden") : null;
    case "export":
      return policy.export_allowed ? null : deny("export_allowed", "forbidden");
    case "print":
      return !client.machine && !policy.stdout_reveal_allowed ? deny("stdout_reveal_allowed", "forbidden") : null;
    case "use_file_store":
      return policy.file_stores_allowed ? null : deny("file_stores_allowed", "forbidden");
    case "offline_write":
    case "offline_read":
      return policy.offline_reads ? null : deny("offline_reads", "forbidden");
    case "unlock":
      return !client.machine && policy.unlock_max_seconds !== null && action.seconds > policy.unlock_max_seconds
        ? deny("unlock_max_seconds", { limit: policy.unlock_max_seconds })
        : null;
    case "approve":
      return !action.compared && policy.device_approval === "compared" ? deny("device_approval", "not_compared") : null;
    default:
      return null;
  }
}

/** The policy in the vectors' summary form. */
export function policySummary(policy) {
  const sortedObject = (entries) => Object.fromEntries([...entries].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)));
  return {
    unlock_max_seconds: policy.unlock_max_seconds,
    key_protection: policy.key_protection,
    clipboard_allowed: policy.clipboard_allowed,
    clipboard_clear_seconds: policy.clipboard_clear_seconds,
    export_allowed: policy.export_allowed,
    file_stores_allowed: policy.file_stores_allowed,
    stdout_reveal_allowed: policy.stdout_reveal_allowed,
    offline_reads: policy.offline_reads,
    device_approval: policy.device_approval,
    min_client_version: policy.min_client_version === null ? null : versionText(policy.min_client_version),
    unsupported: [...policy.unsupported].sort(),
    server_only: sortedObject(policy.server_only),
    sources: sortedObject(policy.sources),
  };
}

/** The policy the console holds the organization to: its log's, merged with the server operator's layer. */
export function effective(log, operator = {}) {
  return merge([fromLog(log), fromEntries(operator ?? {}, "operator")]);
}
