// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

// The console's screens as view trees. Each view takes a translator, the
// data it shows and the handlers it calls; none of them reaches into
// another or into the transport.

import { effective } from "./log.js";
import { digestText, postQuantum, validName } from "./device.js";
import { fieldChecked, fieldValue, h } from "./view.js";
import { WORKLOAD_KINDS, accountAuditRows, atDeviceLimit, auditRows, bindable, bringsClassic, describeAction, describeEntry, deviceAdmission, deviceRows, directory, entryChanges, grantable, invitationRows, isAdmin, joinable, lastDay, memberRows, planRows, policyRows, principalName, recoveryEffect, removalOf, reviewableStores, reviewers, settingRows, storeName, storeRows, teamRows, workloadEffects, workloadRows } from "./orgview.js";

function button(label, onClick, attributes = {}) {
  return h("button", { type: "button", ...attributes, on: { click: onClick } }, label);
}

function table(headers, rows) {
  return h(
    "table",
    {},
    h("thead", {}, h("tr", {}, headers.map((header) => h("th", { scope: "col" }, header)))),
    h("tbody", {}, rows),
  );
}

function code(text) {
  return h("code", { class: "code" }, text);
}

/**
 * The top of a screen; `links` are further ways out of it, each a
 * `{label, onClick}`, beside signing out.
 */
export function header(t, signedIn, onSignOut, links = []) {
  return h(
    "header",
    { class: "top" },
    h("h1", {}, t("title")),
    signedIn
      ? h(
          "p",
          { class: "muted" },
          t("signed-in-as", { name: signedIn }),
          " ",
          links.map(({ label, onClick }) => [button(label, onClick, { class: "link" }), " "]),
          button(t("sign-out"), onSignOut, { class: "link" }),
        )
      : null,
  );
}

function accountLinks(t, onAccount, onSessions) {
  return [
    { label: t("account-audit-open"), onClick: onAccount },
    { label: t("sessions-open"), onClick: onSessions },
  ];
}

export function loading(t) {
  return h("main", { "aria-busy": "true" }, h("h1", {}, t("title")), h("p", { class: "muted" }, t("loading")));
}

export function failure(t, message, onRetry) {
  return h(
    "main",
    {},
    h("h1", {}, t("title")),
    h("p", { class: "error", role: "alert" }, message),
    onRetry ? button(t("retry"), onRetry) : null,
  );
}

export function storageUnavailable(t) {
  return h("main", {}, h("h1", {}, t("title")), h("p", { class: "error", role: "alert" }, t("storage-unavailable")));
}

/** `reason` says why the person is here, when the console signed them out. */
export function signIn(t, reason = null) {
  return h(
    "main",
    {},
    h("h1", {}, t("title")),
    reason ? h("p", { class: "notice", role: "status" }, reason) : null,
    h("h2", {}, t("sign-in-title")),
    h("p", {}, t("sign-in-intro")),
    h("p", {}, h("a", { class: "button", href: "/auth/web/start" }, t("sign-in"))),
    h("p", { class: "muted" }, h("a", { href: "break-glass.html" }, t("break-glass-link"))),
  );
}

/**
 * The form that joins an organization with an invitation's token or link,
 * filled in with `invitation`. Only the person submits it, so a link
 * somebody planted joins nothing by itself.
 */
function invitationForm(t, invitation, onJoin) {
  return h(
    "section",
    {},
    h("h3", {}, t("invite-title")),
    h("p", { class: "muted" }, t("invite-intro")),
    h(
      "form",
      {
        on: {
          submit: (event) => {
            event.preventDefault();
            return onJoin(fieldValue(event, "invitation"));
          },
        },
      },
      h("label", {}, t("invite-token"), " ", h("input", { name: "invitation", required: true, autocomplete: "off", spellcheck: "false", value: invitation ?? "" })),
      " ",
      h("button", { type: "submit" }, t("invite-join")),
    ),
  );
}

export function organizations(t, me, invitation, status, handlers) {
  return h(
    "main",
    {},
    header(t, me.name || me.email, handlers.signOut, accountLinks(t, handlers.account, handlers.openSessions)),
    h("h2", {}, t("orgs-title")),
    me.orgs.length === 0
      ? h("p", {}, t("no-orgs"))
      : h(
          "ul",
          { class: "list" },
          me.orgs.map((org) => h("li", {}, h("span", {}, org.name), " ", button(t("org-open"), () => handlers.open(org)))),
        ),
    invitationForm(t, invitation, handlers.join),
    notice({ notice: status }),
  );
}

/**
 * The first screen of an account without organization: a form founding
 * one, or why this account may not, and a form joining one by invitation.
 */
export function startOrganization(t, me, status, handlers) {
  const forbidden = me.org_creation === "forbidden";
  return h(
    "main",
    {},
    header(t, me.name || me.email, handlers.signOut, accountLinks(t, handlers.account, handlers.openSessions)),
    h("h2", {}, t("start-title")),
    forbidden
      ? [
          ...checkout(t, handlers),
          ...(handlers.checkout && me.founding_request === undefined
            ? []
            : foundingRequest(t, me.founding_request, handlers.requestFounding)),
          h("p", {}, t("start-account"), " ", code(me.user), " ", button(t("start-account-copy"), handlers.copyAccount)),
        ]
      : [
          me.founding_request === "granted" ? h("p", {}, t("start-request-granted")) : null,
          h("p", {}, t("start-intro")),
          h(
            "form",
            {
              on: {
                submit: (event) => {
                  event.preventDefault();
                  return handlers.create(fieldValue(event, "name"));
                },
              },
            },
            h("label", {}, t("start-name"), " ", h("input", { name: "name", required: true, maxlength: 200, autocomplete: "organization" })),
            " ",
            h("button", { type: "submit", class: "primary" }, t("start-create")),
          ),
          h("p", { class: "muted" }, t("start-browser")),
        ],
    invitationForm(t, handlers.invitation, handlers.join),
    notice({ notice: status }),
  );
}

/**
 * What an account that may not found an organization yet can buy on a
 * server that sells organizations: the checkout, and a way to look again
 * once the payment is recorded.
 */
function checkout(t, handlers) {
  if (!handlers.checkout) {
    return [];
  }
  return [
    h("p", {}, t("start-checkout-intro")),
    h("p", { class: "actions" }, button(t("start-checkout"), handlers.checkout, { class: "primary" }), " ", button(t("check-again"), handlers.checkAgain)),
    h("p", { class: "muted" }, t("start-checkout-wait")),
  ];
}

/** The longest note a founding request takes, in characters. */
export const MAX_REQUEST_NOTE = 280;

/**
 * What an account that may not found an organization sees: on a server
 * that takes requests for early access, the state of its request or the
 * form to make one; elsewhere, why it may not.
 */
function foundingRequest(t, state, onRequest) {
  switch (state) {
    case "pending":
      return [h("p", {}, t("start-request-pending"))];
    case "none":
    case "declined":
      return [
        h("p", {}, t(state === "declined" ? "start-request-declined" : "start-request-intro")),
        h(
          "form",
          {
            on: {
              submit: (event) => {
                event.preventDefault();
                return onRequest(fieldValue(event, "note"));
              },
            },
          },
          h("label", {}, t("start-request-note"), " ", h("input", { name: "note", maxlength: MAX_REQUEST_NOTE })),
          " ",
          h("button", { type: "submit", class: "primary" }, t("start-request-button")),
        ),
      ];
    default:
      return [h("p", {}, t("start-forbidden"))];
  }
}

/** What a session may do, by the kind the server names. */
const SESSION_KINDS = {
  person: { key: "session-kind-person" },
  machine: { key: "session-kind-machine" },
  emergency: { key: "session-kind-emergency" },
  paper: { key: "session-kind-paper" },
};

/** The sign-in routes a server records with a session. */
const SESSION_SOURCES = {
  "device-code": { key: "session-source-device-code" },
  console: { key: "session-source-console" },
  app: { key: "session-source-app" },
  workload: { key: "session-source-workload" },
  emergency: { key: "session-source-emergency" },
  paper: { key: "session-source-paper" },
};

const known = (table, name) => (Object.hasOwn(table, name ?? "") ? table[name] : null);

function sessionDevice(t, row) {
  if (row.own) {
    return t("sessions-this-browser");
  }
  return row.device === null ? h("span", { class: "muted" }, t("sessions-unknown-device")) : `${row.device} (${row.org})`;
}

function sessionRow(t, row, handlers) {
  const kind = known(SESSION_KINDS, row.kind);
  const source = known(SESSION_SOURCES, row.source);
  return h(
    "tr",
    {},
    h("td", {}, sessionDevice(t, row), row.current ? h("span", { class: "muted" }, ` – ${t("sessions-current")}`) : null),
    h("td", {}, kind ? t(kind.key) : row.kind, ", ", source ? t(source.key) : t("session-source-unknown")),
    h("td", {}, t.date(row.created)),
    h("td", {}, row.lastUsed === null ? t("sessions-last-used-never") : t.date(row.lastUsed)),
    h("td", {}, t.date(row.expires)),
    h("td", {}, button(t(row.current ? "sessions-end-current" : "sessions-end"), () => handlers.endSession(row))),
  );
}

function sessionList(t, model, handlers) {
  const { rows } = model.sessions;
  return [
    table(
      [t("col-device"), t("col-session"), t("col-signed-in"), t("col-last-used"), t("col-expires"), ""],
      rows.map((row) => sessionRow(t, row, handlers)),
    ),
    model.unnamedOrgs.length > 0 ? h("p", { class: "muted" }, t("sessions-unnamed-orgs", { orgs: model.unnamedOrgs.join(", ") })) : null,
    rows.some((row) => !row.current) ? h("p", { class: "actions" }, button(t("sessions-end-others"), handlers.endOtherSessions)) : null,
  ];
}

/** The account's live sessions, each with a way to end it. */
export function sessions(t, model, handlers) {
  const { state, error } = model.sessions;
  return h(
    "main",
    { class: "wide" },
    header(t, model.me.name || model.me.email, handlers.signOut),
    h("p", {}, button(`← ${t("orgs-title")}`, handlers.back, { class: "link" })),
    h("h2", {}, t("sessions-title")),
    h("p", {}, t("sessions-intro")),
    notice(model),
    state === "loading" ? h("p", { class: "muted", role: "status" }, t("loading")) : null,
    state === "unoffered" ? h("p", { class: "muted", role: "status" }, t("sessions-unavailable")) : null,
    state === "error" ? sectionError(t, error) : null,
    state === "done" ? sessionList(t, model, handlers) : null,
  );
}

export function confirmOrganization(t, org, fingerprint, onConfirm, onCancel) {
  return h(
    "main",
    {},
    h("h1", {}, t("title")),
    h("h2", {}, t("confirm-title")),
    h("p", {}, t("confirm-intro", { org: org.name, connect: t("connect-title") })),
    h("p", {}, code(fingerprint)),
    h("p", { class: "actions" }, button(t("confirm-button"), onConfirm, { class: "primary" }), " ", button(t("cancel"), onCancel)),
  );
}

/**
 * Shown while this browser waits for approval: who can approve it and each
 * way to do so. The commands hold only identifiers the log verified or this
 * browser drew itself and the code it computed, never text the server
 * chose, because people paste them into a shell.
 */
export function pending(t, { org, id, device, fingerprint, approvalCode, standing }, onCheck) {
  const tab = t("tab-actions");
  return h(
    "main",
    {},
    h("h1", {}, t("title")),
    h("h2", {}, t("pending-title")),
    h("p", {}, t("pending-intro", { org: org.name })),
    standing.member ? null : h("p", {}, t("pending-newcomer")),
    h("p", {}, standing.automatic ? t("pending-automatic") : standing.own ? t("pending-own") : t("pending-approver")),
    h("p", {}, t("pending-fingerprint")),
    h("p", {}, code(fingerprint)),
    h("p", {}, t("pending-code")),
    h("p", {}, code(approvalCode)),
    h(
      "p",
      {},
      standing.automatic
        ? t("pending-console-automatic", { org: org.name, tab, run: t("action-run") })
        : t("pending-console", { org: org.name, tab, approve: t("approve-button") }),
    ),
    h("p", {}, t("pending-cli")),
    h("pre", {}, `pasejo org approve --org ${id} --fingerprint ${approvalCode}`),
    standing.paper
      ? [h("p", {}, t("pending-paper")), h("pre", {}, `pasejo org paper-device approve --key FILE ${device} --fingerprint ${approvalCode}`)]
      : null,
    button(t("check-again"), onCheck),
  );
}

/** Shown when the server no longer holds the request this browser made. */
export function refused(t, org, onAskAgain, onBack) {
  return h(
    "main",
    {},
    h("h1", {}, t("title")),
    h("h2", {}, t("pending-refused-title")),
    h("p", {}, t("pending-refused", { org: org.name })),
    h("p", { class: "actions" }, button(t("ask-again"), onAskAgain), " ", button(t("orgs-title"), onBack)),
  );
}

/**
 * Shown when the organization holds this browser's device as revoked or
 * removed its owner. New keys cost an approval in every organization, so
 * the screen says what they mean before offering them.
 */
export function revoked(t, org, { renew, back }) {
  return h(
    "main",
    {},
    h("h1", {}, t("title")),
    h("h2", {}, t("revoked-title")),
    h("p", {}, t("revoked-intro", { org: org.name })),
    h("p", {}, t("revoked-everywhere")),
    h("p", {}, t("revoked-old-device")),
    h("p", {}, t("revoked-keep")),
    h("p", { class: "actions" }, button(t("revoked-renew"), renew), " ", button(t("orgs-title"), back)),
  );
}

export const TABS = ["members", "teams", "devices", "workloads", "stores", "recovery", "settings", "policies", "plan", "actions", "reviews", "integrations", "audit"];

/** The tabs only admins get, because the server answers nobody else. */
const ADMIN_TABS = new Set(["plan"]);

function tabs(t, current, admin, onSelect) {
  return h(
    "nav",
    { class: "tabs", "aria-label": t("title") },
    TABS.filter((tab) => admin || !ADMIN_TABS.has(tab)).map((tab) =>
      button(t(`tab-${tab}`), () => onSelect(tab), {
        class: tab === current ? "tab current" : "tab",
        "aria-current": tab === current ? "page" : false,
      }),
    ),
  );
}

const PLAN_ERRORS = new Set(["plan_limit", "plan_lapsed", "plan_disabled", "plan_lapsed_limit"]);

const VERIFICATION_ERRORS = new Set(["ProtocolError", "Rejection", "EncodingError", "DecryptionError"]);

/** The checks of a change whose refusals have their own wording. */
export const REFUSALS = new Set([
  "unchanged",
  "unknown_device",
  "not_member",
  "unknown_team",
  "unknown_store",
  "team_exists",
  "bad_signature",
  "invalid_trust_domain",
  "invalid_spiffe_id",
  "unlisted_device",
  "listed_device",
  "revoked_device",
  "not_workload",
  "unknown_fingerprint",
]);

/** The rules of the log whose refusals of a change have their own wording. */
export const LOG_REFUSALS = new Map([
  ["LastAdmin", "change-refused-last-admin"],
  ["LastStoreAdmin", "change-refused-last-store-admin"],
  ["Unauthorized", "change-refused-unauthorized"],
  ["ExpiryInPast", "change-refused-expiry-in-past"],
  ["UnknownUser", "change-refused-unknown-user"],
  ["UnknownTeam", "change-refused-unknown-team"],
  ["UnknownStore", "change-refused-unknown-store"],
  ["UnknownGrant", "change-refused-unknown-grant"],
  ["InvalidName", "change-refused-invalid-name"],
  ["UntrustedDomain", "change-refused-untrusted-domain"],
  ["SpiffeIdInUse", "change-refused-spiffe-id-in-use"],
  ["WorkloadRole", "change-refused-workload-role"],
  ["UnlistedDevice", "refusal-unlisted-device"],
  ["DuplicateDevice", "change-refused-duplicate-device"],
]);

function refusalText(t, { refusal, data, message }) {
  if (refusal === "log") {
    return t(LOG_REFUSALS.get(data.code) ?? "change-refused-other", { code: data.code, tab: t("tab-workloads") });
  }
  if (refusal === "meanwhile" || refusal === "denied" || refusal === "invalid_day") {
    return t(`change-refused-${refusal.replaceAll("_", "-")}`);
  }
  if (refusal === "policy") {
    return t("policy-forbidden", { policy: data.key });
  }
  if (refusal === "attestation") {
    return t(`approve-attestation-${data}`);
  }
  if (REFUSALS.has(refusal)) {
    return t(`refusal-${refusal.replaceAll("_", "-")}`, { name: data ?? "", tab: t("tab-workloads") });
  }
  return t("error", { message });
}

/** The message for an error: refused access, failed verification or anything else. */
export function errorText(t, error) {
  if (error.localized) {
    return error.message;
  }
  if (error.code === "policy" && error.policy) {
    return t("policy-forbidden", { policy: error.policy });
  }
  if (error.name === "Refused") {
    return refusalText(t, error);
  }
  if (PLAN_ERRORS.has(error.code)) {
    return t(error.code.replaceAll("_", "-"));
  }
  if (error.status === 403) {
    return t("forbidden");
  }
  if (error.name === "Rejection" && error.code === "UnknownKind") {
    return t("outdated");
  }
  if (VERIFICATION_ERRORS.has(error.name)) {
    return t("verification-failed", { message: error.message });
  }
  return t("error", { message: error.message });
}

/** The refusals of a policy's key or value by its own check. */
const VALUE_REFUSALS = new Map([
  ["invalid_policy_value", "change-invalid-value"],
  ["unknown_policy_key", "change-unknown-key"],
  ["invalid_policy_key", "change-invalid-key"],
]);

/** Settings the server's operator may hold stricter than the organization. */
const OPERATOR_SETTINGS = new Set(["offline_reads", "device_approval"]);

/** The message for an error that kept the archive from being saved. */
export function archiveErrorText(t, error) {
  if (error.name === "NotAnArchive") {
    return t("archive-invalid");
  }
  if (error.name === "OtherServerKey") {
    return t("archive-other-key");
  }
  if (error.name === "TooLarge") {
    return t("archive-too-large", { limit: t.bytes(error.limit) });
  }
  // Without a status no server answered.
  if (error.name === "ApiError" && error.status > 0) {
    const key = { forbidden: "archive-forbidden", conflict: "archive-conflict", unavailable: "archive-unoffered" }[error.code];
    if (key) {
      return t(key);
    }
  }
  return errorText(t, error);
}

/** Why the server refused to open an access review, by its code. */
const REVIEW_REFUSALS = new Map([
  ["forbidden", "review-open-forbidden"],
  ["bad_request", "review-open-invalid"],
  ["unknown_store", "review-open-unknown-store"],
]);

/** The message for an error that kept an access review from being opened. */
export function reviewErrorText(t, error) {
  return error.name === "ApiError" && REVIEW_REFUSALS.has(error.code) ? t(REVIEW_REFUSALS.get(error.code)) : errorText(t, error);
}

/** The rules of the log a new recovery recipient breaks. */
const RECOVERY_REFUSALS = new Map([
  ["InvalidRecovery", "recovery-invalid"],
  ["ClassicRecipient", "recovery-classic-refused"],
]);

/** Why a recovery recipient was refused, or `null` for any other error. */
function recoveryRefusal(error, { recipient }) {
  if (error.name !== "Refused") {
    return null;
  }
  if (error.refusal === "unchanged" && recipient !== null) {
    return "recovery-unchanged";
  }
  return error.refusal === "log" ? (RECOVERY_REFUSALS.get(error.data.code) ?? null) : null;
}

/**
 * Why a machine's record was refused, or `null` for any other error. Drafts
 * list devices in order and without repeats, so the log finds such a record
 * malformed for its number of devices alone.
 */
function recordRefusal(error) {
  if (error.name === "ApiError") {
    return error.code === "rejected" ? "workload-person" : null;
  }
  return error.name === "Refused" && error.refusal === "log" && error.data.code === "Malformed" ? "workload-too-many" : null;
}

/**
 * The message for an error that refused `operation`. The code and the
 * policy's key decide; the server's own sentence is English only.
 */
export function changeErrorText(t, error, operation) {
  if (operation.operation === "set_recovery") {
    const key = recoveryRefusal(error, operation);
    return key === null ? errorText(t, error) : t(key);
  }
  const refused = operation.operation === "bind_workload" ? recordRefusal(error) : null;
  if (refused !== null) {
    return t(refused);
  }
  // The log names a person outside the team as it names one outside the
  // organization.
  if (operation.operation === "set_team_member" && !operation.member && error.name === "Refused" && error.refusal === "log" && error.data.code === "UnknownUser") {
    return t("change-refused-not-in-team");
  }
  // Approving a device meets the same rule of the log for another reason.
  if (error.name === "Refused" && error.refusal === "log" && error.data.code === "ClassicRecipient") {
    return t("change-classic-recovery");
  }
  if (error.name === "Refused" && VALUE_REFUSALS.has(error.refusal)) {
    return t(VALUE_REFUSALS.get(error.refusal), { key: error.data });
  }
  if (error.name !== "ApiError") {
    return errorText(t, error);
  }
  const set = operation.set ?? {};
  const forServer = Object.keys(set).filter((key) => set[key].scope === "server");
  if (error.code === "rejected" && forServer.length > 0) {
    return t("change-server-value", { keys: forServer.join(", ") });
  }
  if (error.code !== "policy") {
    return errorText(t, error);
  }
  if (error.policy === "allowed_networks" && Object.hasOwn(set, "allowed_networks")) {
    return t("change-own-address");
  }
  if (operation.operation === "change_settings" && OPERATOR_SETTINGS.has(error.policy)) {
    return t("change-operator-stricter", { key: settingName(t, error.policy) });
  }
  // The operator's side of `approval_compare` is its `device_approval`.
  const key = error.policy === "device_approval" ? "approval_compare" : error.policy;
  return Object.hasOwn(set, key) ? t("change-operator-stricter", { key }) : errorText(t, error);
}

function sectionError(t, error) {
  return error ? h("p", { class: "error", role: "alert" }, errorText(t, error)) : null;
}

function notice(model) {
  if (!model.notice) {
    return null;
  }
  return h("p", { class: model.notice.error ? "notice error" : "notice ok", role: model.notice.error ? "alert" : "status" }, model.notice.text);
}

/** A consequence of a change the person reads before confirming it. */
function warningText(t, model, shown) {
  if (shown.warning) {
    return changeWarning(t, shown);
  }
  const { consequence, store, user, role } = shown;
  return t(`warn-${consequence.replaceAll("_", "-")}`, {
    store: storeName(store, model.labels),
    name: directory(model.users).get(user) ?? user,
    role: t(`store-role-${role}`),
  });
}

/**
 * The card asking to confirm a change: `lines` say what it does, followed
 * by its warnings.
 */
function confirmCard(t, model, handlers, { title, lines, confirm }) {
  return h(
    "section",
    { class: "card", role: "alertdialog", "aria-label": title },
    h("h3", {}, title),
    lines.filter(Boolean).map((line) => h("p", {}, line)),
    model.confirming.warnings.map((warning) => h("p", { class: "notice error" }, warningText(t, model, warning))),
    h(
      "p",
      { class: "actions" },
      button(confirm, handlers.confirmChange, { class: "danger", disabled: model.busy }),
      " ",
      button(t("cancel"), handlers.cancelChange, { disabled: model.busy }),
    ),
  );
}

/**
 * A form changing something. `changed(read)` tells whether the values
 * `read(name)` answers differ from what is in place; the submit button
 * follows it while the person edits, without rendering the form again.
 */
function changeForm(t, model, handlers, { title, fields, changed, entered, onSave }) {
  return h(
    "section",
    { class: "card" },
    h("h3", {}, title),
    h(
      "form",
      {
        on: {
          input: (event) => {
            const { elements } = event.currentTarget;
            elements.save.disabled = !changed((name) => elements[name]?.value ?? "");
          },
          submit: (event) => {
            event.preventDefault();
            return onSave((name) => fieldValue(event, name));
          },
        },
      },
      fields,
      h(
        "p",
        { class: "actions" },
        h("button", { type: "submit", name: "save", class: "primary", disabled: model.busy || !changed((name) => entered[name] ?? "") }, t("change-save")),
        " ",
        button(t("cancel"), handlers.cancelEdit, { disabled: model.busy }),
      ),
    ),
  );
}

function select(name, label, options, chosen) {
  return h(
    "p",
    {},
    h("label", {}, label, " ", h("select", { name, required: true }, options.map(([value, text]) => h("option", { value, selected: value === chosen }, text)))),
  );
}

const ROLES = ["admin", "approver", "auditor", "member"];

/** What removing `user` takes from them, and what it does not. */
function removalLines(t, model, user) {
  const { devices, teams, stores } = removalOf(model.log.state, user);
  return [
    t("member-remove-devices", { count: devices }),
    teams.length > 0 && t("member-remove-teams", { teams: teams.join(", ") }),
    stores.length > 0 && t("member-remove-grants", { stores: stores.map((store) => storeName(store, model.labels)).join(", ") }),
    t("member-remove-provider"),
    t("member-remove-known"),
  ];
}

/** The confirmation or the form of a role, whichever is open. */
function roleCard(t, model, handlers) {
  const names = directory(model.users);
  const { confirming, editing } = model;
  if (confirming?.operation.operation === "set_role") {
    const { user, role } = confirming.operation;
    const removal = role === "none";
    return confirmCard(t, model, handlers, {
      title: removal ? t("member-remove-title", { name: names.get(user) ?? user }) : t("member-own-role-title", { role: t(`role-${role}`) }),
      lines: [user === model.user && t("member-own-role"), ...(removal ? removalLines(t, model, user) : [])],
      confirm: t(removal ? "change-remove" : "change-confirm"),
    });
  }
  if (editing?.kind !== "role") {
    return null;
  }
  return changeForm(t, model, handlers, {
    title: t("member-role-title", { name: names.get(editing.user) ?? editing.user }),
    fields: select("role", t("col-role"), ROLES.map((role) => [role, t(`role-${role}`)]), editing.entered.role),
    changed: (read) => read("role") !== editing.seen,
    entered: editing.entered,
    onSave: (read) => handlers.saveRole(read("role")),
  });
}

function membersTab(t, model, handlers) {
  const rows = memberRows(model.log.state, model.users);
  const admin = isAdmin(model.log.state, model.user);
  const actions = (row) =>
    h(
      "td",
      {},
      // The log admits a recorded machine as a plain member only.
      row.recorded ? null : button(t("member-change-role"), () => handlers.editRole(row.id), { disabled: model.busy }),
      " ",
      button(t("change-remove"), () => handlers.removeMember(row.id), { class: "danger", disabled: model.busy }),
    );
  return h(
    "div",
    {},
    roleCard(t, model, handlers),
    table(
      [t("col-name"), t("col-email"), t("col-role"), t("col-devices"), ...(admin ? [""] : [])],
      rows.map((row) =>
        h("tr", {}, h("td", {}, row.name, row.spiffeId ? h("p", { class: "muted" }, code(row.spiffeId)) : null), h("td", {}, row.email), h("td", {}, t(`role-${row.role}`)), h("td", {}, row.devices), admin ? actions(row) : null),
      ),
    ),
  );
}

/** What deleting the team `seen` takes away, and what it does not. */
function teamDeletionLines(t, model, seen) {
  const stores = seen.grants.map(([store]) => storeName(store, model.labels)).sort((left, right) => left.localeCompare(right));
  return [
    t("team-delete-members", { count: seen.members.length }),
    stores.length > 0 && t("team-delete-grants", { stores: stores.join(", ") }),
    t("team-delete-provider"),
    t("team-delete-known"),
  ];
}

/** The confirmation of a change to a team, or null when none is open. */
function teamConfirmation(t, model, handlers) {
  const { operation, seen } = model.confirming ?? {};
  const names = directory(model.users);
  const args = operation && { name: principalName({ team: operation.team }, model.log.state, names), user: names.get(operation.user) ?? operation.user };
  if (operation?.operation === "delete_team") {
    return confirmCard(t, model, handlers, {
      title: t("team-delete-title", args),
      lines: teamDeletionLines(t, model, seen),
      confirm: t("team-delete"),
    });
  }
  if (operation?.operation !== "set_team_member") {
    return null;
  }
  return confirmCard(t, model, handlers, {
    title: t(operation.member ? "team-member-add-confirm" : "team-member-remove-title", args),
    lines: [!operation.member && t("member-remove-known")],
    confirm: t(operation.member ? "change-confirm" : "change-remove"),
  });
}

/** The confirmation or the form of a team, whichever is open. */
function teamCard(t, model, handlers) {
  const { confirming, editing } = model;
  if (confirming) {
    return teamConfirmation(t, model, handlers);
  }
  if (editing?.kind === "team") {
    return changeForm(t, model, handlers, {
      title: t("team-create"),
      fields: h("p", {}, h("label", {}, t("col-name"), " ", h("input", { name: "name", type: "text", required: true, maxlength: 200, autocomplete: "off", value: editing.entered.name }))),
      changed: (read) => validName(read("name").trim()),
      entered: editing.entered,
      onSave: (read) => handlers.saveTeam(read("name")),
    });
  }
  if (editing?.kind !== "team-member") {
    return null;
  }
  const candidates = joinable(model.log.state, model.users, editing.team);
  if (candidates.length === 0) {
    return h("section", { class: "card" }, h("p", {}, t("team-member-nobody")), h("p", {}, button(t("cancel"), handlers.cancelEdit)));
  }
  return changeForm(t, model, handlers, {
    title: t("team-member-add-title", { name: principalName({ team: editing.team }, model.log.state, new Map()) }),
    fields: select("user", t("col-user"), candidates.map(({ id, name }) => [id, name]), editing.entered.user),
    changed: () => true,
    entered: editing.entered,
    onSave: (read) => handlers.saveTeamMember(read("user")),
  });
}

/** A team's members, each with the button that takes them out of it. */
function teamMembers(t, model, row, handlers) {
  return h(
    "ul",
    { class: "grants" },
    row.members.map(({ id, name }) =>
      h("li", {}, name, " ", button(t("change-remove"), () => handlers.removeTeamMember(row.id, id), { class: "danger", disabled: model.busy })),
    ),
  );
}

function teamsTab(t, model, handlers) {
  const rows = teamRows(model.log.state, model.users);
  const admin = isAdmin(model.log.state, model.user);
  const actions = (row) =>
    h(
      "td",
      {},
      button(t("team-member-add"), () => handlers.editTeamMember(row.id), { disabled: model.busy }),
      " ",
      button(t("team-delete"), () => handlers.deleteTeam(row.id), { class: "danger", disabled: model.busy }),
    );
  const list =
    rows.length === 0
      ? h("p", {}, t("no-teams"))
      : table(
          [t("col-name"), t("col-members"), ...(admin ? [""] : [])],
          rows.map((row) =>
            h(
              "tr",
              {},
              h("td", {}, row.name),
              h("td", {}, admin ? teamMembers(t, model, row, handlers) : row.members.map(({ name }) => name).join(", ")),
              admin ? actions(row) : null,
            ),
          ),
        );
  if (!admin) {
    return list;
  }
  return h(
    "div",
    {},
    h("p", {}, button(t("team-create"), handlers.editTeam, { disabled: model.busy })),
    h("p", { class: "muted" }, t("team-provider")),
    teamCard(t, model, handlers),
    list,
  );
}

/** Asks before `row`'s device is revoked, naming it and what its loss means. */
function revocation(t, model, row, handlers) {
  return h(
    "section",
    { class: "card" },
    h("h3", {}, t("revoke-title", { label: row.label, user: row.user })),
    h("p", {}, code(row.fingerprint)),
    model.revoking.warnings.map((warning) =>
      h("p", { class: "notice error" }, t(`revoke-${warning}`, { user: row.user })),
    ),
    h("p", {}, t("revoke-fetched")),
    h(
      "p",
      { class: "actions" },
      button(t("revoke-button"), handlers.revokeDevice, { class: "danger", disabled: model.busy }),
      " ",
      button(t("cancel"), handlers.cancelRevoke, { disabled: model.busy }),
    ),
  );
}

function devicesTab(t, model, handlers) {
  const rows = deviceRows(model.log.state, model.users, model.fingerprints, model.device, model.user);
  const revoking = rows.find((row) => row.id === model.revoking?.device && row.revocable);
  const devices = table(
    [t("col-label"), t("col-user"), t("col-kind"), t("col-state"), t("col-fingerprint"), ""],
    rows.map((row) =>
      h(
        "tr",
        { class: row.active ? "" : "inactive" },
        h("td", {}, row.label, row.mine ? h("span", { class: "muted" }, ` (${t("this-device")})`) : null),
        h("td", {}, row.user),
        h("td", {}, t(`kind-${row.kind}`), row.mark ? ` (${t(`device-${row.mark}`)})` : ""),
        h("td", {}, t(row.active ? "device-active" : "device-revoked")),
        h("td", {}, code(row.fingerprint)),
        h("td", {}, row.revocable ? button(t("revoke-open"), () => handlers.askRevoke(row.id), { class: "danger", disabled: model.busy }) : null),
      ),
    ),
  );
  return h("div", {}, revoking ? revocation(t, model, revoking, handlers) : null, devices);
}

function rotationPanel(t, model, store, handlers) {
  const rotation = model.rotation?.store === store ? model.rotation : null;
  const objects = model.objects.get(store) ?? new Map();
  return h(
    "details",
    { open: Boolean(rotation) },
    h("summary", {}, t("rotation-title")),
    h("p", { class: "muted" }, t("rotation-intro")),
    h(
      "form",
      {
        on: {
          submit: (event) => {
            event.preventDefault();
            return handlers.showRotation(store, fieldValue(event, "user"));
          },
        },
      },
      h("label", {}, t("rotation-user"), " ", h("select", { name: "user" }, model.users.map((user) => h("option", { value: user.id, selected: rotation?.user === user.id }, directory([user]).get(user.id))))),
      " ",
      h("button", { type: "submit" }, t("rotation-show")),
    ),
    rotation?.error ? sectionError(t, rotation.error) : null,
    rotation?.result
      ? h(
          "div",
          {},
          h("p", {}, rotation.result.ended === null ? t("rotation-ongoing") : t("rotation-ended", { date: t.date(rotation.result.ended) })),
          rotation.result.items.length === 0
            ? h("p", {}, t("rotation-empty"))
            : h(
                "ul",
                {},
                rotation.result.items.map((item) =>
                  h(
                    "li",
                    {},
                    objects.get(item.id)?.name ?? item.id,
                    " — ",
                    t(item.rewritten ? "rotation-rewritten" : "rotation-pending"),
                    item.fetched ? `, ${t("rotation-fetched")}` : "",
                    objects.get(item.id)?.kind === "passkey" && !item.rewritten ? `, ${t("rotation-passkey")}` : "",
                  ),
                ),
              ),
        )
      : null,
  );
}

function namesLocked(t, model, handlers) {
  return model.namesLocked
    ? h("p", { class: "notice" }, t("names-locked"), " ", button(t("names-unlock"), handlers.unlockNames))
    : null;
}

const STORE_ROLES = ["reader", "writer", "admin"];

/** The confirmation or the form of a grant on `store`, whichever is open. */
function grantCard(t, model, store, handlers) {
  const { state } = model.log;
  const { confirming, editing } = model;
  const nameOf = (principal) => {
    const name = principalName(principal, state, directory(model.users));
    return principal.team ? t("team-label", { name }) : name;
  };
  if (confirming?.operation.operation === "grant_store" && confirming.operation.store === store) {
    const { principal, role, expires } = confirming.operation;
    const removal = role === "none";
    const args = { name: nameOf(principal), store: storeName(store, model.labels) };
    return confirmCard(t, model, handlers, {
      title: removal ? t("grant-remove-title", args) : t("grant-change-title", { ...args, role: t(`store-role-${role}`) }),
      lines: [
        principal.user === model.user && t("grant-own"),
        removal ? t("member-remove-known") : expires === null ? t("grant-no-expiry") : t("grant-last-day", { date: t.utcDay(expires - 1) }),
      ],
      confirm: t(removal ? "change-remove" : "change-confirm"),
    });
  }
  if (editing?.kind !== "grant" || editing.store !== store) {
    return null;
  }
  const { principal, entered } = editing;
  const candidates = principal ? [] : grantable(state, model.users, store);
  if (!principal && candidates.length === 0) {
    return h("section", { class: "card" }, h("p", {}, t("grant-nobody")), h("p", {}, button(t("cancel"), handlers.cancelEdit)));
  }
  // The values the form opened with, which the entered ones may differ from.
  const seen = editing.seen && { role: editing.seen.role, day: lastDay(editing.seen.expires) };
  return changeForm(t, model, handlers, {
    title: principal ? t("grant-edit-title", { name: nameOf(principal) }) : t("grant-add"),
    fields: [
      principal
        ? null
        : select("who", t("col-principal"), candidates.map(({ key, team, name }) => [key, team ? t("team-label", { name }) : name]), entered.who),
      select("role", t("col-role"), STORE_ROLES.map((role) => [role, t(`store-role-${role}`)]), entered.role),
      h("p", {}, h("label", {}, t("grant-day"), " ", h("input", { name: "day", type: "date", value: entered.day }))),
      h("p", { class: "muted" }, t("grant-day-hint")),
    ],
    changed: (read) => seen === null || read("role") !== seen.role || read("day") !== seen.day,
    entered,
    onSave: (read) => handlers.saveGrant({ who: read("who"), role: read("role"), day: read("day") }),
  });
}

/** What a person may do about the grants of `store`, below their list. */
function grantControls(t, model, store, handlers) {
  if (!model.grantStores.has(store)) {
    return isAdmin(model.log.state, model.user) ? h("p", { class: "muted" }, t("grant-store-admins-only")) : null;
  }
  return h("p", {}, button(t("grant-add"), () => handlers.editGrant(store, null), { disabled: model.busy }));
}

function storesTab(t, model, handlers) {
  const rows = storeRows(model.log.state, model.users, model.labels, model.now);
  if (rows.length === 0) {
    return h("p", {}, t("no-stores"));
  }
  return h(
    "div",
    {},
    namesLocked(t, model, handlers),
    h(
    "div",
    { class: "cards" },
    rows.map((row) => {
      const index = model.indexes.get(row.id);
      return h(
        "section",
        { class: row.deleted ? "card inactive" : "card" },
        h("h3", {}, row.label ?? code(row.id)),
        row.label === null ? h("p", {}, button(t("store-copy-id"), () => handlers.copyStoreId(row.id), { class: "link" })) : null,
        h(
          "p",
          { class: "muted" },
          row.deleted ? t("store-deleted") : row.epoch === null ? t("store-no-keys") : t("store-epoch", { epoch: row.epoch }),
          index ? ` · ${t("store-entries", { secrets: index.secrets.size, otp: index.otp.size, passkeys: index.passkeys.size })}` : "",
        ),
        row.label === null && !row.deleted ? h("p", { class: "muted" }, t("store-unreadable")) : null,
        model.storeErrors.get(row.id) ? sectionError(t, model.storeErrors.get(row.id)) : null,
        h(
          "ul",
          { class: "grants" },
          row.grants.map((grant) =>
            h(
              "li",
              { class: grant.expired ? "inactive" : "" },
              grant.team ? t("team-label", { name: grant.name }) : grant.name,
              ": ",
              t(`store-role-${grant.role}`),
              grant.expires === null ? "" : ` (${t(grant.expired ? "grant-expired" : "grant-until", { date: t.utcDay(grant.expires - 1) })})`,
              model.grantStores.has(row.id)
                ? [
                    " ",
                    button(t("grant-change"), () => handlers.editGrant(row.id, grant.principal), { class: "link", disabled: model.busy }),
                    " ",
                    button(t("change-remove"), () => handlers.removeGrant(row.id, grant.principal), { class: "link", disabled: model.busy }),
                  ]
                : null,
            ),
          ),
        ),
        row.deleted ? null : [grantControls(t, model, row.id, handlers), grantCard(t, model, row.id, handlers)],
        row.deleted ? null : rotationPanel(t, model, row.id, handlers),
      );
    }),
    ),
  );
}

const dashed = (key) => key.replaceAll("_", "-");

const settingName = (t, key) => t(`setting-${dashed(key)}`);

const APPROVALS = new Set(["automatic", "manual", "compared"]);

function settingValue(t, value) {
  return APPROVALS.has(value) ? t(`approval-${value}`) : policyValue(t, value);
}

/** The old and new recovery recipient in full, since the new one opens every store. */
function recoveryChange(t, changes) {
  const [{ from, to }] = changes;
  const recipient = (value) => (value === null ? t("recovery-nobody") : code(value));
  return [
    h("ul", { class: "changes" }, h("li", {}, t("recovery-from"), " ", recipient(from)), h("li", {}, t("recovery-to"), " ", recipient(to))),
    to === null ? null : h("p", {}, t("recovery-compare")),
    bringsClassic(changes) ? h("p", { class: "notice error" }, t("recovery-classic")) : null,
  ];
}

const spiffeId = (t, id) => (id === null ? t("workload-no-id") : code(id));

/** A domain's trust before and after, and every binding that ends with it. */
function trustChange(t, changes, names) {
  const trusted = (value) => t(value ? "trust-yes" : "trust-no");
  return h(
    "ul",
    { class: "changes" },
    changes.map((change) =>
      change.part === "trust"
        ? h("li", {}, code(change.domain), ": ", trusted(change.from), " → ", trusted(change.to))
        : h("li", {}, `${names.get(change.user) ?? change.user} (`, code(change.user), "): ", code(change.from), " → ", t("workload-no-id")),
    ),
  );
}

/** A machine's SPIFFE ID before and after, and the devices put on, taken off and left on its list, each in full. */
function recordChange(t, [id, devices], subject) {
  const labels = new Map(subject?.devices.map(({ digest, label }) => [digest, label]));
  const list = (key, digests) =>
    digests.map((digest) => h("li", {}, t(key), " ", code(digestText(digest)), labels.has(digest) ? ` ${labels.get(digest)}` : null));
  return h(
    "ul",
    { class: "changes" },
    h("li", {}, t("col-spiffe-id"), ": ", id.from === id.to ? null : [spiffeId(t, id.from), " → "], spiffeId(t, id.to)),
    list("change-device-listed", devices.to.filter((digest) => !devices.from.includes(digest))),
    list("change-device-unlisted", devices.from.filter((digest) => !devices.to.includes(digest))),
    list("change-device-kept", devices.to.filter((digest) => devices.from.includes(digest))),
  );
}

/** The old and new value of everything an entry of `CHANGED_KINDS` changes. */
function changeList(t, kind, changes, names, subject = null) {
  if (kind === "recovery.set") {
    return recoveryChange(t, changes);
  }
  if (kind === "spiffe.trust") {
    return trustChange(t, changes, names);
  }
  if (kind === "member.workload") {
    return recordChange(t, changes, subject);
  }
  const settings = kind === "org.settings";
  const show = settings ? settingValue : policyValue;
  return h(
    "ul",
    { class: "changes" },
    changes.map(({ key, from, to }) =>
      h("li", {}, t("change-line", { name: settings ? settingName(t, key) : key, from: show(t, from), to: show(t, to) })),
    ),
  );
}

/** The warnings that say what an organization notice says as well. */
const NOTICE_WARNINGS = { automatic_approval: "org-automatic-approval", offline_reads: "org-offline-reads" };

export function changeWarning(t, { warning, count }) {
  return t(NOTICE_WARNINGS[warning] ?? `warning-${dashed(warning)}`, { count });
}

/** The machine user a record is about; everything but the name comes from the verified log. */
function reviewSubject(t, { user, role, devices }, names) {
  return [
    h("p", {}, t("review-subject", { name: names.get(user) ?? user, role: role === null ? t("workload-no-member") : t(`role-${role}`) }), " ", code(user)),
    devices.length === 0 ? h("p", {}, t("workload-no-active")) : [h("p", {}, t("workload-active")), deviceDigests(t, devices)],
  ];
}

/** Active devices with their digests in full. */
function deviceDigests(t, devices) {
  return h("ul", { class: "grants" }, devices.map(({ label, digest }) => h("li", {}, label, " ", code(digestText(digest)))));
}

/** A drafted change before it is signed: what it does, what to know about it, and who else has to sign. */
function reviewPanel(t, model, handlers) {
  const { review } = model;
  const names = directory(model.users);
  const unaccepted = bringsClassic(review.changes) && !review.classicAccepted;
  return h(
    "section",
    { class: "card" },
    h("h3", {}, t("change-title")),
    review.subject ? reviewSubject(t, review.subject, names) : null,
    changeList(t, review.kind, review.changes, names, review.subject),
    WORKLOAD_KINDS.has(review.kind) ? workloadEffects(review.changes, review.subject).map((key) => h("p", {}, t(key))) : null,
    review.warnings.length > 0 ? h("p", {}, t("change-warnings")) : null,
    review.warnings.map((warning) => h("p", { class: "notice error" }, changeWarning(t, warning))),
    review.kind === "recovery.set" ? h("p", {}, t(recoveryEffect(review.changes[0]))) : null,
    review.route === "propose" ? h("p", { class: "notice" }, t("change-second-admin")) : null,
    h(
      "p",
      { class: "actions" },
      unaccepted
        ? button(t("recovery-classic-accept"), handlers.acceptClassic, { class: "danger" })
        : button(t(review.proposal ? "proposal-cosign" : "change-confirm"), handlers.confirmReview, { class: "primary" }),
      " ",
      button(t("cancel"), handlers.cancelReview),
    ),
  );
}

/** A form whose submission hands `onSubmit` the text of every control in `keys`. */
function reviewForm(t, model, keys, onSubmit, ...children) {
  return h(
    "form",
    {
      on: {
        submit: (event) => {
          event.preventDefault();
          return onSubmit(new Map(keys.map((key) => [key, fieldValue(event, key)])));
        },
      },
    },
    children,
    h("p", { class: "actions" }, h("button", { type: "submit", class: "primary", disabled: model.busy }, t("change-review"))),
  );
}

/** The form for a new recovery recipient, and the way to remove the current one. */
function recoveryForm(t, model, handlers) {
  const { state } = model.log;
  return [
    h("p", { class: "muted" }, t("recovery-offline")),
    state.settings.two_admin ? h("p", { class: "notice" }, t("settings-two-admin-on")) : null,
    state.settings.pq_wrappings ? h("p", { class: "notice" }, t("recovery-post-quantum-only")) : null,
    reviewForm(
      t,
      model,
      ["recipient"],
      (form) => handlers.reviewRecovery(form.get("recipient")),
      h("label", { for: "recovery-recipient" }, t("recovery-input")),
      h(
        "p",
        {},
        h("textarea", {
          id: "recovery-recipient",
          name: "recipient",
          rows: 6,
          required: true,
          spellcheck: "false",
          autocomplete: "off",
          autocapitalize: "off",
          placeholder: "age1pq1…",
          value: model.typed?.get("recipient") ?? "",
        }),
      ),
    ),
    state.recovery ? h("p", {}, button(t("recovery-remove"), handlers.removeRecovery, { class: "danger", disabled: model.busy })) : null,
  ];
}

/** The archive an admin downloads to move the organization to another server. */
function archiveSection(t, model, handlers) {
  return h(
    "section",
    {},
    h("h3", {}, t("archive-title")),
    h("p", { class: "muted" }, t("archive-intro")),
    h("p", { class: "muted" }, t("archive-audited")),
    h("p", {}, button(t(model.archiving ? "archive-running" : "archive-download"), handlers.downloadArchive, { disabled: model.archiving })),
    h("p", {}, t("archive-key")),
    h("p", {}, code(model.importKey)),
    h("p", {}, button(t("archive-key-copy"), handlers.copyImportKey)),
  );
}

function recoveryTab(t, model, handlers) {
  if (model.review?.tab === "recovery") {
    return reviewPanel(t, model, handlers);
  }
  const { state } = model.log;
  const { recovery } = state;
  return h(
    "div",
    {},
    h("h3", {}, t("recovery-title")),
    h("p", { class: "muted" }, t("recovery-intro")),
    recovery
      ? [h("p", {}, code(recovery)), h("p", { class: "muted" }, t(postQuantum("age", recovery) ? "recovery-kind-post-quantum" : "recovery-kind-classic"))]
      : h("p", { class: "notice" }, t("recovery-none")),
    isAdmin(state, model.user) ? [recoveryForm(t, model, handlers), archiveSection(t, model, handlers)] : null,
  );
}

/** The list of a machine's devices, each digest in full with the label of the active device that has it. */
function listedDevices(t, row) {
  return row.devices.length === 0
    ? t("workload-none-listed")
    : h("ul", { class: "grants" }, row.devices.map(({ text, label }) => h("li", {}, code(text), " ", h("span", { class: "muted" }, label ?? t("workload-no-device")))));
}

/** The form that trusts a domain. core.wasm reads what the admin types. */
function trustForm(t, model, handlers) {
  return h(
    "section",
    { class: "card" },
    h("h3", {}, t("trust-add")),
    reviewForm(
      t,
      model,
      ["trust_domain"],
      (form) => handlers.reviewTrust(form.get("trust_domain")),
      h("p", {}, h("label", {}, t("trust-domain"), " ", h("input", { name: "trust_domain", type: "text", required: true, autocomplete: "off", autocapitalize: "off", spellcheck: "false", placeholder: "example.org", value: model.typed?.get("trust_domain") ?? "" }))),
    ),
    h("p", {}, button(t("cancel"), handlers.cancelEdit)),
  );
}

/** What a record lists without being asked to: the active devices, which the log demands. */
function recordDevices(t, row, devices, taken) {
  const control = ({ digest }) => `remove:${digest}`;
  if (!row) {
    return devices.length === 0 ? null : [h("p", {}, t("workload-listed-along")), deviceDigests(t, devices)];
  }
  return [
    row.devices.map((device) =>
      h(
        "p",
        {},
        code(device.text),
        " ",
        device.label === null
          ? h("label", {}, h("input", { type: "checkbox", name: control(device), checked: taken.includes(device.digest) }), " ", t("workload-take-off"))
          : h("span", { class: "muted" }, device.label),
      ),
    ),
    row.devices.some(({ label }) => label !== null) ? h("p", { class: "muted" }, t("workload-active-stays")) : null,
  ];
}

/** The form for the record of a machine: a first one, or a change to the one in place. */
function workloadForm(t, model, handlers, { machines }, candidates) {
  const { state } = model.log;
  const { user } = model.editing;
  const row = machines.find((machine) => machine.user === user);
  const candidate = candidates.find((machine) => machine.user === user);
  const { typed } = model;
  const field = { autocomplete: "off", autocapitalize: "off", spellcheck: "false" };
  return h(
    "section",
    { class: "card" },
    h("h3", {}, t("workload-form-title", { name: row?.name ?? candidate?.name ?? user })),
    h("p", {}, code(user)),
    h(
      "form",
      {
        on: {
          submit: (event) => {
            event.preventDefault();
            const remove = (row?.devices ?? []).filter(({ digest }) => fieldChecked(event, `remove:${digest}`)).map(({ digest }) => digest);
            return handlers.reviewWorkload(new Map([["spiffe_id", fieldValue(event, "spiffe_id")], ["devices", fieldValue(event, "devices")], ["remove", remove]]));
          },
        },
      },
      h("p", {}, h("label", {}, t("col-spiffe-id"), " ", h("input", { name: "spiffe_id", type: "text", ...field, placeholder: "spiffe://example.org/machine", value: typed?.get("spiffe_id") ?? row?.spiffeId ?? "" }))),
      recordDevices(t, row, candidate?.devices ?? [], typed?.get("remove") ?? []),
      h("label", { for: "workload-devices" }, t("workload-add")),
      h("p", {}, h("textarea", { id: "workload-devices", name: "devices", rows: 4, ...field, value: typed?.get("devices") ?? "" })),
      h("p", { class: "muted" }, t("workload-add-help")),
      state.settings.device_approval === "automatic" ? h("p", { class: "notice" }, t("workload-automatic")) : null,
      h(
        "p",
        { class: "actions" },
        h("button", { type: "submit", class: "primary", disabled: model.busy }, t("change-review")),
        " ",
        button(t("cancel"), handlers.cancelEdit, { disabled: model.busy }),
      ),
    ),
  );
}

/** The members an admin may record as a machine, or why there is none to choose. */
function candidateSection(t, model, handlers, candidates) {
  const body = () => {
    if (model.usersError) {
      return h("p", { class: "notice" }, t("workload-candidates-unknown"));
    }
    if (candidates.length === 0) {
      return h("p", {}, t("workload-candidates-none"));
    }
    return [
      h("p", { class: "muted" }, t("workload-candidates-source")),
      table(
        [t("col-name"), t("col-user"), t("col-role"), t("col-devices"), ""],
        candidates.map((row) =>
          h(
            "tr",
            {},
            h("td", {}, row.name, h("p", { class: "muted" }, t("workload-machine"))),
            h("td", {}, code(row.user)),
            h("td", {}, t(`role-${row.role}`)),
            h("td", {}, row.devices.length === 0 ? t("workload-no-active") : deviceDigests(t, row.devices)),
            h("td", {}, button(t("workload-bind"), () => handlers.editWorkload(row.user), { disabled: model.busy })),
          ),
        ),
      ),
    ];
  };
  return h("section", {}, h("h3", {}, t("workload-candidates")), body());
}

function workloadsTab(t, model, handlers) {
  if (model.review?.tab === "workloads") {
    return reviewPanel(t, model, handlers);
  }
  const { state } = model.log;
  const admin = isAdmin(state, model.user);
  const rows = workloadRows(state, model.users);
  const candidates = admin && !model.usersError ? bindable(state, model.users) : [];
  if (admin && model.editing?.kind === "trust") {
    return trustForm(t, model, handlers);
  }
  if (admin && model.editing?.kind === "workload") {
    return workloadForm(t, model, handlers, rows, candidates);
  }
  const head = admin ? [""] : [];
  return h(
    "div",
    {},
    h("p", { class: "muted" }, t("workloads-intro")),
    admin && state.settings.two_admin ? h("p", { class: "notice" }, t("settings-two-admin-on")) : null,
    h("h3", {}, t("trust-title")),
    rows.domains.length === 0
      ? h("p", {}, t("trust-none"))
      : table(
          [t("trust-domain"), ...head],
          rows.domains.map((domain) =>
            h("tr", {}, h("td", {}, code(domain)), admin ? h("td", {}, button(t("trust-remove"), () => handlers.distrust(domain), { class: "danger", disabled: model.busy })) : null),
          ),
        ),
    admin ? h("p", {}, button(t("trust-add"), handlers.editTrust, { disabled: model.busy })) : null,
    h("h3", {}, t("workload-title")),
    rows.machines.length === 0
      ? h("p", {}, t("workload-none"))
      : table(
          [t("col-user"), t("col-spiffe-id"), t("workload-listed"), ...head],
          rows.machines.map((row) =>
            h(
              "tr",
              {},
              h("td", {}, row.name, h("p", {}, code(row.user)), row.machine ? h("p", { class: "muted" }, t("workload-machine")) : null),
              h("td", {}, spiffeId(t, row.spiffeId)),
              h("td", {}, listedDevices(t, row)),
              admin
                ? h(
                    "td",
                    {},
                    button(t("workload-change"), () => handlers.editWorkload(row.user), { disabled: model.busy }),
                    " ",
                    row.spiffeId ? button(t("workload-unbind"), () => handlers.unbindWorkload(row.user), { class: "danger", disabled: model.busy }) : null,
                  )
                : null,
            ),
          ),
        ),
    admin ? candidateSection(t, model, handlers, candidates) : null,
  );
}

function choice(name, label, options, current) {
  return h(
    "select",
    { name, "aria-label": label },
    options.map(([value, text]) => h("option", { value, selected: value === current }, text)),
  );
}

const CHOICES = { yes: "policy-yes", no: "policy-no", manual: "approval-manual", automatic: "approval-automatic" };

function settingsTab(t, model, handlers) {
  if (model.review?.tab === "settings") {
    return reviewPanel(t, model, handlers);
  }
  const { state } = model.log;
  const admin = isAdmin(state, model.user);
  const rows = settingRows(state, model.operator);
  const listed = table(
    [t("col-setting"), t("col-value")],
    rows.map((row) =>
      h(
        "tr",
        {},
        h("td", {}, settingName(t, row.key), h("p", { class: "muted" }, t(`setting-${dashed(row.key)}-effect`))),
        h(
          "td",
          {},
          admin
            ? choice(row.key, settingName(t, row.key), row.options.map((option) => [option, t(CHOICES[option])]), model.typed?.get(row.key) ?? row.text)
            : settingValue(t, row.value),
          row.operator === null ? null : h("p", { class: "muted" }, t("setting-operator", { value: settingValue(t, row.operator) })),
        ),
      ),
    ),
  );
  return h(
    "div",
    {},
    state.settings.two_admin ? h("p", { class: "notice" }, t("settings-two-admin-on")) : null,
    admin ? reviewForm(t, model, rows.map((row) => row.key), handlers.reviewSettings, listed) : listed,
  );
}

/** The policy keys the console shows, in the order the CLI prints them. */
const POLICY_KEYS = [
  "unlock_max_seconds",
  "key_protection",
  "clipboard_allowed",
  "clipboard_clear_seconds",
  "export_allowed",
  "file_stores_allowed",
  "stdout_reveal_allowed",
  "offline_reads",
  "device_approval",
  "min_client_version",
];

const versionText = (version) => version.join(".");

function policyValue(t, value) {
  if (value === null || value === undefined) {
    return t("policy-none");
  }
  if (typeof value === "boolean") {
    return t(value ? "policy-yes" : "policy-no");
  }
  return typeof value === "object" ? JSON.stringify(value) : String(value);
}

function policySource(t, source, names) {
  if (!source) {
    return t("policy-source-default");
  }
  if (source.organization) {
    const { seq, time, author } = source.organization;
    return t("policy-source-entry", { seq, date: t.date(time), user: names.get(author) ?? author });
  }
  return t(source === "operator" ? "policy-source-operator" : "policy-source-device");
}

/** The control that writes a policy, with a hint on what it takes. */
function policyControl(t, { key, field, text }, typed, serverVersion) {
  const value = typed ?? text;
  const hint = (message) => h("p", { class: "muted" }, message);
  switch (field.input) {
    case "choice": {
      const options = field.options.map((option) => [option, CHOICES[option] ? t(CHOICES[option]) : option]);
      return choice(key, key, text === "" ? [["", t("policy-none")], ...options] : options, value);
    }
    case "integer":
      return [
        h("input", { name: key, type: "number", "aria-label": key, min: field.min, max: field.max, step: 1, value }),
        hint(t("policy-range", { min: field.min, max: field.max })),
      ];
    case "list":
      return [h("textarea", { name: key, "aria-label": key, rows: 3, spellcheck: "false", autocomplete: "off", value }), hint(t("policy-lines"))];
    default:
      return [
        h("input", { name: key, "aria-label": key, spellcheck: "false", autocomplete: "off", value }),
        hint(t("policy-version-hint", { version: serverVersion })),
      ];
  }
}

/**
 * The organization's own policies: one form for every key the console
 * knows, and a way to remove each key the organization holds, also one that
 * stops clients because they do not know it.
 */
function ownPolicies(t, model, unsupported, handlers) {
  const rows = policyRows(model.log.state, model.operator);
  const fields = rows.filter((row) => row.field !== null);
  return h(
    "section",
    {},
    h("h3", {}, t("policy-own-title")),
    h("p", { class: "muted" }, t("policy-own-intro")),
    model.log.state.settings.two_admin ? h("p", { class: "notice" }, t("settings-two-admin-on")) : null,
    reviewForm(
      t,
      model,
      fields.map((row) => row.key),
      handlers.reviewPolicies,
      table(
        [t("col-policy"), t("col-value"), t("col-operator"), ""],
        rows.map((row) =>
          h(
            "tr",
            {},
            h(
              "td",
              {},
              code(row.key),
              row.field ? h("p", { class: "muted" }, t(`policy-about-${dashed(row.key)}`)) : null,
              row.held && unsupported.has(row.key) ? h("p", { class: "error" }, t("policy-remove-lifts")) : null,
            ),
            h("td", {}, row.field ? policyControl(t, row, model.typed?.get(row.key), model.serverVersion) : policyValue(t, row.held.value)),
            h("td", {}, policyValue(t, row.operator)),
            h(
              "td",
              {},
              row.held ? button(t("policy-remove"), () => handlers.removePolicy(row.key), { class: "danger", disabled: model.busy, "aria-label": `${t("policy-remove")}: ${row.key}` }) : null,
            ),
          ),
        ),
      ),
    ),
  );
}

function policiesTab(t, model, handlers) {
  if (model.review?.tab === "policies") {
    return reviewPanel(t, model, handlers);
  }
  const policy = effective(model.log, model.operator);
  const names = directory(model.users);
  const compare = model.log.state.policy.get("approval_compare");
  const history = model.log.parsed.filter((entry) => entry.kind === "org.policy").reverse();
  return h(
    "div",
    {},
    policy.unsupported.size > 0
      ? h("p", { class: "notice error", role: "alert" }, t("policy-unsupported", { keys: [...policy.unsupported].sort().join(", ") }))
      : null,
    h("h3", {}, t("policy-current")),
    table(
      [t("col-policy"), t("col-value"), t("col-source")],
      [
        ...POLICY_KEYS.map((key) =>
          h("tr", {}, h("td", {}, code(key)), h("td", {}, policyValue(t, key === "min_client_version" && policy[key] !== null ? versionText(policy[key]) : policy[key])), h("td", {}, policySource(t, policy.sources.get(key), names))),
        ),
        h(
          "tr",
          {},
          h("td", {}, code("approval_compare")),
          h("td", {}, policyValue(t, compare?.value)),
          h("td", {}, policySource(t, compare ? { organization: compare } : null, names)),
        ),
        ...[...policy.server_only].map(([key, value]) =>
          h("tr", {}, h("td", {}, code(key)), h("td", {}, policyValue(t, value)), h("td", {}, t("policy-server-only"))),
        ),
      ],
    ),
    isAdmin(model.log.state, model.user) ? ownPolicies(t, model, policy.unsupported, handlers) : null,
    h("h3", {}, t("policy-history")),
    history.length === 0
      ? h("p", { class: "muted" }, t("policy-history-empty"))
      : table(
          [t("col-time"), t("col-actor"), t("col-detail")],
          history.map((entry) =>
            h(
              "tr",
              {},
              h("td", {}, t.date(entry.time)),
              h("td", {}, names.get(entry.author) ?? entry.author),
              h(
                "td",
                {},
                [
                  ...[...entry.body.set].map(([key, setting]) => t("policy-history-set", { key, value: policyValue(t, setting.value) })),
                  ...entry.body.unset.map((key) => t("policy-history-unset", { key })),
                ].join("; "),
              ),
            ),
          ),
        ),
  );
}

function planRow(t, row) {
  const amount = row.bytes ? t.bytes : t.number;
  return h(
    "tr",
    {},
    h("td", {}, t(`plan-row-${row.key}`)),
    h("td", {}, amount(row.used)),
    h("td", {}, row.limit === null ? t("plan-unlimited") : amount(row.limit)),
    h("td", {}, row.state ? t(`plan-state-${row.state}`) : ""),
  );
}

function planTab(t, model) {
  if (model.planError) {
    return sectionError(t, model.planError);
  }
  const { plan } = model;
  if (plan === null) {
    return h("p", { class: "muted" }, t("loading"));
  }
  const full = atDeviceLimit(plan, model.users);
  return h(
    "div",
    {},
    plan.plan === null
      ? h("p", {}, t("plan-none"))
      : h("p", {}, t("plan-name", { plan: plan.plan }), plan.phase === "active" ? ` ${t("plan-phase-active")}` : null),
    plan.unknown_plan ? h("p", { class: "error", role: "alert" }, t("plan-unknown")) : null,
    table([t("col-what"), t("col-used"), t("col-limit"), t("col-state")], planRows(plan).map((row) => planRow(t, row))),
    full.length > 0 ? h("p", {}, t("plan-at-device-limit", { users: full.join(", ") })) : null,
    h("p", { class: "muted" }, t("plan-counting")),
  );
}

function entryText(t, description) {
  const args = { ...description.args };
  if (args.role) {
    args.role = t(`role-${args.role}`) === `role-${args.role}` ? t(`store-role-${args.role}`) : t(`role-${args.role}`);
  }
  return t(description.key, args);
}

/** The entries whose proposal lists each old and new value. */
const CHANGED_KINDS = new Set(["org.settings", "org.policy", "recovery.set", ...WORKLOAD_KINDS]);

/** A change that waits for a second admin. One about SPIFFE is reviewed before it is co-signed. */
function proposalItem(t, model, handlers, { id, entry, envelope }) {
  const { log } = model;
  const names = directory(model.users);
  const reviewed = WORKLOAD_KINDS.has(entry.kind);
  return h(
    "li",
    {},
    h("p", {}, entryText(t, describeEntry(entry, log.state, names, model.labels))),
    CHANGED_KINDS.has(entry.kind) ? changeList(t, entry.kind, entryChanges(entry, log.state), names) : null,
    log.entryWarnings(envelope.payload).map((warning) => h("p", { class: "notice error" }, changeWarning(t, warning))),
    button(t(reviewed ? "proposal-review" : "proposal-cosign"), () => (reviewed ? handlers.reviewProposal(id) : handlers.cosign(id))),
  );
}

function actionsTab(t, model, handlers) {
  if (model.review?.tab === "actions") {
    return reviewPanel(t, model, handlers);
  }
  const names = directory(model.users);
  const state = model.log.state;
  const items = model.actions ?? [];
  return h(
    "div",
    {},
    h("p", { class: "muted" }, t("actions-intro")),
    sectionError(t, model.actionsError),
    items.length === 0 && !model.actionsError ? h("p", {}, t("no-actions")) : null,
    h(
      "ul",
      { class: "list" },
      items.map((item, index) => {
        const planned = item.plan;
        return h(
          "li",
          {},
          h("p", {}, entryText(t, describeAction(item.action, state, names, model.labels))),
          planned.type === "approve"
            ? h(
                "form",
                {
                  on: {
                    submit: (event) => {
                      event.preventDefault();
                      return handlers.runAction(index, fieldValue(event, "fingerprint"));
                    },
                  },
                },
                h("label", {}, t("approve-fingerprint"), " ", h("input", { name: "fingerprint", autocomplete: "off", spellcheck: "false", required: true })),
                " ",
                h("button", { type: "submit" }, t("approve-button")),
              )
            : null,
          planned.type === "changes" || planned.type === "cosign" ? button(t("action-run"), () => handlers.runAction(index)) : null,
          planned.type === "needs-keys" ? h("p", { class: "muted" }, t("action-needs-keys")) : null,
          planned.type === "skip" ? h("p", { class: "muted" }, t(`action-skip-${planned.reason}`)) : null,
        );
      }),
    ),
    model.proposals?.length
      ? h(
          "section",
          {},
          h("h3", {}, t("proposals-title")),
          h(
            "ul",
            { class: "list" },
            model.proposals.map((proposal) => proposalItem(t, model, handlers, proposal)),
          ),
        )
      : null,
  );
}

/** The form opening an access review, for a person who may open one of some store. */
function openReviewForm(t, model, handlers) {
  const { state } = model.log;
  const stores = reviewableStores(state, model.user, model.grantStores)
    .map((id) => [id, storeName(id, model.labels)])
    .sort(([leftId, left], [rightId, right]) => left.localeCompare(right) || leftId.localeCompare(rightId));
  if (stores.length === 0) {
    return null;
  }
  const people = reviewers(state, model.users);
  const entered = model.openingReview ?? { store: stores[0][0], reviewers: [], day: "" };
  const control = (id) => `reviewer:${id}`;
  return h(
    "form",
    {
      class: "card",
      on: {
        submit: (event) => {
          event.preventDefault();
          return handlers.openReview({
            store: fieldValue(event, "store"),
            reviewers: people.map(({ id }) => id).filter((id) => fieldChecked(event, control(id))),
            day: fieldValue(event, "due"),
          });
        },
      },
    },
    h("h3", {}, t("review-open-title")),
    select("store", t("review-store"), stores, entered.store),
    h(
      "fieldset",
      {},
      h("legend", {}, t("review-reviewers")),
      people.map(({ id, name }) =>
        h("p", {}, h("label", {}, h("input", { type: "checkbox", name: control(id), checked: entered.reviewers.includes(id) }), " ", name)),
      ),
    ),
    // `lastDay` answers the day before a moment, so today's for the next one.
    h("p", {}, h("label", {}, t("review-due"), " ", h("input", { name: "due", type: "date", required: true, min: lastDay(model.now + 1), value: entered.day }))),
    h("p", { class: "actions" }, h("button", { type: "submit", class: "primary", disabled: model.busy }, t("review-open-submit"))),
  );
}

function reviewsTab(t, model, handlers) {
  if (model.reviewsError) {
    return sectionError(t, model.reviewsError);
  }
  if (model.reviews === null) {
    return null;
  }
  return h("div", {}, openReviewForm(t, model, handlers), reviewList(t, model, handlers));
}

function reviewList(t, model, handlers) {
  const names = directory(model.users);
  const state = model.log.state;
  const { reviews } = model;
  if (reviews.length === 0) {
    return h("p", {}, t("no-reviews"));
  }
  return h(
    "div",
    {},
    reviews.map((review) => {
      const reviewer = review.reviewers.includes(model.user) && !review.complete;
      return h(
        "section",
        { class: "card" },
        h("h3", {}, t("review-title", { store: model.labels.get(review.store) ?? review.store, date: t.utcDay(review.due - 1) })),
        h("p", { class: "muted" }, t(review.complete ? "review-complete" : "review-open")),
        table(
          [t("col-principal"), t("col-role"), t("col-decision")],
          review.items.map((item) => {
            const holder = item.principal.user ? (names.get(item.principal.user) ?? item.principal.user) : t("team-label", { name: state.teams.get(item.principal.team)?.name ?? item.principal.team });
            return h(
              "tr",
              {},
              h("td", {}, holder),
              h("td", {}, t(`store-role-${item.role}`)),
              h(
                "td",
                {},
                item.decision
                  ? t("decision-by", { decision: t(`decision-${item.decision}`), user: names.get(item.decided_by) ?? item.decided_by ?? "" })
                  : reviewer
                    ? [
                        button(t("decision-keep"), () => handlers.decide(review.id, item.principal, "keep")),
                        " ",
                        button(t("decision-revoke"), () => handlers.decide(review.id, item.principal, "revoke"), { class: "danger" }),
                      ]
                    : t("decision-pending"),
              ),
            );
          }),
        ),
      );
    }),
  );
}

/** The chain's place in the latest audit tree head, from a verification's `{tree, leaf}`. */
export function anchorLine(t, anchor) {
  return anchor.leaf
    ? h("p", { class: "ok" }, t("audit-anchored", { seq: anchor.leaf.seq, tree: anchor.tree }))
    : h("p", { class: "muted" }, t("audit-not-anchored"));
}

function auditTab(t, model, handlers) {
  const audit = model.audit;
  const names = directory(model.users);
  const objects = new Map([...model.objects.values()].flatMap((map) => [...map]));
  return h(
    "div",
    {},
    button(t("audit-load"), handlers.loadAudit, { disabled: audit.state === "loading" }),
    audit.state === "loading" ? h("p", { class: "muted" }, t("loading")) : null,
    audit.state === "error"
      ? h("p", { class: "error", role: "alert" }, audit.error.status === 403 ? t("audit-forbidden") : errorText(t, audit.error))
      : null,
    audit.state === "done"
      ? h(
          "div",
          {},
          h("p", { class: "ok" }, t("audit-verified", { events: audit.result.events.length, checkpoints: audit.result.checkpoints, cosignatures: audit.result.cosignatures })),
          anchorLine(t, audit.result),
          ...model.log.offlineReadPeriods().map((period) =>
            h(
              "p",
              { class: "notice" },
              period.until === null
                ? t("audit-offline-reads-open", { from: t.date(period.from) })
                : t("audit-offline-reads-closed", { from: t.date(period.from), until: t.date(period.until) }),
            ),
          ),
          audit.result.events.length === 0
            ? h("p", {}, t("audit-empty"))
            : table(
                [t("col-time"), t("col-actor"), t("col-action"), t("col-store"), t("col-object"), t("col-outcome"), t("col-detail")],
                auditRows(audit.result.events, names, model.labels, objects).map((row) =>
                  h(
                    "tr",
                    {},
                    h("td", {}, t.date(row.time)),
                    h("td", {}, row.actor),
                    h("td", {}, code(row.action)),
                    h("td", {}, row.storeNamed ? row.store : code(row.store)),
                    h("td", {}, row.objectNamed ? row.object : code(row.object)),
                    h("td", {}, row.outcome),
                    h("td", {}, row.detail),
                  ),
                ),
              ),
        )
      : null,
  );
}

/** The signed-in account's own audit log: its sign-ins and other events outside organizations. */
export function account(t, model, handlers) {
  const audit = model.accountAudit;
  return h(
    "main",
    { class: "wide" },
    header(t, model.me.name || model.me.email, handlers.signOut),
    h("p", {}, button(`← ${t("orgs-title")}`, handlers.back, { class: "link" })),
    h("h2", {}, t("account-audit-title")),
    h("p", {}, t("account-audit-intro")),
    button(t("audit-load"), handlers.loadAccountAudit, { disabled: audit.state === "loading" }),
    audit.state === "loading" ? h("p", { class: "muted" }, t("loading")) : null,
    audit.state === "unoffered" ? h("p", { class: "muted", role: "status" }, t("account-audit-unavailable")) : null,
    audit.state === "error" ? sectionError(t, audit.error) : null,
    audit.state === "done" ? accountEvents(t, audit.result) : null,
  );
}

function accountEvents(t, result) {
  return h(
    "div",
    {},
    h("p", { class: "ok" }, t("account-audit-verified", { events: result.events.length, checkpoints: result.checkpoints })),
    anchorLine(t, result),
    result.events.length === 0
      ? h("p", {}, t("audit-empty"))
      : table(
          [t("col-time"), t("col-action"), t("col-ip"), t("col-user-agent"), t("col-outcome"), t("col-detail")],
          accountAuditRows(result.events).map((row) =>
            h(
              "tr",
              {},
              h("td", {}, t.date(row.time)),
              h("td", {}, code(row.action)),
              h("td", {}, row.ip),
              h("td", {}, row.userAgent),
              h("td", {}, row.outcome),
              h("td", {}, row.detail),
            ),
          ),
        ),
  );
}

/** A secret the server answered once, with the warning that it is not shown again. */
function revealedSecret(t, secret, handlers) {
  return h(
    "div",
    { class: "card", role: "status" },
    h("p", { class: "notice error" }, t(`${secret.kind}-secret-once`, secret.expires ? { date: t.date(secret.expires) } : {})),
    h("p", {}, code(secret.value)),
    secret.message ? [h("p", {}, t("invitation-pass-on")), h("pre", {}, secret.message)] : null,
    h(
      "p",
      { class: "actions" },
      button(t("secret-copy"), handlers.copySecret),
      " ",
      secret.message ? [button(t("invitation-copy-message"), handlers.copyMessage), " "] : null,
      button(t("secret-hide"), handlers.hideSecret),
    ),
  );
}

const INVITATION_STATES = {
  open: "invitation-open",
  used: "invitation-used",
  revoked: "invitation-revoked-state",
  expired: "invitation-expired",
};

/** The organization's invitations, which only admins create, list and revoke. */
function invitationSection(t, model, handlers) {
  const { invitations, invitationsError, loaded, secret } = model.integrations;
  if (invitationsError?.status === 503) {
    return h("section", {}, h("h3", {}, t("invitation-title")), h("p", { class: "muted", role: "status" }, t("invitation-unavailable")));
  }
  return h(
    "section",
    {},
    h("h3", {}, t("invitation-title")),
    h("p", { class: "muted" }, t("invitation-intro")),
    secret?.kind === "invitation" ? revealedSecret(t, secret, handlers) : null,
    sectionError(t, invitationsError),
    invitations.length === 0
      ? invitationsError
        ? null
        : h("p", {}, t("invitation-none"))
      : table(
          [t("col-invitation"), t("col-created-by"), t("col-created"), t("col-expires"), t("col-state"), ""],
          invitationRows(invitations, model.users, loaded).map((row) =>
            h(
              "tr",
              { class: row.state === "open" ? "" : "inactive" },
              h("td", {}, code(row.id)),
              h("td", {}, row.createdBy),
              h("td", {}, t.date(row.created)),
              h("td", {}, t.date(row.expires)),
              h("td", {}, t(INVITATION_STATES[row.state], { user: row.usedBy ?? "" })),
              h("td", {}, row.state === "open" ? button(t("invitation-revoke"), () => handlers.revokeInvitation(row.id), { class: "danger" }) : null),
            ),
          ),
        ),
    h("p", {}, button(t("invitation-create"), handlers.createInvitation, { class: "primary" })),
  );
}

function scimSection(t, integrations, handlers) {
  return h(
    "section",
    {},
    h("h3", {}, t("scim-title")),
    h("p", { class: "muted" }, t("scim-intro")),
    integrations.secret?.kind === "scim" ? revealedSecret(t, integrations.secret, handlers) : null,
    sectionError(t, integrations.tokensError),
    integrations.tokens.length === 0
      ? h("p", {}, t("scim-none"))
      : table(
          [t("col-token"), t("col-created"), ""],
          integrations.tokens.map((token) =>
            h(
              "tr",
              {},
              h("td", {}, code(token.id)),
              h("td", {}, t.date(token.created)),
              h("td", {}, button(t("scim-revoke"), () => handlers.revokeScimToken(token.id), { class: "danger" })),
            ),
          ),
        ),
    h("p", {}, button(t("scim-create"), handlers.createScimToken, { class: "primary" })),
  );
}

function webhookSection(t, integrations, handlers) {
  const webhook = integrations.webhook;
  return h(
    "section",
    {},
    h("h3", {}, t("webhook-title")),
    h("p", { class: "muted" }, t("webhook-intro")),
    integrations.secret?.kind === "webhook" ? revealedSecret(t, integrations.secret, handlers) : null,
    sectionError(t, integrations.webhookError),
    webhook
      ? h(
          "div",
          {},
          h("p", {}, t("webhook-url"), " ", code(webhook.url)),
          h("p", { class: "muted" }, t("webhook-dates", { created: t.date(webhook.created), rotated: t.date(webhook.rotated) })),
          h(
            "p",
            { class: "actions" },
            button(t("webhook-rotate"), handlers.rotateWebhook),
            " ",
            button(t("webhook-remove"), handlers.removeWebhook, { class: "danger" }),
          ),
        )
      : integrations.webhookError
        ? null
        : h("p", {}, t("webhook-none")),
    h(
      "form",
      {
        on: {
          submit: (event) => {
            event.preventDefault();
            return handlers.setWebhook(fieldValue(event, "url"));
          },
        },
      },
      h("label", {}, t("webhook-url"), " ", h("input", { name: "url", type: "url", required: true, maxlength: 2048, placeholder: "https://", value: webhook?.url ?? "" })),
      " ",
      h("button", { type: "submit", class: "primary" }, t(webhook ? "webhook-change" : "webhook-set")),
    ),
  );
}

function integrationsTab(t, model, handlers) {
  const integrations = model.integrations;
  if (integrations === null) {
    return h("p", { class: "muted" }, t("loading"));
  }
  return h("div", {}, isAdmin(model.log.state, model.user) ? invitationSection(t, model, handlers) : null, scimSection(t, integrations, handlers), webhookSection(t, integrations, handlers));
}

const TAB_VIEWS = {
  members: membersTab,
  teams: teamsTab,
  devices: devicesTab,
  workloads: workloadsTab,
  stores: storesTab,
  recovery: recoveryTab,
  settings: settingsTab,
  policies: policiesTab,
  plan: planTab,
  actions: actionsTab,
  reviews: reviewsTab,
  integrations: integrationsTab,
  audit: auditTab,
};

/**
 * The way to the payment provider's customer portal, for the admins of an
 * organization on a server that opens one.
 */
function billing(t, model, handlers) {
  if (!model.billingPortal || !isAdmin(model.log.state, model.user)) {
    return null;
  }
  return h("p", { class: "actions" }, button(t("billing-open"), handlers.openBilling), " ", h("span", { class: "muted" }, t("billing-hint")));
}

/** What an overdue payment or a lapsed subscription means, and from when. */
function planNotice(t, plan) {
  const dates = () => ({ lapsed: t.date(plan.lapsed_at), disabled: t.date(plan.disabled_from), deletable: t.date(plan.deletable_from) });
  switch (plan?.phase) {
    case "past_due":
      return h("p", { class: "notice" }, t("plan-phase-past-due"));
    case "lapsed":
      return h("p", { class: "notice error" }, t("plan-phase-lapsed", dates()));
    case "disabled":
      return h("p", { class: "notice error" }, t("plan-phase-disabled", dates()));
    default:
      return null;
  }
}

/** Why the directory is missing, unless the plan notice says so already. */
function usersError(t, model) {
  const said = model.plan?.phase === "disabled" && model.usersError?.code === "plan_disabled";
  return said ? null : sectionError(t, model.usersError);
}

/**
 * Names each pending device of this person. Reviewing one leads to the
 * pending actions, where it is approved; refusing one asks first.
 */
function ownPendingBanner(t, model, handlers) {
  const automatic = model.log.state.settings.device_approval === "automatic";
  return model.pendingDevices.map(({ record, requested }) =>
    h(
      "section",
      { class: "notice error", role: "status" },
      h("p", {}, t(automatic ? "own-pending-automatic" : "own-pending-text", { label: record.label, time: t.date(requested) })),
      model.refusing === record.id
        ? h(
            "div",
            {},
            h("p", {}, t("refuse-confirm")),
            h("p", { class: "actions" }, button(t("refuse-button"), () => handlers.refuseEnrollment(record.id)), " ", button(t("refuse-cancel"), () => handlers.askRefusal(null))),
          )
        : h(
            "p",
            { class: "actions" },
            automatic ? null : button(t("own-pending-review"), () => handlers.selectTab("actions")),
            " ",
            button(t("own-pending-not-mine"), () => handlers.askRefusal(record.id)),
          ),
    ),
  );
}

/** The commands that connect the CLI, and what happens to the device then. */
function connectCommands(t, model, handlers) {
  const automatic = model.log.state.settings.device_approval === "automatic";
  return [
    h("p", {}, t("connect-identity")),
    h("p", {}, t("connect-commands")),
    h("pre", {}, h("code", {}, model.connection.commands)),
    h("p", {}, button(t("connect-copy-commands"), () => handlers.copyConnection("commands"))),
    h("p", {}, automatic ? t("connect-approval-automatic") : t("connect-approval-manual", { tab: t("tab-actions") })),
  ];
}

/**
 * What another device needs to join, for every member and on every tab;
 * collapsed to its button until the person opens it.
 */
function connectSection(t, model, handlers) {
  const value = (part) => [
    h("dt", {}, t(`connect-${part}`)),
    h("dd", {}, code(model.connection[part]), " ", button(t(`connect-copy-${part}`), () => handlers.copyConnection(part))),
  ];
  return h(
    "section",
    { class: "connect" },
    button(t("connect-title"), handlers.toggleConnect, { "aria-expanded": String(model.connecting) }),
    model.connecting
      ? [
          h("p", {}, t("connect-intro")),
          h("dl", {}, ["url", "org", "fingerprint"].map(value)),
          deviceAdmission(model) === "open" ? connectCommands(t, model, handlers) : h("p", {}, t("connect-plan")),
        ]
      : null,
  );
}

export function organization(t, model, handlers) {
  return h(
    "main",
    { class: "wide" },
    header(t, model.userName, handlers.signOut, accountLinks(t, handlers.openAccount, handlers.openSessions)),
    h("p", {}, button(`← ${t("orgs-title")}`, handlers.back, { class: "link" })),
    h("h2", {}, model.log.state.name),
    connectSection(t, model, handlers),
    billing(t, model, handlers),
    planNotice(t, model.plan),
    model.log.state.settings.device_approval === "automatic" ? h("p", { class: "notice error" }, t("org-automatic-approval")) : null,
    model.log.state.settings.offline_reads ? h("p", { class: "notice error" }, t("org-offline-reads")) : null,
    usersError(t, model),
    ownPendingBanner(t, model, handlers),
    tabs(t, model.tab, isAdmin(model.log.state, model.user), handlers.selectTab),
    notice(model),
    h("section", { class: "panel" }, TAB_VIEWS[model.tab](t, model, handlers)),
  );
}
