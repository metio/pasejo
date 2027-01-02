// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

// The console's controller: it holds one model, changes it in response to
// the server and the person, and hands the current view tree to `show`.
// Transport, storage, time and rendering are passed in, so tests drive it
// without a browser.

import { ApiError } from "./api.js";
import { ARCHIVE_LIMIT, checkArchive } from "./archive.js";
import { confirmedBy, orgFingerprint, recordFingerprint, recordJson, validName } from "./device.js";
import { deviceApprovalCode, deviceFingerprint, replaceDevice, signerOf } from "./devicekeys.js";
import { b64, randomId, unb64, utf8 } from "./encoding.js";
import { Refused, activeDevice, effective, mayGrant, parseEntry, parsePrincipalKey } from "./log.js";
import { approvalStanding, bringsClassic, connection, dueDay, entryChanges, entrySubject, expiryOf, heldAfter, heldBefore, invitationMessage, invitationToken, isAdmin, lastDay, listingActive, ownPending, policiesChange, policyProblem, readableStores, recoveryEffect, recoveryInput, revocationWarnings, sessionRows, settingsChange, storeName, typedPolicies, userDisplay, warningsOf, workloadChange } from "./orgview.js";
import { objectNames } from "./store.js";
import {
  change,
  consoleFacts,
  cosignCheckpoint,
  cosignProposal,
  createOrg,
  draftChange,
  endOtherSessions,
  endSession,
  enroll,
  enrollmentStatus,
  fetchLog,
  listSessions,
  loadStore,
  proposals,
  serverKey,
  signIn,
  signOut,
  verifyAccountAudit,
  verifyAudit,
} from "./session.js";
import * as views from "./views.js";

/** The longest organization name, in UTF-8 bytes, that the log accepts. */
const MAX_ORG_NAME = 200;

/** Sessions closer than this to their expiry are not reused. */
const SESSION_MARGIN = 60_000;

/** Words the errors that refuse `operation`. */
const refusalOf = (operation) => (t, error) => views.changeErrorText(t, error, operation);

const unauthorized = (error) => error instanceof ApiError && error.status === 401;

/** Whether two JSON values are the same, their keys in the same order. */
const same = (left, right) => JSON.stringify(left) === JSON.stringify(right);

/** Whether two reviews show a person the same. */
const sameReview = (left, right) =>
  same([left.changes, left.subject, left.warnings, left.route], [right.changes, right.subject, right.warnings, right.route]);

/** Stops a reviewed change on a `log` for which it reads as `review` instead. */
class Moved extends Error {
  constructor(log, review) {
    super("the organization changed since the review");
    Object.assign(this, { log, review });
  }
}

/** Stops a pending action on a `log` for which it no longer means what is about to be signed. */
class Replanned extends Error {
  constructor(log) {
    super("the organization changed since the action was planned");
    this.log = log;
  }
}

const planDisabled = (error) => error instanceof ApiError && error.code === "plan_disabled";

/**
 * Whether the server answered that it does not serve a route. A request
 * that never reached the server carries the code `unavailable` too, with
 * status 0.
 */
const unoffered = (error) =>
  error instanceof ApiError && (error.status === 404 || (error.status === 503 && error.code === "unavailable"));

/** The store's key of an invitation token brought by a link and not redeemed yet. */
const INVITATION = "invitation";

/** An error whose text is the message `key` in the person's language. */
const localized = (t, key) => Object.assign(new Error(t(key)), { localized: true });

export class Console {
  constructor({
    t,
    api,
    kv,
    device,
    show,
    now = () => Date.now(),
    schedule = (step, ms) => setTimeout(step, ms),
    cancel = (handle) => clearTimeout(handle),
    copy = () => Promise.reject(new Error("no clipboard")),
    save = () => {
      throw new Error("no download");
    },
    navigate = (location) => globalThis.location.assign(location),
    origin = globalThis.location?.origin ?? "",
    fragment = "",
    clearFragment = () => {},
  }) {
    this.t = t;
    this.api = api;
    this.kv = kv;
    this.device = device;
    this.show = show;
    this.now = now;
    this.schedule = schedule;
    this.cancel = cancel;
    this.copy = copy;
    this.save = save;
    this.navigate = navigate;
    this.origin = origin;
    this.fragment = fragment;
    this.clearFragment = clearFragment;
    this.passkeys = false;
    this.checkout = false;
    this.billingPortal = false;
    this.lockTimer = null;
    // The latest call to `loadActions`, whose answer counts.
    this.actionsLoad = null;
    this.operator = {};
    this.facts = consoleFacts("");
    this.model = { screen: "loading" };
    this.handlers = {
      signOut: () => this.signOut(),
      back: () => this.organizations(),
      selectTab: (tab) => this.selectTab(tab),
      runAction: (index, typed) => this.runAction(index, typed),
      cosign: (id) => this.cosign(id),
      openReview: (entered) => this.openReview(entered),
      decide: (review, principal, decision) => this.decide(review, principal, decision),
      showRotation: (store, user) => this.showRotation(store, user),
      loadAudit: () => this.loadAudit(),
      openAccount: () => this.openAccount(),
      loadAccountAudit: () => this.loadAccountAudit(),
      unlockNames: () => this.unlockNames(),
      toggleConnect: () => this.set({ connecting: !this.model.connecting }),
      copyConnection: (part) => this.copyText(this.model.connection[part], "connect-copied"),
      copyStoreId: (store) => this.copyStoreId(store),
      createScimToken: () => this.createScimToken(),
      revokeScimToken: (id) => this.revokeScimToken(id),
      setWebhook: (url) => this.setWebhook(url),
      rotateWebhook: () => this.rotateWebhook(),
      removeWebhook: () => this.removeWebhook(),
      copySecret: () => this.copySecret("value"),
      copyMessage: () => this.copySecret("message"),
      createInvitation: () => this.createInvitation(),
      revokeInvitation: (id) => this.revokeInvitation(id),
      hideSecret: () => this.hideSecret(),
      openBilling: () => this.openBilling(),
      openSessions: () => this.openSessions(),
      endSession: (row) => this.endSession(row),
      endOtherSessions: () => this.endOtherSessions(),
      reviewSettings: (form) => this.reviewSettings(form),
      reviewPolicies: (form) => this.reviewPolicies(form),
      removePolicy: (key) => this.reviewChange("policies", { operation: "unset_policy", keys: [key] }),
      reviewRecovery: (text) => this.reviewRecovery(text),
      removeRecovery: () => this.reviewChange("recovery", { operation: "set_recovery", recipient: null }),
      acceptClassic: () => this.acceptClassic(),
      downloadArchive: () => this.downloadArchive(),
      copyImportKey: () => this.copyImportKey(),
      confirmReview: () => this.confirmReview(),
      cancelReview: () => this.set({ review: null, notice: null }),
      askRefusal: (device) => this.set({ refusing: device }),
      refuseEnrollment: (device) => this.refuseEnrollment(device),
      askRevoke: (device) => this.askRevoke(device),
      cancelRevoke: () => this.set({ revoking: null }),
      revokeDevice: () => this.revokeDevice(),
      editRole: (user) => this.editRole(user),
      saveRole: (role) => this.saveRole(role),
      removeMember: (user) => this.removeMember(user),
      editGrant: (store, principal) => this.editGrant(store, principal),
      saveGrant: (entered) => this.saveGrant(entered),
      removeGrant: (store, principal) => this.removeGrant(store, principal),
      editTeam: () => this.editTeam(),
      saveTeam: (name) => this.saveTeam(name),
      editTeamMember: (team) => this.editTeamMember(team),
      saveTeamMember: (user) => this.saveTeamMember(user),
      removeTeamMember: (team, user) => this.removeTeamMember(team, user),
      deleteTeam: (team) => this.deleteTeam(team),
      editTrust: () => this.editWorkloads({ kind: "trust" }),
      reviewTrust: (domain) => this.reviewTrust(domain),
      distrust: (domain) => this.reviewRow({ operation: "distrust_domain", trust_domain: domain }),
      editWorkload: (user) => this.editWorkloads({ kind: "workload", user }),
      reviewWorkload: (form) => this.reviewWorkload(form),
      unbindWorkload: (user) => this.reviewRow({ operation: "unbind_workload", user }),
      reviewProposal: (id) => this.reviewProposal(id),
      cancelEdit: () => this.set({ editing: null, typed: null, notice: null }),
      confirmChange: () => this.confirmChange(),
      cancelChange: () => this.set({ confirming: null, notice: null }),
    };
  }

  set(changes) {
    Object.assign(this.model, changes);
    this.show(this.view());
  }

  view() {
    const { t, model } = this;
    switch (model.screen) {
      case "loading":
        return views.loading(t);
      case "failure":
        return views.failure(t, model.message, () => this.start());
      case "sign-in":
        return views.signIn(t, model.reason);
      case "orgs":
        return views.organizations(t, model.me, model.invitation, model.notice, {
          open: (org) => this.openOrg(org),
          join: (text) => this.joinByInvitation(text),
          signOut: () => this.signOut(),
          account: () => this.openAccount(),
          openSessions: () => this.openSessions(),
        });
      case "sessions":
        return views.sessions(t, model, this.handlers);
      case "start":
        return views.startOrganization(t, model.me, model.notice, {
          create: (name) => this.createOrganization(name),
          invitation: model.invitation,
          join: (text) => this.joinByInvitation(text),
          copyAccount: () => this.copyAccount(),
          requestFounding: (note) => this.requestFounding(note),
          checkout: this.checkout && !model.me.invite_only ? () => this.openCheckout() : null,
          checkAgain: () => this.organizations(),
          signOut: () => this.signOut(),
          account: () => this.openAccount(),
          openSessions: () => this.openSessions(),
        });
      case "account":
        return views.account(t, model, this.handlers);
      case "confirm":
        return views.confirmOrganization(
          t,
          model.org,
          model.orgFingerprint,
          () => this.confirmOrg(),
          () => this.organizations(),
        );
      case "pending":
        return views.pending(t, model.request, () => this.openOrg(model.org));
      case "refused":
        return views.refused(t, model.org, () => this.askAgain(model.org), () => this.organizations());
      case "revoked":
        return views.revoked(t, model.org, { renew: () => this.renewDevice(), back: () => this.organizations() });
      case "org":
        return views.organization(t, model, this.handlers);
      default:
        throw new Error(`unknown screen ${model.screen}`);
    }
  }

  /** Runs `step`, turning a lost session into the sign-in screen and anything else into a failure. */
  async guard(step) {
    try {
      return await step();
    } catch (error) {
      if (unauthorized(error)) {
        await this.dropSession();
        this.set({ screen: "sign-in" });
      } else {
        this.set({ screen: "failure", message: views.errorText(this.t, error) });
      }
      return undefined;
    }
  }

  async dropSession() {
    this.api.session = null;
    await this.kv.delete("session");
  }

  /** Reuses a stored session, else exchanges a console sign-in cookie for one. */
  async session() {
    const stored = await this.kv.get("session");
    if (stored && stored.expires > this.now() + SESSION_MARGIN) {
      this.api.session = stored;
      return;
    }
    await signIn(this.api, this.device);
    await this.kv.put("session", this.api.session);
  }

  start() {
    this.set({ screen: "loading" });
    return this.guard(async () => {
      await this.keepInvitation();
      const pinned = await serverKey(this.api, this.kv);
      this.serverKey = pinned.key;
      this.operator = pinned.info.policy ?? {};
      this.facts = consoleFacts(pinned.info.version ?? "");
      this.checkout = pinned.info.checkout === true;
      this.passkeys = pinned.info.passkeys === true;
      this.billingPortal = pinned.info.billing_portal === true;
      await this.session();
      await this.organizations();
    });
  }

  /**
   * Keeps the invitation token of the page's fragment across the sign-in,
   * which leaves the page, and takes it out of the address. A fragment
   * never reaches the server, so the token stays out of its logs.
   */
  async keepInvitation() {
    const token = invitationToken(this.fragment);
    this.fragment = "";
    if (token !== null) {
      await this.kv.put(INVITATION, token);
      this.clearFragment();
    }
  }

  organizations() {
    return this.guard(async () => {
      const me = await this.api.get("/v1/me");
      this.me = me;
      const invitation = (await this.kv.get(INVITATION)) ?? null;
      this.model = { screen: me.orgs.length === 0 ? "start" : "orgs", me, invitation, notice: null };
      this.set({});
    });
  }

  /**
   * Redeems the invitation `text` holds, which asks an admin to add this
   * account, and opens its organization. The token alone named that
   * organization, so opening it still has the person compare the
   * fingerprint before this browser pins anything.
   */
  joinByInvitation(text) {
    if (this.model.busy) {
      return Promise.resolve();
    }
    // Every notice draws the form again; it keeps what the person entered.
    this.model.invitation = text;
    const token = invitationToken(text);
    if (token === null) {
      this.set({ notice: { text: this.t("invite-token-invalid"), error: true } });
      return Promise.resolve();
    }
    const { model } = this;
    model.busy = true;
    return this.attempt(async () => {
      try {
        const org = await this.redeemInvitation(token);
        if (org === null) {
          await this.organizations();
          return this.t("invite-member-already");
        }
        this.me = await this.api.get("/v1/me");
        await this.openOrg(this.me.orgs.find((listed) => listed.id === org) ?? { id: org, name: org });
        return null;
      } finally {
        model.busy = false;
      }
    });
  }

  /**
   * The organization `token` asked to join, or `null` for a member of it,
   * whom the server refuses without naming it. A token that is of no more
   * use to this account is forgotten.
   */
  async redeemInvitation(token) {
    const forget = async () => {
      this.model.invitation = null;
      await this.kv.delete(INVITATION);
    };
    try {
      const { org } = await this.api.post("/v1/invitations/redeem", { token });
      await forget();
      return org;
    } catch (error) {
      if (!(error instanceof ApiError)) {
        throw error;
      }
      if (error.code === "bad_request") {
        await forget();
        return null;
      }
      if (error.code === "not_found") {
        await forget();
        throw localized(this.t, "invite-not-working");
      }
      throw unoffered(error) ? localized(this.t, "invite-unavailable") : error;
    }
  }

  /**
   * Founds an organization with this browser as its first device. The
   * console made the genesis itself, so it pins it without asking for the
   * fingerprint.
   */
  createOrganization(name) {
    const trimmed = name.trim();
    if (trimmed === "" || utf8(trimmed).length > MAX_ORG_NAME) {
      this.set({ notice: { text: this.t("start-name-invalid"), error: true } });
      return Promise.resolve();
    }
    return this.attempt(async () => {
      let created;
      try {
        created = await createOrg(this.api, this.device, trimmed);
      } catch (error) {
        if (error instanceof ApiError && error.status === 403) {
          throw localized(this.t, "start-forbidden");
        }
        throw error;
      }
      const { org, log } = created;
      await this.kv.put(`genesis:${org.id}`, log.genesisHash);
      this.me = { ...this.me, orgs: [...this.me.orgs, org] };
      await this.enterOrg(org, log);
      this.set({ connecting: true });
      return this.t("org-created", { org: org.name, connect: this.t("connect-title") });
    });
  }

  /**
   * Asks the operator to let this account found organizations, with an
   * optional note; the operator answers through the request's state, which
   * `GET /v1/me` reports.
   */
  requestFounding(note) {
    const trimmed = note.trim();
    if ([...trimmed].length > views.MAX_REQUEST_NOTE) {
      this.set({ notice: { text: this.t("start-request-note-invalid"), error: true } });
      return Promise.resolve();
    }
    return this.attempt(async () => {
      await this.api.post("/v1/founding/request", trimmed === "" ? {} : { note: trimmed });
      this.me = { ...this.me, founding_request: "pending" };
      this.set({ me: this.me });
      return this.t("start-request-sent");
    });
  }

  /**
   * Leaves for the server's checkout page, which sells this account an
   * organization; once the payment is recorded, `GET /v1/me` lets the
   * account found one.
   */
  openCheckout() {
    this.navigate(`/checkout?account=${encodeURIComponent(this.model.me.user)}`);
  }

  /**
   * Leaves for the payment provider's customer portal, where an admin
   * manages payment methods, invoices and the subscription. The server
   * answers links that sign the customer in and expire soon, so they are
   * opened at once and kept nowhere.
   */
  openBilling() {
    return this.attempt(async () => {
      let portal;
      try {
        portal = await this.api.post(`/v1/orgs/${this.model.org.id}/billing/portal`);
      } catch (error) {
        throw error.code === "not_found" ? localized(this.t, "billing-none") : error;
      }
      if (typeof portal?.overview !== "string" || !portal.overview.startsWith("https://")) {
        throw localized(this.t, "billing-unavailable");
      }
      this.navigate(portal.overview);
      return null;
    });
  }

  /**
   * Copies `value` and says so with the message `done`. A browser that
   * refuses the clipboard leaves the value on screen to copy by hand.
   */
  async copyText(value, done) {
    try {
      await this.copy(value);
      this.set({ notice: { text: this.t(done), error: false } });
    } catch {
      this.set({ notice: { text: this.t("copy-failed"), error: true } });
    }
  }

  /**
   * Copies the account identifier, which the operator needs to let this
   * account found an organization.
   */
  copyAccount() {
    return this.copyText(this.model.me.user, "start-account-copied");
  }

  /**
   * Copies a store's identifier, which names the store to the CLI while
   * this browser cannot read the store's label.
   */
  copyStoreId(store) {
    return this.copyText(store, "store-id-copied");
  }

  signOut() {
    return this.guard(async () => {
      try {
        await signOut(this.api);
      } finally {
        await this.dropSession();
        // The next account of this browser is not the one invited.
        await this.kv.delete(INVITATION);
      }
      this.model = { screen: "sign-in" };
      this.set({});
    });
  }

  /** Shows the account's live sessions, which belong to no organization. */
  openSessions() {
    this.model = { screen: "sessions", me: this.me, sessions: { state: "loading" }, unnamedOrgs: [], notice: null };
    this.set({});
    return this.guard(() => this.loadSessions());
  }

  /** Lists the sessions into the screen, unless the person left it meanwhile. */
  async loadSessions() {
    const { model } = this;
    const [listed, names] = await Promise.allSettled([listSessions(this.api), this.deviceNames()]);
    if (this.model !== model) {
      return;
    }
    if (listed.status === "rejected") {
      const error = listed.reason;
      if (unauthorized(error)) {
        throw error;
      }
      this.set({ sessions: unoffered(error) ? { state: "unoffered" } : { state: "error", error } });
      return;
    }
    const { devices, unnamed } = names.value;
    const rows = sessionRows(listed.value, devices, b64(this.device.signingPublic));
    this.set({ sessions: { state: "done", rows }, unnamedOrgs: unnamed });
  }

  /**
   * The devices in the verified logs of the account's organizations, by
   * signing key, and the organizations whose log named none: this browser
   * has not confirmed their fingerprint, or could not read their log.
   */
  async deviceNames() {
    const devices = new Map();
    const unnamed = [];
    const read = await Promise.allSettled(
      this.me.orgs.map(async (org) => {
        const pinned = await this.kv.get(`genesis:${org.id}`);
        return pinned ? fetchLog(this.api, org.id, null, pinned) : null;
      }),
    );
    this.me.orgs.forEach((org, index) => {
      const log = read[index].value;
      if (!log) {
        unnamed.push(org.name);
        return;
      }
      for (const { record } of log.state.devices.values()) {
        devices.set(b64(record.signingKey), { label: record.label, org: org.name });
      }
    });
    return { devices, unnamed };
  }

  /** Ends a listed session; ending this browser's current one signs out. */
  endSession(row) {
    if (row.current) {
      return this.signOut();
    }
    return this.endSessions(async () => {
      try {
        await endSession(this.api, row.id);
        return { text: this.t("sessions-ended", { count: 1 }), error: false };
      } catch (error) {
        if (error instanceof ApiError && error.status === 404) {
          return { text: this.t("sessions-gone"), error: true };
        }
        throw error;
      }
    });
  }

  endOtherSessions() {
    return this.endSessions(async () => {
      const count = await endOtherSessions(this.api);
      return { text: this.t("sessions-ended", { count }), error: false };
    });
  }

  /**
   * Runs `end`, lists the sessions again and shows the notice it answered.
   * Once the person left the screen, only a lost session still shows.
   */
  endSessions(end) {
    const { model } = this;
    const here = () => this.model === model;
    return this.attempt(async () => {
      try {
        const notice = await end();
        if (here()) {
          await this.loadSessions();
        }
        if (here()) {
          this.set({ notice });
        }
      } catch (error) {
        if (here() || unauthorized(error)) {
          throw error;
        }
      }
    });
  }

  /**
   * Opens `org`, enrolling this browser on the first visit. A request this
   * browser made before and the server no longer holds was refused or
   * withdrawn, so the person decides whether to ask again. Keys the
   * organization retired are reported before the log is read, which the
   * server refuses to a removed member.
   *
   * The server refuses every enrollment request of a disabled
   * organization but still serves its log, so a browser the log knows
   * opens it all the same: its admin reads the plan there and reaches the
   * billing portal.
   */
  openOrg(org) {
    this.set({ screen: "loading" });
    return this.guard(async () => {
      const asked = `enrolled:${org.id}`;
      let disabled = null;
      try {
        if ((await this.kv.get(asked)) === this.device.id && !(await enrollmentStatus(this.api, org.id, this.device.id))) {
          this.set({ screen: "refused", org });
          return;
        }
        const { retired } = await enroll(this.api, org.id, this.device);
        if (retired) {
          this.showRevoked(org);
          return;
        }
        await this.kv.put(asked, this.device.id);
      } catch (error) {
        if (!planDisabled(error)) {
          throw error;
        }
        disabled = error;
      }
      const pinned = (await this.kv.get(`genesis:${org.id}`)) ?? null;
      const log = await fetchLog(this.api, org.id, null, pinned);
      if (disabled && !activeDevice(log.state, this.device.id)) {
        throw disabled;
      }
      if (pinned === null) {
        this.set({ screen: "confirm", org, log, disabled, orgFingerprint: orgFingerprint(unb64(log.fingerprintHash)) });
        return;
      }
      await this.enterOrg(org, log, disabled);
    });
  }

  /** Shows that `org` no longer accepts this browser's keys, keeping nothing else of an open organization. */
  showRevoked(org) {
    this.model = { screen: "revoked", org };
    this.set({});
  }

  /**
   * Gives this browser new device keys. A session is bound to the keys that
   * claimed it, so the person signs in again. The pinned server key,
   * geneses, indexes and tree heads stay: they describe the server and the
   * organizations, not the device.
   */
  renewDevice() {
    this.set({ screen: "loading" });
    return this.guard(async () => {
      try {
        await signOut(this.api);
      } catch {
        // The server ended the session of a revoked device already.
      }
      this.device = await replaceDevice(this.kv, this.device.label);
      await this.dropSession();
      this.api.signingKey = signerOf(this.device);
      this.model = { screen: "sign-in" };
      this.set({});
    });
  }

  askAgain(org) {
    return this.guard(async () => {
      await this.kv.delete(`enrolled:${org.id}`);
      await this.openOrg(org);
    });
  }

  confirmOrg() {
    const { org, log, disabled } = this.model;
    return this.guard(async () => {
      await this.kv.put(`genesis:${org.id}`, log.genesisHash);
      await this.enterOrg(org, log, disabled);
    });
  }

  /**
   * Shows `org`. With `disabled`, the server's refusal of a disabled
   * organization, it asks for nothing the server would refuse as well,
   * since each refusal goes into the organization's audit chain.
   */
  async enterOrg(org, log, disabled = null) {
    if (!activeDevice(log.state, this.device.id)) {
      if (log.state.devices.has(this.device.id)) {
        this.showRevoked(org);
        return;
      }
      this.set({
        screen: "pending",
        org,
        request: {
          org,
          id: log.state.org,
          device: this.device.id,
          fingerprint: await deviceFingerprint(this.device),
          approvalCode: await deviceApprovalCode(this.device),
          standing: approvalStanding(log.state, this.api.session.user),
        },
      });
      return;
    }
    // The request was granted; what ends the device from here on is a
    // revocation, not a refusal.
    await this.kv.delete(`enrolled:${org.id}`);
    const base = {
      screen: "org",
      org,
      log,
      tab: "members",
      device: this.device.id,
      user: this.api.session.user,
      userName: this.me ? userDisplay({ ...this.me, id: this.me.user }) : "",
      now: this.now(),
      notice: null,
      // What another device needs to join; the genesis it names never changes.
      connection: connection(log, this.origin),
      // Whether the section showing it is open.
      connecting: false,
      actions: null,
      actionsError: null,
      proposals: [],
      reviews: null,
      reviewsError: null,
      // What the form opening a review holds after a refusal.
      openingReview: null,
      rotation: null,
      audit: { state: "idle" },
      integrations: null,
      refusing: null,
      // A settings, policy or recovery change under review.
      review: null,
      // The control texts of that form the person changed.
      typed: null,
      plan: null,
      planError: null,
      // The device whose revocation waits for a confirmation, with the costs shown.
      revoking: null,
      // The open form, with the role or grant it was opened on.
      editing: null,
      // A change waiting for the person to confirm it.
      confirming: null,
      // Whether a change is on its way.
      busy: false,
      // The stores whose grants the person may change.
      grantStores: new Set(),
    };
    const [directory, stores, fingerprints, pendingDevices, plan] = await Promise.all([
      disabled ? { users: [], usersError: disabled } : this.users(org.id),
      disabled ? { labels: new Map(), indexes: new Map(), objects: new Map(), storeErrors: new Map() } : this.stores(org.id, log),
      this.fingerprints(log),
      disabled ? [] : this.pendingDevices(org.id, log),
      this.loadPlan(org.id, log),
    ]);
    this.model = { ...base, ...directory, ...stores, ...plan, fingerprints, pendingDevices, operator: this.operator, serverVersion: this.facts.version, billingPortal: this.billingPortal, importKey: b64(this.serverKey), archiving: false, namesLocked: false, namesOpened: disabled ? null : this.now() };
    this.armLock();
    this.set({});
  }

  /**
   * Drops the store names once they have been shown for longer than the
   * policy's `unlock_max_seconds`, counted from when they were unwrapped,
   * so arming the lock again for a new policy never extends their time.
   * Opening them again unwraps the names keys with the browser key anew.
   */
  armLock() {
    if (this.lockTimer !== null) {
      this.cancel(this.lockTimer);
      this.lockTimer = null;
    }
    const { model } = this;
    const seconds = effective(model.log, this.operator).unlock_max_seconds;
    if (seconds === null || model.namesOpened === null) {
      return;
    }
    const left = model.namesOpened + seconds * 1000 - this.now();
    if (left <= 0) {
      this.lockNames();
      return;
    }
    this.lockTimer = this.schedule(() => {
      this.lockTimer = null;
      if (this.model === model) {
        this.lockNames();
      }
    }, left);
  }

  lockNames() {
    this.set({ labels: new Map(), indexes: new Map(), objects: new Map(), namesLocked: true, namesOpened: null, rotation: null });
  }

  unlockNames() {
    const { org, log } = this.model;
    return this.guard(async () => {
      const stores = await this.stores(org.id, log);
      Object.assign(this.model, stores, { namesLocked: false, namesOpened: this.now() });
      this.armLock();
      this.set({});
    });
  }

  async users(org) {
    try {
      const { users } = await this.api.get(`/v1/orgs/${org}/users`);
      return { users, usersError: null };
    } catch (error) {
      if (unauthorized(error)) {
        throw error;
      }
      return { users: [], usersError: error };
    }
  }

  /**
   * The model changes a read of the organization's plan leads to. Only
   * admins may read it, so nobody else asks. A failed read keeps the plan
   * read before.
   */
  async loadPlan(org, log) {
    if (!isAdmin(log.state, this.api.session.user)) {
      return {};
    }
    try {
      return { plan: await this.api.get(`/v1/orgs/${org}/plan`), planError: null };
    } catch (error) {
      if (unauthorized(error)) {
        throw error;
      }
      return { planError: error };
    }
  }

  /** Reads the plan again, and drops the answer once another screen is open. */
  refreshPlan() {
    const model = this.model;
    return this.guard(async () => {
      const changes = await this.loadPlan(model.org.id, model.log);
      if (this.model === model) {
        this.set(changes);
      }
    });
  }

  /**
   * The pending devices of this browser's person. Announcing them is an
   * aid, so a server that does not list them leaves the console as it is.
   */
  async pendingDevices(org, log) {
    try {
      const { enrollments } = await this.api.get(`/v1/orgs/${org}/enrollments`);
      return ownPending(log.state, this.device.id, enrollments);
    } catch (error) {
      if (unauthorized(error)) {
        throw error;
      }
      return [];
    }
  }

  /** Takes back the request of a device the person does not recognize. */
  refuseEnrollment(device) {
    const org = this.model.org.id;
    return this.attempt(async () => {
      this.set({ refusing: null });
      try {
        await this.api.delete(`/v1/orgs/${org}/enrollments/${device}`);
      } catch (error) {
        // Somebody else settled it first; the reload shows how.
        if (!(error instanceof ApiError && error.status === 404)) {
          throw error;
        }
      }
      const log = await this.refreshLog();
      this.set({ fingerprints: await this.fingerprints(log), pendingDevices: await this.pendingDevices(org, log) });
      if (this.model.actions !== null) {
        await this.loadActions();
      }
      return this.t(log.state.devices.has(device) ? "refuse-too-late" : "refuse-done");
    });
  }

  /** Asks to confirm revoking `device`, remembering the costs it shows. */
  askRevoke(device) {
    const { busy, log } = this.model;
    if (busy) {
      return;
    }
    this.set({ revoking: { device, warnings: revocationWarnings(log.state, device, this.device.id) }, notice: null });
  }

  /**
   * Revokes the device the person confirmed, for good. The log has no rule
   * that keeps a last admin device, so every draft, the one after a conflict
   * included, has to cost what the person saw; otherwise nothing is signed
   * and the confirmation shows the costs as they are now. Revoking this
   * browser ends its session with the entry, so nothing is asked of the
   * server afterwards.
   */
  revokeDevice() {
    const { model } = this;
    const { revoking, busy } = model;
    if (busy || !revoking) {
      return Promise.resolve();
    }
    const { device, warnings } = revoking;
    const costs = (log) => revocationWarnings(log.state, device, this.device.id);
    this.set({ busy: true, notice: null });
    return this.attempt(async () => {
      try {
        const current = await fetchLog(this.api, model.org.id, model.log);
        Object.assign(model, { log: current, fingerprints: await this.fingerprints(current) });
        const { log } = await change(this.api, current, this.device, this.facts, { operation: "revoke_device", device }, this.operator, (on) => {
          if (!same(costs(on), warnings)) {
            model.log = on;
            throw new Refused("meanwhile", null, "somebody changed this meanwhile");
          }
        });
        if (device === this.device.id) {
          await this.dropSession();
          this.showRevoked(model.org);
          return null;
        }
        await this.applied(model, log);
        if (this.model === model) {
          await this.loadActions();
        }
        return this.model === model ? this.t("revoke-done", { label: log.state.devices.get(device).record.label }) : null;
      } catch (error) {
        if (this.model !== model && !unauthorized(error)) {
          return null;
        }
        if (error instanceof Refused) {
          await this.showCurrentLog(model);
          if (this.model !== model) {
            return null;
          }
          const again = error.refusal === "meanwhile" && model.tab === "devices";
          model.revoking = again ? { device, warnings: costs(model.log) } : null;
        }
        throw error;
      } finally {
        model.busy = false;
        if (this.model === model) {
          this.set({});
        }
      }
    });
  }

  async fingerprints(log) {
    const entries = await Promise.all(
      [...log.state.devices.values()].map(async ({ record }) => [record.id, await recordFingerprint(record)]),
    );
    return new Map(entries);
  }

  /**
   * Opens the index of every store this browser holds names keys for. A
   * store that fails verification is reported on its own and contributes
   * no label.
   */
  async stores(org, log) {
    const labels = new Map();
    const indexes = new Map();
    const objects = new Map();
    const storeErrors = new Map();
    for (const store of readableStores(log.state, this.device.id)) {
      const pinKey = `pin:${org}:${store}`;
      try {
        const pin = (await this.kv.get(pinKey)) ?? null;
        const opened = await loadStore(this.api, log, this.device, store, pin);
        if (opened.index) {
          await this.kv.put(pinKey, opened.pin);
          labels.set(store, opened.index.label);
          indexes.set(store, opened.index);
          objects.set(store, objectNames(opened.index));
        }
      } catch (error) {
        if (unauthorized(error)) {
          throw error;
        }
        storeErrors.set(store, error);
      }
    }
    return { labels, indexes, objects, storeErrors };
  }

  selectTab(tab) {
    const grantStores = tab === "stores" || tab === "reviews" ? this.grantStores(this.model.log) : new Set();
    this.set({ tab, notice: null, editing: null, confirming: null, review: null, typed: null, revoking: null, openingReview: null, grantStores });
    this.hideSecret();
    if (tab === "plan") {
      return this.refreshPlan();
    }
    if (tab === "integrations" && this.model.integrations === null) {
      return this.loadIntegrations();
    }
    if (tab === "actions" && this.model.actions === null) {
      return this.loadActions();
    }
    if (tab === "reviews" && this.model.reviews === null) {
      return this.loadReviews();
    }
    return Promise.resolve();
  }

  /** Lists what waits for somebody; the answer to an earlier call never replaces a later one's. */
  loadActions() {
    const model = this.model;
    const org = model.org.id;
    const load = Symbol("actions");
    this.actionsLoad = load;
    return this.guard(async () => {
      const [listed, pendingProposals] = await Promise.allSettled([
        this.api.get(`/v1/orgs/${org}/actions`),
        proposals(this.api, org),
      ]);
      for (const result of [listed, pendingProposals]) {
        if (result.status === "rejected" && unauthorized(result.reason)) {
          throw result.reason;
        }
      }
      if (this.model !== model || this.actionsLoad !== load) {
        return;
      }
      this.set({
        actions:
          listed.status === "fulfilled"
            ? listed.value.actions.map((action) => ({ action, plan: this.model.log.plan(action) }))
            : [],
        actionsError: listed.status === "rejected" ? listed.reason : null,
        proposals: pendingProposals.status === "fulfilled" ? pendingProposals.value : [],
      });
    });
  }

  /**
   * Runs `step` and reports its outcome as the notice, a failure in the
   * words of `explain`; a lost session still signs out.
   */
  async attempt(step, explain = views.errorText) {
    try {
      const text = await step();
      if (text) {
        this.set({ notice: { text, error: false } });
      }
    } catch (error) {
      if (unauthorized(error)) {
        await this.dropSession();
        this.set({ screen: "sign-in" });
        return;
      }
      this.set({ notice: { text: explain(this.t, error), error: true } });
    }
  }

  /**
   * What an admin confirms before `operation`, drafted on `log`, is signed:
   * the changes, whom they concern, the warnings and whether it takes a
   * second admin.
   */
  reviewOf(tab, operation, log, draft) {
    const entry = parseEntry(unb64(draft.payload));
    return {
      tab,
      operation,
      kind: entry.kind,
      changes: entryChanges(entry, log.state),
      subject: entrySubject(entry, log.state),
      warnings: draft.warnings,
      route: draft.route,
    };
  }

  /** What an admin confirms before co-signing `proposal`: the same as its author did, read from the entry. */
  proposalReview({ id, entry, envelope }, log) {
    return {
      tab: "actions",
      proposal: id,
      kind: entry.kind,
      changes: entryChanges(entry, log.state),
      subject: entrySubject(entry, log.state),
      warnings: log.entryWarnings(envelope.payload),
      route: "cosign",
    };
  }

  /** Shows the review of `operation`, which nothing sends before it is confirmed. */
  reviewChange(tab, operation) {
    if (this.model.busy) {
      return Promise.resolve();
    }
    return this.attempt(
      async () => {
        const { log } = this.model;
        const draft = draftChange(this.api, log, this.device, this.facts, operation, this.operator);
        this.set({ review: this.reviewOf(tab, operation, log, draft), notice: null });
        return null;
      },
      refusalOf(operation),
    );
  }

  /**
   * Reviews what `form`, a map from setting to control text, changes. The
   * choices stay in the form while the change is reviewed or refused.
   */
  reviewSettings(form) {
    const operation = settingsChange(this.model.log.state, form);
    if (operation === null) {
      this.set({ typed: null, notice: { text: this.t("refusal-unchanged"), error: false } });
      return Promise.resolve();
    }
    this.model.typed = new Map(Object.keys(operation.settings).map((key) => [key, form.get(key)]));
    return this.reviewChange("settings", operation);
  }

  /** Reviews what `form`, a map from policy key to control text, sets; see `reviewSettings`. */
  reviewPolicies(form) {
    const { state } = this.model.log;
    this.model.typed = typedPolicies(state, form);
    const problem = policyProblem(state, form, this.facts.version);
    if (problem !== null) {
      this.set({ notice: { text: this.t(problem.key, problem.args), error: true } });
      return Promise.resolve();
    }
    const operation = policiesChange(state, form);
    if (operation === null) {
      this.set({ notice: { text: this.t("refusal-unchanged"), error: false } });
      return Promise.resolve();
    }
    return this.reviewChange("policies", operation);
  }

  /** Opens the form `editing` of the workloads tab, empty. */
  editWorkloads(editing) {
    if (!this.model.busy) {
      this.set({ editing, typed: null, notice: null });
    }
  }

  /** Reviews `operation`, which a row of the workloads tab offers without a form. */
  reviewRow(operation) {
    if (this.model.busy) {
      return Promise.resolve();
    }
    Object.assign(this.model, { editing: null, typed: null });
    return this.reviewChange("workloads", operation);
  }

  /** Reviews the trust in `domain`; see `reviewSettings`. */
  reviewTrust(domain) {
    this.model.typed = new Map([["trust_domain", domain]]);
    return this.reviewChange("workloads", { operation: "trust_domain", trust_domain: domain });
  }

  /**
   * Reviews the machine record `form` describes: a map with the text of
   * `spiffe_id` and `devices`, a device per line, and the digests to
   * `remove`. Only a typed device needs the server's enrollments, which the
   * fingerprints and approval codes are compared with.
   */
  async reviewWorkload(form) {
    const { model } = this;
    if (model.busy || model.editing?.kind !== "workload") {
      return;
    }
    const { user } = model.editing;
    const { log } = model;
    const lines = form.get("devices").split("\n").map((line) => line.trim()).filter(Boolean);
    let operation = { operation: "bind_workload", user };
    this.set({ typed: form, notice: null, busy: true });
    await this.attempt(
      async () => {
        let add = [];
        try {
          if (lines.length > 0) {
            const { enrollments } = await this.api.get(`/v1/orgs/${model.org.id}/enrollments`);
            add = lines.map((line) => log.resolveDevice(user, enrollments, line));
          }
        } finally {
          model.busy = false;
        }
        if (this.model !== model) {
          return;
        }
        if (model.typed !== form) {
          this.set({});
          return;
        }
        const recorded = workloadChange(log.state, { user, spiffeId: form.get("spiffe_id"), add, remove: form.get("remove") });
        if (recorded.problem) {
          throw localized(this.t, recorded.problem);
        }
        ({ operation } = recorded);
        this.set({});
        await this.reviewChange("workloads", operation);
      },
      (t, error) => views.changeErrorText(t, error, operation),
    );
  }

  /** Shows what co-signing the proposal `id` puts in force, on the log as it is now. */
  reviewProposal(id) {
    const proposal = this.model.proposals.find((candidate) => candidate.id === id);
    if (this.model.busy || !proposal) {
      return Promise.resolve();
    }
    return this.attempt(async () => {
      const log = await this.refreshLog();
      this.requireNext(proposal, log);
      this.set({ review: this.proposalReview(proposal, log), notice: null });
      return null;
    });
  }

  /** Refuses a `proposal` whose place in `log` another entry took. */
  requireNext(proposal, log) {
    if (proposal.entry.seq !== log.state.nextSeq) {
      throw localized(this.t, "proposal-stale");
    }
  }

  /**
   * Reviews `text` as the new recovery recipient; see `reviewSettings`. A
   * secret key goes neither into the model nor into a message, and showing
   * the form again empties the field.
   */
  reviewRecovery(text) {
    const { recipient, problem } = recoveryInput(text);
    this.model.typed = problem === "recovery-secret" ? null : new Map([["recipient", text]]);
    if (problem) {
      this.set({ notice: { text: this.t(problem), error: true } });
      return Promise.resolve();
    }
    return this.reviewChange("recovery", { operation: "set_recovery", recipient });
  }

  /**
   * Saves the organization's archive as a file once its start names the
   * pinned server key. An answer that arrives after a sign-out or in another
   * organization is dropped.
   */
  downloadArchive() {
    const { model } = this;
    const { session } = this.api;
    if (model.archiving) {
      return Promise.resolve();
    }
    const left = () => this.model !== model || this.api.session !== session;
    this.set({ archiving: true, notice: null });
    return this.attempt(async () => {
      try {
        const chunks = await this.api.download(`/v1/orgs/${model.org.id}/export`, {
          limit: ARCHIVE_LIMIT,
          check: (start, complete) => checkArchive(start, this.serverKey, complete),
        });
        if (left()) {
          return null;
        }
        const name = `pasejo-${model.org.id}.json`;
        this.save(name, chunks);
        return this.t("archive-saved", { name });
      } catch (error) {
        if (left()) {
          return null;
        }
        throw error;
      } finally {
        model.archiving = false;
      }
    }, views.archiveErrorText);
  }

  /** Copies the key `pasejo-server import --source-key` takes for this server's archives. */
  copyImportKey() {
    return this.copyText(this.model.importKey, "archive-key-copied");
  }

  /** Accepts the classic recovery recipient under review, which only then can be confirmed. */
  acceptClassic() {
    if (this.model.review) {
      this.set({ review: { ...this.model.review, classicAccepted: true } });
    }
  }

  /**
   * Signs and sends the reviewed change. The review leaves the model before
   * the first request, so a second click sends nothing. Every draft, the
   * one after a conflict included, has to read as the person reviewed it;
   * one that does not is shown instead of signed.
   */
  confirmReview() {
    const { model } = this;
    const { review, busy } = model;
    if (busy || !review || (bringsClassic(review.changes) && !review.classicAccepted)) {
      return Promise.resolve();
    }
    this.set({ review: null, notice: null, busy: true });
    return this.attempt(
      async () => {
        try {
          const current = await fetchLog(this.api, model.org.id, model.log);
          model.log = current;
          const { log, proposal } = await (review.proposal ? this.cosignReviewed(model, review) : this.changeReviewed(model, review));
          await this.applied(model, log);
          if (this.model !== model) {
            return null;
          }
          this.armLock();
          if (model.tab === "actions") {
            await this.loadActions();
          }
          if (proposal !== null) {
            return this.t("action-proposed");
          }
          const followUp = review.kind === "recovery.set" ? [this.t(recoveryEffect(review.changes[0]))] : [];
          return [this.t("action-done"), ...followUp].join(" ");
        } catch (error) {
          if (this.model !== model && !unauthorized(error)) {
            return null;
          }
          const moved = error instanceof Moved ? error : await this.relisted(model, review, error);
          if (!moved) {
            throw error;
          }
          const open = model.tab === review.tab;
          const text = open ? this.t("change-moved") : this.t("change-moved-away", { tab: this.t(`tab-${review.tab}`) });
          this.set({ log: moved.log, review: open ? moved.review : null, notice: { text, error: true }, busy: false });
          return null;
        } finally {
          model.busy = false;
        }
      },
      review.operation && refusalOf(review.operation),
    );
  }

  /** Makes the reviewed change on the current log of `model`, unless a draft reads otherwise. */
  changeReviewed(model, review) {
    return change(this.api, model.log, this.device, this.facts, review.operation, this.operator, (on, draft) => {
      const fresh = this.reviewOf(review.tab, review.operation, on, draft);
      if (fresh.changes.every(({ from, to }) => same(from, to))) {
        throw new Refused("unchanged", null, "the change changes nothing");
      }
      if (!sameReview(review, fresh)) {
        throw new Moved(on, fresh);
      }
    });
  }

  /** Co-signs the reviewed proposal on the current log of `model`, unless it reads otherwise there. */
  async cosignReviewed(model, review) {
    const proposal = model.proposals.find(({ id }) => id === review.proposal);
    if (!proposal) {
      throw localized(this.t, "proposal-stale");
    }
    this.requireNext(proposal, model.log);
    const fresh = this.proposalReview(proposal, model.log);
    if (!sameReview(review, fresh)) {
      throw new Moved(model.log, fresh);
    }
    return { log: await cosignProposal(this.api, model.log, this.device, proposal), proposal: null };
  }

  /**
   * The review again when the log refused a first record because the user
   * got another active device since, with that device listed too. Null for
   * every other error.
   */
  async relisted(model, review, error) {
    if (!(error instanceof Refused) || error.refusal !== "log" || error.data.code !== "UnlistedDevice" || !review.operation) {
      return null;
    }
    const log = await fetchLog(this.api, model.org.id, model.log);
    const operation = listingActive(log.state, review.operation);
    if (same(operation, review.operation)) {
      return null;
    }
    const draft = draftChange(this.api, log, this.device, this.facts, operation, this.operator);
    return new Moved(log, this.reviewOf(review.tab, operation, log, draft));
  }

  /**
   * Continues `model` on `log` after a change of this person's own. Every
   * form is done, and the pending actions are read again, since a list still
   * on its way may be older than the change.
   */
  async applied(model, log) {
    const fingerprints = await this.fingerprints(log);
    Object.assign(model, {
      log,
      fingerprints,
      now: this.now(),
      grantStores: this.grantStores(log),
      editing: null,
      confirming: null,
      review: null,
      revoking: null,
      typed: null,
      actions: null,
      actionsError: null,
      proposals: [],
    });
    this.actionsLoad = null;
  }

  async refreshLog() {
    const log = await fetchLog(this.api, this.model.org.id, this.model.log);
    this.set({ log });
    return log;
  }

  /**
   * Runs the pending action `index`, for a device to approve with the
   * fingerprint or code the person `typed`. Every draft, the one after a
   * conflict included, is planned again on its own log: an approval that
   * needed no comparison when it was planned may need one by then.
   */
  runAction(index, typed) {
    const item = this.model.actions?.[index];
    if (!item) {
      return Promise.resolve();
    }
    const { model } = this;
    return this.attempt(async () => {
      try {
        return await this.runPlanned(item, typed);
      } catch (error) {
        if (!(error instanceof Replanned)) {
          throw error;
        }
        if (this.model !== model) {
          return null;
        }
        this.set({ log: error.log, fingerprints: await this.fingerprints(error.log) });
        await this.loadActions();
        throw localized(this.t, "action-moved");
      }
    });
  }

  /** Carries `item` out and returns the notice; throws `Replanned` when its plan changed. */
  async runPlanned(item, typed) {
    let log = await this.refreshLog();
    const planned = log.plan(item.action);
    const compared = planned.type === "approve";
    if (planned.type !== item.plan.type && (compared || planned.type === "skip")) {
      // The list offered a click where a comparison is due, or something
      // that is not to be done any more.
      throw new Replanned(log);
    }
    let proposed = false;
    const operations = planned.type === "approve" ? [{ operation: "approve_device", device: recordJson(planned.device) }] : planned.operations;
    if (planned.type === "approve") {
      // Every check runs before the fingerprint counts, so a device that
      // may not be approved is refused for that reason.
      draftChange(this.api, log, this.device, this.facts, operations[0], this.operator);
      if (!(await confirmedBy(typed ?? "", planned.device))) {
        throw localized(this.t, "approve-mismatch");
      }
    }
    if (operations) {
      for (const operation of operations) {
        const result = await change(this.api, log, this.device, this.facts, operation, this.operator, (on) => {
          if (!on.plans(item.action, operation, compared) || same(heldBefore(on.state, operation), heldAfter(operation))) {
            throw new Replanned(on);
          }
        });
        log = result.log;
        proposed ||= result.proposal !== null;
      }
    } else if (planned.type === "cosign") {
      await cosignCheckpoint(this.api, log, this.device, this.serverKey, planned.seq);
    } else {
      return null;
    }
    this.set({ log, fingerprints: await this.fingerprints(log), pendingDevices: await this.pendingDevices(this.model.org.id, log) });
    await this.loadActions();
    if (proposed) {
      return this.t("action-proposed");
    }
    // The console holds names keys only, so a device it approves gets its
    // store keys from a device that holds them.
    const waiting = planned.type === "approve" && this.model.actions?.some(({ action }) => action.action === "wrap-keys" && action.devices.includes(planned.device.id));
    return this.t(waiting ? "action-approved-keys-waiting" : "action-done");
  }

  /** The stores of `log` whose grants the person may change. */
  grantStores(log) {
    const actor = { device: this.device.id, now: this.api.now(), client: this.facts };
    const stores = [...log.state.stores].filter(([, store]) => !store.deleted).map(([id]) => id);
    return new Set(stores.filter((store) => mayGrant(log, store, actor, this.operator)));
  }

  /**
   * Opens the form for the direct grant of `principal` on `store`, or for a
   * new one without `principal`, remembering the grant it shows.
   */
  editGrant(store, principal = null) {
    if (this.model.busy) {
      return;
    }
    const seen = principal && heldBefore(this.model.log.state, { operation: "grant_store", store, principal });
    const entered = { who: "", role: seen?.role ?? "reader", day: lastDay(seen?.expires ?? null) };
    this.set({ editing: { kind: "grant", store, principal, seen, entered }, confirming: null, notice: null });
  }

  saveGrant(entered) {
    const { editing, busy } = this.model;
    if (busy || editing?.kind !== "grant") {
      return Promise.resolve();
    }
    this.set({ editing: { ...editing, entered } });
    const { store, seen } = editing;
    return this.attempt(() => {
      const expires = expiryOf(entered.day, seen?.expires ?? null);
      if (expires === undefined) {
        throw new Refused("invalid_day", null, "the last day is no date");
      }
      const principal = editing.principal ?? parsePrincipalKey(entered.who);
      const own = seen !== null && principal.user === this.model.user;
      return this.propose({ operation: "grant_store", store, principal, role: entered.role, expires }, seen, own);
    });
  }

  /** Asks to confirm taking the direct grant of `principal` on `store` away. */
  removeGrant(store, principal) {
    if (this.model.busy) {
      return Promise.resolve();
    }
    this.set({ editing: null });
    const operation = { operation: "grant_store", store, principal, role: "none", expires: null };
    return this.attempt(() => this.propose(operation, heldBefore(this.model.log.state, operation), true));
  }

  /** Opens the form for the role of `user`, remembering the role it shows. */
  editRole(user) {
    if (this.model.busy) {
      return;
    }
    const seen = heldBefore(this.model.log.state, { operation: "set_role", user });
    this.set({ editing: { kind: "role", user, seen, entered: { role: seen } }, confirming: null, notice: null });
  }

  saveRole(role) {
    const { editing, busy } = this.model;
    if (busy || editing?.kind !== "role") {
      return Promise.resolve();
    }
    this.set({ editing: { ...editing, entered: { role } } });
    const { user, seen } = editing;
    return this.attempt(() => this.propose({ operation: "set_role", user, role }, seen, user === this.model.user));
  }

  /** Asks to confirm the removal of `user`, whose role is the one shown. */
  removeMember(user) {
    if (this.model.busy) {
      return Promise.resolve();
    }
    this.set({ editing: null });
    const operation = { operation: "set_role", user, role: "none" };
    return this.attempt(() => this.propose(operation, heldBefore(this.model.log.state, operation), true));
  }

  /** Opens the form for a new team. */
  editTeam() {
    if (!this.model.busy) {
      this.set({ editing: { kind: "team", entered: { name: "" } }, confirming: null, notice: null });
    }
  }

  saveTeam(text) {
    const { editing, busy } = this.model;
    if (busy || editing?.kind !== "team") {
      return Promise.resolve();
    }
    this.set({ editing: { ...editing, entered: { name: text } } });
    const operation = { operation: "create_team", team: randomId(), name: text.trim() };
    return this.attempt(() => {
      if (!validName(operation.name)) {
        throw new Refused("log", { code: "InvalidName" }, "the name is blank, too long or holds a control character");
      }
      return this.propose(operation, null, false);
    }, refusalOf(operation));
  }

  /** Opens the form adding a member to `team`. */
  editTeamMember(team) {
    if (!this.model.busy) {
      this.set({ editing: { kind: "team-member", team, entered: { user: "" } }, confirming: null, notice: null });
    }
  }

  saveTeamMember(user) {
    const { editing, busy } = this.model;
    if (busy || editing?.kind !== "team-member") {
      return Promise.resolve();
    }
    this.set({ editing: { ...editing, entered: { user } } });
    const operation = { operation: "set_team_member", team: editing.team, user, member: true };
    // The form offers only people outside the team.
    return this.attempt(() => this.propose(operation, false, false), refusalOf(operation));
  }

  /** Asks to confirm taking `user` out of `team`. */
  removeTeamMember(team, user) {
    return this.askTeamChange({ operation: "set_team_member", team, user, member: false });
  }

  /** Asks to confirm the deletion of `team` with the members and grants it has now. */
  deleteTeam(team) {
    return this.askTeamChange({ operation: "delete_team", team });
  }

  askTeamChange(operation) {
    if (this.model.busy) {
      return Promise.resolve();
    }
    this.set({ editing: null });
    return this.attempt(() => this.propose(operation, heldBefore(this.model.log.state, operation), true), refusalOf(operation));
  }

  /**
   * Learns what `operation` brings about, then makes the change, or asks
   * first when `confirm` is set or a consequence calls for it. `seen` is
   * what `heldBefore` answered when the person decided. Returns the notice,
   * if any.
   */
  propose(operation, seen, confirm) {
    if (same(heldAfter(operation), seen)) {
      throw new Refused("unchanged", null, "the change changes nothing");
    }
    const draft = draftChange(this.api, this.model.log, this.device, this.facts, operation, this.operator);
    const warnings = warningsOf(draft);
    const proposed = { operation, seen, warnings };
    if (confirm || warnings.length > 0) {
      this.set({ confirming: proposed, notice: null });
      return null;
    }
    return this.make(proposed);
  }

  confirmChange() {
    const { confirming, busy } = this.model;
    if (busy || !confirming) {
      return Promise.resolve();
    }
    return this.attempt(() => this.make(confirming), refusalOf(confirming.operation));
  }

  /**
   * Makes a change the person decided about, unless somebody else changed
   * the same role, grant or team, or what the change brings about, since
   * they saw it. Returns the notice, or null once another screen is open.
   */
  async make({ operation, seen, warnings }) {
    const model = this.model;
    let consequences = [];
    this.set({ busy: true, notice: null });
    try {
      const result = await change(this.api, model.log, this.device, this.facts, operation, this.operator, (log, draft) => {
        if (!same(heldBefore(log.state, operation), seen) || !same(warningsOf(draft), warnings)) {
          throw new Refused("meanwhile", null, "somebody changed this meanwhile");
        }
        consequences = draft.consequences;
      });
      return await this.made(model, operation, result, consequences);
    } catch (error) {
      if (this.model !== model && !unauthorized(error)) {
        return null;
      }
      if (error instanceof Refused) {
        await this.showCurrentLog(model);
      }
      throw error;
    } finally {
      model.busy = false;
      if (this.model === model) {
        this.set({});
      }
    }
  }

  /**
   * Closes the form of a refused change over the log as it is now. The
   * refusal is what the person has to read, so a log that cannot be fetched
   * leaves the one shown.
   */
  async showCurrentLog(model) {
    this.set({ editing: null, confirming: null });
    try {
      const log = await fetchLog(this.api, model.org.id, model.log);
      const fingerprints = await this.fingerprints(log);
      Object.assign(model, { log, fingerprints, now: this.now(), grantStores: this.grantStores(log) });
    } catch (error) {
      if (unauthorized(error)) {
        throw error;
      }
    }
  }

  /** Shows the organization after `operation` was recorded or proposed. */
  async made(model, operation, { log, proposal }, consequences) {
    const own = proposal === null && operation.operation === "set_role" && operation.user === model.user;
    if (own && operation.role === "none") {
      // The server ended this session with the membership.
      await this.dropSession();
      this.model = { screen: "sign-in", reason: this.t("member-own-removed", { org: model.log.state.name }) };
      this.set({});
      return null;
    }
    const notice = proposal === null ? this.changeNotice(operation, consequences, model.labels) : this.t("action-proposed");
    await this.applied(model, log);
    if (this.model !== model) {
      return null;
    }
    if (own) {
      // What was loaded with the former role must not stay on screen.
      await this.enterOrg(model.org, log);
      return notice;
    }
    // Every other tab loads the actions when they are opened. A server that
    // does not list them shows its refusal there, and the change stands.
    if (model.tab === "actions") {
      await this.loadActions();
    }
    return this.model === model ? notice : null;
  }

  /** Says that a change was made, and who has to act for its keys. */
  changeNotice(operation, consequences, labels) {
    const stores = (kind) =>
      consequences
        .filter(({ consequence }) => consequence === kind)
        .map(({ store }) => storeName(store, labels))
        .join(", ");
    const wanted = stores("keys_wanted");
    const retired = stores("keys_retired");
    return [
      this.t("action-done"),
      operation.expires && this.t("grant-last-day", { date: this.t.utcDay(operation.expires - 1) }),
      wanted && this.t("keys-wanted", { stores: wanted }),
      retired && this.t("keys-retired", { stores: retired }),
    ]
      .filter(Boolean)
      .join(" ");
  }

  cosign(id) {
    const proposal = this.model.proposals.find((candidate) => candidate.id === id);
    if (!proposal) {
      return Promise.resolve();
    }
    return this.attempt(async () => {
      const current = await this.refreshLog();
      const log = await cosignProposal(this.api, current, this.device, proposal);
      this.set({ log });
      this.armLock();
      await this.loadActions();
      return this.t("action-done");
    });
  }

  loadReviews() {
    const org = this.model.org.id;
    return this.guard(async () => {
      try {
        const { reviews } = await this.api.get(`/v1/orgs/${org}/reviews`);
        this.set({ reviews, reviewsError: null });
      } catch (error) {
        if (unauthorized(error)) {
          throw error;
        }
        this.set({ reviews: [], reviewsError: error });
      }
    });
  }

  /**
   * Opens an access review of `store` that `reviewers` decide by the end of
   * the UTC day `day`. The form keeps what was entered until the server
   * opened the review.
   */
  openReview({ store, reviewers, day }) {
    const model = this.model;
    if (model.busy) {
      return Promise.resolve();
    }
    const due = dueDay(day);
    const problem =
      reviewers.length === 0 ? "review-reviewers-required" : due === null ? "review-due-invalid" : due <= this.now() ? "review-due-past" : null;
    this.set({ openingReview: { store, reviewers, day }, notice: problem && { text: this.t(problem), error: true }, busy: problem === null });
    if (problem) {
      return Promise.resolve();
    }
    return this.attempt(async () => {
      try {
        await this.api.post(`/v1/orgs/${model.org.id}/reviews`, { store, reviewers, due });
      } finally {
        model.busy = false;
      }
      model.openingReview = null;
      if (this.model !== model) {
        return null;
      }
      await this.loadReviews();
      return this.t("review-opened", { store: storeName(store, model.labels), date: this.t.utcDay(due - 1) });
    }, views.reviewErrorText);
  }

  decide(review, principal, decision) {
    const org = this.model.org.id;
    return this.attempt(async () => {
      await this.api.post(`/v1/orgs/${org}/reviews/${review}/decisions`, { principal, decision });
      await this.loadReviews();
      return this.t("action-done");
    });
  }

  showRotation(store, user) {
    const org = this.model.org.id;
    return this.guard(async () => {
      try {
        const result = await this.api.get(`/v1/orgs/${org}/stores/${store}/rotation?user=${encodeURIComponent(user)}`);
        this.set({ rotation: { store, user, result, error: null } });
      } catch (error) {
        if (unauthorized(error)) {
          throw error;
        }
        this.set({ rotation: { store, user, result: null, error } });
      }
    });
  }

  loadAudit() {
    this.set({ audit: { state: "loading" } });
    return this.guard(async () => {
      try {
        const log = await this.refreshLog();
        const result = await verifyAudit(this.api, log, this.serverKey, this.kv);
        this.set({ audit: { state: "done", result } });
      } catch (error) {
        if (unauthorized(error)) {
          throw error;
        }
        this.set({ audit: { state: "error", error } });
      }
    });
  }

  /** Shows the account's own audit log, which belongs to no organization. */
  openAccount() {
    this.model = { screen: "account", me: this.me, accountAudit: { state: "idle" } };
    this.set({});
  }

  loadAccountAudit() {
    this.set({ accountAudit: { state: "loading" } });
    return this.guard(async () => {
      try {
        const result = await verifyAccountAudit(this.api, this.me.user, this.serverKey, this.kv);
        this.set({ accountAudit: { state: "done", result } });
      } catch (error) {
        if (unauthorized(error)) {
          throw error;
        }
        this.set({ accountAudit: unoffered(error) ? { state: "unoffered" } : { state: "error", error } });
      }
    });
  }

  /**
   * Reads the organization's SCIM tokens, its audit webhook and, for an
   * admin, its invitations, none with a secret: the server answers a secret
   * only when it generates one.
   */
  loadIntegrations() {
    const org = this.model.org.id;
    const admin = isAdmin(this.model.log.state, this.model.user);
    return this.guard(async () => {
      const [tokens, webhook, invitations] = await Promise.allSettled([
        this.api.get(`/v1/orgs/${org}/scim-tokens`),
        this.api.get(`/v1/orgs/${org}/webhook`),
        admin ? this.api.get(`/v1/orgs/${org}/invitations`) : { invitations: [] },
      ]);
      for (const result of [tokens, webhook, invitations]) {
        if (result.status === "rejected" && unauthorized(result.reason)) {
          throw result.reason;
        }
      }
      const noWebhook = webhook.status === "rejected" && webhook.reason.status === 404;
      this.set({
        integrations: {
          tokens: tokens.status === "fulfilled" ? tokens.value.tokens : [],
          tokensError: tokens.status === "rejected" ? tokens.reason : null,
          webhook: webhook.status === "fulfilled" ? webhook.value : null,
          webhookError: webhook.status === "rejected" && !noWebhook ? webhook.reason : null,
          invitations: invitations.status === "fulfilled" ? invitations.value.invitations : [],
          invitationsError: invitations.status === "rejected" ? invitations.reason : null,
          loaded: this.now(),
          secret: this.model.integrations?.secret ?? null,
        },
      });
    });
  }

  /**
   * Shows a secret the server answered once, until the tab changes or the
   * person hides it. An invitation adds the `message` to pass on and when
   * it `expires`.
   */
  revealSecret(kind, value, { message = null, expires = null } = {}) {
    this.model.integrations = { ...this.model.integrations, secret: { kind, value, message, expires } };
  }

  hideSecret() {
    if (this.model.integrations?.secret) {
      this.set({ integrations: { ...this.model.integrations, secret: null } });
    }
  }

  /** Copies the `part` of the secret on screen: its `value`, or an invitation's `message`. */
  async copySecret(part) {
    const secret = this.model.integrations?.secret;
    if (!secret) {
      return;
    }
    try {
      await this.copy(secret[part]);
      this.set({ notice: { text: this.t("secret-copied"), error: false } });
    } catch {
      this.set({ notice: { text: this.t("copy-failed"), error: true } });
    }
  }

  /**
   * Runs an invitation request. The hosted service has no invitations and
   * answers 503, unlike a server that was never reached, whose status is 0.
   */
  async invitationRequest(step) {
    try {
      return await step();
    } catch (error) {
      throw error instanceof ApiError && error.status === 503 ? localized(this.t, "invitation-unavailable") : error;
    }
  }

  createInvitation() {
    const { org, log } = this.model;
    return this.attempt(async () => {
      let created;
      try {
        created = await this.invitationRequest(() => this.api.post(`/v1/orgs/${org.id}/invitations`));
      } catch (error) {
        throw error instanceof ApiError && error.code === "forbidden" ? localized(this.t, "invitation-forbidden") : error;
      }
      const message = invitationMessage(this.t, {
        origin: this.origin,
        org: org.id,
        name: log.state.name,
        fingerprint: orgFingerprint(unb64(log.fingerprintHash)),
        token: created.token,
        passkeys: this.passkeys,
      });
      this.revealSecret("invitation", created.token, { message, expires: created.expires });
      await this.loadIntegrations();
      return this.t("invitation-created");
    });
  }

  revokeInvitation(id) {
    const org = this.model.org.id;
    return this.attempt(async () => {
      try {
        await this.invitationRequest(() => this.api.delete(`/v1/orgs/${org}/invitations/${id}`));
      } catch (error) {
        if (!(error instanceof ApiError && error.status === 404)) {
          throw error;
        }
        await this.loadIntegrations();
        throw localized(this.t, "invitation-gone");
      }
      await this.loadIntegrations();
      return this.t("invitation-revoked");
    });
  }

  createScimToken() {
    const org = this.model.org.id;
    return this.attempt(async () => {
      const { token } = await this.api.post(`/v1/orgs/${org}/scim-tokens`);
      this.revealSecret("scim", token);
      await this.loadIntegrations();
      return this.t("scim-token-created");
    });
  }

  revokeScimToken(id) {
    const org = this.model.org.id;
    return this.attempt(async () => {
      await this.api.delete(`/v1/orgs/${org}/scim-tokens/${id}`);
      await this.loadIntegrations();
      return this.t("scim-token-revoked");
    });
  }

  setWebhook(url) {
    const org = this.model.org.id;
    const target = url.trim();
    if (target === "") {
      return Promise.resolve();
    }
    return this.attempt(async () => {
      const { secret } = await this.api.put(`/v1/orgs/${org}/webhook`, { url: target });
      if (secret) {
        this.revealSecret("webhook", secret);
      }
      await this.loadIntegrations();
      return this.t(secret ? "webhook-created" : "webhook-updated");
    });
  }

  rotateWebhook() {
    const org = this.model.org.id;
    return this.attempt(async () => {
      const { secret } = await this.api.post(`/v1/orgs/${org}/webhook/rotate`);
      this.revealSecret("webhook", secret);
      await this.loadIntegrations();
      return this.t("webhook-rotated");
    });
  }

  removeWebhook() {
    const org = this.model.org.id;
    return this.attempt(async () => {
      await this.api.delete(`/v1/orgs/${org}/webhook`);
      this.model.integrations = { ...this.model.integrations, secret: null };
      await this.loadIntegrations();
      return this.t("webhook-removed");
    });
  }
}
