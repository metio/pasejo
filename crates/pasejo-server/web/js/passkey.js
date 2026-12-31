// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

// The passkey page: sign-up, sign-in and account recovery with passkeys,
// which continue the browser sign-in the page was opened for (a device
// grant, an app or the console). The server seals each ceremony into a
// token and verifies the answer; this module only moves options and
// answers between the server and the browser's authenticator, and shows
// what the server says comes next.

import { h } from "./view.js";

/** A refusal by the server, or by the browser's authenticator. */
export class PasskeyError extends Error {
  constructor(code, message) {
    super(message);
    this.code = code;
  }
}

/** The message key for an error, by the server's code or the browser's error name. */
export function errorKey(error) {
  switch (error?.code ?? error?.name) {
    case "NotAllowedError":
    case "AbortError":
      return "pk-cancelled";
    case "InvalidStateError":
    case "conflict":
      return "pk-registered";
    case "unsupported":
      return "pk-unsupported";
    case "unauthorized":
      return "pk-refused";
    case "forbidden":
      return "pk-forbidden";
    case "classic_passkey":
      return "pk-classic-refused";
    case "no-post-quantum":
      return "pk-no-post-quantum";
    case "rate_limited":
      return "pk-rate-limited";
    case "bad_request":
      return "pk-bad-request";
    case "not_found":
      return "pk-invitation-closed";
    case "plan_limit":
    case "plan_lapsed":
    case "plan_disabled":
      return error.code.replace("_", "-");
    default:
      return "pk-failed";
  }
}

const POST_QUANTUM = new Set([-49, -50]);

/** Whether creation options offer post-quantum algorithms only. */
export function postQuantumOnly(options) {
  const offered = options?.pubKeyCredParams ?? [];
  return offered.length > 0 && offered.every(({ alg }) => POST_QUANTUM.has(alg));
}

/**
 * Posts JSON to `path` with `fetch` and answers the parsed reply; a
 * refusal throws a `PasskeyError` with the server's code.
 */
export async function post(fetch, path, body) {
  const response = await fetch(path, {
    method: "POST",
    credentials: "same-origin",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(body ?? {}),
  });
  let reply = null;
  try {
    reply = await response.json();
  } catch {
    reply = null;
  }
  if (!response.ok) {
    throw new PasskeyError(reply?.code ?? "failed", reply?.message ?? String(response.status));
  }
  return reply;
}

/** Reads the page's settings from the attributes of its `main` element. */
export function settings(dataset) {
  return {
    mode: dataset.mode ?? "sign-in",
    flow: dataset.flow ?? null,
    signUp: dataset.signUp === "true",
    oidc: dataset.oidc ?? null,
    invitation: dataset.invitation ?? null,
    postQuantum: dataset.postQuantum === "true",
  };
}

/**
 * The page's controller. `credentials` creates and gets credentials from
 * JSON options and answers their JSON; `navigate` leaves the page; `show`
 * renders a view tree.
 */
export class PasskeyPage {
  constructor({ t, fetch, credentials, navigate, show, settings }) {
    this.t = t;
    this.fetch = fetch;
    this.credentials = credentials;
    this.navigate = navigate;
    this.show = show;
    this.settings = settings;
    this.screen = settings.mode === "sign-up" ? "sign-up" : "start";
    this.error = null;
    this.busy = false;
    this.codes = null;
    this.next = null;
    this.added = false;
  }

  start() {
    this.render();
  }

  render() {
    this.show(this.view());
  }

  /** Runs `work`, showing its failure as a localized error. */
  async run(work) {
    if (this.busy) {
      return;
    }
    this.busy = true;
    this.error = null;
    this.render();
    try {
      await work();
    } catch (error) {
      this.error = errorKey(error);
    } finally {
      this.busy = false;
      this.render();
    }
  }

  /**
   * Creates a passkey from the server's `options`. A browser may report an
   * authenticator without any of the offered algorithms as a
   * `NotSupportedError`; others hide it behind a `NotAllowedError`.
   */
  async create(options) {
    try {
      return await this.credentials.create(options);
    } catch (error) {
      if (error?.name === "NotSupportedError" && postQuantumOnly(options)) {
        throw new PasskeyError("no-post-quantum", error.message);
      }
      throw error;
    }
  }

  /** The notice that registering here takes a post-quantum authenticator. */
  postQuantumNotice() {
    return this.settings.postQuantum ? h("p", { role: "note" }, this.t("pk-needs-post-quantum")) : null;
  }

  /** Continues with what a finished ceremony answered. */
  finish(finished) {
    if (finished.recovery_codes) {
      this.codes = finished.recovery_codes;
      this.next = finished.next;
      this.screen = "codes";
      return;
    }
    this.proceed(finished.next);
  }

  proceed(next) {
    this.codes = null;
    this.next = next;
    if (next?.redirect) {
      this.screen = "leaving";
      this.navigate(next.redirect.location);
    } else if (next?.approve) {
      this.screen = "approve";
    } else if (next?.account) {
      this.screen = "account";
    } else if (next?.["new-passkey"]) {
      this.screen = "new-passkey";
    }
  }

  signIn() {
    return this.run(async () => {
      if (!this.credentials) {
        throw new PasskeyError("unsupported", "");
      }
      const { options, token } = await post(this.fetch, "/auth/passkey/sign-in/options", { flow: this.settings.flow });
      const credential = await this.credentials.get(options);
      this.finish(await post(this.fetch, "/auth/passkey/sign-in", { token, credential }));
    });
  }

  signUp(name) {
    return this.run(async () => {
      if (!this.credentials) {
        throw new PasskeyError("unsupported", "");
      }
      const request = { flow: this.settings.flow, name };
      if (this.settings.invitation) {
        request.invitation = this.settings.invitation;
      }
      const { options, token } = await post(this.fetch, "/auth/passkey/sign-up/options", request);
      const credential = await this.create(options);
      this.finish(await post(this.fetch, "/auth/passkey/sign-up", { token, credential, label: this.t("pk-default-label") }));
    });
  }

  recover(code) {
    return this.run(async () => {
      this.finish(await post(this.fetch, "/auth/passkey/recover", { flow: this.settings.flow, code }));
    });
  }

  /** Registers a new passkey with the options of a recovery, which continues the sign-in. */
  registerAfterRecovery(label) {
    return this.run(async () => {
      if (!this.credentials) {
        throw new PasskeyError("unsupported", "");
      }
      const { options, token } = this.next["new-passkey"];
      const credential = await this.create(options);
      this.finish(await post(this.fetch, "/auth/passkey/add", { token, credential, label }));
    });
  }

  /** Adds another passkey, then returns to what was shown before. */
  addPasskey(label) {
    const resume = this.next;
    const screen = this.screen;
    return this.run(async () => {
      if (!this.credentials) {
        throw new PasskeyError("unsupported", "");
      }
      const { options, token } = await post(this.fetch, "/auth/passkey/add/options", {});
      const credential = await this.create(options);
      const finished = await post(this.fetch, "/auth/passkey/add", { token, credential, label });
      this.added = true;
      if (screen === "account") {
        this.proceed(finished.next);
      } else {
        this.next = resume;
        this.screen = screen;
      }
    });
  }

  /** Removes another passkey of the account. The server keeps the one
   * that signed in and the last one. */
  removePasskey(credential) {
    return this.run(async () => {
      this.added = false;
      this.proceed((await post(this.fetch, "/auth/passkey/remove", { credential })).next);
    });
  }

  /**
   * Makes the account refuse classic passkeys or accept them again. After a
   * recovery the answer carries new options, which replace the ones offered
   * before.
   */
  refuseClassic(refuse) {
    return this.run(async () => {
      this.added = false;
      this.proceed((await post(this.fetch, "/auth/passkey/classic", { refuse })).next);
    });
  }

  replaceCodes() {
    return this.run(async () => {
      this.finish(await post(this.fetch, "/auth/passkey/recovery-codes", {}));
    });
  }

  decide(decision) {
    return this.run(async () => {
      const response = await this.fetch("/auth/verify/approve", {
        method: "POST",
        credentials: "same-origin",
        headers: { "content-type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({ approval: this.next.approve.approval, decision }).toString(),
      });
      if (!response.ok) {
        throw new PasskeyError("bad_request", String(response.status));
      }
      this.screen = decision === "approve" ? "approved" : "denied";
    });
  }

  go(screen) {
    this.error = null;
    this.screen = screen;
    this.render();
  }

  view() {
    const t = this.t;
    const body = this.body();
    return h(
      "div",
      {},
      h("h1", {}, this.title()),
      this.error ? h("p", { role: "alert", class: "error" }, t(this.error)) : null,
      body,
    );
  }

  title() {
    const t = this.t;
    switch (this.screen) {
      case "sign-up":
        return t("pk-sign-up-title");
      case "recover":
        return t("pk-recover-title");
      case "codes":
        return t("pk-codes-title");
      case "approve":
        return t("pk-approve-title");
      case "approved":
        return t("pk-approved-title");
      case "denied":
        return t("pk-denied-title");
      case "account":
        return t("pk-account-title");
      case "new-passkey":
        return t("pk-new-passkey-title");
      case "leaving":
        return t("pk-leaving-title");
      default:
        return t("pk-sign-in-title");
    }
  }

  body() {
    const t = this.t;
    const disabled = this.busy;
    switch (this.screen) {
      case "sign-up":
        return h("div", {}, this.signUpForm(), h("p", {}, this.link(t("pk-have-passkey"), "start")));
      case "recover":
        return h(
          "div",
          {},
          h("p", {}, t("pk-recover-intro")),
          this.postQuantumNotice(),
          h(
            "form",
            {
              on: {
                submit: (event) => {
                  event.preventDefault();
                  return this.recover(event.target.elements.code.value);
                },
              },
            },
            h("label", {}, t("pk-recovery-code"), " ", h("input", { name: "code", autocomplete: "off", required: true, spellcheck: "false" })),
            " ",
            h("button", { type: "submit", disabled }, t("pk-recover")),
          ),
          h("p", {}, this.link(t("pk-back"), "start")),
        );
      case "codes":
        return h(
          "div",
          {},
          h("p", {}, t("pk-codes-intro")),
          h("ol", { class: "codes" }, this.codes.map((code) => h("li", {}, h("code", {}, code)))),
          this.added ? h("p", { role: "status" }, t("pk-added")) : h("p", {}, t("pk-second-intro")),
          this.added ? null : h("button", { type: "button", disabled, on: { click: () => this.addPasskey(t("pk-second-label")) } }, t("pk-add")),
          " ",
          h("button", { type: "button", disabled, on: { click: () => this.continueAfterCodes() } }, t("pk-continue")),
        );
      case "approve": {
        const { name, label, fingerprint } = this.next.approve;
        return h(
          "div",
          {},
          h("p", {}, t("pk-signed-in-as", { name })),
          h("dl", {}, h("dt", {}, t("pk-device")), h("dd", {}, label), h("dt", {}, t("pk-fingerprint")), h("dd", {}, h("code", {}, fingerprint))),
          h("p", {}, t("pk-approve-intro")),
          h("button", { type: "button", disabled, on: { click: () => this.decide("approve") } }, t("pk-approve")),
          " ",
          h("button", { type: "button", disabled, on: { click: () => this.decide("deny") } }, t("pk-deny")),
        );
      }
      case "approved":
        return h("p", {}, t("pk-approved"));
      case "denied":
        return h("p", {}, t("pk-denied"));
      case "account":
        return this.account();
      case "new-passkey":
        return h(
          "div",
          {},
          h("p", {}, t("pk-new-passkey-intro")),
          this.postQuantumNotice(),
          this.recoveryRefusal(),
          h("button", { type: "button", disabled, on: { click: () => this.registerAfterRecovery(t("pk-default-label")) } }, t("pk-register")),
        );
      case "leaving":
        return h("p", { "aria-busy": "true" }, t("pk-leaving"));
      default:
        return this.startScreen();
    }
  }

  /**
   * The way out for a person whose account refuses classic passkeys and who
   * cannot create a post-quantum one. A server that registers no classic
   * passkey leaves nothing to gain from it.
   */
  recoveryRefusal() {
    if (!this.next["new-passkey"].refuses_classic || this.settings.postQuantum) {
      return null;
    }
    return h("div", {}, h("p", { role: "note" }, this.t("pk-classic-recovery")), this.classicButton(false));
  }

  classicButton(refuse) {
    const click = () => this.refuseClassic(refuse);
    return h("button", { type: "button", disabled: this.busy, on: { click } }, this.t(refuse ? "pk-refuse-classic" : "pk-accept-classic"));
  }

  /** Whether the account can do without `passkey`, as the server decides it. */
  removable(passkey) {
    const { passkeys, refuses_classic: refuses } = this.next.account;
    const others = passkeys.filter((other) => other !== passkey);
    return !passkey.current && others.some((other) => !refuses || other.post_quantum);
  }

  continueAfterCodes() {
    this.added = false;
    this.proceed(this.next);
    this.render();
  }

  link(text, screen) {
    return h("button", { type: "button", class: "link", on: { click: () => this.go(screen) } }, text);
  }

  signUpForm() {
    const t = this.t;
    if (!this.settings.signUp) {
      return h("p", {}, t("pk-sign-up-closed"));
    }
    return h(
      "form",
      {
        on: {
          submit: (event) => {
            event.preventDefault();
            return this.signUp(event.target.elements.name.value);
          },
        },
      },
      h("p", {}, t("pk-sign-up-intro")),
      this.postQuantumNotice(),
      h("label", {}, t("pk-display-name"), " ", h("input", { name: "name", autocomplete: "name", maxlength: "64", required: true })),
      " ",
      h("button", { type: "submit", disabled: this.busy }, t("pk-create")),
    );
  }

  startScreen() {
    const t = this.t;
    return h(
      "div",
      {},
      h("p", {}, t(this.settings.mode === "account" ? "pk-account-intro" : "pk-sign-in-intro")),
      h("button", { type: "button", disabled: this.busy, on: { click: () => this.signIn() } }, t("pk-sign-in")),
      h("p", {}, this.link(t("pk-use-recovery-code"), "recover")),
      this.settings.signUp ? h("p", {}, this.link(t("pk-new-account"), "sign-up")) : null,
      this.settings.oidc ? h("p", {}, h("a", { href: this.settings.oidc }, t("pk-oidc"))) : null,
    );
  }

  account() {
    const t = this.t;
    const { name, passkeys, recovery_codes_left: left, refuses_classic: refuses, can_change_classic: changeable } = this.next.account;
    return h(
      "div",
      {},
      h("p", {}, t("pk-signed-in-as", { name })),
      this.added ? h("p", { role: "status" }, t("pk-added")) : null,
      h("h2", {}, t("pk-passkeys")),
      h(
        "ul",
        {},
        passkeys.map((passkey) =>
          h(
            "li",
            {},
            passkey.label,
            " · ",
            t("pk-created", { date: t.day(passkey.created) }),
            passkey.last_used ? [" · ", t("pk-last-used", { date: t.date(passkey.last_used) })] : null,
            " · ",
            t(passkey.post_quantum ? "pk-post-quantum" : "pk-classic"),
            passkey.current ? [" · ", t("pk-current")] : null,
            this.removable(passkey)
              ? [" ", h("button", { type: "button", disabled: this.busy, on: { click: () => this.removePasskey(passkey.id) } }, t("pk-remove"))]
              : null,
          ),
        ),
      ),
      h("button", { type: "button", disabled: this.busy, on: { click: () => this.addPasskey(t("pk-second-label")) } }, t("pk-add")),
      h("h2", {}, t("pk-classic-title")),
      h("p", {}, t(refuses ? "pk-classic-refusing" : "pk-classic-accepted")),
      h("p", {}, t("pk-classic-about")),
      changeable ? this.classicButton(!refuses) : h("p", {}, t("pk-classic-needs-sign-in")),
      h("h2", {}, t("pk-recovery-codes")),
      h("p", {}, t("pk-codes-left", { count: left })),
      h("button", { type: "button", disabled: this.busy, on: { click: () => this.replaceCodes() } }, t("pk-replace-codes")),
      h("p", {}, h("a", { href: "/console/" }, t("pk-open-console"))),
    );
  }
}
