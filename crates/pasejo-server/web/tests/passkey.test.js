// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

import assert from "node:assert/strict";
import { describe, test } from "node:test";
import { translator } from "../js/i18n.js";
import { PasskeyError, PasskeyPage, errorKey, post, settings } from "../js/passkey.js";
import { findAll } from "../js/view.js";
import { alerts, click, submit, text } from "./tree.js";

const reply = (status, body) => ({ ok: status < 400, status, json: async () => body });

/** A fake server answering each path with the given replies in turn, recording requests. */
function server(routes) {
  const requests = [];
  const fetch = async (path, init) => {
    const body = init.headers["content-type"] === "application/json" ? JSON.parse(init.body) : init.body;
    requests.push({ path, body });
    const queue = routes[path];
    if (!queue || queue.length === 0) {
      return reply(404, { code: "not_found", message: path });
    }
    const next = queue.shift();
    return typeof next === "function" ? next(body) : next;
  };
  return { fetch, requests };
}

const authenticator = () => {
  const calls = [];
  return {
    calls,
    create: async (options) => {
      calls.push(["create", options]);
      return { id: "new", response: { kind: "attestation" } };
    },
    get: async (options) => {
      calls.push(["get", options]);
      return { id: "old", response: { kind: "assertion" } };
    },
  };
};

function page({ routes, data = {}, credentials = authenticator(), language = "en" }) {
  const fake = server(routes);
  const navigated = [];
  let tree = null;
  const instance = new PasskeyPage({
    t: translator(language),
    fetch: fake.fetch,
    credentials,
    navigate: (location) => navigated.push(location),
    show: (next) => (tree = next),
    settings: settings({ mode: "sign-in", flow: "f1", signUp: "true", ...data }),
  });
  instance.start();
  return { instance, tree: () => tree, requests: fake.requests, navigated, credentials };
}

const approve = { next: { approve: { name: "Ada", label: "laptop", fingerprint: "AB CD", approval: "tok" } } };

describe("settings", () => {
  test("read the page's data attributes", () => {
    assert.deepEqual(settings({ mode: "account", flow: "x", signUp: "false", oidc: "/auth/oidc?flow=x" }), {
      mode: "account",
      flow: "x",
      signUp: false,
      oidc: "/auth/oidc?flow=x",
      invitation: null,
      postQuantum: false,
    });
    assert.deepEqual(settings({}), { mode: "sign-in", flow: null, signUp: false, oidc: null, invitation: null, postQuantum: false });
    assert.equal(settings({ invitation: "pasejo-invite-x" }).invitation, "pasejo-invite-x");
    assert.equal(settings({ postQuantum: "true" }).postQuantum, true);
  });
});

describe("post", () => {
  test("throws the server's code on a refusal", async () => {
    const { fetch } = server({ "/x": [reply(401, { code: "unauthorized", message: "no" })] });
    await assert.rejects(post(fetch, "/x", {}), (error) => error instanceof PasskeyError && error.code === "unauthorized");
  });

  test("survives a reply that is not JSON", async () => {
    const fetch = async () => ({ ok: false, status: 502, json: async () => JSON.parse("<") });
    await assert.rejects(post(fetch, "/x", {}), (error) => error.code === "failed");
  });
});

describe("error messages", () => {
  test("map browser errors and server codes to message keys", () => {
    assert.equal(errorKey({ name: "NotAllowedError" }), "pk-cancelled");
    assert.equal(errorKey({ name: "InvalidStateError" }), "pk-registered");
    assert.equal(errorKey(new PasskeyError("unauthorized", "")), "pk-refused");
    assert.equal(errorKey(new PasskeyError("classic_passkey", "")), "pk-classic-refused");
    assert.equal(errorKey(new PasskeyError("rate_limited", "")), "pk-rate-limited");
    assert.equal(errorKey(new PasskeyError("not_found", "")), "pk-invitation-closed");
    assert.equal(errorKey(new PasskeyError("plan_limit", "")), "plan-limit");
    assert.equal(errorKey(new PasskeyError("plan_lapsed", "")), "plan-lapsed");
    assert.equal(errorKey(new PasskeyError("plan_disabled", "")), "plan-disabled");
    assert.equal(errorKey(new Error("boom")), "pk-failed");
  });
});

describe("the passkey page", () => {
  test("signs in and shows the device to approve", async () => {
    const view = page({
      routes: {
        "/auth/passkey/sign-in/options": [reply(200, { options: { challenge: "c" }, token: "t1" })],
        "/auth/passkey/sign-in": [reply(200, approve)],
        "/auth/verify/approve": [reply(200, {})],
      },
    });
    assert.match(text(view.tree()), /Sign in with a passkey/);
    await click(view.tree(), "Sign in with a passkey");
    assert.deepEqual(view.credentials.calls, [["get", { challenge: "c" }]]);
    assert.deepEqual(view.requests[0].body, { flow: "f1" });
    assert.deepEqual(view.requests[1].body, { token: "t1", credential: { id: "old", response: { kind: "assertion" } } });
    assert.match(text(view.tree()), /Signed in as Ada\./);
    assert.match(text(view.tree()), /AB CD/);
    await click(view.tree(), "Approve");
    assert.equal(view.requests[2].body, "approval=tok&decision=approve");
    assert.match(text(view.tree()), /Device approved/);
  });

  test("signs up with a display name, shows the codes once and then continues", async () => {
    const codes = Array.from({ length: 10 }, (_, index) => `code-${index}`);
    const view = page({
      data: { mode: "sign-up" },
      routes: {
        "/auth/passkey/sign-up/options": [reply(200, { options: { challenge: "c" }, token: "t1" })],
        "/auth/passkey/sign-up": [reply(200, { recovery_codes: codes, next: { redirect: { location: "/console/" } } })],
        "/auth/passkey/add/options": [reply(200, { options: { challenge: "d" }, token: "t2" })],
        "/auth/passkey/add": [reply(200, { next: { account: { name: "Ada", passkeys: [], recovery_codes_left: 10 } } })],
      },
    });
    await submit(view.tree(), { name: "Ada" });
    assert.equal(view.requests[0].body.name, "Ada");
    assert.ok(!("email" in view.requests[0].body));
    assert.match(text(view.tree()), /code-9/);
    assert.deepEqual(view.navigated, []);
    await click(view.tree(), "Add a passkey");
    assert.equal(view.requests[3].body.label, "Second passkey");
    assert.match(text(view.tree()), /The passkey was added\./);
    assert.match(text(view.tree()), /code-0/);
    click(view.tree(), "Continue");
    assert.deepEqual(view.navigated, ["/console/"]);
    assert.doesNotMatch(text(view.tree()), /code-0/);
  });

  test("a sign-up through an invitation sends its token", async () => {
    const view = page({
      data: { mode: "sign-up", invitation: "pasejo-invite-abc" },
      routes: {
        "/auth/passkey/sign-up/options": [reply(200, { options: { challenge: "c" }, token: "t1" })],
        "/auth/passkey/sign-up": [reply(200, { recovery_codes: ["code-0"], next: { redirect: { location: "/console/" } } })],
      },
    });
    await submit(view.tree(), { name: "Ada" });
    assert.deepEqual(view.requests[0].body, { flow: "f1", name: "Ada", invitation: "pasejo-invite-abc" });
    assert.match(text(view.tree()), /code-0/);
  });

  test("a closed invitation is named as such", async () => {
    const view = page({
      data: { mode: "sign-up", invitation: "pasejo-invite-abc" },
      routes: {
        "/auth/passkey/sign-up/options": [reply(404, { code: "not_found", message: "the invitation expired" })],
      },
    });
    await submit(view.tree(), { name: "Ada" });
    assert.match(text(view.tree()), /This invitation was used, revoked or has expired\./);
  });

  test("a recovery code leads to registering a new passkey", async () => {
    const view = page({
      routes: {
        "/auth/passkey/recover": [reply(200, { next: { "new-passkey": { options: { challenge: "r" }, token: "t3" } } })],
        "/auth/passkey/add": [reply(200, approve)],
      },
    });
    click(view.tree(), "Use a recovery code");
    await submit(view.tree(), { code: "aaaa-bbbb" });
    assert.deepEqual(view.requests[0].body, { flow: "f1", code: "aaaa-bbbb" });
    assert.match(text(view.tree()), /Register a new passkey/);
    await click(view.tree(), "Register a passkey");
    assert.deepEqual(view.credentials.calls, [["create", { challenge: "r" }]]);
    assert.equal(view.requests[1].body.token, "t3");
    assert.match(text(view.tree()), /Approve this device\?/);
  });

  test("a server for post-quantum passkeys says so before a sign-up or a recovery code is spent", () => {
    const notice = /registers post-quantum passkeys only/;
    const view = page({ routes: {}, data: { postQuantum: "true" } });
    assert.doesNotMatch(text(view.tree()), notice);
    click(view.tree(), "Create an account");
    assert.match(text(view.tree()), notice);
    click(view.tree(), "I have a passkey");
    click(view.tree(), "Use a recovery code");
    assert.match(text(view.tree()), notice);
    const other = page({ routes: {} });
    click(other.tree(), "Use a recovery code");
    assert.doesNotMatch(text(other.tree()), notice);
  });

  test("an authenticator without post-quantum passkeys is named as the reason", async () => {
    const attempt = async (algorithms) => {
      const credentials = authenticator();
      credentials.create = async () => {
        throw Object.assign(new Error("none supported"), { name: "NotSupportedError" });
      };
      const options = { pubKeyCredParams: algorithms.map((alg) => ({ type: "public-key", alg })) };
      const view = page({
        data: { mode: "sign-up" },
        credentials,
        routes: { "/auth/passkey/sign-up/options": [reply(200, { options, token: "t" })] },
      });
      await submit(view.tree(), { name: "Ada" });
      return alerts(view.tree());
    };
    assert.deepEqual(await attempt([-50, -49]), ["This device or security key cannot create a post-quantum passkey. Try another one."]);
    assert.deepEqual(await attempt([-50, -7]), ["Something went wrong. Reload the page and try again."]);
  });

  test("shows refusals localized and stays usable", async () => {
    const view = page({
      language: "de",
      routes: {
        "/auth/passkey/sign-in/options": [reply(200, { options: {}, token: "t" }), reply(200, { options: {}, token: "t" })],
        "/auth/passkey/sign-in": [reply(401, { code: "unauthorized", message: "x" }), reply(200, approve)],
      },
    });
    await click(view.tree(), "Mit Passkey anmelden");
    assert.deepEqual(alerts(view.tree()), ["Der Server hat den Passkey oder den Code nicht angenommen."]);
    await click(view.tree(), "Mit Passkey anmelden");
    assert.deepEqual(alerts(view.tree()), []);
    assert.match(text(view.tree()), /Angemeldet als Ada\./);
  });

  test("without WebAuthn says the browser lacks passkeys", async () => {
    const view = page({ routes: {}, credentials: null });
    await click(view.tree(), "Sign in with a passkey");
    assert.deepEqual(alerts(view.tree()), ["This browser does not support passkeys."]);
    assert.deepEqual(view.requests, []);
  });

  test("a closed sign-up offers no account creation and links the identity provider", () => {
    const view = page({ routes: {}, data: { signUp: "false", oidc: "/auth/oidc?flow=f1" } });
    assert.doesNotMatch(text(view.tree()), /Create an account/);
    assert.match(text(view.tree()), /Sign in with your identity provider/);
  });

  test("the account lists passkeys and replaces recovery codes", async () => {
    const account = { name: "Ada", passkeys: [{ label: "Phone", created: 0, last_used: null }], recovery_codes_left: 7 };
    const view = page({
      data: { mode: "account", flow: undefined },
      routes: {
        "/auth/passkey/sign-in/options": [reply(200, { options: {}, token: "t" })],
        "/auth/passkey/sign-in": [reply(200, { next: { account } })],
        "/auth/passkey/recovery-codes": [reply(200, { recovery_codes: ["n-1"], next: { account: { ...account, recovery_codes_left: 10 } } })],
      },
    });
    assert.match(text(view.tree()), /manage your passkeys/);
    await click(view.tree(), "Sign in with a passkey");
    assert.match(text(view.tree()), /Phone/);
    assert.match(text(view.tree()), /Unused recovery codes: 7/);
    const links = findAll(view.tree(), (node) => node.tag === "a").map((node) => [text(node), node.attributes.href]);
    assert.deepEqual(links, [["Open the console", "/console/"]]);
    await click(view.tree(), "Replace the recovery codes");
    assert.match(text(view.tree()), /n-1/);
    click(view.tree(), "Continue");
    assert.match(text(view.tree()), /Unused recovery codes: 10/);
  });

  test("the account marks classic passkeys and removes one other than the signing one", async () => {
    const phone = { id: "cGhvbmU", label: "Phone", created: 0, algorithm: -7, post_quantum: false, current: true };
    const laptop = { id: "bGFwdG9w", label: "Laptop", created: 0, algorithm: -50, post_quantum: true, current: false };
    const account = { name: "Ada", passkeys: [phone, laptop], recovery_codes_left: 7 };
    const view = page({
      data: { mode: "account", flow: undefined },
      routes: {
        "/auth/passkey/sign-in/options": [reply(200, { options: {}, token: "t" })],
        "/auth/passkey/sign-in": [reply(200, { next: { account } })],
        "/auth/passkey/remove": [reply(200, { next: { account: { ...account, passkeys: [laptop] } } })],
      },
    });
    await click(view.tree(), "Sign in with a passkey");
    const shown = text(view.tree());
    assert.match(shown, /Phone · [^·]+ · classic, not post-quantum · signed in with this one/);
    assert.match(shown, /Laptop · [^·]+ · post-quantum/);
    assert.equal(shown.match(/Remove/g).length, 1);
    await click(view.tree(), "Remove");
    assert.doesNotMatch(text(view.tree()), /Phone/);
    assert.doesNotMatch(text(view.tree()), /Remove/);
  });

  test("the account refuses classic passkeys and accepts them again", async () => {
    const passkey = (id, algorithm, current) => ({ id, label: id, created: 0, algorithm, post_quantum: algorithm < -40, current });
    const passkeys = [passkey("Laptop", -50, true), passkey("Phone", -7, false)];
    const accepting = { name: "Ada", passkeys, recovery_codes_left: 7, refuses_classic: false, can_change_classic: true };
    const refusing = { ...accepting, refuses_classic: true };
    const view = page({
      data: { mode: "account", flow: undefined },
      routes: {
        "/auth/passkey/sign-in/options": [reply(200, { options: {}, token: "t" })],
        "/auth/passkey/sign-in": [reply(200, { next: { account: accepting } })],
        "/auth/passkey/classic": [reply(200, { next: { account: refusing } }), reply(200, { next: { account: accepting } })],
      },
    });
    await click(view.tree(), "Sign in with a passkey");
    assert.match(text(view.tree()), /This account accepts classic passkeys\./);
    assert.match(text(view.tree()), /up to ten minutes/);
    await click(view.tree(), "Refuse classic passkeys");
    assert.deepEqual(view.requests.at(-1).body, { refuse: true });
    assert.match(text(view.tree()), /This account refuses classic passkeys\./);
    await click(view.tree(), "Accept classic passkeys again");
    assert.deepEqual(view.requests.at(-1).body, { refuse: false });
    assert.match(text(view.tree()), /This account accepts classic passkeys\./);
  });

  test("a sign-in that cannot change the refusal is told what can", async () => {
    const phone = { id: "p", label: "Phone", created: 0, algorithm: -7, post_quantum: false, current: true };
    const account = { name: "Ada", passkeys: [phone], recovery_codes_left: 7, refuses_classic: false, can_change_classic: false };
    const view = page({
      data: { mode: "account", flow: undefined },
      routes: {
        "/auth/passkey/sign-in/options": [reply(200, { options: {}, token: "t" })],
        "/auth/passkey/sign-in": [reply(200, { next: { account } })],
      },
    });
    await click(view.tree(), "Sign in with a passkey");
    assert.match(text(view.tree()), /sign in here with a post-quantum passkey first/);
    assert.doesNotMatch(text(view.tree()), /Refuse classic passkeys/);
  });

  test("an account that refuses classic passkeys keeps its last post-quantum one", () => {
    const passkey = (id, post_quantum, current) => ({ id, post_quantum, current });
    const view = page({ routes: {} });
    const removable = (refuses_classic, ...passkeys) => {
      view.instance.next = { account: { passkeys, refuses_classic } };
      return passkeys.filter((each) => view.instance.removable(each)).map(({ id }) => id);
    };
    const [phone, laptop, fob] = [passkey("phone", false, true), passkey("laptop", true, false), passkey("fob", false, false)];
    assert.deepEqual(removable(false, phone, laptop, fob), ["laptop", "fob"]);
    assert.deepEqual(removable(true, phone, laptop, fob), ["fob"]);
    assert.deepEqual(removable(true, phone, laptop, fob, passkey("key", true, false)), ["laptop", "fob", "key"]);
    assert.deepEqual(removable(false, laptop), []);
  });

  test("a recovery can accept classic passkeys again and registers with the new options", async () => {
    const recovered = { options: { challenge: "old" }, token: "t-old", refuses_classic: true };
    const accepted = { options: { challenge: "new" }, token: "t-new", refuses_classic: false };
    const recover = async (data) => {
      const view = page({
        data,
        routes: {
          "/auth/passkey/recover": [reply(200, { next: { "new-passkey": recovered } })],
          "/auth/passkey/classic": [reply(200, { next: { "new-passkey": accepted } })],
          "/auth/passkey/add": [reply(200, approve)],
        },
      });
      click(view.tree(), "Use a recovery code");
      await submit(view.tree(), { code: "aaaa-bbbb" });
      return view;
    };
    const view = await recover({});
    assert.match(text(view.tree()), /the new passkey has to be post-quantum/);
    await click(view.tree(), "Accept classic passkeys again");
    assert.deepEqual(view.requests[1].body, { refuse: false });
    assert.doesNotMatch(text(view.tree()), /Accept classic passkeys again/);
    await click(view.tree(), "Register a passkey");
    assert.deepEqual(view.credentials.calls, [["create", { challenge: "new" }]]);
    assert.equal(view.requests[2].body.token, "t-new");
    const strict = await recover({ postQuantum: "true" });
    assert.match(text(strict.tree()), /registers post-quantum passkeys only/);
    assert.doesNotMatch(text(strict.tree()), /Accept classic passkeys again/);
  });
});
