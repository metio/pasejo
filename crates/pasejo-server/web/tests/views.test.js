// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

import assert from "node:assert/strict";
import { describe, test } from "node:test";
import { ApiError } from "../js/api.js";
import { translator } from "../js/i18n.js";
import { Rejection, parseEntry } from "../js/log.js";
import { LOG_REFUSALS, REFUSALS, changeErrorText, errorText, organizations, pending, startOrganization } from "../js/views.js";
import { Refused } from "../js/core.js";
import { findAll } from "../js/view.js";
import { alerts, submit, text } from "./tree.js";
import "./helpers.js";

const encode = (value) => new TextEncoder().encode(JSON.stringify(value));

describe("pending", () => {
  const ID = "0f".repeat(16);
  const DEVICE = "d1".repeat(16);
  const CODE = "ABCD-EFGH-JKMN-PQRS";
  const page = (standing, language = "en") =>
    text(
      pending(
        translator(language),
        {
          org: { id: "unverified", name: "Acme" },
          id: ID,
          device: DEVICE,
          fingerprint: "1234 5678",
          approvalCode: CODE,
          standing: { member: true, own: false, paper: false, automatic: false, ...standing },
        },
        () => {},
      ),
    );
  const t = translator("en");

  test("a person with another active device can approve there, in the console or with the CLI", () => {
    const shown = page({ own: true });
    assert.ok(shown.includes(t("pending-own")));
    assert.ok(!shown.includes(t("pending-newcomer")));
    assert.ok(shown.includes(t("pending-console", { org: "Acme", tab: t("tab-actions"), approve: t("approve-button") })));
    assert.ok(shown.includes(`pasejo org approve --org ${ID} --fingerprint ${CODE}`));
    assert.ok(shown.includes("1234 5678"));
    assert.ok(!shown.includes("paper-device"));
  });

  test("a member without a device needs an admin or approver", () => {
    const shown = page({});
    assert.ok(shown.includes(t("pending-approver")));
    assert.ok(!shown.includes(t("pending-own")));
    assert.ok(!shown.includes(t("pending-newcomer")));
  });

  test("a newcomer learns first that an admin has to add them", () => {
    const shown = page({ member: false });
    const newcomer = shown.indexOf(t("pending-newcomer"));
    assert.ok(newcomer >= 0);
    assert.ok(newcomer < shown.indexOf(t("pending-approver")));
  });

  test("automatic approval claims no comparison and asks for no code", () => {
    const shown = page({ own: true, automatic: true });
    assert.ok(shown.includes(t("pending-automatic")));
    assert.ok(shown.includes(t("pending-console-automatic", { org: "Acme", tab: t("tab-actions"), run: t("action-run") })));
    for (const absent of [t("pending-own"), t("pending-approver"), "enter the approval code"]) {
      assert.ok(!shown.includes(absent), absent);
    }
    assert.ok(shown.includes(`pasejo org approve --org ${ID} --fingerprint ${CODE}`));
  });

  test("a paper device gets its own command", () => {
    const shown = page({ own: true, paper: true });
    assert.ok(shown.includes(`pasejo org paper-device approve --key FILE ${DEVICE} --fingerprint ${CODE}`));
  });

  test("every language names the console's labels and fills every placeholder", () => {
    for (const language of ["en", "de", "es", "fr", "it", "ja", "ko", "zh"]) {
      const local = translator(language);
      for (const automatic of [false, true]) {
        const shown = page({ member: false, own: true, paper: true, automatic }, language);
        assert.ok(shown.includes(local("tab-actions")), language);
        assert.ok(shown.includes(local(automatic ? "action-run" : "approve-button")), language);
        assert.doesNotMatch(shown, /[{}]/, language);
      }
    }
  });
});

describe("the form joining by invitation", () => {
  const t = translator("en");
  const me = { user: "u", name: "Ada", email: "", orgs: [], org_creation: "allowed" };
  const formsOf = (tree) => findAll(tree, (node) => node.tag === "form");
  const inputOf = (form) => findAll(form, (node) => node.tag === "input")[0].attributes;

  test("comes last on the start screen, whether or not the account may found", async () => {
    for (const [account, forms] of [
      [me, 2],
      [{ ...me, org_creation: "forbidden" }, 1],
      [{ ...me, org_creation: "forbidden", founding_request: "none" }, 2],
    ]) {
      const joined = [];
      const tree = startOrganization(t, account, null, { invitation: "pasejo-invite-x", join: (given) => joined.push(given) });
      assert.equal(formsOf(tree).length, forms);
      assert.equal(inputOf(formsOf(tree).at(-1)).name, "invitation");
      assert.equal(inputOf(formsOf(tree).at(-1)).value, "pasejo-invite-x");
      await submit(tree, { invitation: "typed" }, forms - 1);
      assert.deepEqual(joined, ["typed"]);
    }
  });

  test("stands below the organizations, with the notice", () => {
    const tree = organizations(t, { ...me, orgs: [{ id: "1", name: "Acme" }] }, null, { text: "refused", error: true }, {});
    assert.equal(inputOf(formsOf(tree)[0]).value, "");
    assert.ok(text(tree).indexOf("Acme") < text(tree).indexOf(t("invite-title")));
    assert.deepEqual(alerts(tree), ["refused"]);
  });
});

describe("errorText", () => {
  test("an entry of a kind this console does not know asks for a reload", () => {
    let rejection;
    try {
      parseEntry(encode({ kind: "org.future", body: {} }));
    } catch (error) {
      rejection = error;
    }
    assert.ok(rejection instanceof Rejection);
    assert.equal(rejection.code, "UnknownKind");
    assert.equal(rejection.detail, "org.future");
    assert.match(errorText(translator("en"), rejection), /Reload the page/);
    assert.match(errorText(translator("de"), rejection), /Lade die Seite neu/);
  });

  test("a malformed entry still reads as failed verification", () => {
    const t = translator("en");
    assert.throws(() => parseEntry(encode({ kind: 7 })), (error) => error.code === "Malformed");
    assert.match(errorText(t, new Rejection("Malformed")), /^Verification failed/);
  });

  test("a refusal by a policy names the policy", () => {
    const refusal = new ApiError(403, "policy", "detail", null, "export_allowed");
    assert.equal(errorText(translator("en"), refusal), "The organization's policy export_allowed forbids this.");
    assert.match(errorText(translator("de"), refusal), /Richtlinie export_allowed/);
    assert.equal(errorText(translator("en"), new ApiError(403, "forbidden", "detail")), translator("en")("forbidden"));
  });

  test("a refused change is worded by the check that refused it", () => {
    for (const language of ["en", "de", "es", "fr", "it", "ja", "ko", "zh"]) {
      const t = translator(language);
      for (const refusal of ["unchanged", "unknown_device", "not_member", "unknown_team", "unknown_store", "bad_signature"]) {
        assert.equal(errorText(t, new Refused(refusal, "x", "detail")), t(`refusal-${refusal.replaceAll("_", "-")}`));
      }
    }
    const t = translator("en");
    assert.match(errorText(t, new Refused("team_exists", "Ops", "detail")), /named Ops/);
    assert.match(errorText(t, new Refused("policy", { key: "min_client_version" }, "detail")), /policy min_client_version forbids/);
    assert.match(errorText(t, new Refused("attestation", "boot", "detail")), /did not boot/);
    assert.match(errorText(t, new Refused("not_admin", null, "only admins")), /only admins/);
  });

  test("a change the log does not allow never reads as a failed verification", () => {
    for (const language of ["en", "de", "es", "fr", "it", "ja", "ko", "zh"]) {
      const t = translator(language);
      const failed = t("verification-failed", { message: "" }).trim();
      const worded = (code) => errorText(t, new Refused("log", { code, detail: "" }, "detail"));
      const texts = [...LOG_REFUSALS.keys()].map(worded);
      assert.equal(new Set(texts).size, LOG_REFUSALS.size);
      assert.match(worded("NotNext"), /NotNext/);
      const others = ["meanwhile", "denied"].map((refusal) => errorText(t, new Refused(refusal, null, "detail")));
      for (const text of [...texts, ...others, worded("NotNext")]) {
        assert.ok(!text.startsWith(failed), text);
        assert.ok(!text.startsWith("change-refused"), text);
      }
    }
  });

  test("every refusal of an operation is worded in every language and names what was refused", () => {
    const typed = new Set(["team_exists", "invalid_trust_domain", "invalid_spiffe_id", "listed_device", "revoked_device", "unknown_fingerprint"]);
    for (const language of ["en", "de", "es", "fr", "it", "ja", "ko", "zh"]) {
      const t = translator(language);
      for (const refusal of REFUSALS) {
        const text = errorText(t, new Refused(refusal, "typed text", "detail"));
        assert.ok(!text.startsWith("refusal-") && !/\{\w+\}/.test(text), text);
        assert.equal(text.includes("typed text"), typed.has(refusal), text);
      }
      assert.ok(errorText(t, new Refused("unlisted_device", "", "")).includes(t("tab-workloads")));
    }
  });

  test("a machine's record words its limit and a person's refusal, which no other change does", () => {
    const t = translator("en");
    const malformed = new Refused("log", { code: "Malformed", detail: "" }, "detail");
    const rejected = new ApiError(400, "rejected", "detail");
    const binding = { operation: "bind_workload", user: "1" };
    assert.equal(changeErrorText(t, malformed, binding), t("workload-too-many"));
    assert.equal(changeErrorText(t, rejected, binding), t("workload-person"));
    for (const operation of ["trust_domain", "set_role"]) {
      assert.notEqual(changeErrorText(t, malformed, { operation }), t("workload-too-many"));
      assert.notEqual(changeErrorText(t, rejected, { operation }), t("workload-person"));
    }
  });

  test("a person outside a team is told apart from one outside the organization", () => {
    const refused = (code) => new Refused("log", { code, detail: "" }, "detail");
    const membership = { operation: "set_team_member", team: "7", user: "1" };
    for (const language of ["en", "de", "es", "fr", "it", "ja", "ko", "zh"]) {
      const t = translator(language);
      const removing = changeErrorText(t, refused("UnknownUser"), { ...membership, member: false });
      assert.equal(removing, t("change-refused-not-in-team"));
      assert.notEqual(removing, "change-refused-not-in-team");
      assert.equal(changeErrorText(t, refused("UnknownUser"), { ...membership, member: true }), t("change-refused-unknown-user"));
      assert.notEqual(removing, t("change-refused-unknown-user"));
      for (const code of LOG_REFUSALS.keys()) {
        for (const operation of ["set_role", "grant_store"]) {
          assert.equal(changeErrorText(t, refused(code), { operation }), errorText(t, refused(code)), code);
        }
      }
    }
  });

  test("plan refusals have messages of their own in every language", () => {
    for (const code of ["plan_limit", "plan_lapsed", "plan_disabled", "plan_lapsed_limit"]) {
      const refusal = new ApiError(402, code, "detail");
      const key = code.replaceAll("_", "-");
      for (const language of ["en", "de", "es", "fr", "it", "ja", "ko", "zh"]) {
        const t = translator(language);
        assert.equal(errorText(t, refusal), t(key));
        assert.notEqual(t(key), key);
      }
    }
    assert.match(errorText(translator("en"), new ApiError(402, "plan_lapsed", "x")), /read-only/);
    assert.match(errorText(translator("de"), new ApiError(402, "plan_disabled", "x")), /deaktiviert/);
    assert.match(errorText(translator("en"), new ApiError(402, "plan_lapsed_limit", "x")), /tomorrow/);
  });
});
