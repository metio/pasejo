// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

import assert from "node:assert/strict";
import { describe, test } from "node:test";
import { ApiError } from "../js/api.js";
import { translator } from "../js/i18n.js";
import { Rejection, parseEntry } from "../js/log.js";
import { LOG_REFUSALS, errorText, header, signIn } from "../js/views.js";
import { Refused } from "../js/core.js";
import "./helpers.js";
import { alerts, buttons, text } from "./tree.js";

const encode = (value) => new TextEncoder().encode(JSON.stringify(value));

describe("the emergency sign-in", () => {
  const t = translator("en");
  const until = 1_800_000_000_000;

  test("shows only while a window is open", () => {
    assert.equal(buttons(signIn(t)).length, 0);
    assert.doesNotMatch(text(signIn(t)), /Emergency sign-in/);
    const open = signIn(t, { emergencyUntil: until }, () => {});
    assert.match(text(open), /Emergency sign-in/);
    assert.ok(text(open).includes(t.date(until)));
    assert.equal(buttons(open).length, 1);
  });

  test("a refusal is an alert", () => {
    assert.deepEqual(alerts(signIn(t, { notice: { text: "no", error: true } })), ["no"]);
  });

  test("the header marks an emergency session", () => {
    assert.ok(text(header(t, "Ada", () => {}, null, until)).includes(`Emergency session, ends ${t.date(until)}`));
    assert.doesNotMatch(text(header(t, "Ada", () => {})), /Emergency session/);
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
      assert.equal(new Set(texts).size, 8);
      assert.match(worded("NotNext"), /NotNext/);
      const others = ["meanwhile", "denied"].map((refusal) => errorText(t, new Refused(refusal, null, "detail")));
      for (const text of [...texts, ...others, worded("NotNext")]) {
        assert.ok(!text.startsWith(failed), text);
        assert.ok(!text.startsWith("change-refused"), text);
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
