// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import { describe, test } from "node:test";
import { MESSAGES, chooseLanguage, translator } from "../js/i18n.js";
import { POLICY_FIELDS, SETTINGS } from "../js/orgview.js";
import { TABS, changeWarning } from "../js/views.js";

const placeholders = (text) => [...text.matchAll(/\{(\w+)\}/g)].map((match) => match[1]).sort();
const english = MESSAGES.en;

describe("messages", () => {
  test("ships the CLI's eight languages", () => {
    assert.deepEqual(Object.keys(MESSAGES).sort(), ["de", "en", "es", "fr", "it", "ja", "ko", "zh"]);
  });

  for (const [language, messages] of Object.entries(MESSAGES)) {
    test(`${language} defines exactly the English keys with the same placeholders`, () => {
      assert.deepEqual(Object.keys(messages).sort(), Object.keys(english).sort());
      for (const [key, text] of Object.entries(messages)) {
        assert.equal(typeof text, "string", key);
        assert.notEqual(text.trim(), "", key);
        assert.deepEqual(placeholders(text), placeholders(english[key]), `${language} ${key}`);
      }
    });
  }

  test("every key the code names literally exists in English", () => {
    const directory = new URL("../js/", import.meta.url);
    const sources = readdirSync(directory)
      .filter((name) => name.endsWith(".js"))
      .map((name) => readFileSync(new URL(name, directory), "utf8"))
      .join("\n");
    const literal = [...sources.matchAll(/\bt\("([a-z0-9-]+)"/g)].map((match) => match[1]);
    const keyed = [...sources.matchAll(/\bkey: "([a-z0-9-]+)"/g)].map((match) => match[1]);
    const reasons = [...sources.matchAll(/reason: "([a-z0-9-]+)"/g)].map((match) => match[1]);
    const missing = [...literal, ...keyed, ...reasons].filter((key) => !Object.hasOwn(english, key));
    assert.deepEqual(missing, []);
    assert.ok(literal.length > 80);
  });

  test("every role, kind, tab and decision has a message", () => {
    for (const role of ["admin", "approver", "auditor", "member"]) {
      assert.ok(english[`role-${role}`]);
    }
    for (const role of ["reader", "writer", "admin"]) {
      assert.ok(english[`store-role-${role}`]);
    }
    for (const kind of ["age", "hpke"]) {
      assert.ok(english[`kind-${kind}`]);
    }
    for (const tab of TABS) {
      assert.ok(english[`tab-${tab}`], tab);
    }
    for (const decision of ["keep", "revoke", "pending"]) {
      assert.ok(english[`decision-${decision}`]);
    }
  });

  test("every setting, its choices and every warning have a message", () => {
    for (const { key, options } of SETTINGS) {
      const name = `setting-${key.replaceAll("_", "-")}`;
      assert.ok(english[name], name);
      assert.ok(english[`${name}-effect`], name);
      for (const option of options) {
        assert.ok(english[`approval-${option}`] ?? english[`policy-${option}`], option);
      }
    }
    const t = translator("en");
    for (const warning of ["automatic_approval", "offline_reads", "classic_devices", "short_devices", "no_second_admin", "older_releases", "drops_workload"]) {
      const text = changeWarning(t, { warning, count: 2 });
      assert.ok(Object.values(english).some((message) => message.replace("{count}", "2") === text), warning);
    }
  });

  test("every policy has a description", () => {
    for (const { key } of POLICY_FIELDS) {
      assert.ok(english[`policy-about-${key.replaceAll("_", "-")}`], key);
    }
  });

  test("every plan phase, row and state has a message", () => {
    for (const key of ["phase-active", "phase-past-due", "phase-lapsed", "phase-disabled", "row-seats", "row-devices", "row-stores", "row-storage", "state-reached", "state-over"]) {
      assert.ok(english[`plan-${key}`], key);
    }
  });
});

describe("choosing a language", () => {
  test("takes the first supported preference by its base language", () => {
    assert.equal(chooseLanguage(["pt-BR", "de-AT", "fr"]), "de");
    assert.equal(chooseLanguage(["zh_TW"]), "zh");
    assert.equal(chooseLanguage(["JA"]), "ja");
  });

  test("falls back to English", () => {
    assert.equal(chooseLanguage(["pt", "nl"]), "en");
    assert.equal(chooseLanguage([]), "en");
    assert.equal(chooseLanguage(undefined), "en");
    assert.equal(chooseLanguage(["__proto__"]), "en");
  });
});

describe("translating", () => {
  test("fills placeholders and leaves unknown ones visible", () => {
    const t = translator("de");
    assert.equal(t("signed-in-as", { name: "Ada" }), "Angemeldet als Ada");
    assert.equal(t("signed-in-as"), "Angemeldet als {name}");
  });

  test("an argument cannot inject a further placeholder", () => {
    const t = translator("en");
    assert.equal(t("action-join-member", { name: "{email}", email: "x" }), "Add {email} (x) as a member");
  });

  test("an unknown key shows the key", () => {
    assert.equal(translator("fr")("no-such-key"), "no-such-key");
  });

  test("an unknown language translates as English", () => {
    const t = translator("pt");
    assert.equal(t("sign-in"), "Sign in");
  });

  test("formats dates in the chosen language", () => {
    const t = translator("de");
    const day = t.day(Date.UTC(2026, 10, 16, 12));
    assert.match(day, /2026/);
    assert.equal(t.language, "de");
  });

  test("formats a UTC day the same in every time zone", () => {
    const en = translator("en");
    assert.equal(en.utcDay(Date.UTC(2026, 10, 16)), "Nov 16, 2026");
    assert.equal(en.utcDay(Date.UTC(2026, 10, 17) - 1), "Nov 16, 2026");
  });

  test("formats numbers and binary byte sizes in the chosen language", () => {
    const en = translator("en");
    const sizes = [
      [0, "0 B"],
      [1023, "1,023 B"],
      [1024, "1 KiB"],
      [1536, "1.5 KiB"],
      [2 ** 20 - 1, "1,023.9 KiB"],
      [2 ** 30, "1 GiB"],
      [2 ** 50, "1,024 TiB"],
    ];
    for (const [count, expected] of sizes) {
      assert.equal(en.bytes(count), expected.replace(" ", "\u00a0"));
    }
    assert.equal(translator("de").bytes(1536), "1,5\u00a0KiB");
    assert.equal(en.number(12_345), "12,345");
    assert.equal(translator("de").number(12_345), "12.345");
  });
});
