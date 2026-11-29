// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

import assert from "node:assert/strict";
import { describe, test } from "node:test";
import { translator } from "../js/i18n.js";
import { Rejection, parseEntry } from "../js/log.js";
import { errorText } from "../js/views.js";

const encode = (value) => new TextEncoder().encode(JSON.stringify(value));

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
});
