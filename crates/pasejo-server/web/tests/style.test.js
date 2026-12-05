// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { describe, test } from "node:test";

const css = readFileSync(new URL("../style.css", import.meta.url), "utf8").replaceAll(/\/\*[\s\S]*?\*\//g, "");

/** The declarations of every rule whose selector list names exactly `selector`, merged in source order. */
function declarations(selector) {
  const merged = new Map();
  for (const [, selectors, body] of css.matchAll(/([^{}]+)\{([^{}]*)\}/g)) {
    if (!selectors.split(",").some((candidate) => candidate.trim() === selector)) {
      continue;
    }
    for (const declaration of body.split(";")) {
      const at = declaration.indexOf(":");
      if (at > 0) {
        merged.set(declaration.slice(0, at).trim(), declaration.slice(at + 1).trim());
      }
    }
  }
  return merged;
}

describe("long identifiers", () => {
  test("code elements, with or without the class, break anywhere, so their min-content width cannot widen a card or a cell", () => {
    assert.equal(declarations(".code").get("overflow-wrap"), "anywhere");
    assert.equal(declarations("code").get("overflow-wrap"), "anywhere");
  });

  test("a card may shrink below its content and wraps what it holds", () => {
    const card = declarations(".card");
    assert.equal(card.get("min-width"), "0");
    assert.equal(card.get("overflow-wrap"), "anywhere");
  });

  test("list items wrap identifiers quoted in their text", () => {
    assert.equal(declarations(".list > li").get("overflow-wrap"), "anywhere");
  });
});
