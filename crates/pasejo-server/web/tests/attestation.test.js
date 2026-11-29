// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { describe, test } from "node:test";
import { AttestationError, bundled, verify, verifyAndroid, verifyPiv } from "../js/attestation.js";
import { GOOGLE, REVOKED, YUBICO_PIV } from "../js/anchors.js";

/** Chains recorded on a Pixel 9a running GrapheneOS, shared with the Rust tests. */
const recorded = JSON.parse(
  readFileSync(new URL("../../../pasejo-protocol/tests/attestation/pixel-9a.json", import.meta.url), "utf8"),
);
const chain = (name) => recorded.chains[name];

/** 2026-11-29, inside the validity of every recorded certificate. */
const NOW = 1_795_910_400;

describe("attestation chains recorded on a phone", () => {
  test("the bundled anchors parse", () => {
    const anchors = bundled();
    assert.equal(anchors.roots.length, GOOGLE.length);
    assert.equal(anchors.yubico.length, YUBICO_PIV.length);
    assert.equal(anchors.revoked.size, REVOKED.length);
  });

  test("each key's chain verifies and reports what the Rust verifier reports", async () => {
    const signing = await verifyAndroid(chain("ed25519-tee"), bundled(), NOW);
    assert.equal(signing.algorithm, "ed25519");
    assert.equal(signing.security, "trusted_environment");
    assert.equal(signing.key.length, 32);
    assert.equal(signing.rootOfTrust.state, "self_signed");
    assert.equal(signing.rootOfTrust.locked, true);
    const agreement = await verifyAndroid(chain("x25519-tee"), bundled(), NOW);
    assert.equal(agreement.algorithm, "x25519");
    const strongbox = await verifyAndroid(chain("p256-strongbox"), bundled(), NOW);
    assert.equal(strongbox.security, "strong_box");
    assert.equal(strongbox.algorithm, "p256");
  });

  test("a chain that is expired, revoked, truncated or not a YubiKey's is refused", async () => {
    const code = async (promise) => {
      try {
        await promise;
        return "ok";
      } catch (error) {
        assert.ok(error instanceof AttestationError, String(error));
        return error.code;
      }
    };
    assert.equal(await code(verifyAndroid(chain("ed25519-tee"), bundled(), NOW + 400 * 86_400)), "expired");
    const leaf = chain("ed25519-tee");
    assert.equal(await code(verifyAndroid(leaf.slice(0, -1), bundled(), NOW)), "unknown-root");
    assert.equal(await code(verifyAndroid([], bundled(), NOW)), "shape");
    assert.equal(await code(verifyAndroid(["not base64!"], bundled(), NOW)), "encoding");
    assert.equal(await code(verifyPiv(leaf, bundled(), NOW)), "unknown-root");
    assert.equal(
      await code(verify({ platform: "yubikey-piv", signing: leaf, agreement: leaf }, bundled(), NOW)),
      "platform",
    );
  });
});

describe("attestation chains recorded on a YubiKey", () => {
  const recipients = {
    82: "age1yubikey1qwsty007m06gpd0cky5ccern8v5tmg8m3n5ec7c64s9n8hzlaqrv6u3njvu",
    83: "age1yubikey1qtskfvn56ajdxnpznm6zcjcuxud77pgw7erx4ztdk9jxuarwdpxc6mnkfrp",
    84: "age1yubikey1q2t4zsl7xu2tvdqgwmt7zmtzlytf3ppyagq6y3aqw49v8fe5stncvaj0xzn",
  };
  const chain = (slot) => {
    const pem = readFileSync(
      new URL(`../../../pasejo-protocol/tests/attestation/yubikey-5.4.3-slot-${slot}.pem`, import.meta.url),
      "utf8",
    );
    return [...pem.matchAll(/-----BEGIN CERTIFICATE-----([^-]+)-----END CERTIFICATE-----/g)].map((match) =>
      match[1].replace(/\s+/g, ""),
    );
  };

  test("each slot verifies under the bundled anchors and attests its own recipient alone", async () => {
    const { attestsRecipient } = await import("../js/attestation.js");
    for (const slot of Object.keys(recipients)) {
      const attested = await verifyPiv(chain(slot), bundled(), NOW);
      assert.equal(attested.algorithm, "p256");
      assert.equal(attested.security, "strong_box");
      for (const [other, recipient] of Object.entries(recipients)) {
        assert.equal(attestsRecipient(attested, "age", recipient), other === slot, `slot ${slot} for ${other}`);
      }
    }
  });
});
