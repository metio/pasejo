// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

import assert from "node:assert/strict";
import { describe, test } from "node:test";
import { CheckoutPage, settings } from "../js/checkout.js";
import { translator } from "../js/i18n.js";
import { alerts, click, text } from "./tree.js";

const t = translator("en");
const ACCOUNT = "0123456789abcdef0123456789abcdef";

const DATASET = {
  provider: "paddle",
  token: "test_7d279f61a3499fed520f7cd8c08",
  sandbox: "true",
  price: "pri_01gsz8x8sawmvhz1pv30nge1ke",
  account: ACCOUNT,
  customKey: "pasejo_account",
};

/** A stand-in for Paddle.js that records what the page asks of it. */
function fakePaddle() {
  const paddle = {
    environment: null,
    initialized: null,
    opened: [],
    Environment: { set: (environment) => (paddle.environment = environment) },
    Initialize: (options) => (paddle.initialized = options),
    Checkout: { open: (options) => paddle.opened.push(options) },
    emit: (name) => paddle.initialized.eventCallback({ name }),
  };
  return paddle;
}

async function started(dataset = DATASET, loadPaddle) {
  const paddle = fakePaddle();
  let tree = null;
  const page = new CheckoutPage({
    t,
    loadPaddle: loadPaddle ?? (async () => paddle),
    show: (next) => (tree = next),
    settings: settings(dataset),
  });
  await page.start();
  return { paddle, page, view: () => tree };
}

describe("the checkout page", () => {
  test("opens Paddle's checkout for the page's price with the account in its custom data", async () => {
    const { paddle, view } = await started();
    assert.equal(paddle.environment, "sandbox");
    assert.equal(paddle.initialized.token, DATASET.token);
    assert.deepEqual(paddle.opened, [
      { items: [{ priceId: DATASET.price, quantity: 1 }], customData: { pasejo_account: ACCOUNT } },
    ]);
    assert.match(text(view()), /Opening the checkout/);
  });

  test("a live token leaves Paddle's environment alone", async () => {
    const { paddle } = await started({ ...DATASET, token: "live_7d279f61a3499fed520f7cd8c08", sandbox: "false" });
    assert.equal(paddle.environment, null);
    assert.equal(paddle.opened.length, 1);
  });

  test("a closed checkout opens again, and a completed one stays completed when it closes", async () => {
    const { paddle, view } = await started();
    paddle.emit("checkout.loaded");
    paddle.emit("checkout.closed");
    assert.match(text(view()), /closed before the payment/);
    await click(view(), "Open the checkout again");
    assert.equal(paddle.opened.length, 2);
    paddle.emit("checkout.completed");
    paddle.emit("checkout.closed");
    assert.match(text(view()), /Once the payment is recorded/);
    assert.match(text(view()), /Back to the console/);
  });

  test("a page Paddle.js does not load for, or of another provider, says so", async () => {
    const failed = await started(DATASET, () => Promise.reject(new Error("blocked")));
    assert.match(alerts(failed.view()).join(), /could not be loaded/);
    const other = await started({ ...DATASET, provider: "stripe" });
    assert.equal(other.paddle.initialized, null);
    assert.match(alerts(other.view()).join(), /could not be loaded/);
  });
});
