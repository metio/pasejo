// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

// The checkout page: it opens the payment provider's checkout for the
// account the page names, which the subscription's custom data carries so
// the server can let that account found an organization. The page is a
// document of its own, so the provider's script never runs in the
// console's document. The provider's script is loaded through
// `loadPaddle`, so tests drive the page without it.

import { h } from "./view.js";

/** The page's settings from the `data-` attributes the server wrote. */
export function settings(dataset) {
  return {
    provider: dataset.provider,
    token: dataset.token,
    sandbox: dataset.sandbox === "true",
    price: dataset.price,
    account: dataset.account,
    customKey: dataset.customKey,
  };
}

/**
 * The checkout page's controller. `loadPaddle` answers Paddle.js's
 * `Paddle` object; `show` renders a view tree.
 */
export class CheckoutPage {
  constructor({ t, loadPaddle, show, settings }) {
    this.t = t;
    this.loadPaddle = loadPaddle;
    this.show = show;
    this.settings = settings;
    this.state = "opening";
    this.paddle = null;
  }

  async start() {
    this.render();
    if (this.settings.provider !== "paddle") {
      this.state = "unavailable";
      this.render();
      return;
    }
    try {
      this.paddle = await this.loadPaddle();
      if (this.settings.sandbox) {
        this.paddle.Environment.set("sandbox");
      }
      this.paddle.Initialize({
        token: this.settings.token,
        eventCallback: (event) => this.event(event),
      });
    } catch {
      this.state = "unavailable";
      this.render();
      return;
    }
    this.open();
  }

  /** Opens the checkout overlay for the page's price and account. */
  open() {
    this.state = "open";
    this.paddle.Checkout.open({
      items: [{ priceId: this.settings.price, quantity: 1 }],
      customData: { [this.settings.customKey]: this.settings.account },
    });
    this.render();
  }

  /** Follows the checkout: a completed payment stays completed when the overlay closes after it. */
  event(event) {
    switch (event?.name) {
      case "checkout.completed":
        this.state = "completed";
        break;
      case "checkout.closed":
        if (this.state !== "completed") {
          this.state = "closed";
        }
        break;
      default:
        return;
    }
    this.render();
  }

  render() {
    this.show(this.view());
  }

  view() {
    const { t } = this;
    const back = h("p", {}, h("a", { href: "/console/" }, t("co-back")));
    let body;
    switch (this.state) {
      case "opening":
      case "open":
        body = [h("p", {}, t("co-opening"))];
        break;
      case "closed":
        body = [
          h("p", {}, t("co-closed")),
          h("p", {}, h("button", { type: "button", class: "primary", on: { click: () => this.open() } }, t("co-reopen"))),
          back,
        ];
        break;
      case "completed":
        body = [h("p", {}, t("co-completed")), back];
        break;
      default:
        body = [h("p", { role: "alert", class: "error" }, t("co-unavailable")), back];
    }
    return h("div", {}, h("h1", {}, t("co-title")), body);
  }
}
