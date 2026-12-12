// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

// Starts the checkout page.

import { CheckoutPage, settings } from "./checkout.js";
import { chooseLanguage, translator } from "./i18n.js";
import { mount } from "./view.js";

/** Paddle.js version 2, which Paddle serves only from its CDN. */
const PADDLE_JS = "https://cdn.paddle.com/paddle/v2/paddle.js";

const t = translator(chooseLanguage(navigator.languages));
document.documentElement.lang = t.language;
document.title = t("co-page-title");
const root = document.getElementById("checkout");

const loadPaddle = () =>
  new Promise((resolve, reject) => {
    const script = document.createElement("script");
    script.src = PADDLE_JS;
    script.addEventListener("load", () => (globalThis.Paddle ? resolve(globalThis.Paddle) : reject(new Error("no Paddle"))));
    script.addEventListener("error", () => reject(new Error("Paddle.js did not load")));
    document.head.append(script);
  });

new CheckoutPage({
  t,
  loadPaddle,
  show: (tree) => mount(root, tree, document),
  settings: settings(root.dataset),
}).start();
