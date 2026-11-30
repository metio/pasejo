// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

// Starts the passkey page.

import { chooseLanguage, translator } from "./i18n.js";
import { PasskeyPage, settings } from "./passkey.js";
import { mount } from "./view.js";

const t = translator(chooseLanguage(navigator.languages));
document.documentElement.lang = t.language;
document.title = t("pk-page-title");
const root = document.getElementById("passkey");

// The browser parses the server's JSON options and serializes its answer
// with the WebAuthn Level 3 JSON methods.
const credentials =
  globalThis.PublicKeyCredential?.parseCreationOptionsFromJSON && navigator.credentials
    ? {
        async create(options) {
          const publicKey = PublicKeyCredential.parseCreationOptionsFromJSON(options);
          return (await navigator.credentials.create({ publicKey })).toJSON();
        },
        async get(options) {
          const publicKey = PublicKeyCredential.parseRequestOptionsFromJSON(options);
          return (await navigator.credentials.get({ publicKey })).toJSON();
        },
      }
    : null;

new PasskeyPage({
  t,
  fetch: (...args) => fetch(...args),
  credentials,
  navigate: (location) => window.location.assign(location),
  show: (tree) => mount(root, tree, document),
  settings: settings(root.dataset),
}).start();
