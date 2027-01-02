// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

// Saves bytes as a file through the browser's own download.

/** How long the browser gets to read a file before its URL is released. */
const URL_LIFETIME = 60_000;

/**
 * A function saving byte chunks as a JSON file under a name. `document`,
 * `URL` and `schedule` are the page's.
 */
export function saver(document, URL, schedule = (step, ms) => setTimeout(step, ms)) {
  return (name, chunks) => {
    const url = URL.createObjectURL(new Blob(chunks, { type: "application/json" }));
    const link = document.createElement("a");
    link.href = url;
    link.download = name;
    link.click();
    schedule(() => URL.revokeObjectURL(url), URL_LIFETIME);
  };
}
