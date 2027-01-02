// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

/** The password store, through the pasejo command. */

/**
 * `run` is bound to the person's environment and shows what pasejo writes to
 * its standard error, such as a request to touch a hardware key.
 */
export class Store {
  #run;
  #selection;

  constructor(run, name) {
    this.#run = run;
    this.#selection = name === undefined ? [] : ["--store", name];
  }

  /**
   * The names of all entries as `{ names }`, or `{ unknown }`. Only a
   * successful list proves that an entry is missing: `secret show` exits with
   * the same code for a missing entry and an unreadable store.
   */
  async names() {
    const result = await this.#run("pasejo", ["secret", "list", ...this.#selection]);
    return result.code === 0
      ? { names: new Set(result.stdout.split("\n")) }
      : { unknown: `pasejo secret list exited with ${result.code}` };
  }

  /** The first line of an entry as `{ value }`, or `{ failure }`. */
  async read(entry) {
    const result = await this.#run("pasejo", [
      "secret",
      "show",
      "--line",
      "1",
      ...this.#selection,
      entry,
    ]);
    return result.code === 0
      ? { value: result.stdout.trim() }
      : { failure: `pasejo secret show exited with ${result.code}` };
  }

  /**
   * Adds an entry; answers null or the failure. Without `--force` pasejo
   * refuses a name that exists, so this never replaces an entry, also when
   * another run added it a moment ago.
   */
  async add(entry, value) {
    const result = await this.#run("pasejo", ["secret", "add", ...this.#selection, entry], {
      input: value,
    });
    return result.code === 0 ? null : `pasejo secret add exited with ${result.code}`;
  }
}
