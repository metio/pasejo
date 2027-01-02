// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

/** A run that stops: `reasons` are the lines the person reads. */
export class Refusal extends Error {
  constructor(...reasons) {
    super(reasons.join("\n"));
    this.reasons = reasons;
  }
}
