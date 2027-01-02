// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

/** worker-build --version and the build itself. */

import { args, fail, record, state } from "./shared.mjs";

record();
if (args[0] === "--version") {
  console.log(state.versions["worker-build"]);
} else if (state.buildFails) {
  fail("error: could not compile the Worker");
}
