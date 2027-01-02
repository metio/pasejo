// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

/** breto run --dir DIR stacks output STACK NAME over the stacks in the state. */

import { args, fail, record, state } from "./shared.mjs";

record();
const [, , , , , stack, name] = args;
const outputs = state.stacks[stack];
if (outputs === undefined) {
  fail(`[ERROR] ${stack} is no stack`, 2);
}
if (!(name in outputs)) {
  fail(`Error: Output "${name}" not found`);
}
process.stdout.write(outputs[name]);
