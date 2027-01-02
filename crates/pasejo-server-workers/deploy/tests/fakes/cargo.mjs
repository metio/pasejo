// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

/** cargo install of wasm-bindgen-cli, which writes the program it would build. */

import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { args, fail, record, state } from "./shared.mjs";

record();
if (state.cargoFails) {
  fail("error: could not compile");
}
const bin = join(args[args.indexOf("--root") + 1], "bin");
mkdirSync(bin, { recursive: true });
writeFileSync(join(bin, "wasm-bindgen"), "", { mode: 0o755 });
