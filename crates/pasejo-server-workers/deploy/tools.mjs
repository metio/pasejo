// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * The tools of a deployment and the three programs worker-build would
 * otherwise download without checking them.
 */

import { createHash } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { dirname, join } from "node:path";
import { gunzipSync } from "node:zlib";
import { Refusal } from "./refusal.mjs";
import { which } from "./env.mjs";

/**
 * The versions this command was written against. The messages, error codes and
 * output files it reads are those of this wrangler, and esbuild and binaryen
 * are the versions this worker-build asks for.
 */
export const PINS = {
  wrangler: "4.177.0",
  "worker-build": "0.9.0",
  esbuild: "0.28.2",
  binaryen: {
    version: "133",
    archives: {
      "darwin-arm64": {
        name: "arm64-macos",
        sha256: "ad66da82ac13f163e424b1643f16c6dfcccc98b5966296b43e52d3cab04f84a8",
      },
      "linux-x64": {
        name: "x86_64-linux",
        sha256: "2dc9c7813f5375db93d96ead4b78222fcc3e2677bbb832297af4797782a37489",
      },
      "linux-arm64": {
        name: "aarch64-linux",
        sha256: "89c07ea56faf38d0fbecf36ca8ec0721756716185f265b568e133d427f299bf8",
      },
    },
  },
};

const PROGRAMS = ["git", "node", "cargo", "wrangler", "worker-build", "pasejo", "breto", "tar", "sh", "cat"];

/** What is missing or of another version than the pinned one; empty when nothing is. */
export async function toolProblems(run, path, pins) {
  const missing = PROGRAMS.filter((program) => which(program, path) === null);
  const problems = missing.map((program) => `${program} is not on PATH`);
  for (const program of ["wrangler", "worker-build"]) {
    if (missing.includes(program)) {
      continue;
    }
    const result = await run(program, ["--version"]);
    const version = /\d+\.\d+\.\d+\S*/.exec(result.stdout)?.[0];
    if (result.code !== 0 || version !== pins[program]) {
      problems.push(`${program} is ${version ?? "of an unknown version"}, this command needs ${pins[program]}`);
    }
  }
  return problems;
}

/** The esbuild wrangler brings along, whose integrity npm checked. */
function esbuild(path, platform, pins) {
  const launcher = realpathSync(which("wrangler", path));
  // breto puts a script in front of a program and a link to the program itself
  // in the directory targets beside the script's own.
  const target = join(dirname(launcher), "..", "targets", "wrangler");
  const manifest = [launcher, target].filter(existsSync).map((program) => {
    try {
      return createRequire(realpathSync(program)).resolve(`@esbuild/${platform}/package.json`);
    } catch {
      return undefined;
    }
  }).find(Boolean);
  if (manifest === undefined) {
    throw new Refusal(`the installed wrangler holds no esbuild for ${platform}`);
  }
  const { version } = JSON.parse(readFileSync(manifest, "utf8"));
  if (version !== pins.esbuild) {
    throw new Refusal(`the esbuild of wrangler is ${version}, worker-build needs ${pins.esbuild}`);
  }
  return join(dirname(manifest), "bin", "esbuild");
}

/** wasm-bindgen has to be the version of the crate the Worker is built with. */
async function wasmBindgen({ run, lockFile, cache }) {
  const version = /\[\[package\]\]\nname = "wasm-bindgen"\nversion = "([^"]+)"/.exec(
    readFileSync(lockFile, "utf8"),
  )?.[1];
  if (version === undefined) {
    throw new Refusal("Cargo.lock names no wasm-bindgen");
  }
  const root = join(cache, `wasm-bindgen-${version}`);
  const binary = join(root, "bin", "wasm-bindgen");
  if (!existsSync(binary)) {
    const result = await run("cargo", [
      "install",
      "--locked",
      "--root",
      root,
      "--version",
      `=${version}`,
      "wasm-bindgen-cli",
    ]);
    if (result.code !== 0) {
      throw new Refusal(`cargo install of wasm-bindgen-cli ${version} exited with ${result.code}`);
    }
  }
  return binary;
}

async function wasmOpt({ run, fetch, cache, platform, pins }) {
  const { version, archives } = pins.binaryen;
  const archive = archives[platform];
  if (archive === undefined) {
    throw new Refusal(`no checksum of binaryen is recorded for ${platform}`);
  }
  const root = join(cache, `binaryen-${version}-${archive.name}`);
  const binary = join(root, "bin", "wasm-opt");
  if (existsSync(binary)) {
    return binary;
  }
  const url = `https://github.com/WebAssembly/binaryen/releases/download/version_${version}/binaryen-version_${version}-${archive.name}.tar.gz`;
  let bytes;
  try {
    const response = await fetch(url);
    if (!response.ok) {
      throw new Error(`HTTP ${response.status}`);
    }
    bytes = Buffer.from(await response.arrayBuffer());
  } catch (error) {
    throw new Refusal(`${url} could not be downloaded: ${error.cause?.message ?? error.message}`);
  }
  const digest = createHash("sha256").update(bytes).digest("hex");
  if (digest !== archive.sha256) {
    throw new Refusal(`${url} has the SHA-256 ${digest} instead of ${archive.sha256}`);
  }
  // Unpacked beside its final place and renamed, so a stopped run leaves no
  // half of it behind for the next one to trust.
  const work = mkdtempSync(join(cache, "unpack-"));
  try {
    writeFileSync(join(work, "binaryen.tar"), gunzipSync(bytes));
    const result = await run("tar", ["-xf", join(work, "binaryen.tar"), "-C", work]);
    if (result.code !== 0) {
      throw new Refusal(`tar could not unpack binaryen: it exited with ${result.code}`);
    }
    rmSync(root, { recursive: true, force: true });
    renameSync(join(work, `binaryen-version_${version}`), root);
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
  return binary;
}

/**
 * The variables that make worker-build use checked programs. It downloads its
 * own when a named one does not exist, hence the last check.
 */
export async function buildBinaries({ run, fetch, path, platform, lockFile, cache, pins }) {
  mkdirSync(cache, { recursive: true });
  const binaries = {
    ESBUILD_BIN: esbuild(path, platform, pins),
    WASM_BINDGEN_BIN: await wasmBindgen({ run, lockFile, cache }),
    WASM_OPT_BIN: await wasmOpt({ run, fetch, cache, platform, pins }),
  };
  const absent = Object.entries(binaries).filter(([, file]) => !existsSync(file));
  if (absent.length > 0) {
    throw new Refusal(...absent.map(([name, file]) => `${name}: ${file} does not exist`));
  }
  return binaries;
}
