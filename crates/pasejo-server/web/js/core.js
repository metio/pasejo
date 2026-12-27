// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

// The rules every pasejo client shares, compiled from
// crates/pasejo-console-core to core.wasm: the membership log's replay,
// policies, the checks of management operations and the verification of
// audit chains. Requests and answers are JSON; replayed logs and running
// verifications stay in the module behind handles. The module holds no key
// and imports nothing.

import { fromUtf8, utf8 } from "./encoding.js";

/** The membership log refuses an entry; `code` names the rule. */
export class Rejection extends Error {
  constructor(code, detail = "") {
    super(detail ? `${code}: ${detail}` : code);
    this.name = "Rejection";
    this.code = code;
    this.detail = detail;
  }
}

/** A verification failure outside the log's own rules. */
export class ProtocolError extends Error {
  constructor(code) {
    super(code);
    this.name = "ProtocolError";
    this.code = code;
  }
}

/**
 * A management operation's own checks, or the policy, refuse a change.
 * `refusal` names the check and `data` what it is about.
 */
export class Refused extends Error {
  constructor(refusal, data, message) {
    super(message);
    this.name = "Refused";
    this.refusal = refusal;
    this.data = data;
  }
}

/** The compiled module, a promise once `load` or `provide` ran. */
let compiled = null;
/** The running instance's exports, or null before `load` and after a trap. */
let running = null;

/** A log or audit verification inside one instance of the module. */
class Handle {
  constructor(kind, id, owner) {
    this.kind = kind;
    this.id = id;
    this.owner = owner;
  }
}

const collected = new FinalizationRegistry(({ kind, id, owner }) => {
  if (owner === running) {
    exchange(owner, { call: `${kind}.free`, [kind]: id });
  }
});

async function compile(source) {
  const resolved = await source;
  const module = resolved instanceof Response ? await WebAssembly.compileStreaming(resolved) : await WebAssembly.compile(resolved);
  if (WebAssembly.Module.imports(module).length !== 0) {
    throw new ProtocolError("core.wasm has imports");
  }
  return module;
}

/**
 * Uses the module from `source`: a Response, or the module's bytes. Without
 * a call, the module is fetched next to this file on first use.
 */
export function provide(source) {
  compiled = compile(source);
  running = null;
  return compiled;
}

/** Makes the module ready for `call`. A failed fetch is tried again by the next call. */
export async function load() {
  if (running !== null) {
    return;
  }
  compiled ??= compile(globalThis.fetch(new URL("./core.wasm", import.meta.url)));
  const attempt = compiled;
  let instance;
  try {
    instance = await WebAssembly.instantiate(await attempt);
  } catch (error) {
    if (compiled === attempt) {
      compiled = null;
    }
    throw error;
  }
  // Another caller may have finished first; its handles must stay valid.
  running ??= instance.exports;
}

function exchange(wasm, request) {
  const bytes = utf8(JSON.stringify(request));
  const pointer = wasm.alloc(bytes.length);
  if (pointer === 0) {
    throw new ProtocolError("core.wasm is out of memory");
  }
  new Uint8Array(wasm.memory.buffer, pointer, bytes.length).set(bytes);
  const length = wasm.call(pointer, bytes.length);
  return JSON.parse(fromUtf8(new Uint8Array(wasm.memory.buffer, wasm.answer(), length)));
}

function failure(error) {
  switch (error.kind) {
    case "rejection": {
      const rejection = new Rejection(error.code, error.detail);
      return error.seq === null ? rejection : Object.assign(rejection, { seq: error.seq });
    }
    case "refusal":
      return new Refused(error.refusal, error.data, error.message);
    default:
      return new ProtocolError(error.message);
  }
}

/**
 * Runs the call `name` with `args`, whose handles name what the module
 * holds. Throws a `Rejection`, `Refused` or `ProtocolError`. A trap ends the instance: its
 * handles are refused from then on, and `load` starts a new one.
 */
export function call(name, args = {}) {
  const wasm = running;
  if (wasm === null) {
    throw new ProtocolError("core.wasm is not running");
  }
  const request = { call: name };
  for (const [key, value] of Object.entries(args)) {
    if (value instanceof Handle && value.owner !== wasm) {
      throw new ProtocolError("the handle belongs to an ended instance of core.wasm");
    }
    request[key] = value instanceof Handle ? value.id : value;
  }
  let answer;
  try {
    answer = exchange(wasm, request);
  } catch (error) {
    if (error instanceof WebAssembly.RuntimeError) {
      running = null;
      throw new ProtocolError(`core.wasm failed: ${error.message}`);
    }
    throw error;
  }
  if (answer.error) {
    throw failure(answer.error);
  }
  return answer.ok;
}

/** `call` for the calls that answer a log: its handle, freed once it is collected. */
export function callForLog(name, args) {
  return hold(call(name, args));
}

/**
 * The handle of `id`, which the last call answered: a "log", or an "audit"
 * verification. It is freed once it is collected.
 */
export function hold(id, kind = "log") {
  const handle = new Handle(kind, id, running);
  collected.register(handle, { kind, id, owner: running });
  return handle;
}
