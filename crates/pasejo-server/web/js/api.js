// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

// The server's HTTP API. Authenticated requests carry a proof signed with
// the device key, so a session token is useless without the key that
// claimed it.

import { concat, fromUtf8, utf8 } from "./encoding.js";
import { prove } from "./request.js";

export class ApiError extends Error {
  constructor(status, code, message, currentVersion = null, policy = null) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.code = code;
    this.currentVersion = currentVersion;
    this.policy = policy;
  }
}

/** An answer longer than the caller takes. */
export class TooLarge extends Error {
  constructor(limit) {
    super(`the answer is larger than ${limit} bytes`);
    this.name = "TooLarge";
    this.limit = limit;
  }
}

function apiError(status, bytes) {
  try {
    const body = JSON.parse(fromUtf8(bytes));
    if (typeof body?.code === "string" && typeof body.message === "string") {
      const policy = typeof body.policy === "string" ? body.policy : null;
      return new ApiError(status, body.code, body.message, body.current_version ?? null, policy);
    }
  } catch {
    // Not an error body; reported with its text below.
  }
  let text = "";
  try {
    text = fromUtf8(bytes).slice(0, 200);
  } catch {
    text = `HTTP ${status}`;
  }
  return new ApiError(status, null, text || `HTTP ${status}`);
}

export class Api {
  /**
   * `signingKey` is the device's signer as envelope.js takes it.
   * `fetch` and `now` are injectable for tests.
   */
  constructor({ base = "", signingKey, fetch = globalThis.fetch.bind(globalThis), now = () => Date.now() }) {
    this.base = base;
    this.signingKey = signingKey;
    this.fetch = fetch;
    this.now = now;
    this.session = null;
  }

  /** Sends a request and returns the response of a success; any other answer throws. */
  async send(method, path, body, { authenticated = true } = {}) {
    const bytes = body === undefined ? new Uint8Array(0) : utf8(JSON.stringify(body));
    const headers = {};
    if (body !== undefined) {
      headers["content-type"] = "application/json";
    }
    if (authenticated) {
      if (!this.session) {
        throw new ApiError(401, "unauthorized", "no session");
      }
      Object.assign(headers, await prove(method, path, this.now(), bytes, this.session.token, this.signingKey));
    }
    let response;
    try {
      response = await this.fetch(this.base + path, {
        method,
        headers,
        body: body === undefined ? undefined : bytes,
        credentials: "same-origin",
        cache: "no-store",
        redirect: "error",
      });
    } catch (error) {
      throw new ApiError(0, "unavailable", error.message);
    }
    if (!response.ok) {
      throw apiError(response.status, new Uint8Array(await response.arrayBuffer()));
    }
    return response;
  }

  async request(method, path, body, options) {
    const response = await this.send(method, path, body, options);
    const answer = new Uint8Array(await response.arrayBuffer());
    if (answer.length === 0) {
      return null;
    }
    try {
      return JSON.parse(fromUtf8(answer));
    } catch {
      throw new ApiError(response.status, "malformed", "malformed answer");
    }
  }

  /**
   * The body of a signed GET as the server sent it, in chunks. `check` gets
   * the bytes read so far, and whether they are all, until it answers `true`;
   * it throws to refuse the answer before the rest is read. A body of more
   * than `limit` bytes is `TooLarge`.
   */
  async download(path, { limit, check }) {
    const response = await this.send("GET", path);
    const reader = response.body.getReader();
    const chunks = [];
    let length = 0;
    let accepted = false;
    try {
      if (Number(response.headers.get("content-length") ?? 0) > limit) {
        throw new TooLarge(limit);
      }
      for (;;) {
        const { done, value } = await this.read(reader);
        if (!done) {
          length += value.length;
          if (length > limit) {
            throw new TooLarge(limit);
          }
          chunks.push(value);
        }
        accepted ||= check(concat(...chunks), done);
        if (done) {
          return chunks;
        }
      }
    } catch (error) {
      // Stops the transfer; a reader that already failed refuses, which changes nothing.
      await reader.cancel().catch(() => {});
      throw error;
    }
  }

  /** The next chunk of a body; a connection that breaks off reads as one that never answered. */
  async read(reader) {
    try {
      return await reader.read();
    } catch (error) {
      throw new ApiError(0, "unavailable", error.message);
    }
  }

  get(path) {
    return this.request("GET", path);
  }

  post(path, body) {
    return this.request("POST", path, body);
  }

  put(path, body) {
    return this.request("PUT", path, body);
  }

  delete(path) {
    return this.request("DELETE", path);
  }

  anonymous(method, path, body) {
    return this.request(method, path, body, { authenticated: false });
  }
}
