// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

import assert from "node:assert/strict";
import { describe, test } from "node:test";
import { Api, ApiError, TooLarge } from "../js/api.js";
import { NotAnArchive, OtherServerKey, archiveKey, checkArchive } from "../js/archive.js";
import { signerOf } from "../js/devicekeys.js";
import { concat, fromUtf8, unb64, utf8 } from "../js/encoding.js";
import { saver } from "../js/save.js";
import { vectors } from "./helpers.js";
import { archiveOf, browserDevice } from "./server.js";

const KEY = vectors.audit.server_key;
const PINNED = unb64(KEY.key);
const OTHER = Uint8Array.from(PINNED, (byte) => byte ^ 1);
const text = archiveOf(KEY);
const bytes = utf8(text);
const headerEnd = text.indexOf("}") + 1;

describe("an archive's start", () => {
  test("names its key from the first byte that completes it", () => {
    for (let end = 0; end < headerEnd; end += 1) {
      assert.equal(archiveKey(bytes.subarray(0, end)), null, String(end));
    }
    assert.deepEqual(archiveKey(bytes.subarray(0, headerEnd)), PINNED);
    assert.deepEqual(archiveKey(bytes), PINNED);
    assert.deepEqual(archiveKey(utf8(` { "format" : "pasejo-org-export/v1" ,\n "key" : ${JSON.stringify(KEY)} `)), PINNED);
  });

  test("is refused for another format, another key and anything else", () => {
    for (const start of [
      archiveOf(KEY, "pasejo-org-export/v2"),
      archiveOf({ algorithm: "ed25519", key: KEY.key }),
      archiveOf({ algorithm: KEY.algorithm, key: "?" }),
      `${" ".repeat(64 * 1024)}${text}`,
      "<".repeat(64 * 1024),
    ]) {
      assert.throws(() => checkArchive(utf8(start), PINNED), NotAnArchive);
    }
    assert.throws(() => checkArchive(bytes, OTHER), OtherServerKey);
    for (const whole of ["", "<html>", "null", text.slice(0, headerEnd - 1), `{"key":${JSON.stringify(KEY)},"format":"pasejo-org-export/v1"}`]) {
      assert.equal(checkArchive(utf8(whole), PINNED), false);
      assert.throws(() => checkArchive(utf8(whole), PINNED, true), NotAnArchive);
    }
    assert.equal(checkArchive(bytes, PINNED), true);
  });
});

describe("a download", () => {
  /** Downloads a body of `chunks`; `cancelled` tells whether the rest was refused. */
  async function download(chunks, { limit = 1_000_000, check = (start, done) => checkArchive(start, PINNED, done), headers = {}, fails = false } = {}) {
    const outcome = { pulled: 0, cancelled: false };
    const body = new ReadableStream(
      {
        pull(controller) {
          if (outcome.pulled < chunks.length) {
            controller.enqueue(chunks[outcome.pulled]);
            outcome.pulled += 1;
          } else if (fails) {
            controller.error(new Error("connection reset"));
          } else {
            controller.close();
          }
        },
        cancel() {
          outcome.cancelled = true;
        },
      },
      { highWaterMark: 0 },
    );
    const api = new Api({ signingKey: signerOf(await browserDevice()), fetch: async () => new Response(body, { headers }) });
    api.session = { token: "token" };
    try {
      outcome.chunks = await api.download("/export", { limit, check });
    } catch (error) {
      outcome.error = error;
    }
    return outcome;
  }

  test("hands on the bytes as sent, wherever the start is split", async () => {
    for (const at of [1, 12, headerEnd - 1, headerEnd, bytes.length - 1]) {
      const { chunks } = await download([bytes.subarray(0, at), bytes.subarray(at)]);
      assert.equal(fromUtf8(concat(...chunks)), text);
    }
  });

  test("stops at a refused start before the rest is read", async () => {
    const other = utf8(archiveOf({ ...KEY, key: vectors.audit.server_key.key.replace(/^./, (first) => (first === "A" ? "B" : "A")) }));
    const { error, pulled, cancelled } = await download([other, bytes, bytes]);
    assert.ok(error instanceof OtherServerKey);
    assert.deepEqual([pulled, cancelled], [1, true]);
  });

  test("stops at the limit, announced or not", async () => {
    const announced = await download([bytes], { limit: 10, headers: { "content-length": "11" } });
    assert.ok(announced.error instanceof TooLarge);
    assert.deepEqual([announced.pulled, announced.cancelled, announced.error.limit], [0, true, 10]);
    const counted = await download([bytes, bytes, bytes], { limit: bytes.length * 2 - 1 });
    assert.ok(counted.error instanceof TooLarge);
    assert.deepEqual([counted.pulled, counted.cancelled], [2, true]);
    assert.equal((await download([bytes], { limit: bytes.length })).chunks.length, 1);
  });

  test("that breaks off or ends early is no archive", async () => {
    const broken = await download([bytes], { fails: true });
    assert.ok(broken.error instanceof ApiError);
    assert.deepEqual([broken.error.status, broken.error.code], [0, "unavailable"]);
    assert.ok((await download([])).error instanceof NotAnArchive);
  });
});

test("a saved file is a download whose URL is released later", async () => {
  const link = { clicked: 0, click: () => (link.clicked += 1) };
  const released = [];
  let blob = null;
  let later = null;
  const URL = {
    createObjectURL: (value) => {
      blob = value;
      return "blob:1";
    },
    revokeObjectURL: (url) => released.push(url),
  };
  saver({ createElement: () => link }, URL, (step, ms) => (later = { step, ms }))("pasejo-1.json", [utf8("ab"), utf8("c")]);
  assert.deepEqual([link.href, link.download, link.clicked], ["blob:1", "pasejo-1.json", 1]);
  assert.equal(blob.type, "application/json");
  assert.equal(await blob.text(), "abc");
  assert.deepEqual(released, []);
  assert.equal(later.ms, 60_000);
  later.step();
  assert.deepEqual(released, ["blob:1"]);
});
