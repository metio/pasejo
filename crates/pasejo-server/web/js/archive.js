// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

// The start of an organization archive: which server signed it. The import
// checks the signature and the content; the console checks only that the
// archive names the server key it pinned, before a file is saved.

import { equal } from "./encoding.js";
import { parsePublicKey } from "./envelope.js";

const FORMAT = "pasejo-org-export/v1";

/** How much of an archive's start may pass before its format and key are read. */
const HEADER_LIMIT = 64 * 1024;

/** The largest archive the console downloads, since a browser holds all of it in memory. */
export const ARCHIVE_LIMIT = 256 * 1024 * 1024;

/** The first two members as the server writes them: a string and an object without nesting. */
const HEADER = /^\s*\{\s*"format"\s*:\s*"([^"\\]*)"\s*,\s*"key"\s*:\s*(\{[^{}]*\})/;

export class NotAnArchive extends Error {
  constructor() {
    super("the server did not answer an archive this console knows");
    this.name = "NotAnArchive";
  }
}

export class OtherServerKey extends Error {
  constructor() {
    super("the archive names another server key than the pinned one");
    this.name = "OtherServerKey";
  }
}

/**
 * The server key named by an archive that starts with `start`, or `null`
 * while `start` ends before it.
 */
export function archiveKey(start) {
  const header = HEADER.exec(new TextDecoder().decode(start.subarray(0, HEADER_LIMIT)));
  if (header === null) {
    if (start.length >= HEADER_LIMIT) {
      throw new NotAnArchive();
    }
    return null;
  }
  const [, format, key] = header;
  if (format !== FORMAT) {
    throw new NotAnArchive();
  }
  try {
    return parsePublicKey(JSON.parse(key));
  } catch {
    throw new NotAnArchive();
  }
}

/**
 * Whether `start` begins an archive of the server whose key is `pinned`;
 * `false` while it is too short to tell. `complete` says that nothing
 * follows `start`.
 */
export function checkArchive(start, pinned, complete = false) {
  const key = archiveKey(start);
  if (key === null) {
    if (complete) {
      throw new NotAnArchive();
    }
    return false;
  }
  if (!equal(key, pinned)) {
    throw new OtherServerKey();
  }
  return true;
}
