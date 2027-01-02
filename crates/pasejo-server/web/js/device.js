// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

// Device records, their fingerprints and the text rules the log applies.

import { EncodingError, concat, hex, isId, sha256, unb64, utf8 } from "./encoding.js";
import { ALGORITHM } from "./composite.js";
import { parsePublicKey, publicKeyJson } from "./envelope.js";

export const MAX_LABEL_LEN = 200;
export const MAX_RECIPIENT_LEN = 2048;
/** The length of an X25519 HPKE public key, a classic browser device's. */
export const X25519_PUBLIC_KEY_LEN = 32;
/** The length of an X-Wing public key: ML-KEM-768's, then X25519's. */
export const XWING_PUBLIC_KEY_LEN = 1216;
// The bech32 human-readable parts of age's post-quantum recipients:
// mlkem768x25519 and the tagged ML-KEM-768 P-256 hybrids.
const POST_QUANTUM_AGE_PREFIXES = ["age1pq", "age1tagpq"];

// Unicode White_Space, which Rust's str::trim strips. JavaScript's trim
// also strips U+FEFF, which is no whitespace there.
const WHITE_SPACE = /^[\t\n\v\f\r \x85\xa0\u{1680}\u{2000}-\u{200a}\u{2028}\u{2029}\u{202f}\u{205f}\u{3000}]*$/u;
// Unicode general category Cc, which Rust's char::is_control matches.
const CONTROL = /[\x00-\x1f\x7f-\x9f]/u;

/** Whether `text` is empty or whitespace only, as Rust's trim sees it. */
export function blank(text) {
  return WHITE_SPACE.test(text);
}

export function hasControl(text) {
  return CONTROL.test(text);
}

/** The length of `text` in UTF-8 bytes. */
export function byteLength(text) {
  return utf8(text).length;
}

/** A device or team name: not blank, at most 200 bytes, no controls. */
export function validName(text) {
  return typeof text === "string" && !blank(text) && byteLength(text) <= 200 && !hasControl(text);
}

export function validRecipient(kind, recipient) {
  if (typeof recipient !== "string") {
    return false;
  }
  if (kind === "hpke") {
    try {
      const length = unb64(recipient).length;
      return length === X25519_PUBLIC_KEY_LEN || length === XWING_PUBLIC_KEY_LEN;
    } catch {
      return false;
    }
  }
  if (kind === "age") {
    return (
      recipient.length > 0 &&
      recipient.length <= MAX_RECIPIENT_LEN &&
      /^[\x20-\x7e]*$/.test(recipient) &&
      (recipient.startsWith("age1") || recipient.startsWith("ssh-"))
    );
  }
  return false;
}

/**
 * Whether wrappings to `recipient` resist a quantum computer, as
 * `pasejo_protocol::device::post_quantum` decides: an HPKE device holds an
 * X-Wing key, an age device a post-quantum age recipient.
 */
export function postQuantum(kind, recipient) {
  if (kind === "hpke") {
    try {
      return unb64(recipient).length === XWING_PUBLIC_KEY_LEN;
    } catch {
      return false;
    }
  }
  if (kind === "age") {
    const separator = recipient.lastIndexOf("1");
    // ASCII case folding, as Rust's eq_ignore_ascii_case.
    const hrp = recipient.slice(0, Math.max(separator, 0)).replace(/[A-Z]/g, (letter) => letter.toLowerCase());
    return separator !== -1 && POST_QUANTUM_AGE_PREFIXES.includes(hrp);
  }
  return false;
}

/** Whether the record's label and recipient are acceptable. */
export function validRecord(record) {
  return (
    !blank(record.label) &&
    byteLength(record.label) <= MAX_LABEL_LEN &&
    !hasControl(record.label) &&
    validRecipient(record.kind, record.recipient)
  );
}

/**
 * Parses a device record from its JSON form. The signing key is the
 * composite key's bytes; whether they form a valid key is the log's check
 * (`checkPublicKey`), as the Rust implementation validates records there.
 */
export function parseRecord(value) {
  if (typeof value !== "object" || value === null) {
    throw new EncodingError("device record");
  }
  const { id, user, kind, recipient, signing_key: signingKey, label } = value;
  if (!isId(id) || !isId(user) || (kind !== "age" && kind !== "hpke")) {
    throw new EncodingError("device record");
  }
  if (typeof recipient !== "string" || typeof label !== "string") {
    throw new EncodingError("device record");
  }
  return {
    id,
    user,
    kind,
    recipient,
    signingKey: parsePublicKey(signingKey, "signing key"),
    label,
    protection: PROTECTIONS.has(value.protection) ? value.protection : undefined,
    attestation: parseAttestation(value.attestation),
  };
}

/** The wire form of a parsed device record. */
export function recordJson(record) {
  return {
    id: record.id,
    user: record.user,
    kind: record.kind,
    recipient: record.recipient,
    signing_key: publicKeyJson(record.signingKey),
    label: record.label,
    ...(record.protection === undefined ? {} : { protection: record.protection }),
    ...(record.attestation === undefined ? {} : { attestation: record.attestation }),
  };
}

/**
 * The hardware attestation a record carries, as `pasejo_protocol::attestation::DeviceAttestation`
 * reads it. The console keeps it so a record it signs again still carries
 * it; the server checks the chains.
 */
export function parseAttestation(value) {
  if (value === undefined || value === null) {
    return undefined;
  }
  const strings = (list) => Array.isArray(list) && list.every((item) => typeof item === "string");
  if (typeof value !== "object" || typeof value.platform !== "string" || !strings(value.signing) || !strings(value.agreement)) {
    throw new EncodingError("device attestation");
  }
  return { platform: value.platform, signing: [...value.signing], agreement: [...value.agreement] };
}

/**
 * The protections a device declares when it enrolls. A record declaring
 * none, or one this console does not know, counts as the weakest.
 */
export const PROTECTIONS = new Set(["file", "passphrase", "sealed", "hardware", "browser", "machine", "paper"]);

function groups(hash) {
  const text = hex(hash.subarray(0, 20));
  return text.match(/.{8}/g).join(" ");
}

/**
 * The fingerprint people compare before approving a device: SHA-256 over
 * kind, recipient, the signing key's algorithm and its bytes, separated by
 * zero bytes.
 */
export async function fingerprint(kind, recipient, signingKey) {
  return groups(await digest(kind, recipient, signingKey));
}

function digest(kind, recipient, signingKey) {
  const zero = new Uint8Array([0]);
  return sha256(concat(utf8(kind), zero, utf8(recipient), zero, utf8(ALGORITHM), zero, signingKey));
}

export function recordFingerprint(record) {
  return fingerprint(record.kind, record.recipient, record.signingKey);
}

// Crockford's base32 alphabet: no I, L, O or U.
const CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/** The 16 characters of an approval code, five bits each. */
function codeCharacters(hash) {
  let bits = 0n;
  for (const byte of hash.subarray(0, 10)) {
    bits = (bits << 8n) | BigInt(byte);
  }
  return Array.from({ length: 16 }, (_, index) => CROCKFORD[Number((bits >> BigInt(75 - 5 * index)) & 31n)]).join("");
}

/**
 * The first 10 bytes of the record's fingerprint in Crockford's base32, as
 * four groups of four characters: what a person types instead of the
 * fingerprint.
 */
export async function approvalCode(record) {
  return codeCharacters(await digest(record.kind, record.recipient, record.signingKey))
    .match(/.{4}/g)
    .join("-");
}

/**
 * Whether `typed` is the whole fingerprint or the whole approval code of
 * `record`, computed here from its keys. Spacing and case do not count, nor
 * do dashes and look-alike characters in a code.
 */
export async function confirmedBy(typed, record) {
  const hash = await digest(record.kind, record.recipient, record.signingKey);
  const compact = typed.replace(/\s+/g, "");
  if (compact.toLowerCase() === groups(hash).replaceAll(" ", "")) {
    return true;
  }
  const code = compact.replaceAll("-", "").toUpperCase().replaceAll("O", "0").replace(/[IL]/g, "1");
  return code === codeCharacters(hash);
}

/** A device digest, base64url on the wire, as the 64 hexadecimal digits people read and type. */
export function digestText(digest) {
  return hex(unb64(digest));
}

/** The fingerprint of an organization: its genesis hash, grouped. */
export function orgFingerprint(genesisHash) {
  return groups(genesisHash);
}

/** The device identifier under which the recovery recipient is wrapped. */
export async function recoveryId(recipient) {
  const hash = await sha256(concat(utf8("pasejo recovery v1"), new Uint8Array([0]), utf8(recipient)));
  return hex(hash.subarray(0, 16));
}
