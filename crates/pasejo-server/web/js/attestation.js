// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

// The port of crates/pasejo-protocol/src/attestation.rs and its
// `requirement` module: verifying a device's hardware attestation against
// bundled anchors and checking it against the organization's
// `attestation_required` and `attestation_boot_keys`, so the console
// refuses to approve a device the organization would not admit.
// tests/vectors.test.js pins it to the Rust implementation through the
// `attestation` vectors.

import { concat, hex, sha256, unb64, utf8 } from "./encoding.js";
import { GOOGLE, REVOKED, YUBICO_PIV } from "./anchors.js";
import { ECDSA_PUBLIC_KEY_LEN, PUBLIC_KEY_LEN } from "./composite.js";
import { XWING_PUBLIC_KEY_LEN } from "./device.js";

export const MAX_CHAIN = 8;
export const MAX_CERTIFICATE = 4096;
export const MAX_BOOT_KEYS = 32;
/** Mirrors `requirement::XWING_BINDING_LABEL`. */
const XWING_BINDING_LABEL = "pasejo x-wing attestation v1";
/** The length of the ML-KEM-768 key an X-Wing public key starts with. */
const MLKEM_PUBLIC_KEY_LEN = 1184;

const KEY_DESCRIPTION = "1.3.6.1.4.1.11129.2.1.17";
const PIV_POLICY = "1.3.6.1.4.1.41482.3.8";
const ECDSA_SHA256 = "1.2.840.10045.4.3.2";
const ECDSA_SHA384 = "1.2.840.10045.4.3.3";
const RSA_SHA256 = "1.2.840.113549.1.1.11";
const EC_PUBLIC_KEY = "1.2.840.10045.2.1";
const RSA_ENCRYPTION = "1.2.840.113549.1.1.1";
const P256 = "1.2.840.10045.3.1.7";
const P384 = "1.3.132.0.34";
const ED25519 = "1.3.101.112";
const X25519 = "1.3.101.110";

const UNIVERSAL = 0;
const CONTEXT = 2;

/** Security levels in the order `SecurityLevel` derives. */
const LEVELS = ["software", "trusted_environment", "strong_box"];
const BOOT_STATES = ["verified", "self_signed", "unverified", "failed"];

/** Why a chain does not verify; `code` names the `AttestationError` variant. */
export class AttestationError extends Error {
  constructor(code, index) {
    super(index === undefined ? code : `${code} ${index}`);
    this.code = code;
    this.index = index;
  }
}

/** Standard base64 with padding, as the chains carry certificates. */
function base64(text) {
  if (typeof text !== "string" || !/^[A-Za-z0-9+/]*={0,2}$/.test(text) || text.length % 4 !== 0) {
    throw new Error("base64");
  }
  return Uint8Array.from(atob(text), (character) => character.charCodeAt(0));
}

/**
 * One DER element at `offset`: class, constructed bit, tag number, the
 * content's bounds and where the element ends. High tag numbers are read,
 * which the key description's authorization lists use.
 */
function element(bytes, offset = 0, limit = bytes.length) {
  let position = offset;
  if (position >= limit) {
    return null;
  }
  const first = bytes[position++];
  let number = first & 0x1f;
  if (number === 0x1f) {
    number = 0;
    for (;;) {
      if (position >= limit) {
        return null;
      }
      const byte = bytes[position++];
      number = number * 128 + (byte & 0x7f);
      if (number > 0xffffffff) {
        return null;
      }
      if ((byte & 0x80) === 0) {
        break;
      }
    }
  }
  if (position >= limit) {
    return null;
  }
  let length = bytes[position++];
  if (length & 0x80) {
    const count = length & 0x7f;
    if (count === 0 || count > 4) {
      return null;
    }
    length = 0;
    for (let index = 0; index < count; index++) {
      if (position >= limit) {
        return null;
      }
      length = length * 256 + bytes[position++];
    }
  }
  if (limit - position < length) {
    return null;
  }
  return {
    cls: first >> 6,
    constructed: (first & 0x20) !== 0,
    number,
    start: offset,
    content: position,
    end: position + length,
  };
}

/** The elements inside `outer`, in order, or null when one does not parse. */
function children(bytes, outer) {
  const list = [];
  let offset = outer.content;
  while (offset < outer.end) {
    const item = element(bytes, offset, outer.end);
    if (item === null) {
      return null;
    }
    list.push(item);
    offset = item.end;
  }
  return list;
}

const content = (bytes, item) => bytes.subarray(item.content, item.end);
const whole = (bytes, item) => bytes.subarray(item.start, item.end);
const universal = (item, number) => item.cls === UNIVERSAL && item.number === number;

function oid(bytes) {
  if (bytes.length === 0) {
    return null;
  }
  const arcs = [];
  let value = 0n;
  for (const byte of bytes) {
    value = (value << 7n) | BigInt(byte & 0x7f);
    if ((byte & 0x80) === 0) {
      arcs.push(value);
      value = 0n;
    }
  }
  const first = arcs.shift();
  const head = first < 40n ? [0n, first] : first < 80n ? [1n, first - 40n] : [2n, first - 80n];
  return [...head, ...arcs].join(".");
}

function time(bytes, item) {
  const text = String.fromCharCode(...content(bytes, item));
  const match = universal(item, 23)
    ? /^(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})Z$/.exec(text)
    : universal(item, 24)
      ? /^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})Z$/.exec(text)
      : null;
  if (match === null) {
    return null;
  }
  let year = Number(match[1]);
  if (universal(item, 23)) {
    year += year < 50 ? 2000 : 1900;
  }
  const [month, day, hour, minute, second] = match.slice(2).map(Number);
  const date = new Date(0);
  date.setUTCFullYear(year, month - 1, day);
  date.setUTCHours(hour, minute, second, 0);
  return Math.floor(date.getTime() / 1000);
}

/** The parts of an X.509 certificate this verifier reads, or null. */
export function parseCertificate(der) {
  const outer = element(der);
  if (outer === null || outer.end !== der.length || !universal(outer, 16)) {
    return null;
  }
  const parts = children(der, outer);
  if (parts === null || parts.length !== 3 || !universal(parts[0], 16) || !universal(parts[2], 3)) {
    return null;
  }
  const signatureAlgorithm = children(der, parts[1]);
  const fields = children(der, parts[0]);
  if (signatureAlgorithm === null || fields === null) {
    return null;
  }
  let index = fields[0]?.cls === CONTEXT && fields[0].number === 0 ? 1 : 0;
  const [serial, , , validity, , spki] = fields.slice(index, index + 6);
  if (!serial || !validity || !spki) {
    return null;
  }
  index += 6;
  const dates = children(der, validity);
  const keyParts = children(der, spki);
  if (dates === null || dates.length !== 2 || keyParts === null || keyParts.length !== 2) {
    return null;
  }
  const algorithm = children(der, keyParts[0]);
  if (algorithm === null || algorithm.length === 0) {
    return null;
  }
  const extensions = new Map();
  for (const field of fields.slice(index)) {
    if (field.cls === CONTEXT && field.number === 3) {
      const list = children(der, field);
      const sequence = list?.[0] && children(der, list[0]);
      if (!sequence) {
        return null;
      }
      for (const extension of sequence) {
        const items = children(der, extension);
        if (items === null || items.length < 2) {
          return null;
        }
        extensions.set(oid(content(der, items[0])), content(der, items[items.length - 1]));
      }
    }
  }
  const signature = content(der, parts[2]);
  const key = content(der, keyParts[1]);
  return {
    tbs: whole(der, parts[0]),
    signatureAlgorithm: oid(content(der, signatureAlgorithm[0])),
    signature: signature.subarray(1),
    serial: content(der, serial),
    notBefore: time(der, dates[0]),
    notAfter: time(der, dates[1]),
    spki: whole(der, spki),
    keyAlgorithm: oid(content(der, algorithm[0])),
    curve: algorithm[1] && universal(algorithm[1], 6) ? oid(content(der, algorithm[1])) : null,
    key: key.subarray(1),
    extensions,
  };
}

/** A serial number as Google's revocation list writes it. */
function serialText(bytes) {
  const trimmed = hex(bytes).replace(/^0+/, "");
  return trimmed === "" ? "0" : trimmed;
}

/** An ECDSA signature in DER as the fixed-width `r || s` WebCrypto reads. */
function rawSignature(der, size) {
  const outer = element(der);
  const parts = outer && outer.end === der.length && children(der, outer);
  if (!parts || parts.length !== 2) {
    return null;
  }
  const out = new Uint8Array(size * 2);
  for (const [position, part] of parts.entries()) {
    let value = content(der, part);
    while (value.length > size && value[0] === 0) {
      value = value.subarray(1);
    }
    if (value.length > size) {
      return null;
    }
    out.set(value, position * size + size - value.length);
  }
  return out;
}

async function signedBy(certificate, issuer) {
  const subtle = globalThis.crypto.subtle;
  const algorithm = certificate.signatureAlgorithm;
  try {
    if ((algorithm === ECDSA_SHA256 || algorithm === ECDSA_SHA384) && issuer.keyAlgorithm === EC_PUBLIC_KEY) {
      const curve = { [P256]: ["P-256", 32], [P384]: ["P-384", 48] }[issuer.curve];
      if (!curve) {
        return false;
      }
      const signature = rawSignature(certificate.signature, curve[1]);
      if (signature === null) {
        return false;
      }
      const key = await subtle.importKey("spki", issuer.spki, { name: "ECDSA", namedCurve: curve[0] }, false, ["verify"]);
      const hash = algorithm === ECDSA_SHA256 ? "SHA-256" : "SHA-384";
      return await subtle.verify({ name: "ECDSA", hash }, key, signature, certificate.tbs);
    }
    if (algorithm === RSA_SHA256 && issuer.keyAlgorithm === RSA_ENCRYPTION) {
      const key = await subtle.importKey("spki", issuer.spki, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, [
        "verify",
      ]);
      return await subtle.verify("RSASSA-PKCS1-v1_5", key, certificate.signature, certificate.tbs);
    }
  } catch {
    return false;
  }
  return false;
}

/**
 * Trust anchors as `Anchors` holds them: the SPKIs of Google's roots, the
 * revoked serials, and Yubico's PIV anchor certificates. Each list takes
 * base64 DER certificates.
 */
export function anchors(google, yubico, revoked) {
  const parse = (list) =>
    list.map((text) => parseCertificate(base64(text))).filter((certificate) => certificate !== null);
  return {
    roots: parse(google).map((certificate) => hex(certificate.spki)),
    yubico: parse(yubico),
    revoked: new Set(revoked.map((serial) => serial.toLowerCase())),
  };
}

/** The anchors bundled with this console, which age with the server. */
export const bundled = () => anchors(GOOGLE, YUBICO_PIV, REVOKED);

function certificates(chain) {
  if (!Array.isArray(chain) || chain.length === 0 || chain.length > MAX_CHAIN) {
    throw new AttestationError("shape");
  }
  return chain.map((text, index) => {
    let der;
    try {
      der = base64(text);
    } catch {
      throw new AttestationError("encoding", index);
    }
    if (der.length > MAX_CERTIFICATE) {
      throw new AttestationError("shape");
    }
    const certificate = parseCertificate(der);
    if (certificate === null) {
      throw new AttestationError("encoding", index);
    }
    return certificate;
  });
}

const validAt = (certificate, now) =>
  certificate.notBefore !== null &&
  certificate.notAfter !== null &&
  certificate.notBefore <= now &&
  now <= certificate.notAfter;

function keyAlgorithm(certificate) {
  if (certificate.keyAlgorithm === ED25519) {
    return "ed25519";
  }
  if (certificate.keyAlgorithm === X25519) {
    return "x25519";
  }
  if (certificate.keyAlgorithm === EC_PUBLIC_KEY && certificate.curve === P256) {
    return "p256";
  }
  return certificate.keyAlgorithm === EC_PUBLIC_KEY && certificate.curve === P384 ? "p384" : "other";
}

function small(bytes, item) {
  const value = content(bytes, item);
  if (value.length === 0 || value.length > 6 || value[0] & 0x80) {
    return null;
  }
  return value.reduce((total, byte) => total * 256 + byte, 0);
}

function securityLevel(bytes, item) {
  const value = universal(item, 10) ? small(bytes, item) : null;
  return value !== null && value < LEVELS.length ? value : null;
}

/** Mirrors `parse_key_description`. */
function parseKeyDescription(bytes) {
  const malformed = () => new AttestationError("key-description");
  const sequence = element(bytes);
  if (sequence === null || sequence.end !== bytes.length || !universal(sequence, 16)) {
    throw malformed();
  }
  const fields = children(bytes, sequence);
  if (fields === null || fields.length < 8) {
    throw malformed();
  }
  const attestationLevel = securityLevel(bytes, fields[1]);
  const keyStoreLevel = securityLevel(bytes, fields[3]);
  if (attestationLevel === null || keyStoreLevel === null || !universal(fields[4], 4)) {
    throw malformed();
  }
  const hardware = children(bytes, fields[7]);
  if (hardware === null) {
    throw malformed();
  }
  const tagged = (number) => {
    const item = hardware.find((candidate) => candidate.cls === CONTEXT && candidate.number === number);
    return item ? element(bytes, item.content, item.end) : null;
  };
  const security = Math.min(attestationLevel, keyStoreLevel);
  if (security > 0) {
    const origin = tagged(702);
    const value = origin === null ? null : small(bytes, origin);
    if (value === null) {
      throw malformed();
    }
    if (value !== 0) {
      throw new AttestationError("imported");
    }
  }
  let rootOfTrust = null;
  const root = tagged(704);
  if (root !== null) {
    const parts = children(bytes, root);
    if (parts === null || parts.length < 3) {
      throw malformed();
    }
    const state = small(bytes, parts[2]);
    if (state === null || state >= BOOT_STATES.length) {
      throw malformed();
    }
    const locked = content(bytes, parts[1]);
    rootOfTrust = {
      bootKey: content(bytes, parts[0]).slice(),
      locked: locked.length === 1 && locked[0] === 0xff,
      state: BOOT_STATES[state],
    };
  }
  return { security, challenge: content(bytes, fields[4]).slice(), rootOfTrust };
}

/** Mirrors `verify_android`; resolves an `Attested` or rejects with an `AttestationError`. */
export async function verifyAndroid(chain, trust, now) {
  const list = certificates(chain);
  if (!trust.roots.includes(hex(list[list.length - 1].spki))) {
    throw new AttestationError("unknown-root");
  }
  for (const [index, certificate] of list.entries()) {
    if (!validAt(certificate, now)) {
      throw new AttestationError("expired", index);
    }
    if (trust.revoked.has(serialText(certificate.serial))) {
      throw new AttestationError("revoked", index);
    }
    if (!(await signedBy(certificate, list[index + 1] ?? certificate))) {
      throw new AttestationError("signature", index);
    }
    if (index > 0 && certificate.extensions.has(KEY_DESCRIPTION)) {
      throw new AttestationError("misplaced-key-description");
    }
  }
  const leaf = list[0];
  const description = leaf.extensions.get(KEY_DESCRIPTION);
  if (description === undefined) {
    throw new AttestationError("key-description");
  }
  const attested = parseKeyDescription(description);
  return { ...attested, security: LEVELS[attested.security], algorithm: keyAlgorithm(leaf), key: leaf.key.slice() };
}

/** Mirrors `verify_piv`. */
export async function verifyPiv(chain, trust, now) {
  const list = certificates(chain);
  for (const [index, certificate] of list.entries()) {
    if (!validAt(certificate, now)) {
      throw new AttestationError("expired", index);
    }
    const issuer = list[index + 1];
    if (issuer !== undefined) {
      if (!(await signedBy(certificate, issuer))) {
        throw new AttestationError("signature", index);
      }
    } else {
      let anchored = false;
      for (const anchor of trust.yubico) {
        if (validAt(anchor, now) && (await signedBy(certificate, anchor))) {
          anchored = true;
          break;
        }
      }
      if (!anchored) {
        throw new AttestationError("unknown-root");
      }
    }
  }
  const leaf = list[0];
  if (leaf.extensions.get(PIV_POLICY)?.length !== 2) {
    throw new AttestationError("not-piv");
  }
  return { security: "strong_box", algorithm: keyAlgorithm(leaf), key: leaf.key.slice(), challenge: new Uint8Array(), rootOfTrust: null };
}

/** Mirrors `verify`: the signing key's attestation (null for `yubikey-piv`) and the agreement key's. */
export async function verify(attestation, trust, now) {
  if (attestation.platform === "android") {
    return {
      signing: await verifyAndroid(attestation.signing, trust, now),
      agreement: await verifyAndroid(attestation.agreement, trust, now),
    };
  }
  if (attestation.platform === "yubikey-piv" && attestation.signing.length === 0) {
    return { signing: null, agreement: await verifyPiv(attestation.agreement, trust, now) };
  }
  throw new AttestationError("platform");
}

const BECH32 = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";

function polymod(values) {
  const generators = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
  let check = 1;
  for (const value of values) {
    const top = check >>> 25;
    check = ((check & 0x1ffffff) << 5) ^ value;
    for (let bit = 0; bit < 5; bit++) {
      if ((top >>> bit) & 1) {
        check ^= generators[bit];
      }
    }
  }
  return check >>> 0;
}

/** The human-readable part and data of a bech32 string, or null. */
function bech32(text) {
  if (text !== text.toLowerCase() && text !== text.toUpperCase()) {
    return null;
  }
  const lower = text.toLowerCase();
  const separator = lower.lastIndexOf("1");
  if (separator < 1 || lower.length - separator < 7) {
    return null;
  }
  const hrp = lower.slice(0, separator);
  const values = [];
  for (const character of lower.slice(separator + 1)) {
    const value = BECH32.indexOf(character);
    if (value < 0) {
      return null;
    }
    values.push(value);
  }
  const expanded = [...hrp].map((c) => c.charCodeAt(0) >> 5).concat([0], [...hrp].map((c) => c.charCodeAt(0) & 31));
  if (polymod([...expanded, ...values]) !== 1) {
    return null;
  }
  const bytes = [];
  let buffer = 0;
  let bits = 0;
  for (const value of values.slice(0, -6)) {
    buffer = (buffer << 5) | value;
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      bytes.push((buffer >> bits) & 0xff);
    }
  }
  if (bits >= 5 || (buffer & ((1 << bits) - 1)) !== 0) {
    return null;
  }
  return { hrp, data: Uint8Array.from(bytes) };
}

/** Mirrors `device::agreement_key`. */
function agreementKey(kind, recipient) {
  if (kind === "hpke") {
    try {
      const bytes = unb64(recipient);
      return bytes.length === 32 ? bytes : null;
    } catch {
      return null;
    }
  }
  const decoded = bech32(recipient);
  return decoded && decoded.hrp === "age" && decoded.data.length === 32 ? decoded.data : null;
}

/** Mirrors `device::xwing_halves`: the ML-KEM-768 and X25519 halves, or null. */
function xwingHalves(kind, recipient) {
  let key;
  if (kind === "hpke") {
    try {
      key = unb64(recipient);
    } catch {
      return null;
    }
  } else {
    const decoded = bech32(recipient);
    if (decoded === null || decoded.hrp !== "age1pq") {
      return null;
    }
    key = decoded.data;
  }
  if (key.length !== XWING_PUBLIC_KEY_LEN) {
    return null;
  }
  return { mlkem: key.subarray(0, MLKEM_PUBLIC_KEY_LEN), x25519: key.subarray(MLKEM_PUBLIC_KEY_LEN) };
}

/** Mirrors `requirement::xwing_challenge`. */
function xwingChallenge(mlkem) {
  return sha256(concat(utf8(XWING_BINDING_LABEL), new Uint8Array([0]), mlkem));
}

/**
 * Whether a P-256 point in SEC1 form (`attested`, compressed or not) is the
 * compressed point of an `age1yubikey` recipient: same x coordinate and the
 * parity of y the prefix names.
 */
function samePoint(compressed, attested) {
  if (compressed.length !== 33 || (compressed[0] !== 2 && compressed[0] !== 3)) {
    return false;
  }
  const x = compressed.subarray(1);
  if (attested.length === 33) {
    return attested.every((byte, index) => byte === compressed[index]);
  }
  if (attested.length !== 65 || attested[0] !== 4) {
    return false;
  }
  const parity = attested[64] & 1 ? 3 : 2;
  return parity === compressed[0] && x.every((byte, index) => byte === attested[1 + index]);
}

/** Mirrors `requirement::attests_recipient`. */
export function attestsRecipient(attested, kind, recipient) {
  if (attested.algorithm === "x25519") {
    const key = agreementKey(kind, recipient) ?? xwingHalves(kind, recipient)?.x25519 ?? null;
    return key !== null && hex(key) === hex(attested.key);
  }
  if (attested.algorithm === "p256" && kind === "age") {
    const decoded = bech32(recipient);
    return decoded !== null && decoded.hrp === "age1yubikey" && samePoint(decoded.data, attested.key);
  }
  return false;
}

const LEVEL_ORDER = ["none", "hardware", "verified_boot"];

function bootKeys(value) {
  if (!Array.isArray(value) || value.length === 0 || value.length > MAX_BOOT_KEYS) {
    return null;
  }
  return value.every((key) => typeof key === "string" && /^[0-9a-f]{64}$/.test(key)) ? value : null;
}

/** Mirrors `Requirement::of_organization`: the organization's own layer in a replayed state. */
export function requirementOf(state) {
  const value = (key) => {
    const held = state.policy.get(key);
    return held && held.scope === "server" ? held.value : undefined;
  };
  const level = LEVEL_ORDER.includes(value("attestation_required")) ? value("attestation_required") : "none";
  return { level, bootKeys: new Set(bootKeys(value("attestation_boot_keys")) ?? []) };
}

function booted(requirement, attested) {
  const root = attested.rootOfTrust;
  if (!root || !root.locked) {
    return false;
  }
  return root.state === "verified" || (root.state === "self_signed" && requirement.bootKeys.has(hex(root.bootKey)));
}

/**
 * Mirrors `requirement::check`: null when `record` meets `requirement` at
 * `now` (seconds), else the shortfall: `missing`, `invalid`, `foreign`,
 * `unbound`, `software` or `boot`.
 */
export async function shortfall(requirement, trust, record, now) {
  if (requirement.level === "none" || record.protection === "machine") {
    return null;
  }
  if (!record.attestation) {
    return "missing";
  }
  let verified;
  try {
    verified = await verify(record.attestation, trust, now);
  } catch (error) {
    if (error instanceof AttestationError) {
      return "invalid";
    }
    throw error;
  }
  const { signing, agreement } = verified;
  // The attested signing key is the P-384 half of the composite key.
  const ecdsaHalf =
    record.signingKey.length === PUBLIC_KEY_LEN ? record.signingKey.subarray(PUBLIC_KEY_LEN - ECDSA_PUBLIC_KEY_LEN) : null;
  const signingMatches =
    signing === null || (signing.algorithm === "p384" && ecdsaHalf !== null && hex(signing.key) === hex(ecdsaHalf));
  if (!attestsRecipient(agreement, record.kind, record.recipient) || !signingMatches) {
    return "foreign";
  }
  const halves = xwingHalves(record.kind, record.recipient);
  if (halves !== null && hex(agreement.challenge) !== hex(await xwingChallenge(halves.mlkem))) {
    return "unbound";
  }
  const attested = signing === null ? [agreement] : [signing, agreement];
  if (attested.some((key) => LEVELS.indexOf(key.security) < 1)) {
    return "software";
  }
  if (requirement.level === "verified_boot" && !(signing !== null && attested.every((key) => booted(requirement, key)))) {
    return "boot";
  }
  return null;
}
