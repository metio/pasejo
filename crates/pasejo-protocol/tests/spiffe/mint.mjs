// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

// Writes svids.json: JWT-SVIDs signed by Node's OpenSSL, an implementation
// that shares no code with the verifier under test. Every run makes new
// keys and writes only their public halves. Needs a Node with ML-DSA.
//
//     node crates/pasejo-protocol/tests/spiffe/mint.mjs

import { createHash, createHmac, constants, generateKeyPairSync, sign } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";

const file = (name) => new URL(name, import.meta.url);
const b64 = (data) => Buffer.from(data).toString("base64url");

const NOW = 1_800_000_000;
const ORIGIN = "https://pasejo.example";
const SUBJECT = "spiffe://metio.example/ci/deploy";

const rfc10073 = JSON.parse(readFileSync(file("../rfc10073/mldsa87-p384.json"), "utf8"));
const signingKey = Buffer.from(rfc10073.pk, "base64").toString("base64url");
const commitment = createHash("sha256").update(`mldsa87-p384 ${signingKey}`).digest("hex");
const audience = `${ORIGIN}#pasejo-key-${commitment}`;

const claims = { aud: [audience], exp: NOW + 300, iat: NOW, sub: SUBJECT };

const ec = (namedCurve) => generateKeyPairSync("ec", { namedCurve });
const p256 = ec("P-256");
const p384 = ec("P-384");
const rsa = generateKeyPairSync("rsa", { modulusLength: 2048 });
const mlDsa87 = generateKeyPairSync("ml-dsa-87");
const mlDsa65 = generateKeyPairSync("ml-dsa-65");
const ed25519 = generateKeyPairSync("ed25519");

const ecdsa = (hash) => (key, data) => sign(hash, data, { key, dsaEncoding: "ieee-p1363" });
const rs256 = (key, data) => sign("sha256", data, key);
const ps256 = (key, data) =>
    sign("sha256", data, {
        key,
        padding: constants.RSA_PKCS1_PSS_PADDING,
        saltLength: constants.RSA_PSS_SALTLEN_DIGEST,
    });
const pure = (key, data) => sign(null, data, key);

function token(header, payload, signer) {
    const signed = `${b64(JSON.stringify(header))}.${b64(JSON.stringify(payload))}`;
    return `${signed}.${b64(signer(Buffer.from(signed)))}`;
}

const jwk = (pair, members) => ({ ...pair.publicKey.export({ format: "jwk" }), ...members });
const svidKey = (pair, kid, members) => jwk(pair, { use: "jwt-svid", kid, ...members });

function vector(name, pair, signer, { header, members, others = [], extra = {} }) {
    const kid = `${name}-key`;
    return {
        name,
        bundle: { keys: [...others, svidKey(pair, kid, members)], ...extra },
        token: token({ ...header, kid, typ: "JWT" }, claims, (data) => signer(pair.privateKey, data)),
    };
}

const accepted = [
    // The shape SPIRE issues: EC keys without `alg`, X.509 authorities in the
    // same bundle, one audience in a list and no `iss`.
    vector("ES256", p256, ecdsa("sha256"), {
        header: { alg: "ES256" },
        others: [jwk(ec("P-256"), { use: "x509-svid" }), jwk(ec("P-384"), { use: "x509-svid" })],
        extra: { spiffe_sequence: 1, spiffe_refresh_hint: 60 },
    }),
    vector("ES384", p384, ecdsa("sha384"), { header: { alg: "ES384" } }),
    vector("RS256", rsa, rs256, { header: { alg: "RS256" } }),
    vector("ML-DSA-87", mlDsa87, pure, { header: { alg: "ML-DSA-87" } }),
];

// Genuine signatures under an algorithm the key of the bundle does not have.
const spki = p256.publicKey.export({ type: "spki", format: "pem" });
const confused = [
    vector("HS256 keyed with the public key", p256, (_, data) => createHmac("sha256", spki).update(data).digest(), {
        header: { alg: "HS256" },
    }),
    vector("none", p256, () => Buffer.from([0]), { header: { alg: "none" } }),
    vector("PS256 under an RSA key", rsa, ps256, { header: { alg: "PS256" } }),
    vector("ES384 under a P-256 key", p256, ecdsa("sha384"), { header: { alg: "ES384" } }),
    vector("ES256 under a P-384 key", p384, ecdsa("sha256"), { header: { alg: "ES256" } }),
];

// Bundles whose only key has an algorithm the verifier does not support.
const unsupported = [
    vector("EdDSA", ed25519, pure, { header: { alg: "EdDSA" } }),
    vector("ML-DSA-65", mlDsa65, pure, { header: { alg: "ML-DSA-65" } }),
];

const vectors = {
    now: NOW * 1000,
    expires: claims.exp * 1000,
    origin: ORIGIN,
    subject: SUBJECT,
    audience,
    accepted,
    confused,
    unsupported,
};
writeFileSync(file("svids.json"), `${JSON.stringify(vectors, null, 2)}\n`);
