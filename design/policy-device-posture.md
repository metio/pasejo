<!--
SPDX-FileCopyrightText: The pasejo Authors
SPDX-License-Identifier: 0BSD
-->

# Device posture

Device posture turns the protection a device declares when it enrolls (see [Key protection](policies.md#key-protection)) into a fact the approver can check. A device proves through a hardware attestation that its signing and agreement keys live in secure hardware and, where the platform says so, that it runs a verified operating system. An organization may require it; a device may attest without being asked. The maintainer decided on 2026-11-28 that attestation is optional per device and enforceable per organization.

## Attestations

| Platform | Attestation | What it proves |
|---|---|---|
| Android | the Android Key Attestation certificate chain of each device key, rooted in Google's attestation roots | the key's security level (TEE or StrongBox), that it cannot be exported, the verified boot state and the verified boot key |
| GrapheneOS | the same chain, with the verified boot key checked against the key GrapheneOS publishes | that the phone runs a GrapheneOS build signed by GrapheneOS |
| CLI with age-plugin-yubikey | the YubiKey PIV attestation of the slot holding the age identity and the YubiKey's `f9` certificate, signed by Yubico's PIV root or one of its PIV attestation intermediates | that the agreement key was generated on a YubiKey; the leaf also carries its PIN and touch policies, which no key reads yet |
| browser, file identities | none | nothing; they cannot attest |

The CLI's signing key lives in a file even with a YubiKey identity, so a CLI attestation covers the agreement key only. That is the key that opens store keys, which is what `key_protection` protects. A YubiKey has no boot to report, so a CLI meets `hardware` and never `verified_boot`. The verifier anchors on the PIV root and the PIV attestation intermediates rather than on `Yubico Attestation Root 1`, which also signs FIDO, OpenPGP and Secure Domain attestations. `server login --attestation` reads the chain from a PEM file, checks it against the device's recipient and keeps it with the server registration, so every later enrollment carries it.

## Protocol

- `DeviceRecord` gains an optional `attestation`: per key, the chain as DER certificates in base64 and the platform (`android`, `yubikey-piv`). The enrollment request carries it, and `device.add` signs it with the record, so the log holds the evidence and every approver can re-check it.
- A pure verifier in `pasejo-protocol` (`attestation`) checks a chain against bundled roots and Google's revocation list and answers an `Attested` with the security level, the leaf key and the root of trust. It needs a time, which the caller passes, because attestation certificates expire. The bundled roots and revocation list age with the binary, as the public suffix list does. The `testing` feature adds a test authority that issues chains for keys a test holds; chains recorded on a Pixel 9a running GrapheneOS pin the parser to what hardware emits.
- `Attested::protection` replaces the declared protection wherever both exist; a declaration the chain contradicts is refused.

## Keys

| Key | Values | Default | Scope | Enforced by |
|---|---|---|---|---|
| `attestation_required` | `none`, `hardware`, `verified_boot` | `none` | `server` | the server refuses enrollments and `device.add` appends of persons' devices without a chain that proves the level; approving clients verify the chain before signing |
| `attestation_max_age_seconds` | 3600 to 31536000 | none | `server` | the server lists persons' devices added longer ago under the pending action `replace-device` with the reason `attestation-age`, beside devices short of `key_protection` |

`verified_boot` needs `hardware` plus a locked bootloader and a verified boot state of `verified`, or of `self-signed` with a boot key the organization accepts. The maintainer decided on 2026-11-29 that the default is the strictest reading, which accepts only the manufacturer's verified boot, and that organizations adjust it: `attestation_boot_keys` (server scope, 1 to 32 SHA-256 digests in lowercase hexadecimal) lists the self-signed boot keys an organization accepts, such as GrapheneOS's for the phones it uses. The operator may set both keys; the stricter level and the union of the boot keys apply.

There is no re-attestation of an existing device. Android's attestation extension describes "the state of the device at key generation time" (source.android.com, Key and ID attestation), and pasejo-android requests an attestation only when it generates the keys. A YubiKey's attestation of a slot reports the same key and policies however often it is asked. A log entry replacing a device's attestation would carry no newer evidence from either. Whether KeyMint's `attestKey` could give an app a fresh attestation of an existing key was not checked; if it can, re-attestation is worth revisiting. The age counts from the entry that added the device (`DeviceState::added`), and a device is renewed by enrolling a new one with new keys. The operator may set the key too; the shorter age applies. Listed devices keep their keys until an admin revokes them, unlike devices short of `key_protection`, which receive no keys of new epochs.

## Approvers

Approving clients check a device against the organization's own `attestation_required` and `attestation_boot_keys` with the same code the server runs (`attestation::requirement`), so a server that admits an enrollment it should refuse cannot make an approver sign it. The operator layer is the server's to enforce. The browser console runs a port of the same check (`web/js/attestation.js`, chains verified through WebCrypto) before it signs a `device.add`; `tests/vectors.test.js` pins it to the Rust check through the `attestation` vectors, and `crates/pasejo-protocol/tests/console_anchors.rs` renders its anchors (`web/js/anchors.js`) from `attestation::roots` and `attestation::revoked` and fails when they differ.

## Bypass and limits

An attestation proves where a key was generated and what the bootloader reported then. It does not prove what code runs now: a rooted phone with an unlocked bootloader reports `unverified`, but a compromise after boot is invisible. Google can revoke attestation keys; the verifier must check the revocation list it can fetch, and offline approvers fall back to the bundled list. Browser devices stay exempt because they never receive a data key.

## Tests

- Protocol unit tests over recorded chains: a StrongBox key, a TEE key, a software key, an unverified boot state, an expired chain and a chain whose leaf names another key.
- Server integration tests: enrollment refused without a chain under `hardware`, accepted with one, and `replace-device` for a device older than `attestation_max_age_seconds`.
- An instrumented Android test producing a real chain on the test phone and verifying it with the core.
