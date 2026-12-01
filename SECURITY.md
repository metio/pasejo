<!--
SPDX-FileCopyrightText: The pasejo Authors
SPDX-License-Identifier: 0BSD
-->

# Security policy

Report a vulnerability in pasejo privately through
[GitHub private vulnerability reporting][report], or by email to
<security@metio.wtf> if you cannot use GitHub. Do not open a public issue,
pull request or discussion for it.

## Scope

This policy covers everything released from this repository: the `pasejo`
command line interface, `pasejo-server`, `pasejo-bridge`, their container
images `ghcr.io/metio/pasejo-server` and `ghcr.io/metio/pasejo-bridge`, the
crates published to crates.io (`pasejo`, `pasejo-protocol`, `pasejo-client`,
`pasejo-match`, `pasejo-store`), and the mobile core in `crates/pasejo-mobile`.
The browser extension and the Android app have their own repositories,
[pasejo-web-extension] and [pasejo-android], and are reported there.

## Supported versions

pasejo is released continuously under calendar versions (`YYYY.M.D`). Security
fixes go into a new release; earlier releases receive no fixes. Upgrade to the
latest release on the [releases page][releases], on crates.io or in the
container registry to receive them.

## What a report should contain

- the affected component and release, or the commit you tested
- the steps or a proof of concept that reproduce the problem
- what an attacker gains, and which access they need first

## How a report is handled

1. We confirm that we received the report and keep you informed in the
   private advisory, or by email.
2. We reproduce and assess the vulnerability, and request a CVE identifier
   through GitHub when the vulnerability is confirmed.
3. A confirmed vulnerability is fixed on a private fork of the advisory and
   released without waiting for the weekly release, which the release workflow
   allows by a manual start.
4. Once a release with the fix is available, we publish the
   [security advisory][advisories] with the affected and the fixed versions,
   how to upgrade, and the credit you agree to.

Please keep the vulnerability confidential until the advisory is published.

## Dependencies

Every pull request and a daily scheduled run check the dependency tree
against the RustSec advisory database with `cargo deny`. An advisory that does
not affect pasejo is listed in `deny.toml` with the reason. A vulnerability in
one of our dependencies that does affect pasejo is handled as above, and we
report it to the dependency's maintainers if they do not know it yet.

## Verifying a release

Every release carries a `SHA256SUMS` file over its archives and their software
bills of materials (CycloneDX JSON, `*.cdx.json`, one per archive), and a
Sigstore bundle `SHA256SUMS.bundle` signed with cosign keyless by the release
workflow:

```shell
cosign verify-blob SHA256SUMS \
  --bundle SHA256SUMS.bundle \
  --certificate-identity https://github.com/metio/pasejo/.github/workflows/release.yml@refs/heads/main \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
sha256sum --check --ignore-missing SHA256SUMS
```

The container images are signed with cosign keyless as well and carry SBOM and
provenance attestations.

[report]: https://github.com/metio/pasejo/security/advisories/new
[advisories]: https://github.com/metio/pasejo/security/advisories
[releases]: https://github.com/metio/pasejo/releases
[pasejo-web-extension]: https://github.com/metio/pasejo-web-extension/security
[pasejo-android]: https://github.com/metio/pasejo-android
