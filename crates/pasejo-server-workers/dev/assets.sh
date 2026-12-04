#!/bin/sh
# SPDX-FileCopyrightText: The pasejo Authors
# SPDX-License-Identifier: AGPL-3.0-or-later

# Lays out the Worker's static assets in build/assets: the console's files
# under /console/, the same files the self-hosted server embeds, and a
# _headers file giving them the self-hosted server's headers. wrangler
# serves a request matching a file before it reaches the Worker, so the
# sign-in pages the Worker renders load their stylesheet and module from
# here. The policy must equal pasejo_server_core::pages::CONSOLE_CSP; a test
# of the crate compares them.

set -eu

crate=$(cd "$(dirname "$0")/.." && pwd)
web="${crate}/../pasejo-server/web"
assets="${crate}/build/assets"

rm -rf "${assets}"
mkdir -p "${assets}/console"
cp -R "${web}/." "${assets}/console/"
rm -rf "${assets}/console/tests" "${assets}/console/package.json"
find "${assets}/console" -name '*.test.js' -delete

cat > "${assets}/_headers" <<'HEADERS'
/console/*
  Content-Security-Policy: default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; img-src 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'
  Cross-Origin-Opener-Policy: same-origin
  Referrer-Policy: no-referrer
  X-Content-Type-Options: nosniff
  Cache-Control: no-cache
HEADERS
