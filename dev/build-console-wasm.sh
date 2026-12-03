#!/usr/bin/env sh
# SPDX-FileCopyrightText: The pasejo Authors
# SPDX-License-Identifier: 0BSD

# Builds the browser console's WebAssembly module from
# crates/pasejo-console-wasm and writes it to
# crates/pasejo-server/web/js/xwing.wasm, where the server embeds it.
#
#   dev/build-console-wasm.sh          rebuild and replace the committed module
#   dev/build-console-wasm.sh --check  rebuild and fail when it differs
#
# The build is reproducible for one toolchain (rust-toolchain.toml) and one
# Cargo.lock: the paths of this checkout and of the cargo home are remapped,
# so neither ends up in the module.
set -eu

root="$(cd "$(dirname "$0")/.." && pwd)"
committed="${root}/crates/pasejo-server/web/js/xwing.wasm"
target_dir="${CARGO_TARGET_DIR:-${root}/target}"
cargo_home="$(readlink -f "${CARGO_HOME:-${HOME}/.cargo}")"

RUSTFLAGS="--remap-path-prefix=${root}=/pasejo --remap-path-prefix=${cargo_home}=/cargo" \
  cargo build \
  --manifest-path "${root}/Cargo.toml" \
  --package pasejo-console-wasm \
  --target wasm32-unknown-unknown \
  --profile console-wasm \
  --locked
built="${target_dir}/wasm32-unknown-unknown/console-wasm/pasejo_console_wasm.wasm"

if [ "${1:-}" = "--check" ]; then
  if cmp -s "${built}" "${committed}"; then
    echo "xwing.wasm matches a rebuild"
    exit 0
  fi
  echo "xwing.wasm differs from a rebuild; run dev/build-console-wasm.sh and commit the result" >&2
  sha256sum "${built}" "${committed}" >&2 || true
  exit 1
fi

install -m 0644 "${built}" "${committed}"
sha256sum "${committed}"
