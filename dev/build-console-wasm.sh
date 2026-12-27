#!/usr/bin/env sh
# SPDX-FileCopyrightText: The pasejo Authors
# SPDX-License-Identifier: 0BSD

# Builds the browser console's WebAssembly modules and writes them to
# crates/pasejo-server/web/js, where the server embeds them: xwing.wasm from
# crates/pasejo-console-wasm and core.wasm from crates/pasejo-console-core.
#
#   dev/build-console-wasm.sh          rebuild and replace the committed modules
#   dev/build-console-wasm.sh --check  rebuild and fail when one differs
#
# The build is reproducible for one toolchain (rust-toolchain.toml) and one
# Cargo.lock on every host: the paths of this checkout and of the cargo home
# are remapped, so neither ends up in a module, and cargo sees a rustc that
# reports one host. Cargo hashes the whole version report into each crate's
# metadata, which orders the code of a module.
set -eu

root="$(cd "$(dirname "$0")/.." && pwd)"
target_dir="${CARGO_TARGET_DIR:-${root}/target}"
cargo_home="$(readlink -f "${CARGO_HOME:-${HOME}/.cargo}")"
check="${1:-}"

mkdir -p "${target_dir}"
rustc_one_host="${target_dir}/console-wasm-rustc"
cat > "${rustc_one_host}" <<'EOF'
#!/usr/bin/env sh
if [ "$*" = "-vV" ]; then
  rustc -vV | sed 's/^host: .*/host: x86_64-unknown-linux-gnu/'
else
  exec rustc "$@"
fi
EOF
chmod +x "${rustc_one_host}"

failed=0

# module PACKAGE PROFILE FILE
module() {
  RUSTC="${rustc_one_host}" \
    RUSTFLAGS="--remap-path-prefix=${root}=/pasejo --remap-path-prefix=${cargo_home}=/cargo" \
    cargo build \
    --manifest-path "${root}/Cargo.toml" \
    --package "$1" \
    --lib \
    --target wasm32-unknown-unknown \
    --profile "$2" \
    --locked
  built="${target_dir}/wasm32-unknown-unknown/$2/$(echo "$1" | tr - _).wasm"
  committed="${root}/crates/pasejo-server/web/js/$3"

  if [ "${check}" != "--check" ]; then
    install -m 0644 "${built}" "${committed}"
    sha256sum "${committed}"
  elif cmp -s "${built}" "${committed}"; then
    echo "$3 matches a rebuild"
  else
    echo "$3 differs from a rebuild; run dev/build-console-wasm.sh and commit the result" >&2
    sha256sum "${built}" "${committed}" >&2 || true
    failed=1
  fi
}

module pasejo-console-wasm console-wasm xwing.wasm
module pasejo-console-core console-core core.wasm

exit "${failed}"
