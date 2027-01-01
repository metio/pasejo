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
# metadata, which orders the code of a module. cargo runs with the resolved
# cargo home, so a home reached through a symbolic link gives the same bytes,
# and a module that still holds a path of this host is refused in both modes.
# So is a core.wasm above its size limit, since browsers load it whenever
# the console opens.
set -eu

root="$(cd "$(dirname "$0")/.." && pwd)"
target_dir="${CARGO_TARGET_DIR:-${root}/target}"
given_cargo_home="${CARGO_HOME:-${HOME}/.cargo}"
# rustc gets the sources of dependencies under the cargo home as CARGO_HOME
# spells it, so cargo runs with the spelling the remapping names.
CARGO_HOME="$(readlink -f "${given_cargo_home}")"
export CARGO_HOME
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
# 1.75 MiB.
core_limit=1835008

# leaks FILE
#
# Prints every path of this host that a module holds. Rust stores the paths
# of source files without a separator between them, so an absolute path
# cannot be told from the end of a relative one; the patterns name the
# directories below which cargo compiles sources instead.
leaks() {
  strings="${target_dir}/console-wasm-strings"
  LC_ALL=C tr -c '[:print:]' '\n' < "$1" > "${strings}"
  # grep fails when it finds nothing, and a cargo home at /cargo is spelled
  # like its replacement.
  {
    grep -o -F \
      -e "${given_cargo_home}/" -e "${CARGO_HOME}/" \
      -e "${root}/crates/" -e "${root}/vendor/" \
      -e "${target_dir}/wasm32-unknown-unknown/" "${strings}" || true
    sed 's#/cargo/registry/##g' "${strings}" | grep -F /registry/ |
      grep -o -E '[[:graph:]]{0,80}/registry/' || true
  } | sed '\#^/cargo/$#d' | sort -u
}

# module PACKAGE PROFILE FILE [LIMIT]
module() {
  RUSTC="${rustc_one_host}" \
    RUSTFLAGS="--remap-path-prefix=${root}=/pasejo --remap-path-prefix=${CARGO_HOME}=/cargo" \
    cargo build \
    --manifest-path "${root}/Cargo.toml" \
    --package "$1" \
    --lib \
    --target wasm32-unknown-unknown \
    --profile "$2" \
    --locked
  built="${target_dir}/wasm32-unknown-unknown/$2/$(echo "$1" | tr - _).wasm"
  committed="${root}/crates/pasejo-server/web/js/$3"

  size="$(($(wc -c < "${built}")))"
  leaked="$(leaks "${built}")"
  if [ -n "${leaked}" ]; then
    echo "$3 holds paths of this host, which the remapping in dev/build-console-wasm.sh misses:" >&2
    printf "%s\n" "${leaked}" >&2
    failed=1
  elif [ -n "${4:-}" ] && [ "${size}" -gt "${4}" ]; then
    echo "$3 has ${size} bytes, more than the limit of ${4} in dev/build-console-wasm.sh" >&2
    failed=1
  elif [ "${check}" != "--check" ]; then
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
module pasejo-console-core console-core core.wasm "${core_limit}"

exit "${failed}"
