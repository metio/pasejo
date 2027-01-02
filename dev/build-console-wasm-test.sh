#!/usr/bin/env sh
# SPDX-FileCopyrightText: The pasejo Authors
# SPDX-License-Identifier: 0BSD

# Tests dev/build-console-wasm.sh in a copy of the directories it writes to,
# with a cargo that compiles nothing: it records its environment and writes
# the module the case prepared.
set -eu

script="$(cd "$(dirname "$0")" && pwd)/build-console-wasm.sh"
work="$(cd "$(mktemp -d)" && pwd -P)"
trap 'rm -rf "${work}"' EXIT

checkout="${work}/checkout"
modules="${checkout}/crates/pasejo-server/web/js"
mkdir -p "${checkout}/dev" "${modules}" "${work}/bin" "${work}/home/share/cargo"
cp "${script}" "${checkout}/dev/"
ln -s "${work}/home" "${work}/linked"

cat > "${work}/bin/cargo" <<'STUB'
#!/usr/bin/env sh
set -eu
printf '%s\n%s\n' "${CARGO_HOME}" "${RUSTFLAGS}" > "${STUB_WORK}/environment"
while [ "$#" -gt 0 ]; do
  case "$1" in
    --package) package="$2" ;;
    --profile) profile="$2" ;;
  esac
  shift
done
out="${CARGO_TARGET_DIR}/wasm32-unknown-unknown/${profile}"
mkdir -p "${out}"
cp "${STUB_WORK}/module" "${out}/$(echo "${package}" | tr - _).wasm"
STUB
chmod +x "${work}/bin/cargo"

failures=0
fail() {
  echo "FAILED: $1" >&2
  sed 's/^/  /' "${work}/output" >&2
  failures=$((failures + 1))
}

# build CARGO_HOME [--check]: the status of the script
build() {
  home="$1"
  shift
  status=0
  PATH="${work}/bin:${PATH}" STUB_WORK="${work}" CARGO_HOME="${home}" \
    CARGO_TARGET_DIR="${work}/target" \
    "${checkout}/dev/build-console-wasm.sh" "$@" > "${work}/output" 2>&1 || status=$?
}

# built TEXT: the module cargo writes, TEXT between bytes no text holds
built() { printf '\000asm\001%s\000\377' "$1" > "${work}/module"; }

commit() {
  for module in xwing core; do printf 'committed' > "${modules}/${module}.wasm"; done
}

clean='src/lib.rs/cargo/registry/src/index/a-1.0.0/src/lib.rs/rustc/0ef1/library/core/src/iter.rscrates/pasejo-admin/src/log.rsMII/registryA/Users+/home/x='
real="${work}/home/share/cargo"
linked="${work}/linked/share/cargo"

commit
built "${clean}"
build "${linked}"
[ "${status}" = 0 ] || fail "a clean module is written"
cmp -s "${work}/module" "${modules}/core.wasm" || fail "the written module is the built one"
[ "$(sed -n 1p "${work}/environment")" = "${real}" ] || fail "cargo runs with the resolved cargo home"
grep -q -F -e "--remap-path-prefix=${real}=/cargo" "${work}/environment" || fail "the resolved cargo home is remapped"
build "${linked}" --check
[ "${status}" = 0 ] || fail "--check accepts the module it built"

commit
build "${real}" --check
[ "${status}" != 0 ] || fail "--check refuses a module that differs"

for path in \
  "${linked}/registry/src/index/a-1.0.0/src/lib.rs" \
  "${real}/registry/src/index/a-1.0.0/src/lib.rs" \
  "/opt/other/registry/src/index/a-1.0.0/src/lib.rs" \
  "${checkout}/crates/pasejo-admin/src/lib.rs" \
  "${work}/target/wasm32-unknown-unknown/console-core/build/a/out/b.rs"; do
  built "${clean}${path}"
  for mode in "" --check; do
    # With --check the module equals the committed one, so only the path can
    # fail it.
    if [ -n "${mode}" ]; then
      cp "${work}/module" "${modules}/xwing.wasm"
      cp "${work}/module" "${modules}/core.wasm"
    else
      commit
    fi
    build "${linked}" ${mode:+"${mode}"}
    [ "${status}" != 0 ] || fail "a module holding ${path} is refused ${mode}"
    grep -q 'core.wasm holds paths of this host' "${work}/output" || fail "the refusal of ${path} says why ${mode}"
    [ -n "${mode}" ] || [ "$(cat "${modules}/core.wasm")" = committed ] || fail "a refused module replaces nothing"
  done
done

limit=1835008
for size in "${limit}" "$((limit + 1))"; do
  for mode in "" --check; do
    yes "${clean}" | head -c "${size}" > "${work}/module"
    # As for the paths, only the size can fail --check.
    if [ -n "${mode}" ]; then
      cp "${work}/module" "${modules}/xwing.wasm"
      cp "${work}/module" "${modules}/core.wasm"
    else
      commit
    fi
    build "${linked}" ${mode:+"${mode}"}
    if [ "${size}" -le "${limit}" ]; then
      [ "${status}" = 0 ] || fail "a module at the limit passes ${mode}"
    else
      [ "${status}" != 0 ] || fail "a module above the limit is refused ${mode}"
      grep -q "core.wasm has ${size} bytes" "${work}/output" || fail "the refusal names the size ${mode}"
      [ -n "${mode}" ] || [ "$(cat "${modules}/core.wasm")" = committed ] || fail "an oversized module replaces nothing"
    fi
  done
done

[ "${failures}" = 0 ] || exit 1
echo "dev/build-console-wasm.sh passes its tests"
