#!/usr/bin/env sh
# SPDX-FileCopyrightText: The pasejo Authors
# SPDX-License-Identifier: 0BSD
#
# Writes traces of a model for its replay test into DIR: one per witness,
# stopping at the first state where it holds, SAMPLES random runs that check
# every invariant on the way, and for the device model one per fixed run of
# device_test.qnt, which reach states too long for random runs to find. MODEL
# is `files` (files.qnt, replayed by tests/model_replay.rs) or `device`
# (device.qnt, replayed by pasejo-server's tests/device_model.rs).
#
# A witness no run of SEED reaches is searched again with further seeds derived
# from SEED, so SEED alone reproduces every trace; the seed that reached each
# witness is printed. The random runs use SEED only.
#
#   ./traces.sh MODEL DIR [SEED] [SAMPLES]
set -eu

usage='usage: traces.sh files|device DIR [SEED] [SAMPLES]'
model=${1:?${usage}}
dir=${2:?${usage}}
seed=${3:-0x5eed}
samples=${4:-0}
here=$(cd "$(dirname "$0")" && pwd)
quint="${here}/node_modules/.bin/quint"
case "${model}" in
  files)
    steps=30
    witnesses="releasedCode mergedSave overtakenCode conflicted neededIdentity rejectedWrite staleReport heldBack refreshed"
    ;;
  device)
    steps=40
    witnesses="offlineUnlock offlineRead reportedReads readOfPurgedVersion deletedStoreDropped periodEnded revokedCopyOpens"
    ;;
  *)
    echo "${usage}" >&2
    exit 2
    ;;
esac
mkdir -p "${dir}"

# How many seeds search for a witness before the model counts as unable to
# reach it.
attempts=5
# quint's random numbers are a counter that starts at the seed and grows by one
# per choice, so nearby seeds make the same choices. The choices of 20000 runs
# stay far below this distance.
stride=4294967296

# The outcome of the last search, outside DIR so that no replay reads it.
outcome=$(mktemp)
trap 'rm -f "${outcome}"' EXIT

# Prints the status of the outcome quint wrote, and its errors to stderr, since
# quint prints nothing itself when it writes an outcome.
verdict() {
  node -e '
    const { status, errors = [] } = JSON.parse(require("fs").readFileSync(process.argv[1], "utf8"));
    for (const { explanation, locs = [] } of errors) {
      console.error([explanation, ...locs.map((loc) => loc.source + ":" + (loc.start.line + 1))].join(" "));
    }
    console.log(status);
  ' "${outcome}"
}

# search WITNESS SEED FILE leaves a trace in FILE only when a run reached the
# witness, which is a violation of its negation. Only the outcome tells that
# from a run-time error: quint exits 1 for both and gives the trace of either
# the status of a violation.
search() {
  rm -f "$3" "${outcome}"
  "${quint}" run "${here}/${model}.qnt" --main "${model}" --max-steps "${steps}" --max-samples 20000 \
    --seed "$2" --verbosity 0 --invariant "not($1)" --out "${outcome}" --out-itf "$3" || true
  if [ -f "${outcome}" ]; then
    case "$(verdict)" in
      violation) [ -f "$3" ] && return 0 ;;
      ok)
        rm -f "$3"
        return 1
        ;;
    esac
  fi
  rm -f "$3"
  echo "quint failed while searching for $1 with seed $2" >&2
  exit 1
}

for witness in ${witnesses}; do
  try=${seed}
  tried=${seed}
  attempt=1
  until search "${witness}" "${try}" "${dir}/witness-${witness}.itf.json"; do
    if [ "${attempt}" -eq "${attempts}" ]; then
      echo "no run reached ${witness} with any of the seeds ${tried}" >&2
      exit 1
    fi
    try=$(printf '0x%x' "$((seed + attempt * stride))")
    tried="${tried} ${try}"
    attempt=$((attempt + 1))
  done
  echo "${witness}: seed ${try}"
done

if [ "${model}" = device ]; then
  "${quint}" test "${here}/device_test.qnt" --main device_test --verbosity 0 \
    --out-itf "${dir}/run-{test}.itf.json"
fi

if [ "${samples}" -gt 0 ]; then
  "${quint}" run "${here}/${model}.qnt" --main "${model}" --max-steps "${steps}" --max-samples "${samples}" \
    --n-traces "${samples}" --seed "${seed}" --verbosity 0 --invariant allInvariants \
    --out-itf "${dir}/random-{seq}.itf.json"
fi
