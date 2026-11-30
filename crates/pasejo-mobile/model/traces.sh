#!/usr/bin/env sh
# SPDX-FileCopyrightText: The pasejo Authors
# SPDX-License-Identifier: 0BSD
#
# Writes traces of a model for its replay test into DIR: one per witness,
# stopping at the first state where it holds, SAMPLES random runs that check
# every invariant on the way, and for the device model one per fixed run of
# device_test.qnt, which reach states too long for random runs to find. MODEL is `files` (files.qnt, replayed by
# tests/model_replay.rs) or `device` (device.qnt, replayed by
# pasejo-server's tests/device_model.rs).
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

for witness in ${witnesses}; do
  # Reaching the witness is a violation of its negation, so quint exits 1.
  if "${quint}" run "${here}/${model}.qnt" --main "${model}" --max-steps "${steps}" --max-samples 20000 \
    --seed "${seed}" --verbosity 0 --invariant "not(${witness})" \
    --out-itf "${dir}/witness-${witness}.itf.json"; then
    echo "no run reached ${witness}" >&2
    exit 1
  fi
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
