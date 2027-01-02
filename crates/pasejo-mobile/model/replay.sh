#!/usr/bin/env sh
# SPDX-FileCopyrightText: The pasejo Authors
# SPDX-License-Identifier: 0BSD
#
# Writes traces of a model from a random seed and replays them against the
# code: `files` against the mobile core's file stores, `device` against its
# Device and the server. A failure leaves the traces in place, and the
# printed seed reproduces them through traces.sh.
#
#   ./replay.sh files|device SAMPLES
set -eu

usage='usage: replay.sh files|device SAMPLES'
model=${1:?${usage}}
samples=${2:?${usage}}
here=$(cd "$(dirname "$0")" && pwd)
case "${model}" in
  files | device) ;;
  *)
    echo "${usage}" >&2
    exit 2
    ;;
esac

seed="0x$(od -An -N4 -tx4 /dev/urandom | tr -d ' ')"
dir=$(mktemp -d "${TMPDIR:-/tmp}/pasejo-${model}-traces.XXXXXX")
echo "Replaying ${model} traces of seed ${seed} from ${dir}"
"${here}/traces.sh" "${model}" "${dir}" "${seed}" "${samples}"

cd "${here}/../../.."
if [ "${model}" = files ]; then
  PASEJO_MODEL_TRACES="${dir}" cargo test --locked --package pasejo-mobile --test model_replay
else
  PASEJO_DEVICE_TRACES="${dir}" cargo test --locked --package pasejo-server --test device_model
fi
rm -rf "${dir}"
