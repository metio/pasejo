#!/usr/bin/env sh
# SPDX-FileCopyrightText: The pasejo Authors
# SPDX-License-Identifier: 0BSD
#
# Runs the models' tests. quint test selects the runs whose names end in
# Test and passes when it selects none, so a run that loses the suffix
# would stop being checked without a failure; this fails instead.
set -eu

here=$(cd "$(dirname "$0")" && pwd)
for model in files device; do
  out=$("${here}/node_modules/.bin/quint" test "${here}/${model}_test.qnt" --main "${model}_test" 2>&1) || {
    echo "${out}"
    exit 1
  }
  echo "${out}"
  if ! echo "${out}" | grep -q ' passing'; then
    echo "quint test selected no run of ${model}_test.qnt; end the names of its runs in Test" >&2
    exit 1
  fi
done
