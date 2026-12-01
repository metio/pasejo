#!/usr/bin/env sh
# SPDX-FileCopyrightText: The pasejo Authors
# SPDX-License-Identifier: 0BSD

# Writes a CycloneDX 1.6 SBOM of the binary that PACKAGE builds for TARGET to
# OUTPUT. The components are the crates `cargo tree` resolves for that
# package, target and its default features through normal dependencies,
# workspace crates included; build and dev dependencies and procedural macros
# are left out because none of them end up in the binary. The dependency
# graph names every component's own dependencies, so the package's entry
# lists its top-level dependencies. Licenses, descriptions and repositories
# come from `cargo metadata`.
#
# Crates are told apart by name and version, which holds because deny.toml
# admits crates.io as the only source. The versions are the ones Cargo.toml
# holds, so the release runs dev/set-version.sh before this script.
set -eu

package="${1:?usage: dev/sbom.sh PACKAGE TARGET OUTPUT}"
target="${2:?usage: dev/sbom.sh PACKAGE TARGET OUTPUT}"
output="${3:?usage: dev/sbom.sh PACKAGE TARGET OUTPUT}"
manifest="$(cd "$(dirname "$0")/.." && pwd)/Cargo.toml"

work="$(mktemp -d)"
trap 'rm -rf "${work}"' EXIT

cargo metadata --manifest-path "${manifest}" --format-version 1 \
  --filter-platform "${target}" > "${work}/metadata.json"

# `--prefix depth` starts every line with its depth in the tree, so a line's
# parent is the last line one level up. Each line becomes "parent child", the
# root "- root", as name@version.
cargo tree --manifest-path "${manifest}" --package "${package}" --target "${target}" \
  --edges normal,no-proc-macro --prefix depth --format '{p}' |
  awk '
    {
      match($0, /^[0-9]+/)
      depth = substr($0, 1, RLENGTH) + 0
      split(substr($0, RLENGTH + 1), words, " ")
      crate = words[1] "@" substr(words[2], 2)
      parent[depth] = crate
      print (depth == 0 ? "-" : parent[depth - 1]), crate
    }
  ' > "${work}/edges.txt"

jq --null-input --raw-input \
  --arg target "${target}" \
  --arg timestamp "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
  --slurpfile metadata "${work}/metadata.json" '
    [inputs | select(length > 0) | split(" ") | {parent: .[0], crate: .[1]}] as $edges
    | ($metadata[0].packages
       | map({key: "\(.name)@\(.version)", value: .}) | from_entries) as $packages
    | ($edges[] | select(.parent == "-") | .crate) as $root
    | ([$edges[].crate] | unique) as $crates
    | def purl: "pkg:cargo/\(.)";
      def component($type):
        . as $crate
        | $packages[$crate] as $p
        | if $p == null then error("cargo metadata does not know \($crate)") else . end
        | {type: $type, "bom-ref": ($crate | purl), name: $p.name, version: $p.version,
           purl: ($crate | purl)}
          + (if $p.description then {description: $p.description} else {} end)
          + (if $p.license
             then {licenses: [{expression: ($p.license | gsub(" */ *"; " OR "))}]}
             else {} end)
          + (if $p.repository
             then {externalReferences: [{type: "vcs", url: $p.repository}]}
             else {} end);
    {
      bomFormat: "CycloneDX",
      specVersion: "1.6",
      version: 1,
      metadata: {
        timestamp: $timestamp,
        component: ($root | component("application")),
        properties: [{name: "pasejo:rust-target", value: $target}]
      },
      components: [$crates[] | select(. != $root) | component("library")],
      dependencies: [
        $crates[] as $crate
        | {ref: ($crate | purl),
           dependsOn: ([$edges[] | select(.parent == $crate) | .crate] | unique | map(purl))}
      ]
    }
  ' "${work}/edges.txt" > "${output}"
