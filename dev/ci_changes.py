#!/usr/bin/env python3
# SPDX-FileCopyrightText: The pasejo Authors
# SPDX-License-Identifier: 0BSD
"""Decide which jobs of the Verify workflow the changes of a pull request reach.

Every changed path maps to one of four outcomes:

- every job, for the inputs of every build (the root manifest, the lock file,
  the toolchain, the workflows, the static build script, this script);
- a workspace package, whose change runs every job that builds or tests a
  package depending on it, following the path dependencies of the manifests;
- a fixed set of jobs, for files one job alone reads;
- no job, for prose and lint configuration that the Baseline workflow checks.

A path no rule names runs every job, so a new kind of file is tested until a
rule says otherwise. The merge queue runs every job regardless. On the pull
request itself Verify runs the dependency checks and the macOS job (for check
and build) from this answer; the other jobs wait for the merge queue, and the
summary names them so the author knows which checks the change can break.

    dev/ci_changes.py --base REV --head REV   # compare two revisions
    dev/ci_changes.py --all                   # every job, for merge_group
    dev/ci_changes.py PATH...                 # explain the given paths

It prints one `job=true|false` line per job, appends them to $GITHUB_OUTPUT
when that is set, and writes the reason of every path to
$GITHUB_STEP_SUMMARY when that is set.
"""

from __future__ import annotations

import argparse
import fnmatch
import os
import posixpath
import subprocess
import sys
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

JOBS = (
    "check",
    "ci-local",
    "server",
    "wasm",
    "model",
    "dependencies",
    "git",
    "container",
    "build",
    "web-extension-e2e",
)

# The packages each job builds or tests. A job runs when a changed package is
# one of them or one of their path dependencies. `pasejo` is the CLI, the root
# package. The server's tests/cli.rs drives the built CLI against the server,
# which no manifest records, so the server job names the CLI itself. The
# second value says whether the dev-dependencies of those packages count:
# jobs that only build binaries do not compile them.
JOB_PACKAGES = {
    "server": ({"pasejo-server", "pasejo"}, True),
    "wasm": (
        {
            "pasejo-server-core",
            "pasejo-protocol",
            "pasejo-server-workers",
            "pasejo-console-wasm",
            "pasejo-console-core",
            "pasejo-admin",
        },
        False,
    ),
    "model": ({"pasejo-mobile", "pasejo-server"}, True),
    "container": ({"pasejo-server", "pasejo-bridge"}, False),
    "web-extension-e2e": ({"pasejo"}, False),
}

EVERYTHING = "everything"

# Paths whose change runs every job.
EVERYTHING_PATHS = (
    "Cargo.toml",
    "Cargo.lock",
    "rust-toolchain.toml",
    ".cargo/*",
    ".github/*",
    ".gitattributes",
    ".breto.edn",
    "breto.lock",
    "dev/build-static.sh",
    # Patched copies of crates.io releases, which [patch.crates-io] puts in
    # place of the release for every package that depends on it.
    "vendor/*",
    "dev/ci_changes.py",
    "dev/ci_changes_test.py",
)

# Paths only the named jobs read. Checked before the workspace packages.
JOB_PATHS = (
    ("crates/pasejo-git/Cargo.toml", {"git", "dependencies"}),
    ("crates/pasejo-git/Cargo.lock", {"git", "dependencies"}),
    ("crates/pasejo-git/*", {"git"}),
    ("deny.toml", {"dependencies"}),
    # rustfmt and clippy read these in the workspace, which the ci-local job
    # formats and lints, and in pasejo-git.
    ("rustfmt.toml", {"ci-local", "git"}),
    ("clippy.toml", {"ci-local", "git"}),
    (".dockerignore", {"container"}),
    ("LICENSES/AGPL-3.0-or-later.txt", {"container"}),
    ("dev/verify-windows-install-manifest.ps1", {"check"}),
    ("dev/verify-windows-e2e.ps1", {"build"}),
    # The container the build job builds the CLI's musl binaries in.
    ("dev/static.Containerfile", {"build"}),
    # Rebuilds the console's WebAssembly modules and compares them with the
    # committed ones.
    ("dev/build-console-wasm.sh", {"wasm"}),
    ("dev/build-console-wasm-test.sh", {"wasm"}),
    # Snapshot tests of the CLI, run by the check and ci-local jobs.
    ("tests/*", {"check", "ci-local"}),
    ("docs/commands/*", {"check", "ci-local"}),
)

# Files of a workspace package that a job outside the package's dependents
# reads as well.
PACKAGE_FILE_JOBS = (
    # The committed console modules, which the wasm job compares with a
    # rebuild of crates/pasejo-console-wasm and crates/pasejo-console-core.
    ("crates/pasejo-server/web/js/xwing.wasm", {"wasm"}),
    ("crates/pasejo-server/web/js/core.wasm", {"wasm"}),
    # The Worker's deployment command and the files its tests read, which the
    # server job runs beside the console's since it has Node.
    ("crates/pasejo-server-workers/deploy/*", {"server"}),
    ("crates/pasejo-server-workers/.breto.edn", {"server"}),
    ("crates/pasejo-server-workers/wrangler.toml", {"server"}),
    ("crates/pasejo-server-workers/migrations/*", {"server"}),
)

# Source of the CLI outside src/.
CLI_PATHS = ("src/*", "i18n/*", "i18n.toml", "build.rs")

# Prose, release-only scripts and lint configuration.
NO_JOB_PATHS = (
    "docs/*",
    "design/*",
    "vhs/*",
    "LICENSES/*",
    "LICENSE",
    "*.md",
    "CITATION.cff",
    "Cargo.lock.license",
    "REUSE.toml",
    "renovate.json5",
    ".betterleaks.toml",
    ".betterleaksignore",
    ".claude/*",
    ".editorconfig",
    ".gitignore",
    ".mailmap",
    ".markdownlint.yaml",
    ".typos.toml",
    ".yamllint.yaml",
    "dev/new-trycmd-test.sh",
    "dev/sbom.sh",
    "dev/set-version.sh",
    "dev/winget/*",
    # Example units for `pasejo systemd-credential serve`.
    "dev/systemd/*",
    # The polkit action the browser host verifies the person with on Linux.
    "dev/polkit/*",
)


@dataclass
class Package:
    name: str
    directory: str
    dependencies: set[str] = field(default_factory=set)
    dev_dependencies: set[str] = field(default_factory=set)


def matches(path: str, pattern: str) -> bool:
    """`*` crosses directories, and a pattern without `/` matches top-level paths only."""
    if "/" not in pattern and "/" in path:
        return False
    return fnmatch.fnmatchcase(path, pattern)


def _path_dependencies(manifest: dict, workspace_dependencies: dict):
    """Yields (package name, relative path, is_dev) for every path dependency."""
    tables = [manifest]
    tables.extend(manifest.get("target", {}).values())
    for table in tables:
        for section, is_dev in (
            ("dependencies", False),
            ("build-dependencies", False),
            ("dev-dependencies", True),
        ):
            for key, spec in table.get(section, {}).items():
                if not isinstance(spec, dict):
                    continue
                if spec.get("workspace"):
                    inherited = workspace_dependencies.get(key, {})
                    if not isinstance(inherited, dict) or "path" not in inherited:
                        continue
                    yield inherited.get("package", key), inherited["path"], is_dev, True
                elif "path" in spec:
                    yield spec.get("package", key), spec["path"], is_dev, False


def workspace(root: Path = ROOT) -> dict[str, Package]:
    """The root package and the workspace members with their path dependencies."""
    manifest = tomllib.loads((root / "Cargo.toml").read_text())
    section = manifest.get("workspace", {})
    excluded = {posixpath.normpath(e) for e in section.get("exclude", [])}
    directories = {"."}
    for member in section.get("members", []):
        for candidate in sorted(root.glob(member)):
            relative = candidate.relative_to(root).as_posix()
            if relative not in excluded and (candidate / "Cargo.toml").is_file():
                directories.add(relative)
    workspace_dependencies = section.get("dependencies", {})

    packages: dict[str, Package] = {}
    manifests = {}
    for directory in sorted(directories):
        data = tomllib.loads((root / directory / "Cargo.toml").read_text())
        name = data["package"]["name"]
        packages[name] = Package(name, directory)
        manifests[name] = data
    for name, data in manifests.items():
        for dependency, path, is_dev, inherited in _path_dependencies(
            data, workspace_dependencies
        ):
            base = "." if inherited else packages[name].directory
            target = posixpath.normpath(posixpath.join(base, path))
            if not any(p.directory == target for p in packages.values()):
                continue
            if is_dev:
                packages[name].dev_dependencies.add(dependency)
            else:
                packages[name].dependencies.add(dependency)
    return packages


def closure(packages: dict[str, Package], roots: set[str], dev: bool) -> set[str]:
    """The roots and every package they build on.

    With dev set, the dev-dependencies of the roots count too, as `cargo test`
    of a root compiles them; cargo never builds the dev-dependencies of a
    dependency.
    """
    pending = [r for r in roots if r in packages]
    if dev:
        pending += [d for r in pending for d in packages[r].dev_dependencies]
    seen: set[str] = set()
    while pending:
        name = pending.pop()
        if name in seen or name not in packages:
            continue
        seen.add(name)
        pending.extend(packages[name].dependencies)
    return seen


def classify(path: str, packages: dict[str, Package]) -> tuple[str, set[str], set[str]]:
    """The outcome of one path, the jobs it names and the packages it changes."""
    if any(matches(path, p) for p in EVERYTHING_PATHS):
        return EVERYTHING, set(JOBS), set()
    for pattern, jobs in JOB_PATHS:
        if matches(path, pattern):
            return "jobs", set(jobs), set()
    owner = "pasejo" if any(matches(path, p) for p in CLI_PATHS) else _owner(path, packages)
    if owner:
        # A manifest also carries the licence and the sources cargo-deny checks.
        jobs = {"dependencies"} if path.endswith("/Cargo.toml") else set()
        for pattern, extra in PACKAGE_FILE_JOBS:
            if matches(path, pattern):
                jobs |= extra
        return "package", jobs, {owner}
    if any(matches(path, p) for p in NO_JOB_PATHS):
        return "none", set(), set()
    return EVERYTHING, set(JOBS), set()


def _owner(path: str, packages: dict[str, Package]) -> str | None:
    for package in packages.values():
        if package.directory != "." and path.startswith(package.directory + "/"):
            return package.name
    return None


def jobs_for(paths: list[str], packages: dict[str, Package]):
    """Which jobs run, and the reason of every path."""
    run = {job: False for job in JOBS}
    changed: set[str] = set()
    reasons = []
    for path in paths:
        outcome, jobs, names = classify(path, packages)
        reasons.append((path, outcome, sorted(jobs | names)))
        for job in jobs:
            run[job] = True
        changed |= names
    if changed:
        # Every workspace package compiles, and all but the server are
        # tested, on each of the three operating systems. The ci-local job
        # formats, lints and type-checks all of them.
        run["check"] = True
        run["ci-local"] = True
        for job, (roots, dev) in JOB_PACKAGES.items():
            if changed & closure(packages, roots, dev):
                run[job] = True
    # The build job needs the check job, and GitHub skips a job whose needed
    # job was skipped, so a build without its check would never run.
    if run["build"]:
        run["check"] = True
    return run, reasons


def changed_paths(base: str, head: str) -> list[str]:
    out = subprocess.run(
        ["git", "diff", "--name-only", "--no-renames", base, head],
        cwd=ROOT,
        check=True,
        capture_output=True,
        text=True,
    ).stdout
    return [line for line in out.splitlines() if line]


def _write(variable: str, text: str) -> None:
    target = os.environ.get(variable)
    if target:
        with open(target, "a", encoding="utf-8") as handle:
            handle.write(text)


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--all", action="store_true", help="run every job")
    parser.add_argument("--base", help="revision the change is compared against")
    parser.add_argument("--head", help="revision of the change")
    parser.add_argument("paths", nargs="*", help="changed paths")
    args = parser.parse_args(argv)

    if args.all:
        run, reasons = {job: True for job in JOBS}, []
    else:
        packages = workspace()
        if args.base or args.head:
            if not (args.base and args.head) or args.paths:
                parser.error("--base and --head go together, without paths")
            paths = changed_paths(args.base, args.head)
        else:
            paths = args.paths
        run, reasons = jobs_for(paths, packages)

    lines = "".join(f"{job}={'true' if run[job] else 'false'}\n" for job in JOBS)
    sys.stdout.write(lines)
    _write("GITHUB_OUTPUT", lines)

    summary = ["## Jobs this change reaches", ""]
    summary += [f"- {job}: {'reached' if run[job] else 'not reached'}" for job in JOBS]
    if args.all:
        summary += ["", "Every job runs in the merge queue."]
    elif reasons:
        summary += ["", "| Path | Outcome | Names |", "| --- | --- | --- |"]
        summary += [f"| `{p}` | {o} | {', '.join(n)} |" for p, o, n in reasons]
    _write("GITHUB_STEP_SUMMARY", "\n".join(summary) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
