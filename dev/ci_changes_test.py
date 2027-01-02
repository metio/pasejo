#!/usr/bin/env python3
# SPDX-FileCopyrightText: The pasejo Authors
# SPDX-License-Identifier: 0BSD
"""Tests of dev/ci_changes.py: python3 dev/ci_changes_test.py

The graph tests read this repository's manifests. With cargo on PATH, the
parsed graph is also compared with `cargo metadata`; set
CI_CHANGES_REQUIRE_CARGO=1 to fail instead of skipping without it.
"""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

# No __pycache__ next to the script, which REUSE would ask a licence for.
sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))

import ci_changes  # noqa: E402

PACKAGES = ci_changes.workspace()


def running(*paths):
    run, _ = ci_changes.jobs_for(list(paths), PACKAGES)
    return {job for job, value in run.items() if value}


class Paths(unittest.TestCase):
    def test_docs_and_prose_run_nothing(self):
        self.assertEqual(
            running(
                "README.md",
                "CLAUDE.md",
                "docs/guides/how-to-use-hooks.md",
                "docs/intro/quickstart.md",
                "design/server.md",
                "vhs/demo.tape",
                "dev/systemd/pasejo-credentials.socket",
                "dev/polkit/wtf.metio.pasejo.verify-user.policy",
                "REUSE.toml",
            ),
            set(),
        )

    def test_command_docs_are_snapshot_tests_of_the_check_job(self):
        self.assertEqual(running("docs/commands/pasejo-cmd-exec.md"), {"check", "ci-local"})
        self.assertEqual(running("docs/commands/pasejo-cmd-exec.in/.keep"), {"check", "ci-local"})

    def test_cli_snapshot_tests_run_the_check_job(self):
        self.assertEqual(running("tests/cmd/secret/add/add.md"), {"check", "ci-local"})

    def test_build_inputs_run_everything(self):
        for path in (
            "Cargo.toml",
            "Cargo.lock",
            "rust-toolchain.toml",
            ".cargo/config.toml",
            ".github/workflows/verify.yml",
            ".github/workflows/release.yml",
            "dev/build-static.sh",
            "vendor/webauthn_rp/src/lib.rs",
            "dev/ci_changes.py",
            "dev/ci_changes_test.py",
        ):
            with self.subTest(path=path):
                self.assertEqual(running(path), set(ci_changes.JOBS))

    def test_an_unknown_path_runs_everything(self):
        self.assertEqual(running("new-top-level-file"), set(ci_changes.JOBS))
        self.assertEqual(running("dev/new-script.sh"), set(ci_changes.JOBS))

    def test_markdown_inside_a_crate_belongs_to_the_crate(self):
        self.assertIn("server", running("crates/pasejo-server/README.md"))

    def test_the_cli_runs_its_consumers(self):
        self.assertEqual(
            running("src/main.rs"), {"check", "ci-local", "server", "web-extension-e2e"}
        )
        self.assertEqual(
            running("i18n/de/pasejo.ftl"), {"check", "ci-local", "server", "web-extension-e2e"}
        )

    def test_the_protocol_runs_every_workspace_job(self):
        self.assertEqual(
            running("crates/pasejo-protocol/src/lib.rs"),
            {"check", "ci-local", "server", "wasm", "model", "container", "web-extension-e2e"},
        )

    def test_the_mobile_core_skips_the_cli_and_the_images(self):
        self.assertEqual(
            running("crates/pasejo-mobile/src/files.rs"), {"check", "ci-local", "server", "model"}
        )

    def test_the_console_runs_the_server_and_its_image(self):
        self.assertEqual(
            running("crates/pasejo-server/web/app.js"),
            {"check", "ci-local", "server", "model", "container"},
        )

    def test_the_git_library_runs_its_own_job(self):
        self.assertEqual(running("crates/pasejo-git/src/lib.rs"), {"git"})
        self.assertEqual(
            running("crates/pasejo-git/Cargo.lock"), {"git", "dependencies"}
        )

    def test_a_crate_manifest_also_runs_the_dependency_checks(self):
        self.assertIn("dependencies", running("crates/pasejo-match/Cargo.toml"))
        self.assertEqual(running("deny.toml"), {"dependencies"})

    def test_the_release_build_runs_only_for_build_inputs(self):
        self.assertNotIn("build", running("src/main.rs", "crates/pasejo-server/src/app.rs"))
        self.assertEqual(running("dev/verify-windows-e2e.ps1"), {"check", "build"})

    def test_the_static_build_container_runs_the_release_build(self):
        self.assertEqual(running("dev/static.Containerfile"), {"check", "build"})

    def test_the_worker_runs_the_wasm_job(self):
        self.assertEqual(
            running("crates/pasejo-server-workers/src/lib.rs"), {"check", "ci-local", "wasm"}
        )

    def test_the_deployment_command_also_runs_the_server_job(self):
        for path in (
            "deploy/keys.mjs",
            "deploy/tests/fakes/wrangler.mjs",
            ".breto.edn",
            "wrangler.toml",
            "migrations/0001_directory.sql",
        ):
            with self.subTest(path=path):
                self.assertEqual(
                    running(f"crates/pasejo-server-workers/{path}"),
                    {"check", "ci-local", "server", "wasm"},
                )

    def test_the_admin_operations_run_the_wasm_job(self):
        self.assertTrue(
            {"check", "ci-local", "server", "wasm"} <= running("crates/pasejo-admin/src/lib.rs")
        )

    def test_the_console_module_runs_the_wasm_job(self):
        self.assertEqual(
            running("crates/pasejo-console-wasm/src/lib.rs"), {"check", "ci-local", "wasm"}
        )
        self.assertEqual(running("dev/build-console-wasm.sh"), {"wasm"})
        self.assertEqual(running("dev/build-console-wasm-test.sh"), {"wasm"})
        self.assertEqual(
            running("crates/pasejo-server/web/js/xwing.wasm"),
            {"check", "ci-local", "server", "wasm", "model", "container"},
        )

    def test_the_console_core_runs_the_wasm_job(self):
        self.assertEqual(
            running("crates/pasejo-console-core/src/lib.rs"), {"check", "ci-local", "wasm"}
        )
        self.assertEqual(
            running("crates/pasejo-server/web/js/core.wasm"),
            {"check", "ci-local", "server", "wasm", "model", "container"},
        )

    def test_format_and_lint_configuration_runs_the_jobs_that_read_it(self):
        self.assertEqual(running("rustfmt.toml"), {"ci-local", "git"})
        self.assertEqual(running("clippy.toml"), {"ci-local", "git"})

    def test_paths_outside_the_workspace_skip_the_local_gate(self):
        for path in (
            "dev/verify-windows-e2e.ps1",
            "deny.toml",
            "crates/pasejo-git/src/lib.rs",
            "crates/pasejo-git/Cargo.toml",
            "crates/pasejo-git/Cargo.lock",
        ):
            with self.subTest(path=path):
                self.assertNotIn("ci-local", running(path))

    def test_container_inputs(self):
        self.assertEqual(running(".dockerignore"), {"container"})
        self.assertEqual(running("LICENSES/AGPL-3.0-or-later.txt"), {"container"})
        self.assertEqual(running("LICENSES/0BSD.txt"), set())

    def test_no_paths_run_nothing(self):
        self.assertEqual(running(), set())


class Matching(unittest.TestCase):
    def test_a_pattern_without_a_slash_matches_top_level_paths_only(self):
        self.assertTrue(ci_changes.matches("README.md", "*.md"))
        self.assertFalse(ci_changes.matches("tests/cmd/a.md", "*.md"))

    def test_a_star_crosses_directories(self):
        self.assertTrue(ci_changes.matches(".github/workflows/verify.yml", ".github/*"))


class Graph(unittest.TestCase):
    def write(self, root, directory, text):
        path = Path(root, directory, "Cargo.toml")
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)

    def test_dev_dependencies_count_for_the_roots_only(self):
        with tempfile.TemporaryDirectory() as root:
            self.write(
                root,
                ".",
                '[package]\nname = "top"\n[workspace]\nmembers = ["crates/*"]\n'
                'exclude = ["crates/out"]\n'
                '[dependencies]\na = { path = "crates/a" }\n',
            )
            self.write(
                root,
                "crates/a",
                '[package]\nname = "a"\n[dev-dependencies]\nb = { path = "../b" }\n',
            )
            self.write(
                root,
                "crates/b",
                '[package]\nname = "b"\n[target.\'cfg(unix)\'.dependencies]\n'
                'renamed = { path = "../c", package = "c" }\n',
            )
            self.write(root, "crates/c", '[package]\nname = "c"\n')
            self.write(root, "crates/out", '[package]\nname = "out"\n')
            packages = ci_changes.workspace(Path(root))
            self.assertEqual(set(packages), {"top", "a", "b", "c"})
            self.assertEqual(packages["b"].dependencies, {"c"})
            self.assertEqual(ci_changes.closure(packages, {"top"}, True), {"top", "a"})
            self.assertEqual(
                ci_changes.closure(packages, {"a"}, True), {"a", "b", "c"}
            )
            self.assertEqual(ci_changes.closure(packages, {"a"}, False), {"a"})


class CargoMetadata(unittest.TestCase):
    def test_the_parsed_graph_matches_cargo_metadata(self):
        if shutil.which("cargo") is None:
            if os.environ.get("CI_CHANGES_REQUIRE_CARGO"):
                self.fail("cargo is not on PATH")
            self.skipTest("cargo is not on PATH")
        metadata = json.loads(
            subprocess.run(
                ["cargo", "metadata", "--format-version", "1", "--no-deps"],
                cwd=ci_changes.ROOT,
                check=True,
                capture_output=True,
                text=True,
            ).stdout
        )
        root = Path(metadata["workspace_root"])
        expected = {}
        for package in metadata["packages"]:
            directory = Path(package["manifest_path"]).parent.relative_to(root).as_posix()
            normal, dev = set(), set()
            for dependency in package["dependencies"]:
                if dependency.get("path"):
                    (dev if dependency["kind"] == "dev" else normal).add(dependency["name"])
            expected[package["name"]] = (directory, normal, dev)
        actual = {
            name: (p.directory, p.dependencies, p.dev_dependencies)
            for name, p in PACKAGES.items()
        }
        self.assertEqual(actual, expected)

    def test_every_job_package_exists(self):
        for job, (roots, _) in ci_changes.JOB_PACKAGES.items():
            with self.subTest(job=job):
                self.assertLessEqual(roots, set(PACKAGES))


if __name__ == "__main__":
    unittest.main()
