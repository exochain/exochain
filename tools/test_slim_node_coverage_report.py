#!/usr/bin/env python3
# Copyright 2026 Exochain Foundation
# SPDX-License-Identifier: Apache-2.0
"""Redaction and fail-closed tests for slim_node_coverage_report.py (stdlib only).

Each case runs the reporter as a subprocess in a throwaway git repository with
synthetic files, so exit codes, stdout, stderr and files on disk are the real
ones. Only the restricted blob IDs are replaced, with those of the fixtures.
"""

import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = ROOT / ".github/workflows/slim-node-coverage.yml"
SRC = "crates/exo-node/src/"
ALPHA, BETA = SRC + "restricted_alpha.rs", SRC + "restricted_beta.rs"
PLAIN, EXCLUDED = SRC + "plain_gamma.rs", SRC + "excluded_delta.rs"
COPY = SRC + "copied_epsilon.rs"
# path -> (covered, count)
LINES = {ALPHA: (80, 100), BETA: (0, 70), PLAIN: (30, 30), EXCLUDED: (1, 50)}
MERGE = "ab" * 20
OUTPUTS = {"slim-node-coverage-summary.md", "slim-node-coverage-redacted.json"}
DRIVER = """
import json, sys
sys.path.insert(0, sys.argv.pop(1))
import slim_node_coverage_report as report
a, b = json.loads(sys.argv.pop(1))
report.RESTRICTED_ROWS = {
    a: ("restricted row A", "note A"), b: ("restricted row B", "note B")}
sys.exit(report.main())
"""
# Stands in for git; misbehaves only for the blob lookup of restricted_alpha.rs.
FAKE_GIT = """#!/bin/sh
case "$*" in
  *HEAD:*restricted_alpha.rs) {action} ;;
esac
exec "{git}" "$@"
"""


class ReportTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.base = Path(temporary.name).resolve()
        self.repo, self.out = self.base / "repo", self.base / "report"
        self.env = {k: v for k, v in os.environ.items()
                    if not k.startswith(("REPORT_", "GIT_"))}
        self.env.update(GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1")
        (self.repo / SRC).mkdir(parents=True)
        self.git("init", "-q")
        (self.repo / "tarpaulin.toml").write_text(
            f'[default]\nexclude-files = ["{EXCLUDED}"]\n')
        for path in LINES:
            (self.repo / path).write_text(f"// fixture {LINES[path]}\n")
        self.commit()
        self.restricted = [self.git("rev-parse", "HEAD:" + p) for p in (ALPHA, BETA)]
        self.measured = dict(LINES)
        # A stale report must never survive a withheld run.
        self.out.mkdir()
        for name in OUTPUTS:
            (self.out / name).write_text("stale")

    def git(self, *args):
        return subprocess.run(["git", *args], cwd=self.repo, env=self.env, check=True,
                              capture_output=True, text=True).stdout.strip()

    def commit(self):
        self.git("add", "-A")
        self.git("-c", "user.name=t", "-c", "user.email=t@example.invalid",
                 "-c", "commit.gpgsign=false", "commit", "-qm", "fixture")

    def fake_git(self, action):
        directory = self.base / "bin"
        directory.mkdir()
        script = directory / "git"
        script.write_text(FAKE_GIT.format(action=action, git=shutil.which("git")))
        script.chmod(0o755)
        self.env["PATH"] = f"{directory}{os.pathsep}{self.env['PATH']}"

    def run_report(self, commit=None, raw=None):
        source = self.base / "coverage.json"
        files = [{"filename": str(self.repo / path),
                  "summary": {"lines": {"covered": covered, "count": count}}}
                 for path, (covered, count) in self.measured.items()]
        source.write_text(raw if raw is not None else json.dumps({"data": [{"files": files}]}))
        return subprocess.run(
            [sys.executable, "-B", "-c", DRIVER, str(ROOT / "tools"),
             json.dumps(self.restricted), str(source), str(self.out),
             commit or self.git("rev-parse", "HEAD")],
            cwd=self.repo, env=self.env, capture_output=True, text=True)

    def assert_no_paths(self, text):
        for path in (*LINES, COPY):
            self.assertNotIn(Path(path).stem, text)
        self.assertNotIn(SRC, text)
        self.assertNotIn(str(self.base), text)

    def assert_withheld(self, result, reason):
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertEqual(result.stdout, "")
        self.assertIn("coverage report withheld: ", result.stderr)
        self.assertIn(reason, result.stderr)
        self.assertNotIn("Traceback", result.stderr)
        self.assert_no_paths(result.stderr)
        self.assertEqual(list(self.out.iterdir()), [])

    def test_valid_report_is_opaque_and_keeps_row_b(self):
        self.env["REPORT_MERGE_COMMIT"] = MERGE
        result = self.run_report()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual({p.name for p in self.out.iterdir()}, OUTPUTS)
        summary = (self.out / "slim-node-coverage-summary.md").read_text()
        artifact = (self.out / "slim-node-coverage-redacted.json").read_text()
        for text in (result.stdout, result.stderr, summary, artifact):
            self.assert_no_paths(text)
        data, head = json.loads(artifact), self.git("rev-parse", "HEAD")
        rows = {row["file"]: row for row in data["files"]}
        self.assertEqual(set(rows), {"node file 001", "node file 002",
                                     "restricted row A", "restricted row B"})
        row_b = rows["restricted row B"]
        self.assertEqual((row_b["covered"], row_b["count"], row_b["in_scoped_total"]),
                         (0, 70, True))
        self.assertIn(f"| restricted row B | `{self.restricted[1]}` | 0/70 | 0.00% | yes |",
                      summary)
        # 80 + 0 + 30 of 100 + 70 + 30: row B's 70 lines stay in the denominator.
        self.assertEqual(data["scoped"], {"covered": 110, "count": 200})
        self.assertIn("**110/200** | **55.00%**", summary)
        self.assertEqual((data["commit"], data["merge_commit"]), (head, MERGE))
        self.assertIn(f"- Measured commit: `{head}`", summary)
        self.assertIn(f"merge commit (not measured): `{MERGE}`", summary)

    def test_push_report_has_no_merge_commit(self):
        self.assertEqual(self.run_report().returncode, 0)
        data = json.loads((self.out / "slim-node-coverage-redacted.json").read_text())
        self.assertIsNone(data["merge_commit"])
        self.assertNotIn("merge commit",
                         (self.out / "slim-node-coverage-summary.md").read_text())

    def test_changed_restricted_file_is_withheld(self):
        for path, label in ((ALPHA, "row A"), (BETA, "row B")):
            with self.subTest(label):
                original = (self.repo / path).read_text()
                (self.repo / path).write_text(original + "// ordinary edit\n")
                self.commit()
                self.assert_withheld(self.run_report(), f"restricted {label} matched 0")
                (self.repo / path).write_text(original)
                self.commit()

    def test_missing_restricted_file_is_withheld(self):
        for path, label in ((ALPHA, "row A"), (BETA, "row B")):
            with self.subTest(label):
                self.measured = {p: n for p, n in LINES.items() if p != path}
                self.assert_withheld(self.run_report(), f"restricted {label} matched 0")

    def test_duplicated_restricted_file_is_withheld(self):
        shutil.copy(self.repo / ALPHA, self.repo / COPY)
        self.commit()
        self.measured[COPY] = (80, 100)
        self.assert_withheld(self.run_report(), "restricted row A matched 2")

    def test_changed_original_with_unchanged_copy_exposes_no_path(self):
        # Each identity matches once, but the edited original is unrecognized.
        shutil.copy(self.repo / ALPHA, self.repo / COPY)
        (self.repo / ALPHA).write_text("// edited\n")
        self.commit()
        self.measured[COPY] = (80, 100)
        result = self.run_report()
        self.assertEqual(result.returncode, 0, result.stderr)
        for text in (result.stdout, result.stderr,
                     *(p.read_text() for p in self.out.iterdir())):
            self.assert_no_paths(text)

    def test_failed_lookup_is_withheld(self):
        self.fake_git('echo "fatal: bad path $*" >&2; exit 128')
        self.assert_withheld(self.run_report(), "a git lookup failed")

    def test_empty_lookup_is_withheld(self):
        self.fake_git("exit 0")
        self.assert_withheld(self.run_report(), "returned no blob ID")

    def test_failed_lookup_of_an_ordinary_file_is_withheld(self):
        self.measured[COPY] = (1, 1)
        self.assert_withheld(self.run_report(), "a git lookup failed")

    def test_uncommitted_node_change_is_withheld(self):
        (self.repo / ALPHA).write_text("// not committed\n")
        self.assert_withheld(self.run_report(), "uncommitted changes")

    def test_commit_other_than_head_is_withheld(self):
        for commit in (MERGE, self.git("rev-parse", "--short", "HEAD")):
            self.assert_withheld(self.run_report(commit=commit), "not the full HEAD")

    def test_unexpected_error_prints_no_traceback_or_path(self):
        entry = json.dumps({"data": [{"files": [{"filename": str(self.repo / ALPHA)}]}]})
        self.assert_withheld(self.run_report(raw=entry), "unexpected KeyError")
        self.assert_withheld(self.run_report(raw="{"), "unexpected JSONDecodeError")


class WorkflowTests(unittest.TestCase):
    def test_artifact_and_report_use_the_measured_commit(self):
        text = WORKFLOW.read_text()
        self.assertIn("name: slim-node-coverage-${{ steps.source.outputs.commit }}\n", text)
        self.assertIn('measured_commit="$(git rev-parse HEAD)"\n', text)
        self.assertIn('echo "commit=$measured_commit" >> "$GITHUB_OUTPUT"\n', text)
        self.assertIn("MEASURED_COMMIT: ${{ steps.source.outputs.commit }}\n", text)
        merge = "${{ github.event_name == 'pull_request' && github.sha || '' }}"
        self.assertIn(f"REPORT_MERGE_COMMIT: {merge}\n", text)
        # github.sha is otherwise used only as the push fallback of the checkout ref.
        uses = [line.strip() for line in text.splitlines()
                if re.search(r"\$\{\{.*github\.sha", line)]
        self.assertEqual(uses, [
            "ref: ${{ github.event.pull_request.head.sha || github.sha }}",
            f"MERGE_COMMIT: {merge}",
            f"REPORT_MERGE_COMMIT: {merge}",
        ])


if __name__ == "__main__":
    unittest.main()
