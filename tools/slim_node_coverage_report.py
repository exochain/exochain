#!/usr/bin/env python3
# Copyright 2026 Exochain Foundation
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at:
#
#     https://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
#
# SPDX-License-Identifier: Apache-2.0

"""Summarize a cargo-llvm-cov JSON export for the locked slim exochain-node selection (#902).

Reads the JSON written by

    cargo llvm-cov --locked -p exochain-node --no-default-features \
        --features trust-fabric --json --output-path <json> -- --test-threads=1

and writes a Markdown summary plus a redacted JSON copy. Per-file numbers are
llvm-cov summary.lines (covered/count). The scoped figure excludes the
crates/exo-node files listed in tarpaulin.toml exclude-files, the same scope
as the local #902 measurement.

No source path is ever published. Every file gets an opaque label ("node file
NNN", numbered in git blob ID order) next to its git blob ID. Two restricted
files are recognized by blob ID and carry a restricted row ID and note instead.

The reporter fails closed. It exits 1, leaves no report in the output
directory, and prints a diagnostic without any path when:

- a restricted blob ID is not matched by exactly one measured file (the file
  was changed, is missing, or is duplicated);
- the git blob lookup fails for any measured exochain-node file;
- crates/exo-node has uncommitted changes, so HEAD blob IDs would not describe
  the measured sources;
- the given commit ID is not the full HEAD commit ID of the checkout; or
- anything else goes wrong while reading the input or writing the report.

After an intended edit to a restricted file, update its key in RESTRICTED_ROWS
in the same change.

Environment (all optional): REPORT_TOOLCHAIN, REPORT_LLVM_COV, REPORT_RUN_URL,
and REPORT_MERGE_COMMIT, the synthetic pull_request merge commit, which is
recorded separately from the measured commit.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import tomllib
from pathlib import Path

NODE_PREFIX = "crates/exo-node/"
SUMMARY_NAME = "slim-node-coverage-summary.md"
REDACTED_NAME = "slim-node-coverage-redacted.json"
OBJECT_ID = re.compile(r"[0-9a-f]{40}")

# Restricted rows from the #902 audit handoff, keyed by git blob ID.
RESTRICTED_ROWS = {
    "e5a930446418a650cbacfe56f82dd714744b95d3": (
        "restricted row A",
        "production node module for the receipt/credential API routes",
    ),
    "f8def6721b0d17ddda2de331057310fc60417571": (
        "restricted row B",
        "ignored test code: every counted line is inside a #[cfg(test)] module "
        "holding one #[ignore] live Microsoft RFC 3161 TSA preflight test and "
        "its helper; kept in the denominator",
    ),
}


class ReportWithheld(Exception):
    """Publication is unsafe. The message is printed, so it must not hold a path."""


def git(root: Path, *args: str) -> str:
    """Run git and return stdout. Its stderr is dropped because it can name paths."""
    result = subprocess.run(
        ["git", *args], cwd=root, check=False, capture_output=True, text=True
    )
    if result.returncode != 0:
        raise ReportWithheld("a git lookup failed")
    return result.stdout.strip()


def repo_relative(filename: str, root: Path) -> str:
    path = Path(filename)
    try:
        return path.resolve().relative_to(root).as_posix()
    except ValueError:
        marker = "/" + NODE_PREFIX
        index = filename.find(marker)
        return filename[index + 1 :] if index >= 0 else filename


def blob_id(root: Path, rel: str) -> str:
    blob = git(root, "rev-parse", "HEAD:" + rel)
    if not OBJECT_ID.fullmatch(blob):
        raise ReportWithheld("a git lookup returned no blob ID")
    return blob


def require_restricted_once(blobs: list[str]) -> None:
    problems = [
        f"{label} matched {blobs.count(blob)} measured files"
        for blob, (label, _) in RESTRICTED_ROWS.items()
        if blobs.count(blob) != 1
    ]
    if problems:
        raise ReportWithheld("; ".join(problems) + "; expected exactly 1 each")


def pct(covered: int, count: int) -> str:
    return f"{(100.0 * covered / count):.2f}%" if count else "n/a"


def remove_outputs(out_dir: Path) -> None:
    for name in (SUMMARY_NAME, REDACTED_NAME):
        (out_dir / name).unlink(missing_ok=True)


def publish(json_path: Path, out_dir: Path, commit: str) -> None:
    root = Path(git(Path.cwd(), "rev-parse", "--show-toplevel")).resolve()
    if commit != git(root, "rev-parse", "HEAD"):
        raise ReportWithheld("the given commit ID is not the full HEAD commit ID")
    if git(root, "status", "--porcelain", "--", NODE_PREFIX):
        raise ReportWithheld("crates/exo-node has uncommitted changes")
    merge_commit = os.environ.get("REPORT_MERGE_COMMIT", "")
    if merge_commit and not OBJECT_ID.fullmatch(merge_commit):
        raise ReportWithheld("REPORT_MERGE_COMMIT is not a full commit ID")

    exclude = tomllib.loads((root / "tarpaulin.toml").read_text())["default"]["exclude-files"]
    node_excluded = {p for p in exclude if p.startswith(NODE_PREFIX)}

    data = json.loads(json_path.read_text())["data"][0]
    rows = []
    for entry in data["files"]:
        rel = repo_relative(entry["filename"], root)
        if not rel.startswith(NODE_PREFIX):
            continue
        lines = entry["summary"]["lines"]
        blob = blob_id(root, rel)
        restricted = RESTRICTED_ROWS.get(blob)
        rows.append(
            {
                "blob": blob,
                "label": restricted[0] if restricted else "",
                "note": restricted[1] if restricted else "",
                "restricted": restricted is not None,
                "excluded": rel in node_excluded,
                "covered": lines["covered"],
                "count": lines["count"],
            }
        )
    require_restricted_once([r["blob"] for r in rows])
    # Blob order, not path order, so the numbering says nothing about names.
    rows.sort(key=lambda r: (r["restricted"], r["label"], r["blob"]))
    for number, row in enumerate(rows, start=1):
        if not row["restricted"]:
            row["label"] = f"node file {number:03d}"

    def total(selected):
        return (
            sum(r["covered"] for r in selected),
            sum(r["count"] for r in selected),
        )

    all_cov, all_cnt = total(rows)
    sc_cov, sc_cnt = total([r for r in rows if not r["excluded"]])
    ex_cov, ex_cnt = total([r for r in rows if r["excluded"]])
    found = sorted(r["label"] for r in rows if r["restricted"])

    toolchain = os.environ.get("REPORT_TOOLCHAIN", "unknown")
    llvm_cov = os.environ.get("REPORT_LLVM_COV", "unknown")
    run_url = os.environ.get("REPORT_RUN_URL", "")

    md = []
    md.append("# #902 hosted slim exochain-node coverage report")
    md.append("")
    md.append("- Measured commit: BT" + commit + "BT")
    if merge_commit:
        md.append("- Pull request merge commit (not measured): BT" + merge_commit + "BT")
    md.append(
        "- Selection: locked slim trust-fabric "
        "(BT-p exochain-node --no-default-features --features trust-fabricBT, BT--lockedBT)"
    )
    md.append("- Toolchain: " + toolchain + "; " + llvm_cov)
    if run_url:
        md.append("- Workflow run: " + run_url)
    md.append(
        "- Scope: exochain-node files, minus the exochain-node files in "
        "BTtarpaulin.tomlBT BTexclude-filesBT. Numbers are llvm-cov BTsummary.linesBT."
    )
    md.append(
        "- This report is evidence only. It is not a gate and does not change "
        "Gate 3, which measures the default workspace with cargo-tarpaulin."
    )
    md.append("")
    md.append("| Scope | Covered / counted lines | Percent |")
    md.append("|---|---|---|")
    md.append(f"| exochain-node, all files | {all_cov}/{all_cnt} | {pct(all_cov, all_cnt)} |")
    md.append(f"| **exochain-node, scoped** | **{sc_cov}/{sc_cnt}** | **{pct(sc_cov, sc_cnt)}** |")
    md.append(
        f"| exochain-node files excluded by BTtarpaulin.tomlBT | {ex_cov}/{ex_cnt} | {pct(ex_cov, ex_cnt)} |"
    )
    md.append("")
    md.append("Restricted rows found by blob ID: " + ", ".join(found) + ".")
    md.append("")
    md.append("| File | Git blob | Covered / counted | Percent | In scoped total | Note |")
    md.append("|---|---|---|---|---|---|")
    for r in rows:
        md.append(
            f"| {r['label']} | BT{r['blob']}BT | {r['covered']}/{r['count']} | "
            f"{pct(r['covered'], r['count'])} | {'no' if r['excluded'] else 'yes'} | {r['note']} |"
        )
    md.append("")
    redacted = {
        "commit": commit,
        "merge_commit": merge_commit or None,
        "selection": "cargo llvm-cov --locked -p exochain-node --no-default-features --features trust-fabric",
        "scoped": {"covered": sc_cov, "count": sc_cnt},
        "all_node": {"covered": all_cov, "count": all_cnt},
        "files": [
            {
                "file": r["label"],
                "blob": r["blob"],
                "covered": r["covered"],
                "count": r["count"],
                "in_scoped_total": not r["excluded"],
                "note": r["note"],
            }
            for r in rows
        ],
    }
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / SUMMARY_NAME).write_text("\n".join(md).replace("BT", chr(96)))
    (out_dir / REDACTED_NAME).write_text(json.dumps(redacted, indent=2) + "\n")

    print(f"scoped slim exochain-node: {sc_cov}/{sc_cnt} = {pct(sc_cov, sc_cnt)}")
    print("restricted rows found: " + ", ".join(found))


def main() -> int:
    if len(sys.argv) != 4:
        print(
            "usage: slim_node_coverage_report.py <llvm-cov.json> <out-dir> <commit-sha>",
            file=sys.stderr,
        )
        return 2
    json_path, out_dir, commit = Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3]
    try:
        # A report left by an earlier run must not outlive a withheld one.
        remove_outputs(out_dir)
        publish(json_path, out_dir, commit)
    except Exception as error:  # noqa: BLE001 - a traceback could print a path
        reason = (
            str(error)
            if isinstance(error, ReportWithheld)
            else f"unexpected {type(error).__name__}"
        )
        print(f"coverage report withheld: {reason}", file=sys.stderr)
        try:
            remove_outputs(out_dir)
        except OSError:
            print("could not remove a partial report", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
