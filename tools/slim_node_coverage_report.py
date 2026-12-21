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

Two exochain-node source files are reported only by restricted row ID and git
blob ID, never by path, in both outputs. They are recognized by blob ID, so the
report stays stable if a file is renamed. Every other file is listed by its
repository path.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tomllib
from pathlib import Path

NODE_PREFIX = "crates/exo-node/"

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


def repo_relative(filename: str, root: Path) -> str:
    path = Path(filename)
    try:
        return path.resolve().relative_to(root).as_posix()
    except ValueError:
        marker = "/" + NODE_PREFIX
        index = filename.find(marker)
        return filename[index + 1 :] if index >= 0 else filename


def blob_id(root: Path, rel: str) -> str:
    result = subprocess.run(
        ["git", "rev-parse", "HEAD:" + rel],
        cwd=root,
        check=False,
        capture_output=True,
        text=True,
    )
    return result.stdout.strip() if result.returncode == 0 else ""


def pct(covered: int, count: int) -> str:
    return f"{(100.0 * covered / count):.2f}%" if count else "n/a"


def main() -> int:
    if len(sys.argv) != 4:
        print(
            "usage: slim_node_coverage_report.py <llvm-cov.json> <out-dir> <commit-sha>",
            file=sys.stderr,
        )
        return 2
    json_path, out_dir, commit = Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3]
    root = Path(
        subprocess.run(
            ["git", "rev-parse", "--show-toplevel"],
            check=True,
            capture_output=True,
            text=True,
        ).stdout.strip()
    ).resolve()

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
                "path": rel,
                "blob": blob,
                "label": restricted[0] if restricted else rel,
                "note": restricted[1] if restricted else "",
                "restricted": restricted is not None,
                "excluded": rel in node_excluded,
                "covered": lines["covered"],
                "count": lines["count"],
            }
        )
    rows.sort(key=lambda r: (r["restricted"], r["label"]))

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
    md.append("- Commit: BT" + commit + "BT")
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
    md.append("Restricted rows found by blob ID: " + (", ".join(found) if found else "none") + ".")
    md.append("")
    md.append("| File | Git blob | Covered / counted | Percent | In scoped total | Note |")
    md.append("|---|---|---|---|---|---|")
    for r in rows:
        md.append(
            f"| {r['label']} | BT{r['blob']}BT | {r['covered']}/{r['count']} | "
            f"{pct(r['covered'], r['count'])} | {'no' if r['excluded'] else 'yes'} | {r['note']} |"
        )
    md.append("")
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "slim-node-coverage-summary.md").write_text("\n".join(md).replace("BT", chr(96)))

    redacted = {
        "commit": commit,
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
    (out_dir / "slim-node-coverage-redacted.json").write_text(json.dumps(redacted, indent=2) + "\n")

    print(f"scoped slim exochain-node: {sc_cov}/{sc_cnt} = {pct(sc_cov, sc_cnt)}")
    print("restricted rows found: " + (", ".join(found) if found else "none"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
