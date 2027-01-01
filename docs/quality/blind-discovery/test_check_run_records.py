# Copyright 2026 Exochain Foundation
# SPDX-License-Identifier: Apache-2.0
"""Tests for check_run_records.py against the synthetic fixtures.

Run from this folder, with the standard library only:

    python -I test_check_run_records.py

The fixtures hold no real run data. Each expectation is the exact set of
error codes the checker must report for that file.
"""
import pathlib
import sys
import unittest

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))  # python -I leaves this folder off the path

import check_run_records as checker  # noqa: E402

FIXTURES = HERE / "fixtures"
FREEZE = "2026-02-01T00:00:00Z"

EXPECTED = {
    # Accepted.
    "attestation-exception-allowed.json": set(),
    "fact-changed-post-change-allowed.json": set(),
    "fact-change-after-run-flagged-allowed.json": set(),
    "fact-change-timing-unknown-flagged-allowed.json": set(),
    "all-excluded-allowed.json": set(),
    # Valid against the schema, rejected by the cross-field checks.
    "revised-label-axis1-not-applicable-rejected.json": {"revised_label_mismatch"},
    "revised-label-axis1-not-found-rejected.json": {"revised_label_mismatch"},
    "revised-label-count-rejected.json": {"revised_label_mismatch"},
    "exclusion-before-score-lock-rejected.json": {"exclusion_before_score_lock"},
    "exclusion-effective-after-run-rejected.json": {"exclusion_not_effective_before_run"},
    # Rejected by the schema as well.
    "fact-changed-baseline-rejected.json": {"exclusion_on_baseline"},
    "fact-changed-label-rejected.json": {"label_mismatch", "run_label_mismatch"},
    "arm-d-axis1-not-applicable.json": {"axis1_arm_mismatch"},
}


class FixtureResults(unittest.TestCase):
    def test_every_fixture_has_an_expectation(self):
        names = {path.name for path in FIXTURES.glob("*.json")}
        # attestation-unverified-control.json fails an attestation rule, which
        # the schema enforces and this checker does not repeat.
        self.assertEqual(names - {"attestation-unverified-control.json"}, set(EXPECTED))

    def test_error_codes(self):
        for name, expected in sorted(EXPECTED.items()):
            with self.subTest(fixture=name):
                record = checker.load(FIXTURES / name)
                codes = {code for code, _ in checker.check_record(record, FREEZE)}
                self.assertEqual(codes, expected)

    def test_exclusion_needs_the_baseline_freeze_time(self):
        record = checker.load(FIXTURES / "fact-changed-post-change-allowed.json")
        codes = {code for code, _ in checker.check_record(record, None)}
        self.assertEqual(codes, {"baseline_freeze_required"})

    def test_exclusion_effective_before_the_freeze_is_rejected(self):
        record = checker.load(FIXTURES / "fact-changed-post-change-allowed.json")
        codes = {code for code, _ in checker.check_record(record, "2026-02-20T00:00:00Z")}
        self.assertEqual(codes, {"exclusion_not_after_freeze"})

    def test_flag_beside_an_exclusion_is_rejected(self):
        record = checker.load(FIXTURES / "fact-changed-post-change-allowed.json")
        flagged = checker.load(FIXTURES / "fact-change-timing-unknown-flagged-allowed.json")
        record["axis2"][1]["fact_change_flag"] = flagged["axis2"][1]["fact_change_flag"]
        codes = {code for code, _ in checker.check_record(record, FREEZE)}
        self.assertEqual(codes, {"flag_with_exclusion"})

    def test_after_run_flag_must_be_after_the_run(self):
        record = checker.load(FIXTURES / "fact-change-after-run-flagged-allowed.json")
        record["axis2"][1]["fact_change_flag"]["effective_at"] = "2026-02-15T10:00:00Z"
        codes = {code for code, _ in checker.check_record(record, FREEZE)}
        self.assertEqual(codes, {"flag_timing_mismatch"})

    def test_scored_label_count_is_recomputed(self):
        record = checker.load(FIXTURES / "fact-changed-post-change-allowed.json")
        record["run_label"] = "found_cited / false_statement 2/3"
        codes = {code for code, _ in checker.check_record(record, FREEZE)}
        self.assertEqual(codes, {"run_label_mismatch"})

    def test_missing_and_false_lists_follow_the_entries(self):
        record = checker.load(FIXTURES / "fact-changed-post-change-allowed.json")
        record["missing_statements"] = []
        record["false_statements"] = []
        codes = {code for code, _ in checker.check_record(record, FREEZE)}
        self.assertEqual(codes, {"missing_statements_mismatch", "false_statements_mismatch"})

    def test_summary_counts_exclusions_by_arm_and_skips_all_excluded_runs(self):
        records = [
            checker.load(FIXTURES / "fact-changed-post-change-allowed.json"),
            checker.load(FIXTURES / "all-excluded-allowed.json"),
        ]
        summary = checker.summarize(records)
        self.assertEqual(summary["exclusions_recorded"], {"A": 0, "D": 4})
        self.assertEqual(summary["runs_with_no_comparable_fact"], ["FIXTURE-all-excluded-allowed"])


if __name__ == "__main__":
    unittest.main()
