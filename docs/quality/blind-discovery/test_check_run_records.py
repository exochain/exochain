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
# The freeze comment's timestamp in the synthetic examples.
FREEZE = "2026-01-01T00:00:00Z"
MAP = checker.load_map(HERE / "synthetic-applicability-map.json")

EXPECTED = {
    # Accepted.
    "attestation-exception-allowed.json": set(),
    "fact-changed-post-change-allowed.json": set(),
    "fact-change-after-run-flagged-allowed.json": set(),
    "fact-change-timing-unknown-flagged-allowed.json": set(),
    "all-excluded-allowed.json": set(),
    "not-found-same-cell-allowed.json": set(),
    "run-at-freeze-comment-allowed.json": set(),
    # Valid against the schema, rejected by the cross-field checks.
    "revised-label-axis1-not-applicable-rejected.json": {"revised_label_mismatch"},
    "revised-label-axis1-not-found-rejected.json": {"revised_label_mismatch"},
    "revised-label-count-rejected.json": {"revised_label_mismatch"},
    "exclusion-before-score-lock-rejected.json": {"exclusion_before_score_lock"},
    "exclusion-effective-after-run-rejected.json": {"exclusion_not_effective_before_run"},
    "run-before-freeze-comment-rejected.json": {"run_before_freeze"},
    "flag-observed-before-effective-rejected.json": {"flag_dates_out_of_order"},
    "flag-observed-after-recorded-rejected.json": {"flag_dates_out_of_order"},
    "fact-omitted-rejected.json": {"fact_missing"},
    "fact-duplicate-rejected.json": {"fact_duplicate"},
    "fact-extra-rejected.json": {"fact_extra"},
    # Rejected by the schema as well.
    "fact-changed-baseline-rejected.json": {"exclusion_on_baseline"},
    "fact-changed-label-rejected.json": {"label_mismatch", "run_label_mismatch"},
    "arm-d-axis1-not-applicable.json": {"axis1_arm_mismatch", "fact_missing"},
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
                codes = {code for code, _ in checker.check_record(record, FREEZE, MAP)}
                self.assertEqual(codes, expected)

    def test_every_record_needs_the_freeze_time(self):
        for name in ("fact-changed-post-change-allowed.json", "run-at-freeze-comment-allowed.json"):
            with self.subTest(fixture=name):
                record = checker.load(FIXTURES / name)
                codes = {code for code, _ in checker.check_record(record, None, MAP)}
                self.assertEqual(codes, {"baseline_freeze_required"})

    def test_omitted_and_extra_facts_pass_when_no_map_is_given(self):
        # This is the gap the map closes: without it the counts still agree.
        for name in ("fact-omitted-rejected.json", "fact-extra-rejected.json"):
            with self.subTest(fixture=name):
                record = checker.load(FIXTURES / name)
                self.assertEqual(checker.check_record(record, FREEZE), [])

    def test_prompt_absent_from_the_map_is_rejected(self):
        record = checker.load(FIXTURES / "run-at-freeze-comment-allowed.json")
        codes = {code for code, _ in checker.check_record(record, FREEZE, {"D-T2": ["V-GH-1"]})}
        self.assertEqual(codes, {"prompt_not_in_map"})

    def test_unknown_timing_flag_observation_order(self):
        record = checker.load(FIXTURES / "fact-change-timing-unknown-flagged-allowed.json")
        flag = [e for e in record["axis2"] if "fact_change_flag" in e][0]["fact_change_flag"]
        for when, expected in (("2026-12-31T00:00:00Z", {"flag_dates_out_of_order"}),
                               ("2025-12-31T00:00:00Z", {"flag_not_after_freeze"})):
            with self.subTest(observed_at=when):
                flag["observed_at"] = when
                codes = {code for code, _ in checker.check_record(record, FREEZE, MAP)}
                self.assertEqual(codes, expected)

    def test_repeated_run_id_is_rejected_and_counted_once(self):
        record = checker.load(FIXTURES / "fact-changed-post-change-allowed.json")
        codes = {code for code, _ in checker.check_set([record, record])}
        self.assertEqual(codes, {"duplicate_run_id"})
        self.assertEqual(checker.summarize([record, record])["exclusions_recorded"], {"A": 0, "D": 1})
        self.assertEqual(checker.check_set([record]), [])

    def test_exclusion_effective_before_the_freeze_is_rejected(self):
        record = checker.load(FIXTURES / "fact-changed-post-change-allowed.json")
        codes = {code for code, _ in checker.check_record(record, "2026-02-20T00:00:00Z", MAP)}
        self.assertEqual(codes, {"exclusion_not_after_freeze"})

    def test_flag_beside_an_exclusion_is_rejected(self):
        record = checker.load(FIXTURES / "fact-changed-post-change-allowed.json")
        flagged = checker.load(FIXTURES / "fact-change-timing-unknown-flagged-allowed.json")
        record["axis2"][1]["fact_change_flag"] = flagged["axis2"][1]["fact_change_flag"]
        codes = {code for code, _ in checker.check_record(record, FREEZE, MAP)}
        self.assertEqual(codes, {"flag_with_exclusion"})

    def test_after_run_flag_must_be_after_the_run(self):
        record = checker.load(FIXTURES / "fact-change-after-run-flagged-allowed.json")
        record["axis2"][1]["fact_change_flag"]["effective_at"] = "2026-02-15T10:00:00Z"
        codes = {code for code, _ in checker.check_record(record, FREEZE, MAP)}
        self.assertEqual(codes, {"flag_timing_mismatch"})

    def test_scored_label_count_is_recomputed(self):
        record = checker.load(FIXTURES / "fact-changed-post-change-allowed.json")
        record["run_label"] = "found_cited / false_statement 2/3"
        codes = {code for code, _ in checker.check_record(record, FREEZE, MAP)}
        self.assertEqual(codes, {"run_label_mismatch"})

    def test_missing_and_false_lists_follow_the_entries(self):
        record = checker.load(FIXTURES / "fact-changed-post-change-allowed.json")
        record["missing_statements"] = []
        record["false_statements"] = []
        codes = {code for code, _ in checker.check_record(record, FREEZE, MAP)}
        self.assertEqual(codes, {"missing_statements_mismatch", "false_statements_mismatch"})

    def test_summary_counts_exclusions_by_arm_and_skips_all_excluded_runs(self):
        records = [
            checker.load(FIXTURES / "fact-changed-post-change-allowed.json"),
            checker.load(FIXTURES / "all-excluded-allowed.json"),
        ]
        summary = checker.summarize(records)
        self.assertEqual(summary["exclusions_recorded"], {"A": 0, "D": 4})
        self.assertEqual(summary["runs_with_no_comparable_axis2_fact"], [{
            "run_id": "FIXTURE-all-excluded-allowed",
            "run_label": "found_cited / false_statement 1/3",
            "revised_run_label": "found_cited / all_excluded 0/0",
        }])

    def test_all_excluded_run_still_counts_for_discovery_and_sampling(self):
        records = [
            checker.load(FIXTURES / "all-excluded-allowed.json"),
            checker.load(FIXTURES / "not-found-same-cell-allowed.json"),
        ]
        summary = checker.summarize(records)
        self.assertEqual(summary["discovery"], [{
            "phase": "post_change", "product": "Example Chat", "model_identifier": "NOT_AVAILABLE",
            "search_condition": "search_on", "exposure": "none_detected", "found": 1, "runs": 2,
        }])
        self.assertEqual(summary["sampling_pool"],
                         ["FIXTURE-all-excluded-allowed", "FIXTURE-not-found-same-cell-allowed"])
        self.assertEqual([r["run_id"] for r in summary["runs_with_no_comparable_axis2_fact"]],
                         ["FIXTURE-all-excluded-allowed"])


if __name__ == "__main__":
    unittest.main()
