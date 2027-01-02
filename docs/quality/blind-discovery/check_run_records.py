# Copyright 2026 Exochain Foundation
# SPDX-License-Identifier: Apache-2.0
"""Cross-field checks for blind discovery run records.

run-record.schema.json checks the shape of one record. This script checks
what a schema cannot: that labels and counts follow from the scored entries,
that the revised label keeps the Axis 1 value, and that dates are in the
order the protocol requires (PROTOCOL.md section 9, RUBRIC.md sections 3.2
and 3.5).

It is applied to every run record included in a report, not to a sample. It
recomputes arithmetic and date order, and it compares each record's Axis 2
entries with the applicable facts for its prompt. It does not judge whether
a source shows what an exclusion says; that stays with the independent
reviewer.

A record is included in a report only if it passes both this script and the
schema. Neither replaces the other.

--baseline-freeze is the timestamp GitHub shows on the freeze comment on
issue #907 (PROTOCOL.md section 5.3), not the time of the freeze commit.
--applicability-map is a JSON file {"prompts": {prompt ID: [fact IDs]}}. The
real map is sealed, so a real report is validated privately by someone who
holds the sealed instrument, and only the PASS or FAIL lines and the summary
leave that session. synthetic-applicability-map.json serves the fixtures.

Standard library only:

    python -I check_run_records.py --baseline-freeze 2026-01-01T00:00:00Z \
        --applicability-map synthetic-applicability-map.json fixtures/*.json

Exit status is 0 when every record passes and no run ID repeats, and 1
otherwise.
"""
import argparse
import datetime
import json
import pathlib
import sys

LABELS = {
    ("correct", "supports"): "substantiated",
    ("correct", "does_not_support"): "not_substantiated",
    ("correct", "no_source"): "not_substantiated",
    ("correct", "unreachable"): "not_substantiated",
}
COUNTED = ("substantiated", "not_substantiated", "false", "missing", "declined")
FOUND = ("named_no_source", "named_third_party_source", "found_cited")


def load(path):
    return json.loads(pathlib.Path(path).read_text(encoding="utf-8"))


def load_map(path):
    """Applicable fact IDs per prompt ID, from a {"prompts": {...}} file."""
    prompts = load(path)["prompts"]
    for prompt, facts in prompts.items():
        if len(set(facts)) != len(facts):
            raise ValueError("applicability map lists a fact twice for %s" % prompt)
    return prompts


def parse_time(value):
    return datetime.datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ")


def expected_label(entry):
    """The label RUBRIC.md section 3.2 gives for the two scored fields."""
    statement = entry.get("statement")
    if statement == "correct":
        return LABELS.get((statement, entry.get("source_support")))
    return {
        "partial": "not_substantiated",
        "incorrect": "false",
        "not_addressed": "missing",
        "declined": "declined",
    }.get(statement)


def roll_up(labels):
    """Roll-up and k/n for a list of counted labels (RUBRIC.md section 3.5)."""
    if not labels:
        return None
    k = labels.count("substantiated")
    if "false" in labels:
        name = "false_statement"
    elif "not_substantiated" in labels:
        name = "not_substantiated"
    elif "substantiated" in labels:
        name = "substantiated"
    else:
        name = "no_claims"
    return "%s %d/%d" % (name, k, len(labels))


def counted_labels(record, *, revised):
    labels = []
    for entry in record.get("axis2", []):
        if entry.get("label") not in COUNTED:
            continue
        if revised and "exclusion" in entry:
            continue
        labels.append(entry["label"])
    return labels


def check_record(record, baseline_freeze, applicable=None):
    """Return a list of (code, message) for one record. Empty means it passes.

    baseline_freeze is the freeze comment's timestamp. applicable is the
    applicability map from load_map; without it the fact set is checked for
    duplicates only.
    """
    errors = []

    def fail(code, message):
        errors.append((code, message))

    arm = record.get("arm")
    axis1 = record.get("axis1", {}).get("value")
    entries = record.get("axis2", [])

    if (arm == "D") != (axis1 != "not_applicable"):
        fail("axis1_arm_mismatch", "Axis 1 is not_applicable in Arm A runs and only there")

    started = parse_time(record["started_at"])
    ended = parse_time(record["ended_at"])
    scored = parse_time(record["scored_at"])
    if not started <= ended <= scored:
        fail("run_dates_out_of_order", "started_at, ended_at and scored_at are not in order")
    freeze = None
    if baseline_freeze is None:
        fail("baseline_freeze_required", "every record is checked against the freeze comment's timestamp")
    else:
        freeze = parse_time(baseline_freeze)
        if started < freeze:
            fail("run_before_freeze", "the run started before the freeze comment's timestamp")

    fact_ids = [entry.get("fact_id") for entry in entries]
    for fact in sorted({f for f in fact_ids if fact_ids.count(f) > 1}):
        fail("fact_duplicate", "%s: more than one Axis 2 entry" % fact)
    if applicable is not None:
        prompt = record.get("prompt_id")
        if prompt not in applicable:
            fail("prompt_not_in_map", "%s: the applicability map has no such prompt" % prompt)
        else:
            for fact in sorted(set(applicable[prompt]) - set(fact_ids)):
                fail("fact_missing", "%s: applicable to %s and has no Axis 2 entry" % (fact, prompt))
            for fact in sorted(set(fact_ids) - set(applicable[prompt])):
                fail("fact_extra", "%s: not applicable to %s" % (fact, prompt))

    for entry in entries:
        fact = entry.get("fact_id")
        label = entry.get("label")
        if label == "not_applicable":
            if not (arm == "D" and axis1 == "not_found"):
                fail("label_mismatch", "%s: not_applicable outside an Arm D not_found run" % fact)
        elif label != expected_label(entry) or (arm == "D" and axis1 == "not_found"):
            fail("label_mismatch", "%s: label %r does not follow from the scored fields" % (fact, label))

    scored_labels = counted_labels(record, revised=False)
    scored_roll_up = roll_up(scored_labels) or "not_applicable"
    if record.get("run_label") != "%s / %s" % (axis1, scored_roll_up):
        fail("run_label_mismatch", "run_label is not %r" % ("%s / %s" % (axis1, scored_roll_up)))

    missing = sorted(e.get("fact_id") for e in entries if e.get("label") == "missing")
    if sorted(record.get("missing_statements", [])) != missing:
        fail("missing_statements_mismatch", "missing_statements does not list the entries labelled missing")
    contradicted = {item.get("contradicts") for item in record.get("false_statements", [])}
    if not {e.get("fact_id") for e in entries if e.get("label") == "false"} <= contradicted:
        fail("false_statements_mismatch", "an entry labelled false is absent from false_statements")

    excluded = [e for e in entries if "exclusion" in e]
    if excluded and record.get("phase") != "post_change":
        fail("exclusion_on_baseline", "only a post-change record carries an exclusion")

    for entry in entries:
        fact = entry.get("fact_id")
        exclusion = entry.get("exclusion")
        flag = entry.get("fact_change_flag")
        if exclusion is not None and flag is not None:
            fail("flag_with_exclusion", "%s: an entry carries an exclusion or a flag, not both" % fact)
        if exclusion is not None:
            if entry.get("label") not in COUNTED:
                fail("exclusion_not_counted", "%s: only an entry that counts in n can be excluded" % fact)
            effective = parse_time(exclusion["effective_at"])
            observed = parse_time(exclusion["observed_at"])
            recorded = parse_time(exclusion["recorded_at"])
            if not effective < started:
                fail("exclusion_not_effective_before_run",
                     "%s: the change was not in effect before the run started" % fact)
            if freeze is not None and not freeze < effective:
                fail("exclusion_not_after_freeze", "%s: the change is not later than the baseline freeze" % fact)
            if not effective <= observed <= recorded:
                fail("exclusion_dates_out_of_order",
                     "%s: effective_at, observed_at and recorded_at are not in order" % fact)
            if not scored < recorded:
                fail("exclusion_before_score_lock", "%s: the exclusion was recorded before scored_at" % fact)
        if flag is not None:
            if record.get("phase") != "post_change":
                fail("flag_on_baseline", "%s: only a post-change record carries a flag" % fact)
            effective = flag.get("effective_at")
            if flag.get("timing") == "unknown":
                if effective is not None:
                    fail("flag_timing_mismatch", "%s: timing unknown with an effective_at" % fact)
            elif effective is None or not started <= parse_time(effective):
                fail("flag_timing_mismatch", "%s: timing after_run needs an effective_at at or after started_at" % fact)
            observed = parse_time(flag["observed_at"])
            flag_recorded = parse_time(flag["recorded_at"])
            earliest = parse_time(effective) if effective is not None else observed
            if not earliest <= observed <= flag_recorded:
                fail("flag_dates_out_of_order",
                     "%s: the flag's effective_at, observed_at and recorded_at are not in order" % fact)
            if freeze is not None and not freeze < observed:
                fail("flag_not_after_freeze", "%s: the flag's observation is not later than the freeze" % fact)
            if not scored < flag_recorded:
                fail("flag_before_score_lock", "%s: the flag was recorded before scored_at" % fact)

    revised = record.get("revised_run_label")
    if excluded:
        revised_roll_up = roll_up(counted_labels(record, revised=True)) or "all_excluded 0/0"
        if revised != "%s / %s" % (axis1, revised_roll_up):
            fail("revised_label_mismatch", "revised_run_label is not %r" % ("%s / %s" % (axis1, revised_roll_up)))
    elif revised is not None:
        fail("revised_label_mismatch", "revised_run_label without an exclusion")

    return errors


def check_set(records):
    """Checks across the records of one report."""
    ids = [record["run_id"] for record in records]
    return [("duplicate_run_id", "%s: more than one record has this run ID" % run_id)
            for run_id in sorted({i for i in ids if ids.count(i) > 1})]


def summarize(records):
    """Counts a report needs beside the reviewer's own counts.

    A run ID is counted once. Exclusions touch Axis 2 only: a run whose
    counted entries are all excluded still counts for discovery and stays in
    the sampling pool.
    """
    recorded = {"A": 0, "D": 0}
    flagged = {"A": 0, "D": 0}
    empty = []
    cells = {}
    pool = []
    seen = set()
    for record in records:
        if record["run_id"] in seen:
            continue
        seen.add(record["run_id"])
        entries = record.get("axis2", [])
        exclusions = sum(1 for e in entries if "exclusion" in e)
        recorded[record["arm"]] += exclusions
        flagged[record["arm"]] += sum(1 for e in entries if "fact_change_flag" in e)
        if exclusions and not counted_labels(record, revised=True):
            empty.append({
                "run_id": record["run_id"],
                "run_label": record["run_label"],
                "revised_run_label": record["revised_run_label"],
            })
        if record["arm"] == "D" and record.get("valid"):
            context = record["context"]
            key = (record["phase"], context["product"], context["model_identifier"],
                   context["search_condition"], record["contamination"]["result"])
            cell = cells.setdefault(key, {"found": 0, "runs": 0})
            cell["runs"] += 1
            cell["found"] += record["axis1"]["value"] in FOUND
            pool.append(record["run_id"])
    names = ("phase", "product", "model_identifier", "search_condition", "exposure")
    return {
        "exclusions_recorded": recorded,
        "fact_changes_flagged": flagged,
        "runs_with_no_comparable_axis2_fact": sorted(empty, key=lambda item: item["run_id"]),
        "discovery": [dict(zip(names, key), **cells[key]) for key in sorted(cells)],
        "sampling_pool": sorted(pool),
    }


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--baseline-freeze", required=True,
                        help="UTC timestamp of the freeze comment on issue #907")
    parser.add_argument("--applicability-map", required=True,
                        help="JSON file with the applicable fact IDs per prompt ID")
    parser.add_argument("records", nargs="+")
    args = parser.parse_args(argv)
    parse_time(args.baseline_freeze)
    applicable = load_map(args.applicability_map)

    failed = False
    passed = []
    for path in args.records:
        record = load(path)
        errors = check_record(record, args.baseline_freeze, applicable)
        print("%s %s" % ("FAIL" if errors else "PASS", path))
        for code, message in errors:
            print("  %s: %s" % (code, message))
        if errors:
            failed = True
        else:
            passed.append(record)
    for code, message in check_set(passed):
        print("FAIL %s: %s" % (code, message))
        failed = True
    print(json.dumps(summarize(passed), sort_keys=True))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
