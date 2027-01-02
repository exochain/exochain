#!/usr/bin/env python3
# Copyright 2026 Exochain Foundation
# SPDX-License-Identifier: Apache-2.0
"""Execute and guard the release workflow's blocking SBOM digest comparison.

The step body is taken from .github/workflows/release.yml and run with the
workflow's own shell against throwaway Git repositories. Structural checks
prove that the step sits between canonicalization and upload, cannot be
skipped, and gates every job that can write to a registry for
operation=release. The release record check binds the one authoritative
candidate digest to the pin and keeps the preparation-baseline digest as
recorded historical evidence. The final inventory program of github-release is
executed offline to show that the downloaded canonical SBOM files must match
the verified digest before the release is created.
"""

import copy
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib
import unittest

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = ROOT / ".github" / "workflows" / "release.yml"
PIN_PATH = "tools/test_verify_release_sbom.sh"
SHELL = ["/bin/bash", "--noprofile", "--norc", "-p", "-e", "-o", "pipefail"]

CANONICALIZE = "Strictly validate and canonicalize raw SBOMs"
COMPARE = "Require live canonical SBOM digest to match pinned digest"
UPLOAD = "Upload canonical validated SBOM artifacts"
LIVE_IF = "${{ needs.validate-release-inputs.outputs.operation == 'release' && !inputs.dry_run }}"
RECOVERY_IFS = {
    "${{ needs.validate-release-inputs.outputs.operation == 'recover-0.2.7' }}",
    "${{ needs.validate-release-inputs.outputs.operation == 'recover-0.2.7' && !inputs.dry_run }}",
}
_RETAINED = ("(needs.validate-release-inputs.outputs.operation == 'recover-0.2.7-retained' || "
             "needs.validate-release-inputs.outputs.operation == 'recover-0.2.7-retained-404' || "
             "needs.validate-release-inputs.outputs.operation == 'recover-0.2.7-preserved')")
RECOVERY_IFS |= {"${{ " + _RETAINED + " }}", "${{ " + _RETAINED + " && !inputs.dry_run }}"}

BINDINGS = {
    "BASH_ENV": "/dev/null", "ENV": "/dev/null", "CDPATH": "",
    "LD_PRELOAD": "", "LD_AUDIT": "", "LD_LIBRARY_PATH": "",
    "GLIBC_TUNABLES": "", "GCONV_PATH": "", "LOCPATH": "",
    "EXPECTED_COMMIT_SHA": "${{ needs.validate-release-inputs.outputs.commit_sha }}",
    "EXPECTED_TAG_COMMIT_SHA": "${{ needs.verify-signed-tag.outputs.tag_commit_sha }}",
    "RELEASE_VERSION": "${{ needs.validate-release-inputs.outputs.version }}",
    "LIVE_SBOM_SHA256": "${{ steps.validate-sbom.outputs.canonical_sbom_sha256 }}",
}
WRITERS = ["publish", "publish-wasm-npm", "publish-llm-proxy-npm",
           "publish-sdk-npm", "publish-python-package", "github-release"]
WRITE_MARKERS = ("secrets.", "secrets[", "publish_release_crates.sh", "publish_sealed_crate.py",
                 "publish_release_npm_package.sh", "gh-action-pypi-publish",
                 "action-gh-release", "cargo publish", "npm publish", "twine upload")
GATE_CHECK = '[ "$digest_one" = "$expected_digest" ] && [ "$digest_two" = "$expected_digest" ] \\'

PIN = "ab" * 32
OTHER = "cd" * 32


def load_workflow():
    ruby = "require 'yaml'; require 'json'; puts JSON.generate(YAML.safe_load(File.read(ARGV[0])))"
    return json.loads(subprocess.run(["ruby", "-e", ruby, str(WORKFLOW)], check=True,
                                     capture_output=True, text=True).stdout)


def require(condition, message):
    if not condition:
        raise AssertionError(message)


def needs(job):
    value = job.get("needs") or []
    return [value] if isinstance(value, str) else list(value)


def find_step(workflow, name):
    steps = workflow["jobs"]["validate-sbom"]["steps"]
    found = [i for i, step in enumerate(steps) if step.get("name") == name]
    require(len(found) == 1, f"validate-sbom must contain exactly one step {name!r}")
    return found[0], steps[found[0]]


def check_structure(workflow):
    jobs = workflow["jobs"]
    require(workflow.get("defaults", {}).get("run", {}).get("shell") == " ".join(SHELL) + " {0}",
            "workflow shell changed")
    job = jobs["validate-sbom"]
    require("defaults" not in job, "validate-sbom must not override the workflow shell")
    require(job.get("if") == LIVE_IF, "validate-sbom condition changed")
    require("continue-on-error" not in job, "validate-sbom must not continue on error")

    before, canon = find_step(workflow, CANONICALIZE)
    index, step = find_step(workflow, COMPARE)
    after, _ = find_step(workflow, UPLOAD)
    require(index == before + 1, "comparison must immediately follow canonicalization")
    require(after == index + 1, "comparison must immediately precede the canonical upload")
    require(after == len(job["steps"]) - 1, "canonical upload must be the last step")
    for s in job["steps"]:
        require("if" not in s and "continue-on-error" not in s,
                "no validate-sbom step may be conditional or continue on error")
    require(canon.get("id") == "validate-sbom", "canonicalization step id changed")
    require(canon["run"].count("GITHUB_OUTPUT") == 1 and
            "printf 'canonical_sbom_sha256=%s\\n' \"$canonical_sbom_sha256\" >> \"$GITHUB_OUTPUT\"" in canon["run"],
            "canonicalization must emit only the computed digest")
    require(set(step) == {"name", "id", "env", "run"}, "comparison step has unexpected keys")
    require(step["id"] == "compare-sbom-digest", "comparison step id changed")
    require(step["env"] == BINDINGS, "comparison step bindings changed")
    require("${{" not in step["run"], "comparison body must not interpolate expressions")
    require(job.get("outputs") == {
        "canonical_sbom_sha256": "${{ steps.compare-sbom-digest.outputs.verified_sbom_sha256 }}"},
        "validate-sbom may export only the verified digest")

    def gated(name, seen=()):
        require(name not in seen, "cycle in job graph")
        return name == "validate-sbom" or any(gated(dep, seen + (name,)) for dep in needs(jobs[name]))

    for name in WRITERS:
        require(name in jobs, f"writer job {name} is missing")
    for name, other in jobs.items():
        if name == "ci":
            require(other.get("permissions") == {"contents": "read"} and "secrets" not in other,
                    "ci must stay read-only")
            continue
        require("uses" not in other, f"{name} must not call another workflow")
        require("continue-on-error" not in other, f"{name} must not continue on error")
        if other.get("if") in RECOVERY_IFS:
            continue
        condition = str(other.get("if", ""))
        require(not re.search(r"always|failure|cancelled|success", condition),
                f"{name} must not override the implicit success() dependency")
        text = json.dumps(other)
        writes = (name in WRITERS or "secrets" in other or
                  not isinstance(other.get("permissions") or {}, dict) or
                  "write" in (other.get("permissions") or {}).values() or
                  any(marker in text for marker in WRITE_MARKERS) or
                  ("environment" in other and name not in ("approve", "approve-second")))
        if writes:
            require(gated(name), f"{name} can run without a successful SBOM digest comparison")
            require(other.get("if") == LIVE_IF, f"{name} condition changed")


def fixture(pin=PIN, version="1.2.3", extra=""):
    lines = ["#!/usr/bin/env bash", "# expected_digest=ignored comment", f"reviewed_version={version}"]
    if pin is not None:
        lines.append(f"expected_digest={pin}")
    lines += [GATE_CHECK, '  || fail "mismatch"']
    return "\n".join(lines) + "\n" + extra


class ComparisonTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.workflow = load_workflow()
        check_structure(cls.workflow)
        cls.body = find_step(cls.workflow, COMPARE)[1]["run"]

    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix="exochain-sbom-compare-")
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name).resolve()
        self.repo = self.tmp / "repo"
        (self.repo / "tools").mkdir(parents=True)
        self.env = {"PATH": "/usr/bin:/bin", "HOME": str(self.tmp),
                    "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_NOSYSTEM": "1",
                    "GIT_AUTHOR_NAME": "fixture", "GIT_AUTHOR_EMAIL": "fixture@example.invalid",
                    "GIT_COMMITTER_NAME": "fixture", "GIT_COMMITTER_EMAIL": "fixture@example.invalid"}
        self.git("init", "-q")
        self.script = self.tmp / "step.sh"
        self.script.write_text(self.body)

    def git(self, *args):
        return subprocess.run(["/usr/bin/git", "-C", str(self.repo), *args], env=self.env,
                              check=True, capture_output=True, text=True).stdout.strip()

    def commit(self, content, mode=0o644):
        target = self.repo / PIN_PATH
        if target.exists() or target.is_symlink():
            target.unlink()
        (self.repo / "keep").write_text("fixture\n")
        if isinstance(content, Path):
            target.symlink_to(content)
        elif content is not None:
            target.write_bytes(content if isinstance(content, bytes) else content.encode())
            target.chmod(mode)
        self.git("add", "-A")
        tree = self.git("write-tree")
        return self.git("commit-tree", "--no-gpg-sign", "-m", "fixture", tree)

    def run_step(self, sha, live=PIN, version="1.2.3", **overrides):
        self.output = self.tmp / "output"
        self.summary = self.tmp / "summary"
        self.output.write_text("")
        self.summary.write_text("")
        env = dict(self.env, GITHUB_SHA=sha, GITHUB_WORKSPACE=str(self.repo),
                   GITHUB_OUTPUT=str(self.output), GITHUB_STEP_SUMMARY=str(self.summary),
                   EXPECTED_COMMIT_SHA=sha, EXPECTED_TAG_COMMIT_SHA=sha,
                   RELEASE_VERSION=version, LIVE_SBOM_SHA256=live)
        env.update(overrides)
        env = {k: v for k, v in env.items() if v is not None}
        result = subprocess.run([*SHELL, str(self.script)], cwd=self.repo, env=env,
                                capture_output=True, text=True)
        return result.returncode, result.stdout + result.stderr

    def assert_pass(self, sha, live=PIN, **kw):
        code, log = self.run_step(sha, live, **kw)
        self.assertEqual(code, 0, log)
        for text in (log, self.summary.read_text()):
            self.assertIn(f"live canonical SBOM digest:   {live}", text)
            self.assertIn(f"pinned canonical SBOM digest: {live}", text)
            self.assertIn("SBOM digest comparison:       PASS", text)
        self.assertEqual(self.output.read_text(), f"verified_sbom_sha256={live}\n")

    def assert_fail(self, reason, sha, live=PIN, **kw):
        code, log = self.run_step(sha, live, **kw)
        self.assertNotEqual(code, 0, log)
        for text in (log, self.summary.read_text()):
            self.assertIn("live canonical SBOM digest:", text)
            self.assertIn("pinned canonical SBOM digest:", text)
            self.assertIn(f"SBOM digest comparison:       FAIL ({reason}", text)
        self.assertNotIn("PASS", log)
        self.assertEqual(self.output.read_text(), "")
        return log

    def test_repository_pin_is_accepted(self):
        source = (ROOT / PIN_PATH).read_text()
        pin = re.search(r"(?m)^expected_digest=([0-9a-f]{64})$", source).group(1)
        version = re.search(r"(?m)^reviewed_version=(\S+)$", source).group(1)
        sha = self.commit(source, 0o755)
        self.assert_pass(sha, pin, version=version)
        flipped = ("0" if pin[0] != "0" else "1") + pin[1:]
        self.assert_fail("live digest does not match", sha, flipped, version=version)

    def test_match_and_mismatch(self):
        sha = self.commit(fixture())
        self.assert_pass(sha)
        log = self.assert_fail("live digest does not match", sha, OTHER)
        self.assertIn(f"live canonical SBOM digest:   {OTHER}", log)
        self.assertIn(f"pinned canonical SBOM digest: {PIN}", log)
        self.assert_fail("live digest does not match", sha, PIN[:-1] + "c")

    def test_bad_live_digest(self):
        sha = self.commit(fixture())
        self.assert_fail("live digest is missing", sha, "")
        self.assert_fail("live digest is missing", sha, None)
        for bad in (PIN.upper(), PIN[:-1], PIN + "a", "g" * 64, " " + PIN, PIN + "\n", "*"):
            with self.subTest(bad=bad):
                self.assert_fail("live digest is malformed", sha, bad)

    def test_bad_pin(self):
        self.assert_fail("pinned digest is missing", self.commit(fixture(None)))
        self.assert_fail("pinned digest is empty", self.commit(fixture("")))
        self.assert_fail("pinned digest is empty", self.commit(fixture("")), "")
        self.assert_fail("pinned digest source is missing", self.commit(None))
        self.assert_fail("pinned digest source is missing", self.commit(Path("../keep")))
        for bad in (PIN.upper(), PIN[:-1], PIN + "a", "g" * 64, f'"{PIN}"', PIN + " ", "*"):
            with self.subTest(bad=bad):
                self.assert_fail("pinned digest is malformed", self.commit(fixture(bad)), bad)

    def test_ambiguous_pin(self):
        self.assert_fail("pinned digest is assigned more than once",
                         self.commit(fixture(extra=f"expected_digest={PIN}\n")))
        for extra in (f" expected_digest={OTHER}\n", f"export expected_digest={OTHER}\n",
                      f": ; expected_digest={OTHER}\n", "expected_digest+=a\n"):
            with self.subTest(extra=extra):
                self.assert_fail("unrecognized use of expected_digest", self.commit(fixture(extra=extra)))
        self.assert_fail("pinned digest is not enforced", self.commit(fixture().replace(GATE_CHECK, "true \\")))
        self.assert_fail("Gate 10 comparison does not fail closed",
                         self.commit(fixture().replace('|| fail "mismatch"', '|| true')))
        self.assert_fail("Gate 10 comparison does not immediately follow",
                         self.commit(fixture().replace(GATE_CHECK, "true\n" + GATE_CHECK)))
        self.assert_fail("pinned digest source does not match", self.commit(fixture().encode() + b"\0"))

    def test_version_binding(self):
        sha = self.commit(fixture())
        self.assert_fail("release version differs", sha, version="1.2.4")
        self.assert_fail("release version differs", sha, version="")
        self.assert_fail("pinned digest version is missing",
                         self.commit(fixture().replace("reviewed_version=1.2.3\n", "")))
        self.assert_fail("pinned digest version is missing", self.commit(fixture(version="x")), version="x")
        self.assert_fail("pinned digest version is missing",
                         self.commit(fixture(extra="reviewed_version=1.2.3\n")))
        self.assert_fail("unrecognized use of reviewed_version",
                         self.commit(fixture(extra=" reviewed_version=9.9.9\n")))

    def test_commit_binding(self):
        sha = self.commit(fixture())
        other = self.commit(fixture(OTHER))
        log = self.assert_fail("validated commit differs", sha, EXPECTED_COMMIT_SHA=other)
        self.assertIn(f"pinned canonical SBOM digest: {PIN}", log)
        self.assert_fail("signed tag commit differs", sha, EXPECTED_TAG_COMMIT_SHA=other)
        self.assert_fail("signed tag commit differs", sha, EXPECTED_TAG_COMMIT_SHA="")
        self.assert_fail("dispatched commit is missing", "HEAD")
        self.assert_fail("dispatched object is not a readable commit", "1" * 40)
        self.assert_fail("dispatched object is not a readable commit", self.git("rev-parse", sha + "^{tree}"))
        self.assert_fail("release workspace is unavailable", sha, GITHUB_WORKSPACE="")

    def test_pin_comes_only_from_dispatched_commit(self):
        sha = self.commit(fixture())
        other = self.commit(fixture(OTHER))  # working tree and index now hold OTHER
        self.git("update-ref", "HEAD", other)
        self.git("replace", sha, other)
        poison = {"GIT_DIR": str(self.tmp / "absent"), "GIT_NO_REPLACE_OBJECTS": ""}
        self.assert_fail("live digest does not match", sha, OTHER, **poison)
        self.assert_pass(sha, PIN, **poison)

    def test_structure_mutations_are_rejected(self):
        def steps(w):
            return w["jobs"]["validate-sbom"]["steps"]

        def swap(w, offset):
            s = steps(w)
            i = find_step(w, COMPARE)[0]
            s[i], s[i + offset] = s[i + offset], s[i]

        def drop(w, job, dep):
            w["jobs"][job]["needs"].remove(dep)

        def compare(w):
            return find_step(w, COMPARE)[1]

        mutations = {
            "removed": lambda w: steps(w).remove(compare(w)),
            "before canonicalization": lambda w: swap(w, -1),
            "after upload": lambda w: swap(w, 1),
            "conditional": lambda w: compare(w).update({"if": "false"}),
            "step continue": lambda w: compare(w).update({"continue-on-error": True}),
            "job continue": lambda w: w["jobs"]["validate-sbom"].update({"continue-on-error": True}),
            "rebound": lambda w: compare(w)["env"].update(LIVE_SBOM_SHA256=PIN),
            "unverified output": lambda w: w["jobs"]["validate-sbom"]["outputs"].update(
                canonical_sbom_sha256=BINDINGS["LIVE_SBOM_SHA256"]),
            "attest detached": lambda w: drop(w, "attest-release", "validate-sbom"),
            "publish detached": lambda w: drop(w, "publish", "attest-release"),
            "wasm detached": lambda w: drop(w, "publish-wasm-npm", "publish"),
            "python detached": lambda w: drop(w, "publish-python-package", "publish-sdk-npm"),
            "always": lambda w: w["jobs"]["publish"].update({"if": "${{ always() }}"}),
            "new writer": lambda w: w["jobs"].update(
                rogue={"needs": ["ci"], "permissions": {}, "steps": [{"run": "npm publish"}]}),
            "recovery widened": lambda w: w["jobs"]["recovery-llm"].update({"if": LIVE_IF}),
        }
        for label, mutate in mutations.items():
            with self.subTest(label):
                changed = copy.deepcopy(self.workflow)
                mutate(changed)
                with self.assertRaises(AssertionError):
                    check_structure(changed)


RC_PATH = "governance/releases/v0.4.0/RC.md"
# The preparation-baseline section records its digest on the line after this label.
# That digest is historical evidence and is kept as recorded.
RC_BASELINE_HEADING = "### Preparation baseline"
RC_BASELINE_LABEL = "- Canonical digest for cargo-cyclonedx 0.5.9:"
RC_BASELINE_DIGEST = "dfd65e295833b380dd79193e54ab9c6bf167fa394d638ea490a7707d08cf7893"
# The candidate section states the one authoritative candidate digest on the
# line after this label. The record test binds that value to the pin.
RC_CANDIDATE_HEADING = "### Candidate"
RC_CANDIDATE_LABEL = "The authoritative candidate canonical digest for cargo-cyclonedx 0.5.9 is:"
DIGEST_TEXT = re.compile(r"[0-9a-f]{64}")


def record_section(record, heading):
    lines = record.splitlines()
    starts = [i for i, line in enumerate(lines) if line.strip() == heading]
    require(len(starts) == 1, f"{RC_PATH} must contain exactly one {heading!r} section")
    body = []
    for line in lines[starts[0] + 1:]:
        if line.startswith("#"):
            break
        body.append(line)
    return body


def labeled_digest(section, label, where, *, sole_digest):
    labels = [i for i, line in enumerate(section) if line.strip() == label]
    require(len(labels) == 1, f"{RC_PATH} {where} must state the digest once under {label!r}")
    index = labels[0] + 1
    stated = re.fullmatch(r"\s*`([0-9a-f]{64})`\s*", section[index] if index < len(section) else "")
    require(stated is not None, f"{RC_PATH} {where} must state one well-formed digest after {label!r}")
    found = [value for line in section for value in DIGEST_TEXT.findall(line)]
    # The preparation baseline also records the lockfile content hash, so only
    # the candidate section is required to contain no other digest.
    require(not sole_digest or found == [stated.group(1)],
            f"{RC_PATH} {where} must state its digest only once, under {label!r}; found {found!r}")
    return stated.group(1)


def check_record_digest(pin_source, record):
    """Bind the authoritative candidate digest in the release record to the pin Gate 10 enforces.

    The preparation-baseline digest is historical evidence. It is checked against
    the value recorded for the preparation baseline, not against the pin, so a
    later candidate refresh cannot be hidden by rewriting that evidence, and the
    evidence does not have to be rewritten to follow the candidate.
    """
    pins = re.findall(r"(?m)^expected_digest=(\S*)$", pin_source)
    require(len(pins) == 1 and re.fullmatch(r"[0-9a-f]{64}", pins[0]),
            "pinned digest source must assign exactly one well-formed expected_digest")
    baseline = labeled_digest(record_section(record, RC_BASELINE_HEADING),
                              RC_BASELINE_LABEL, "preparation baseline",
                              sole_digest=False)
    require(baseline == RC_BASELINE_DIGEST,
            f"{RC_PATH} preparation-baseline digest {baseline} differs from the recorded "
            f"historical value {RC_BASELINE_DIGEST}")
    candidate = labeled_digest(record_section(record, RC_CANDIDATE_HEADING),
                               RC_CANDIDATE_LABEL, "candidate",
                               sole_digest=True)
    require(candidate == pins[0],
            f"{RC_PATH} candidate digest {candidate} differs from the pinned digest {pins[0]}")
    return pins[0]


class RecordDigestTest(unittest.TestCase):
    def setUp(self):
        self.pin_source = (ROOT / PIN_PATH).read_text()
        self.record = (ROOT / RC_PATH).read_text()

    def candidate_statement(self, digest):
        return f"{RC_CANDIDATE_LABEL}\n`{digest}`"

    def baseline_statement(self, digest):
        return f"{RC_BASELINE_LABEL}\n  `{digest}`"

    def test_record_states_the_pinned_digest(self):
        digest = check_record_digest(self.pin_source, self.record)
        self.assertRegex(digest, r"^[0-9a-f]{64}$")
        baseline = labeled_digest(record_section(self.record, RC_BASELINE_HEADING),
                                  RC_BASELINE_LABEL, "preparation baseline",
                                  sole_digest=False)
        self.assertEqual(baseline, RC_BASELINE_DIGEST)

    def test_changed_candidate_value_alone_is_rejected(self):
        digest = check_record_digest(self.pin_source, self.record)
        other = ("0" if digest[0] != "0" else "1") + digest[1:]
        stated = self.candidate_statement(digest)
        self.assertEqual(self.record.count(stated), 1)
        changed = self.record.replace(stated, self.candidate_statement(other))
        self.assertNotEqual(changed, self.record)
        # Only the candidate value changed; the historical evidence is byte-identical.
        before = record_section(self.record, RC_BASELINE_HEADING)
        after = record_section(changed, RC_BASELINE_HEADING)
        self.assertEqual(before, after)
        self.assertIn(self.baseline_statement(RC_BASELINE_DIGEST), "\n".join(after))
        historical = self.record.split(RC_CANDIDATE_HEADING)[0]
        self.assertTrue(changed.startswith(historical))
        with self.assertRaises(AssertionError) as caught:
            check_record_digest(self.pin_source, changed)
        self.assertIn("candidate digest", str(caught.exception))

    def test_record_drift_is_rejected(self):
        digest = check_record_digest(self.pin_source, self.record)
        other = ("0" if digest[0] != "0" else "1") + digest[1:]
        candidate = self.candidate_statement(digest)
        baseline = self.baseline_statement(RC_BASELINE_DIGEST)
        self.assertEqual(self.record.count(candidate), 1)
        self.assertEqual(self.record.count(baseline), 1)
        changed_pin = self.pin_source.replace(f"expected_digest={digest}", f"expected_digest={other}")
        self.assertNotEqual(changed_pin, self.pin_source)
        cases = {
            "candidate digest malformed": self.record.replace(candidate, self.candidate_statement(digest[:-1])),
            "candidate digest missing": self.record.replace(candidate, RC_CANDIDATE_LABEL),
            "candidate label missing": self.record.replace(RC_CANDIDATE_LABEL, "The candidate digest is:"),
            "candidate label duplicated": self.record.replace(
                candidate, candidate + f"\n{candidate}"),
            "candidate section repeats a digest": self.record.replace(
                candidate, candidate + f"\nEarlier candidate value: `{other}`"),
            "candidate heading missing": self.record.replace(RC_CANDIDATE_HEADING, "### Release candidate"),
            "baseline digest rewritten": self.record.replace(baseline, self.baseline_statement(other)),
            "baseline digest missing": self.record.replace(baseline, RC_BASELINE_LABEL),
            "baseline label missing": self.record.replace(RC_BASELINE_LABEL, "- Canonical digest:"),
            "baseline heading missing": self.record.replace(RC_BASELINE_HEADING, "### Baseline"),
        }
        for label, record in cases.items():
            with self.subTest(label):
                with self.assertRaises(AssertionError):
                    check_record_digest(pin_source=self.pin_source, record=record)
        with self.subTest("pin changed"):
            with self.assertRaises(AssertionError):
                check_record_digest(changed_pin, self.record)

    def test_valid_candidate_refresh_preserves_history(self):
        digest = check_record_digest(self.pin_source, self.record)
        distinct = [character * 64 for character in "012345"
                    if character * 64 not in (digest, RC_BASELINE_DIGEST)]
        fresh, drift = distinct[:2]
        original = self.record.encode("utf-8")
        statement = self.candidate_statement(digest).encode("utf-8")
        self.assertEqual(original.count(statement), 1)
        before, after = original.split(statement)

        def candidate(value):
            return (before + self.candidate_statement(value).encode("utf-8") + after).decode("utf-8")

        def pin(value):
            old = f"expected_digest={digest}\n"
            self.assertEqual(self.pin_source.count(old), 1)
            return self.pin_source.replace(old, f"expected_digest={value}\n")

        refreshed = candidate(fresh)
        refreshed_pin = pin(fresh)
        self.assertEqual(check_record_digest(refreshed_pin, refreshed), fresh)
        historical = self.baseline_statement(RC_BASELINE_DIGEST)
        old_history = original.split(RC_CANDIDATE_HEADING.encode("utf-8"))[0]
        new_history = refreshed.encode("utf-8").split(RC_CANDIDATE_HEADING.encode("utf-8"))[0]
        self.assertEqual(new_history, old_history)
        self.assertIn(historical.encode("utf-8"), new_history)
        refreshed_statement = self.candidate_statement(fresh).encode("utf-8")
        self.assertEqual(refreshed.encode("utf-8").split(refreshed_statement), [before, after])

        cases = {
            "candidate only": (self.pin_source, refreshed, "candidate digest"),
            "pin only": (refreshed_pin, self.record, "candidate digest"),
            "candidate only after refresh": (refreshed_pin, candidate(drift), "candidate digest"),
            "pin only after refresh": (pin(drift), refreshed, "candidate digest"),
            "baseline rewritten to refreshed candidate": (
                refreshed_pin, refreshed.replace(historical, self.baseline_statement(fresh)),
                "preparation-baseline digest"),
            "baseline rewritten after refresh": (
                refreshed_pin, refreshed.replace(historical, self.baseline_statement(drift)),
                "preparation-baseline digest"),
        }
        for label, (pin_source, record, reason) in cases.items():
            with self.subTest(label):
                with self.assertRaises(AssertionError) as caught:
                    check_record_digest(pin_source, record)
                self.assertIn(reason, str(caught.exception))
        print(f"release record refresh: new candidate and matching pin {fresh} ACCEPTED; "
              f"historical digest {RC_BASELINE_DIGEST} byte-identical")
        print(f"release record refresh: candidate-only drift, pin-only drift and baseline edits "
              f"REJECTED ({len(cases)} cases)")

INVENTORY = "Validate exact GitHub release asset inventory"
CREATE = "Create release"
REVERIFY = "Reverify source and tag immediately before release creation"
INVENTORY_BINDINGS = {
    "BASH_ENV": "/dev/null", "ENV": "/dev/null", "CDPATH": "",
    "LD_PRELOAD": "", "LD_AUDIT": "", "LD_LIBRARY_PATH": "",
    "GLIBC_TUNABLES": "", "GCONV_PATH": "", "LOCPATH": "",
    "RELEASE_VERSION": "${{ needs.validate-release-inputs.outputs.version }}",
    "RELEASE_ASSET_ROOT": "${{ runner.temp }}/exochain-release-assets",
    "VERIFIED_SBOM_SHA256": "${{ needs.validate-sbom.outputs.canonical_sbom_sha256 }}",
    "RELEASE_PYTHON": "${{ steps.setup-python.outputs.python-path }}",
    "RELEASE_TRUSTED_PYTHON_ROOT": "${{ runner.tool_cache }}/Python/3.13.7/x64",
}


def release_step(workflow, name):
    steps = workflow["jobs"]["github-release"]["steps"]
    found = [i for i, step in enumerate(steps) if step.get("name") == name]
    require(len(found) == 1, f"github-release must contain exactly one step {name!r}")
    return found[0], steps[found[0]]


def check_attachment_structure(workflow):
    job = workflow["jobs"]["github-release"]
    require(job.get("if") == LIVE_IF, "github-release condition changed")
    require("continue-on-error" not in job, "github-release must not continue on error")
    require("validate-sbom" in needs(job), "github-release must need validate-sbom")
    index, step = release_step(workflow, INVENTORY)
    create, creator = release_step(workflow, CREATE)
    reverify, _ = release_step(workflow, REVERIFY)
    require(index < reverify < create, "inventory readback must run before release creation")
    require(create == len(job["steps"]) - 1, "release creation must be the last github-release step")
    require("action-gh-release" in str(creator.get("uses")), "release creation action changed")
    for position in range(index, create + 1):
        later = job["steps"][position]
        require("if" not in later and "continue-on-error" not in later,
                "no step from the inventory readback to release creation may be conditional or continue on error")
    require(set(step) == {"name", "env", "run"}, "inventory step has unexpected keys")
    require(step["env"] == INVENTORY_BINDINGS, "inventory step bindings changed")
    require("${{" not in step["run"], "inventory body must not interpolate expressions")
    run = step["run"]
    require('VERIFIED_SBOM_SHA256="$VERIFIED_SBOM_SHA256"' in run,
            "inventory step must pass the verified digest to its isolated interpreter")
    require("/usr/bin/env -i" in run, "inventory step must run its interpreter isolated")
    require(run.count("<<'PY'") == 1, "inventory step must contain exactly one inline program")
    download = [s for s in job["steps"] if s.get("name") == "Download exact versioned release SBOM set"]
    require(len(download) == 1 and download[0]["with"]["name"] ==
            "sbom-${{ needs.validate-release-inputs.outputs.version }}",
            "github-release must download the canonical SBOM artifact")
    require(job["steps"].index(download[0]) < index, "SBOM download must precede the inventory readback")


def inventory_program(step):
    body = step["run"].split("<<'PY'\n", 1)[1]
    return body.rsplit("\nPY", 1)[0] + "\n"


class AttachmentReadbackTest(unittest.TestCase):
    VERSION = "0.4.0"

    @classmethod
    def setUpClass(cls):
        cls.workflow = load_workflow()
        check_attachment_structure(cls.workflow)
        cls.program = inventory_program(release_step(cls.workflow, INVENTORY)[1])
        match = re.search(r"crate_names = \((.*?)\)", cls.program, re.S)
        require(match is not None, "inventory program must list the crate names")
        cls.crates = re.findall(r'"([a-z0-9-]+)"', match.group(1))
        require(len(cls.crates) == 33 and len(set(cls.crates)) == 33, "inventory must name 33 crates")

    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix="exochain-release-readback-")
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name).resolve()
        self.root = self.tmp / "exochain-release-assets"
        for target in ("x86_64-unknown-linux-gnu", "aarch64-unknown-linux-gnu"):
            directory = self.root / "archives" / target
            directory.mkdir(parents=True)
            (directory / f"exochain-{self.VERSION}-{target}.tar.gz").write_bytes(b"archive " + target.encode())
        (self.root / "sbom").mkdir()
        for number, crate in enumerate(self.crates):
            (self.root / "sbom" / f"exochain-{self.VERSION}-{crate}.cdx.json").write_text(
                json.dumps({"bomFormat": "CycloneDX", "fixture": number}) + "\n")
        self.verified = self.canonical_digest()

    def canonical_digest(self):
        import hashlib
        digest = hashlib.sha256()
        names = sorted(f"exochain-{self.VERSION}-{crate}.cdx.json" for crate in self.crates)
        for name in names:
            payload = (self.root / "sbom" / name).read_bytes()
            digest.update(name.encode("ascii") + b"\0")
            digest.update(str(len(payload)).encode("ascii") + b"\0")
            digest.update(hashlib.sha256(payload).digest())
        return digest.hexdigest()

    def run_step(self, verified):
        env = {"RELEASE_VERSION": self.VERSION, "RELEASE_ASSET_ROOT": str(self.root)}
        if verified is not None:
            env["VERIFIED_SBOM_SHA256"] = verified
        return subprocess.run(["python3", "-I", "-B", "-"], input=self.program, env=env,
                              capture_output=True, text=True)

    def test_unchanged_files_pass(self):
        result = self.run_step(self.verified)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn(f"downloaded canonical SBOM digest: {self.verified}", result.stdout)
        self.assertIn(f"verified canonical SBOM digest:   {self.verified}", result.stdout)
        self.assertIn("release SBOM readback:            PASS", result.stdout)

    def test_changed_nonempty_file_under_same_name_stops_release(self):
        target = self.root / "sbom" / f"exochain-{self.VERSION}-{self.crates[0]}.cdx.json"
        target.write_text(json.dumps({"bomFormat": "CycloneDX", "fixture": "changed"}) + "\n")
        self.assertGreater(target.stat().st_size, 0)
        self.assertNotEqual(self.canonical_digest(), self.verified)
        result = self.run_step(self.verified)
        log = result.stdout + result.stderr
        self.assertNotEqual(result.returncode, 0, log)
        self.assertIn("does not match the verified digest", log)
        self.assertIn("release SBOM readback:            FAIL", result.stdout)
        self.assertNotIn("PASS", log)

    def test_missing_or_malformed_verified_digest_stops_release(self):
        for verified in (None, "", self.verified.upper(), self.verified[:-1], self.verified + "0"):
            with self.subTest(verified=verified):
                result = self.run_step(verified)
                self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertIn("verified canonical SBOM digest is missing or malformed", result.stderr)

    def test_existing_inventory_checks_still_fail_closed(self):
        target = self.root / "sbom" / f"exochain-{self.VERSION}-{self.crates[0]}.cdx.json"
        target.write_bytes(b"")
        result = self.run_step(self.verified)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("release asset is empty", result.stderr)
        target.unlink()
        result = self.run_step(self.verified)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("release asset inventory mismatch", result.stderr)

    def test_attachment_structure_regressions_are_rejected(self):
        def inventory(w):
            return release_step(w, INVENTORY)[1]

        def drop_binding(w):
            del inventory(w)["env"]["VERIFIED_SBOM_SHA256"]

        def rebind(w):
            inventory(w)["env"]["VERIFIED_SBOM_SHA256"] = "${{ needs.generate-sbom.outputs.raw_sbom_sha256 }}"

        def skippable(w):
            inventory(w)["continue-on-error"] = True

        def conditional(w):
            inventory(w)["if"] = "${{ success() }}"

        def detached(w):
            w["jobs"]["github-release"]["needs"].remove("validate-sbom")

        def not_forwarded(w):
            step = inventory(w)
            step["run"] = step["run"].replace('VERIFIED_SBOM_SHA256="$VERIFIED_SBOM_SHA256" \\\n', "")

        for label, mutate in {"binding dropped": drop_binding, "binding rebound": rebind,
                              "continue on error": skippable, "conditional": conditional,
                              "validate-sbom detached": detached,
                              "digest not forwarded": not_forwarded}.items():
            with self.subTest(label):
                changed = copy.deepcopy(self.workflow)
                mutate(changed)
                with self.assertRaises(AssertionError):
                    check_attachment_structure(changed)


def check_real_attachment():
    """Run the release inventory program on the validator's actual canonical outputs."""
    pin_source = (ROOT / PIN_PATH).read_text()
    pins = re.findall(r"(?m)^expected_digest=(\S*)$", pin_source)
    require(len(pins) == 1 and re.fullmatch(r"[0-9a-f]{64}", pins[0]) is not None,
            "pinned digest source must assign exactly one well-formed expected_digest")
    reviewed_pin = pins[0]
    versions = re.findall(r"(?m)^reviewed_version=(\S+)$", pin_source)
    require(len(versions) == 1, "pinned digest source must assign one reviewed version")
    version = versions[0]
    workflow = load_workflow()
    check_attachment_structure(workflow)
    program = inventory_program(release_step(workflow, INVENTORY)[1])

    git = ["/usr/bin/git", "-C", str(ROOT)]
    subprocess.run([*git, "diff", "--quiet", "HEAD", "--", "Cargo.toml", "Cargo.lock", "crates/"],
                   check=True)
    untracked = subprocess.run([*git, "ls-files", "--others", "--exclude-standard", "--",
                                "crates/", ":(exclude,glob)crates/**/*.cdx.json"],
                               check=True, capture_output=True, text=True).stdout
    require(not untracked.strip(), "untracked SBOM source inputs are absent from HEAD")
    workspace = tomllib.loads((ROOT / "Cargo.toml").read_text())
    require(workspace["workspace"]["package"]["version"] == version,
            "workspace version does not match the reviewed SBOM corpus version")
    cargo = shutil.which("cargo")
    require(cargo is not None, "Cargo is unavailable")
    tool = subprocess.run([cargo, "cyclonedx", "--version"], check=True,
                          capture_output=True, text=True).stdout.strip()
    require(tool == "cargo-cyclonedx-cyclonedx 0.5.9", "cargo-cyclonedx must be exactly 0.5.9")

    def run(command, **kwargs):
        result = subprocess.run(command, capture_output=True, text=True, **kwargs)
        require(result.returncode == 0,
                f"{command[0]} failed ({result.returncode}):\n{result.stdout}{result.stderr}")
        return result

    with tempfile.TemporaryDirectory(prefix="exochain-real-release-readback-") as temporary:
        tmp = Path(temporary).resolve()
        source = tmp / "source"
        raw = tmp / "raw"
        canonical = tmp / "canonical"
        source.mkdir(mode=0o700)
        raw.mkdir(mode=0o700)
        archive = tmp / "source.tar"
        run([*git, "archive", "--format=tar", f"--output={archive}", "HEAD"])
        run(["/usr/bin/env", "-i", "TAR_OPTIONS=", "/usr/bin/tar", "-xf", str(archive),
             "-C", str(source)])
        run([cargo, "cyclonedx", "--manifest-path", str(source / "Cargo.toml"),
             "-f", "json", "--all", "--target", "all", "--spec-version", "1.5"],
            cwd=source, env={**os.environ, "SOURCE_DATE_EPOCH": "0"})
        metadata = tmp / "metadata.json"
        metadata.write_text(run([cargo, "metadata", "--manifest-path", str(source / "Cargo.toml"),
                                 "--format-version", "1", "--locked"]).stdout)
        for path in sorted((source / "crates").rglob("*.cdx.json")):
            if path.is_file():
                require(not (raw / path.name).exists(), "cargo-cyclonedx produced duplicate flat SBOM names")
                shutil.copyfile(path, raw / path.name)

        validated = run([sys.executable, "-I", "-B", str(ROOT / "tools" / "verify_release_sbom.py"),
                         "--input-dir", str(raw), "--cargo-metadata", str(metadata),
                         "--cargo-lock", str(source / "Cargo.lock"),
                         "--output-dir", str(canonical), "--version", version,
                         "--forbid-prefix", str(tmp)])
        root = tmp / "exochain-release-assets"
        (root / "sbom").mkdir(parents=True)
        files = sorted(canonical.iterdir())
        require(len(files) == 33 and all(path.is_file() and path.stat().st_size > 0 for path in files),
                "validator did not produce exactly 33 nonempty canonical files")
        for path in files:
            shutil.copyfile(path, root / "sbom" / path.name)
        # Only the SBOM files are under test. The inventory also requires two
        # target archives, represented here by offline placeholders.
        for target in ("x86_64-unknown-linux-gnu", "aarch64-unknown-linux-gnu"):
            directory = root / "archives" / target
            directory.mkdir(parents=True)
            (directory / f"exochain-{version}-{target}.tar.gz").write_bytes(b"offline archive placeholder")

        sboms = root / "sbom"
        snapshot = {path.name: path.read_bytes() for path in sorted(sboms.iterdir())}
        require(validated.stdout.strip() == reviewed_pin,
                f"validator digest {validated.stdout.strip()} differs from the reviewed pin {reviewed_pin}")

        def inventory():
            result = subprocess.run(
                [sys.executable, "-I", "-B", "-"], input=program,
                env={"RELEASE_VERSION": version, "RELEASE_ASSET_ROOT": str(root),
                     "VERIFIED_SBOM_SHA256": reviewed_pin},
                capture_output=True, text=True)
            print(result.stdout + result.stderr, end="", flush=True)
            return result

        print(f"real SBOM attachment: {len(snapshot)} canonical files generated by tools/verify_release_sbom.py")
        print(f"real SBOM attachment: reviewed pin from {PIN_PATH}: {reviewed_pin}")
        accepted = inventory()
        require(accepted.returncode == 0 and accepted.stderr == "" and accepted.stdout == (
                    f"downloaded canonical SBOM digest: {reviewed_pin}\n"
                    f"verified canonical SBOM digest:   {reviewed_pin}\n"
                    "release SBOM readback:            PASS (exact match)\n"),
                f"actual canonical SBOM files were not accepted against the reviewed pin (exit {accepted.returncode})")
        print(f"real SBOM attachment: ACCEPTED {len(snapshot)} unchanged files; digest {reviewed_pin}")

        name = f"exochain-{version}-exochain-core.cdx.json"
        require(name in snapshot, f"canonical output {name} is missing")
        document = json.loads(snapshot[name])
        document["offlineTestChange"] = True
        changed = json.dumps(document, ensure_ascii=False, sort_keys=True,
                             separators=(",", ":")).encode("utf-8") + b"\n"
        (sboms / name).write_bytes(changed)
        current = {path.name: path.read_bytes() for path in sorted(sboms.iterdir())}
        require(list(current) == list(snapshot), "changing one SBOM changed the file names")
        require(changed and current[name] != snapshot[name] and
                [key for key in current if current[key] != snapshot[key]] == [name],
                "exactly one SBOM must change and remain nonempty")
        print(f"real SBOM attachment: changed {name}; {len(current)} files with the same names; "
              f"changed file remains nonempty")

        rejected = inventory()
        reason = ("downloaded canonical SBOM digest does not match the verified digest; "
                  "release creation is stopped")
        match = re.fullmatch(
            r"downloaded canonical SBOM digest: ([0-9a-f]{64})\n"
            + re.escape(f"verified canonical SBOM digest:   {reviewed_pin}\n"
                        "release SBOM readback:            FAIL (downloaded files differ from the verified digest)\n"),
            rejected.stdout)
        require(rejected.returncode == 1 and rejected.stderr == reason + "\n" and
                match is not None and match.group(1) != reviewed_pin,
                f"changed SBOM {name} was not rejected specifically for a digest mismatch "
                f"(exit {rejected.returncode})")
        print(f"real SBOM attachment: REJECTED changed {name} (exit {rejected.returncode}); "
              f"digest {match.group(1)} differs from reviewed pin {reviewed_pin}; reason: {reason}")


if __name__ == "__main__":
    if sys.argv[1:] == ["--real-inventory"]:
        check_real_attachment()
    else:
        unittest.main()
