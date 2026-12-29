#!/usr/bin/env python3
# Copyright 2026 Exochain Foundation
# SPDX-License-Identifier: Apache-2.0
"""Execute and guard the release workflow's blocking SBOM digest comparison.

The step body is taken from .github/workflows/release.yml and run with the
workflow's own shell against throwaway Git repositories. Structural checks
prove that the step sits between canonicalization and upload, cannot be
skipped, and gates every job that can write to a registry for
operation=release.
"""

import copy
import json
from pathlib import Path
import re
import subprocess
import tempfile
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
# The release record states the digest on the line after this label.
RC_LABEL = "- Canonical digest for cargo-cyclonedx 0.5.9:"


def check_record_digest(pin_source, record):
    """Bind the digest stated in the release record to the pin Gate 10 enforces."""
    pins = re.findall(r"(?m)^expected_digest=(\S*)$", pin_source)
    require(len(pins) == 1 and re.fullmatch(r"[0-9a-f]{64}", pins[0]),
            "pinned digest source must assign exactly one well-formed expected_digest")
    lines = record.splitlines()
    labels = [i for i, line in enumerate(lines) if line.strip() == RC_LABEL]
    require(len(labels) == 1, f"{RC_PATH} must state the canonical digest once under {RC_LABEL!r}")
    index = labels[0] + 1
    stated = re.fullmatch(r"\s*`([0-9a-f]{64})`\s*", lines[index] if index < len(lines) else "")
    require(stated is not None, f"{RC_PATH} must state one well-formed digest after {RC_LABEL!r}")
    require(stated.group(1) == pins[0],
            f"{RC_PATH} states {stated.group(1)}, which differs from the pinned digest {pins[0]}")
    return pins[0]


class RecordDigestTest(unittest.TestCase):
    def setUp(self):
        self.pin_source = (ROOT / PIN_PATH).read_text()
        self.record = (ROOT / RC_PATH).read_text()

    def test_record_states_the_pinned_digest(self):
        digest = check_record_digest(self.pin_source, self.record)
        self.assertRegex(digest, r"^[0-9a-f]{64}$")

    def test_record_drift_is_rejected(self):
        digest = check_record_digest(self.pin_source, self.record)
        other = ("0" if digest[0] != "0" else "1") + digest[1:]
        stated = f"{RC_LABEL}\n  `{digest}`"
        self.assertEqual(self.record.count(stated), 1)
        changed_pin = self.pin_source.replace(f"expected_digest={digest}", f"expected_digest={other}")
        self.assertNotEqual(changed_pin, self.pin_source)
        cases = {
            "record digest changed": (self.pin_source, self.record.replace(stated, f"{RC_LABEL}\n  `{other}`")),
            "pin changed": (changed_pin, self.record),
            "record digest malformed": (self.pin_source, self.record.replace(stated, f"{RC_LABEL}\n  `{digest[:-1]}`")),
            "record digest missing": (self.pin_source, self.record.replace(stated, RC_LABEL)),
            "record label missing": (self.pin_source, self.record.replace(RC_LABEL, "- Canonical digest:")),
            "record label duplicated": (self.pin_source, self.record + f"\n{stated}\n"),
        }
        for label, (pin_source, record) in cases.items():
            with self.subTest(label):
                with self.assertRaises(AssertionError):
                    check_record_digest(pin_source, record)

if __name__ == "__main__":
    unittest.main()
