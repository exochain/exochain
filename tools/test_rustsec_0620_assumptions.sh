#!/usr/bin/env bash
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
# Fail-closed guard for the assumptions behind the RUSTSEC-2026-0620 exception
# (docs/audit/RUSTSEC-2026-0620-DISPOSITION-2026-12-04.md). While 0620 is in an
# ignore list or has an expiry rule, the exception only holds if:
#   1. every committed lockfile that resolves curve25519-dalek resolves exactly
#      one instance, the reviewed crates.io 4.1.3 (version, source, checksum);
#   2. nightly appears only as the one pinned formatter step in ci.yml (the
#      toolchain line and the fmt command in the same job), and nowhere in other
#      workflows, any Dockerfile, cargo config or any file under tools/ (other
#      than a reviewed per-file count); no rust-toolchain file exists;
#   3. workflow toolchain pins and cargo +toolchain selectors are literal
#      versions, no workflow sets RUSTC, RUSTC_WRAPPER or RUSTUP_TOOLCHAIN as a
#      key, and cargo config sets no rustc, wrapper or linker; and
#   4. none of those files select the curve25519_dalek_backend, an AVX-512
#      feature, or a native or explicit CPU target.
# This is a tripwire for honest drift: a text-and-lock scan for those patterns.
# It does not prove which compiler built any artifact and cannot stop deliberate
# obfuscation; PR review is the control for that, and the disposition lists what
# stays manual.
set -euo pipefail
cd "$(dirname "$0")/.."
python3 - <<'PY'
import glob
import os
import re
import sys
import tomllib
ADVISORY = "RUSTSEC-2026-0620"
EXPECTED = {
    "version": "4.1.3",
    "source": "registry+https://github.com/rust-lang/crates.io-index",
    "checksum": "97fb8b7c4503de7d6ae7b42ab72a5a59857b4c937ec27a3d4539dba95b5ab2be",
}
FORMATTER_TOOLCHAIN = re.compile(r"^\s*toolchain:\s*nightly-2026-09-21\s*$")
FORMATTER_RUN = re.compile(r"^\s*run:\s*cargo \+nightly-2026-09-21 fmt --all -- --check\s*$")
# Reviewed count of lines mentioning nightly per tool file; any other count fails.
TOOLS_NIGHTLY_COUNTS = {
    "tools/repo_truth.sh": 1,
    "tools/test_repo_truth.sh": 2,
    "tools/test_github_actions_pinned.sh": 11,
    "tools/test_rustsec_0620_assumptions.sh": None,
}
REQUIRED_LOCKS = (
    "Cargo.lock",
    "fuzz/Cargo.lock",
    "crates/exo-cgr-methods/guest/Cargo.lock",
    "crates/exo-cgr-prover/Cargo.lock",
)
WORKFLOW_COMPILER_KEY = re.compile(r"^\s*(?:-\s*)?(RUSTC|RUSTC_WRAPPER|RUSTC_WORKSPACE_WRAPPER|RUSTUP_TOOLCHAIN)\s*:")
CARGO_PLUS = re.compile(r"cargo\s+\+(\S+)")
RUSTUP_SELECT = re.compile(r"rustup\s+(?:default|override)\b")
# Shell-style assignments in workflow scripts: only the reviewed release forms pass.
COMPILER_ASSIGN = re.compile(r"\b(RUSTC|RUSTC_WRAPPER|RUSTC_WORKSPACE_WRAPPER)=(\S*)")
COMPILER_ASSIGN_OK = {"RUSTC": {'"$rustc_path"'}, "RUSTC_WRAPPER": {"", '""'}, "RUSTC_WORKSPACE_WRAPPER": {"", '""'}}
JOB_HEADER = re.compile(r"^  [A-Za-z0-9_-]+:\s*$")
BACKEND_RE = re.compile(
    r"curve25519_dalek_backend|avx512|target-cpu|target_cpu|target-feature|target_feature",
    re.IGNORECASE,
)
LITERAL_TOOLCHAIN = re.compile(r"^(?:1\.\d+\.\d+|stable|nightly-2026-09-21)$")
LITERAL_VERSION = re.compile(r"^1\.\d+\.\d+$")
TOOLCHAIN_KEY = re.compile(r"^\s*(?:-\s*)?toolchain:\s*(.+?)\s*$")
RELEASE_PIN = re.compile(r"(?:RELEASE_TRUSTED_RUST_TOOLCHAIN:|RUSTUP_TOOLCHAIN=)\s*([^\s\\]+)")
CONFIG_ROUTE = re.compile(
    r"^\s*(?:\"?build\"?\s*\.\s*)?\"?(?:rustc|rustc-wrapper|rustc-workspace-wrapper|linker|RUSTC|RUSTC_WRAPPER|RUSTC_WORKSPACE_WRAPPER|RUSTUP_TOOLCHAIN)\"?\s*[=.]"
    r"|\brustc-wrapper\b",
    re.I,
)
def ignore_ids():
    ids = set()
    with open(".cargo/audit.toml", "rb") as handle:
        ids.update(tomllib.load(handle).get("advisories", {}).get("ignore", []))
    with open("deny.toml", "rb") as handle:
        for entry in tomllib.load(handle).get("advisories", {}).get("ignore", []):
            ids.add(entry["id"] if isinstance(entry, dict) else entry)
    return ids
def read_lines(path):
    with open(path, "r", encoding="utf-8", errors="replace") as handle:
        return handle.read().splitlines()
def lockfiles():
    found = []
    for path in glob.glob("**/Cargo.lock", recursive=True):
        parts = path.split("/")
        if "target" in parts or "node_modules" in parts:
            continue
        found.append(path)
    return sorted(found)
def check_locks(paths):
    errors = []
    seen_root = False
    for path in paths:
        with open(path, "rb") as handle:
            packages = tomllib.load(handle).get("package", [])
        dalek = [pkg for pkg in packages if pkg["name"] == "curve25519-dalek"]
        if path == "Cargo.lock":
            seen_root = True
            if not dalek:
                errors.append("Cargo.lock no longer resolves curve25519-dalek; follow the exit criteria")
        if not dalek:
            continue
        observed = [{k: pkg.get(k) for k in EXPECTED} for pkg in dalek]
        if observed != [EXPECTED]:
            errors.append(
                f"{path} resolves curve25519-dalek {observed!r}, expected exactly one {EXPECTED!r}; "
                f"re-review {ADVISORY} before changing the lock"
            )
    if not seen_root:
        errors.append("Cargo.lock is missing")
    for required in REQUIRED_LOCKS:
        if required not in paths:
            errors.append(f"{required} is missing; it was reviewed for {ADVISORY}, re-review before removing it")
    return errors
def check_nightly_and_backend(workflows, rust_files, tool_files):
    errors = []
    formatter_toolchain = formatter_run = 0
    for path in workflows:
        for number, text in enumerate(read_lines(path), 1):
            if re.search(r"nightly", text, re.IGNORECASE):
                if path == ".github/workflows/ci.yml" and FORMATTER_TOOLCHAIN.match(text):
                    formatter_toolchain += 1
                elif path == ".github/workflows/ci.yml" and FORMATTER_RUN.match(text):
                    formatter_run += 1
                else:
                    errors.append(f"{path}:{number}: nightly outside the single pinned formatter step: {text.strip()}")
            for name, value in COMPILER_ASSIGN.findall(text):
                if value.rstrip("\\") not in COMPILER_ASSIGN_OK[name]:
                    errors.append(f"{path}:{number}: {name} assigned outside the reviewed release forms: {text.strip()}")
            if WORKFLOW_COMPILER_KEY.match(text):
                errors.append(f"{path}:{number}: workflow sets a compiler selector key: {text.strip()}")
            if not FORMATTER_RUN.match(text) and not text.lstrip().startswith("#"):
                for selector in CARGO_PLUS.findall(text):
                    if not LITERAL_VERSION.match(selector.strip("'\"")):
                        errors.append(f"{path}:{number}: cargo +toolchain is not a literal version: {text.strip()}")
                if RUSTUP_SELECT.search(text):
                    errors.append(f"{path}:{number}: rustup default or override in a workflow: {text.strip()}")
            match = TOOLCHAIN_KEY.match(text)
            if match and not LITERAL_TOOLCHAIN.match(match.group(1).strip("'\"")):
                errors.append(f"{path}:{number}: toolchain is not a literal pinned version: {text.strip()}")
            for pin in RELEASE_PIN.findall(text):
                value = pin.strip("'\"")
                if not value.startswith(("$", "\"$")) and not LITERAL_VERSION.match(value) and value:
                    errors.append(f"{path}:{number}: toolchain pin is not a literal version: {text.strip()}")
    if (formatter_toolchain, formatter_run) != (1, 1):
        errors.append(
            "ci.yml must contain exactly one pinned nightly formatter toolchain line and one "
            f"fmt command line, found {formatter_toolchain} and {formatter_run}"
        )
    ci = ".github/workflows/ci.yml"
    if ci in workflows and (formatter_toolchain, formatter_run) == (1, 1):
        lines = read_lines(ci)
        t_at = next(i for i, l in enumerate(lines) if FORMATTER_TOOLCHAIN.match(l))
        r_at = next(i for i, l in enumerate(lines) if FORMATTER_RUN.match(l))
        between = lines[t_at + 1:r_at]
        tail = []
        for line in lines[r_at + 1:]:
            if JOB_HEADER.match(line):
                break
            tail.append(line)
        step_line = re.compile(r"^\s*(?:-\s*)?(?:run|uses)\s*:")
        if (
            not t_at < r_at
            or any(JOB_HEADER.match(l) or step_line.match(l) for l in between)
            or any(step_line.match(l) for l in tail)
        ):
            errors.append("the nightly toolchain line and the fmt command must be in the same job, with no other run or uses step between them or after the fmt command")
    for path in rust_files:
        if os.path.basename(path).startswith("rust-toolchain"):
            errors.append(f"{path}: rust-toolchain file present; it selects the effective compiler")
        for number, text in enumerate(read_lines(path), 1):
            if re.search(r"nightly", text, re.IGNORECASE):
                errors.append(f"{path}:{number}: nightly toolchain in a build recipe: {text.strip()}")
            if path.endswith(("config", "config.toml")) and CONFIG_ROUTE.search(text):
                errors.append(f"{path}:{number}: cargo config routes the compiler: {text.strip()}")
    for path in tool_files:
        hits = [(n, t) for n, t in enumerate(read_lines(path), 1) if re.search(r"nightly", t, re.IGNORECASE)]
        if path in TOOLS_NIGHTLY_COUNTS:
            expected = TOOLS_NIGHTLY_COUNTS[path]
            if expected is not None and len(hits) != expected:
                errors.append(f"{path}: {len(hits)} lines mention nightly, reviewed count is {expected}")
            for number, text in ([] if expected is None else hits):
                words = re.findall(r"\b(?:cargo|rustc|rustup)\b", text)
                if words and ("fmt --all -- --check" not in text or len(words) != 1):
                    errors.append(f"{path}:{number}: nightly compiler invocation other than the fmt check: {text.strip()}")
            continue
        for number, text in hits:
            errors.append(f"{path}:{number}: nightly in a tool file outside the reviewed list: {text.strip()}")
    for path in workflows + rust_files + tool_files:
        if path == "tools/test_rustsec_0620_assumptions.sh":
            continue
        for number, text in enumerate(read_lines(path), 1):
            if BACKEND_RE.search(text) and not text.lstrip().startswith("#"):
                errors.append(f"{path}:{number}: backend or CPU-target selection: {text.strip()}")
    return errors
def files():
    workflows = sorted(glob.glob(".github/workflows/*.yml") + glob.glob(".github/workflows/*.yaml"))
    skip = lambda path: bool({"target", "node_modules", ".git"} & set(path.split("/")))
    rust = [path for path in glob.glob("**/Dockerfile*", recursive=True) if not skip(path)]
    rust += [path for path in glob.glob("**/rust-toolchain*", recursive=True) if not skip(path)]
    rust += [
        path
        for path in glob.glob("**/.cargo/config*", recursive=True)
        if not skip(path)
    ]
    tools = sorted(path for path in glob.glob("tools/**", recursive=True) if os.path.isfile(path) and not skip(path))
    keep = lambda items: [p for p in dict.fromkeys(items) if os.path.isfile(p)]
    return keep(workflows), keep(rust), keep(tools)
# Self-tests: the scanners must reject what they claim to reject.
import tempfile
def scratch(fn):
    with tempfile.TemporaryDirectory() as tmp:
        old = os.getcwd()
        os.chdir(tmp)
        try:
            return fn()
        finally:
            os.chdir(old)
def write(path, text):
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    with open(path, "w") as handle:
        handle.write(text)
fmt_ok = "          toolchain: nightly-2026-09-21\n        run: cargo +nightly-2026-09-21 fmt --all -- --check\n"
def t_ok():
    write(".github/workflows/ci.yml", fmt_ok)
    return check_nightly_and_backend([".github/workflows/ci.yml"], [], [])
def t_second_pin():
    write(".github/workflows/ci.yml", fmt_ok + "          toolchain: nightly-2026-09-21\n")
    return check_nightly_and_backend([".github/workflows/ci.yml"], [], [])
def t_chained():
    write(".github/workflows/ci.yml", fmt_ok + "        run: cargo +nightly-2026-09-21 fmt --all -- --check && cargo test\n")
    return check_nightly_and_backend([".github/workflows/ci.yml"], [], [])
def t_other_workflow():
    write(".github/workflows/ci.yml", fmt_ok)
    write(".github/workflows/x.yml", "          toolchain: nightly-2026-09-21\n")
    return check_nightly_and_backend([".github/workflows/ci.yml", ".github/workflows/x.yml"], [], [])
def t_matrix():
    write(".github/workflows/ci.yml", fmt_ok + "          toolchain: ${{ matrix.tc }}\n")
    return check_nightly_and_backend([".github/workflows/ci.yml"], [], [])
def t_tool():
    write(".github/workflows/ci.yml", fmt_ok)
    write("tools/test_x.sh", "cargo +nightly build\n")
    return check_nightly_and_backend([".github/workflows/ci.yml"], [], ["tools/test_x.sh"])
def t_config():
    write(".github/workflows/ci.yml", fmt_ok)
    write(".cargo/config.toml", "[build]\nrustc = \"/opt/rustc\"\n")
    return check_nightly_and_backend([".github/workflows/ci.yml"], [".cargo/config.toml"], [])
def t_dotted_config():
    write(".github/workflows/ci.yml", fmt_ok)
    write(".cargo/config.toml", "build.rustc = \"/opt/rustc\"\n")
    return check_nightly_and_backend([".github/workflows/ci.yml"], [".cargo/config.toml"], [])
def t_quoted_config():
    write(".github/workflows/ci.yml", fmt_ok)
    write(".cargo/config.toml", "[build]\n\"rustc\" = \"/opt/rustc\"\n")
    return check_nightly_and_backend([".github/workflows/ci.yml"], [".cargo/config.toml"], [])
def t_rustc_assign():
    write(".github/workflows/ci.yml", fmt_ok + "          RUSTC=/opt/rust/bin/rustc \\\n")
    return check_nightly_and_backend([".github/workflows/ci.yml"], [], [])
def t_rustc_assign_ok():
    write(".github/workflows/ci.yml", fmt_ok + '          RUSTC="$rustc_path" RUSTC_WRAPPER= RUSTC_WORKSPACE_WRAPPER= \\\n')
    return check_nightly_and_backend([".github/workflows/ci.yml"], [], [])
def t_env_wrapper():
    write(".github/workflows/ci.yml", fmt_ok)
    write(".cargo/config.toml", "[env]\nRUSTC_WRAPPER = \"/opt/wrap\"\n")
    return check_nightly_and_backend([".github/workflows/ci.yml"], [".cargo/config.toml"], [])
def t_env_key():
    write(".github/workflows/ci.yml", fmt_ok + "          RUSTUP_TOOLCHAIN: beta\n")
    return check_nightly_and_backend([".github/workflows/ci.yml"], [], [])
def t_cargo_plus_var():
    write(".github/workflows/ci.yml", fmt_ok + "        run: cargo +${{ vars.TC }} test\n")
    return check_nightly_and_backend([".github/workflows/ci.yml"], [], [])
def t_rustup_default():
    write(".github/workflows/ci.yml", fmt_ok + "        run: rustup default beta\n")
    return check_nightly_and_backend([".github/workflows/ci.yml"], [], [])
def t_moved_pin():
    write(".github/workflows/ci.yml", "  build:\n    steps:\n          toolchain: nightly-2026-09-21\n        run: cargo build\n  fmt:\n    steps:\n        run: cargo +nightly-2026-09-21 fmt --all -- --check\n")
    return check_nightly_and_backend([".github/workflows/ci.yml"], [], [])
def t_pin_then_build():
    write(".github/workflows/ci.yml", "  fmt:\n    steps:\n          toolchain: nightly-2026-09-21\n        run: cargo +nightly-2026-09-21 fmt --all -- --check\n      - run: cargo build\n  next:\n")
    return check_nightly_and_backend([".github/workflows/ci.yml"], [], [])
def t_allowlisted_build():
    write(".github/workflows/ci.yml", fmt_ok)
    write("tools/repo_truth.sh", "cargo +nightly-2026-09-21 build\n")
    return check_nightly_and_backend([".github/workflows/ci.yml"], [], ["tools/repo_truth.sh"])
def t_spaced_colon_after_pin():
    write(".github/workflows/ci.yml", "  fmt:\n    steps:\n          toolchain: nightly-2026-09-21\n        run: cargo +nightly-2026-09-21 fmt --all -- --check\n      - run : cargo build\n  next:\n")
    return check_nightly_and_backend([".github/workflows/ci.yml"], [], [])
def t_chained_allowlisted():
    write(".github/workflows/ci.yml", fmt_ok)
    write("tools/repo_truth.sh", "cargo +nightly-2026-09-21 fmt --all -- --check && cargo +nightly-2026-09-21 build\n")
    return check_nightly_and_backend([".github/workflows/ci.yml"], [], ["tools/repo_truth.sh"])
def t_dockerfile():
    write(".github/workflows/ci.yml", fmt_ok)
    write("svc/Dockerfile.gateway", "FROM rustlang/rust:nightly\n")
    return check_nightly_and_backend([".github/workflows/ci.yml"], ["svc/Dockerfile.gateway"], [])
def t_toolchain_file():
    write(".github/workflows/ci.yml", fmt_ok)
    write("rust-toolchain.toml", "[toolchain]\npath = \"/opt/rust-n\"\n")
    return check_nightly_and_backend([".github/workflows/ci.yml"], ["rust-toolchain.toml"], [])
def t_nested_tool():
    write(".github/workflows/ci.yml", fmt_ok)
    write("tools/ci/build.sh", "cargo +nightly build\n")
    return check_nightly_and_backend([".github/workflows/ci.yml"], [], ["tools/ci/build.sh"])
def t_extra_allowlisted():
    write(".github/workflows/ci.yml", fmt_ok)
    write("tools/repo_truth.sh", "cargo +nightly a\ncargo +nightly b\n")
    return check_nightly_and_backend([".github/workflows/ci.yml"], [], ["tools/repo_truth.sh"])
assert not scratch(t_ok), "self-test: pinned formatter must pass"
assert not scratch(t_rustc_assign_ok), "self-test: reviewed release compiler assignment must pass"
for name, fn in (("second pin", t_second_pin), ("chained command", t_chained), ("other workflow", t_other_workflow),
                 ("matrix toolchain", t_matrix), ("tool script", t_tool), ("rustc route", t_config),
                 ("dotted rustc key", t_dotted_config), ("quoted rustc key", t_quoted_config),
                 ("workflow RUSTUP_TOOLCHAIN key", t_env_key), ("fixed RUSTC path", t_rustc_assign),
                 ("cargo env RUSTC_WRAPPER", t_env_wrapper), ("cargo +variable", t_cargo_plus_var),
                 ("rustup default", t_rustup_default), ("pin moved off the formatter job", t_moved_pin),
                 ("nightly Dockerfile", t_dockerfile), ("spaced colon step after pin", t_spaced_colon_after_pin),
                 ("chained nightly build in an allowlisted tool", t_chained_allowlisted), ("build step after the nightly pin", t_pin_then_build),
                 ("nightly build in an allowlisted tool", t_allowlisted_build), ("rust-toolchain file", t_toolchain_file),
                 ("nested tool script", t_nested_tool), ("extra nightly in allowlisted tool", t_extra_allowlisted)):
    assert scratch(fn), f"self-test: {name} must be rejected"
def t_lock():
    good = 'version = 3\n[[package]]\nname = "curve25519-dalek"\nversion = "4.1.3"\nsource = "%s"\nchecksum = "%s"\n' % (EXPECTED["source"], EXPECTED["checksum"])
    write("Cargo.lock", good)
    write("other/Cargo.lock", good.replace(EXPECTED["checksum"], "0" * 64))
    return check_locks(["Cargo.lock", "other/Cargo.lock"])
errs = scratch(t_lock)
assert any("other/Cargo.lock" in e for e in errs), "self-test: bad checksum in a nested lock must be rejected"
assert any("fuzz/Cargo.lock is missing" in e for e in errs), "self-test: a deleted reviewed lock must be rejected"
assert any("crates/exo-cgr-prover/Cargo.lock is missing" in e for e in errs), "self-test: a deleted fixture-generator lock must be rejected"
assert BACKEND_RE.search("-C target-cpu=native")
# Real check.
with open(".cargo/audit-expiry.toml", "rb") as handle:
    has_rule = ADVISORY in tomllib.load(handle).get("exceptions", {})
if not has_rule and ADVISORY not in ignore_ids():
    print(f"{ADVISORY} not ignored and no expiry rule; assumptions guard not applicable")
    sys.exit(0)
workflows, rust, tools = files()
own = read_lines("tools/test_rustsec_0620_assumptions.sh")
prefix = own[: next(i for i, l in enumerate(own) if l.startswith("python3 - <<"))]
own_errors = [
    f"tools/test_rustsec_0620_assumptions.sh:{n}: compiler or nightly reference before the checker starts: {l.strip()}"
    for n, l in enumerate(prefix, 1)
    if not l.lstrip().startswith("#") and re.search(r"nightly|\b(?:cargo|rustc|rustup)\b", l)
]
errors = own_errors + check_locks(lockfiles()) + check_nightly_and_backend(workflows, rust, tools)
if errors:
    print(f"{ADVISORY} exception assumptions no longer hold:", file=sys.stderr)
    for error in errors:
        print(f"  - {error}", file=sys.stderr)
    sys.exit(1)
print(f"{ADVISORY} exception assumptions hold (reviewed dalek 4.1.3 only; no nightly, wrapper or backend selection found)")
PY
