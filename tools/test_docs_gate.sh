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

# Regression test for .github/workflows/docs-gate.yml.
#
# The test extracts the workflow's real "run:" block and executes it against a
# fake gh that serves JSON fixtures and applies the workflow's own --jq filter
# with jq, so the decision logic and the jq expressions are both exercised.

set -euo pipefail

workflow=".github/workflows/docs-gate.yml"

fail() {
  printf 'docs-gate test failed: %s\n' "$1" >&2
  exit 1
}

[[ -f "$workflow" ]] || fail "missing $workflow"
command -v jq >/dev/null 2>&1 || fail "jq is required"

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/bin" "$work/fixtures"

# Trigger contract: retargeting an open PR to main is reported as
# pull_request.edited, so the gate must listen for it (and only for main).
types_block="$(awk '
  /^  pull_request:/ { in_pr = 1; next }
  in_pr && /^[^ ]/ { in_pr = 0 }
  in_pr && /^    types:/ { in_types = 1; next }
  in_types && /^      - / { print $2; next }
  in_types && /^      #/ { next }
  in_types { in_types = 0 }
' "$workflow")"
for event in opened synchronize reopened labeled unlabeled ready_for_review edited; do
  grep -Fxq -- "$event" <<<"$types_block" || fail "pull_request types is missing '$event'"
done
grep -Eq '^    branches:$' "$workflow" || fail "pull_request must keep its branches filter"
grep -Eq '^      - main$' "$workflow" || fail "pull_request branches must be main"

# Extract the step's script body (10-space indent) into a runnable file.
awk '
  /^        run: \|[[:space:]]*$/ { in_run = 1; next }
  in_run {
    if ($0 ~ /^[[:space:]]*$/) { print ""; next }
    if ($0 !~ /^          /) { exit }
    print substr($0, 11)
  }
' "$workflow" >"$work/gate.sh"
[[ -s "$work/gate.sh" ]] || fail "could not extract the docs-gate run block"
bash -n "$work/gate.sh" || fail "extracted docs-gate script has a syntax error"

# Fake gh: serves fixtures and applies the --jq filter the workflow passed.
cat >"$work/bin/gh" <<'FAKE_GH'
#!/usr/bin/env bash
set -euo pipefail
endpoint=""
jq_expr=""
while (($#)); do
  case "$1" in
    api | --paginate) ;;
    --jq) shift; jq_expr="$1" ;;
    *) endpoint="$1" ;;
  esac
  shift
done
case "$endpoint" in
  */labels)
    [[ -z "${FAKE_LABELS_FAIL:-}" ]] || { echo "gh: HTTP 502 (labels)" >&2; exit 1; }
    fixture="$FAKE_DIR/labels.json" ;;
  */files)
    [[ -z "${FAKE_FILES_FAIL:-}" ]] || { echo "gh: HTTP 502 (files)" >&2; exit 1; }
    fixture="$FAKE_DIR/files.json" ;;
  *) echo "fake gh: unexpected endpoint $endpoint" >&2; exit 2 ;;
esac
jq -r "$jq_expr" "$fixture"
FAKE_GH
chmod +x "$work/bin/gh"

# Build a files fixture: a JSON array of {status, filename}.
# usage: make_files <readme-status|none> <changelog-status|none> <filler-count> [front|back]
make_files() {
  local readme="$1" changelog="$2" filler="$3" place="${4:-front}"
  jq -n --arg readme "$readme" --arg changelog "$changelog" \
    --argjson filler "$filler" --arg place "$place" '
    [ range($filler) | {status: "modified", filename: "crates/generated/file_\(.).rs"} ] as $rest
    | ( [ if $readme != "none" then {status: $readme, filename: "README.md"} else empty end,
          if $changelog != "none" then {status: $changelog, filename: "CHANGELOG.md"} else empty end ] ) as $docs
    | if $place == "front" then $docs + $rest else $rest + $docs end
  ' >"$work/fixtures/files.json"
}

make_labels() {
  if (($# == 0)); then
    printf '[]\n' >"$work/fixtures/labels.json"
  else
    printf '%s\n' "$@" | jq -R '{name: .}' | jq -s . >"$work/fixtures/labels.json"
  fi
}

# usage: run_gate <name>; sets $status and $out_file
run_gate() {
  local name="$1"
  out_file="$work/$name.out"
  set +e
  env PATH="$work/bin:$PATH" FAKE_DIR="$work/fixtures" \
    FAKE_LABELS_FAIL="${FAKE_LABELS_FAIL:-}" FAKE_FILES_FAIL="${FAKE_FILES_FAIL:-}" \
    REPO="exochain/exochain" PR="925" BYPASS_LABEL="skip-docs-gate" GH_TOKEN="test" \
    bash "$work/gate.sh" >"$out_file" 2>&1
  status=$?
  set -e
}

expect_pass() {
  [[ "$status" -eq 0 ]] || { tail -n 20 "$out_file" >&2; fail "$1: expected exit 0, got $status"; }
}

expect_fail() {
  [[ "$status" -eq 1 ]] || { tail -n 20 "$out_file" >&2; fail "$1: expected exit 1, got $status"; }
}

expect_text() {
  grep -Fq -- "$2" "$out_file" || { tail -n 20 "$out_file" >&2; fail "$1: output missing '$2'"; }
}

reject_text() {
  if grep -Fq -- "$2" "$out_file"; then
    tail -n 20 "$out_file" >&2
    fail "$1: output must not contain '$2'"
  fi
}

# 1. Small PR that updates both documents passes.
make_labels
make_files modified modified 3
run_gate small_pass
expect_pass "small PR with both docs"
expect_text "small PR with both docs" "docs-gate passed"

# 2. 50,000-line list with both documents passes, wherever they sit. The old
#    printf | grep -q pipeline hit SIGPIPE here and reported both as missing.
make_labels
make_files modified modified 50000 front
run_gate large_front
expect_pass "50k-line list, docs at the front"
expect_text "50k-line list, docs at the front" "docs-gate passed"
reject_text "50k-line list, docs at the front" "Missing from the changed files"
make_files added modified 50000 back
run_gate large_back
expect_pass "50k-line list, docs at the back"

# 3. A removed README fails and is named, even in a 50k-line list.
make_files removed modified 50000 front
run_gate removed_readme
expect_fail "removed README"
expect_text "removed README" "deletes required documents"
expect_text "removed README" "  - README.md"
reject_text "removed README" "  - CHANGELOG.md"
make_files modified removed 5
run_gate removed_changelog
expect_fail "removed CHANGELOG"
expect_text "removed CHANGELOG" "  - CHANGELOG.md"

# 4. A document that is simply absent fails and is named.
make_files modified none 5
run_gate missing_changelog
expect_fail "missing CHANGELOG"
expect_text "missing CHANGELOG" "Missing from the changed files"
expect_text "missing CHANGELOG" "  - CHANGELOG.md"

# 5. A near-miss name must not satisfy the check.
jq -n '[{status: "added", filename: "docs/README.md"}, {status: "modified", filename: "CHANGELOG.md"}]' \
  >"$work/fixtures/files.json"
run_gate near_miss
expect_fail "docs/README.md must not satisfy README.md"
expect_text "near miss" "  - README.md"

# 6. A failed gh api call stops with its own retrieval diagnostic and never
#    reads as an empty list or as a missing-docs result.
make_labels
make_files modified modified 5
FAKE_FILES_FAIL=1 run_gate files_api_fail
expect_fail "files API failure"
expect_text "files API failure" "could not retrieve the changed files"
reject_text "files API failure" "Missing from the changed files"
reject_text "files API failure" "docs-gate passed"
FAKE_LABELS_FAIL=1 run_gate labels_api_fail
expect_fail "labels API failure"
expect_text "labels API failure" "could not retrieve the labels"
reject_text "labels API failure" "docs-gate passed"

# 7. GitHub caps the file list at 3,000. A capped list without a document is
#    not proof of absence: fail and say the cap was hit. Present documents
#    still pass, and a list below the cap keeps the plain missing result.
make_files none none 3000
run_gate capped_missing
expect_fail "capped list without docs"
expect_text "capped list without docs" "3000-file cap"
reject_text "capped list without docs" "Missing from the changed files"
make_files modified modified 2998 front
run_gate capped_present
expect_pass "capped list with both docs"
make_files none none 2998
run_gate below_cap
expect_fail "list below the cap without docs"
expect_text "list below the cap without docs" "Missing from the changed files"
reject_text "list below the cap without docs" "3000-file cap"

# 8. The bypass label still passes without reading the file list.
make_labels other skip-docs-gate
FAKE_FILES_FAIL=1 run_gate bypass
expect_pass "bypass label"
expect_text "bypass label" "Bypassing the docs-gate file requirement"

echo "docs-gate regression tests passed"
