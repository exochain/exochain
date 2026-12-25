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

set -euo pipefail

cd "$(git rev-parse --show-toplevel)"

fail() {
  printf 'coverage policy test failed: %s\n' "$1" >&2
  exit 1
}

[[ -f tarpaulin.toml ]] || fail "tarpaulin.toml is missing"
[[ -f .github/workflows/ci.yml ]] || fail ".github/workflows/ci.yml is missing"

python3 - <<'PY'
import sys
import tomllib
from pathlib import Path

coverage_exclusion_categories = {
    "Integration test harnesses": {
        "crates/*/tests/*.rs": "integration tests are test-only harness code, not production/library code",
    },
    "Gateway runtime adapters": {
        "crates/exo-gateway/src/dagdb.rs": "DAG DB gateway Axum routes reach SQLx/live Postgres production-db paths",
        "crates/exo-gateway/src/db.rs": "gateway database persistence is a core runtime adapter",
        "crates/exo-gateway/src/server.rs": "gateway HTTP authentication and routing is a core runtime adapter",
        "crates/exo-gateway/src/handlers.rs": "gateway API handlers expose core runtime decisions",
        "crates/exo-gateway/src/graphql.rs": "gateway GraphQL exposes core runtime decisions",
    },
    "DAG DB Postgres adapters": {
        "crates/exo-dag-db-postgres/src/idempotency.rs": "SQLx idempotency store requires a live Postgres schema",
        "crates/exo-dag-db-postgres/src/outbox.rs": "SQLx outbox processing requires a live Postgres schema",
        "crates/exo-dag-db-postgres/src/persistent_context.rs": "persistent context selection reads live Postgres rows",
        "crates/exo-dag-db-postgres/src/postgres/context_packet_persistence.rs": "context packet persistence requires Postgres migrations",
        "crates/exo-dag-db-postgres/src/postgres/continuation_persistence.rs": "continuation persistence requires Postgres migrations",
        "crates/exo-dag-db-postgres/src/postgres/default_route.rs": "default route persistence requires Postgres migrations",
        "crates/exo-dag-db-postgres/src/postgres/kg_catalog_router.rs": "catalog routing adapter reads live Postgres graph rows",
        "crates/exo-dag-db-postgres/src/postgres/kg_context_selection.rs": "context selection adapter reads live Postgres graph rows",
        "crates/exo-dag-db-postgres/src/postgres/kg_context_selection_write.rs": "context selection write adapter persists Postgres rows",
        "crates/exo-dag-db-postgres/src/postgres/kg_export.rs": "KG export adapter requires a live Postgres database",
        "crates/exo-dag-db-postgres/src/postgres/kg_import.rs": "KG import adapter requires a live Postgres database",
        "crates/exo-dag-db-postgres/src/postgres/kg_retrieval.rs": "KG retrieval adapter requires a live Postgres database",
        "crates/exo-dag-db-postgres/src/postgres/kg_writeback.rs": "KG writeback adapter requires a live Postgres database",
        "crates/exo-dag-db-postgres/src/postgres/lifecycle_action.rs": "lifecycle action adapter requires Postgres migrations",
        "crates/exo-dag-db-postgres/src/postgres/mod.rs": "Postgres module wiring is adapter-only",
        "crates/exo-dag-db-postgres/src/postgres/route_invalidation.rs": "route invalidation adapter requires Postgres migrations",
        "crates/exo-dag-db-postgres/src/receipt.rs": "SQLx receipt store requires a live Postgres schema",
    },
    "DAG DB lab operator CLIs": {
        "crates/exo-dag-db-lab/src/bin/dagdb_kg_export_manifest.rs": "lab export CLI parses process args and writes filesystem/stdout fixtures",
        "crates/exo-dag-db-lab/src/bin/dagdb_kg_import_candidates.rs": "lab import CLI parses process args and reads filesystem fixtures",
    },
}

tarpaulin_text = Path("tarpaulin.toml").read_text()
config = tomllib.loads(tarpaulin_text)
if config.get("default", {}).get("engine") != "Llvm":
    print(
        "coverage policy test failed: the default config must explicitly select "
        "the Llvm engine; the pinned tool does not merge the CLI engine setting",
        file=sys.stderr,
    )
    sys.exit(1)
exclude_files = config.get("default", {}).get("exclude-files", [])
excluded = set(exclude_files)

categorized_exclusions = {}
for category, paths in coverage_exclusion_categories.items():
    hits = [
        f"{path} ({reason})"
        for path, reason in paths.items()
        if path in excluded
    ]
    if hits:
        categorized_exclusions[category] = hits

if categorized_exclusions and "not a whole-workspace coverage claim" not in tarpaulin_text:
    print(
        "coverage policy test failed: structural exclusions require an "
        "explicit scoped-coverage disclosure:",
        file=sys.stderr,
    )
    for exclusions in categorized_exclusions.values():
        for exclusion in exclusions:
            print(f"  - {exclusion}", file=sys.stderr)
    sys.exit(1)

for category, exclusions in categorized_exclusions.items():
    if category not in tarpaulin_text:
        print(
            "coverage policy test failed: structural exclusions must be "
            "classified in tarpaulin.toml comments:",
            file=sys.stderr,
        )
        print(f"  - missing category: {category}", file=sys.stderr)
        for exclusion in exclusions:
            print(f"  - {exclusion}", file=sys.stderr)
        sys.exit(1)

allowed_dagdb_exclusions = set()
for category, paths in coverage_exclusion_categories.items():
    if category.startswith("DAG DB"):
        allowed_dagdb_exclusions.update(paths)

unclassified_dagdb_exclusions = [
    path
    for path in sorted(excluded)
    if (
        path.startswith("crates/exo-dag-db-")
        or path.startswith("crates/exo-gateway/src/bin/dagdb_")
    )
    and path not in allowed_dagdb_exclusions
]

if unclassified_dagdb_exclusions:
    print(
        "coverage policy test failed: DAG DB exclusions must be explicit "
        "and classified by structural untestability:",
        file=sys.stderr,
    )
    for path in unclassified_dagdb_exclusions:
        print(f"  - {path}", file=sys.stderr)
    sys.exit(1)
PY

grep -F 'bash tools/test_coverage_policy.sh' .github/workflows/ci.yml >/dev/null \
  || fail "CI must run tools/test_coverage_policy.sh before the coverage gate"

coverage_gate_block=$(
  awk '
    /# Gate 3: Coverage/ { capture = 1 }
    capture { print }
    /# Gate 4: Lint/ { exit }
  ' .github/workflows/ci.yml
)

[[ -n "$coverage_gate_block" ]] || fail "CI coverage gate block is missing"

grep -F 'Free coverage runner disk' <<<"$coverage_gate_block" >/dev/null \
  || fail "coverage gate must reclaim hosted-runner disk before instrumentation"
for preinstalled_path in /usr/local/lib/android /usr/share/dotnet /opt/ghc /usr/local/.ghcup; do
  grep -F "$preinstalled_path" <<<"$coverage_gate_block" >/dev/null \
    || fail "coverage gate disk cleanup must remove $preinstalled_path"
done
reclaim_order="$(
  awk '
    /- name: Free coverage runner disk$/ { print "free" }
    /- name: Wait for coverage runner disk$/ { print "wait" }
    /- name: Install cargo-tarpaulin$/ { print "install" }
    /- name: Run coverage$/ { print "run" }
  ' <<<"$coverage_gate_block" | paste -sd' ' -
)"
[[ "$reclaim_order" == "free wait install run" ]] \
  || fail "coverage gate must start disk reclamation and wait for it to finish before installing cargo-tarpaulin or instrumenting (got: $reclaim_order)"
grep -F 'date +%s >"$reclaim_dir/started"' <<<"$coverage_gate_block" >/dev/null \
  || fail "coverage gate must record when disk reclamation started"
grep -F 'reclaim_deadline=$((reclaim_started + 900))' <<<"$coverage_gate_block" >/dev/null \
  || fail "coverage gate must bound disk reclamation to 900 seconds from its start"
grep -F 'while [[ ! -f "$reclaim_dir/status" ]] && (( $(date +%s) < reclaim_deadline )); do' <<<"$coverage_gate_block" >/dev/null \
  || fail "coverage gate must stop waiting for disk reclamation at its deadline"
grep -F 'timeout --kill-after=30s 900s sudo rm -rf' <<<"$coverage_gate_block" >/dev/null \
  || fail "coverage gate disk reclamation worker must stop cleanup 900 seconds after it starts"
grep -F 'printf "%s %s\n" "$reclaim_status" "$reclaim_finished" >"$1/status.partial"' <<<"$coverage_gate_block" >/dev/null \
  || fail "coverage gate disk reclamation worker must record its exit status and completion time together"
grep -F 'read -r reclaim_status reclaim_finished reclaim_extra <"$reclaim_dir/status"' <<<"$coverage_gate_block" >/dev/null \
  || fail "coverage gate must read the disk reclamation exit status and completion time"
grep -F 'if (( reclaim_finished > reclaim_deadline )); then' <<<"$coverage_gate_block" >/dev/null \
  || fail "coverage gate must reject disk reclamation that finished after its deadline"

# Each disk reclamation failure branch must exist exactly once and end the job.
require_fatal_branch() {
  local header="$1" reason="$2" branch
  branch="$(
    awk -v header="$header" '
      !inside && index($0, header) { inside = 1; count++; next }
      inside && $1 == "fi" { inside = 0; next }
      inside { print }
      END { if (count != 1 || inside) exit 1 }
    ' <<<"$coverage_gate_block"
  )" || fail "$reason"
  grep -Eq '^[[:space:]]*exit 1$' <<<"$branch" || fail "$reason"
}
require_fatal_branch 'if [[ ! "$reclaim_started" =~ ^[0-9]+$ ]]; then' \
  "coverage gate must exit 1 when the disk reclamation start time is missing or invalid"
require_fatal_branch 'if [[ ! -f "$reclaim_dir/status" ]]; then' \
  "coverage gate must exit 1 when disk reclamation does not finish"
require_fatal_branch 'if [[ "$reclaim_status" != 0 ]]; then' \
  "coverage gate must exit 1 when disk reclamation fails"
require_fatal_branch 'if [[ ! "$reclaim_status" =~ ^[0-9]+$ || ! "$reclaim_finished" =~ ^[0-9]+$ || -n "$reclaim_extra" ]]; then' \
  "coverage gate must exit 1 when the disk reclamation result lacks an exit status or completion time"
require_fatal_branch 'if (( reclaim_finished > reclaim_deadline )); then' \
  "coverage gate must exit 1 when disk reclamation finished after its deadline"
grep -F 'CARGO_INCREMENTAL: "0"' <<<"$coverage_gate_block" >/dev/null \
  || fail "coverage gate must disable incremental artifacts"
grep -F 'CARGO_PROFILE_TEST_DEBUG: "0"' <<<"$coverage_gate_block" >/dev/null \
  || fail "coverage gate must disable test debug artifacts"

if grep -F -- '--skip-clean' <<<"$coverage_gate_block" >/dev/null; then
  fail "default workspace coverage gate must clean instrumentation before measuring the 90% threshold"
fi

coverage_timeout="$(
  awk '
    $1 == "--timeout" {
      print $2
      found = 1
      exit
    }
    $1 ~ /^--timeout=/ {
      sub(/^--timeout=/, "", $1)
      print $1
      found = 1
      exit
    }
    END {
      if (!found) {
        exit 1
      }
    }
  ' <<<"$coverage_gate_block"
)" || fail "default workspace coverage gate must set an explicit tarpaulin timeout"

[[ "$coverage_timeout" =~ ^[0-9]+$ ]] \
  || fail "coverage gate tarpaulin timeout must be a positive integer"

if (( coverage_timeout < 600 )); then
  fail "coverage gate tarpaulin timeout must be at least 600 seconds for instrumented workspace variance"
fi

if grep -nE '90%[+[:space:]-]*line coverage|Coverage.*>=90|Coverage.*>= 90' README.md .github/workflows/ci.yml docs/guides/GETTING-STARTED.md \
  | grep -viE 'scoped|tarpaulin.toml|not independently verified outside CI' >/tmp/coverage-policy-claims.txt; then
  if grep -nE 'exclude-files|--exclude' tarpaulin.toml .github/workflows/ci.yml >/dev/null; then
    cat /tmp/coverage-policy-claims.txt >&2
    rm -f /tmp/coverage-policy-claims.txt
    fail "coverage claims must disclose that the 90% gate is scoped by explicit exclusions"
  fi
fi
rm -f /tmp/coverage-policy-claims.txt

case "${1:-}" in
  "") ;;
  --check-engine)
    [[ "$#" -eq 1 ]] || fail "--check-engine takes no additional arguments"
    coverage_rustflags="$(cargo tarpaulin --print-rust-flags --engine llvm)"
    printf '%s\n' "$coverage_rustflags"
    [[ "$coverage_rustflags" == *-Cinstrument-coverage* ]] \
      || fail "the effective coverage backend must enable LLVM instrumentation"
    ;;
  *) fail "unknown coverage policy argument: $1" ;;
esac


# Behavioral checks for the Gate 3 disk-reclamation deadline. These run the
# "Free coverage runner disk" and "Wait for coverage runner disk" scripts from
# the workflow with stubbed sudo, timeout, and clock commands, so the worker and
# wait logic are exercised without touching host directories.
extract_reclaim_step() {
  awk -v header="      - name: $1" '
    $0 == header { found = 1; next }
    found && !body && $0 == "        run: |" { body = 1; next }
    body {
      if ($0 ~ /^[[:space:]]*$/) { print ""; next }
      if ($0 !~ /^          /) { exit }
      print substr($0, 11)
    }
  ' .github/workflows/ci.yml
}

reclaim_free_script="$(extract_reclaim_step 'Free coverage runner disk')"
reclaim_wait_script="$(extract_reclaim_step 'Wait for coverage runner disk')"
[[ "$reclaim_free_script" == *'coverage-disk-reclaim'* ]] \
  || fail "could not extract the coverage disk reclamation worker script"
[[ "$reclaim_wait_script" == *'reclaim_deadline'* ]] \
  || fail "could not extract the coverage disk reclamation wait script"

reclaim_test_root="$(mktemp -d)"
trap 'rm -rf "$reclaim_test_root"' EXIT
reclaim_stub_bin="$reclaim_test_root/bin"
mkdir -p "$reclaim_stub_bin"
cat >"$reclaim_stub_bin/sudo" <<'STUB'
#!/usr/bin/env bash
printf '%s\n' "$*" >>"$RECLAIM_SUDO_LOG"
while [[ ! -f "$RECLAIM_RELEASE" ]]; do sleep 0.05; done
exit "${STUB_SUDO_STATUS:-0}"
STUB
cat >"$reclaim_stub_bin/timeout" <<'STUB'
#!/usr/bin/env bash
printf '%s\n' "$*" >>"$RECLAIM_TIMEOUT_LOG"
exec /usr/bin/timeout "$@"
STUB
cat >"$reclaim_stub_bin/date" <<'STUB'
#!/usr/bin/env bash
if [[ "${1:-}" == "+%s" && -f "$RECLAIM_CLOCK" ]]; then
  cat "$RECLAIM_CLOCK"
  exit 0
fi
exec /bin/date "$@"
STUB
chmod +x "$reclaim_stub_bin"/*

reclaim_case=0
# run_reclaim_case <label> <finish offset from start> <sudo status> <expected wait result> [expected message]
run_reclaim_case() {
  local label="$1" finish_offset="$2" sudo_status="$3" expected="$4" message="${5:-}"
  local dir="$reclaim_test_root/case-$reclaim_case" now started observed rc=0 output
  reclaim_case=$((reclaim_case + 1))
  mkdir -p "$dir/runner-temp"
  now="$(/bin/date +%s)"
  started=$((now - 1000))
  printf '%s\n' "$started" >"$dir/clock"
  export RECLAIM_CLOCK="$dir/clock" RECLAIM_RELEASE="$dir/release"
  export RECLAIM_SUDO_LOG="$dir/sudo.log" RECLAIM_TIMEOUT_LOG="$dir/timeout.log"
  export STUB_SUDO_STATUS="$sudo_status" RUNNER_TEMP="$dir/runner-temp"
  PATH="$reclaim_stub_bin:$PATH" bash --noprofile --norc -eo pipefail -c "$reclaim_free_script" >"$dir/free.out" 2>&1 \
    || fail "$label: the disk reclamation start step failed"
  for _ in $(seq 1 200); do
    [[ -s "$RECLAIM_SUDO_LOG" ]] && break
    sleep 0.05
  done
  [[ -s "$RECLAIM_SUDO_LOG" ]] || fail "$label: the disk reclamation worker did not start"
  printf '%s\n' "$((started + finish_offset))" >"$dir/clock"
  touch "$RECLAIM_RELEASE"
  for _ in $(seq 1 200); do
    [[ -f "$RUNNER_TEMP/coverage-disk-reclaim/status" ]] && break
    sleep 0.05
  done
  [[ -f "$RUNNER_TEMP/coverage-disk-reclaim/status" ]] \
    || fail "$label: the disk reclamation worker did not record a result"
  grep -F -- '--kill-after=30s 900s sudo rm -rf' "$RECLAIM_TIMEOUT_LOG" >/dev/null \
    || fail "$label: the disk reclamation worker must run cleanup under a 900 second timeout"
  # Observe the recorded result after the deadline has already passed.
  observed=$((started + 910))
  printf '%s\n' "$observed" >"$dir/clock"
  (( observed > started + 900 )) || fail "$label: test observation must be after the deadline"
  output="$(PATH="$reclaim_stub_bin:$PATH" bash --noprofile --norc -eo pipefail -c "$reclaim_wait_script" 2>&1)" || rc=$?
  if [[ "$expected" == pass ]]; then
    (( rc == 0 )) || fail "$label: expected the wait step to accept the result, got status $rc: $output"
  else
    (( rc != 0 )) || fail "$label: expected the wait step to reject the result, but it passed: $output"
    [[ -z "$message" || "$output" == *"$message"* ]] \
      || fail "$label: wait step failed for an unexpected reason: $output"
  fi
}

run_reclaim_case "late success observed after the deadline" 901 0 fail \
  "after the 900 second deadline"
run_reclaim_case "timely success observed after the deadline" 800 0 pass
run_reclaim_case "success finished exactly at the deadline" 900 0 pass
run_reclaim_case "timely failure observed after the deadline" 800 1 fail \
  "failed with status 1"

# A worker stopped by its own 900 second timeout records a non-zero status.
run_reclaim_case "cleanup stopped by the worker timeout" 930 124 fail

printf 'coverage policy test passed\n'
