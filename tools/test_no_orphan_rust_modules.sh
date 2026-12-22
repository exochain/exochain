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

# Guard against top-level Rust files under crates/*/src that are not declared
# by the crate root. Undeclared files do not compile, do not run tests, and can
# carry stale APIs that mislead readers.

set -euo pipefail

cd "$(git rev-parse --show-toplevel)"

fail() {
  echo "orphan Rust module test failed: $*" >&2
  exit 1
}

orphans=()

for src_dir in crates/*/src; do
  [ -d "$src_dir" ] || continue

  declarations=$(mktemp)
  trap 'rm -f "$declarations"' EXIT

  for root in "$src_dir/lib.rs" "$src_dir/main.rs"; do
    [ -f "$root" ] || continue
    sed -nE \
      's/^[[:space:]]*(pub[[:space:]]+)?mod[[:space:]]+([A-Za-z_][A-Za-z0-9_]*)[[:space:]]*;.*/\2/p' \
      "$root" >>"$declarations"
  done

  sort -u -o "$declarations" "$declarations"

  for file in "$src_dir"/*.rs; do
    [ -e "$file" ] || continue
    module=$(basename "$file" .rs)
    case "$module" in
      lib | main)
        continue
        ;;
    esac

    if ! grep -qx "$module" "$declarations"; then
      orphans+=("$file")
    fi
  done

  rm -f "$declarations"
  trap - EXIT
done

if [ "${#orphans[@]}" -ne 0 ]; then
  printf '%s\n' "${orphans[@]}" >&2
  fail "top-level Rust files must be declared in lib.rs/main.rs or removed"
fi

removed_orphans=(
  "crates/exo-core/src/event.rs"
  "crates/exo-dag/src/proof.rs"
  "crates/exo-gatekeeper/src/proof.rs"
  "crates/exo-governance/src/anchor.rs"
  "crates/exo-governance/src/decision.rs"
  "crates/exo-governance/src/emergency.rs"
  "crates/exo-identity/src/key.rs"
)

# Check that every expected root exists before scanning, so a missing root is
# reported by name. To drop a root, remove it from stale_ref_scan_roots on
# purpose.
stale_ref_scan_roots=(README.md docs governance gap)

require_scan_roots() {
  local root
  for root in "$@"; do
    [ -e "$root" ] || fail "expected scan root is missing: $root"
  done
}

# stale_ref_hits <reference> <root...>: prints matching lines. grep exits 0 on a
# match and 1 on no match; any other status (an unreadable or missing path, a
# missing or killed grep) means the scan did not complete, and that fails the
# check.
stale_ref_hits() {
  local ref="$1" out status=0
  shift
  out=$(grep -RInF -- "$ref" "$@") || status=$?
  case "$status" in
    0) printf '%s\n' "$out" ;;
    1) ;;
    *) fail "stale reference scan did not complete (grep exit $status)" ;;
  esac
}

# The scan must be able to fail: plant one reference in a fixture root and
# require a hit, a clean result for an absent reference, and a failure for a
# root that does not exist.
stale_ref_fixture_dir=$(mktemp -d)
printf '%s\n' "See exo-fixture/src/removed.rs for details." >"$stale_ref_fixture_dir/doc.md"
[ -n "$(stale_ref_hits "exo-fixture/src/removed.rs" "$stale_ref_fixture_dir")" ] \
  || fail "stale reference scan did not catch its fixture"
# require_clean_scan <reference> <root...>: the scan must complete and print
# nothing. Testing only for empty output would also accept a scan that failed,
# because its diagnostic goes to stderr.
require_clean_scan() {
  local out
  out=$(stale_ref_hits "$@") || fail "stale reference scan did not complete on a clean root"
  [ -z "$out" ] || fail "stale reference scan matched an absent reference: $out"
}
require_clean_scan "exo-fixture/src/absent.rs" "$stale_ref_fixture_dir"
if (stale_ref_hits "exo-fixture/src/removed.rs" "$stale_ref_fixture_dir/missing-root") >/dev/null 2>&1; then
  fail "stale reference scan did not fail when grep could not read a root"
fi
if root_out=$(require_scan_roots "$stale_ref_fixture_dir" "$stale_ref_fixture_dir/missing-root" 2>&1); then
  fail "scan root check did not reject a missing root"
fi
[[ "$root_out" == *"expected scan root is missing: $stale_ref_fixture_dir/missing-root"* ]] \
  || fail "scan root check did not name the missing root: $root_out"
(require_scan_roots "$stale_ref_fixture_dir") || fail "scan root check rejected a root that exists"
# It must also fail when grep is not installed. Run it with a PATH that holds no
# programs and require exit status 127 in the scan's own message.
mkdir "$stale_ref_fixture_dir/empty-path"
if no_scanner_out=$(PATH="$stale_ref_fixture_dir/empty-path" \
  stale_ref_hits "exo-fixture/src/removed.rs" "$stale_ref_fixture_dir/doc.md" 2>&1); then
  fail "stale reference scan passed with grep missing"
fi
[[ "$no_scanner_out" == *"stale reference scan did not complete (grep exit 127)"* ]] \
  || fail "stale reference scan did not name grep when it was missing: $no_scanner_out"
# A scan that fails with nothing on stdout must not pass as a clean root.
if (PATH="$stale_ref_fixture_dir/empty-path" \
  require_clean_scan "exo-fixture/src/absent.rs" "$stale_ref_fixture_dir/doc.md") 2>/dev/null; then
  fail "clean-root check accepted a scan that did not complete"
fi
echo "stale reference scan cases passed: grep missing, root absent, stale reference found, clean root accepted, failed scan not taken as clean"
rm -rf "$stale_ref_fixture_dir"

require_scan_roots "${stale_ref_scan_roots[@]}"

stale_refs=()
for path in "${removed_orphans[@]}"; do
  for ref in "$path" "${path#crates/}"; do
    hits=$(stale_ref_hits "$ref" "${stale_ref_scan_roots[@]}")
    while IFS= read -r hit; do
      if [ -n "$hit" ]; then
        stale_refs+=("$hit")
      fi
    done <<<"$hits"
  done
done

if [ "${#stale_refs[@]}" -ne 0 ]; then
  printf '%s\n' "${stale_refs[@]}" >&2
  fail "docs must not point at removed orphan modules"
fi

echo "orphan Rust module test passed"
