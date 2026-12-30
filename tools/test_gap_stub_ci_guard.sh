#!/usr/bin/env bash
set -euo pipefail

fail() {
  echo "GAP stub CI guard test failed: $*" >&2
  exit 1
}

workflow=".github/workflows/ci.yml"

# Prints matching lines. grep exits 0 on a match and 1 on no match; any other
# status (an unreadable or missing path, a missing or killed grep) means the
# scan did not complete, and that fails the check.
scan_gap_stubs() {
  local out status=0
  out=$(grep -rEn \
    "(STUB.*GAP-0[0-9][0-9]|GAP-0[0-9][0-9].*STUB)" \
    --include='*.rs' \
    --include='*.ts' \
    --include='*.tsx' \
    --include='*.js' \
    --include='*.jsx' \
    --include='*.mjs' \
    --include='*.py' \
    "$@") || status=$?
  case "$status" in
    0) printf '%s\n' "$out" ;;
    1) ;;
    *) fail "GAP stub scan did not complete (grep exit $status)" ;;
  esac
}

# Check that every expected root exists before scanning, so a missing root is
# reported by name. To drop a root, remove it from gap_stub_scan_roots on
# purpose.
gap_stub_scan_roots=(crates packages web/src)

require_scan_roots() {
  local root
  for root in "$@"; do
    [ -e "$root" ] || fail "expected scan root is missing: $root"
  done
}

grep -F "bash tools/test_gap_stub_ci_guard.sh" "$workflow" >/dev/null \
  || fail "CI must run tools/test_gap_stub_ci_guard.sh"

if grep -F "[^\\n]" "$workflow" >/dev/null; then
  fail "CI GAP stub scan must not use grep ERE [^\\n]; it excludes literal n characters"
fi

tmp_dir="$(mktemp -d)"
trap 'rm -rf "$tmp_dir"' EXIT

mkdir -p "$tmp_dir/crates" "$tmp_dir/packages" "$tmp_dir/web/src"
printf '%s\n' '// STUB pending GAP-001' > "$tmp_dir/web/src/StubFixture.tsx"
printf '%s\n' '// GAP-002 temporary STUB' > "$tmp_dir/crates/lib.rs"
printf '%s\n' '// STUB remediation GAP-003' > "$tmp_dir/packages/index.js"

fixture_matches="$(scan_gap_stubs "$tmp_dir/crates" "$tmp_dir/packages" "$tmp_dir/web/src")"
for expected in "StubFixture.tsx" "lib.rs" "index.js"; do
  if ! grep -F "$expected" <<<"$fixture_matches" >/dev/null; then
    fail "scan did not catch fixture $expected"
  fi
done

if (scan_gap_stubs "$tmp_dir/crates" "$tmp_dir/missing-root.rs") >/dev/null 2>&1; then
  fail "scan did not fail when grep could not read a root"
fi

if root_out=$(require_scan_roots "$tmp_dir/crates" "$tmp_dir/missing-root" 2>&1); then
  fail "scan root check did not reject a missing root"
fi
[[ "$root_out" == *"expected scan root is missing: $tmp_dir/missing-root"* ]] \
  || fail "scan root check did not name the missing root: $root_out"
(require_scan_roots "$tmp_dir/crates" "$tmp_dir/packages" "$tmp_dir/web/src") \
  || fail "scan root check rejected roots that exist"
mkdir "$tmp_dir/clean"
printf '%s\n' '// no gap markers here' > "$tmp_dir/clean/lib.rs"
clean_out=$(scan_gap_stubs "$tmp_dir/clean") || fail "scan failed on a clean root"
[ -z "$clean_out" ] || fail "scan matched a clean root: $clean_out"

# The scan must fail when grep is not installed. Run it with a PATH that holds
# no programs and require exit status 127 in the scan's own message.
mkdir "$tmp_dir/empty-path"
if no_scanner_out=$(PATH="$tmp_dir/empty-path" scan_gap_stubs "$tmp_dir/crates" 2>&1); then
  fail "scan passed with grep missing"
fi
[[ "$no_scanner_out" == *"GAP stub scan did not complete (grep exit 127)"* ]] \
  || fail "scan did not name grep when it was missing: $no_scanner_out"
echo "GAP stub scan cases passed: grep missing, root absent, stub found, clean root accepted"

require_scan_roots "${gap_stub_scan_roots[@]}"
matches="$(scan_gap_stubs "${gap_stub_scan_roots[@]}")"
if [ -n "$matches" ]; then
  echo "::error::GAP stubs remain in code:"
  echo "$matches"
  exit 1
fi

echo "GAP stub CI guard test passed"
