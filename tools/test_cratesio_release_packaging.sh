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

fail() {
  printf 'crates.io release packaging test failed: %s\n' "$1" >&2
  exit 1
}

workflow=".github/workflows/release.yml"
ci_workflow=".github/workflows/ci.yml"

[[ -f "$workflow" ]] || fail "$workflow is missing"
[[ -f "$ci_workflow" ]] || fail "$ci_workflow is missing"
[[ -f tools/check_cratesio_namespace_ownership.mjs ]] \
  || fail "tools/check_cratesio_namespace_ownership.mjs is missing"
[[ -f tools/verify_cratesio_release_packaging.mjs ]] \
  || fail "tools/verify_cratesio_release_packaging.mjs is missing"
[[ -f tools/publish_sealed_crate.py ]] \
  || fail "tools/publish_sealed_crate.py is missing"
[[ -f tools/test_publish_sealed_crate.py ]] \
  || fail "tools/test_publish_sealed_crate.py is missing"
[[ -f tools/test_publish_sealed_crate_cargo_parity.py ]] \
  || fail "tools/test_publish_sealed_crate_cargo_parity.py is missing"
[[ -f tools/test_verify_crate_release_archive.py ]] \
  || fail "tools/test_verify_crate_release_archive.py is missing"

fixture_dir="$(mktemp -d)"
trap 'rm -rf "$fixture_dir"' EXIT
owner_guard_output="$fixture_dir/owner-guard.out"
node_path="$(command -v node)"
[ -x "$node_path" ] || fail "Node.js is unavailable"

expect_owner_guard_failure() {
  local case_name="$1"
  local expected_message="$2"
  shift 2
  if "$@" >"$owner_guard_output" 2>&1; then
    fail "crates.io namespace guard accepted $case_name"
  fi
  grep -F "$expected_message" "$owner_guard_output" >/dev/null \
    || fail "crates.io namespace guard did not explain $case_name"
}

printf '{"users":[{"login":"exochain"}]}\n' > "$fixture_dir/exochain-core.json"
expect_owner_guard_failure \
  "a missing repository owner allowlist" \
  "EXOCHAIN_CRATES_IO_ALLOWED_OWNERS must be explicitly configured" \
  env -u EXOCHAIN_CRATES_IO_ALLOWED_OWNERS \
    EXOCHAIN_CRATES_IO_FIXTURE_DIR="$fixture_dir" \
    node tools/check_cratesio_namespace_ownership.mjs
expect_owner_guard_failure \
  "an empty repository owner allowlist" \
  "EXOCHAIN_CRATES_IO_ALLOWED_OWNERS must be explicitly configured" \
  env EXOCHAIN_CRATES_IO_ALLOWED_OWNERS= \
    EXOCHAIN_CRATES_IO_FIXTURE_DIR="$fixture_dir" \
    node tools/check_cratesio_namespace_ownership.mjs

printf '{"users":[{"login":"unapproved-owner"}]}\n' > "$fixture_dir/exochain-core.json"
expect_owner_guard_failure \
  "a package owned only by an unapproved account" \
  "unapproved crates.io owner" \
  env EXOCHAIN_CRATES_IO_ALLOWED_OWNERS=exochain \
    EXOCHAIN_CRATES_IO_FIXTURE_DIR="$fixture_dir" \
    node tools/check_cratesio_namespace_ownership.mjs

printf '{"users":[{"login":"exochain"},{"login":"attacker"}]}\n' \
  > "$fixture_dir/exochain-core.json"
expect_owner_guard_failure \
  "mixed approved and unapproved owners" \
  "unapproved crates.io owner" \
  env EXOCHAIN_CRATES_IO_ALLOWED_OWNERS=exochain \
    EXOCHAIN_CRATES_IO_FIXTURE_DIR="$fixture_dir" \
    node tools/check_cratesio_namespace_ownership.mjs

printf '{}\n' > "$fixture_dir/exochain-core.json"
expect_owner_guard_failure \
  "an owner response without a users array" \
  "malformed crates.io owner response" \
  env EXOCHAIN_CRATES_IO_ALLOWED_OWNERS=exochain \
    EXOCHAIN_CRATES_IO_FIXTURE_DIR="$fixture_dir" \
    node tools/check_cratesio_namespace_ownership.mjs

printf '{"users":[]}\n' > "$fixture_dir/exochain-core.json"
expect_owner_guard_failure \
  "an empty owner response" \
  "empty crates.io owner response" \
  env EXOCHAIN_CRATES_IO_ALLOWED_OWNERS=exochain \
    EXOCHAIN_CRATES_IO_FIXTURE_DIR="$fixture_dir" \
    node tools/check_cratesio_namespace_ownership.mjs

printf '{"users":[{"login":""}]}\n' > "$fixture_dir/exochain-core.json"
expect_owner_guard_failure \
  "a malformed owner record" \
  "malformed crates.io owner record" \
  env EXOCHAIN_CRATES_IO_ALLOWED_OWNERS=exochain \
    EXOCHAIN_CRATES_IO_FIXTURE_DIR="$fixture_dir" \
    node tools/check_cratesio_namespace_ownership.mjs

printf '{"users":[{"login":"exochain"},{"login":"exochain-foundation"}]}\n' \
  > "$fixture_dir/exochain-core.json"
EXOCHAIN_CRATES_IO_ALLOWED_OWNERS=exochain,exochain-foundation \
  EXOCHAIN_CRATES_IO_FIXTURE_DIR="$fixture_dir" \
  node tools/check_cratesio_namespace_ownership.mjs >/dev/null

printf '{"users":[{"login":"attacker"}],"users":[{"login":"exochain"}]}\n' \
  > "$fixture_dir/exochain-core.json"
expect_owner_guard_failure \
  "duplicate users keys hiding an unapproved owner" \
  "duplicate object key" \
  env EXOCHAIN_CRATES_IO_ALLOWED_OWNERS=exochain \
    EXOCHAIN_CRATES_IO_FIXTURE_DIR="$fixture_dir" \
    EXOCHAIN_CRATES_IO_EXACT_TARGET=exochain-core \
    "$node_path" tools/check_cratesio_namespace_ownership.mjs

printf '{"u\\u0073ers":[{"login":"attacker"}],"users":[{"login":"exochain"}]}\n' \
  > "$fixture_dir/exochain-core.json"
expect_owner_guard_failure \
  "escaped duplicate users keys hiding an unapproved owner" \
  "duplicate object key" \
  env EXOCHAIN_CRATES_IO_ALLOWED_OWNERS=exochain \
    EXOCHAIN_CRATES_IO_FIXTURE_DIR="$fixture_dir" \
    EXOCHAIN_CRATES_IO_EXACT_TARGET=exochain-core \
    "$node_path" tools/check_cratesio_namespace_ownership.mjs

/bin/rm -f "$fixture_dir/exochain-core.json"
/usr/bin/mkfifo "$fixture_dir/exochain-core.json"
expect_owner_guard_failure \
  "a FIFO owner fixture" \
  "must be one regular" \
  env EXOCHAIN_CRATES_IO_ALLOWED_OWNERS=exochain \
    EXOCHAIN_CRATES_IO_FIXTURE_DIR="$fixture_dir" \
    EXOCHAIN_CRATES_IO_EXACT_TARGET=exochain-core \
    "$node_path" tools/check_cratesio_namespace_ownership.mjs
/bin/rm -f "$fixture_dir/exochain-core.json"

printf '{"users":[{"login":"exochain"}]}\n' > "$fixture_dir/owner-target.json"
/bin/ln -s "$fixture_dir/owner-target.json" "$fixture_dir/exochain-core.json"
expect_owner_guard_failure \
  "a symbolic-link owner fixture" \
  "cannot be securely opened" \
  env EXOCHAIN_CRATES_IO_ALLOWED_OWNERS=exochain \
    EXOCHAIN_CRATES_IO_FIXTURE_DIR="$fixture_dir" \
    EXOCHAIN_CRATES_IO_EXACT_TARGET=exochain-core \
    "$node_path" tools/check_cratesio_namespace_ownership.mjs
/bin/rm -f "$fixture_dir/exochain-core.json"

/bin/ln "$fixture_dir/owner-target.json" "$fixture_dir/exochain-core.json"
expect_owner_guard_failure \
  "a hard-linked owner fixture" \
  "non-hardlinked" \
  env EXOCHAIN_CRATES_IO_ALLOWED_OWNERS=exochain \
    EXOCHAIN_CRATES_IO_FIXTURE_DIR="$fixture_dir" \
    EXOCHAIN_CRATES_IO_EXACT_TARGET=exochain-core \
    "$node_path" tools/check_cratesio_namespace_ownership.mjs
/bin/rm -f "$fixture_dir/exochain-core.json" "$fixture_dir/owner-target.json"

/usr/bin/python3 - "$fixture_dir/exochain-core.json" <<'PY'
from pathlib import Path
import sys

Path(sys.argv[1]).write_bytes(b" " * (1024 * 1024 + 1))
PY
expect_owner_guard_failure \
  "an oversized owner fixture" \
  "size is outside the accepted range" \
  env EXOCHAIN_CRATES_IO_ALLOWED_OWNERS=exochain \
    EXOCHAIN_CRATES_IO_FIXTURE_DIR="$fixture_dir" \
    EXOCHAIN_CRATES_IO_EXACT_TARGET=exochain-core \
    "$node_path" tools/check_cratesio_namespace_ownership.mjs

# Exercise the descriptor-level before/after stability check with a valid,
# near-limit JSON document whose trailing whitespace is changed continuously.
active_writer_fixture="$fixture_dir/exochain-core.json"
/usr/bin/python3 - "$active_writer_fixture" <<'PY'
from pathlib import Path
import sys

payload = b'{"users":[{"login":"exochain"}]}\n'
target = 1024 * 1024 - 1
Path(sys.argv[1]).write_bytes(payload + b" " * (target - len(payload)))
PY
writer_ready="$fixture_dir/owner-writer-ready"
writer_stop="$fixture_dir/owner-writer-stop"
/usr/bin/python3 - "$active_writer_fixture" "$writer_ready" "$writer_stop" <<'PY' &
from pathlib import Path
import sys

path, ready, stop = map(Path, sys.argv[1:])
with path.open("r+b", buffering=0) as handle:
    offset = path.stat().st_size - 1
    ready.touch()
    toggle = False
    while not stop.exists():
        handle.seek(offset)
        handle.write(b"\t" if toggle else b" ")
        toggle = not toggle
PY
writer_pid=$!
for _ in 1 2 3 4 5 6 7 8 9 10; do
  [ -e "$writer_ready" ] && break
  /bin/sleep 0.1
done
[ -e "$writer_ready" ] || fail "active owner-fixture writer did not start"
if env EXOCHAIN_CRATES_IO_ALLOWED_OWNERS=exochain \
    EXOCHAIN_CRATES_IO_FIXTURE_DIR="$fixture_dir" \
    EXOCHAIN_CRATES_IO_EXACT_TARGET=exochain-core \
    "$node_path" tools/check_cratesio_namespace_ownership.mjs \
    >"$owner_guard_output" 2>&1; then
  : > "$writer_stop"
  wait "$writer_pid" || true
  fail "crates.io namespace guard accepted an actively modified owner fixture"
fi
: > "$writer_stop"
wait "$writer_pid" || true
grep -F 'changed while it was read' "$owner_guard_output" >/dev/null \
  || fail "active owner-fixture rejection did not come from the stable-read boundary"
/bin/rm -f -- "$writer_ready" "$writer_stop"

printf '{"users":[{"login":"exochain"}]}\n' > "$fixture_dir/exochain-core.json"
EXOCHAIN_CRATES_IO_ALLOWED_OWNERS=exochain \
  EXOCHAIN_CRATES_IO_FIXTURE_DIR="$fixture_dir" \
  EXOCHAIN_CRATES_IO_EXACT_TARGET=exochain-core \
  PATH=/nonexistent \
  "$node_path" tools/check_cratesio_namespace_ownership.mjs >/dev/null \
  || fail "exact-target owner validation unexpectedly invoked Cargo"
expect_owner_guard_failure \
  "a target outside the exact release inventory" \
  "not one of the exact 33 release crates" \
  env EXOCHAIN_CRATES_IO_ALLOWED_OWNERS=exochain \
    EXOCHAIN_CRATES_IO_FIXTURE_DIR="$fixture_dir" \
    EXOCHAIN_CRATES_IO_EXACT_TARGET=attacker-crate \
    "$node_path" tools/check_cratesio_namespace_ownership.mjs

/bin/rm -f "$fixture_dir/exochain-core.json"
EXOCHAIN_CRATES_IO_ALLOWED_OWNERS=exochain \
  EXOCHAIN_CRATES_IO_FIXTURE_DIR="$fixture_dir" \
  EXOCHAIN_CRATES_IO_EXACT_TARGET=exochain-core \
  "$node_path" tools/check_cratesio_namespace_ownership.mjs >/dev/null \
  || fail "pre-publication ownership validation must permit an unclaimed namespace"
expect_owner_guard_failure \
  "an unclaimed namespace after an exact checksum observation" \
  "must already be claimed by an approved crates.io owner" \
  env EXOCHAIN_CRATES_IO_ALLOWED_OWNERS=exochain \
    EXOCHAIN_CRATES_IO_FIXTURE_DIR="$fixture_dir" \
    EXOCHAIN_CRATES_IO_EXACT_TARGET=exochain-core \
    EXOCHAIN_CRATES_IO_REQUIRE_CLAIMED=true \
    "$node_path" tools/check_cratesio_namespace_ownership.mjs
expect_owner_guard_failure \
  "a malformed require-claimed mode" \
  "must be exactly true when set" \
  env EXOCHAIN_CRATES_IO_ALLOWED_OWNERS=exochain \
    EXOCHAIN_CRATES_IO_FIXTURE_DIR="$fixture_dir" \
    EXOCHAIN_CRATES_IO_EXACT_TARGET=exochain-core \
    EXOCHAIN_CRATES_IO_REQUIRE_CLAIMED=false \
    "$node_path" tools/check_cratesio_namespace_ownership.mjs

grep -F 'redirect: "error"' tools/check_cratesio_namespace_ownership.mjs >/dev/null \
  && grep -F 'AbortSignal.timeout(FETCH_TIMEOUT_MS)' tools/check_cratesio_namespace_ownership.mjs >/dev/null \
  && grep -F 'total > MAX_RESPONSE_BYTES' tools/check_cratesio_namespace_ownership.mjs >/dev/null \
  || fail "live crates.io owner requests must reject redirects, time out, and cap streamed bytes"

node tools/verify_cratesio_release_packaging.mjs

grep -F '${GITHUB_SHA}:tools/check_cratesio_namespace_ownership.mjs' "$workflow" >/dev/null \
  || fail "release workflow must load the crates.io namespace ownership guard from the immutable commit"
grep -F '/owners' tools/check_cratesio_namespace_ownership.mjs >/dev/null \
  || fail "crates.io namespace guard must inspect crates.io owner records, not only crate metadata"
grep -F 'EXOCHAIN_CRATES_IO_ALLOWED_OWNERS: ${{ vars.EXOCHAIN_CRATES_IO_ALLOWED_OWNERS }}' "$workflow" >/dev/null \
  || fail "release workflow must bind the crates.io owner allowlist to an explicit repository variable"
grep -F 'release_cargo package' tools/preflight_release_crates.sh >/dev/null \
  && grep -F -- '--workspace' tools/preflight_release_crates.sh >/dev/null \
  && grep -F -- '--no-verify' tools/preflight_release_crates.sh >/dev/null \
  && grep -F -- '--locked' tools/preflight_release_crates.sh >/dev/null \
  || fail "token-free preflight must package the exact locked workspace without running build scripts"
grep -F 'release_sealed_crate_publish "$crate" "$expected_checksum"' \
    tools/publish_release_crates.sh >/dev/null \
  && grep -F 'RELEASE_CRATE_ARCHIVE_DIR' tools/publish_release_crates.sh >/dev/null \
  && grep -F 'sealed_crate_publisher_program' tools/publish_release_crates.sh >/dev/null \
  || fail "live publisher must upload only the independently reproduced sealed archives"
if grep -F '"$trusted_cargo" publish' tools/publish_release_crates.sh >/dev/null; then
  fail "live publisher must not repackage mutable workspace source with Cargo"
fi
if grep -F -- '--allow-dirty' "$workflow" tools/preflight_release_crates.sh tools/publish_release_crates.sh >/dev/null; then
  fail "release workflow must not bypass Cargo's dirty-source rejection"
fi
grep -F 'bash tools/test_cratesio_release_packaging.sh' "$ci_workflow" >/dev/null \
  || fail "CI repo hygiene must run the crates.io release packaging guard"
grep -F 'python3 tools/test_publish_sealed_crate.py' "$ci_workflow" >/dev/null \
  || fail "CI repo hygiene must run the sealed crate uploader regression tests"
grep -F 'tools/test_publish_sealed_crate_cargo_parity.py' "$ci_workflow" >/dev/null \
  && grep -F 'tools/test_verify_crate_release_archive.py' "$ci_workflow" >/dev/null \
  && grep -F 'toolchain: 1.97.1' "$ci_workflow" >/dev/null \
  || fail "exact Cargo parity and archive snapshot regressions must run under pinned CI"
[ "$(grep -cF 'package/*.crate' "$workflow" || true)" -eq 2 ] \
  && [ "$(grep -cF 'compression-level: 0' "$workflow" || true)" -ge 2 ] \
  || fail "both token-free crate reproductions must transport exact uncompressed archives"
grep -F 'capture_release_helper tools/publish_sealed_crate.py sealed_crate_publisher_program' \
    "$workflow" >/dev/null \
  && grep -F 'RELEASE_CRATE_ARCHIVE_DIR="$RELEASE_CRATE_ARCHIVE_DIR"' \
    "$workflow" >/dev/null \
  && grep -F 'RELEASE_SEALED_CRATE_PUBLISHER_PROGRAM="$sealed_crate_publisher_program"' \
    "$workflow" >/dev/null \
  || fail "credentialed crate publication must consume the captured sealed uploader and archive set"

if grep -E '^[[:space:]]+exo-(core|node|identity|consent|authority|dag|proofs|gatekeeper|governance|escalation|legal|tenant|api|gateway)[[:space:]]*$' "$workflow" >/dev/null; then
  fail "release publish loop must use final exochain-* package names, not legacy exo-* names"
fi

# These two scans used `if rg ...; then fail`. That passes whenever ripgrep does
# not complete: exit 2 when a path cannot be read, and exit 127 when ripgrep is
# not installed, which is the case on the CI runner. Use git grep, which ships
# with git and reads tracked files only, so untracked or ignored files cannot
# change the result. Check that every expected root exists, and treat any exit
# status other than 0 (match) or 1 (no match) as a failure. To drop a root,
# remove it from selector_scan_roots on purpose.
#
# The scans read the tree of the commit the checkout resolved to, not the files
# on disk, so a file that cannot be read, or a working-tree edit, cannot change
# what is scanned. The roots are checked against that same tree. Anything the
# scanner prints on stderr fails the scan by name, whatever its exit status.
selector_scan_roots=(.github tools crates Dockerfile deploy)

# selector_scan_commit: the commit HEAD resolves to. Call it once for each
# repository and pass the result to the root check and to every scan, so they
# all read the same tree.
selector_scan_commit() {
  local status=0
  git rev-parse --verify --quiet 'HEAD^{commit}' || status=$?
  ((status == 0)) \
    || fail "selector scan cannot resolve the checked-out commit (git exit $status)"
}

# require_selector_roots <commit> <root...>: git ls-tree exits 0 and prints nothing
# for a root that is not in the commit, so any other exit status means git could
# not do the check and says nothing about the root.
require_selector_roots() {
  local commit="$1" root found status
  shift
  for root in "$@"; do
    status=0
    found=$(git ls-tree --full-tree --name-only "$commit" -- "$root") || status=$?
    ((status == 0)) \
      || fail "cannot verify scan root in commit $commit: $root (git exit $status)"
    [[ -n "$found" ]] || fail "expected scan root is missing from commit $commit: $root"
  done
}

# selector_matches <scan name> <pattern> <commit> <pathspec args...>: prints matching
# lines from the committed tree.
selector_matches() {
  local name="$1" pattern="$2" commit="$3" out diagnostics status=0
  shift 3
  diagnostics=$(mktemp) || fail "$name: cannot create scanner diagnostics"
  # The redirection is on the group, so a capture that cannot be opened fails
  # here and is never read as the scanner's own exit status.
  {
    out=$(git grep -nIE -e "$pattern" "$commit" "$@") || status=$?
  } 2>"$diagnostics" || {
    rm -f "$diagnostics"
    fail "$name: cannot set up capture"
  }
  if [ -s "$diagnostics" ]; then
    cat "$diagnostics" >&2
    rm -f "$diagnostics"
    fail "$name: scan did not complete: scanner printed a diagnostic (git grep exit $status)"
  fi
  rm -f "$diagnostics"
  case "$status" in
    0) printf '%s\n' "$out" ;;
    1) ;;
    *) fail "$name: scan did not complete (git grep exit $status)" ;;
  esac
}

# reject_selector_matches <scan name and failure message> <pattern> <commit> <pathspec args...>
reject_selector_matches() {
  local message="$1" pattern="$2" out
  shift 2
  out=$(selector_matches "$message" "$pattern" "$@") || exit 1
  if [ -n "$out" ]; then
    printf '%s\n' "$out" >&2
    fail "$message"
  fi
}

stale_package_selector_pattern='cargo .*(^|[[:space:]])(-p|--packages)[[:space:]]+(exo-[A-Za-z0-9_-]+|decision-forum)([[:space:]]|$)'
stale_feature_selector_pattern='--features[[:space:]]+exo-[A-Za-z0-9_-]+/'

# The scan must be able to fail: write one stale selector of each kind and the
# matching current exochain-* selectors; the committed-fixture checks below
# scan them with the same rejection function the real scan uses. The legacy
# prefix is kept in a variable so these lines do not match the scan of tools/
# themselves.
legacy_prefix="exo"
selector_fixture_root="$fixture_dir/selector-scan-fixture"
mkdir -p "$selector_fixture_root/stale" "$selector_fixture_root/current"
printf '%s\n' "cargo test -p ${legacy_prefix}-core" >"$selector_fixture_root/stale/package.sh"
printf '%s\n' "cargo build --features ${legacy_prefix}-node/demo" >"$selector_fixture_root/stale/feature.sh"
printf '%s\n' "cargo test -p ${legacy_prefix}chain-core" >"$selector_fixture_root/current/package.sh"
printf '%s\n' "cargo build --features ${legacy_prefix}chain-node/demo" >"$selector_fixture_root/current/feature.sh"

# The scan must cover what was committed, not what the working tree holds, and
# a scanner diagnostic must never pass as a clean no-match. Commit the same
# fixtures to a throwaway repository and run the production functions there:
# a known match must be reported even when the file cannot be read from disk, a
# tree with no stale selectors must pass, a scanner that prints a diagnostic
# must fail the scan by name, and a root that exists only in the working tree
# must be rejected. commit_fixture_repo uses plumbing, so no hooks run.
commit_fixture_repo() {
  local repo="$1" tree commit
  git -C "$repo" init -q
  git -C "$repo" add -A
  tree=$(git -C "$repo" write-tree)
  commit=$(GIT_AUTHOR_NAME=fixture GIT_AUTHOR_EMAIL=fixture@example.invalid \
    GIT_COMMITTER_NAME=fixture GIT_COMMITTER_EMAIL=fixture@example.invalid \
    git -C "$repo" commit-tree "$tree" -m fixture)
  git -C "$repo" update-ref HEAD "$commit"
}

selector_repo="$fixture_dir/selector-repo"
mkdir -p "$selector_repo/stale" "$selector_repo/current"
cp "$selector_fixture_root/stale/package.sh" "$selector_fixture_root/stale/feature.sh" "$selector_repo/stale/"
cp "$selector_fixture_root/current/package.sh" "$selector_fixture_root/current/feature.sh" "$selector_repo/current/"
commit_fixture_repo "$selector_repo"
selector_repo_commit=$(cd "$selector_repo" && selector_scan_commit)
mkdir -p "$selector_repo/untracked"
printf '%s\n' "cargo test -p ${legacy_prefix}chain-core" >"$selector_repo/untracked/package.sh"
chmod 000 "$selector_repo/stale/package.sh" "$selector_repo/stale/feature.sh"

scanner_shim_dir="$fixture_dir/scanner-shim"
mkdir -p "$scanner_shim_dir"
real_git="$(command -v git)"
cat >"$scanner_shim_dir/git" <<SHIM
#!/usr/bin/env bash
if [ "\$1" = grep ]; then
  echo "fatal: synthetic scanner diagnostic" >&2
  exit 1
fi
exec "$real_git" "\$@"
SHIM
chmod +x "$scanner_shim_dir/git"

for selector_pattern in "$stale_package_selector_pattern" "$stale_feature_selector_pattern"; do
  selector_out=""
  if selector_out=$(cd "$selector_repo" \
    && reject_selector_matches "fixture selector scan" "$selector_pattern" "$selector_repo_commit" -- stale 2>&1); then
    fail "selector scan missed a committed stale selector whose file is unreadable: $selector_pattern"
  fi
  [[ "$selector_out" == *stale/* ]] \
    || fail "selector scan did not report the committed stale selector file: $selector_pattern"
  (cd "$selector_repo" \
    && reject_selector_matches "fixture selector scan" "$selector_pattern" "$selector_repo_commit" -- current) \
    || fail "selector scan rejected a committed tree with no stale selectors: $selector_pattern"
  if selector_out=$(cd "$selector_repo" && PATH="$scanner_shim_dir:$PATH" \
    reject_selector_matches "fixture selector scan" "$selector_pattern" "$selector_repo_commit" -- current 2>&1); then
    fail "selector scan accepted a scanner diagnostic as no match: $selector_pattern"
  fi
  [[ "$selector_out" == *"fixture selector scan"* ]] \
    || fail "selector scan diagnostic failure did not name the scan: $selector_pattern"
done
# The scan captures what the scanner prints on stderr. When that capture cannot
# be set up, the shell returns 1 without starting the scanner, and 1 reads as
# no match. Replace mktemp with one that fails, then with one that names a file
# that cannot be opened, and require a failure that names the broken step. The
# loop above passed each pattern on this same clean tree, so each selector is
# broken here on its own. List every gap before failing.
mkdir "$fixture_dir/mktemp-fails" "$fixture_dir/mktemp-unopenable"
printf '#!/usr/bin/env bash\nexit 1\n' >"$fixture_dir/mktemp-fails/mktemp"
printf '#!/usr/bin/env bash\nprintf "%%s\\n" "%s"\n' "$fixture_dir/no-such-directory/diagnostics" \
  >"$fixture_dir/mktemp-unopenable/mktemp"
chmod +x "$fixture_dir/mktemp-fails/mktemp" "$fixture_dir/mktemp-unopenable/mktemp"
capture_gaps=()
for selector_pattern in "$stale_package_selector_pattern" "$stale_feature_selector_pattern"; do
  for capture_case in \
    "mktemp-fails|fixture selector scan: cannot create scanner diagnostics" \
    "mktemp-unopenable|fixture selector scan: cannot set up capture"; do
    if selector_out=$(cd "$selector_repo" && PATH="$fixture_dir/${capture_case%%|*}:$PATH" \
      reject_selector_matches "fixture selector scan" "$selector_pattern" "$selector_repo_commit" -- current 2>&1); then
      capture_gaps+=("passed without scanning (${capture_case%%|*}): $selector_pattern")
    elif [[ "$selector_out" != *"${capture_case#*|}"* ]]; then
      capture_gaps+=("did not name the broken step (${capture_case%%|*}): $selector_pattern: $selector_out")
    fi
  done
done
if ((${#capture_gaps[@]} > 0)); then
  printf 'selector scan %s\n' "${capture_gaps[@]}" >&2
  fail "selector scan accepted a capture that could not be set up"
fi

(cd "$selector_repo" && require_selector_roots "$selector_repo_commit" stale current) \
  || fail "selector scan root check rejected committed roots"
if selector_out=$(cd "$selector_repo" \
  && require_selector_roots "$selector_repo_commit" stale untracked 2>&1); then
  fail "selector scan root check accepted a root that is not in the committed tree"
fi
[[ "$selector_out" == *"expected scan root is missing from commit $selector_repo_commit: untracked"* ]] \
  || fail "selector scan root check did not name the root that is not in the committed tree: $selector_out"
if selector_out=$(cd "$selector_repo" \
  && require_selector_roots "$selector_repo_commit" stale missing-root 2>&1); then
  fail "selector scan root check did not reject a missing root"
fi
[[ "$selector_out" == *"expected scan root is missing from commit $selector_repo_commit: missing-root"* ]] \
  || fail "selector scan root check did not name the missing root: $selector_out"

# Resolving the commit, the root check and both scans must fail when git is not
# installed. Run each with a PATH that holds only the other programs the scan
# needs, so the scan reaches git, and require git by name, exit status 127 and
# that the check could not be done in the check's own message. The root used here
# is present, so reporting it as missing would send the reader after the wrong
# problem. List every gap before failing.
no_git_path="$fixture_dir/no-git-path"
mkdir "$no_git_path"
for tool in mktemp cat rm; do
  printf '#!%s\nexec "%s" "$@"\n' "$BASH" "$(command -v "$tool")" >"$no_git_path/$tool"
  chmod +x "$no_git_path/$tool"
done
no_git_gaps=()
# expect_no_git <case> <expected message> <function> <args...>
expect_no_git() {
  local name="$1" message="$2" out
  shift 2
  if out=$(cd "$selector_repo" && PATH="$no_git_path" "$@" 2>&1); then
    no_git_gaps+=("passed with git missing ($name)")
  elif [[ "$out" != *"$message"* ]]; then
    no_git_gaps+=("did not name git when it was missing ($name): $out")
  elif [[ "$out" == *"scan root is missing"* ]]; then
    no_git_gaps+=("reported a present root as missing ($name): $out")
  fi
}
expect_no_git "commit" "selector scan cannot resolve the checked-out commit (git exit 127)" \
  selector_scan_commit
expect_no_git "root check" "cannot verify scan root in commit $selector_repo_commit: current (git exit 127)" \
  require_selector_roots "$selector_repo_commit" current
for selector_pattern in "$stale_package_selector_pattern" "$stale_feature_selector_pattern"; do
  expect_no_git "scan: $selector_pattern" "fixture selector scan: scan did not complete: scanner printed a diagnostic (git grep exit 127)" \
    reject_selector_matches "fixture selector scan" "$selector_pattern" "$selector_repo_commit" -- current
done
# Git can also be installed and still fail, here on a commit that does not exist.
# That is not evidence that the root is absent either.
no_such_commit=0000000000000000000000000000000000000000
if selector_out=$(cd "$selector_repo" && require_selector_roots "$no_such_commit" current 2>&1); then
  no_git_gaps+=("passed when git could not read the commit (root check)")
elif [[ "$selector_out" != *"cannot verify scan root in commit $no_such_commit: current (git exit "* ]]; then
  no_git_gaps+=("did not report that git could not read the commit (root check): $selector_out")
fi
if ((${#no_git_gaps[@]} > 0)); then
  printf 'selector scan %s\n' "${no_git_gaps[@]}" >&2
  fail "selector scan did not report a missing git"
fi
printf '%s\n' "selector scan cases passed: git missing, commit unreadable, root absent, scanner diagnostic, capture failure, stale selector found, clean root accepted"

selector_commit=$(selector_scan_commit)
require_selector_roots "$selector_commit" "${selector_scan_roots[@]}"

reject_selector_matches \
  "Cargo package selectors in CI/tools must use final exochain-* package names" \
  "$stale_package_selector_pattern" "$selector_commit" -- "${selector_scan_roots[@]}"

reject_selector_matches \
  "Cargo feature selectors in CI/tools must use final exochain-* package names" \
  "$stale_feature_selector_pattern" "$selector_commit" -- "${selector_scan_roots[@]}"

printf 'crates.io release packaging test passed\n'
