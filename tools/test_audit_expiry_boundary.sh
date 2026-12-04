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
# Hosted-CI boundary check for the RUSTSEC-2026-0620 exception expiry.
# Runs the real enforcement path for one gate with the policy clock set to the
# last allowed day (must pass) and the day after (must refuse, naming 0620):
#   audit: tools/test_audit_ignore_policy.sh --expiry-only         (Gate 6 path)
#   deny:  tools/test_security_critical_dependencies_pinned.sh     (Gate 7 path)
# The dates come from .cargo/audit-expiry.toml, so a reviewed renewal moves the
# boundary with it. Without the 0620 rule there is nothing to check, unless an
# ignore for 0620 remains, which fails. Each run executes the whole policy path,
# so any other expired exception (for example RUSTSEC-2026-0534 after
# 2027-01-31) or a failed assumptions guard also fails this step; its output is
# printed.
set -euo pipefail
cd "$(dirname "$0")/.."
path="${1:-}"
case "$path" in
  audit) gate_cmd=(bash tools/test_audit_ignore_policy.sh --expiry-only) ;;
  deny) gate_cmd=(bash tools/test_security_critical_dependencies_pinned.sh) ;;
  *)
    echo "usage: $0 audit|deny" >&2
    exit 2
    ;;
esac
dates=$(python3 - <<'PY'
import datetime
import tomllib
with open(".cargo/audit-expiry.toml", "rb") as expiry_file:
    rule = tomllib.load(expiry_file).get("exceptions", {}).get("RUSTSEC-2026-0620")
if rule is None:
    print("none")
else:
    last = datetime.date.fromisoformat(rule["expires"])
    print(last.isoformat(), (last + datetime.timedelta(days=1)).isoformat())
PY
)
if [ "$dates" = "none" ]; then
  python3 - <<'INNER'
import sys
import tomllib
with open(".cargo/audit.toml", "rb") as handle:
    ids = set(tomllib.load(handle).get("advisories", {}).get("ignore", []))
with open("deny.toml", "rb") as handle:
    for entry in tomllib.load(handle).get("advisories", {}).get("ignore", []):
        ids.add(entry["id"] if isinstance(entry, dict) else entry)
if "RUSTSEC-2026-0620" in ids:
    print("boundary check failed: RUSTSEC-2026-0620 is ignored but has no expiry rule", file=sys.stderr)
    sys.exit(1)
INNER
  echo "RUSTSEC-2026-0620 not ignored and no exception rule; boundary check not applicable"
  exit 0
fi
last_day="${dates% *}"
next_day="${dates#* }"
echo "[$path] last allowed day $last_day: expecting pass"
EXOCHAIN_AUDIT_POLICY_TODAY="$last_day" "${gate_cmd[@]}" || {
  echo "boundary check failed: $path path refused on the last allowed day $last_day (see output above)" >&2
  exit 1
}
echo "[$path] day after expiry $next_day: expecting refusal"
refusal_log=$(mktemp)
trap 'rm -f "$refusal_log"' EXIT
if EXOCHAIN_AUDIT_POLICY_TODAY="$next_day" "${gate_cmd[@]}" >"$refusal_log" 2>&1; then
  cat "$refusal_log"
  echo "boundary check failed: $path path passed on $next_day, after expiry" >&2
  exit 1
fi
cat "$refusal_log"
grep -q "advisory exception RUSTSEC-2026-0620 expired on $last_day" "$refusal_log" || {
  echo "boundary check failed: $path path refused on $next_day for a reason other than the 0620 expiry" >&2
  exit 1
}
echo "[$path] refused on $next_day as required (expiry enforced); boundary check passed"
