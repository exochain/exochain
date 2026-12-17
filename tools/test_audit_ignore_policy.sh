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

cd "$(dirname "$0")/.."

expiry_only=0
if [ "${1:-}" = "--expiry-only" ]; then
  expiry_only=1
elif [ "$#" -gt 0 ]; then
  echo "usage: $0 [--expiry-only]" >&2
  exit 2
fi

bash tools/test_rustsec_0620_assumptions.sh
audit_json=""
tmp_dir=""
if [ "$expiry_only" -eq 0 ]; then
  command -v cargo-audit >/dev/null 2>&1 || {
    echo "cargo-audit is required for audit ignore policy validation" >&2
    exit 1
  }

  tmp_dir=$(mktemp -d)
  trap 'rm -rf "$tmp_dir"' EXIT

  audit_json="$tmp_dir/audit-without-local-config.json"

  (
    cd "$tmp_dir"
    cargo audit \
      --file "$OLDPWD/Cargo.lock" \
      --no-fetch \
      --deny unsound \
      --deny unmaintained \
      --format json >"$audit_json" || true
  )
fi

python3 - "$audit_json" "$expiry_only" <<'PY'
import datetime
import json
import os
import re
import sys
import tomllib

audit_path = sys.argv[1]
expiry_only = sys.argv[2] == "1"

import urllib.parse

EXPIRY_MARKER_RE = re.compile(
    r"(?:"
    r"\bexpir(?:e|es|ed|ing|y|ation)?\b"
    r"|\bapproved\s+until\b"
    r"|\btime[\s-]+limited\b"
    r"|\bvalid\s+(?:until|through|thru)\b"
    r"|\btemporary\s+(?:exception|ignore|waiver)\b"
    r"|\buntil\s+(?:\d{4}-\d{2}-\d{2}|[A-Za-z]+\s+\d{4})\b"
    r")",
    re.IGNORECASE,
)
HOST_LABEL_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")
TLD_LABEL_RE = re.compile(r"^(?:[A-Za-z]{2,63}|xn--[A-Za-z0-9-]+)$")
ADVISORY_ID_RE = re.compile(r'["\x27](RUSTSEC-\d{4}-\d{4}|GHSA-[A-Za-z0-9-]+)["\x27]')


# Exceptions that must carry their written disposition record. Older exceptions
# predate the field and keep it optional.
REQUIRED_DISPOSITIONS = {
    "RUSTSEC-2026-0620": "docs/audit/RUSTSEC-2026-0620-DISPOSITION-2026-12-04.md",
}
def is_valid_tracking_url(url: object) -> bool:
    if not isinstance(url, str) or not url or any(ch.isspace() for ch in url):
        return False
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme != "https" or parsed.username or parsed.password:
        return False
    host = parsed.hostname
    if not host or "." not in host:
        return False
    labels = host.split(".")
    if any(not label or not HOST_LABEL_RE.fullmatch(label) for label in labels):
        return False
    if not TLD_LABEL_RE.fullmatch(labels[-1]):
        return False
    return bool(parsed.path.strip("/"))


def collect_comment_declared_expiries(toml_text: str) -> dict[str, list[str]]:
    '''Scan leading and inline # comments attached to ignore advisory entries.'''
    found: dict[str, list[str]] = {}
    block_comments: list[str] = []
    in_ignore = False
    for raw_line in toml_text.splitlines():
        stripped = raw_line.strip()
        if not in_ignore:
            if stripped.startswith("ignore") and "[" in stripped:
                in_ignore = True
                block_comments = []
            continue
        if stripped == "]":
            break
        if not stripped:
            continue
        if stripped.startswith("#"):
            block_comments.append(stripped)
            continue
        match = ADVISORY_ID_RE.search(stripped)
        if match:
            adv_id = match.group(1)
            inline_comment = ""
            quote_char = None
            escaped = False
            for idx, ch in enumerate(stripped):
                if escaped:
                    escaped = False
                elif quote_char is not None:
                    if ch == "\\" and quote_char == '"':
                        escaped = True
                    elif ch == quote_char:
                        quote_char = None
                elif ch in ('"', "'"):
                    quote_char = ch
                elif ch == "#":
                    inline_comment = stripped[idx:]
                    break
            combined = "\n".join([*block_comments, *([inline_comment] if inline_comment else [])])
            if EXPIRY_MARKER_RE.search(combined):
                found.setdefault(adv_id, []).append(combined)
            block_comments = []
        else:
            block_comments = []
    return found


def validate_expiry_policies(
    audit_ids: set[str],
    deny_ids: set[str],
    deny_entries: list,
    audit_text: str,
    deny_text: str,
    exceptions: dict[str, dict[str, str]],
    today: datetime.date,
) -> list[str]:
    errors: list[str] = []

    for adv_id in sorted(REQUIRED_DISPOSITIONS):
        if (adv_id in audit_ids or adv_id in deny_ids) and adv_id not in exceptions:
            errors.append(
                f"{adv_id} is ignored but has no rule in .cargo/audit-expiry.toml; "
                "its exception must carry an expiry and a disposition record"
            )
    for adv_id in sorted(collect_comment_declared_expiries(audit_text)):
        if adv_id not in exceptions:
            errors.append(
                f".cargo/audit.toml ignore {adv_id} declares a time-limited/expiry comment "
                "without a matching rule in .cargo/audit-expiry.toml"
            )

    for adv_id in sorted(collect_comment_declared_expiries(deny_text)):
        if adv_id not in exceptions:
            errors.append(
                f"deny.toml ignore {adv_id} declares a time-limited/expiry comment "
                "without a matching rule in .cargo/audit-expiry.toml"
            )

    for entry in deny_entries:
        if isinstance(entry, dict):
            reason = entry.get("reason", "")
            if EXPIRY_MARKER_RE.search(reason) and entry.get("id") not in exceptions:
                errors.append(
                    f"deny.toml ignore {entry.get('id')} declares expiry/time-limit in reason text "
                    "without a matching rule in .cargo/audit-expiry.toml"
                )

    for advisory_id, meta in sorted(exceptions.items()):
        if not isinstance(meta, dict):
            errors.append(f"exception {advisory_id} must be a table")
            continue

        tracking = meta.get("tracking_issue")
        if not is_valid_tracking_url(tracking):
            errors.append(
                f"exception {advisory_id} must define a valid https:// tracking_issue URL, got {tracking!r}"
            )

        disposition = meta.get("disposition")
        required_disposition = REQUIRED_DISPOSITIONS.get(advisory_id)
        if required_disposition is not None and disposition != required_disposition:
            errors.append(
                f"exception {advisory_id} must set disposition = {required_disposition!r}, "
                f"got {disposition!r}"
            )
        if disposition is not None:
            disposition_ok = (
                isinstance(disposition, str)
                and bool(disposition)
                and not os.path.isabs(disposition)
                and ".." not in disposition.split("/")
                and os.path.isfile(disposition)
                and os.path.getsize(disposition) > 0
            )
            if not disposition_ok:
                errors.append(
                    f"exception {advisory_id} disposition must name an existing non-empty "
                    f"repository file, got {disposition!r}"
                )
        raw_expires = meta.get("expires")
        if not isinstance(raw_expires, str) or not re.fullmatch(r"\d{4}-\d{2}-\d{2}", raw_expires):
            errors.append(f"exception {advisory_id} has invalid expires format: {raw_expires!r}")
            continue
        try:
            expires_date = datetime.date.fromisoformat(raw_expires)
        except ValueError as exc:
            errors.append(f"exception {advisory_id} has invalid calendar date {raw_expires!r}: {exc}")
            continue

        if advisory_id not in audit_ids or advisory_id not in deny_ids:
            errors.append(
                f"stale expiry policy entry {advisory_id}: must exist in both .cargo/audit.toml and deny.toml"
            )

        if today > expires_date:
            errors.append(
                f"advisory exception {advisory_id} expired on {expires_date.isoformat()} "
                f"(today {today.isoformat()}, tracking: {tracking})"
            )
    return errors


# Deterministic boundary and bypass self-tests.
sample_exceptions = {
    "RUSTSEC-2026-0534": {
        "expires": "2027-01-31",
        "tracking_issue": "https://github.com/exochain/exochain/issues/922",
    }
}
sample_audit = '[advisories]\nignore = [\n  # expires 2027-01-31\n  "RUSTSEC-2026-0534",\n]\n'
sample_deny = (
    '[advisories]\nignore = [\n'
    '  # EXPIRES 2027-01-31\n'
    '  { id = "RUSTSEC-2026-0534", reason = "approved until 2027-01-31" },\n'
    ']\n'
)
sample_deny_entries = [{"id": "RUSTSEC-2026-0534", "reason": "approved until 2027-01-31"}]

assert not validate_expiry_policies(
    {"RUSTSEC-2026-0534"},
    {"RUSTSEC-2026-0534"},
    sample_deny_entries,
    sample_audit,
    sample_deny,
    sample_exceptions,
    datetime.date(2027, 1, 31),
), "boundary self-test failed: 2027-01-31 should be allowed"

expired_errs = validate_expiry_policies(
    {"RUSTSEC-2026-0534"},
    {"RUSTSEC-2026-0534"},
    sample_deny_entries,
    sample_audit,
    sample_deny,
    sample_exceptions,
    datetime.date(2027, 2, 1),
)
assert len(expired_errs) == 1 and "expired on 2027-01-31" in expired_errs[0], (
    f"boundary self-test failed: 2027-02-01 should fail, got {expired_errs!r}"
)

missing_tracking_errs = validate_expiry_policies(
    {"RUSTSEC-2026-0534"},
    {"RUSTSEC-2026-0534"},
    sample_deny_entries,
    sample_audit,
    sample_deny,
    {"RUSTSEC-2026-0534": {"expires": "2027-01-31"}},
    datetime.date(2026, 11, 24),
)
assert any("tracking_issue" in err for err in missing_tracking_errs), (
    f"self-test failed: missing tracking_issue must fail, got {missing_tracking_errs!r}"
)

missing_disposition_errs = validate_expiry_policies(
    {"RUSTSEC-2026-0534"},
    {"RUSTSEC-2026-0534"},
    sample_deny_entries,
    sample_audit,
    sample_deny,
    {
        "RUSTSEC-2026-0534": {
            "expires": "2027-01-31",
            "tracking_issue": "https://github.com/exochain/exochain/issues/922",
            "disposition": "docs/audit/does-not-exist.md",
        }
    },
    datetime.date(2026, 11, 24),
)
assert any("disposition" in err for err in missing_disposition_errs), (
    f"self-test failed: missing disposition file must fail, got {missing_disposition_errs!r}"
)
absent_disposition_errs = validate_expiry_policies(
    {"RUSTSEC-2026-0620"},
    {"RUSTSEC-2026-0620"},
    [{"id": "RUSTSEC-2026-0620", "reason": "time-limited until 2027-01-04"}],
    '[advisories]\nignore = [\n  # expires 2027-01-04\n  "RUSTSEC-2026-0620",\n]\n',
    '[advisories]\nignore = [\n  # expires 2027-01-04\n  { id = "RUSTSEC-2026-0620", reason = "time-limited until 2027-01-04" },\n]\n',
    {
        "RUSTSEC-2026-0620": {
            "expires": "2027-01-04",
            "tracking_issue": "https://github.com/exochain/exochain/issues/928",
        }
    },
    datetime.date(2026, 12, 4),
)
assert any("must set disposition" in err for err in absent_disposition_errs), (
    f"self-test failed: 0620 without disposition must fail, got {absent_disposition_errs!r}"
)
present_disposition_errs = validate_expiry_policies(
    {"RUSTSEC-2026-0534"},
    {"RUSTSEC-2026-0534"},
    sample_deny_entries,
    sample_audit,
    sample_deny,
    {
        "RUSTSEC-2026-0534": {
            "expires": "2027-01-31",
            "tracking_issue": "https://github.com/exochain/exochain/issues/922",
            "disposition": "tools/test_audit_ignore_policy.sh",
        }
    },
    datetime.date(2026, 11, 24),
)
assert not present_disposition_errs, (
    f"self-test failed: an existing non-empty disposition file must pass, got {present_disposition_errs!r}"
)
unruled_errs = validate_expiry_policies(
    {"RUSTSEC-2026-0620"},
    {"RUSTSEC-2026-0620"},
    [{"id": "RUSTSEC-2026-0620", "reason": "accepted"}],
    '[advisories]\nignore = [\n  "RUSTSEC-2026-0620",\n]\n',
    '[advisories]\nignore = [\n  { id = "RUSTSEC-2026-0620", reason = "accepted" },\n]\n',
    {},
    datetime.date(2026, 12, 4),
)
assert any("ignored but has no rule" in err for err in unruled_errs), (
    f"self-test failed: an ignored 0620 without a rule must fail, got {unruled_errs!r}"
)
bad_tracking_errs = validate_expiry_policies(
    {"RUSTSEC-2026-0534"},
    {"RUSTSEC-2026-0534"},
    sample_deny_entries,
    sample_audit,
    sample_deny,
    {"RUSTSEC-2026-0534": {"expires": "2027-01-31", "tracking_issue": "not-a-url"}},
    datetime.date(2026, 11, 24),
)
assert any("tracking_issue" in err for err in bad_tracking_errs), (
    f"self-test failed: malformed tracking_issue must fail, got {bad_tracking_errs!r}"
)

for bad_url in (
    "https://../not-an-issue",
    "https://github.com/",
    "http://github.com/exochain/exochain/issues/922",
    "https://github..com/exochain/exochain/issues/922",
):
    bad_https_errs = validate_expiry_policies(
        {"RUSTSEC-2026-0534"},
        {"RUSTSEC-2026-0534"},
        sample_deny_entries,
        sample_audit,
        sample_deny,
        {"RUSTSEC-2026-0534": {"expires": "2027-01-31", "tracking_issue": bad_url}},
        datetime.date(2026, 11, 24),
    )
    assert any("tracking_issue" in err for err in bad_https_errs), (
        f"self-test failed: {bad_url!r} must fail tracking_issue check, got {bad_https_errs!r}"
    )

for variant_label, variant_audit in (
    ("blank-line", '[advisories]\nignore = [\n  # expires 2027-01-31\n\n  "RUSTSEC-2026-0534",\n]\n'),
    ("trailing-inline", '[advisories]\nignore = [\n  "RUSTSEC-2026-0534", # expires 2027-01-31\n]\n'),
    ("expiration-word", '[advisories]\nignore = [\n  # expiration 2027-01-31\n  "RUSTSEC-2026-0534",\n]\n'),
    ("valid-through", '[advisories]\nignore = [\n  # valid through 2027-01-31\n  "RUSTSEC-2026-0534",\n]\n'),
):
    variant_errs = validate_expiry_policies(
        {"RUSTSEC-2026-0534"},
        {"RUSTSEC-2026-0534"},
        [{"id": "RUSTSEC-2026-0534", "reason": "temporary maintainer note"}],
        variant_audit,
        '[advisories]\nignore = [\n  { id = "RUSTSEC-2026-0534", reason = "temporary maintainer note" },\n]\n',
        {},
        datetime.date(2026, 11, 24),
    )
    assert len(variant_errs) == 1 and ".cargo/audit.toml ignore RUSTSEC-2026-0534" in variant_errs[0], (
        f"self-test failed ({variant_label}): expected audit comment bypass failure, got {variant_errs!r}"
    )

bypass_errs = validate_expiry_policies(
    {"RUSTSEC-2026-0534"},
    {"RUSTSEC-2026-0534"},
    sample_deny_entries,
    sample_audit,
    sample_deny,
    {},
    datetime.date(2026, 11, 24),
)
assert len(bypass_errs) == 3, (
    f"self-test failed: comment & reason expiry bypass without rule must produce 3 errors, got {bypass_errs!r}"
)

with open(".cargo/audit.toml", "rb") as config_file:
    audit_text = config_file.read().decode("utf-8")
    configured_ids = set(
        tomllib.loads(audit_text)
        .get("advisories", {})
        .get("ignore", [])
    )

with open("deny.toml", "rb") as deny_file:
    deny_text = deny_file.read().decode("utf-8")
    deny_entries = tomllib.loads(deny_text).get("advisories", {}).get("ignore", [])
    deny_ids = {
        entry["id"] if isinstance(entry, dict) else entry
        for entry in deny_entries
    }

with open(".cargo/audit-expiry.toml", "rb") as expiry_file:
    expiry_cfg = tomllib.load(expiry_file)
exceptions = expiry_cfg.get("exceptions", {})

raw_today = os.environ.get("EXOCHAIN_AUDIT_POLICY_TODAY")
if raw_today:
    today = datetime.date.fromisoformat(raw_today)
else:
    today = datetime.datetime.now(datetime.timezone.utc).date()

expiry_errors = validate_expiry_policies(
    configured_ids,
    deny_ids,
    deny_entries,
    audit_text,
    deny_text,
    exceptions,
    today,
)
if expiry_errors:
    print("advisory exception expiry policy check failed:", file=sys.stderr)
    for err in expiry_errors:
        print(f"  - {err}", file=sys.stderr)
    sys.exit(1)

if configured_ids != deny_ids:
    only_audit = sorted(configured_ids - deny_ids)
    only_deny = sorted(deny_ids - configured_ids)
    print("advisory ignore sets differ between .cargo/audit.toml and deny.toml:", file=sys.stderr)
    if only_audit:
        print(f"  only in .cargo/audit.toml: {only_audit}", file=sys.stderr)
    if only_deny:
        print(f"  only in deny.toml: {only_deny}", file=sys.stderr)
    sys.exit(1)

if not expiry_only:
    with open(audit_path, "r", encoding="utf-8") as report_file:
        report = json.load(report_file)

    active_ids = {
        item["advisory"]["id"]
        for item in report.get("vulnerabilities", {}).get("list", [])
    }

    for warning_items in report.get("warnings", {}).values():
        active_ids.update(
            advisory["id"]
            for item in warning_items
            if (advisory := item.get("advisory")) is not None
            and advisory.get("id")
        )

    stale_ids = sorted(configured_ids - active_ids)
    undocumented_ids = sorted(active_ids - configured_ids)

    if stale_ids:
        print("stale cargo-audit advisory ignores:", file=sys.stderr)
        for advisory_id in stale_ids:
            print(f"  - {advisory_id}", file=sys.stderr)

    if undocumented_ids:
        print("active cargo-audit advisories must be fixed or documented:", file=sys.stderr)
        for advisory_id in undocumented_ids:
            print(f"  - {advisory_id}", file=sys.stderr)

    if stale_ids or undocumented_ids:
        sys.exit(1)
PY

echo "audit ignore policy test passed"
