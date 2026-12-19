<!--
Copyright 2026 Exochain Foundation

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at:

    https://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.

SPDX-License-Identifier: Apache-2.0
-->

# EXOCHAIN v0.3.0 evidence-grade release record

**Status: `RELEASE_STOPPED_FAIL_CLOSED`. This directory is a coordination
and evidence record. It is not a release approval, not a G00 result, not a
council decision, and not a claim that any v0.3.0 gate has passed.**

This directory carries the outstanding evidence-grade work tracked by
issue #813 onto a branch based on current `main`. It succeeds the
documentation-only Draft PR #814 (branch
`bob-stewart/v0.3.0-release-integration`, commit
`92c0d931b55e38067a3f99e46b4f3e1b29a25cd1`). That PR is preserved as
history and is not merged by this record.

## Two different v0.3.0 objectives

Two records share this directory. They must not be read as one.

| Record | Objective | Where it is closed |
| --- | --- | --- |
| [GOAL.md](GOAL.md) | The eight "Must be true before any tag" rows: PDP decides, AVC records, x402 adapts | GD-031-01 (recorded SIGNED 2026-10-23 in `GOVERNANCE-DECISIONS.md`; see the inconsistency note in [RECONCILIATION.md](RECONCILIATION.md)) places that close inside the 0.3.1 release, in [V030-CLOSE-RECORD.md](../v0.3.1/V030-CLOSE-RECORD.md). There is no separate `v0.3.0` tag |
| This README and the indexes below | Evidence-grade trust: G00, open-issue integrity, EXO-DAG-DB inclusion evidence, council review, provenance closure | Not closed. Every gate in [RELEASE-GATE-INDEX.md](RELEASE-GATE-INDEX.md) is `STOP` |

The V030-CLOSE-RECORD states that issue #813 stays outside milestone 1
unless humans narrow it to the eight GOAL rows. The 2026-12-01 direction on
#813 keeps it open for the remaining evidence-grade work, so under its
current scope #813 is outside milestone 1. This record therefore keeps the evidence-grade gates open, and it does not
treat the GOAL close as evidence for any of them.

## Status

| Field | Value |
| --- | --- |
| Release objective | `UNCHANGED` (evidence-grade trust) |
| Base | `main` at `195e5a607ab21c22cc03fb6c4bb69d904bcbc9ed` |
| Predecessor record | PR #814 at `92c0d931b55e38067a3f99e46b4f3e1b29a25cd1`, tree `f616fff966ff284963072e49013b82be23902042` |
| G00 | `NOT_ESTABLISHED_IN_TRACKED_RECORD` |
| Formal successor plan for this objective | `NOT_AUTHORIZED` |
| Open-issue integrity intake | `PRESERVED_INACTIVE` |
| EXO-DAG-DB inclusion evidence | `RUNTIME_ON_MAIN; EVIDENCE_PENDING` |
| Source change in this record | `NONE` |
| Test, CI, or deployment change in this record | `NONE` |
| Separate `v0.3.0` tag | `NONE` (GD-031-01, path B) |
| Merge, tag, signing, publication, deployment, activation, public release claim | `NOT_AUTHORIZED_BY_THIS_RECORD` |
| Overall decision | `RELEASE_STOPPED_FAIL_CLOSED` |

## Indexes

- [Reconciliation](RECONCILIATION.md): every PR #814 record, claim, and
  acceptance criterion, marked already on `main`, superseded, or remaining
- [Release-gate index](RELEASE-GATE-INDEX.md): carried-forward gates and
  acceptance criteria
- [Authority index](AUTHORITY-INDEX.md): preserved authority lineage and
  withheld powers
- [Evidence index](EVIDENCE-INDEX.md): preserved evidence bindings,
  admission rules, and observations made for this record
- [Workstream index](WORKSTREAM-INDEX.md): workstreams, review contract, and
  handoff requirements
- [GOAL.md](GOAL.md): the PDP/AVC/x402 goal, unchanged by this record

## Path classification

| Path | Classification |
| --- | --- |
| `governance/releases/v0.3.0/README.md` | EXOCHAIN core — constitutional governance artifact |
| `governance/releases/v0.3.0/RECONCILIATION.md` | EXOCHAIN core — constitutional governance artifact |
| `governance/releases/v0.3.0/RELEASE-GATE-INDEX.md` | EXOCHAIN core — constitutional governance artifact |
| `governance/releases/v0.3.0/AUTHORITY-INDEX.md` | EXOCHAIN core — constitutional governance artifact |
| `governance/releases/v0.3.0/EVIDENCE-INDEX.md` | EXOCHAIN core — constitutional governance artifact |
| `governance/releases/v0.3.0/WORKSTREAM-INDEX.md` | EXOCHAIN core — constitutional governance artifact |
| `governance/releases/v0.3.0/GOAL.md` | Unchanged |

No crate, package, workflow, CI contract, deployment contract, secret
configuration, imported evidence, third-party code, or adjacent surface is
changed by this record.

## Integrity rules

These rules are carried forward unchanged from PR #814.

- Restricted inputs are represented only by sanitized identifiers, SHA-256
  digests, byte lengths, modes where relevant, and bounded decisions.
- Raw restricted evidence, screenshots, credentials, ignored evidence,
  machine-local paths, and incident narrative are excluded.
- An evidence reference is not evidence verification, authority activation,
  or permission to read or mutate the referenced source.
- Every source, test, adapter, governance, issue-remediation, or EXO-DAG-DB
  change requires its own authorized isolated workstream, strict TDD,
  applicable independent review, and explicit integration evidence.
- Ambiguity, scope drift, evidence mismatch, secret exposure, base drift, or
  a failed mandatory gate keeps the release stopped.

No stopped condition may be inferred away from repository visibility, a
passing CI display, a pull-request comment, an issue comment, or this
record's existence.
