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

# v0.3.0 evidence-grade release-gate index

The terminal decision is the conjunction of every mandatory gate below.
Unknown, pending, stale, mismatched, or rejected evidence evaluates as
failure. These gates are carried forward from PR #814 and restated against
`main` at `195e5a607ab21c22cc03fb6c4bb69d904bcbc9ed`. Reconciliation IDs
refer to [RECONCILIATION.md](RECONCILIATION.md).

## Gates

| Gate | Required result (acceptance criterion) | Current state | Effect |
| --- | --- | --- | --- |
| G-01 G00 guard and evidence recovery | `G00_GUARD_AND_EVIDENCE_RECOVERY_VERIFIED` under the exact operative directives, with fresh distinct `SPEC-G00`, `QUAL-G00`, `ADV-G00`, and `VER-G00` approvals on one frozen commit and guard SHA-256 | `NOT_ESTABLISHED_IN_TRACKED_RECORD` | `STOP` |
| G-02 Successor-plan authority and formal-input integrity | A separately authorized, byte-bound successor plan for this objective, with all required approvals | `NOT_AUTHORIZED` | `STOP` |
| G-03 Open-issue integrity | A current-main snapshot of every open issue; each release-integral issue reproduced, classified under `AGENTS.md`, resolved or adjudicated, tested, and independently approved | `PRESERVED_INACTIVE` | `STOP` |
| G-04 EXO-DAG-DB inclusion | A separately authorized scope decision; for the chosen scope, recorded MCP/SDK configured-proxy, RLS, canary, observability, and rollback evidence under `docs/dagdb/runtime-activation/rollback-canary-observability.md` | `RUNTIME_ON_MAIN; EVIDENCE_PENDING` | `STOP` |
| G-05 Implementation TDD | For each authorized change: RED first, minimal GREEN, focused and full required tests, mutation or bypass proof, exact evidence | `NOT_STARTED_UNDER_THIS_RECORD` | `STOP` |
| G-06 Constitutional and council review | Required distinct reviewers unanimously approve one immutable candidate | `NOT_ESTABLISHED` | `STOP` |
| G-07 Repository quality gates | Build, test, coverage, lint, format, audit, deny, docs, cross-implementation, and affected adapter gates pass on the exact candidate | `NO_CANDIDATE` (base CI green; see I-01) | `STOP` |
| G-08 Evidence and provenance closure | A final manifest binds exact source, artifacts, commands, results, reviewers, hashes, modes, lengths, and required external readbacks | `NOT_ESTABLISHED` | `STOP` |
| G-09 Release-operation authority | Separate explicit principal authority for the exact reviewed candidate and exact requested operations. Any publication also passes the #789 two-environment control | `WITHHELD`; no separate `v0.3.0` tag under GD-031-01 | `STOP` |

## Non-claims carried by this record

These are acceptance conditions on any later text that cites this record.

- No claim of specification §19.6.1 CGR completeness while #810 is open.
- No production zero-knowledge proof soundness claim while `GAP-REGISTRY.md`
  row VCG-001 is not green.
- No claim that MCP tools are fully wired constitutional runtime actions
  while row VCG-004 is not green.
- No DAG DB RLS, canary, rollback, or configured MCP/SDK proxy claim until
  G-04 evidence is recorded.
- No Article 26 certification or court-readiness claim.
- No statement that the GOAL close (GD-031-01, path B), the `v0.3.1`
  GitHub Release, or a green CI run closes, narrows, or satisfies any gate
  in this index.

## Gate evaluation

Current result:

`RELEASE_STOPPED_FAIL_CLOSED`

No gate may pass by inference from another gate. In particular:

- containment evidence does not establish G00;
- G00 does not authorize successor-plan authoring or source development;
- a merged fix does not establish current deployment or runtime behavior;
- a passing CI run does not establish council approval, evidence
  provenance, signing, publication, or release authority;
- issue closure does not prove remediation without the exact integrated
  code and tests;
- a signed release-shape decision (GD-031-01) does not establish that any
  row or gate holds; and
- release-bearing integration does not mean release-approved.

## Stop conditions

Work under this record stops on any of the following:

- G00 failure or absence of its required unanimous independent approvals;
- authority, evidence, base, head, tree, mode, byte-length, or path
  mismatch;
- any source, test, CI, deployment, secret, screenshot, ignored-evidence,
  raw incident, or machine-local-path inclusion in a documentation-only
  change to this directory;
- any merge, tag, signature, publication, deployment, activation, GitHub
  Release, public release claim, or issuance attempt without G-09;
- activation of the open-issue or EXO-DAG-DB intakes before both G00 and the
  required separate authority are established; or
- any review rejection or missing mandatory review.

## Final transition rule

A transition out of `RELEASE_STOPPED_FAIL_CLOSED` for any release
operation may occur only when both of the following hold:

1. every gate above is established against one immutable candidate; and
2. separate principal authority permits the exact operations requested.

Until both hold, every release operation for the evidence-grade objective
remains withheld.

## Issue-scope disposition

The humans who own #813 may separately record a disposition that changes
the issue's scope, narrows the objective, or retires it. That is a decision
about issue scope only. It supplies no evidence that any gate is complete,
and it supplies no release-operation authority. It cannot satisfy either
condition of the final transition rule.
