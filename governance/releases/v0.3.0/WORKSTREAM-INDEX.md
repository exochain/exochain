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

# v0.3.0 evidence-grade workstream and review index

No workstream may infer authority from this index. Development and
verification roles must remain separate. Production changes require strict
RED-first TDD, the smallest sufficient GREEN implementation, focused
verification, relevant full gates, bypass-class review, and exact evidence.
This index carries forward the PR #814 workstream and review indexes and
updates their state against `main` at
`195e5a607ab21c22cc03fb6c4bb69d904bcbc9ed`.

## Workstreams

| Workstream | Class | Current state | Entry condition | Integration condition |
| --- | --- | --- | --- | --- |
| G00 guard and evidence recovery | EXOCHAIN core governance and release guard | `ACTIVE_ONLY_UNDER_ISSUED_RECOVERY_DIRECTIVES; RESULT_NOT_ESTABLISHED_HERE` | Exact issued G00 authority | Required distinct unanimous G00 approvals on one frozen commit and guard tuple |
| Successor release record (this directory) | EXOCHAIN core governance artifacts | `DOCUMENTATION_ONLY; UNREVIEWED` | #813 request of 2026-12-01 | Independent authority-and-scope, evidence-hygiene, and Git verification by reviewers distinct from the writer; acceptance of that verification by a controller distinct from the writer and every reviewer before the Draft PR and its linkage to #813 are created; Draft PR only. See "Successor record review" below |
| Open-issue integrity intake | Imported evidence moving to classified remediation | `PRESERVED_INACTIVE` | `G00_GUARD_AND_EVIDENCE_RECOVERY_VERIFIED` plus separate authoring or development authority | Current-main reproduction, owned-path classification, strict TDD, applicable gates and council approvals |
| EXO-DAG-DB inclusion evidence | Core runtime adapter | `RUNTIME_ON_MAIN; EVIDENCE_PENDING` | `G00_GUARD_AND_EVIDENCE_RECOVERY_VERIFIED` plus separate authority for the scope decision | Anti-duplication review, trust-boundary proof, recorded RLS, canary, observability, rollback, and configured-proxy evidence, adapter and core gates, applicable council approvals |
| Formal successor plan | EXOCHAIN core governance artifact | `NOT_AUTHORIZED` | Lawful G00 completion plus separate principal authority | Exact formal-input validation and required unanimous approval |
| Source and test implementation | To be classified per changed path | `NOT_AUTHORIZED_BY_THIS_RECORD` | Separate bounded workstream authority | RED evidence, GREEN evidence, full required gates, independent review, exact integration decision |
| Release ceremony and delivery | Release operation | `WITHHELD`; no separate `v0.3.0` tag under GD-031-01 | Every mandatory gate complete plus separate explicit principal authority | Exact reviewed commit, signed artifacts where authorized, both #789 release environments, publication and deployment evidence |

The documentation lane that produced PR #814 is complete and is not listed
as an active workstream. See W-02 in [RECONCILIATION.md](RECONCILIATION.md).

## Open-issue integrity requirements

The open-issue intake is integral to the evidence-grade objective once
activated. It must be refreshed against current `main` and current GitHub
state under its own authority. Each finding must be classified as EXOCHAIN
core, core runtime adapter, adjacent surface, imported evidence, or
third-party/vendor; reproduced before remediation; bound to an owned runtime
path; and resolved or explicitly adjudicated before the corresponding gate
may pass.

`governance/releases/v0.2.6/ISSUE-DISPOSITION.md` is a 0.2.6-scoped intake.
It is an input to a refreshed snapshot, not a substitute for it.

Issue closure, a pull-request label, or a conversational statement is not
proof of remediation. The exact integrated commit, tests, and current issue
state must agree.

## EXO-DAG-DB requirements

The DAG DB adapter crates and gateway routes are on `main` and were part of
the 0.2.7 publication. That presence does not satisfy G-04. Inclusion in the
evidence-grade objective requires a separately authorized scope decision.
For the chosen scope it must preserve EXOCHAIN as the canonical substrate,
apply the repository's anti-duplication and runtime-adapter rules, define
exact ownership and trust boundaries, prove fail-closed behavior, and record
the runtime, persistence, RLS, canary, observability, rollback, and
configured MCP/SDK proxy evidence named in
`docs/dagdb/runtime-activation/rollback-canary-observability.md`.

No external repository import, dependency change, code copy, bridge, API,
schema, migration, or production activation is authorized by this record.

## Successor record review

Carried forward from the PR #814 review index and applied to this
successor record.

| Review duty | Required identity separation | State |
| --- | --- | --- |
| Writer | Sole documentation writer; records facts; cannot approve own work | `ASSIGNED` |
| Authority and scope verification | Read-only; distinct from writer | `PENDING` |
| Evidence-hygiene and secret-safety verification | Read-only; distinct from writer | `PENDING` |
| Git base, tree, path, mode, digest, and push verification | Read-only; distinct from writer | `PENDING` |
| Controller integration decision | Distinct from the writer and from every reviewer; issues the explicit integrate, reject, or stop decision | `PENDING` |

The controller is the role that accepts or rejects the independent
verification above. The successor Draft PR may be opened, and linked to the
existing issue #813, only after the controller accepts that verification and
the base has not drifted. The writer issues no approval. Controller
acceptance approves only this documentation record. It is not G00, council,
merge, or release approval.

## Review separation

G00 review is governed by the operative G00 directives, not by this record.
Fresh, distinct, read-only `SPEC-G00`, `QUAL-G00`, `ADV-G00`, and `VER-G00`
identities must unanimously approve the same frozen repaired commit and
guard SHA-256 before the required G00 result may be established. None may
be the writer or controller. Prior reviews do not carry to a new commit.

Writers and reviewers of this successor record do not become G00 producers,
council members, or final reviewers by participating in it.

## Review contract

| Review class | Minimum question |
| --- | --- |
| Authority | Did the exact issued authority permit every changed path and operation? |
| Specification | Does the change implement the bounded requirement without expanding it? |
| Quality | Do RED-first tests, focused tests, and required full gates prove the intended behavior? |
| Adversarial | Do bypass, mutation, race, determinism, malformed-input, and sibling-ingress tests cover the affected class? |
| Evidence | Are commands, outputs, hashes, modes, lengths, commits, and identities authentic and internally consistent? |
| Release | Are all prerequisite gates closed on the same immutable release candidate? |

Every required reviewer must return an explicit approval or rejection bound
to one immutable commit and tree. Silence, partial review, an automated
green check, prior approval, or approval of different bytes is not
unanimity.

## Pull-request posture

The successor pull request should remain Draft until every mandatory gate is
complete and separate authority permits changing that posture. Review
comments and linked issues are coordination evidence only; they cannot
enlarge authority, overrule a stop, or activate a workstream.

## Per-workstream handoff

Every future integration request must identify:

- authority identifier and exact scope;
- isolated branch and immutable base;
- changed-path classification;
- RED test and observed failure;
- minimal GREEN implementation and observed pass;
- focused, workspace, security, bypass, determinism, and documentation
  checks required by the affected boundary;
- writer identity and distinct reviewer identities; the writer may not
  approve their own work;
- controller identity, distinct from the writer and from every reviewer;
- exact head, tree, changed paths, file modes, digests, and byte lengths;
- the controller's acceptance of independent verification, recorded before
  any Draft PR or issue linkage is created; and
- an explicit integrate, reject, or stop decision issued by that
  controller.
