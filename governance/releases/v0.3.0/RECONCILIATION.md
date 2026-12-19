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

# v0.3.0 reconciliation against current `main`

**Status: reconciliation record. Not a gate result. Not a release record.
Overall decision stays `RELEASE_STOPPED_FAIL_CLOSED`.**

This file reconciles every record, claim, and acceptance criterion from
PR #814, the issue #813 body, and the later #813 comments against `main` at
`195e5a607ab21c22cc03fb6c4bb69d904bcbc9ed`. GitHub state was read on
2026-12-03.

Dispositions:

- **ON MAIN** — already true on `main`; the citation is the evidence.
- **SUPERSEDED** — replaced by a later decision or record; the citation names it.
- **REMAINING** — still outstanding; carried forward into this directory.

ON MAIN is a statement about repository and provider state. It is not a gate
pass, a council decision, or a release approval.

## Predecessor artifact preservation

PR #814 is open, Draft, unmerged, head
`92c0d931b55e38067a3f99e46b4f3e1b29a25cd1`, tree
`f616fff966ff284963072e49013b82be23902042`, base
`86e9a029b7a62417b658b04d0def7a979e21fc8b`. That base is an ancestor of the
current base. The seven files were re-read from the commit on 2026-12-03 and
every digest and length matches the issue #813 body.

| Path under `governance/releases/v0.3.0/` | SHA-256 | Bytes | Re-read result |
| --- | --- | ---: | --- |
| `AUTHORITY-INDEX.md` | `7003f338770102b8c280639eba013df24073de349f57deff5b0a2423a84aa669` | 3864 | Match |
| `EVIDENCE-INDEX.md` | `a30731bd82c7b1d7cfe08692baf370a2da880199dfcbe04b3753af6b6d9402c3` | 3692 | Match |
| `README.md` | `1be319a4ac32df13310c7eae577647d3cf1963bf42e901d0cb6de0fe538df42b` | 3165 | Match |
| `RELEASE-GATE-INDEX.md` | `55f973b731b4ce1629791032114146c60fb8283c0893eeece58a0dadcc251bcc` | 3480 | Match |
| `REVIEW-INDEX.md` | `7a9eb0111fa1ea17a00a303b84f0fc095e6fa937424c059a9f82136968a58ba2` | 3297 | Match |
| `STATUS.md` | `af5d0b5fe3085eddc35a8445b48b2eab12059fe1a4f7a16de7a758f24c90e236` | 2861 | Match |
| `WORKSTREAM-INDEX.md` | `3c8b9408e3575653cd7cac9058b5c678f3cd7a277bcefc250e18c9d99ae62bf4` | 4710 | Match |

The diff SHA-256 `1604953fc69a41b91141d415a48873d7e27f6b48fe7a570d721c152e79f1b673`
(`git diff 86e9a029 92c0d931 | sha256sum`) and the 25069 total bytes also
match. The path-inventory SHA-256 in the issue body
(`b0c219bc091c3873a62bba4472fada241ec1c3613462cc5e0219e7745c854823`) was not
reproduced, because its input format is not recorded; it is carried as
stated, not as verified.

The successor files in this directory reuse five of the predecessor file
names (`README.md`, `AUTHORITY-INDEX.md`, `EVIDENCE-INDEX.md`,
`RELEASE-GATE-INDEX.md`, `WORKSTREAM-INDEX.md`). They are new text, not
copies. The predecessor bytes remain independently verifiable at commit
`92c0d931b55e38067a3f99e46b4f3e1b29a25cd1`, which the local remote-tracking
branch `origin/bob-stewart/v0.3.0-release-integration` pointed to on
2026-12-03. GitHub also serves the PR head as `refs/pull/814/head`; that ref
is a remote observation and is not fetched locally.

## PR #814 records

### README.md and STATUS.md

| ID | Record or claim | Disposition | Citation |
| --- | --- | --- | --- |
| R-01 | Canonical lane is `bob-stewart/v0.3.0-release-integration` on base `86e9a029` | SUPERSEDED | #813 comment of 2026-08-17: live train moved to #818. #813 comment of 2026-12-01: move the remaining work to a fresh branch on current `main`. This directory is that successor |
| R-02 | Overall status `RELEASE_STOPPED_FAIL_CLOSED` | REMAINING | [README.md](README.md) status table |
| R-03 | Release authority `WITHHELD` | REMAINING | [AUTHORITY-INDEX.md](AUTHORITY-INDEX.md) |
| R-04 | Integrity rules (sanitized bindings only; no raw evidence; reference is not verification; isolated TDD workstreams; ambiguity stops) | REMAINING | Carried verbatim in [README.md](README.md) |
| R-05 | PR and issue identities are frozen in GitHub metadata after creation | ON MAIN for PR #814 | Recorded in the #813 body under "Publication identity". The successor PR records its own identity after creation |
| S-01 | G00 `NOT_ESTABLISHED_IN_TRACKED_RECORD` | REMAINING | No G00 result exists on `main`. Gate G-01 |
| S-02 | Formal successor-plan authoring `PROHIBITED` | REMAINING | No plan on `main` claims to be the formal successor plan for this objective. `governance/releases/v0.3.1/` is a market-making package and the GOAL close location; it does not claim G00 or successor-plan authority. Gate G-02 |
| S-03 | Source development not authorized by the lane | REMAINING | This record changes no source |
| S-04 | Open-issue implementation inactive pending G00 and separate authority | REMAINING | `governance/releases/v0.2.6/ISSUE-DISPOSITION.md` ran a 0.2.6-scoped intake (six open issues at that time) and states that 0.2.6 neither completes nor authorizes the #813 train. 41 issues were open on 2026-12-03. Gate G-03 |
| S-05 | EXO-DAG-DB implementation inactive pending G00 and separate authority | SUPERSEDED in part; evidence REMAINING | The DAG DB adapter crates (`crates/exo-dag-db-*`) landed on `main` through their own PRs, including #695 (merge `5ea25f6c`). The five governed REST routes scoped in `INTEGRATION.md` (`POST /api/v1/dag-db/route`, `/context-packet`, `/writeback`, `/import`, `/export`) are mounted in `crates/exo-gateway/src/dagdb.rs`. Separately, `governance/releases/published-release-snapshot.json` lists the `exochain-dag-db-*` packages in the published 0.2.7 package inventory; it is not evidence of routes. `AGENTS.md` still records MCP/SDK configured-proxy, RLS, canary, and rollback evidence as pending. Gate G-04 |
| S-06 | Draft PR `REQUIRED` | SUPERSEDED | PR #814 remains Draft as history. The successor PR is the coordination vehicle; this record asks that it also stay Draft |
| S-07 | Merge, tag, signing, publication, deployment, activation, public claim, v0.3.0 issuance `PROHIBITED` | REMAINING, narrowed | GD-031-01 (signed 2026-10-23) selects path B: no separate `v0.3.0` tag. No evidence-grade claim is authorized in any later release. Gate G-09 |
| S-08 | Stop conditions | REMAINING | Carried in [RELEASE-GATE-INDEX.md](RELEASE-GATE-INDEX.md) |

### AUTHORITY-INDEX.md

| ID | Record or claim | Disposition | Citation |
| --- | --- | --- | --- |
| A-01 | Predecessor lineage digests (plan, final-exhaustion ruling, final manifest, terminated lease, predecessor commit) | REMAINING | Preserved verbatim in [AUTHORITY-INDEX.md](AUTHORITY-INDEX.md). Bytes are not in this repository |
| A-02 | Issued G00 recovery directives (three digests) | REMAINING | Preserved verbatim |
| A-03 | Cursor containment scope is Cursor User API Keys only | REMAINING | Preserved verbatim |
| A-04 | Canonical GitHub integration authority of 2026-08-13 for exactly one lane | SUPERSEDED (exhausted) | Its one branch, commit, push, Draft PR, and issue were used by PR #814 and issue #813. It does not extend to the successor branch |
| A-05 | Withheld authority list | REMAINING | Preserved and extended in [AUTHORITY-INDEX.md](AUTHORITY-INDEX.md) |

### EVIDENCE-INDEX.md

| ID | Record or claim | Disposition | Citation |
| --- | --- | --- | --- |
| E-01 | Five restricted evidence bindings | REMAINING | Preserved verbatim in [EVIDENCE-INDEX.md](EVIDENCE-INDEX.md) |
| E-02 | Bound decision `SCREENSHOT_PROVES_ZERO_VISIBLE_CURSOR_USER_API_KEYS`, scope-limited | REMAINING | Preserved verbatim |
| E-03 | G00 candidate guard preservation binding, `LOCAL_CANDIDATE_NOT_APPROVED_NOT_INTEGRATED` | REMAINING | Preserved verbatim |
| E-04 | Evidence admission rules | REMAINING | Carried verbatim |

### RELEASE-GATE-INDEX.md

| ID | Gate | Disposition | Citation |
| --- | --- | --- | --- |
| G-01 | G00 guard and evidence recovery | REMAINING | No result on `main` |
| G-02 | Successor-plan authority and formal-input integrity | REMAINING | See S-02 |
| G-03 | Open-issue integrity | REMAINING | See S-04 |
| G-04 | EXO-DAG-DB inclusion | REMAINING (evidence) | See S-05 |
| G-05 | Implementation TDD | REMAINING | The GOAL rows were implemented under their own PRs (#818, #856). No evidence-grade workstream has run under this record |
| G-06 | Constitutional and council review | REMAINING | GD-031-01 decides release shape only and states that it does not claim P1–P8 hold |
| G-07 | Repository quality gates on the exact candidate | REMAINING | `main` CI is green at the base (see I-01), but no v0.3.0 evidence-grade candidate exists |
| G-08 | Evidence and provenance closure | REMAINING | No final manifest exists |
| G-09 | Release-operation authority | REMAINING, narrowed | The #789 two-person control is ON MAIN (`.github/workflows/release.yml` jobs `approve` and `approve-second`; #789 closed 2026-09-08). GD-031-01 removes the separate `v0.3.0` tag. Authority for any evidence-grade claim is withheld |

### REVIEW-INDEX.md

| ID | Record or claim | Disposition | Citation |
| --- | --- | --- | --- |
| V-01 | Initial documentation commit reviews (writer, authority, evidence hygiene, Git verification, controller) | SUPERSEDED for PR #814; per-role decisions not enumerated | The file showed `PENDING` because it was written before review. The #813 body records only this: distinct read-only SPEC/AUTHORITY and VER/QUAL reviewers approved the exact old documentation candidate and the creation of one Draft PR and one linked issue, and the verifier observed that the pre-publication G00 recovery fingerprints were unchanged. The body does not record a separate decision for each role in the old table (writer, authority, evidence hygiene, Git verification, controller). This record does not claim that each of those reviews was completed. The successor carries the same separation in [WORKSTREAM-INDEX.md](WORKSTREAM-INDEX.md) |
| V-02 | G00 separation: `SPEC-G00`, `QUAL-G00`, `ADV-G00`, `VER-G00` unanimous on one frozen commit and guard digest | REMAINING | [WORKSTREAM-INDEX.md](WORKSTREAM-INDEX.md) |
| V-03 | Review contract for later workstreams | REMAINING | Carried in [WORKSTREAM-INDEX.md](WORKSTREAM-INDEX.md) |
| V-04 | Pull request stays Draft until every gate is complete | REMAINING | Applies to the successor PR |

### WORKSTREAM-INDEX.md

| ID | Workstream or requirement | Disposition | Citation |
| --- | --- | --- | --- |
| W-01 | G00 guard and evidence recovery | REMAINING | G-01 |
| W-02 | Canonical release integration (documentation lane) | SUPERSEDED | Completed as PR #814; succeeded by this record |
| W-03 | Open-issue integrity intake | REMAINING | G-03 |
| W-04 | EXO-DAG-DB inclusion assessment | REMAINING (evidence) | G-04 |
| W-05 | Formal successor plan | REMAINING | G-02 |
| W-06 | Source and test implementation | REMAINING | G-05 |
| W-07 | Release ceremony and delivery | REMAINING, narrowed | G-09 |
| W-08 | Open-issue integrity requirements | REMAINING | Carried |
| W-09 | EXO-DAG-DB requirements | REMAINING | Carried |
| W-10 | Per-workstream handoff fields | REMAINING | Carried |

## Issue #813 body

| ID | Record or claim | Disposition | Citation |
| --- | --- | --- | --- |
| I-01 | CI run 31730019852 in progress with Cargo Audit and Cargo Deny failed | SUPERSEDED (stale observation) | That run later completed `failure` at 2026-08-13T19:40:45Z; PR #814's candidate was never green. Fresh observation on 2026-12-03: EXOCHAIN Constitutional CI run 45750851054 on `195e5a60` concluded `success`, including Gate 6 Cargo Audit and Gate 7 Cargo Deny. A passing run approves nothing |
| I-02 | Mandatory workstreams (G00, open-issue snapshot, intake after G00, EXO-DAG-DB assessment, isolated TDD lanes, every gate and council decision) | REMAINING | Gates G-01 through G-09 |
| I-03 | #813 stays open while any mandatory gate is incomplete | REMAINING | The 2026-12-01 comment also asks that #813 stay open |

## Issue #813 comments

| ID | Claim | Disposition | Citation |
| --- | --- | --- | --- |
| C-01 | Release goal locked: PDP decides, AVC records, x402 adapts; implementation PR #818 | ON MAIN | `governance/releases/v0.3.0/GOAL.md`; #818 merged 2026-08-17 as `e0e6dacf87e565f3729e2fa6acb95baf26d16e64` |
| C-02 | #815 and #816 superseded | ON MAIN | Both closed unmerged 2026-08-17 |
| C-03 | #812 fixed (`ml-dsa` default features off) | ON MAIN | #812 closed 2026-08-17. Workspace pin with `default-features = false`; `tools/test_security_critical_dependencies_pinned.sh` asserts it since #856 |
| C-04 | #810 CGR traces stay out of the tag | REMAINING as a non-claim | #810 is OPEN. The non-claim sentence is statement 2 in `governance/releases/v0.3.1/V030-CLOSE-RECORD.md` (#887, merge `900d25bb`). The v0.3.1 GitHub release notes contain no §19.6.1 or CGR completeness claim, and also do not state the non-claim (read 2026-12-03). This record claims nothing about §19.6.1 |
| C-05 | #789 remains a publication stop | ON MAIN | See G-09 |
| C-06 | 0.2.4 is the first cut of the split, not a 0.3.0 close | ON MAIN | `governance/releases/v0.2.4/RC.md`; footer of `GOAL.md` |
| C-07 | VCG-001, VCG-004/#810, and evidence-grade claims out of scope for 0.2.4 | REMAINING | `GAP-REGISTRY.md` on the base lists VCG-001 and VCG-004 as `Red`. No evidence-grade proof or MCP-runtime claim may be made while they are open. `governance/releases/v0.2.4/RC.md` also refuses an Article 26 certification claim; none is made here |
| C-08 | 2026-12-01: fresh branch on current `main`, preserve history, reconcile, carry forward criteria, keep #813 open | This record | Leaves PR #814 open as history |

## GOAL.md rows (PDP/AVC/x402)

These rows belong to the GOAL objective, not to the evidence-grade gates.
They are listed so that nothing in this directory is left unreconciled.
Their close is recorded under GD-031-01 in
`governance/releases/v0.3.1/V030-CLOSE-RECORD.md`, not here.

| Row | Disposition | Evidence |
| --- | --- | --- |
| 1 Missing payment is 402 Challenge | ON MAIN | `policy::tests::missing_payment_is_challenge_when_otherwise_permitted`, `x402::tests::header_presence_is_not_payment`, `http::tests::missing_payment_on_permitted_commercial_mandate_is_challenge` |
| 2 Deny outranks a bound hash | ON MAIN | `policy::tests::deny_outranks_valid_payment`, `x402::tests::valid_payment_still_denied`, `x402::tests::deny_never_maps_to_402`, `http::tests::canonical_payment_hash_is_accepted_and_deny_still_outranks_it` |
| 3 Non-zero BLAKE3 of canonical CBOR; zero and header-only fail closed | Source ON MAIN; signer statement REMAINING | #856 (merged 2026-10-13 as `ce54306f`) adds `crates/exo-pdp/src/payment_evidence.rs` and tests `x402::tests::zero_hash_fails_closed_on_verify`, `mismatched_hash_fails_closed_on_verify`, `noncanonical_cbor_fails_closed_on_verify`, `http::tests::zero_mismatched_and_noncanonical_payment_fail_closed_on_both_paths`. The 2026-10-10 assessment predates #856 and scored row 3 PARTIAL. V030-CLOSE-RECORD (2026-10-22) still names row 3 as open work in V030-M1-01 and reserves statement 4 for the signer. This record does not score row 3 closed |
| 4 AVC receipt records `payment_evidence_hash` without breaking legacy payloads | ON MAIN | `receipt::tests::payment_evidence_hash_is_recorded_without_breaking_legacy_payloads` |
| 5 #812 crates.io build | Pin ON MAIN | See C-03. No downstream consumer was rebuilt from crates.io for this record |
| 6 #815 and #816 superseded | ON MAIN | See C-02 |
| 7 #810 out unless §19.6.1 is claimed | Non-claim sentence ON MAIN; signer statement REMAINING | See C-04 |
| 8 #789 two-person approval | ON MAIN | See G-09 |

Fresh run on 2026-12-03 at the base, toolchain 1.98.1:
`cargo +1.98.1 test -p exochain-pdp -p exochain-avc` exited 0
(`exo-avc` 286 unit, 14 integration, 1 doc; `exo-pdp` 72 unit, 1 doc).
Every test named in the table passed. This run is reconciliation evidence
for the signer, not a gate result.

## Inconsistencies on `main` that this record does not resolve

- GD-031-01 is recorded as SIGNED (2026-10-23) in
  `governance/releases/v0.3.1/GOVERNANCE-DECISIONS.md` and
  `V030-CLOSE-RECORD.md`. In the same directory, `README.md`, `GOAL.md`, and
  `DEPENDENCY-GRAPH.md` still describe it as unsigned or PENDING. Both
  readings agree that there is no separate `v0.3.0` tag. This record relies
  on GD-031-01 for that point only, and draws no conclusion that the eight
  rows hold or that #813 is closed.
- `governance/releases/published-release-snapshot.json` records 0.2.7
  (observed 2026-10-09). The GitHub Release `v0.3.1` was published
  2026-10-27. The snapshot is a reviewed provider observation with its own
  guard; this record does not amend it.

## Remaining human decisions

This handoff uses the current scope of #813 as set on 2026-12-01: the
remaining evidence-grade work moves to a fresh branch on current `main`,
and #813 stays open to track it. Narrowing #813 is not a pending decision
for this handoff.

Historical context only: the signed path B record (GD-031-01,
`V030-CLOSE-RECORD.md`) states that #813 stays outside milestone 1 unless
humans narrow it to the eight GOAL rows. Under the current scope, #813 is
outside milestone 1.

The following remain open and are not made by this record:

1. The V030-CLOSE-RECORD statement 4 (that the eight rows hold), reserved
   for the signer.
2. G00 under its operative directives, with the required distinct
   unanimous approvals.
3. Authority for a formal successor plan, the open-issue intake, and the
   EXO-DAG-DB evidence workstream.
4. Any change to PR #814 (it stays open as history unless a maintainer
   decides otherwise).
