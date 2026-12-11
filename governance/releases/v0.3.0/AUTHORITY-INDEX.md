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

# v0.3.0 evidence-grade authority index

This index preserves the bounded authority lineage recorded by PR #814 and
states what authority exists for the successor record. It does not reproduce
private documents or treat their filenames as authority. A SHA-256 and
byte-length tuple identifies bytes; only the Chair's explicit issuance makes
those bytes operative. The tuples below were carried from PR #814 commit
`92c0d931b55e38067a3f99e46b4f3e1b29a25cd1`; the underlying bytes are not in
this repository and were not re-verified.

## Predecessor lineage (preserved from PR #814)

| Identifier | SHA-256 or commit | Bytes | Status |
| --- | --- | ---: | --- |
| Predecessor release plan | `86bf931624aa99a7440fadb39e0ef4964d8d5b4e141a8e6d2f4be9a2996752f6` | Not republished | Bound lineage; exhausted |
| Final-exhaustion ruling | `517d67e51b3d899be1a435435983b88556898612ee74c093a368f9d6eb05fff6` | Not republished | Bound lineage |
| Final manifest | `83178dba46f4b3d9af3cf4336d4337adc6397d31606eea30ab9a3d0623d60ad8` | Not republished | Bound lineage |
| Terminated lease | `98b0ffc2cb24a1d33d939cee5746830dda67e42888bf80bb9840db87e96d7e32` | Not republished | Terminated; grants no current authority |
| Predecessor commit | `8eb75e58ef9d33288873e4c5b18bc78b7c281014` | Not applicable | Bound lineage |

## Issued G00 recovery authority (preserved from PR #814)

| Identifier | SHA-256 | Bytes | Bounded effect |
| --- | --- | ---: | --- |
| G00 evidence-recovery principal directive | `c3239796eb258bd9ff430b675f2844d25824d1fe617e274517c97b2d22a0f494` | 27189 | Narrow G00 recovery authority only |
| G00 post-exposure continuation directive | `edc4663630cff8366aa3b82a3d77b990d40f65578e7a2e3cd563a4cd7251aece` | 15736 | Narrow post-exposure continuation subject to later minimum supersession |
| G00 Cursor User API Key containment and continuation directive | `c0b7fd27722afb3cf8e4014e7cb9b26ed675ec179b34903ce5743dbf3c9f96c5` | 43849 | One-shot in-scope containment bridge and conditional return to unfinished G00 recovery |

The Cursor containment scope is **Cursor User API Keys only**. Broader key
surfaces are not requirements or gates. The directive grants no credential,
source, GitHub, deployment, or release authority.

## GitHub integration authority

| Authority | Scope | State |
| --- | --- | --- |
| Chair authority issued 2026-08-13 | Exactly one branch (`bob-stewart/v0.3.0-release-integration`), one documentation-only commit, one push, one Draft PR to `main`, one linked tracking issue, and sanitized recording of their identities and CI status | Exhausted by PR #814 and issue #813. Does not extend to the successor branch |
| #813 comment by `bob-stewart`, 2026-12-01 | Requests that the remaining evidence-grade work move to a fresh branch based on current `main`, with history preserved, landed work reconciled, outstanding criteria carried forward, the successor PR linked on #813, and #813 kept open | Reason this successor record exists. Issue comments are coordination intake; this record does not treat the comment as G00, successor-plan, source, merge, or release authority |
| GD-031-01, signed 2026-10-23 | Release shape for the GOAL close: path B, recorded in `governance/releases/v0.3.1/V030-CLOSE-RECORD.md`, no separate `v0.3.0` tag | In force for the GOAL objective. Does not claim P1–P8 hold. Does not close #813 |

## Withheld authority

This record grants none of the following:

- modification of the frozen G00 recovery worktree;
- bypass of an issued G00 directive or change to the release objective;
- unreviewed source, test, adapter, governance, open-issue, or EXO-DAG-DB
  implementation;
- authoring of a formal successor plan for this objective;
- a statement that the eight GOAL rows hold (reserved to the signer as
  statement 4 of V030-CLOSE-RECORD);
- narrowing, closing, or retiring #813, or closing or merging PR #814;
- merge, tag, signing, publication, deployment, activation, public release
  claim, GitHub Release creation, or v0.3.0 issuance; or
- inference that a digest reference, Draft pull request, issue, comment,
  signed release-shape decision, or passing check establishes a governance
  or release decision.

All powers not explicitly granted remain withheld. Every later workstream
must carry its own exact authority and may integrate only after its required
evidence and independent approvals are established.
