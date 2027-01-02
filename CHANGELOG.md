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

# Changelog

All notable changes to EXOCHAIN will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.4.0] - Unreleased

### Added

- The release workflow compares the live canonical SBOM digest with the digest
  pinned in `tools/test_verify_release_sbom.sh` at the dispatched commit, and
  stops before any registry write if either is missing or malformed or they
  differ. `governance/releases/v0.4.0/RC.md` records the refreshed release
  gates and treats `2fdf7899` as the preparation baseline.
- Before the GitHub Release is created, the release workflow recomputes the
  canonical SBOM digest from the 33 downloaded SBOM files and stops release
  creation unless it equals the digest verified earlier by the release SBOM
  validation job. This readback protects the attached SBOM files only; registry
  writes happen earlier.
- Pull requests targeting `main` must update `README.md` and `CHANGELOG.md`.
  The `docs-gate` CI check enforces this. The `skip-docs-gate` label is a
  documented bypass for the rare case where those files should not change,
  and should be used only with a written justification on the pull request.
  The gate also runs when an open pull request is retargeted to `main`, treats
  a required document that the pull request deletes as missing, stops with its
  own diagnostic when a GitHub API call fails, and, at GitHub's 3,000-file cap,
  passes when both required documents are visible and fails only when it cannot
  confirm them. A regression test,
  `tools/test_docs_gate.sh`, covers these cases.

### Changed

- **Breaking:** CrossChecked anchor authority `provision`, `retire`, and
  `revoke`, and the admission of new CrossChecked anchor records, are disabled
  in v0.4.0. The owner commands are refused at dispatch, before any command
  file, key, or storage is accessed, and change nothing. The registry refuses
  `provision_authority`, `retire_authority`, `revoke_authority`, and new
  admissions when called directly. No environment variable, configuration
  value, option, Cargo feature, or build enables them: the writable registry
  constructor is private and exists only in the node crate's own unit tests.
  Configured startup opens the existing registry read-only, creates nothing,
  and does not open the signing journal or read database time. A valid new
  `POST` gets 403 `first_effect_enforcement_not_enabled` before anything is
  reserved or signed. Authenticated readback, byte-identical 200 replay of
  committed records, and both typed 409 conflicts remain available and need no
  fresh time. Stored history is checked against the configured pins, and
  tampered records still fail closed. Independently verifiable first-effect
  enforcement is not claimed. (#880)

- Production MCP callers must supply exact-action authorization and a shared
  durable execution journal before dispatch (PR #891). Deploy the updated node
  before upgrading callers; unknown AVC request fields now fail closed.
- Add bounded planner/reviewer agents with host-verified completion, independent
  identities, receipted observations and terminal escalation.
- Parallelize independent constitutional CI jobs and produce commit-bound release
  readiness evidence. Publication still requires signed tags and both protected
  environments.
- Align first-party Rust, npm and Python package versions at 0.4.0 without
  upgrading third-party dependencies. This entry does not claim publication.

### Added

- Verify exported Allow and Deny receipts after validator rotation using
  genuine RFC 3161 test evidence. The reviewer pack includes both examples,
  separate trust inputs, digests and commands for offline verification. (#917)
- Publish the per-variant receipt signing profile and independently reproducible
  byte vectors. Existing signed bytes, signing domains and receipt IDs are
  preserved. (#917)
- Parse signed RFC 3161 accuracy and report nominal genTime and declared
  accuracy. With declared accuracy, report a conservative millisecond upper
  bound on when action evidence existed. When the token omits accuracy,
  report the exact nominal genTime and indicate that the upper bound is
  unknown. Missing TSA trust anchors have a distinct verification error. (#917)

### Changed (breaking)

- `VerifiedReceipt.trusted_time` is removed. It held the nominal TSA time
  rounded down to milliseconds; use `tsa_gen_time` for the exact
  GeneralizedTime text or the receipt's `created_at` for its millisecond value.
- `VerifiedReceipt.subject_signed_at` becomes `subject_declared_time`.
- The receipt and timestamp results expose `action_evidence_existed_by` as an
  `Option<Timestamp>`. For evidence deadlines use this field and treat `None`
  as an unknown upper bound. Do not use nominal genTime as an upper bound or
  fall back to it when the bound is `None`.
- `VerifiedReceipt.inclusion` uses the new public `InclusionVerification`
  enum. Verified results also expose the stored decision, reason codes and TSA
  timing metadata. Public result structs and the changed error and inclusion
  enums are non-exhaustive.
- `VerifyError::StaleTreeHead` becomes `CheckpointMismatch`. An exact match
  includes the full signed head. Diagnosing rollback requires more evidence
  than a mismatch.
- The verifier CLI reports the chain ID, zero-based position, historical or
  checkpoint-matched inclusion, authenticated outcome and reasons,
  action-evidence upper bound status, nominal genTime, declared TSA accuracy and
  subject-declared time.

### Security

- Upgrades the RISC Zero host verifier, CGR fixture generator, methods build and
  zkVM guest from 3.1.0 to the patched 3.2.0 stack (`risc0-zkvm` `3.2.0`,
  `risc0-build` `3.0.8`; circuits `4.2.0`; `risc0-groth16` `3.0.7`). This
  fixes `RUSTSEC-2026-0743`, `RUSTSEC-2026-0744`, `RUSTSEC-2026-0745` and
  `RUSTSEC-2026-0746`. The host verifier keeps default features off and
  `disable-dev-mode` enabled. This release uses regenerated circuits and a new
  Groth16 trusted setup, so the CGR guest was rebuilt with locked dependencies
  and the reviewed guest image id is now
  `bdd405363677ebfe7169488762822c8034037a8badfe929280c054fe4abe9969`
  (previously
  `99e5ac563b5dcb7ff1d8f473e1956c92a12b57ae794a925c665e86b24567c8ed`).
  The Composite and Groth16 CGR receipt fixtures, the CGR envelope and the
  fixture manifest were regenerated together from the rebuilt guest. The
  generator now requires `r0vm` and `cargo-risczero` 3.2.0 and records the
  Groth16 prover image `v2026-12-01.1`.
- **Breaking:** RISC Zero 3.1.0 CGR receipts are now rejected by the 3.2.0
  verifier; such receipts must be regenerated with the rebuilt guest. The
  previous RISC Zero 3.1.0 Composite and Groth16 receipts and their envelope
  are kept as legacy rejection fixtures, and
  `rejects_v3_1_composite_and_groth16_legacy_receipts` checks that both are
  rejected.
- `HEAD` requests on the CrossChecked anchor readback route
  `/api/v1/anchors/crosschecked/{action_hash}` now take the same scoped-bearer
  check as `GET`, instead of falling through to the public-read path.
- Adds a time-boxed exception for `RUSTSEC-2026-0620` (`curve25519-dalek`
  `4.1.3` AVX-512 backend; no clean bump while `frost-ed25519` and
  `frost-ristretto255` `3.0.0` pin the `4.x` line). Exception security owner
  `tazmon95`; expires 2027-01-04, checked by `.cargo/audit-expiry.toml` with
  hosted boundary steps in Gates 6 and 7. A scan fails closed on the locked
  dalek instance and on nightly or backend selection in the patterns it lists;
  other compiler and artifact checks stay manual. The disposition record is
  `docs/audit/RUSTSEC-2026-0620-DISPOSITION-2026-12-04.md`.
  `RUSTSEC-2026-0626` stays enforced. This does not claim the advisory is fixed
  or authorize publication (#928).
- Upgraded the RISC Zero host verifier, CGR prover, methods build and zkVM
  guest together to the patched 3.1.0 stack (`risc0-zkvm` `3.1.0`,
  `risc0-build` `3.0.7`; circuits `4.1.0`; `risc0-zkp`, `risc0-binfmt` and
  `risc0-groth16` `3.0.6`; `risc0-core` `3.0.2`; `risc0-zkvm-platform` and
  `risc0-zkos-v1compat` `2.2.3`), superseded by the 3.2.0 upgrade described first in this section.
  The host verifier keeps default features
  off and now also enables `disable-dev-mode`.
  `tools/test_security_critical_dependencies_pinned.sh` (Gate 7) checks every
  resolved RISC Zero copy in the root, guest, fixture generator, fuzz and
  LiveSafe locks, fails if affected releases return, and fails on any resolved
  `risc0-*` package that is not in its reviewed table. The standalone fixture
  generator now has a committed lock, which the `RUSTSEC-2026-0620` assumption
  scan requires.
- `exochain_verify_cgr_proof` derives the expected CGR envelope from the
  replayed trace and the reviewed guest image id (`exo_proofs::cgr_guest_image`)
  and returns a tool error for any other envelope, a pre-upgrade or development
  receipt, or a malformed receipt. A supplied proof that fails verification
  never becomes replay-only success. Callers that require a ZK proof must
  require `risc0_ok=true`. While `RISC0_DEV_MODE` is enabled in the node
  environment, a receipt-bearing request is a tool error rather than reaching
  RISC Zero's dev-mode panic; nodes must not set it.
- Replaced the CGR receipt fixtures with real RISC Zero 3.1.0 Composite and
  Groth16 receipts and a manifest (digests, lockfile digests, tool versions,
  Groth16 setup `v2026-10-20.1` and prover image digest, guest image id, and
  the verification key record: the locked verifier's Groth16 verifying-key
  and verifier-parameters digests and the circuit versions). The generator
  refused tools other than `r0vm` and `cargo-risczero` 3.1.0 (checking and
  proving with one resolved `r0vm`), tracked changes or untracked files
  outside the fixtures directory, and a missing Groth16 prover image digest,
  and records the source git tree, which survives commit re-signing.
  These fixtures and tool requirements were superseded by the 3.2.0 upgrade.
  The pre-upgrade receipt is kept only
  to prove it is rejected. `accepts_a_genuinely_valid_groth16_receipt` now
  runs in CI. This does not change VCG-001's pending external review status.
- The RISC Zero receipt decoder now requires the whole input to be exactly
  one CBOR-encoded receipt, with no trailing bytes: any bytes after it are
  refused with a deserialization error.
- Known limitation: a Composite CGR receipt (about 317 KB, about 634 KB as
  hex) exceeds the unchanged 65,536-byte MCP JSON-RPC message cap, so
  Composite receipts are not deliverable to `exochain_verify_cgr_proof` over
  MCP; tests pin that refusal. Groth16 receipts fit and verify end to end over
  MCP. Raising the cap is a separate decision.
- Locks `ark-crypto-primitives` `0.5.1` in the workspace lock, the CGR guest
  lock and the CGR prover lock for `RUSTSEC-2026-0664` (`MultiPath::verify`
  accepted Merkle multi-proofs in which only the first opening was valid;
  patched in `^0.5.1`). The crate is transitive, via `ark-groth16` and
  `risc0-groth16` from `risc0-zkvm` `3.1.0`; no Cargo.toml changes. The
  audit ignore list is unchanged and no new exception is added. The guest lock
  change rebuilds the CGR guest with image id
  `99e5ac563b5dcb7ff1d8f473e1956c92a12b57ae794a925c665e86b24567c8ed`
  (previously `c5df75ab0e6978a0f4531b5a23c8845b4860a0ae25139b38e6cf87f65e234112`), so
  `CGR_GUEST_IMAGE_ID_WORDS` is updated and the Composite and Groth16 receipt
  fixtures, the v3.1 envelope and the fixture manifest are regenerated together
  from the rebuilt guest. The reviewed release SBOM corpus digest is refreshed
  for the lock change. The subsequent RISC Zero 3.2.0 upgrade changed the guest
  image id again and regenerated these fixtures.

## [0.3.1] - 2026-10-23

Workspace, pins, locks, SDKs, WASM, LYNK, and protocol constants move from
`0.2.7` to `0.3.1`. This source state is not a tag, GitHub Release, registry
publication, or deployment.

### Security / Correctness

- `validate_avc` follows `parent_avc_id` up to `AVC_PARENT_REVOCATION_WALK_LIMIT`
  (32) and denies when an ancestor is revoked, when an ancestor credential
  cannot be loaded, or when the walk hits that bound. A credential with no
  `parent_avc_id` stays a root. The walk does not apply ancestor expiry,
  suspension, or quarantine. (#875)
- `POST` delegate requires `parent_credential_id`, loads that parent, and issues
  the child through `delegate_avc`. A missing, revoked, or expired parent is
  rejected and the child is not stored. `enforce_narrowing` rejects a child
  whose `allowed_objectives` are outside the parent and a child that drops a
  parent `prohibited_objectives` entry. (#878)
- An unset `EXO_AVC_REQUIRE_EXTERNAL_TIMESTAMP_AUTHORITY` requires an external
  timestamp authority. The unconfigured-authority warning says receipt emission
  fails closed unless that variable is `false` or `0`. (#876)
- Public-output authorization, when that requirement is on, refuses a stored
  receipt that has no external timestamp proof and stores the proof when an
  authority is configured. (#881)
- A DID insert that hits `RegistryCapacityExceeded` rolls the transaction back
  before returning the error. (#883)
- `Timestamp::is_expired` is true when `now.physical_ms` is the genesis value
  `1_000_000` and the expiry is at least `1_000_000_000_000`. `validate_avc`
  denies a Unix `expires_at` and a Unix `allowed_time_window.not_after` under
  that clock. `AuthorityRevocation` structure validation compares
  `expires <= revoked_at` with ordinary ordering, so a genesis `revoked_at`
  does not reject an already-signed Unix link as expired. Authorization still
  denies through `is_expired`. (#882)
- `validate_avc` denies an action outside the credential's allowed objectives,
  autonomy level, or jurisdictions, and denies when an `emergency_stop_refs`
  entry is engaged, unknown, or unreadable. A named action with no `@` is
  denied when jurisdictions are non-empty. `forbidden_actions` compares the
  canonical name. Emergency-stop standing is durable. (#879)
- A denied receipt emit that has a finality store signs the trust receipt,
  links it to the previous receipt, stores it, and anchors EXOCHAIN finality
  with outcome `Denied`. The HTTP response is 200. A registry persist failure
  returns 500, stores no receipt, and writes no finality node. A finality
  failure after the registry write returns 500, rolls that write back, and
  does not claim a receipt. A denial with no finality store stays HTTP 403
  and stores no receipt. When an external timestamp authority is required and
  unconfigured, emit returns 503 before signing. Replaying a stored Allow
  commitment after revocation or expiry stays HTTP 403, keeps that Allow
  receipt, and does not advance finality. Allow anchoring is unchanged. LYNK
  receipt emit uses the same deny store-then-anchor path. LYNK response
  attestation still requires Allow. (#885)
- Locks `quinn` `0.11.12`, `quinn-proto` `0.11.19`, `rustls` `0.23.46`,
  `rustls-webpki` `0.103.16`, and `webpki-roots` `1.0.10` in the workspace
  lock. The guest lock moves `rustls`, `rustls-webpki`, and `webpki-roots` to
  those same releases. These are the patched floors for the eleven Gate 6 and
  Gate 7 advisories. `webpki-roots` `0.26.11` stays as the unaffected
  compatibility crate beside `1.0.10`. `exochain-node` and the `exochain-sdk`
  `http-client` feature publish exact floors `=0.23.46`, `=0.103.16`,
  `=1.0.10`, and `=0.11.19` so a crates.io user does not inherit only this
  workspace lock. The pin guard rejects `rustls` from `0.21.0` below
  `0.23.46`, `rustls-webpki` below `0.103.16`, and `webpki-roots` `1.x` below
  `1.0.10`, including the guest lock. The audit ignore list is unchanged.
  (#888)
- An Allow receipt commits its SQLite anchor before the registry file is
  installed, and that anchor is keyed by the receipt `validator_did`. A failed
  anchor `COMMIT` leaves the previous registry file. A failed file install
  after `COMMIT` can leave the anchor without the new Allow file. A
  non-terminal unanchored Allow is re-anchored in place. If that re-anchor
  cannot commit, the receipt stays, `GET` returns 503, and list hides it. LYNK
  Allow attestation is signed after the Allow commitment is staged and before
  the registry and anchor become durable. A failed attestation leaves no new
  receipt and no anchor. A durable registry with no finality store fails
  closed. Reversal stays deferred. (#870)
- Workspace `tokio` moves from `1.50.0` to `1.51.6` for `RUSTSEC-2026-0386`.
  The root lock moves `tokio-macros` to `2.7.2`, `libc` to `0.2.191`, and
  `mio` to `1.2.4`, and adds `syn` `3.0.9` on the `tokio-macros` edge. The
  guest lock moves `tokio` and `tokio-macros` to those same releases.

### Release / CI

- Aligns the 32 publishable Rust crates, standalone CGR packages, 158 exact
  first-party dependency pins, Rust locks, SDKs, WASM, and LLM proxy at
  `0.3.1`.
- The release SBOM gate pins reviewed corpus `0.3.1` and digest
  `bfdc60be921b496aba295f5df1fbfb7296bb02c3b056bcc6bd8cf44161c50152` from
  cargo-cyclonedx 0.5.9 on this tree. The version check and the exact digest
  check both stay. This does not publish an SBOM.

## [0.2.7] - 2026-10-08

Published GitHub Release `v0.2.7` (release id `400420101`, published
`2026-10-08T17:28:52Z`). A registry observation at `2026-10-09T00:42:24Z` found
`0.2.7` as the newest version of the 32 publishable Rust crates, npm
`@exochain/sdk`, `@exochain/exochain-wasm`, and `@exochain/llm-proxy`, and PyPI
`exochain`. The reviewed crates.io and npm inventory is
`governance/releases/published-release-snapshot.json`. PyPI is outside that
snapshot schema and is recorded here.

This is a beta (`0.x`) library release, not general availability. The release
notes state that native archives contain 29 legacy `libexo_*.rlib` libraries
each, not server executables, and that no runtime deployment is claimed. The
signed `v0.2.6` tag and its source remain historical evidence. A signed tag
identifies source; the publication snapshot records publication.

### Release / CI

- Aligns the 32 publishable Rust crates, standalone CGR packages, 158 exact
  first-party dependency pins, Rust locks, SDKs, WASM, and LLM proxy at `0.2.7`,
  without upgrading third-party dependencies.
- Keeps signed-tag existence separate from publication evidence. The reviewed
  snapshot, not the tag alone, is the publication record.

## [0.2.6] - 2026-08-28 (release candidate; unpublished)

Security-remediation candidate for code-review run 4. This source state is not
a tag, GitHub Release, registry publication, deployment, or v0.3.0 close.

### Security / Correctness

- Refuses unaudited proof verification and bare mutation authorization paths;
  preserves constitutional fail-closed enforcement at core and adapter ingress.
- Uses checked deterministic arithmetic for financial, metering, reconciliation,
  timestamp, and state-machine boundaries.
- Removes raw secret extraction and serialization, zeroizes transient secret
  carriers, and uses one fail-closed cross-platform private-file boundary.
- Bounds imported evidence, local snapshots, external timestamp responses,
  coordination work, and primitive WASM inputs before allocation.
- Redacts external internal-error responses, replaces panicking database row
  decoding, percent-encodes SDK request components, and aligns collision-resistant
  decision identifiers across Rust, TypeScript, and Python. For title,
  description, and proposer strings accepted by all three SDKs, Rust, TypeScript,
  and Python `DecisionBuilder` use full BLAKE3 over the same canonical CBOR v2
  decision frame.
- Keeps LiveSafe remediation in its adjacent, proprietary validation lane with
  `public_claims_allowed: false` unchanged.

### Release / CI

- Aligns the 32 publishable Rust crates, standalone CGR packages, 158 exact
  first-party dependency pins, Rust locks, SDKs, WASM, and LLM proxy at `0.2.6`.
- Binds dry-run artifacts to the workflow-dispatch commit. Live publication also
  requires an annotated signed `v0.2.6` tag whose verified peeled commit is that
  same clean checked-out commit.
- Extends release guards to reject duplicate YAML keys, mutable tag/ref
  recomputation, signed-tag deletion or retargeting between jobs,
  source/version skew, dirty Cargo publication, missing checkout permissions,
  hidden index flags, and lockfile drift. Every final boundary rebinds trusted
  inputs at step scope, neutralizes shell-startup injection, and executes guard
  blobs from the immutable dispatch commit with Git replacement objects
  disabled. Release shells run in privileged, profile-free mode and the guards
  reject inherited shell functions. They also scrub persisted Git repository,
  index, object, and configuration controls, resolve Git from the system
  utility path, anchor source inspection to `GITHUB_WORKSPACE`, and disable
  fsmonitor and untracked-cache shortcuts. Live tag identity is queried from a
  fresh directory outside the checkout, using an empty inherited environment,
  disabled global/system Git configuration, the validated GitHub repository
  endpoint, and the exact tag-object and peeled-commit refs; checkout remotes
  and local URL rewrites are never consulted. The signing keyring admits
  exactly the configured primary and its subkeys, and the actual tag signer's
  primary fingerprint must match it. Source and live tag identity are rechecked
  at the final safe point before every release artifact or publication side
  effect.

## [0.2.4] - 2026-08-17

Release candidate for the authorization stack. Not an evidence-grade /
v0.3.0 close. See `governance/releases/v0.2.4/RC.md`.

### Security / Correctness

- PDP decides Allow / Deny / Challenge. Missing bound payment evidence is
  Challenge (402), not Deny (403). A payment hash never outranks deny.
- x402 `/verify` accepts only a non-zero payment-evidence hash. Header
  presence (`PAYMENT-SIGNATURE`) is never paid.
- AVC receipts can record `payment_evidence_hash` without changing legacy
  signing payloads. `validate_avc` still does not emit payment 402.
- `ml-dsa` no longer enables default `pkcs8`, so `exochain-core` can build
  from crates.io (issue #812).
- Non-dry-run publication now requires two independent GitHub environments
  (`release` and `release-second`) instead of one one-of reviewer list.
- Combinator reduction emits a sealed CGR trace. Holon steps record it and
  `HolonActionVerified` / `CgrProofIssued` events. Evidence bundles carry
  the program and replay it. MCP `exochain_verify_cgr_proof` refuses
  hash-only claims and verifies combinator replay.
- Optional RISC Zero execution receipts: a CGR guest plus server-side
  prover; `ProofEnvelope::verify` calls vendored `Receipt::verify`. The
  registry stays `PendingExternalReview` until external review lands.

### Out of scope for 0.2.4

- VCG-001 `ProductionReviewed` / Groth16 on-chain receipt wrap
- Evidence-grade / Article 26 legal certification (#813)

## [0.2.3] - 2026-07-14

### Security / Correctness

- Standardized private 0dentity reads on owner-session verification while
  preserving signed writes, cryptographic attestations, and documented DID
  binding across the node, SDK, and fabric boundary.
- Bound SDK, Holon, and MCP action provenance to the submitting actor signer,
  failing closed when an independent actor key cannot be resolved safely.
- Enforced the canonical five-link authority-chain depth in gatekeeper core and
  reused that core limit at the MCP adapter boundary.
- Replaced the GraphQL runtime's single state mutex with deterministic indexed
  reader/writer state while preserving authenticated adjudication and
  fail-closed mutations.
- Denied unknown CyberMedica governed actions and rejected caller-forged
  LiveSafe public-output permits that lack runtime-adapter transport provenance.
- Hardened CommandBase determinism, secrets, uploads, webhooks, and receipt
  boundaries without promoting its adjacent heuristic records into EXOCHAIN
  constitutional authority.
- Constrained LiveSafe demo preview hosts and API-key provenance, verified the
  demo WASM adapter, and removed unsupported EXOCHAIN trust language from
  proprietary demo surfaces.

### Commercial Licensing

- Restricted Apache-2.0 licensing to EXOCHAIN core primitives. Decision Forum
  product, LegalDyne, CyberMedica, LiveSafe, and CrossChecked require commercial
  terms tracked through EXOCHAIN `Licensure` bailments,
  `exo-economy-use-event-v1` usage accounting, and settlement. The
  Apache-licensed `crates/decision-forum` primitive remains distinct from the
  proprietary Decision Forum product.

### Release / CI / Documentation

- Removed the README Rust LOC metric and its constitutional assertions while
  retaining the backward-compatible `repo_truth.sh --json` `rust_loc`
  diagnostic.
- Replaced drifting Cursor Cloud crate/test counts with manifest-derived
  commands and validated the documented PostgreSQL cluster commands.
- Aligned publishable crate documentation metadata with crate-specific docs.rs
  URLs and strengthened packaging verification.
- Reconciled every frozen local and remote branch ref through the dated 0.2.3
  execution ledger without deleting branches or the explicit
  `refuted-do-not-merge/*` tags.

## [0.2.2] - 2026-07-10

### Security / Correctness

- Restored pre-LYNK schema-v1 extended AVC receipts through a durable-load-only
  compatibility path that verifies signatures against the exact historical
  bytes matching each stored content ID. Current receipt generation, public ID
  verification, live writes, LYNK receipts, and unsupported schemas remain on
  the canonical fail-closed path.
- Hardened LiveSafe Railway promotions to validate a full lowercase commit SHA
  reachable from `origin/main` before target checkout, bind deployment audit
  messages to that validated SHA, and expose each Railway token only to its
  deploy and smoke steps.
- Updated LiveSafe's direct and transitive dependency set to resolve all npm
  audit findings, including current Axios, React Router, Vite, PostCSS,
  Nodemailer, UUID, and Multer lines. The canonical LiveSafe quality gate now
  audits the root, client, responder, and server package locks at low severity.

### Licensing

- Applied the LiveSafe proprietary license boundary to the `cybermedica/`
  subtree, replaced residual Apache file grants in both proprietary subtrees,
  marked every package root `UNLICENSED`, excluded both subtrees from the
  Apache header utility, and added a CI boundary guard.

### Release / CI

- Aligned Rust workspace, path dependencies, SDK protocol constants, Python,
  npm, WASM, generated SDK artifacts, and lockfiles at stable `v0.2.2`.
- Bundled the repository Apache-2.0 license in the TypeScript SDK and LYNK npm
  candidates, with repository and release-workflow guards that prevent
  license-less package tarballs.
- Corrected release documentation to match dry-run behavior and GitHub's
  one-of environment-reviewer semantics; repository protection settings remain
  external evidence that must be verified before a live release.
- Reclaimed runner disk before scoped tarpaulin coverage so the required
  coverage gate can complete without exhausting the hosted runner filesystem.

## [0.2.1-beta] - 2026-07-08

### Added

- LYNK Protocol receipt evidence and adapter packaging for receipted LLM and
  MCP usage, including release artifacts for the `@exochain/llm-proxy` npm
  package.
- Coverage-first LYNK documentation, public-site discovery copy, privacy guards,
  and future-wave OpenAI/MCP/Anthropic/API/SDK baseline tests.

### Release

- Workspace, Rust SDK, TypeScript SDK, Python SDK, WASM package, and LYNK proxy
  package metadata are aligned for `v0.2.1-beta`.
- The governed release workflow now verifies and publishes both
  `@exochain/exochain-wasm` and `@exochain/llm-proxy` with npm provenance.

## [0.2.0-beta] - 2026-06-30

### Production Proof

- AVC production emit/readback proof is documented for issue `#713`: 64/64
  listed receipts read back with `ExternalTimestampAuthority` and RFC 3161
  proof, with 27 trust-anchor receipts split into 18 `signer_spki` and
  9 `issuing_ca_spki` anchors.
- DAG DB production readiness is documented through the active `/ready`
  runtime state and production DB integration gates.

### Release

- Workspace, Rust SDK, TypeScript SDK, Python SDK, and WASM package release
  metadata are aligned for `v0.2.0-beta`.
- CI Gate 9 now rejects release-version skew across first-party package
  metadata and cross-SDK `PROTOCOL_VERSION` constants.

### Security / Correctness

Driven by the 2026-04-19 full-repo review
([docs/audit/REVIEW-2026-04-19.md](docs/audit/REVIEW-2026-04-19.md));
follow-up identifiers below are the plan's A-NN items.

- **Node runs non-root in Docker** (A-040): root `Dockerfile` now creates
  an unprivileged `exochain` user, installs `gosu`, and chowns the data
  volume on first boot before stepping down. Adds `HEALTHCHECK` probing
  the effective API port and uses exec-form `ENTRYPOINT`.
- **Secrets moved behind fail-fast env vars** (A-043): `docker-compose.yml`
  no longer carries hardcoded `exochain_dev` / `*-dev-secret`; every
  secret is now `${VAR:?message}`-guarded and a missing `.env` fails
  with a clear error.
- **MCP input validation** (A-020): `tools/call` now validates params
  against each tool's registered JSON Schema before dispatch. Schema
  violations return JSON-RPC `INVALID_PARAMS (-32602)` rather than
  silently reaching the tool body with an empty-defaulted field.
- **Gateway body cap** (A-022): 1 MiB `DefaultBodyLimit` on every route.
- **Web XSS hardened** (A-030/031/032): Council AI panel HTML-escapes
  message content before applying markdown regex; dev-bypass is
  double-guarded behind `VITE_ALLOW_DEV_BYPASS=true` and dropped from
  production bundles by Vite DCE; CSP meta added.
- **CSRF double-submit client** (A-082): fetchJson reads the
  `XSRF-TOKEN` cookie and echoes it as `X-CSRF-Token` on mutating
  requests. Server-side enforcement is a separate follow-up.
- **Consensus scoring clamped** (A-010): `calculate_panel_confidence`
  now clamps `models_agreeing` to `total_models` and caps the speed
  sub-score numerator so out-of-range inputs cannot produce a score
  above 10000 bps. Added property tests.
- **Signature roundtrip returns `Result`** (A-011/012): `exo-dag`
  Postgres store no longer silently substitutes `Signature::Empty` on
  decode failure, and all lossy `as` casts for timestamps / heights
  are replaced with checked `try_into`.
- **Explicit shutdown phases** (A-070): exo-node logs HTTP-drain →
  subsystem-stop → shutdown-complete and adds a 500ms task-drain
  window. Full per-task CancellationToken plumbing is tracked as a
  follow-up.
- **Global concurrency ceiling** (A-071): gateway adds
  `ConcurrencyLimitLayer(1024)` as admission control.
- **Python `TransportError` carries status + body** (A-061); Python
  `HttpTransport.timeout` accepts `httpx.Timeout` for per-phase control.
- **Python SDK ships `py.typed`** (A-063); all three SDKs expose a
  matching `PROTOCOL_VERSION` constant (A-066).
- **Orphan Rust modules removed**: deleted undeclared top-level Rust files
  that were not compiled or tested (`exo-core/src/event.rs`,
  `exo-dag/src/proof.rs`, `exo-gatekeeper/src/proof.rs`,
  `exo-governance/src/{anchor,decision,emergency}.rs`, and
  `exo-identity/src/key.rs`). Current functionality lives in the declared
  `events`, `mmr`, `kernel`/`invariants`, `decision-forum`,
  `did_verification`, and `key_management` surfaces.

### CI

- **GAP stub hygiene** (A-102): CI Gate 9 fails on any `STUB.*GAP-0NN`
  marker in code so a closed GAP can never leave a stub behind.
- **Rust module hygiene**: CI Gate 9 now runs
  `tools/test_no_orphan_rust_modules.sh` to reject undeclared
  top-level `crates/*/src/*.rs` files.

### Docs

- `SECURITY.md` now points to GitHub Private Security Advisory as the
  primary disclosure channel (A-093); the `security@exochain.org`
  fallback remains documented.
- `CONTRIBUTING.md` cross-links to `docs/guides/DEPLOYMENT.md` for
  post-merge shipping guidance (A-107).
- Doc-rot sweep: `spec v2.1` references updated to `v2.2` in
  `docs/guides/constitutional-model.md` and
  `docs/guides/architecture-overview.md` (A-104).

### ⚠ BREAKING

- **DID derivation canonicalized to BLAKE3 across all SDKs** (A-050):
  the TypeScript and Python SDKs previously used SHA-256(pubkey)[:8]
  while the Rust SDK used BLAKE3(pubkey)[:8]; identical keypairs
  yielded different DIDs per language. All three now derive via
  BLAKE3 and share a fixture file at
  `tests/fixtures/did-derivation.json`. Applications that persisted
  locally-generated DIDs from the old TS/Python SDKs must migrate.
  TS SDK adds `@noble/hashes` dep; Python SDK adds `blake3>=0.4.1` dep.

## [0.1.0-beta] - 2026-04-10

Promotes alpha to beta. The WASM CGR Kernel is now fully operational, all 7
ExoForge health checks pass green, and the CQI self-improvement loop runs
end-to-end through council governance.

### Fixed
- **WASM kernel loading** — `getKernel()` used a wrong relative path (`../../packages/...` resolved to `command-base/packages/` instead of repo root). Switched to `@exochain/exochain-wasm` npm package resolution. All 163 exported functions from 14 Rust governance crates now load correctly.
- **TNC enforcement health check** — rewrote to use `wasm_create_decision()` with correct `DecisionObject` and `TncFlags` field names matching the Rust structs.
- **Governance receipt `action` NOT NULL constraint** — fixed in 5 locations: `exoforge.js`, `exoforge-bridge.js`, `cqi-orchestrator.js`, `governance.js` (createReceipt + backfill).
- **Auth module WASM path** — `auth.js` had the same wrong relative path; fixed to npm package resolution.

### Added
- **Constitutional invariants seeding** — 10 invariants (INV-001 through INV-010) seeded on startup, mapping 1:1 to `wasm_enforce_tnc_01`–`wasm_enforce_tnc_10`. INV-010 (AI Ceiling Respected) added as new invariant with formal spec.
- **ExoForge dashboard** — first-class page in CommandBase with 5 panels: health status, implementation queue, solutions builder, CQI self-improvement loop, and Syntaxis workflow templates.
- **CQI self-improvement pipeline** — 7-node pipeline (collect → analyze → propose → council-review → exoforge-dispatch → verify → deploy) with ExoForge bridge integration.
- **Syntaxis solution templates** — 7 built-in templates across 5 categories (governance, development, maintenance, security, infrastructure).

### Health Check Status
All 7 checks healthy (score: 1.0): kernel availability, TNC enforcement, workflow stages (14), audit chain, receipt chain, invariant coverage (10/10), ExoForge cycle.

## [0.1.0-alpha] - 2026-03-30

First tagged pre-release of EXOCHAIN.  All 15 workspace crates compile and pass
the 11-gate CI pipeline.  The gateway REST/GraphQL layer is feature-in-progress
(see Known Limitations below).

### Architecture — 16 Crates

| Crate | Role |
|---|---|
| `exo-core` | HLC timestamps, CBOR canonical serialization, determinism primitives |
| `exo-identity` | Ed25519 + ML-DSA DIDs, key registry, PACE authentication |
| `exo-consent` | Consent records, revocation, audit trail |
| `exo-authority` | Delegated authority chains, scope enforcement |
| `exo-gatekeeper` | Policy enforcement point — consent × authority × governance |
| `exo-governance` | Constitutional rules, quorum voting, amendment lifecycle |
| `exo-escalation` | Multi-stage escalation workflows with timeout handling |
| `exo-legal` | Legal instrument storage and lifecycle |
| `exo-dag` | Append-only deterministic DAG for event sourcing |
| `exo-proofs` | Zero-knowledge proofs and commitment schemes |
| `exo-api` | Shared API types, GraphQL schema definitions |
| `exo-gateway` | HTTP gateway — REST + GraphQL; DID auth middleware (in progress) |
| `exo-tenant` | Multi-tenant isolation and lifecycle management |
| `decision-forum` | Deliberative voting forum with ranked-choice support |
| `exochain-wasm` | WebAssembly bindings for Node.js (wraps 13 crates) |

### Added
- 15 Rust crates implementing the EXOCHAIN constitutional trust fabric
- 1,116+ library tests with 0 failures
- 11-gate CI pipeline (build, test, coverage, lint, format, audit, deny, doc, hygiene, SBOM, machete)
- CycloneDX SBOM (JSON) generated per CI run and attached as build artifact
- SLSA Level 2 build provenance attestation in `release.yml` via Sigstore/Rekor
- `cargo-machete` gate detecting unused workspace dependencies
- Demo platform: 7 Node.js microservices + React widget-grid UI + WASM bridge
- ExoForge integration: 7 Archon commands, 4 DAG workflows, GitHub Issues triage
- GitHub Issue templates (bug report, feature request) with ExoForge auto-triage
- CODEOWNERS mapping code areas to council panel reviewers
- Feedback API endpoints: `/api/feedback`, `/api/backlog`, `/api/backlog/vote`, `/api/backlog/status`
- SECURITY.md, CHANGELOG.md, VERSIONING.md, SUPPORT.md
- Licensing position document (docs/legal/LICENSING-POSITION.md)
- Repository truth baseline (docs/audit/REPO-TRUTH-BASELINE.md)
- Truth generation utility (tools/repo_truth.sh)
- National AI Policy Framework crosswalk (docs/policy/)
- `HybridKeyStore` (`exo-identity`) — Ed25519 + ML-DSA-65 keypair bundle lifecycle (create/rotate/revoke) for PQ-hardened DID keys
- `HybridVerificationMethod` (`exo-identity`) — strict AND verification enforcing both Ed25519 and ML-DSA-65 signatures; closes silent downgrade path (EXOCHAIN-REM-005)
- FIPS 204 KAT integration tests + proptests in `exo-core` covering ML-DSA-65 round-trip, determinism, hybrid strict-AND, and normative byte lengths

### Fixed
- License inconsistency: Cargo.toml declared AGPL-3.0 while LICENSE file was Apache-2.0 (resolved to Apache-2.0)
- Gateway API feedback endpoints were unreachable dead code (placed after 404 catch-all)
- `exo-gateway` binary referenced unimplemented functions (replaced with placeholder)
- `exo-dag` benchmark referenced removed API types (disabled with explanation)
- `exo-api` schema test referenced unimplemented GraphQL (disabled with explanation)
- `exo-identity` LiveSafe integration test referenced refactored PACE API (disabled with explanation)
- All clippy warnings resolved across workspace (as_conversions, expect_used, div_ceil, digit grouping, etc.)
- Format issues resolved (`cargo +nightly fmt --all -- --check` passes)
- CI clippy gate split: strict `-D warnings` for production code, allow expect/unwrap in test code
- Removed stale `--ignore RUSTSEC-2023-0071` from `cargo audit` CI step; dependency graph confirmed clean (sqlx `mysql` feature not enabled)
- EXOCHAIN-REM-005: silent Ed25519-only downgrade when hybrid verification methods are expected — `HybridVerificationMethod::verify` now enforces strict AND semantics via `crypto::verify_hybrid`

### Removed
- Tracked `node_modules/` directory (~200 files) from git
- Tracked `__pycache__/` directories from git
- Tracked `web/dist/` build artifacts from git
- Dead `to_json_string` function from WASM serde bridge

### Changed
- README rewritten with three-layer structure: Verified Today / Supported by Design / Roadmap
- Numeric claims updated to match actual counts (16 crates, 148 files, ~31K LOC)
- Governance claims downgraded from "all complete" to specific counts with statuses
- docs/INDEX.md updated to reference all documentation including demo, ExoForge, CI/CD
- CONTRIBUTING.md updated with ExoForge self-improvement workflow
- .gitignore hardened for __pycache__, web/dist/, .env files

### Known Limitations

- **`exo-gateway` is in active development** — DID-authenticated REST routes and
  GraphQL resolvers are being implemented; full integration tests are pending.
  Do not use the gateway in production in this alpha.
- **`exochain-wasm` Node.js bindings** have not been published to npm; the WASM
  build is tested locally only.
- **Coverage gate** requires `cargo-tarpaulin` with the `llvm` engine; Windows
  CI is not yet supported.
- **crates.io publish** is gated behind `CARGO_REGISTRY_TOKEN`; crates are not
  yet published for this alpha release.
- **Post-quantum signatures** (`ml-dsa`) use release-candidate crate
  `ml-dsa = 0.1.0-rc.7`; the stable 0.1.0 release is not yet available.
