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

# EXOCHAIN v2.2

> **Trust Fabric for the Digital Economy**
>
> *Spec Revision 2.2 — Green-Field Implementation*

EXOCHAIN is a verifiable, privacy-preserving substrate enabling secure identity adjudication, data sovereignty, and deterministic finality. Built in Rust with absolute determinism, constitutional governance, and post-quantum readiness.

## Repo Status

> Run `bash tools/repo_truth.sh` to regenerate native repository facts from source.
> Capture each workspace test inventory on its named platform; one native run
> does not measure the other platform.
> Git tags are not publication evidence. The publication row is a dated provider
> observation; CI checks its consistency, not the current state of registries.
>
> The crate count includes `exo-root`, `exo-catapult`, `exo-consensus`,
> `exo-messaging`, `exochain-sdk`, `exo-avc`, `exo-economy`, and `exo-pdp`.

| Metric | Value | Source |
|--------|-------|--------|
| Rust crates | 33 | `cargo metadata --no-deps --format-version 1` |
| Rust source files | 520 | `git ls-files 'crates/**/*.rs'` |
| Workspace tests (Linux) | 6,830 listed | Measured with `cargo test --workspace -- --list` on this head |
| Workspace tests (macOS) | 6,834 listed | Linux inventory plus four `target_os = "macos"` tests in `crates/exo-node/src/private_file.rs` |
| CI quality gates | 24 | `.github/workflows/ci.yml` numbered gates; required aggregator is separate |
| Last verified published release | `v0.2.7` (observed `2026-10-09T00:42:24Z`; packages listed in snapshot) | [Publication snapshot](governance/releases/published-release-snapshot.json) |
| License | Apache-2.0 for EXOCHAIN core primitives; commercial terms for Decision Forum, LegalDyne, CyberMedica, LiveSafe, and CrossChecked products | `governance/commercial-product-licensing.json`; product license files where present |
| Live node health | Not inferred from repository state; verify each target at deploy or release time | `tools/verify_live_node_claim.sh` |

`0.2.7` is a published **beta** library release, not general availability. While the version is `0.x`, the public API may change between minor versions. The normative specification is **v2.2** (`EXOCHAIN_Specification_v2.2.pdf`, [ADR-001](docs/adr/ADR-001-authority-of-text.md)). `EXOCHAIN-FABRIC-PLATFORM.md` is the v2.1 engineering elaboration and is subordinate to that specification. This repository does not contain a v2.3 specification.

The `v0.2.7` GitHub Release states that each native archive contains 29 legacy `libexo_*.rlib` libraries, not server executables, and it claims no runtime deployment. Default-off `unaudited-*` features, plus `conformance-test-root`, are the current source boundary for unaudited surfaces. `GAP-REGISTRY.md` remains the gap ledger; its header still records the 2026-07-02 `v0.2.0-beta` snapshot and is not the 0.2.7 publication record. Public status is rendered from `crates/exo-node/src/public-status.json` at `/status` on the website and on the node.

### What is verified today

- **Workspace test inventories are platform-specific**: the Linux count above was measured with `cargo test --workspace -- --list` on this head. The macOS count is that Linux count plus the four `target_os = "macos"` tests in `crates/exo-node/src/private_file.rs`. `tools/test_repo_truth.sh` checks the native platform's actual listed count against its README row and fails CI on a mismatch. macOS includes additional ACL-specific tests; debug and release inventories can differ.
- **Build succeeds** for all library crates, binaries, tests, and benchmarks
- **Clippy clean** under `-D warnings` for all workspace targets
- **Format clean** under `cargo +nightly-2026-09-21 fmt --all -- --check`
- **24 numbered CI quality gates** plus the required "All Constitutional Gates" aggregator are defined; workflow runs report their status, while merge enforcement depends on current GitHub ruleset or branch-protection settings
- **Five Gate 9 scan checks fail when their scan cannot complete**: the GAP stub check in `tools/test_gap_stub_ci_guard.sh`, the action pin check in `tools/test_github_actions_pinned.sh`, the package selector check in `tools/test_cratesio_release_packaging.sh`, the stale module reference check in `tools/test_no_orphan_rust_modules.sh` and the prompt overclaim check in `tools/test_agent_prompt_boundaries.sh` fail, naming the root, when a scan root is missing, and fail when the scanner returns anything other than "match" or "no match". The package selector and prompt overclaim checks read the committed tree of the checked-out commit with `git grep`, not the files on disk, and also fail if the scanner prints any diagnostic or its diagnostics cannot be captured. The GAP stub and stale module reference checks still read the files on disk. This covers only these five checks: other searches in the same scripts, such as the workflow output search in `tools/test_agent_prompt_boundaries.sh`, are unchanged, so a green Gate 9 does not show that every search completed.
- **Traceability matrix** maps 120 requirements — see `governance/traceability_matrix.md`
- **Threat model** covers 17 threats tracked: 17 implemented, 0 partial, 0 planned — see `governance/threat_matrix.md`
- **Constitutional invariants** are enforced in the tested gatekeeper and decision-forum adjudication paths
- **No floating-point arithmetic** — denied workspace-wide via `#[deny(clippy::float_arithmetic)]`
- **Post-Quantum signatures** — NIST FIPS 204 ML-DSA-65 (CRYSTALS-Dilithium) via `ml-dsa` 0.1.0-rc.7, fully wired in `Signature::PostQuantum` and `Signature::Hybrid` with deterministic signing, tamper-rejection tests, proptest roundtrip coverage, and RUSTSEC-2025-0144 patch

### What is supported by design but not yet production-hardened

- **Scoped 90% coverage threshold** — configured in CI via cargo-tarpaulin and `tarpaulin.toml`; the default coverage gate explicitly excludes runtime adapters, WASM bridge bindings, and proof modules
- **exo-gateway binary** — operational HTTP server with 30 endpoints (REST and health probes) plus GraphQL; production hardening ongoing
- **GraphQL API** — types and schema definitions exist in `exo-api`; async runtime integration pending
- **exo-dag benchmark** — disabled; needs rewrite against current API

### In Progress

- Continuous governance monitoring via ExoForge — schema, API, threat model, and traceability complete (EXOCHAIN-REM-009); ExoForge scheduled trigger and React health dashboard pending

### Roadmap / Planned

- Next governed release through the signed-tag, approval, publication, SBOM, and attestation workflow in `.github/workflows/release.yml`
- CycloneDX SBOM generation and SLSA supply-chain attestation are configured in CI/release workflows; published release artifacts are not claimed until a GitHub Release exists
- Agent passport API and trust receipt endpoints on exo-node
- National AI Policy Framework compliance extensions

## Autonomous Volition Credentials and the zero-priced economy

EXOCHAIN now ships two additional core crates:

- [`crates/exo-avc`](crates/exo-avc/) — **AVC** (Autonomous Volition
  Credential) is a portable, signed, machine-verifiable credential that
  declares what an autonomous actor is authorized to pursue before it
  acts. Validation is fail-closed and deterministic. Delegation
  strictly narrows scope. See [`docs/avc/README.md`](docs/avc/README.md).
- [`crates/exo-economy`](crates/exo-economy/) — the custody-native
  settlement scaffold. Quotes, settlements, revenue-share lines, and
  hash-chained settlement receipts run end-to-end. The launch policy
  resolves every active price to **zero** with an explicit
  `ZeroFeeReason`, so trust is never paywalled. See
  [`docs/economy/README.md`](docs/economy/README.md).

The two layers are **independent**: AVC validity does not consult
pricing or settlement state, and the economy layer never gates trust on
payment availability. Future governance amendments can switch nonzero
pricing on by policy without modifying AVC validation.

The repository also contains the **EXOCHAIN LYNK Protocol** package at
[`packages/exochain-llm-proxy`](packages/exochain-llm-proxy/). LYNK is a
core runtime adapter for receipted LLM and MCP usage: OpenAI Responses, OpenAI
Chat Completions, and MCP `tools/call` are wrapped in signed AVC evidence and
`POST /api/v1/avc/llm-usage/receipts/emit`. Production callers fail closed:
provider output is withheld when receipt emission returns `receipt_pending`.
Package release readiness depends on the coverage-first Task 8 gates recorded in
[`docs/superpowers/lynk-coverage-evidence-2026-07-08.md`](docs/superpowers/lynk-coverage-evidence-2026-07-08.md)
and planned in
[`docs/superpowers/plans/2026-07-08-llm-usage-receipt-extensions.md`](docs/superpowers/plans/2026-07-08-llm-usage-receipt-extensions.md).

HonorGood and Apex Velocity Catalyst Mission Economics now live in
`exo-economy` as core provenance and settlement primitives: Missions,
Contribution Receipts, Legacy Receipts, Value Contribution Nodes,
Offers, Acceptances, Bailment Wrappers, Rulesets, and Mission
Settlements. `exo-node` records these objects through `/api/v1/economy/*`
with durable canonical-CBOR storage and `EconomyRecordAnchor` hash links.
The Rust SDK, TypeScript SDK, and WASM bridge expose stable core economy
types/routes/anchor helpers. CommandBase is the cockpit adapter; ExoForge
is the factory adapter; EXOCHAIN core remains the settlement authority.
Canonical docs are under
[`docs/honorgood/HONOR_GOOD_COMPACT.md`](docs/honorgood/HONOR_GOOD_COMPACT.md)
and
[`docs/economy/AVC_MISSION_ECONOMICS_COMPACT.md`](docs/economy/AVC_MISSION_ECONOMICS_COMPACT.md).
Here `exo-avc` remains Autonomous Volition Credential; Apex Velocity
Catalyst is named explicitly.

### Offline receipt verification

Export a v2 bundle from the node's receipt proof endpoint and run
`cargo run --locked --offline -p exochain-verify --example verify_bundle -- receipt-bundle.json trust.json`.
Use an independently obtained validator and agent key bundle, TSA signer or
issuing-CA SPKI pin, expected chain ID and optional signed checkpoint. The
validator signature authenticates the stored decision and reasons. The
subject signature authenticates the submitted action. The proof establishes
historical inclusion under the presented head, or inclusion under a matching
caller-pinned head. When the RFC 3161 token declares accuracy, the CLI reports
**action evidence existed by** as the nominal genTime plus declared accuracy,
rounded up to a millisecond. When the token omits accuracy, the CLI reports
**upper bound unknown** and labels the authenticated genTime as nominal.
**Subject-declared time** comes from the signed action. Full verification
supports v2 bundles with subject attestation and RFC 3161 evidence, including
Allow and Deny outcomes.
[Offline reviewer pack](crates/exo-verify/docs/rotation-review/README.md) ·
[Signing profile](crates/exo-verify/docs/signing-profile.md)

## Architecture

```
Layer 1: CGR Kernel         (Rust, 33 crates)
         Constitutional governance runtime — deterministic, no floats,
         production Ed25519/BLAKE3 cryptography, RISC Zero execution-receipt
         verify (not production-reviewed), plus unaudited pedagogical
         SNARK/STARK/ZKML skeletons, platform-specific listed workspace tests

Layer 2: WASM Bridge        (packages/exochain-wasm/)
         167 verified WASM exports covered by 183 bridge checks — Rust -> WebAssembly -> JavaScript

Layer 3: CommandBase.ai     (command-base/)
         Adjacent cockpit adapter for cognitiveplane.ai
         Control surfaces, GSD buttons, and governance receipts
         EXOCHAIN trust claims require a tested core API or verified adapter path
         Express/Node.js + SQLite + WebSocket

Layer 4: Decision Forum     (web/)
         Governance deliberation UI
         React/Vite — decisions, delegations, audit, constitution

Layer 5: ExoForge           (exoforge/)
         Governance triage, planning, validation, and monitoring tools
         Triage → Council-style heuristic review → Plan → Constitutional Validation
```

## The Five Axioms

1. **Identity Adjudication** — Decentralized identity with cryptographic proof, not administrative fiat.
2. **Data Sovereignty** — Data belongs to its subject; consent is explicit, revocable, and auditable.
3. **Deterministic Finality** — Every operation is reproducible and verifiable; no floating-point arithmetic permitted.
4. **Constitutional Governance** — System behavior is governed by the constitutional specification and draft CR-001 AEGIS/SYBIL framework pending council ratification.
5. **Authentic Plurality** — Sybil-resistant participation ensuring one-entity-one-voice integrity.

## Repository Structure

### DAG DB Runtime Adapter

This PR package uses upstream `exochain/exochain` as the substrate and adds DAG
DB as a graph-governed memory runtime adapter. Runtime ownership is split across
[`crates/exo-dag-db-api`](crates/exo-dag-db-api/),
[`crates/exo-dag-db-core`](crates/exo-dag-db-core/),
[`crates/exo-dag-db-graph`](crates/exo-dag-db-graph/),
[`crates/exo-dag-db-domain`](crates/exo-dag-db-domain/),
[`crates/exo-dag-db-retrieval`](crates/exo-dag-db-retrieval/),
[`crates/exo-dag-db-exchange`](crates/exo-dag-db-exchange/),
[`crates/exo-dag-db-postgres`](crates/exo-dag-db-postgres/), and
[`crates/exo-dag-db-lab`](crates/exo-dag-db-lab/), with shipped docs in
[`docs/dagdb`](docs/dagdb/). The upstream substrate should remain synchronized
with `exochain/exochain`; DAG DB bridge points live in `exo-api`, `exo-gateway`,
`exo-node`, and `exochain-sdk`.

The production REST runtime mounts exactly `POST /api/v1/dag-db/route`,
`POST /api/v1/dag-db/context-packet`, `POST /api/v1/dag-db/writeback`,
`POST /api/v1/dag-db/import`, and `POST /api/v1/dag-db/export`:
`exo-gateway` defaults compile the `production-db` path, and `exo-node` defaults
inherit that gateway feature set. Runtime database configuration remains
explicit; missing Postgres state, tenant authority, or write signatures fail
closed instead of fabricating persistence. The node MCP/SDK gateway proxy is a
separate feature-gated configured-proxy evidence path, not an additional mounted
REST surface.

#### Current `exo-dag-db` status

`exo-dag-db` is **deterministic, graph-governed cross-agent retention and recall
with measured context compression.** Agents draw bounded, citation-carrying
context packets selected by deterministic graph policies (placement classifier,
layer creation, integer-bp selection scoring) — never by agent judgment — and
write provenance-preserving memories back without loading the whole repository.
Narrow input-token compression probes measure roughly 95–99% reduction on the
selected slice. This is what the component is delivered to do.

`exo-dag-db` does **not** yet claim to be *cheaper AND better* than raw context —
the core thesis is measured and **not** met. The rigorous 12-task benchmark
(HEAD `a3279281`, 2026-06-14, blinded judge) records governed grounding `5,958`
bp, which **reaches but does not exceed** the `6,250` bp full-packet plateau;
cost-vs-neutral `0` bp (**FAIL** — governed input tokens dwarf the no-memory
arm); input-token savings vs raw `27.1%` (**FAIL** vs the `80%` floor); blinded
verdict `0-7-5` (governed won zero head-to-heads); and governed hallucinates more
than raw (`1,292` bp unsupported claims vs raw `542` bp). End-to-end dollar
savings are **not_calculable** (no provider billing receipts), and answer quality
is **at best a tie**. The thesis proof gate returns **not_accepted**.

The runtime activation claim is bounded to the governed gateway REST paths,
tenant-bound Postgres persistence, and configured node MCP/SDK gateway proxy
evidence described in
[`INTEGRATION.md`](INTEGRATION.md). Operator rollout sequencing, canary rollback,
and production observability are tracked in the DAG DB runtime activation runbook:
[`docs/dagdb/runtime-activation/rollback-canary-observability.md`](docs/dagdb/runtime-activation/rollback-canary-observability.md).
These runtime docs do not claim billing savings or thesis acceptance.

### Core Crates (23)

| Crate | Description |
|-------|-------------|
| `exo-core` | Cryptographic primitives (BLAKE3, Ed25519, post-quantum), Canonical CBOR, HLC |
| `exo-governance` | Constitutional governance engine, AEGIS framework, council process |
| `exo-gatekeeper` | TEE/Enclave interfaces, attestation verification, kernel invariants, holon, MCP |
| `exo-dag` | Directed Acyclic Graph engine, BFT consensus adapter, checkpointing, HLC |
| `exo-dag-db-*` | Split DAG DB and graph-governed agent memory runtime crates |
| `exo-gateway` | External gateway: REST, GraphQL, auth, health probes (30 enumerated REST endpoints plus GraphQL) |
| `exo-identity` | Decentralized Identity (DID), key management, Shamir secret sharing, vault |
| `exo-proofs` | SNARK, STARK, ZKML proof-system skeletons (unaudited, pedagogical — not production cryptography), verifier infrastructure |
| `exo-authority` | Authority delegation, role-based access, attestation chains |
| `exo-legal` | Legal compliance, audit admissibility, provenance tracking |
| `exo-consent` | Bailment contracts, consent policies, gatekeeper enforcement |
| `exo-escalation` | Escalation workflows, dispute resolution, threshold triggers |
| `exo-tenant` | Multi-tenancy isolation and tenant lifecycle management |
| `exo-api` | Public API surface and type exports |
| `decision-forum` | Governance application: council-driven decision making |
| `exochain-wasm` | WASM compilation target for browser/Node.js integration |
| `exo-node` | Distributed P2P node: BFT consensus, networking, governance API, live dashboard |
| `exo-catapult` | Franchise/NewCo spawn, budgets, goals, agents, receipts, and autonomous corporation scaffolding |
| `exo-messaging` | Encrypted messaging envelopes, death-trigger checks, and compose/open flows |
| `exo-consensus` | Multi-model consensus session, scoring, commitment, and report primitives |
| `exochain-sdk` | Rust SDK facade for identity, consent, authority, governance, and kernel calls |
| `exo-avc` | Autonomous Volition Credentials: signed scope, delegation, revocation, and validation |
| `exo-economy` | Custody-native zero-priced quote, settlement, HonorGood provenance, Mission economics, receipts, rulesets, and store primitives |

### Governance & Infrastructure

* **`governance/`** — Council resolutions, sub-agent charters, traceability matrices, quality gates
* **`docs/`** — Architecture, guides, council panel reports, proofs, reference documentation
* **`.github/workflows/`** — CI pipeline (24 numbered quality gates plus required aggregator), release workflow, ExoForge triage

## Governance & Compliance

This repository is managed under strict **Judicial Build Governance**. All contributions must align with `EXOCHAIN_Specification_v2.2.pdf`. CR-001 (AEGIS/SYBIL/Authentic Plurality) is **DRAFT — pending council ratification**.

### Key Governance Artifacts

* [Traceability Matrix](governance/traceability_matrix.md) — 120 requirements tracked
* [Threat Model](governance/threat_matrix.md) — 17 tracked: 17 implemented, 0 partial, 0 planned
* [Quality Gates](governance/quality_gates.md) — 24 numbered CI gates plus required aggregator
* [Sub-Agent Charters](governance/sub_agents.md) — 11 agent charters documented
* [Council Resolutions](governance/resolutions/INDEX.md) — CR-001 DRAFT
* [Tier-One Readiness Audit](docs/audit/TIER-ONE-READINESS-AUDIT.md) — capability model, gap analysis, exit checklist
* [Refactor Plan](governance/EXOCHAIN-REFACTOR-PLAN.md)

### Documentation

* [Architecture](docs/architecture/ARCHITECTURE.md)
* [Threat Model](docs/architecture/THREAT-MODEL.md)
* [Getting Started Guide](docs/guides/GETTING-STARTED.md)
* [ExoForge Integration](docs/guides/ARCHON-INTEGRATION.md)
* [Deployment Guide](docs/guides/DEPLOYMENT.md)
* [Crate Reference](docs/reference/CRATE-REFERENCE.md)
* [Constitutional Proofs](docs/proofs/CONSTITUTIONAL-PROOFS.md)
* [Council Panel Reports](docs/council/) — 5-panel assessment
* [Licensing Position](docs/legal/LICENSING-POSITION.md)
* [Repo Truth Baseline](docs/audit/REPO-TRUTH-BASELINE.md)

## Demo Platform

The `demo/` directory contains a full-stack governance-conditioned execution platform:

- **7 Node.js microservices** — Identity, consent, governance, decision-making, auditing, provenance, and API gateway
- **React web UI** — 12-column configurable drag-and-drop widget grid across 6 pages with context-sensitive AI help menus
- **Rust→WASM engine** — 45 exported governance functions compiled via wasm-pack
- **PostgreSQL** — Persistent governance state, audit trails, and provenance records

```bash
cd demo && npm install && npm run dev
# Web UI: http://localhost:5173
# API:    http://localhost:3000
```

See [demo/README.md](demo/README.md) for full setup instructions.

## ExoForge

[ExoForge](exoforge/) provides governance triage, planning, validation, and monitoring tools for ExoChain:

```
Widget AI Help → Feedback Ingestion → Triage → Council-Style Heuristic Review → Implementation Plan → Constitutional Validation
```

- **7 Archon commands** — Triage, council-style review, Syntaxis generation, PRD generation, implementation planning, bug-fix planning, constitutional validation
- **4 DAG workflows** — Self-improvement cycle, client onboarding, issue fixing, continuous governance monitoring
- **5×5 discipline matrix** — 5 council panels × 5 artifact properties (Storable, Diffable, Transferable, Auditable, Contestable)
- **GitHub Issues integration** — Issues labeled `exoforge:triage` automatically enter the self-improvement cycle

See [docs/guides/ARCHON-INTEGRATION.md](docs/guides/ARCHON-INTEGRATION.md) for setup and usage.

## Getting Started

### Prerequisites

* **Rust 1.94+** is the minimum supported compiler; install the exact CI validation compiler with `rustup toolchain install 1.98.1 --profile minimal --component clippy`.
* Clang (for crypto extensions)

### Build & Test

The commands below reproduce the pinned Rust 1.98.1 CI validation toolchain;
they do not establish Rust 1.99 compatibility. The formatter uses its separate
dated nightly toolchain.

```bash
# Build all crates
cargo +1.98.1 build --workspace --all-targets

# Run the workspace test gate
cargo +1.98.1 test --workspace

# Lint (strict — no warnings allowed)
cargo +1.98.1 clippy --workspace --all-targets -- -D warnings

# Format check
rustup toolchain install nightly-2026-09-21 --profile minimal --component rustfmt
cargo +nightly-2026-09-21 fmt --all -- --check

# Dependency policy (install the CI-pinned cargo-deny release first)
CI_CARGO_RETRY_ATTEMPTS=1 bash tools/ci_cargo_retry.sh cargo +1.98.1 install cargo-deny --version 0.19.2 --locked
cargo +1.98.1 deny --version # Must report cargo-deny 0.19.2
CARGO_NET_GIT_FETCH_WITH_CLI=false cargo +1.98.1 deny --log-level warn --manifest-path ./Cargo.toml --all-features check

# Regenerate truth baseline
bash tools/repo_truth.sh
```

### Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for the full judicial build workflow.

1. **Safety**: No PII on ledger. No admins. No floating-point arithmetic.
2. **Quality**: No Clippy warnings in production code. All CI quality gates must pass.
3. **Process**: All PRs should map to a Spec requirement. See [AGENTS.md](AGENTS.md) for AI-assisted development.
4. **Docs**: Every pull request to `main` must update [README.md](README.md) and [CHANGELOG.md](CHANGELOG.md). The `docs-gate` CI check enforces this. Use the `skip-docs-gate` label only when that requirement cannot reasonably be met, and explain why in the pull request.

## Post-Quantum Cryptography

EXOCHAIN uses a `Signature` enum supporting three modes:

* **Ed25519** — Current default for signing and verification
* **PostQuantum** — NIST FIPS 204 ML-DSA-65 (CRYSTALS-Dilithium). Production-wired.
* **Hybrid** — Combined Ed25519 + ML-DSA-65. Strict AND verification (no short-circuit). Closes the silent Ed25519-only downgrade (EXOCHAIN-REM-005).

Float arithmetic is denied workspace-wide via `#[deny(clippy::float_arithmetic)]`.

## License

Apache-2.0 applies to EXOCHAIN core primitives. The Decision Forum product,
LegalDyne, CrossChecked, and the [`livesafe/`](livesafe/) and
[`cybermedica/`](cybermedica/) subtrees require commercial licensing terms
tracked through EXOCHAIN `Licensure` bailments and
`exo-economy-use-event-v1` usage accounting. `crates/decision-forum` remains an Apache-2.0 core primitive; it does not license the Decision Forum product.
See the
[commercial product registry](governance/commercial-product-licensing.json),
[livesafe/LICENSE](livesafe/LICENSE), [cybermedica/LICENSE](cybermedica/LICENSE),
[LICENSE](LICENSE), and
[docs/legal/LICENSING-POSITION.md](docs/legal/LICENSING-POSITION.md).
CommandBase is a proprietary internal adjacent surface, not a core primitive;
its separate terms are in [command-base/LICENSE](command-base/LICENSE).

---
*EXOCHAIN Foundation — Judicial Build Governance*
