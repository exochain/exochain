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
# RUSTSEC-2026-0620 Disposition - 2026-12-04

Tracking issue: [#928](https://github.com/exochain/exochain/issues/928).

## Decision

**Time-boxed exception.** Status: proposed in this change, effective only when
it is reviewed, approved and merged. `RUSTSEC-2026-0620` is then ignored in
`.cargo/audit.toml` and `deny.toml` until **2027-01-04**. John Fitzpatrick
selected the exception on 2026-12-04 and is its owner and monitor. It is a risk
acceptance with an automatic expiry. It is not a claim that the advisory is
fixed or absent.

| Field | Value |
| --- | --- |
| Advisory | [RUSTSEC-2026-0620](https://rustsec.org/advisories/RUSTSEC-2026-0620.html) |
| Exception security owner and monitor | John Fitzpatrick (GitHub `tazmon95`) |
| Selected | 2026-12-04 |
| Expires | 2027-01-04 (the expiry check fails on 2027-01-05 UTC) |
| Tracking issue | [#928](https://github.com/exochain/exochain/issues/928) |
| Expiry rule | `.cargo/audit-expiry.toml`, checked by `tools/test_audit_ignore_policy.sh` |

Approval. `SECURITY.md` makes Bob Stewart accountable for finding disposition,
with independent human maintainers reviewing it. This change takes effect only
when merged. It needs Bob's disposition and the independent non-author human
approvals that `SECURITY.md` and `CONTRIBUTING.md` require. The exception owner
does not approve their own change.

Enforcement. The expiry check runs in Gate 6 directly. Gate 7 runs it through
`tools/test_security_critical_dependencies_pinned.sh`, which calls
`test_audit_ignore_policy.sh --expiry-only`. `cargo-deny` itself has no expiry
key. Each gate also has a hosted step, "Advisory exception expiry boundary",
that runs `tools/test_audit_expiry_boundary.sh` for its path with the policy
clock on the last allowed day (must pass) and the next day (must refuse,
naming 0620). The steps use `if: ${{ !cancelled() }}`, so they run even
when an earlier step is red, as `0626` made the earlier steps on this PR's
standalone head (`snow` 0.9.6). The check also fails if the `RUSTSEC-2026-0620`
rule has no `disposition` field set to this record's path, or if the file is
missing or empty, so the written record cannot be deleted while the ignore
stays. Older exceptions keep the field optional.

Scope. This record covers `RUSTSEC-2026-0620` only. `RUSTSEC-2026-0626` (`snow`)
is a separate finding with its own disposition. It is addressed separately by
[PR #931](https://github.com/exochain/exochain/pull/931) (`snow` 0.9.7). It is
not ignored here and stays enforced. While `snow` is 0.9.6, as on this PR's
standalone head (`37d26140`), Gates 6 and 7 stay red on `0626`, so this change
alone does not turn them green. At the #939 head `c4dbb39e`, which carries
`snow` 0.9.7, both hosted runs passed.

## Advisory

Source:
[RUSTSEC-2026-0620](https://rustsec.org/advisories/RUSTSEC-2026-0620.html) and
[curve25519-dalek#934](https://github.com/dalek-cryptography/curve25519-dalek/issues/934).

- Title: scalar multiplication arithmetic bug in the AVX-512 backend of
  `curve25519-dalek`. Type: vulnerability, category crypto-failure. Reported and
  issued 2026-11-29.
- Affected: `curve25519-dalek` `1.1.0` through `5.0.0` inclusive, only when the
  AVX-512 backend is in use, only on `x86_64`. The `serial`, `fiat` and `simd`
  (AVX2) backends are not affected. `x25519-dalek` x-only multiplication is not
  affected.
- Patched: `>=5.1.0`.
- Impact per the advisory: Edwards or Ristretto computations that include scalar
  multiplication with an attacker-chosen point could be made incorrect.
  `ed25519-dalek` may be affected; in the worst case a valid signature under an
  attacker-chosen public key would appear invalid.
- How the backend is enabled for the version in our lock (`4.1.3`, range
  `4.0.0-4.1.3`): the crate must be compiled with a nightly compiler and the CPU
  must have `avx512ifma` and `avx512vl` (runtime selection). Advisory
  workaround: override the backend to `serial`, or compile on stable.

## Dependency path

The workspace `Cargo.lock` resolves one `curve25519-dalek`, version `4.1.3`. The
same version is locked in `fuzz/Cargo.lock`,
`crates/exo-cgr-methods/guest/Cargo.lock` and
`crates/exo-cgr-prover/Cargo.lock`. Direct dependents, from `cargo tree
-i curve25519-dalek@4.1.3 --target all` on `main` at `195e5a60`:

- `ed25519-dalek 2.2.0` (workspace pin `=2.2.0`), used by `exochain-core`,
  `exochain-authority`, `exochain-gatekeeper`, `exochain-node` and
  `exochain-wasm`, which feed most other workspace crates.
- `frost-ed25519 3.0.0` (workspace pin `=3.0.0`), used by `exochain-node`.
- `frost-ristretto255 3.0.0` (workspace pin `=3.0.0`), used by `exochain-root`.
  Both FROST crates pin `curve25519-dalek =4.1.3` exactly.
- `x25519-dalek`, a direct dependency of `libp2p-noise` and of the
  `exochain-messaging`, `exochain-node` and `exochain-root` crates.
- `snow 0.9.6`, which depends on `curve25519-dalek` directly. It enters the
  workspace because `libp2p-noise` depends on `snow`.

No workspace crate depends on `curve25519-dalek` directly.

No clean bump exists. A patched `curve25519-dalek` (`>=5.1.0`) is a different
major line than the `4.x` line that both FROST crates pin, and the current
`ed25519-dalek` and `x25519-dalek` releases require `4`. Forcing a patched
release with a patch or fork would put an untested cryptographic dependency
under the threshold-signing code. The owner judged that a larger risk than a
time-boxed exception.

## Reachability

Conclusion: **at `c4dbb39e`, not reachable in the builds that "Build scopes" marks `in scope`
(the hosted CI jobs H1 to H6, as hosted observations only), for the `curve25519-dalek 4.1.3` compilations their
logs show: the recorded compilers are stable and the absence of a backend override is
inferred from the checked-in configuration, so, on that inference, the AVX-512 code is not compiled (item 1 below), and the aarch64 and wasm32 targets do not meet the
architecture condition. The release workflow and the Dockerfiles are recipes as
written; their rows are `unknown` and no reachability conclusion is drawn for them
until a run or an image is verified. Confidence for third-party builds is lower.**

Verified from source and build configuration:

1. In `curve25519-dalek 4.1.3`, every AVX-512 code path in `src/backend/mod.rs`
   is behind `cfg(all(curve25519_dalek_backend = "simd", nightly))`. `build.rs`
   sets `cfg(nightly)` only when `rustc` reports the nightly channel. On stable
   the AVX-512 code is not compiled, so runtime CPU detection never selects it.
2. Every compiling job in those recipes uses stable Rust: CI (`1.98.1`; `1.97.1`
   for the SBOM dry-run; `1.94.0` for the MSRV check), the release workflow
   (`1.97.1`, including the `x86_64-unknown-linux-gnu` archive), and both Rust
   Dockerfiles, `Dockerfile` and `deploy/Dockerfile.node`
   (`rust:1.98.1-slim-bookworm`). The only nightly invocations in CI are formatter commands with
   `nightly-2026-09-21`: the dedicated Gate 5 job, and a `cargo fmt` command in
   `tools/repo_truth.sh` that Gate 9 and the Darwin job reach through
   `tools/test_repo_truth.sh` (its outcome is not logged). Formatting does not
   compile dependency code.
3. No `RUSTFLAGS`, `.cargo/config.toml`, workflow or Dockerfile sets
   `curve25519_dalek_backend`, `target-cpu=native` or an AVX-512 target feature.
4. The `aarch64` targets in CI and releases, `wasm32`, and the RISC Zero guest
   (`riscv32`) are not `x86_64`, so the advisory's architecture condition is not
   met for them. For the `x86_64` hosted observations, items 1 to 3 give the reasoning; they rest on
   logged toolchains and checked-in configuration, not on an observed effective
   build input.

Where the vulnerable primitives are used, if the condition were met (crate-level
inspection, not a full call-graph audit): `exochain-core` calls `ed25519-dalek`
`verify`; `exochain-root` (`src/signing.rs`) deserializes a root group key and
signature for FROST verification; `exochain-node`
(`src/crosschecked_anchor_store.rs`) verifies against a pinned group key. These
are the kinds of operations the advisory describes. Whether any input to them is
attacker-chosen end to end is unverified. This is why the record is a documented
exception and not a "not applicable".

Unverified:

- Which compiler, target and flags produced any particular published or deployed
  binary. The Docker build uses a mutable base image tag and a `cargo build`
  without `--locked`. Artifact inspection belongs to the provenance work in
  #928.
- Builds made by third parties from source with a nightly compiler on AVX-512
  IFMA hardware. EXOCHAIN does not control these. The mitigation is the `serial`
  backend override or building on stable, as the advisory states.
- Local nightly fuzz execution. CI (Gate 9, `tools/test_core_fuzz_targets.sh`)
  compiles the `fuzz/` targets on stable `1.98.1` with `cargo check --locked`
  and does not run them. Whether anyone runs them on nightly on AVX-512 IFMA
  hardware is unverified, as are the consequences of an incorrect result there.
- Whether the frost maintainers have scheduled a release that allows a patched
  `curve25519-dalek`. The newest `frost-ed25519` and `frost-ristretto255`
  releases seen on 2026-12-04 are `3.0.0`.

Considered and not adopted: forcing `--cfg curve25519_dalek_backend="serial"`
would exclude the AVX-512 backend in builds that apply the override. Downstream
builders control their own flags, so it would not close the third-party gap. It
would also need to be set through `RUSTFLAGS` in CI and release, which override
the `.cargo/config.toml` rustflags, and it has a verification performance cost
that was not measured. A CI guard against any non-formatting nightly job is
added, as described under "Invalidation before expiry". The owner chose not to
force the override for a one-month exception. Reviewers may ask for it.

## Build scopes

Every observation in this section is anchored to commit
`c4dbb39e8965040eb6113fe4421cbfebf93d16bc`, the #939 head when these observations
were made. The rows
H1 to H6 are **hosted observations only**: what the named jobs of the push run
(checked out at `c4dbb39e`) and the pull_request run (merge commit `991f3f6`)
logged. They say nothing about any other build or about effective build inputs
beyond what a log prints. They do not establish locked resolution except where a
row cites a successful `--locked` command, and a logged dependency version alone
is not locked resolution. The four other local audit findings are tracked
separately in #940 and are not part of this table or this exception. Nothing here
implies a workflow dispatch, an image build, a scope expansion, acceptance of the
exception or release approval.

The reachability conclusion above is limited to the hosted observations in the rows marked `in scope`. The remaining
rows record the lockfile, recipe or runtime evidence that is available, and some
have no executed evidence at all. Whether each unverified build resolves or
compiles `curve25519-dalek` remains unknown. The table below gives each build its own row.
A row is `in scope` only where a log shows what was built or, for a job that
compiles no dalek, shows that it did not. Where evidence is
missing the row is `unknown` and names the next verification step. A row is
proposed `excluded` only if a named control refuses the excluded build. No such
control exists for the guest, the generator, a container image, a local fuzz run or
any operator's local build, so no row is proposed `excluded`.

Source for every row is commit `c4dbb39e8965040eb6113fe4421cbfebf93d16bc`. Digests are SHA-256 of the committed file content at that commit. **EXECUTED** cells hold only inputs printed in a named log. **RECIPE-ONLY** cells hold inputs read from files, or INFERRED from them, and not printed in a cited log. For REL, D1 to D7 and FZ, no run cited here executed the recipe. INFERRED means derived from configuration or source and not printed by a build. Hosted links are jobs of push run [47563196372](https://github.com/exochain/exochain/actions/runs/47563196372) (checked out at `c4dbb39e`); the pull_request run [47563200484](https://github.com/exochain/exochain/actions/runs/47563200484) ran the same 41 job names on merge commit `991f3f6`.

| Row | Source and lock digest | EXECUTED (seen in a log), with link | RECIPE-ONLY (read from files, not printed in a log) | Locked resolution enforced? | Proposed status | Next verification step, or control that refuses the build |
| --- | --- | --- | --- | --- | --- | --- |
| **H1** Hosted CI: x86_64 Linux build, test, lint, docs and feature jobs | `Cargo.lock` `5ed78ce86c00103299abc950dc2a0c49d59c6ea937707445b9726c2896541863`<br>`.github/workflows/ci.yml` `3be62bf2c3dfe3e66b5d9bb8f9cf4514845fb949ecfbc142ecbc82391d784407` | Each job below prints `rustc 1.98.1 (48a229cea 2026-09-01)` on an x86_64-unknown-linux-gnu runner, job env `RUSTFLAGS: -D warnings`, and `Compiling curve25519-dalek v4.1.3`: [Gate 1](https://github.com/exochain/exochain/actions/runs/47563196372/job/145808954995) (`cargo build --workspace --release`), [Gate 2](https://github.com/exochain/exochain/actions/runs/47563196372/job/145808955129) (`cargo test --workspace`), [Gate 4](https://github.com/exochain/exochain/actions/runs/47563196372/job/145808955271) (`cargo clippy`), [Gate 8](https://github.com/exochain/exochain/actions/runs/47563196372/job/145808955115) (`cargo doc`), [Gate 13](https://github.com/exochain/exochain/actions/runs/47563196372/job/145808955403) (`production-db`), [Gate 14](https://github.com/exochain/exochain/actions/runs/47563196372/job/145808955342), [Gate 15](https://github.com/exochain/exochain/actions/runs/47563196372/job/145808955557), and the eight Gate 23 `unaudited-*` feature jobs [145808955350](https://github.com/exochain/exochain/actions/runs/47563196372/job/145808955350), [145808955363](https://github.com/exochain/exochain/actions/runs/47563196372/job/145808955363), [145808955410](https://github.com/exochain/exochain/actions/runs/47563196372/job/145808955410), [145808955503](https://github.com/exochain/exochain/actions/runs/47563196372/job/145808955503), [145808955515](https://github.com/exochain/exochain/actions/runs/47563196372/job/145808955515), [145808955570](https://github.com/exochain/exochain/actions/runs/47563196372/job/145808955570), [145808955580](https://github.com/exochain/exochain/actions/runs/47563196372/job/145808955580), [145808955654](https://github.com/exochain/exochain/actions/runs/47563196372/job/145808955654) | INFERRED: the native target is the host (no `--target` in the commands); cargo uses the env `RUSTFLAGS`, so the `.cargo/config.toml` rustflag (`-C force-frame-pointers=no`) is not applied; `cfg(nightly)` unset (stable release string, read with the dalek `build.rs`); default `simd` backend without AVX-512 code on x86_64. The full rustc argument list and the build-script output are not in the logs: UNVERIFIED. | **No** for the workspace build and test commands in these jobs: none passes `--locked`. Tool installs in these jobs do (for example `cargo install sqlx-cli --version 0.9.1 --locked` in Gate 13) but do not lock the workspace resolve. The logged dalek version is 4.1.3 (a logged version, not locked resolution). | `in scope` (hosted observation only) | Tripwire for selected checked-in patterns: K1. Optional next step: add `--locked` to the workspace build commands (a workflow change, not drafted). |
| **H2** Hosted CI: MSRV lane | `Cargo.lock` `5ed78ce86c00103299abc950dc2a0c49d59c6ea937707445b9726c2896541863`<br>`.github/workflows/ci.yml` `3be62bf2c3dfe3e66b5d9bb8f9cf4514845fb949ecfbc142ecbc82391d784407` | [Gate 24](https://github.com/exochain/exochain/actions/runs/47563196372/job/145808955541): `rustc 1.94.0 (4a4ef493e 2026-03-02)`, host x86_64-unknown-linux-gnu, job env `RUSTFLAGS: -D warnings`, `cargo +1.94.0 check --locked --workspace` (log line 475), `Compiling curve25519-dalek v4.1.3` (line 1078) | INFERRED: the native target is the host (no `--target` in the command); otherwise the same items as H1 | **Yes**, `--locked` is in the logged command (K3) | `in scope` (hosted observation only) | K1, K3 |
| **H3** Hosted CI: jobs with no logged dalek compile | `Cargo.lock` `5ed78ce86c00103299abc950dc2a0c49d59c6ea937707445b9726c2896541863`<br>`.github/workflows/ci.yml` `3be62bf2c3dfe3e66b5d9bb8f9cf4514845fb949ecfbc142ecbc82391d784407` | No `Compiling curve25519-dalek` line in these 15 push-run jobs (a logged absence). Rust jobs, all on x86_64-unknown-linux-gnu, all printing job env `RUSTFLAGS: -D warnings`: [Gate 5](https://github.com/exochain/exochain/actions/runs/47563196372/job/145808955152) (`rustc 1.100.0-nightly (bba531001 2026-09-20)`, `cargo +nightly-2026-09-21 fmt --all -- --check`), [Gate 10](https://github.com/exochain/exochain/actions/runs/47563196372/job/145808955266) (`rustc 1.97.1 (8bab26f4f 2026-07-14)`, `cargo cyclonedx`), [Gate 11](https://github.com/exochain/exochain/actions/runs/47563196372/job/145808955445) (`rustc 1.98.1`, `cargo machete`), Gate 6 and Gate 7 (the audit and deny jobs, `rustc 1.98.1`, linked in the expiry paragraph below). [Gate 12](https://github.com/exochain/exochain/actions/runs/47563196372/job/145808955338) prints no `rustc` version (the paths filter was false at log line 161 and no cargo step ran). Jobs that print no `Compiling` line and no `rustc` version: [LYNK Node 24.15.0](https://github.com/exochain/exochain/actions/runs/47563196372/job/145808955072), [LYNK Node 20.0.0](https://github.com/exochain/exochain/actions/runs/47563196372/job/145808955080), [npm release runtime Node 24.15.0](https://github.com/exochain/exochain/actions/runs/47563196372/job/145808955108), [npm release runtime Node 22.14.0](https://github.com/exochain/exochain/actions/runs/47563196372/job/145808955191), [Python SDK](https://github.com/exochain/exochain/actions/runs/47563196372/job/145808955196), [Gate 21](https://github.com/exochain/exochain/actions/runs/47563196372/job/145809946506), [Gate 22](https://github.com/exochain/exochain/actions/runs/47563196372/job/145808955132), [All Constitutional Gates](https://github.com/exochain/exochain/actions/runs/47563196372/job/145827082574), [Release Candidate Readiness](https://github.com/exochain/exochain/actions/runs/47563196372/job/145827113542). This row records those checks and establishes no build exception. | none | Tool installs in these jobs (`cargo install cargo-audit`, `cargo-deny`, `cargo-cyclonedx`, `cargo-machete`) pass `--locked`; this is not workspace resolution. The other commands do not compile the workspace. | `in scope` (hosted observation only: no dalek compile seen) | K1 requires one dedicated pinned formatter step in `ci.yml` and permits a reviewed list of nightly mentions in `tools/` helper scripts (the only compiler invocation among them is the `cargo fmt` check in `tools/repo_truth.sh`) |
| **H4** Hosted CI: fuzz lock type-check | `fuzz/Cargo.lock` `2397e51be6771ee97dcc08f92fbb2263653a565cfcae98b2a2ad059704b16fa4`<br>`Cargo.lock` `5ed78ce86c00103299abc950dc2a0c49d59c6ea937707445b9726c2896541863` (resolved by the unlocked workspace command below)<br>`tools/test_core_fuzz_targets.sh` `0ca569ae89426e44170dd51f205dd0df05793b4720c865d164680efc4a78f706`<br>`.github/workflows/ci.yml` `3be62bf2c3dfe3e66b5d9bb8f9cf4514845fb949ecfbc142ecbc82391d784407` | [Gate 9](https://github.com/exochain/exochain/actions/runs/47563196372/job/145808955486): `rustc 1.98.1`, host x86_64-unknown-linux-gnu, job env `RUSTFLAGS: -D warnings`. The log shows the step `bash tools/test_core_fuzz_targets.sh` (line 1618) and `Compiling curve25519-dalek v4.1.3` (line 1694). The cargo command line is not in the log. The log also shows the step `bash tools/test_repo_truth.sh` (line 1292) with no `Compiling curve25519-dalek` line between lines 1292 and 1618; that is not a logged absence of a compile, because the script captures cargo's output (`tools/test_repo_truth.sh` line 153). | `tools/test_core_fuzz_targets.sh` line 38: `cargo check --manifest-path fuzz/Cargo.toml --bins --locked`. The nested commands of the `tools/test_repo_truth.sh` step (the step itself is under EXECUTED) are, by its source: `cargo test --workspace -- --list` (line 153, no `--locked`) and a `cargo +nightly-2026-09-21 fmt` command in `tools/repo_truth.sh` (line 146); whether the formatter ran, and its outcome, are not logged: UNVERIFIED. Same INFERRED items as H1. | **Yes, by instruction only** for the fuzz check: the script's command has `--locked` (K4), read from the file and not shown in the log. **No** for the `cargo test --workspace -- --list` in `tools/test_repo_truth.sh` | `in scope` (hosted observation only) | K1, K4 |
| **H5** Hosted CI: coverage jobs | `Cargo.lock` `5ed78ce86c00103299abc950dc2a0c49d59c6ea937707445b9726c2896541863`<br>`.github/workflows/ci.yml` `3be62bf2c3dfe3e66b5d9bb8f9cf4514845fb949ecfbc142ecbc82391d784407` | Each job prints `rustc 1.98.1 (48a229cea 2026-09-01)` on x86_64-unknown-linux-gnu, job env `RUSTFLAGS: -D warnings`, a `cargo-tarpaulin` run that prints `RUSTFLAGS="-Cdebuginfo=2 -Cstrip=none --cfg=tarpaulin -Cinstrument-coverage -Dwarnings"` (Gate 3 line 927; Gates 17, 18, 19 line 890), and `Compiling curve25519-dalek v4.1.3`: [Gate 3](https://github.com/exochain/exochain/actions/runs/47563196372/job/145808955075), [Gate 17](https://github.com/exochain/exochain/actions/runs/47563196372/job/145808955401), [Gate 18](https://github.com/exochain/exochain/actions/runs/47563196372/job/145808955318), [Gate 19](https://github.com/exochain/exochain/actions/runs/47563196372/job/145808955384) | INFERRED: the native target is the host (no `--target` in the command); `cfg(nightly)` unset (stable release string, read with the dalek `build.rs`); default `simd` backend without AVX-512 code on x86_64. No backend or CPU-target flag appears in the printed `RUSTFLAGS`. The full rustc argument list and the build-script output are not in the logs: UNVERIFIED. | **No** for the coverage runs in these jobs: none passes `--locked`. Tool installs in these jobs do (for example `cargo install cargo-tarpaulin --version 0.35.4 --locked`) but do not lock the workspace resolve. The logged dalek version is 4.1.3 (a logged version, not locked resolution). | `in scope` (hosted observation only) | K1 |
| **H6** Hosted CI: other targets | `Cargo.lock` `5ed78ce86c00103299abc950dc2a0c49d59c6ea937707445b9726c2896541863`<br>`.github/workflows/ci.yml` `3be62bf2c3dfe3e66b5d9bb8f9cf4514845fb949ecfbc142ecbc82391d784407` | Each job prints job env `RUSTFLAGS: -D warnings`, `rustc 1.98.1 (48a229cea 2026-09-01)` and `Compiling curve25519-dalek v4.1.3`: Gate 16 `cargo build --release --bin exochain --target` [x86_64-unknown-linux-gnu](https://github.com/exochain/exochain/actions/runs/47563196372/job/145808955358), [aarch64-unknown-linux-gnu](https://github.com/exochain/exochain/actions/runs/47563196372/job/145808955321) (installed toolchain `1.98.1-aarch64-unknown-linux-gnu`; log line 356 prints `host: aarch64-unknown-linux-gnu`), [aarch64-apple-darwin](https://github.com/exochain/exochain/actions/runs/47563196372/job/145808955674) (macOS arm64 runner; log line 359 prints `host: aarch64-apple-darwin`; the log also shows `bash tools/test_repo_truth.sh` at lines 1606-1607); [Windows runtime](https://github.com/exochain/exochain/actions/runs/47563196372/job/145808955207) (x86_64-pc-windows-msvc toolchain); [Gate 20](https://github.com/exochain/exochain/actions/runs/47563196372/job/145808955282) (`wasm-pack build crates/exochain-wasm`, toolchain installed with `wasm32-unknown-unknown`) | INFERRED: `cfg(nightly)` unset; the cargo-config rustflag is not applied (env `RUSTFLAGS` set); the Darwin job's `tools/test_repo_truth.sh` runs, by its source, an unlocked `cargo test --workspace -- --list` (line 153); backend `serial` on the aarch64 jobs (dalek `build.rs` selects `simd` only on x86_64); default `simd` backend without AVX-512 code on the two x86_64 jobs (Gate 16 x86_64 and the Windows job, which passes no `--target`, so its target is INFERRED to be the host). Gate 20: the product target is `wasm32-unknown-unknown` (`serial`), while build scripts and proc macros compile for the x86_64 host; the logged `Compiling curve25519-dalek` line does not say which: UNVERIFIED. The build-script output and full rustc argument lists are not in the logs: UNVERIFIED. | **No** for the workspace builds in these jobs, including Gate 20's `wasm-pack build` product build. Locked exceptions: the Darwin job's `cargo test --release --locked` step (log line 1571, after an unlocked build in the same job) and the `cargo install wasm-pack --version 0.14.0 --locked` tool install in Gate 20 (lines 486-500). The Darwin job's nested `cargo test --workspace -- --list` is unlocked (source-derived, see the recipe cell). | `in scope` (hosted observation only) | K1 |
| **REL** Release workflow | `.github/workflows/release.yml` `485f4cd0a0e9e2e7c407029bfd34734d1d4a42c85f8ba5d6d7a80b5caede3c19`<br>`Cargo.lock` `5ed78ce86c00103299abc950dc2a0c49d59c6ea937707445b9726c2896541863` | **None at this commit.** The workflow runs on `workflow_dispatch` only and has no run at `c4dbb39e`; the Actions API lists only the two CI runs for this commit. Its runs are on other commits (a historical example is [run 40511623792](https://github.com/exochain/exochain/actions/runs/40511623792) on `3d0941be`, 2026-10-27), which are not evidence for this one. | Job `ci` (line 62) calls `ci.yml`, so a release run would also run the `ci.yml` jobs described in H1 to H6. Job `release-build` (line 290): toolchain `1.97.1` (action pinned by SHA), `RUSTFLAGS=-D warnings`, `cargo build --manifest-path … --workspace --release --locked --target ${{ matrix.target }}` for x86_64-unknown-linux-gnu and aarch64-unknown-linux-gnu. Job `build-wasm-npm` (line 2525): toolchain `1.97.1` with `wasm32-unknown-unknown`, `RUSTFLAGS=-D warnings`, `wasm-pack build crates/exochain-wasm --target nodejs --scope exochain … -- --locked`. Tools are installed with `--locked` (`install-cargo-cyclonedx`, `install-wasm-pack`). `actions/attest-build-provenance` attests the two native release archives and runs only when `operation` is `release` and `dry_run` is false. Jobs `preflight-crates` (line 1639) and `reproduce-crates` (line 1919) run `tools/preflight_release_crates.sh`, whose `cargo package --workspace --no-verify --locked --registry crates-io` (lines 207-212) packages without a verify build. Job `publish` (line 2149) uploads the sealed archives through `tools/publish_release_crates.sh` and `tools/publish_sealed_crate.py` (lines 2308-2309); whether the publish path compiles anything was not traced: UNVERIFIED. `preflight-crates` runs for any release operation, including a dry run (line 1640); `reproduce-crates` (line 1920) and `publish` (line 2150) run only when `dry_run` is false. The publish path is recipe evidence only. | Yes by recipe for the two artifact builds (`release-build`, `build-wasm-npm`) and for the `cargo package` call. Job `ci` runs the same `ci.yml`, so H1 to H6 (observed on the push run) are the recipe reference for it; some steps are conditional (for example Gate 12's unlocked `cargo test --workspace --test '*'` runs only when the gateway path filter is true): **no** for the H1, H5 and H6 workspace commands (except the Darwin `cargo test --release --locked` step), yes for H2 and H4's fuzz check, no for H4's nested unlocked `cargo test --workspace -- --list`. Not executed at this commit. K2 refuses either artifact build line without `--locked`. | `unknown` | Dispatch `release.yml` with `operation: release`, the matching version and `dry_run: true` on the candidate ref (needs the owner's approval, and both configured release environment gates, `release` and `release-second`, must pass); record the `release-build` and `build-wasm-npm` jobs' compiler, flags and dalek compile lines. An attestation for an archive needs a non-dry-run release on a signed tag; then `gh attestation verify` on that archive. |
| **D1** Docker: `Dockerfile` (root) | `Dockerfile` `7f1df80a794ecbe6c9737087168b5f1c3076e478112d4ed8f8a2a4ebb3af2ad6`<br>`Cargo.lock` `5ed78ce86c00103299abc950dc2a0c49d59c6ea937707445b9726c2896541863` (copied in) | **No image built or run for this record. No image digest.** [Gate 9](https://github.com/exochain/exochain/actions/runs/47563196372/job/145808955486) runs `tools/test_docker_production_db_feature.sh`, which only checks the `RUN cargo build` line and builds no image. | Stage `rust-builder`: `FROM rust:1.98.1-slim-bookworm` (a tag, not a digest); `COPY Cargo.toml Cargo.lock ./` and `COPY crates/ crates/`; line 41 `RUN cargo build --release --bin exochain --bin exo-gateway --features "exochain-gateway/production-db${EXTRA_CARGO_FEATURES}"`; no compiler or flag setting. Named by `docker-compose.yml` and by `railway.json` (`dockerfilePath ./Dockerfile`); `livesafe-railway-deploy.yml` runs `railway up` for the `exochain-node` and `livesafe` services (for example lines 89 and 94), with no run at this commit. That a Railway service uses this file, and any deployed image digest, are UNVERIFIED. | **No** (no `--locked`; the lock is copied in but cargo may rewrite it) | `unknown` | Build the stage at this commit with full build output (for example `docker buildx build --progress=plain --provenance=true --sbom=true --metadata-file meta.json`) and keep the log. Record the base image digest the build actually resolved, the builder-stage `rustc -vV`, RUSTFLAGS and RUSTC variables, `/app/Cargo.lock` SHA-256 against the digest above and the `Compiling curve25519-dalek` line from that build, and bind them to the final image digest. K1 refuses nightly and backend settings in this file but not a version bump or an unpinned tag. |
| **D2** Docker: `deploy/Dockerfile.node` | `deploy/Dockerfile.node` `888d6ded662a62f66ab965ca73df6c1ada1ba36d8b95124f7f71d9339ca0fa07`<br>`Cargo.lock` `5ed78ce86c00103299abc950dc2a0c49d59c6ea937707445b9726c2896541863` (copied in) | No image built or run. No image digest. | Stage `builder`: `FROM rust:1.98.1-slim-bookworm`; `COPY Cargo.toml Cargo.lock ./` and `COPY crates/ crates/`; line 35 `RUN cargo build --release --bin exochain --features exochain-gateway/production-db`; no `--locked`. Named by `docker-compose.multinode.yml`. | **No** | `unknown` | Build the stage `builder` at this commit with full build output (for example `docker buildx build --progress=plain --provenance=true --sbom=true --metadata-file meta.json`) and keep the log. Record the base image digest the build actually resolved, the builder-stage `rustc -vV`, RUSTFLAGS and RUSTC variables, `/app/Cargo.lock` SHA-256 against the digest above and the `Compiling curve25519-dalek` line from that build, and bind them to the final image digest. K1 refuses nightly and backend settings in this file but not a version bump or an unpinned tag. |
| **D3** Docker: `command-base/app/Dockerfile` | `command-base/app/Dockerfile` `305d0d76937c10c593174fb16e0d83957f7abaa9a9724ed3c5e0053ea8cc7f71`<br>npm inputs: `command-base/app/package.json` `37f06aa26342a4b4bd6a4d8a225a26ce7acc353d0b0fbd4d68a447f83cff0c84`, `command-base/app/package-lock.json` `52695d0f97b28e9965e481e94df891c27cf8f877802b1dfba9f4b2fa02a6facf` | No image built or run. No image digest. | `FROM node:20-alpine`; `COPY package*.json ./`; `RUN npm install --production` (not `npm ci`); no `cargo`, `rustc` or `rustup` line | No Cargo lock input; npm resolution is `npm install`, not `npm ci` | `unknown` | Build the image at this commit with full build output (for example `docker buildx build --progress=plain --provenance=true --sbom=true --metadata-file meta.json`) and keep the log. Retain per-stage evidence from it (npm lifecycle steps, and for multi-stage recipes the builder stage), the base image digest the build resolved and the final image digest; a final-image SBOM supplements this. Check the log for any `cargo`, `rustc` or native-module compile and for `curve25519-dalek`. A text check of the recipe is not enough, because npm lifecycle scripts run during the build. Or the owner adds a control that refuses `cargo`, `rustc` and `rustup` in these recipes (none exists: K1 passed with `RUN cargo build --release` appended to `command-base/worker/Dockerfile`) and then proposes `excluded`. |
| **D4** Docker: `command-base/app/dgx-plans/Dockerfile.prod` | `command-base/app/dgx-plans/Dockerfile.prod` `8a8ea519c7f70395386e276230854952ac249fbf142999cb4948197abe98fb51`<br>INFERRED npm inputs, from `deploy-to-dgx.sh`: `command-base/app/package.json` `37f06aa26342a4b4bd6a4d8a225a26ce7acc353d0b0fbd4d68a447f83cff0c84`, `command-base/app/package-lock.json` `52695d0f97b28e9965e481e94df891c27cf8f877802b1dfba9f4b2fa02a6facf` | No image built or run. No image digest. | Stages `builder` and `runtime`, both `FROM node:20-slim`; `COPY package*.json ./`; `RUN npm ci`; no cargo line. `deploy-to-dgx.sh` (lines 145-176 and 247) copies the app directory, `docker-compose.dgx.yml` and this file into one directory on the target and builds there, and `docker-compose.dgx.yml` builds it with `context: .`, so the build context is the app directory. The script reads the app from a hard-coded operator path, not from this checkout, so whether any build used the committed files is UNVERIFIED. | No Cargo lock input; npm resolution is locked by recipe (`npm ci`) | `unknown` | As D3, with `command-base/app` at this commit as the build context and `command-base/app/dgx-plans/Dockerfile.prod` as the Dockerfile. |
| **D5** Docker: `command-base/worker/Dockerfile` | `command-base/worker/Dockerfile` `44fd17b5f5a70ab57a6ed4f6be550d08a9f51210177a57a3027c3d01f04e7cc8`<br>`command-base/worker/package.json` `c9d6bc5ec1619aad40a1ec740c9b034b38bc5ee9a5acecc3af79629ab4b2c1aa` (no lock file in the tree) | No image built or run. No image digest. | `FROM node:20-bookworm-slim`; `RUN npm install -g @anthropic-ai/claude-code` (unpinned); `COPY package*.json ./`; `RUN npm install --production`; no cargo line | No Cargo lock input; npm resolution is unlocked (no lock file, unpinned global install) | `unknown` | As D3. |
| **D6** Docker: `demo/infra/Dockerfile.service` | `demo/infra/Dockerfile.service` `ea82579bab8400c0ba7be61d3a743f9c60f3bedf5bf0723fde06d3f4a6d6522d`<br>npm inputs: `demo/package.json` `b19201bb5c3fb5029b0e86b4340e336311259b955e3843de2565f11edc8a2f4f`; `demo/package-lock.json` `28cb9aa44a2e7cfb68caa69dcbec672f7cdc567e6e53b29e683fcb051bb466ea` exists but the recipe does not copy it; the recipe also copies the workspace directories `demo/packages/exochain-wasm`, `demo/packages/shared` and `demo/services/${SERVICE}`, whose `package.json` files are further npm inputs (not digested here) | No image built or run. No image digest. | `FROM node:20-alpine`; `COPY demo/package.json ./` (not the lock); `RUN npm install --workspace=services/${SERVICE}`; no cargo line | No Cargo lock input; npm resolution does not use the committed lock | `unknown` | As D3, with the repository root as context: `-f demo/infra/Dockerfile.service --build-arg SERVICE=<service>` for each of the seven services in `demo/infra/docker-compose.yml` (gateway-api, identity-service, consent-service, governance-engine, decision-forge, audit-api, provenance-writer). That file declares `context: ../` (relative to `demo/infra`, so `demo`), which does not match the recipe's `COPY demo/...` paths; the root context is INFERRED and the compose wiring needs separate verification. Record the shared and per-service manifest hashes and per-service build evidence. |
| **D7** Docker: `livesafe/Dockerfile` | `livesafe/Dockerfile` `ed1b26f29ab714314cd092a7bde2a4b9a09316b58fe89394fadbd7bd974f4453`<br>`livesafe/client/package-lock.json` `84acfd8b484dcb896384145580865ded4e1153b7d52c41e40bead45307c276ee`; `livesafe/server/package-lock.json` `8617983df8245ef9b4dd23e19282bd24db14c9f14e75bc200d7d0132e92de33d` | No image built or run for this record. No image digest. | Stages `client-build` and the final stage, both `FROM node:22-alpine`; `npm ci` in `client/` and `npm ci --omit=dev` in `server/` (locked npm resolution); `npm run build`; no cargo line. `livesafe-ci.yml` line 83 runs `docker build -f livesafe/Dockerfile livesafe`, and `livesafe-railway-deploy.yml` runs `railway up` (for example lines 89 and 94); neither workflow has a run at this commit. | No Cargo lock input; npm resolution is locked (`npm ci`) | `unknown` | As D3, including the `client-build` stage. |
| **FZ** Local `cargo fuzz` runs | `fuzz/Cargo.lock` `2397e51be6771ee97dcc08f92fbb2263653a565cfcae98b2a2ad059704b16fa4` | None. CI only type-checks the fuzz targets (H4). | A local run would use a nightly toolchain (cargo-fuzz); no run is present in the supplied evidence | Not applicable until a run exists | `unknown` | Record the first such run (`rustc -vV`, command, flags), or the owner adds a control that refuses it. None exists, so `excluded` is not proposed. |
| **GST** Proving-host guest build | `crates/exo-cgr-methods/guest/Cargo.lock` `5ea5fad73d751d8ac9c98d706acf2ae204340f2fe1349a27588c56192f0b1e05` (the run log lists this path but does not print its digest; this is the digest of the committed file, and the run was in a checkout at this commit with no tracked change) | Record 1 in the [#939 record set](https://github.com/exochain/exochain/pull/939#issuecomment-7447236736), which summarizes the proving-host log `run.log` (SHA-256 `5a29347f2229421eae2c74cb318e7d625de4b9217dc322f82f4c2c21ed9f336b`, kept on the proving host, **not published**, so there is no log link): probe of the installed toolchain, `rustc 1.97.0-dev (e638c6cfe 2026-07-15)`, `release: 1.97.0-dev`, target `riscv32im-risc0-zkvm-elf` listed (lines 67-75); `RISC0_BUILD_GUEST=1` (line 81); rerun guest image ID identical to the committed value (line 517). The guest compile itself is not in the log. | INFERRED: `risc0-build` 3.0.7 uses rzup's default toolchain; the guest build passes `passes=lower-atomic`, `panic=abort` and `--cfg getrandom_backend="custom"` and no dalek backend cfg; dalek 4.1.3 `build.rs` can pick `simd` only on x86_64 and picks `serial` on riscv32. | Not shown to be enforced: `RISC0_BUILD_LOCKED` is absent from the log's environment listing (lines 79-82) and `risc0-build` 3.0.7 adds `--locked` only when it is set, so an unlocked guest build using its checked-in lock is INFERRED. The effective guest invocation and the lock it consumed are UNVERIFIED. | `unknown` | Re-run on the proving host with the guest target directory preserved; read the dalek build-script `output` file and the effective `rustc` invocation for the guest; set `RISC0_BUILD_LOCKED`; publish the cited log lines so the row has a link. No control refuses a guest build with a different compiler or flags (K1 reads only checked-in files), so `excluded` is not proposed. |
| **GEN** Local fixture generator | `crates/exo-cgr-prover/Cargo.lock` `1586e899c7a2fe61e2da2e2a6f35f4531b1ee8441f0e3c427949ab5ffa9fc3e6` (printed at `run.log` line 85) | Record 1 in the [#939 record set](https://github.com/exochain/exochain/pull/939#issuecomment-7447236736), which summarizes the same unpublished `run.log` (so there is no log link). For the outer generator command only it shows: `rustc 1.98.1 (48a229cea 2026-09-01)`, host `x86_64-unknown-linux-gnu` (lines 31-36), `RUSTUP_TOOLCHAIN=1.98.1` (line 82), command (line 107) `cargo run --locked --manifest-path crates/exo-cgr-prover/Cargo.toml --features prove --bin generate-cgr-receipt-fixture`, `dev` profile (line 465), no `RUSTFLAGS` in the environment listing (lines 79-82), `Compiling curve25519-dalek v4.1.3` (line 238); CPU reports `avx512f` (line 14). | INFERRED: the checked-in `.cargo/config.toml` applied (run from the checkout root) and adds only `-C force-frame-pointers=no`; `cfg(nightly)` unset. The effective `rustc` arguments and the build-script output are not in the log: UNVERIFIED. | **Yes** for the generator lock (`--locked` in the logged command). Guest build enforcement is unverified and an unlocked guest invocation is inferred (GST). | `unknown` | Publish only the cited log lines (or attest them) so the observations above have a link. That alone leaves the row `unknown`: the lines do not contain the effective rustc arguments, the target or the dalek build-script output. It can become `in scope` only when linked evidence establishes those inputs for that run or for a recorded rerun. No control refuses a later run with another compiler, `RUSTFLAGS` or host, so `excluded` is not proposed. Make later runs record `rustc -vV`, effective flags and the dalek build-script output in the fixture manifest (a code change, not drafted). |
| **GRP** Container the generator proves Groth16 with | Not built from this tree. Named by tag `risczero/risc0-groth16-prover:v2026-10-20.1` in [`generate-cgr-receipt-fixture.rs` line 80](https://github.com/exochain/exochain/blob/c4dbb39e8965040eb6113fe4421cbfebf93d16bc/crates/exo-cgr-prover/src/bin/generate-cgr-receipt-fixture.rs#L80), and by the same tag in the locked `risc0-groth16` 3.0.6 (`src/prove/docker.rs` line 57, `docker run --rm -v … <tag>`; crate checksum `386b24397b788d034a4c77d8be2f53eb897e663848437ed13e23c43b8a3c8370` equals the prover lock) | `run.log` line 77 (the same unpublished log) prints a local `docker image inspect` of that tag before the run: RepoDigests `risczero/risc0-groth16-prover@sha256:e8c2068fb34bbc41447255aa980a89cbb7d6e5a80c0d66041264431f2a955e47` and image ID `sha256:e8c2068fb34bbc41447255aa980a89cbb7d6e5a80c0d66041264431f2a955e47`. Lines 466-470 show Groth16 proving. The digest of the container that ran is not logged: UNVERIFIED (the tag resolving to that image at run time is INFERRED). | The committed [manifest](https://github.com/exochain/exochain/blob/c4dbb39e8965040eb6113fe4421cbfebf93d16bc/crates/exo-cgr-prover/fixtures/cgr_receipt_fixtures_v3_1.json) records the same digest and ID. `require_groth16_prover_image_record` ([`lib.rs` line 359](https://github.com/exochain/exochain/blob/c4dbb39e8965040eb6113fe4421cbfebf93d16bc/crates/exo-cgr-prover/src/lib.rs#L359)) requires a repository-matching SHA-256 repo digest and a SHA-256 image ID in the correct shape and compares neither with a reviewed value, so it would not refuse a different image. | n/a | `unknown` | During a generator run record the container and image actually used (`docker ps`, `docker inspect`) and obtain the publisher's provenance or SBOM for the digest; or change the tag to the digest and have the generator compare it with a reviewed value (a code change, not drafted). The image's contents are UNVERIFIED. |

Row statuses, as proposed: `in scope` H1 to H6 (six rows, hosted observations only at `c4dbb39e`); `unknown` REL, D1 to D7,
FZ, GST, GEN and GRP (twelve rows); `excluded` none. GEN stays `unknown` until linked
evidence establishes its effective rustc arguments, target and build-script output.

Hosted Gates 6 and 7 passed the 2027-01-04 pass and 2027-01-05 refusal checks in
both CI runs. The push run checked out `c4dbb39e`; the pull_request run checked
out merge commit `991f3f6`: Audit [job 145808955125](https://github.com/exochain/exochain/actions/runs/47563196372/job/145808955125) and Deny [job 145808955220](https://github.com/exochain/exochain/actions/runs/47563196372/job/145808955220) in the push run, Audit [job 145808968674](https://github.com/exochain/exochain/actions/runs/47563200484/job/145808968674) and Deny [job 145808968639](https://github.com/exochain/exochain/actions/runs/47563200484/job/145808968639) in the pull_request run. These gates run
`cargo-audit` and `cargo-deny` on the root `Cargo.lock` only, and their boundary
steps run the repository's policy scripts with the clock overridden and do not
run an auditor. They are not evidence for GST, GEN, GRP, the images, REL or FZ.
With the repository ignores removed, a local `cargo-audit` run (2026-12-05)
reports this advisory on the guest and generator locks as well as the root lock;
no hosted job audits those two locks.

Checks. K1 and K2 were exercised on a scratch copy of the tree at this commit;
the edits and exit codes are as stated. K3 is the logged
command and K4 is read from the script (the log shows the script step, not its
command line). That a stale lock is
refused follows from cargo's `--locked` and was not exercised here.

- **K1** `tools/test_rustsec_0620_assumptions.sh`, a checked-in source and lock
  tripwire. It is not proof of effective build inputs or of locked resolution. It runs in Gates 6 and 7,
  which are separate jobs in the same CI run. It reads the checked-in files that
  the H1 to H6 jobs use (workflows, every `Dockerfile*`, `rust-toolchain*`,
  `.cargo/config*` and `tools/` files) and does not run inside those jobs. It
  rejects selected source patterns. It refused (exit 1): `RUN rustup default
  nightly` in `deploy/Dockerfile.node`; a `rust:nightly-slim-bookworm` base image
  there; an `ENV RUSTFLAGS` selecting a dalek backend in `Dockerfile`; a
  `rust-toolchain.toml` and a `.cargo/config.toml` with `target-cpu` under
  `crates/exo-cgr-prover/`; `RUSTUP_TOOLCHAIN: nightly` in `release.yml`. It did
  not refuse (exit 0): the root `Dockerfile` base image bumped to `rust:1.99.0`
  or set to `rust:latest`, and `RUN cargo build --release` appended to the
  node-only `command-base/worker/Dockerfile`. It cannot see an operator's
  environment or command line.
- **K2** Two release-recipe checks, both run in Gate 9: `tools/test_release_workflow_ref_binding.sh`
  exits 1 ("release-build must refuse lockfile refresh while producing raw
  outputs") when `--locked` is removed from the native `cargo build` line in
  `release.yml`, and `tools/test_wasm_npm_package_boundary.sh` exits 1 ("release
  workflow must build locked scoped WASM output outside tracked source") when
  `-- --locked` is removed from the `wasm-pack` line. They check the recipe,
  not a run.
- **K3** Gate 24 runs `cargo +1.94.0 check --locked --workspace` (H2).
- **K4** Gate 9 runs `tools/test_core_fuzz_targets.sh`, whose line 38 is
  `cargo check --manifest-path fuzz/Cargo.toml --bins --locked` (H4).

Not a row, and not claimed excluded: builds by third parties, any other host or
toolchain, and the effective compiler, target and flags of any published
artifact (#928). Nothing in this record verifies those inputs: UNVERIFIED.

## Invalidation before expiry

The exception rests on two facts: the reviewed locks resolve `curve25519-dalek`
to exactly `4.1.3`, and, for the dalek compilations visible in the `in scope` hosted job
logs at `c4dbb39e`, the logged job toolchains are stable and the checked-in configuration
supports the inference that no backend override was applied. The toolchain
attribution for the nested workspace tests in H4 and H6 is inferred from the job
setup and script. The guest, the fixture
generator and the other builds are tracked row by row under "Build scopes", and
only a row marked `in scope` is covered. If any of these stops being true, the
rationale above no longer covers the build and the exception does not stand,
whatever the expiry date says.

`tools/test_rustsec_0620_assumptions.sh` is a tripwire for honest drift: a
fail-closed scan for the patterns below. It cannot stop deliberate obfuscation
of a command, and PR review is the control for that. It runs while `RUSTSEC-2026-0620` is ignored or has an expiry rule, at
the start of `tools/test_audit_ignore_policy.sh`, so Gate 6 and, through the pin
guard, Gate 7 both run it. It fails when:

- any committed `Cargo.lock` resolves `curve25519-dalek` to anything other than
  exactly one instance with the reviewed `4.1.3` version, crates.io source and
  checksum (a bump, a second instance, a changed source, or a new lock that resolves it differently), or one
  of the four reviewed locks (`Cargo.lock`, `fuzz/Cargo.lock`,
  `crates/exo-cgr-methods/guest/Cargo.lock`,
  `crates/exo-cgr-prover/Cargo.lock`) is missing;
- `ci.yml` does not contain exactly one pinned `nightly-2026-09-21` formatter
  toolchain line and one `cargo +nightly-2026-09-21 fmt --all -- --check` line
  in the same job with no other `run:` or `uses:` step between them or after the
  fmt command, or `nightly` appears
  anywhere else in a workflow, any `Dockerfile*`, a `.cargo/config*` file or a
  file anywhere under `tools/`. Four reviewed formatter and test-fixture files
  under `tools/` are held to an exact reviewed count of nightly lines instead, and
  any of those lines that runs `cargo`, `rustc` or `rustup` must be the fmt
  check alone, not chained with another command. The guard script's own shell
  prefix before its checker starts is scanned for compiler references;
  any `rust-toolchain*` file is a failure;
- a workflow `toolchain:` value is not a literal `1.x.y`, `stable` or the pinned
  formatter, a `cargo +<toolchain>` selector is not a literal `1.x.y`, a workflow
  uses `rustup default` or `rustup override`, a workflow sets `RUSTC`,
  `RUSTC_WRAPPER`, `RUSTC_WORKSPACE_WRAPPER` or `RUSTUP_TOOLCHAIN` as a YAML key,
  a workflow script assigns `RUSTC`, `RUSTC_WRAPPER` or `RUSTC_WORKSPACE_WRAPPER`
  other than the reviewed release forms (`RUSTC="$rustc_path"` and empty
  wrappers),
  a literal `RUSTUP_TOOLCHAIN` or `RELEASE_TRUSTED_RUST_TOOLCHAIN` value in a
  script is not a literal `1.x.y`, or a cargo config sets `rustc`, a wrapper or a
  linker (including dotted and quoted keys and `[env]` entries); or
- those files select the `curve25519_dalek_backend`, an AVX-512 feature, or a
  native or explicit CPU target.

When it fails, the owner re-reviews this record. The fix is to remove the cause
or to approve a changed analysis on #928. Moving the expiry date does not
satisfy it. A matching policy check fails if `RUSTSEC-2026-0620` is ignored
without its expiry rule.

Not guarded, so manual and covered by the weekly owner check below:

- a nightly toolchain, `RUSTC` or `RUSTFLAGS` supplied from outside the
  repository, such as runner, repository or organization settings,
  `rustup override`, or a developer's environment, and toolchain or compiler
  selection that the release workflow derives from variables at run time;
- scripts outside `tools/`, job `container:` or service images, and third-party
  or local builds;
- the Docker recipes, which build without `--locked` and from a mutable base
  image tag, so the lock scan does not prove what they resolve;
- vendored or renamed copies of the dalek source that do not appear as a
  `curve25519-dalek` lock entry;
- the effective compiler, target and flags of any published artifact. That is
  the provenance work on #928 and this record does not establish it;
- the guest compiler, channel, target and flags, and the operator's environment
  and compiler when the fixture generator is run. The guard reads the guest and
  generator locks and the checked-in cargo configs, but it does not read the
  guest build, the guest `rustc` or the generator's command line.

## Exit criteria

Exit means removing the ignore from `.cargo/audit.toml` and `deny.toml`, and the
`[exceptions.RUSTSEC-2026-0620]` rule from `.cargo/audit-expiry.toml`, and
retiring the `tools/test_rustsec_0620_assumptions.sh` call in
`tools/test_audit_ignore_policy.sh` together with the boundary steps in
`ci.yml` and their contract in `tools/test_ci_supply_chain_hardening.sh`. It needs
both of these, recorded on #928:

1. The resolved graph rules out affected instances. Every `curve25519-dalek`
   in every committed lockfile (a per-manifest inventory) and in
   `cargo tree -i curve25519-dalek@<version> --target all -e all` for each
   version found is outside `1.1.0` to `5.0.0`, meaning `>=5.1.0` or absent.
   That needs `frost-ed25519`, `frost-ristretto255`, `ed25519-dalek`,
   `x25519-dalek` and `snow` (or its replacement) to allow a patched release.
2. Hosted Gates 6 and 7 pass on the exact candidate head with the ignore, the
   expiry rule, the assumptions guard call and the boundary steps removed.

An upstream release being available is not exit evidence on its own.

Renewal is separate from exit and is not part of this proposal. This record
neither requests nor pre-approves one. At the 2026-12-28 check the owner
decides whether to upgrade or to open a separate renewal request. A renewal
needs its own written approval on #928 under the approval rule above, plus a
reviewed change to the date in `.cargo/audit-expiry.toml`.

If neither exit nor an approved renewal happens by 2027-01-04, the expiry check
fails on 2027-01-05. The exception is not renewed silently.

## Monitoring

The exception owner checks weekly, on Mondays, for: a new `frost-ed25519` or
`frost-ristretto255` release, a change to the advisory, the expiry being 10
days away or less, and the unguarded items listed under "Invalidation before
expiry". The owner records the outcome on #928. The first check inside
that window is Monday 2026-12-28. On that check the owner decides, with review
time left, between the upgrade and a renewal request.

## Release posture

This exception does not authorize publication. Per #928, artifact provenance
must be complete before any release, and the publication stop stays in place.
Passing Gates 6 and 7 with this exception is not release evidence. Artifact
provenance stays open on #928. Nothing here establishes the effective compiler
or dependency of any published artifact, and this record does not narrow that
item. Before
release, #928 still requires, at least: a named provenance lead; the candidate
digest, source commit and lockfile; the effective compiler, target and flags;
signed provenance and artifact inspection; the reviewed security record;
historical receipt byte, ID and signature compatibility results; and fresh
passing CI for the exact candidate.

## Verification

Run on 2026-12-04 on this PR's standalone head (`37d26140`, `snow` 0.9.6) with
`cargo-audit 0.22.2` (CI pins `0.22.1`), `cargo-deny 0.19.2` and the advisory
database at 1597 advisories:

- Before the change, `cargo audit --deny unsound --deny unmaintained` reported
  two vulnerabilities: `RUSTSEC-2026-0620` and `RUSTSEC-2026-0626`.
- After the change on this branch, it reports only `RUSTSEC-2026-0626`. `cargo
  deny check advisories` agrees.
- On a scratch checkout of this branch with the two commits of PR #931
  (`4aa27127` and `3ac3ff8f`) applied, `cargo audit` exits 0, `cargo deny check`
  reports advisories, bans, licenses and sources ok, and
  `tools/test_audit_ignore_policy.sh` and
  `tools/test_security_critical_dependencies_pinned.sh` pass. That combination
  is not a merged revision.
- `EXOCHAIN_AUDIT_POLICY_TODAY=2027-01-04` passes and `2027-01-05` fails the
  expiry check.
- Everything above is local and describes the standalone head. Hosted CI
  results for the #939 head `c4dbb39e`, including the boundary steps in Gates 6
  and 7, are in the #939 record set (comment 7447236736). They are not part of
  this record.
