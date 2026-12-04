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
naming 0620). The steps use `if: ${{ !cancelled() }}`, so they run while 0626
keeps the earlier steps red. The check also fails if the `RUSTSEC-2026-0620`
rule has no `disposition` field set to this record's path, or if the file is
missing or empty, so the written record cannot be deleted while the ignore
stays. Older exceptions keep the field optional.

Scope. This record covers `RUSTSEC-2026-0620` only. `RUSTSEC-2026-0626` (`snow`)
is a separate finding with its own disposition. It is addressed separately by
[PR #931](https://github.com/exochain/exochain/pull/931) (`snow` 0.9.7). It is
not ignored here and stays enforced. Until #931 merges, Gates 6 and 7 stay red
on `0626`, so this change alone does not turn them green.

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
same version is locked in `fuzz/Cargo.lock` and
`crates/exo-cgr-methods/guest/Cargo.lock`. Direct dependents, from `cargo tree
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

Conclusion: **not reachable in any build that the checked-in CI, release
workflow or Dockerfiles define, for the locked `curve25519-dalek 4.1.3`. High
confidence for those recipes. Digest-bound evidence for actual artifacts is
unverified, and confidence for third-party builds is lower.**

Verified from source and build configuration:

1. In `curve25519-dalek 4.1.3`, every AVX-512 code path in `src/backend/mod.rs`
   is behind `cfg(all(curve25519_dalek_backend = "simd", nightly))`. `build.rs`
   sets `cfg(nightly)` only when `rustc` reports the nightly channel. On stable
   the AVX-512 code is not compiled, so runtime CPU detection never selects it.
2. Every compiling job in those recipes uses stable Rust: CI (`1.98.1`; `1.97.1`
   for the SBOM dry-run; `1.94.0` for the MSRV check), the release workflow
   (`1.97.1`, including the `x86_64-unknown-linux-gnu` archive), and both Rust
   Dockerfiles, `Dockerfile` and `deploy/Dockerfile.node`
   (`rust:1.98.1-slim-bookworm`). The only nightly in CI is `nightly-2026-09-21`
   for `cargo fmt --check`, which does not compile dependency code.
3. No `RUSTFLAGS`, `.cargo/config.toml`, workflow or Dockerfile sets
   `curve25519_dalek_backend`, `target-cpu=native` or an AVX-512 target feature.
4. The `aarch64` targets in CI and releases, `wasm32`, and the RISC Zero guest
   (`riscv32`) are not `x86_64`, so the advisory's architecture condition is not
   met for them. The `x86_64` builds are covered by items 1 to 3.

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

## Invalidation before expiry

The exception rests on two facts: the locks resolve `curve25519-dalek` to
exactly the reviewed `4.1.3`, and every compiling build uses stable Rust with
no backend selection. If either stops being true, the rationale above no longer
covers the build and the exception does not stand, whatever the expiry date
says.

`tools/test_rustsec_0620_assumptions.sh` is a tripwire for honest drift: a
fail-closed scan for the patterns below. It cannot stop deliberate obfuscation
of a command, and PR review is the control for that. It runs while `RUSTSEC-2026-0620` is ignored or has an expiry rule, at
the start of `tools/test_audit_ignore_policy.sh`, so Gate 6 and, through the pin
guard, Gate 7 both run it. It fails when:

- any committed `Cargo.lock` resolves `curve25519-dalek` to anything other than
  exactly one instance with the reviewed `4.1.3` version, crates.io source and
  checksum (a bump, a second instance, a changed source, or a new lock), or one
  of the three reviewed locks (`Cargo.lock`, `fuzz/Cargo.lock`,
  `crates/exo-cgr-methods/guest/Cargo.lock`) is missing;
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
  the provenance work on #928 and this record does not establish it.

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

Run on 2026-12-04 with `cargo-audit 0.22.2` (CI pins `0.22.1`), `cargo-deny
0.19.2` and the advisory database at 1597 advisories:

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
- Everything above is local. Hosted CI results for the exact head of the pull
  request, including the boundary steps in Gates 6 and 7, will be linked on PR
  #935 once both job logs exist for the tested revision. They are not part of
  this record.
