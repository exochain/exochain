<!-- Copyright 2026 Exochain Foundation -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# 0.4.0 publication-readiness record

This file is the publication-readiness record for package publication of ExoChain v0.4.0.
The last verified published release remains v0.2.7 in
`governance/releases/published-release-snapshot.json`.
This record does not claim that 0.4.0 is published.
It supersedes the draft record on PR #893 (head `86e9c082d8f21da1a9f732bfcd71c39e2c8775e3`).
Every status marked pending below describes the state when this record was written.
Evidence that can exist only after this record is merged is linked on the release pull request against the unchanged merge commit, because this file cannot be edited without changing the commit to be tagged.

## Scope

The pre-1.0 minor increment covers mandatory production MCP authorization and
unknown-field rejection at the generic Autonomous Volition Credential endpoint.
PR #891 is that API change.
`CHANGELOG.md` lists the full 0.4.0 contents, including the offline receipt verifier
`exochain-verify` and its breaking API changes, and the dependency security updates
made since the original 0.4.0 version alignment.
First-party package versions move together.
The original version alignment did not upgrade third-party dependencies; later security updates did.
Version alignment and regenerated SDK distributions still have to pass in the release workflow.

CrossChecked anchor authority `provision`, `retire`, and `revoke`, and the
admission of new CrossChecked anchor records, are disabled in 0.4.0 by the
disabled-write boundary for #880 included in this release pull request. The
owner commands are refused at dispatch, before any command file, key, or
storage is accessed, and the registry refuses the same operations when called
directly. No configuration, Cargo feature, or build enables them. Configured
startup opens the existing registry read-only and does not open the signing
journal or read database time. No independently verifiable first-effect claim
is made for these operations. Authenticated readback, byte-identical replay of
committed records, and typed conflicts remain available. The broader
first-effect transition work is not part of this release. `CHANGELOG.md` and
`docs/guides/crosschecked-anchor-authority-owner-runbook.md` describe this
boundary.

## Package publication

The preparation baseline is `2fdf789919a5500bad5d37f928165c9f70a57d87`.
Bob Stewart named that commit as the preparation baseline on
[#917](https://github.com/exochain/exochain/issues/917#issuecomment-8084184536).
The preparation baseline is not the tag target.

The package-publication commit is the merge commit of the release pull request that introduces this record.
That commit is created on `main` when that pull request merges.
This record cannot contain the SHA of that commit.
The signed tag `v0.4.0` lands on that merge commit.
Commit `2be2549262f3aafa351afeab4a907b3db594cc19`, the merge of PR #892, was the tested candidate for an earlier draft. It is history only.

### Order of gates

1. Bob Stewart records his written security decision on #928. Pending.
2. If that decision renews the `RUSTSEC-2026-0620` exception, the renewal lands in a separate signed policy pull request after the decision, as proposed in
   [#928](https://github.com/exochain/exochain/issues/928#issuecomment-8162640706). It is not a commit in the release pull request. Pending.
3. If the release relies on that renewal, the release pull request is updated so that its head contains the policy change before merge, because the tag target must contain any policy change it relies on. Pending.
4. Bob Stewart gives his personal sign-off before merge, as reserved under Sign-off. If that sign-off changes the head, it comes before the two independent approvals. Pending.
5. Two distinct, independent human maintainers approve the final head of the release pull request (`CONTRIBUTING.md`). Approvals on PR #893 do not carry over. Pending.
6. The release pull request merges. The resulting commit on `main` is the proposed tag target. Pending.
7. Fresh full Constitutional CI, including Gate 10, passes on that merge commit. Pending.
8. Bob Stewart confirms that commit before formal #917 acceptance begins, as he required on
   [#917](https://github.com/exochain/exochain/issues/917#issuecomment-8126749665). Pending.
9. The #917 Level 3 acceptance run is completed on that same commit, with Matt Butler's explicit confirmation that he was independent of the verifier implementation. Pending.
10. Bob Stewart gives final confirmation on that one commit after the #917 results, with the #917 results, the #928 disposition, CI and the SBOM bound to it. Pending.
11. An approved signer creates the annotated signed tag `v0.4.0` on that commit. Pending.
12. A person dispatches `EXOCHAIN Release` with `operation=release`,
    `version=0.4.0`, and `dry_run=false` on the commit that tag peels to. Pending.

Records from steps 7 through 10 are linked on the release pull request against the unchanged merge commit.
They are not added to the tree, because adding them would create a different commit.

### Workflow controls

The dispatch uses the existing environments `release` and `release-second`.
`VERSIONING.md` names `release`, then `release-second`.
This file does not create the tag, dispatch the workflow, or publish a registry.
Pushing the tag does not start `EXOCHAIN Release`.
A signed tag identifies source.
A signed tag does not by itself establish publication.
`.github/workflows/release.yml` does not read this file.
`tools/write_ci_candidate.py` always sets `publication_authorized` to false.
This record cannot change that field.

The job `approve` binds `release`.
The job `approve-second` binds `release-second`.
Those two jobs run at the same time.
Both jobs must succeed before `verify-signed-tag`.
Live publisher jobs bind `release` again.
Live publisher jobs do not bind `release-second`.
GitHub does not reuse one environment approval across jobs.
One environment is one-of.
Two environments are two-of.
Two reviewers on one environment are not two-person control.
Both environments already exist.
Workflow source does not prove the live reviewer lists.
This record does not include that inspection.
A live dispatch still needs current repository-setting evidence that two distinct approvals are enforced.

A dry run still traverses `release`.
Every dispatch traverses `release` and `release-second`.
A dry run skips the signed-tag requirement, the SBOM and SLSA jobs, registry publication, and GitHub Release creation.
A dry run does not skip `release`.
A dry run does not create a draft GitHub Release.

## Signature

Bob Stewart signs governance records himself.
The sign-off below is reserved for him.
An earlier pull-request approval is not this sign-off.
Bob Stewart's [2026-12-27 authorization](https://github.com/exochain/exochain/pull/893#issuecomment-8126749414)
superseded his earlier publication hold and kept all required checks, signatures and independent approvals in place.
It does not confirm the merge commit of this change.

## Sign-off

Pending. Bob Stewart's personal sign-off before merge is step 4 of the order of gates.
If it is recorded in this file, it changes the head, so it comes before the two independent approvals.
His confirmation of the merge commit and his final confirmation after the #917 results
are steps 8 and 10. They are linked on the release pull request against the unchanged merge commit.

## Independent acceptance (#917)

Status: pending. Tracked on [#917](https://github.com/exochain/exochain/issues/917).
Bob Stewart [supports Matt Butler](https://github.com/exochain/exochain/issues/917#issuecomment-8084184536)
as the independent reviewer, subject to his explicit confirmation that he was independent of the verifier implementation.
That confirmation is pending.
Formal Level 3 acceptance begins only after Bob Stewart confirms the proposed commit.
The independently authenticated trust inputs and the observed results, including the independently bounded Deny case, must be recorded against that commit.

## Security disposition (#928)

Status: pending. Tracked on [#928](https://github.com/exochain/exochain/issues/928).
Bob Stewart's written security decision is not recorded.

Proposal, not policy: the [revised 2026-12-28 proposal](https://github.com/exochain/exochain/issues/928#issuecomment-8162640706)
asks for a `RUSTSEC-2026-0620` cutoff of 2027-01-30 and a remediation review on 2027-01-15.
It supersedes the 2027-02-04 cutoff and deferred review in the
[earlier recommendation](https://github.com/exochain/exochain/issues/928#issuecomment-8160300106)
that was [linked on PR #893](https://github.com/exochain/exochain/pull/893#issuecomment-8160300465).
See the [response on #928](https://github.com/exochain/exochain/issues/928#issuecomment-8166810415).
Unknown build inputs still limit what can be concluded about shipped artifacts.

Effective policy: the exception in `.cargo/audit-expiry.toml` expires on 2027-01-04.
Unless remediation or a separately approved renewal takes effect by then, the gates refuse from 2027-01-05 UTC.
Any renewal goes in a separate signed policy pull request after Bob Stewart's written decision, not in a commit of the release pull request.
A renewal merged later on `main` does not change an earlier commit, so any renewal this release depends on must be brought into the release pull request before merge and be in the tagged commit.
For any renewal, the signed commit, both boundary logs and the independent approvals are linked to the same decision.

## CI evidence

Constitutional CI run
[50138417886](https://github.com/exochain/exochain/actions/runs/50138417886)
succeeded on the preparation baseline `2fdf789919a5500bad5d37f928165c9f70a57d87` on 2026-12-17.
All 43 jobs passed, including All Constitutional Gates and Release Candidate Readiness.
Run [41359466850](https://github.com/exochain/exochain/actions/runs/41359466850) on `2be25492` is history only.
Later Gate 10 evidence on `29e8ef90` and its pre-merge test merge `93e2a40c` is listed in the Candidate section below.
None of these runs covers the merge commit of this change.
Do not transfer these runs, or the pull request checks, forward (`docs/continuous-release.md`).
Constitutional CI on the merge commit: pending.

## SBOM reconciliation

### Historical result (superseded)

The earlier 0.4.0 record cited the canonical digest
`b1e79bc4aef94740a946263dac6a6f26270c90ada59c2420c98b80efa8f7791f`.
That value is the one pinned at `86e9c082d8f21da1a9f732bfcd71c39e2c8775e3`, the head of PR #893.
[Gate 10 on `86e9c082`](https://github.com/exochain/exochain/actions/runs/41973475408/job/127066824699) passed with a 32-file corpus.
That corpus predates the offline verifier crate `exochain-verify`.
This value is kept as historical evidence only. It is not the reference for this candidate.

### Preparation baseline

- Lockfile: [`Cargo.lock` at `2fdf7899`](https://github.com/exochain/exochain/blob/2fdf789919a5500bad5d37f928165c9f70a57d87/Cargo.lock) (git blob `eec0de379ae5b251c89a44b1b5f2514ad498b442`, SHA-256 of file contents `62e45c0346e8be232b0c30744f26167d2990105540304d36ec4f6f1c8b338ce3`).
- Gate 10 evidence: [Gate 10 on `2fdf7899`](https://github.com/exochain/exochain/actions/runs/50138417886/job/154604116248) succeeded on 2026-12-17. Its "Validate SBOM output" step requires exactly 33 raw files, and its "Canonical release SBOM semantic boundary" step runs `bash tools/test_verify_release_sbom.sh`.
- Two byte-identical canonical outputs: [`tools/test_verify_release_sbom.sh`](https://github.com/exochain/exochain/blob/2fdf789919a5500bad5d37f928165c9f70a57d87/tools/test_verify_release_sbom.sh#L88-L116) validates the same raw corpus twice, requires both digests to equal the pinned digest, and requires the two output directories to be identical.
- Canonical digest for cargo-cyclonedx 0.5.9:
  `dfd65e295833b380dd79193e54ab9c6bf167fa394d638ea490a7707d08cf7893`
- The live release comparison and Gate 10 both read the pinned digest from the `expected_digest` assignment in `tools/test_verify_release_sbom.sh`.
  The digest in this section is preparation-baseline evidence. It is kept as recorded and is not the value the record test checks.
  The authoritative candidate value is stated once, in the Candidate section below.
  `tools/test_release_sbom_digest_gate.py` fails if that candidate value differs from the assignment, and fails if the digest in this section is rewritten.
  Independent review of this digest is pending.
- The 33-file corpus includes `exochain-verify`. The corpus is the committed source. No `*.cdx.json` corpus is checked in.

### Candidate

The release pull request changes `crates/exo-node/` under `crates/`.
[Commit `29e8ef90`](https://github.com/exochain/exochain/commit/29e8ef90dcdeabdd20a1f0d53600d9ae0e060f0a) disables CrossChecked anchor writes for 0.4.0 (#880).
The follow-up change in this release pull request formats node tests, moves the admin CLI tests into their parent module, and clarifies a comment.
The release pull request also carries the RISC Zero 3.2.0 advisory upgrade, which changes the `Cargo.toml` manifests of five crates, the workspace `Cargo.lock`, the CGR guest lock and the CGR prover lock, and refreshes the pinned digest in `tools/test_verify_release_sbom.sh`.
It does not change `tools/verify_release_sbom.py`.
The CGR guest was rebuilt with the upgraded stack, which changed the reviewed guest image id, and the Composite and Groth16 CGR receipt fixtures, the CGR envelope and the fixture manifest were regenerated together with it.
The SBOM was regenerated locally after the dependency upgrade, using `tools/test_verify_release_sbom.sh` on an isolated snapshot containing those changes, twice with byte-identical results.
The regenerated canonical digest differs from the preparation baseline and equals the refreshed pinned digest.
The authoritative candidate canonical digest for cargo-cyclonedx 0.5.9 is:
`dd3f5c20aba8657da848c2d55d4aa615051fe8ebbe51025807bbbaf5ebeaf36a`

Hosted Gate 10 evidence on the earlier head `29e8ef90`:

- [Gate 10 on the push run](https://github.com/exochain/exochain/actions/runs/52866077449/job/163659541188#step:12:1), on `29e8ef90`.
- [Gate 10 on the pull request run](https://github.com/exochain/exochain/actions/runs/52866083424/job/163659562136#step:12:1), on the pre-merge test merge [`93e2a40c`](https://github.com/exochain/exochain/commit/93e2a40cf2addc53344c49ea1cd85c7f912747f7) of `29e8ef90` into `2fdf7899`.

Both Gate 10 jobs passed: each accepted all 33 canonical SBOM files against the pinned digest and rejected the same inventory after one file changed.
Both complete workflow runs failed because of Gate 5 (Format Check) and Gate 9 (Repo Hygiene).
Those two runs do not cover the commit that contains this correction.
Fresh CI results, including Gate 10, for the release pull request head that contains this correction are linked in that pull request's description after the push, because a commit cannot contain its own CI results.
The pre-merge test merge is not the merge commit to be tagged.
A matching SBOM does not identify the shipped node bytes.
Gate 10 evidence on the merge commit: pending.
If `Cargo.toml`, `Cargo.lock`, any file under `crates/`, or either SBOM tool above changes before merge, the digest must be regenerated and reviewed.

### Blocking comparison before the first registry write

At the preparation baseline the release workflow checked only the shape of its digest
([release.yml lines 1482–1493](https://github.com/exochain/exochain/blob/2fdf789919a5500bad5d37f928165c9f70a57d87/.github/workflows/release.yml#L1482-L1493)).
In response to the [request for a checkpoint before the first crates.io write](https://github.com/exochain/exochain/pull/893#issuecomment-8171552235),
this change adds the step "Require live canonical SBOM digest to match pinned digest"
to job `validate-sbom` ("Validate and canonicalize Release SBOM").

1. Job `generate-sbom` runs cargo-cyclonedx 0.5.9 with `SOURCE_DATE_EPOCH=0` and requires exactly 33 raw SBOMs.
2. In `validate-sbom`, "Strictly validate and canonicalize raw SBOMs" computes `canonical_sbom_sha256`.
3. The next step reads the pinned digest from the `expected_digest` assignment in `tools/test_verify_release_sbom.sh`, taken from the Git objects of the dispatched commit. That is the same value Gate 10 enforces. It also requires the dispatched commit to equal the validated commit and the signed tag's commit, and the release version to equal the reviewed corpus version.
4. The step prints the live digest, the pinned digest and the result in the run log and the job summary. Only an exact match continues. A missing, empty or malformed value on either side, an ambiguous pin, or a mismatch fails the job.
5. Only then is artifact `sbom-0.4.0` uploaded (retained for 90 days).
6. `attest-release` needs `validate-sbom`, and `publish` ("Publish Exact crates.io Candidates") needs `attest-release`. The npm and PyPI publishers and `github-release` follow `publish`. For `operation=release`, no registry write can start unless the comparison passed.
7. The existing `release` environment review on each publisher stays in place.

`tools/test_release_sbom_digest_gate.py`, run by `tools/test_release_sbom_boundary.sh` in Gate 9, executes this step and checks its placement and the job dependencies.
A dry run skips `validate-sbom`, so it cannot supply this evidence. Gate 10 is candidate evidence, not the live check.
The `recover-0.2.7*` operations do not run `validate-sbom`. They accept only version 0.2.7, which the version alignment check rejects on 0.4.0 source.
Live comparison result: pending the release run.

### Release attachment readback

Job `github-release` ("Create GitHub Release") runs after every registry publisher.
Before "Create release", its step "Validate exact GitHub release asset inventory"
checks that the downloaded release assets have the expected names, are regular files and are not empty.
That step now also recomputes the canonical digest from the 33 downloaded SBOM files,
using the same definition as `tools/verify_release_sbom.py`, and requires it to equal
`needs.validate-sbom.outputs.canonical_sbom_sha256`, the digest that `validate-sbom` verified against the pinned digest.
A missing or malformed verified digest, or a downloaded SBOM file whose contents changed, fails the step, so the release is not created.
The step prints both digests and the result in the run log.
This readback protects only the SBOM files attached to the GitHub Release. Registry writes happen earlier and are gated by the blocking comparison above, not by this readback.
`tools/test_release_sbom_digest_gate.py` executes this step offline.

## Deployment

Deployment items 1 through 6 below gate deployment of 0.4.0.
They do not gate package publication.
They stay unchecked.
The deployment target is not chosen.
The operational owner is not chosen.
This file does not deploy a node.

1. Select and record the deployment target and operational owner. Neither is
   established by this candidate; do not infer a commitment from review requests.
2. Deploy an attestation-capable node first. Validate the versioned Autonomous Volition
   Credential request shape and rejection of unknown fields before migrating MCP clients.
3. Configure the independently pinned validator, host action signer, synchronized
   trusted HLC and origin-scoped transport credentials. Authorize provider access,
   data egress and budgets before model calls.
4. Share one durable atomic execution journal across workers in the same
   tenant/actor/idempotency scope. FileExecutionJournal needs POSIX storage and
   directory fsync through its ancestors. Independent disks do not ensure
   distributed exactly-once execution.
5. Verify exact-action success and rejection of denied, stale or tampered
   authorization before tool dispatch; concurrent/restarted duplicate suppression;
   withheld output on receipt outage; cancellation and uncertain-effect escalation
   without automatic action retry; and host-verified completion.
6. Disable dispatch for rollback, preserve journal claims, and reconcile uncertain
   effects before issuing new attempt identities. Never restore an authorization
   bypass as a rollback path.

The authoritative API contract and examples remain in
`packages/exochain-llm-proxy/README.md`.
No live runtime evidence is claimed here.

## Path classification

This record is EXOCHAIN core release metadata.
`.github/workflows/release.yml`, `tools/test_release_sbom_boundary.sh` and
`tools/test_release_sbom_digest_gate.py` are EXOCHAIN core CI/release tooling.
`README.md` and `CHANGELOG.md` carry the documentation entries the docs gate requires.
No adjacent products or historical release records are changed.
