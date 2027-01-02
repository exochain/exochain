// Copyright 2026 Exochain Foundation
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at:
//
//     https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//
// SPDX-License-Identifier: Apache-2.0

//! Server-side CGR RISC Zero proving.
//!
//! Envelope construction is always available. Generating a receipt requires
//! the `prove` feature (the RISC Zero proving toolchain).

use exo_gatekeeper::{CGR_TRACE_SPEC, CgrReductionTrace};
#[cfg(feature = "prove")]
use exo_gatekeeper::{Combinator, CombinatorInput};
use exo_proofs::{
    envelope::{CgrZkPublicInputs, ProofEnvelope},
    error::{ProofError, Result},
};

/// Build the RISC Zero envelope for a produced CGR reduction trace.
///
/// Delegates to [`CgrZkPublicInputs::execution_receipt_envelope`], the field
/// construction shared with the node's CGR verification boundary, so the
/// producer and the consumer derive the identical envelope.
pub fn cgr_proof_envelope(trace: &CgrReductionTrace, image_id: &[u8]) -> Result<ProofEnvelope> {
    Ok(cgr_public_inputs(trace).execution_receipt_envelope(image_id, CGR_TRACE_SPEC.as_bytes()))
}

/// The four CGR public inputs of a produced reduction trace.
#[must_use]
pub fn cgr_public_inputs(trace: &CgrReductionTrace) -> CgrZkPublicInputs {
    CgrZkPublicInputs {
        combinator_hash: trace.combinator_hash,
        input_hash: trace.input_hash,
        output_hash: trace.output_hash,
        trace_hash: trace.trace_hash,
    }
}

/// Canonical-CBOR encode a RISC Zero receipt for [`ProofEnvelope::verify`].
pub fn encode_receipt_cbor<T: serde::Serialize>(receipt: &T) -> Result<Vec<u8>> {
    let mut encoded = Vec::new();
    ciborium::into_writer(receipt, &mut encoded).map_err(|err| {
        ProofError::InvalidProofFormat(format!("failed to CBOR-encode RISC Zero receipt: {err}"))
    })?;
    Ok(encoded)
}

/// Prove that `combinator` reduces `input` and bind the sealed trace into a
/// RISC Zero receipt.
///
/// Uses the prover's default [`risc0_zkvm::ProverOpts`]. Fixture generation
/// uses [`prove_cgr_reduction_with_opts`] to request an explicit receipt
/// format.
#[cfg(feature = "prove")]
pub fn prove_cgr_reduction(
    combinator: &Combinator,
    input: &CombinatorInput,
) -> Result<(ProofEnvelope, Vec<u8>, CgrReductionTrace)> {
    let proof =
        prove_cgr_reduction_with_opts(combinator, input, &risc0_zkvm::ProverOpts::default())?;
    Ok((proof.envelope, proof.receipt_bytes, proof.trace))
}

/// A CGR reduction proven by the RISC Zero guest.
#[cfg(feature = "prove")]
#[derive(Debug)]
pub struct CgrProof {
    /// The CGR envelope the receipt's journal binds.
    pub envelope: ProofEnvelope,
    /// The decoded RISC Zero receipt.
    pub receipt: risc0_zkvm::Receipt,
    /// Canonical-CBOR receipt bytes, as [`ProofEnvelope::verify`] consumes them.
    pub receipt_bytes: Vec<u8>,
    /// The sealed host-side reduction trace.
    pub trace: CgrReductionTrace,
    /// Name of the RISC Zero prover implementation that produced the receipt.
    pub prover_name: String,
}

/// Prove a CGR reduction with explicit [`risc0_zkvm::ProverOpts`], for example
/// [`risc0_zkvm::ProverOpts::composite`] or [`risc0_zkvm::ProverOpts::groth16`].
///
/// Refuses when development mode or a remote (Bonsai) prover is configured
/// through the environment, so a fixture can only come from a real local
/// proof made with the reviewed guest image.
#[cfg(feature = "prove")]
pub fn prove_cgr_reduction_with_opts(
    combinator: &Combinator,
    input: &CombinatorInput,
    opts: &risc0_zkvm::ProverOpts,
) -> Result<CgrProof> {
    prove_cgr_reduction_with_prover(combinator, input, opts, risc0_zkvm::default_prover)
}

/// Prove a CGR reduction through exactly the `r0vm` executable at `r0vm`,
/// as an ipc [`risc0_zkvm::ExternalProver`].
///
/// Unlike [`prove_cgr_reduction_with_opts`], this does not let
/// `default_prover()` pick an `r0vm` from `RISC0_SERVER_PATH`, the rzup
/// installation or `PATH`: the fixture generator resolves one executable
/// with [`resolve_r0vm_executable`], checks that it reports the reviewed
/// release, and proves through that same file. The same development-mode and
/// remote-prover refusals apply.
#[cfg(feature = "prove")]
pub fn prove_cgr_reduction_with_r0vm(
    combinator: &Combinator,
    input: &CombinatorInput,
    opts: &risc0_zkvm::ProverOpts,
    r0vm: &std::path::Path,
) -> Result<CgrProof> {
    prove_cgr_reduction_with_prover(combinator, input, opts, || {
        std::rc::Rc::new(risc0_zkvm::ExternalProver::new("ipc", r0vm))
    })
}

#[cfg(feature = "prove")]
fn prove_cgr_reduction_with_prover(
    combinator: &Combinator,
    input: &CombinatorInput,
    opts: &risc0_zkvm::ProverOpts,
    make_prover: impl FnOnce() -> std::rc::Rc<dyn risc0_zkvm::Prover>,
) -> Result<CgrProof> {
    use exo_cgr_methods::EXOCHAIN_CGR_GUEST_ELF;
    use risc0_zkvm::ExecutorEnv;

    refuse_non_local_or_dev_proving()?;
    if opts.dev_mode() {
        return Err(ProofError::InvalidProofFormat(
            "refusing to prove CGR receipts in RISC Zero development mode".into(),
        ));
    }

    let (_output, trace) = exo_gatekeeper::reduce_with_trace(combinator, input).map_err(|err| {
        ProofError::VerificationFailed(format!("host CGR reduction failed: {err}"))
    })?;
    let image_id = built_guest_image_id()?;
    require_reviewed_guest_image_id(&image_id)?;
    let envelope = cgr_proof_envelope(&trace, &image_id)?;

    let env = ExecutorEnv::builder()
        .write(&envelope)
        .map_err(|err| ProofError::VerificationFailed(format!("executor write envelope: {err}")))?
        .write(combinator)
        .map_err(|err| ProofError::VerificationFailed(format!("executor write combinator: {err}")))?
        .write(input)
        .map_err(|err| ProofError::VerificationFailed(format!("executor write input: {err}")))?
        .build()
        .map_err(|err| ProofError::VerificationFailed(format!("executor env build: {err}")))?;

    let prover = make_prover();
    let prover_name = prover.get_name();
    let prove_info = prover
        .prove_with_opts(env, EXOCHAIN_CGR_GUEST_ELF, opts)
        .map_err(|err| ProofError::VerificationFailed(format!("risc0 prove failed: {err}")))?;
    let receipt_bytes = encode_receipt_cbor(&prove_info.receipt)?;
    Ok(CgrProof {
        envelope,
        receipt: prove_info.receipt,
        receipt_bytes,
        trace,
        prover_name,
    })
}

#[cfg(feature = "prove")]
fn refuse_non_local_or_dev_proving() -> Result<()> {
    let set = |name: &str| std::env::var_os(name).is_some_and(|value| !value.is_empty());
    for name in ["RISC0_DEV_MODE", "BONSAI_API_URL", "BONSAI_API_KEY"] {
        if set(name) {
            return Err(ProofError::InvalidProofFormat(format!(
                "refusing to prove CGR receipts with {name} set: fixtures must be real local proofs"
            )));
        }
    }
    match std::env::var("RISC0_PROVER").unwrap_or_default().as_str() {
        "" | "ipc" | "local" => Ok(()),
        other => Err(ProofError::InvalidProofFormat(format!(
            "refusing to prove CGR receipts with RISC0_PROVER={other}: only the local r0vm (ipc) \
             or in-process prover is allowed"
        ))),
    }
}

/// Derive the CGR guest image id from the embedded, freshly built guest ELF.
///
/// Refuses an empty ELF (the lightweight build without `RISC0_BUILD_GUEST=1`
/// embeds none) and refuses if the id derived from the ELF bytes differs from
/// the id `risc0-build` reported, using the existing little-endian word
/// encoding.
#[cfg(feature = "prove")]
pub fn built_guest_image_id() -> Result<[u8; 32]> {
    use exo_cgr_methods::{EXOCHAIN_CGR_GUEST_ELF, EXOCHAIN_CGR_GUEST_ID};

    if EXOCHAIN_CGR_GUEST_ELF.is_empty() {
        return Err(ProofError::InvalidProofFormat(
            "CGR guest ELF is empty: rebuild from a clean target directory with \
             RISC0_BUILD_GUEST=1 before generating receipts"
                .into(),
        ));
    }
    let derived = risc0_zkvm::compute_image_id(EXOCHAIN_CGR_GUEST_ELF).map_err(|err| {
        ProofError::InvalidProofFormat(format!("cannot derive image id from CGR guest ELF: {err}"))
    })?;
    let derived: [u8; 32] = derived.as_bytes().try_into().map_err(|_| {
        ProofError::InvalidProofFormat("derived CGR guest image id is not 32 bytes".into())
    })?;
    let reported = exo_proofs::cgr_guest_image::image_id_words_to_le_bytes(EXOCHAIN_CGR_GUEST_ID);
    if derived != reported {
        return Err(ProofError::InvalidProofFormat(format!(
            "CGR guest image id derived from the ELF ({}) differs from the id risc0-build \
             embedded ({})",
            hex32(&derived),
            hex32(&reported)
        )));
    }
    Ok(derived)
}

/// Refuse to prove unless `image_id` is the reviewed candidate guest image id
/// published in [`exo_proofs::cgr_guest_image`].
pub fn require_reviewed_guest_image_id(image_id: &[u8; 32]) -> Result<()> {
    let reviewed = exo_proofs::cgr_guest_image::CGR_GUEST_IMAGE_ID;
    if image_id != &reviewed {
        return Err(ProofError::InvalidProofFormat(format!(
            "built CGR guest image id {} is not the reviewed candidate {}; review the guest \
             change and update exo_proofs::cgr_guest_image::CGR_GUEST_IMAGE_ID_WORDS",
            hex32(image_id),
            hex32(&reviewed)
        )));
    }
    Ok(())
}

/// RISC Zero tool release the fixture generator must run under: the exact
/// `--version` output of `r0vm` and of `cargo risczero`.
pub const REVIEWED_RISC0_TOOL_VERSIONS: [(&str, &str); 2] = [
    ("r0vm", "risc0-r0vm 3.2.0"),
    ("cargo risczero", "cargo-risczero 3.2.0"),
];

/// Refuse unless `reported` (the trimmed `--version` output of `tool`) is
/// exactly the reviewed release in [`REVIEWED_RISC0_TOOL_VERSIONS`].
pub fn require_reviewed_tool_version(tool: &str, reported: &str) -> Result<()> {
    let Some((_, expected)) = REVIEWED_RISC0_TOOL_VERSIONS
        .iter()
        .find(|(name, _)| *name == tool)
    else {
        return Err(ProofError::InvalidProofFormat(format!(
            "{tool} is not a reviewed RISC Zero proving tool"
        )));
    };
    if reported.trim() != *expected {
        return Err(ProofError::InvalidProofFormat(format!(
            "refusing to generate CGR fixtures: `{tool} --version` reported {:?}, the reviewed \
             release is {expected:?}",
            reported.trim()
        )));
    }
    Ok(())
}

/// Repository-relative directory the fixture generator writes into.
pub const FIXTURES_DIR: &str = "crates/exo-cgr-prover/fixtures/";

/// `git` arguments whose output [`source_changes_outside_fixtures`] parses:
/// tracked changes plus every untracked file that is not ignored, listed
/// file by file.
pub const SOURCE_STATUS_GIT_ARGS: [&str; 3] = ["status", "--porcelain=v1", "--untracked-files=all"];

/// Paths outside [`FIXTURES_DIR`] that `git status` with
/// [`SOURCE_STATUS_GIT_ARGS`] reports: tracked paths that are modified,
/// staged, renamed, copied or deleted, and untracked (`??`), non-ignored
/// files. Both sides of a rename or copy are reported. Ignored (`!!`) entries,
/// which only appear with `--ignored`, are not source changes and are skipped.
#[must_use]
pub fn source_changes_outside_fixtures(porcelain: &str) -> Vec<String> {
    porcelain
        .lines()
        .filter(|line| !line.trim().is_empty() && !line.starts_with("!! "))
        .flat_map(|line| {
            let paths = line.get(3..).unwrap_or(line);
            paths
                .split(" -> ")
                .map(|path| path.trim_matches('"').to_owned())
                .collect::<Vec<_>>()
        })
        .filter(|path| !path.starts_with(FIXTURES_DIR))
        .collect()
}

/// Name of the RISC Zero proving server executable.
pub const R0VM_EXECUTABLE: &str = "r0vm";

/// Resolve the one `r0vm` executable the fixture generator checks and proves
/// with.
///
/// `server_path` is `RISC0_SERVER_PATH` and `path_var` is `PATH`. A nonempty
/// `RISC0_SERVER_PATH` wins and must name an existing file by absolute path:
/// risc0-zkvm silently falls back to the rzup installation or `PATH` when it
/// does not, so that case refuses here. Otherwise the first absolute `PATH`
/// entry holding an `r0vm` file is used; empty and relative `PATH` entries
/// are skipped so the result never depends on the working directory.
/// `is_file` is the file-existence check (`Path::is_file` in the generator).
pub fn resolve_r0vm_executable(
    server_path: Option<&std::ffi::OsStr>,
    path_var: Option<&std::ffi::OsStr>,
    is_file: impl Fn(&std::path::Path) -> bool,
) -> Result<std::path::PathBuf> {
    if let Some(server_path) = server_path.filter(|value| !value.is_empty()) {
        let path = std::path::PathBuf::from(server_path);
        if !path.is_absolute() {
            return Err(ProofError::InvalidProofFormat(format!(
                "refusing to generate CGR fixtures: RISC0_SERVER_PATH={} is not an absolute path",
                path.display()
            )));
        }
        if !is_file(&path) {
            return Err(ProofError::InvalidProofFormat(format!(
                "refusing to generate CGR fixtures: RISC0_SERVER_PATH={} is not a file, and \
                 risc0-zkvm would silently fall back to another r0vm",
                path.display()
            )));
        }
        return Ok(path);
    }
    let path_var = path_var.unwrap_or_default();
    std::env::split_paths(path_var)
        .filter(|dir| dir.is_absolute())
        .map(|dir| dir.join(R0VM_EXECUTABLE))
        .find(|candidate| is_file(candidate))
        .ok_or_else(|| {
            ProofError::InvalidProofFormat(
                "refusing to generate CGR fixtures: RISC0_SERVER_PATH is unset and no absolute \
                 PATH entry holds an r0vm executable"
                    .into(),
            )
        })
}

/// Refuse unless the `docker image inspect` output for the Groth16 prover
/// `image` (a `repository:tag` reference) records its content digest and id.
///
/// `repo_digests` is `{{json .RepoDigests}}` and must list
/// `<repository>@sha256:<64 lowercase hex>`; `image_id` is `{{.Id}}` and must
/// be `sha256:<64 lowercase hex>`. Returns both trimmed, as the manifest
/// records them. A manifest for a Groth16 receipt is never written without
/// them.
pub fn require_groth16_prover_image_record(
    image: &str,
    repo_digests: &str,
    image_id: &str,
) -> Result<(String, String)> {
    let is_sha256 = |value: &str| {
        value.strip_prefix("sha256:").is_some_and(|hex| {
            hex.len() == 64
                && hex
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        })
    };
    let repository = match image.rsplit_once(':') {
        Some((repository, tag)) if !tag.contains('/') => repository,
        _ => image,
    };
    let repo_digests = repo_digests.trim();
    let listed = repo_digests
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
        .map(|inner| {
            inner
                .split(',')
                .map(|entry| entry.trim().trim_matches('"'))
                .any(|entry| {
                    entry
                        .strip_prefix(repository)
                        .and_then(|rest| rest.strip_prefix('@'))
                        .is_some_and(is_sha256)
                })
        })
        .unwrap_or(false);
    if !listed {
        return Err(ProofError::InvalidProofFormat(format!(
            "refusing to write the CGR fixture manifest: the Groth16 prover image {image} has no \
             {repository}@sha256 repo digest (docker reported {repo_digests:?})"
        )));
    }
    let image_id = image_id.trim();
    if !is_sha256(image_id) {
        return Err(ProofError::InvalidProofFormat(format!(
            "refusing to write the CGR fixture manifest: the Groth16 prover image {image} id \
             {image_id:?} is not a sha256 digest"
        )));
    }
    Ok((repo_digests.to_owned(), image_id.to_owned()))
}

/// Lowercase hex of a 32-byte value.
#[must_use]
pub fn hex32(bytes: &[u8; 32]) -> String {
    use std::fmt::Write as _;
    bytes
        .iter()
        .fold(String::with_capacity(64), |mut out, byte| {
            let _ = write!(out, "{byte:02x}");
            out
        })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use exo_gatekeeper::{Combinator, CombinatorInput, reduce_with_trace};
    use exo_proofs::envelope::{BackendId, ProofStatementKind};

    use super::*;

    #[test]
    fn envelope_public_inputs_match_produced_trace() {
        let combinator = Combinator::Identity;
        let input = CombinatorInput::new().with("k", "v");
        let (_out, trace) = reduce_with_trace(&combinator, &input).unwrap();
        let envelope = cgr_proof_envelope(&trace, &[7u8; 32]).unwrap();
        let public = CgrZkPublicInputs::from_public_inputs(&envelope.public_inputs).unwrap();
        assert_eq!(public.trace_hash, trace.trace_hash);
        assert_eq!(envelope.backend_id, BackendId::RiscZero);
        assert_eq!(envelope.domain_separator, CGR_TRACE_SPEC.as_bytes());
    }

    #[test]
    fn envelope_fields_follow_the_cgr_contract() {
        let combinator = Combinator::Identity;
        let input = CombinatorInput::new().with("k", "v");
        let (_out, trace) = reduce_with_trace(&combinator, &input).unwrap();
        let image_id = exo_proofs::cgr_guest_image::CGR_GUEST_IMAGE_ID;
        let envelope = cgr_proof_envelope(&trace, &image_id).unwrap();
        assert_eq!(
            envelope.statement_kind,
            ProofStatementKind::ExecutionReceipt
        );
        assert_eq!(envelope.backend_id, BackendId::RiscZero);
        assert_eq!(envelope.version, 1);
        assert_eq!(
            envelope.public_inputs,
            vec![
                trace.combinator_hash.as_bytes().to_vec(),
                trace.input_hash.as_bytes().to_vec(),
                trace.output_hash.as_bytes().to_vec(),
                trace.trace_hash.as_bytes().to_vec(),
            ]
        );
        assert_eq!(envelope.commitment_roots, vec![trace.trace_hash]);
        assert_eq!(envelope.verifier_key_or_image_id, image_id.to_vec());
    }

    #[test]
    fn unreviewed_guest_image_id_is_refused() {
        let reviewed = exo_proofs::cgr_guest_image::CGR_GUEST_IMAGE_ID;
        assert!(require_reviewed_guest_image_id(&reviewed).is_ok());
        let mut other = reviewed;
        other[0] ^= 1;
        assert!(require_reviewed_guest_image_id(&other).is_err());
    }

    /// The exo-cgr-methods image id (risc0-build's in a RISC0_BUILD_GUEST=1
    /// build, the reviewed constant in the lightweight build) must be the
    /// reviewed candidate in both words and little-endian bytes.
    #[cfg(feature = "prove")]
    #[test]
    fn methods_image_id_matches_reviewed_candidate() {
        use exo_proofs::cgr_guest_image::{CGR_GUEST_IMAGE_ID, CGR_GUEST_IMAGE_ID_WORDS};
        assert_eq!(
            exo_cgr_methods::EXOCHAIN_CGR_GUEST_ID,
            CGR_GUEST_IMAGE_ID_WORDS
        );
        assert_eq!(exo_cgr_methods::guest_image_id_bytes(), CGR_GUEST_IMAGE_ID);
    }

    #[test]
    fn only_the_reviewed_tool_releases_are_accepted() {
        require_reviewed_tool_version("r0vm", "risc0-r0vm 3.2.0\n").unwrap();
        require_reviewed_tool_version("cargo risczero", "cargo-risczero 3.2.0").unwrap();
        for (tool, reported) in [
            ("r0vm", "risc0-r0vm 3.0.5"),
            ("r0vm", "risc0-r0vm 3.1.0"),
            ("r0vm", "risc0-r0vm 3.1.1"),
            ("r0vm", "unavailable: No such file or directory"),
            ("r0vm", ""),
            ("cargo risczero", "cargo-risczero 3.0.5"),
            ("cargo risczero", "risc0-r0vm 3.1.0"),
            ("rzup", "rzup 0.6.0"),
        ] {
            let err = require_reviewed_tool_version(tool, reported).unwrap_err();
            assert!(format!("{err}").contains(tool), "{tool}: {err}");
        }
    }

    #[test]
    fn only_fixture_changes_are_allowed_in_the_source_tree() {
        assert!(source_changes_outside_fixtures("").is_empty());
        assert!(
            source_changes_outside_fixtures(
                " M crates/exo-cgr-prover/fixtures/cgr_receipt_fixtures_v3_1.json\n\
                 A  crates/exo-cgr-prover/fixtures/new.cbor\n"
            )
            .is_empty()
        );
        assert_eq!(
            source_changes_outside_fixtures(
                " M crates/exo-cgr-prover/fixtures/a.cbor\n M Cargo.lock\nD  crates/exo-proofs/src/riscz.rs\n"
            ),
            vec!["Cargo.lock", "crates/exo-proofs/src/riscz.rs"]
        );
        assert_eq!(
            source_changes_outside_fixtures(
                "R  crates/exo-cgr-prover/src/lib.rs -> crates/exo-cgr-prover/fixtures/lib.rs\n"
            ),
            vec!["crates/exo-cgr-prover/src/lib.rs"]
        );
    }

    #[test]
    fn source_status_lists_untracked_files_individually() {
        assert_eq!(
            SOURCE_STATUS_GIT_ARGS,
            ["status", "--porcelain=v1", "--untracked-files=all"]
        );
    }

    #[test]
    fn untracked_files_outside_fixtures_are_refused() {
        // Untracked files inside the fixtures directory are the generator's
        // own output and are allowed.
        assert!(
            source_changes_outside_fixtures(
                "?? crates/exo-cgr-prover/fixtures/cgr_identity_v3_1_groth16_receipt.cbor\n"
            )
            .is_empty()
        );
        // An untracked build input, such as a cargo config, is refused.
        assert_eq!(
            source_changes_outside_fixtures(
                "?? .cargo/config.toml\n?? crates/exo-cgr-prover/fixtures/new.cbor\n\
                 ?? crates/exo-cgr-prover/target/release/build/x\n"
            ),
            vec![
                ".cargo/config.toml",
                "crates/exo-cgr-prover/target/release/build/x"
            ]
        );
        // Mixed tracked and untracked changes are all reported, in order.
        assert_eq!(
            source_changes_outside_fixtures(" M Cargo.lock\n?? crates/exo-proofs/src/extra.rs\n"),
            vec!["Cargo.lock", "crates/exo-proofs/src/extra.rs"]
        );
        // A path that only shares the directory's prefix is outside it.
        assert_eq!(
            source_changes_outside_fixtures("?? crates/exo-cgr-prover/fixtures-old/a.cbor\n"),
            vec!["crates/exo-cgr-prover/fixtures-old/a.cbor"]
        );
        // Ignored entries (only listed with --ignored) are not source changes.
        assert!(source_changes_outside_fixtures("!! target/debug/build\n").is_empty());
    }

    #[test]
    fn renames_report_whichever_side_is_outside_fixtures() {
        assert_eq!(
            source_changes_outside_fixtures(
                "R  crates/exo-cgr-prover/fixtures/a.cbor -> crates/exo-proofs/tests/a.cbor\n"
            ),
            vec!["crates/exo-proofs/tests/a.cbor"]
        );
        assert_eq!(
            source_changes_outside_fixtures("RM README.md -> docs/README.md\n"),
            vec!["README.md", "docs/README.md"]
        );
        assert!(
            source_changes_outside_fixtures(
                "R  crates/exo-cgr-prover/fixtures/a.cbor -> crates/exo-cgr-prover/fixtures/b.cbor\n"
            )
            .is_empty()
        );
    }

    #[test]
    fn r0vm_resolution_uses_one_absolute_executable() {
        use std::{
            ffi::OsStr,
            path::{Path, PathBuf},
        };
        let files = [
            "/opt/risc0/r0vm",
            "/home/u/.cargo/bin/r0vm",
            "/usr/local/bin/r0vm",
        ];
        let is_file = |path: &Path| files.iter().any(|file| Path::new(file) == path);
        let path_var = OsStr::new("relative/bin:/home/u/.cargo/bin:/usr/local/bin");

        // RISC0_SERVER_PATH wins over PATH.
        assert_eq!(
            resolve_r0vm_executable(Some(OsStr::new("/opt/risc0/r0vm")), Some(path_var), is_file)
                .unwrap(),
            PathBuf::from("/opt/risc0/r0vm")
        );
        // Unset or empty RISC0_SERVER_PATH: first absolute PATH entry with r0vm.
        for server_path in [None, Some(OsStr::new(""))] {
            assert_eq!(
                resolve_r0vm_executable(server_path, Some(path_var), is_file).unwrap(),
                PathBuf::from("/home/u/.cargo/bin/r0vm")
            );
        }
        // Relative and empty PATH entries are skipped, even when they would match.
        let relative_first = |path: &Path| path == Path::new("bin/r0vm") || is_file(path);
        assert_eq!(
            resolve_r0vm_executable(
                None,
                Some(OsStr::new("bin::/usr/local/bin")),
                relative_first
            )
            .unwrap(),
            PathBuf::from("/usr/local/bin/r0vm")
        );
        // A RISC0_SERVER_PATH that risc0-zkvm would silently skip refuses.
        for bad in ["/opt/risc0/missing-r0vm", "r0vm", "./r0vm"] {
            let err = resolve_r0vm_executable(Some(OsStr::new(bad)), Some(path_var), is_file)
                .unwrap_err();
            assert!(
                format!("{err}").contains("RISC0_SERVER_PATH"),
                "{bad}: {err}"
            );
        }
        // No r0vm anywhere refuses.
        for path_var in [
            None,
            Some(OsStr::new("")),
            Some(OsStr::new("/bin:/usr/bin")),
        ] {
            let err = resolve_r0vm_executable(None, path_var, is_file).unwrap_err();
            assert!(format!("{err}").contains("r0vm"), "{err}");
        }
    }

    #[test]
    fn groth16_prover_image_digest_and_id_are_required() {
        const IMAGE: &str = "risczero/risc0-groth16-prover:v2026-10-20.1";
        const DIGESTS: &str = "[\"risczero/risc0-groth16-prover@sha256:\
                               e8c2068fb34bbc41447255aa980a89cbb7d6e5a80c0d66041264431f2a955e47\"]";
        const ID: &str = "sha256:e8c2068fb34bbc41447255aa980a89cbb7d6e5a80c0d66041264431f2a955e47";

        let (digests, id) =
            require_groth16_prover_image_record(IMAGE, &format!("{DIGESTS}\n"), &format!("{ID}\n"))
                .unwrap();
        assert_eq!(digests, DIGESTS);
        assert_eq!(id, ID);
        // A second registry digest beside the expected one is fine.
        let two = DIGESTS.replace('[', "[\"mirror.example/risc0@sha256:00\",");
        assert!(require_groth16_prover_image_record(IMAGE, &two, ID).is_ok());

        for (digests, id) in [
            ("unavailable: No such file or directory", ID),
            ("unavailable (exit Some(1)): Error: No such image", ID),
            ("[]", ID),
            ("null", ID),
            ("", ID),
            (
                "[\"risczero/other@sha256:e8c2068fb34bbc41447255aa980a89cbb7d6e5a80c0d66041264431f2a955e47\"]",
                ID,
            ),
            ("[\"risczero/risc0-groth16-prover@sha256:e8c2068f\"]", ID),
            (
                "[\"risczero/risc0-groth16-prover@sha256:E8C2068FB34BBC41447255AA980A89CBB7D6E5A80C0D66041264431F2A955E47\"]",
                ID,
            ),
            (DIGESTS, "unavailable: No such file or directory"),
            (DIGESTS, ""),
            (
                DIGESTS,
                "e8c2068fb34bbc41447255aa980a89cbb7d6e5a80c0d66041264431f2a955e47",
            ),
            (DIGESTS, "sha256:e8c2068f"),
        ] {
            let err = require_groth16_prover_image_record(IMAGE, digests, id).unwrap_err();
            assert!(
                format!("{err}").contains("Groth16 prover image"),
                "{digests} / {id}: {err}"
            );
        }
    }

    #[cfg(feature = "prove")]
    #[test]
    fn guest_build_mode_is_explicit() {
        let built = std::env::var("RISC0_BUILD_GUEST").ok().as_deref() == Some("1");
        assert_eq!(
            built,
            !exo_cgr_methods::EXOCHAIN_CGR_GUEST_ELF.is_empty(),
            "RISC0_BUILD_GUEST=1 must embed a nonempty guest ELF, and only then"
        );
    }

    #[cfg(feature = "prove")]
    #[test]
    fn empty_guest_elf_is_refused() {
        if exo_cgr_methods::EXOCHAIN_CGR_GUEST_ELF.is_empty() {
            let err = built_guest_image_id().unwrap_err();
            assert!(format!("{err}").contains("RISC0_BUILD_GUEST=1"), "{err}");
        } else {
            assert_eq!(
                built_guest_image_id().unwrap(),
                exo_cgr_methods::guest_image_id_bytes()
            );
        }
    }
}
