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

//! Generate the committed RISC Zero 3.1.0 receipt fixtures for CGR Identity
//! reduction, one Composite and one Groth16, plus a manifest.
//!
//! Run from the repository root on the proving runner, from a clean target
//! directory outside the checkout (an in-tree `crates/exo-cgr-prover/target`
//! is an untracked path and the generator refuses it):
//!
//! ```text
//! CARGO_TARGET_DIR=/tmp/cgr-fixture-target RISC0_BUILD_GUEST=1 cargo run --locked \
//!   --manifest-path crates/exo-cgr-prover/Cargo.toml \
//!   --features prove --bin generate-cgr-receipt-fixture
//! ```
//!
//! The pre-upgrade `cgr_identity_receipt.cbor` / `cgr_identity_envelope.cbor`
//! are never touched: they are kept byte-for-byte as the legacy-rejection
//! case. Each new receipt is decoded, its variant and verifier parameters
//! checked, and verified through the shipping `ProofEnvelope::verify` path
//! before it is written.
//!
//! The generator resolves one `r0vm` executable (`RISC0_SERVER_PATH` if set,
//! otherwise `r0vm` from `PATH`, as an absolute path), refuses unless that
//! exact file and `cargo risczero` report the reviewed 3.1.0 release, logs
//! the executable's path and version, and proves through that same file. It
//! also refuses unless the git worktree has no tracked modification and no
//! untracked, non-ignored file outside `crates/exo-cgr-prover/fixtures/`.
//! The manifest records `source.tree` (`git rev-parse HEAD^{tree}`), which
//! identifies the exact source and survives re-signing, beside the
//! informational `source.commit`. When a Groth16 receipt is generated, the
//! Groth16 prover image's repo digest and id are required; the manifest is
//! never written without them.

#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::{
    ffi::OsStr,
    fs,
    path::{Path, PathBuf},
    process::Command,
};

use exo_cgr_prover::{
    CgrProof, REVIEWED_RISC0_TOOL_VERSIONS, SOURCE_STATUS_GIT_ARGS, hex32,
    prove_cgr_reduction_with_r0vm, require_groth16_prover_image_record,
    require_reviewed_tool_version, resolve_r0vm_executable, source_changes_outside_fixtures,
};
use exo_gatekeeper::{Combinator, CombinatorInput};
use exo_proofs::{cgr_guest_image::CGR_GUEST_IMAGE_ID, envelope::ProofEnvelope};
use risc0_zkvm::{
    CompositeReceiptVerifierParameters, Digest, Groth16ReceiptVerifierParameters, InnerReceipt,
    ProverOpts, sha::Digestible as _,
};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};

const ENVELOPE_FILE: &str = "cgr_identity_v3_1_envelope.cbor";
const COMPOSITE_FILE: &str = "cgr_identity_v3_1_composite_receipt.cbor";
const GROTH16_FILE: &str = "cgr_identity_v3_1_groth16_receipt.cbor";
const IMAGE_ID_FILE: &str = "cgr_guest_image_id.hex";
const MANIFEST_FILE: &str = "cgr_receipt_fixtures_v3_1.json";
const LEGACY_FILES: [&str; 2] = ["cgr_identity_receipt.cbor", "cgr_identity_envelope.cbor"];
/// RISC Zero Groth16 trusted-setup / shrink-wrap prover release used by
/// risc0-groth16 3.0.6 without CUDA.
const GROTH16_SETUP_ID: &str = "v2026-10-20.1";
const GROTH16_PROVER_IMAGE: &str = "risczero/risc0-groth16-prover:v2026-10-20.1";
/// RISC Zero crates whose locked versions are recorded in the manifest: the
/// zkVM, its circuits and the proof-system crates the verifier runs.
const RECORDED_RISC0_CRATES: [&str; 7] = [
    "risc0-zkvm",
    "risc0-circuit-rv32im",
    "risc0-circuit-recursion",
    "risc0-circuit-keccak",
    "risc0-zkp",
    "risc0-binfmt",
    "risc0-groth16",
];

#[derive(Clone, Copy)]
enum Format {
    Composite,
    Groth16,
}

impl Format {
    fn name(self) -> &'static str {
        match self {
            Self::Composite => "composite",
            Self::Groth16 => "groth16",
        }
    }

    fn opts(self) -> ProverOpts {
        match self {
            Self::Composite => ProverOpts::composite(),
            Self::Groth16 => ProverOpts::groth16(),
        }
    }

    fn file(self) -> &'static str {
        match self {
            Self::Composite => COMPOSITE_FILE,
            Self::Groth16 => GROTH16_FILE,
        }
    }

    fn matches(self, inner: &InnerReceipt) -> bool {
        matches!(
            (self, inner),
            (Self::Composite, InnerReceipt::Composite(_))
                | (Self::Groth16, InnerReceipt::Groth16(_))
        )
    }
}

fn digest_hex(digest: &Digest) -> String {
    hex32(&<[u8; 32]>::try_from(digest.as_bytes()).expect("32-byte digest"))
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest: [u8; 32] = Sha256::digest(bytes).into();
    hex32(&digest)
}

fn command_output(program: &str, args: &[&str]) -> String {
    match Command::new(program).args(args).output() {
        Ok(out) if out.status.success() => String::from_utf8_lossy(&out.stdout).trim().to_owned(),
        Ok(out) => format!(
            "unavailable (exit {:?}): {}",
            out.status.code(),
            String::from_utf8_lossy(&out.stderr).trim()
        ),
        Err(err) => format!("unavailable: {err}"),
    }
}

/// Run a command whose output decides whether the generator may proceed;
/// any failure to run it, or a nonzero exit, refuses.
fn required_output(program: impl AsRef<OsStr>, args: &[&str]) -> String {
    let program = program.as_ref();
    let out = Command::new(program)
        .args(args)
        .output()
        .unwrap_or_else(|err| {
            panic!(
                "refusing to generate fixtures: cannot run {}: {err}",
                program.to_string_lossy()
            )
        });
    let program = program.to_string_lossy();
    assert!(
        out.status.success(),
        "refusing to generate fixtures: {program} {args:?} exited {:?}: {}",
        out.status.code(),
        String::from_utf8_lossy(&out.stderr).trim()
    );
    String::from_utf8(out.stdout).expect("utf-8 command output")
}

/// Versions of [`RECORDED_RISC0_CRATES`] in a Cargo.lock, by name.
fn locked_versions(lock: &str) -> Value {
    let mut versions = serde_json::Map::new();
    let mut name: Option<&str> = None;
    for line in lock.lines() {
        if let Some(value) = line.strip_prefix("name = ") {
            name = Some(value.trim_matches('"'));
        } else if let (Some(current), Some(value)) = (name, line.strip_prefix("version = ")) {
            if RECORDED_RISC0_CRATES.contains(&current) {
                let previous = versions.insert(current.to_owned(), json!(value.trim_matches('"')));
                assert!(
                    previous.is_none(),
                    "{current} resolves more than once in the generator lock"
                );
            }
            name = None;
        }
    }
    for crate_name in RECORDED_RISC0_CRATES {
        assert!(
            versions.contains_key(crate_name),
            "{crate_name} does not resolve in the generator lock"
        );
    }
    Value::Object(versions)
}

/// Resolve the one `r0vm` executable to check and prove with, and refuse
/// unless that exact file reports the reviewed release. Returns its
/// canonical absolute path and the reported version.
fn resolve_reviewed_r0vm() -> (PathBuf, String) {
    let resolved = resolve_r0vm_executable(
        std::env::var_os("RISC0_SERVER_PATH").as_deref(),
        std::env::var_os("PATH").as_deref(),
        Path::is_file,
    )
    .unwrap_or_else(|err| panic!("{err}"));
    let r0vm = fs::canonicalize(&resolved).unwrap_or_else(|err| {
        panic!(
            "refusing to generate fixtures: cannot resolve {}: {err}",
            resolved.display()
        )
    });
    let reported = required_output(&r0vm, &["--version"]);
    require_reviewed_tool_version("r0vm", &reported)
        .unwrap_or_else(|err| panic!("{err} (executable {})", r0vm.display()));
    let reported = reported.trim().to_owned();
    eprintln!(
        "r0vm: proving with {} (resolved from {}), which reports {reported}",
        r0vm.display(),
        resolved.display()
    );
    (r0vm, reported)
}

/// Refuse unless the source tree is clean outside the fixtures directory:
/// no tracked modification and no untracked, non-ignored file.
/// Returns `(commit, tree)` of `HEAD`.
fn require_clean_source(repo_root: &str) -> (String, String) {
    let mut args = vec!["-C", repo_root];
    args.extend(SOURCE_STATUS_GIT_ARGS);
    let porcelain = required_output("git", &args);
    let dirty = source_changes_outside_fixtures(&porcelain);
    assert!(
        dirty.is_empty(),
        "refusing to generate fixtures with tracked modifications or untracked files outside \
         crates/exo-cgr-prover/fixtures/: {dirty:?}; generate from a clean checkout of the \
         reviewed commit, with CARGO_TARGET_DIR outside the checkout"
    );
    let commit = required_output("git", &["-C", repo_root, "rev-parse", "HEAD"])
        .trim()
        .to_owned();
    let tree = required_output("git", &["-C", repo_root, "rev-parse", "HEAD^{tree}"])
        .trim()
        .to_owned();
    (commit, tree)
}

fn inner_kind(inner: &InnerReceipt) -> &'static str {
    match inner {
        InnerReceipt::Composite(_) => "Composite",
        InnerReceipt::Succinct(_) => "Succinct",
        InnerReceipt::Groth16(_) => "Groth16",
        InnerReceipt::Fake(_) => "Fake",
        _ => "Unknown",
    }
}

/// Check one proof end to end before anything is written.
fn check_proof(format: Format, proof: &CgrProof, expected_envelope: &ProofEnvelope) {
    let kind = inner_kind(&proof.receipt.inner);
    assert!(
        format.matches(&proof.receipt.inner),
        "requested a {} receipt but the prover returned a {kind} receipt; refusing to write it",
        format.name()
    );
    assert_eq!(
        &proof.envelope,
        expected_envelope,
        "{}: envelope differs between proofs of the same statement",
        format.name()
    );
    let decoded: risc0_zkvm::Receipt = ciborium::from_reader(proof.receipt_bytes.as_slice())
        .expect("decode written receipt bytes");
    assert!(
        format.matches(&decoded.inner),
        "{}: the CBOR bytes decode to a {} receipt",
        format.name(),
        inner_kind(&decoded.inner)
    );
    // The receipt must name the verifier parameters of the locked 3.1.0
    // verifier for its variant, so the manifest's verification key record is
    // the one that actually accepts it.
    let expected_parameters = match format {
        Format::Composite => CompositeReceiptVerifierParameters::default().digest(),
        Format::Groth16 => Groth16ReceiptVerifierParameters::default().digest(),
    };
    assert_eq!(
        decoded.inner.verifier_parameters(),
        expected_parameters,
        "{}: receipt verifier parameters differ from the locked verifier's",
        format.name()
    );
    let payload = proof.envelope.binding_payload().expect("binding payload");
    assert_eq!(
        decoded.journal.bytes,
        payload,
        "{}: journal is not the envelope binding payload",
        format.name()
    );
    decoded
        .verify(
            risc0_zkvm::Digest::try_from(CGR_GUEST_IMAGE_ID.as_slice()).expect("32-byte image id"),
        )
        .unwrap_or_else(|err| panic!("{}: receipt does not verify: {err}", format.name()));
    let ok = proof
        .envelope
        .verify(&proof.receipt_bytes)
        .unwrap_or_else(|err| panic!("{}: ProofEnvelope::verify refused: {err}", format.name()));
    assert!(
        ok,
        "{}: ProofEnvelope::verify returned false",
        format.name()
    );
}

fn main() {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let repo_root = manifest_dir.join("../..");
    let repo_root_str = repo_root.to_str().expect("utf-8 path").to_owned();
    let out_dir = manifest_dir.join("fixtures");
    fs::create_dir_all(&out_dir).expect("create fixtures dir");

    // Refuse before proving: reviewed tools only, clean source tree only.
    // The r0vm that is version-checked is the exact executable proving uses.
    let (r0vm, r0vm_version) = resolve_reviewed_r0vm();
    let mut tool_versions = serde_json::Map::new();
    for (tool, _) in REVIEWED_RISC0_TOOL_VERSIONS {
        let reported = match tool {
            "r0vm" => r0vm_version.clone(),
            _ => required_output("cargo", &["risczero", "--version"]),
        };
        require_reviewed_tool_version(tool, &reported).unwrap_or_else(|err| panic!("{err}"));
        tool_versions.insert(tool.replace(' ', "_"), json!(reported.trim()));
    }
    let (source_commit, source_tree) = require_clean_source(&repo_root_str);

    let legacy_before: Vec<(String, String)> = LEGACY_FILES
        .iter()
        .map(|name| {
            let bytes = fs::read(out_dir.join(name)).expect("legacy fixture present");
            ((*name).to_owned(), sha256_hex(&bytes))
        })
        .collect();

    let combinator = Combinator::Identity;
    let input = CombinatorInput::new().with("k", "v");

    // Prove both formats first; write nothing unless both pass every check.
    let mut proofs = Vec::new();
    let mut expected_envelope: Option<ProofEnvelope> = None;
    for format in [Format::Composite, Format::Groth16] {
        eprintln!(
            "proving CGR Identity reduction as a {} receipt",
            format.name()
        );
        let proof = prove_cgr_reduction_with_r0vm(&combinator, &input, &format.opts(), &r0vm)
            .unwrap_or_else(|err| panic!("prove {} receipt: {err}", format.name()));
        let expected = expected_envelope.get_or_insert_with(|| proof.envelope.clone());
        check_proof(format, &proof, expected);
        proofs.push((format, proof));
    }
    let envelope = expected_envelope.expect("at least one proof");

    // A Groth16 receipt's manifest must name the shrink-wrap prover image by
    // content: require its repo digest and id before writing anything.
    let groth16_prover_image = proofs
        .iter()
        .any(|(format, _)| matches!(format, Format::Groth16))
        .then(|| {
            let repo_digests = required_output(
                "docker",
                &[
                    "image",
                    "inspect",
                    "--format",
                    "{{json .RepoDigests}}",
                    GROTH16_PROVER_IMAGE,
                ],
            );
            let image_id = required_output(
                "docker",
                &[
                    "image",
                    "inspect",
                    "--format",
                    "{{.Id}}",
                    GROTH16_PROVER_IMAGE,
                ],
            );
            require_groth16_prover_image_record(GROTH16_PROVER_IMAGE, &repo_digests, &image_id)
                .unwrap_or_else(|err| panic!("{err}"))
        });
    let (groth16_repo_digests, groth16_image_id) =
        groth16_prover_image.expect("the generator always produces a Groth16 receipt");

    let image_id_hex = hex32(&CGR_GUEST_IMAGE_ID);
    fs::write(out_dir.join(IMAGE_ID_FILE), format!("{image_id_hex}\n")).expect("write image id");

    let mut envelope_cbor = Vec::new();
    ciborium::into_writer(&envelope, &mut envelope_cbor).expect("encode envelope");
    fs::write(out_dir.join(ENVELOPE_FILE), &envelope_cbor).expect("write envelope fixture");

    let mut receipts = Vec::new();
    for (format, proof) in &proofs {
        fs::write(out_dir.join(format.file()), &proof.receipt_bytes)
            .expect("write receipt fixture");
        receipts.push(json!({
            "file": format.file(),
            "format": format.name(),
            "receipt_variant": inner_kind(&proof.receipt.inner),
            "bytes": proof.receipt_bytes.len(),
            "sha256": sha256_hex(&proof.receipt_bytes),
            "journal_is_binding_payload": proof.receipt.journal.bytes
                == envelope.binding_payload().expect("binding payload"),
            "prover": proof.prover_name,
        }));
    }

    for (name, before) in &legacy_before {
        let after = sha256_hex(&fs::read(out_dir.join(name)).expect("legacy fixture present"));
        assert_eq!(&after, before, "legacy fixture {name} changed");
    }

    // Nothing outside the fixtures directory may have changed while proving.
    assert_eq!(
        require_clean_source(&repo_root_str),
        (source_commit.clone(), source_tree.clone()),
        "HEAD moved while the fixtures were being generated"
    );

    let groth16_parameters = Groth16ReceiptVerifierParameters::default();
    let groth16_receipt = proofs
        .iter()
        .find(|(format, _)| matches!(format, Format::Groth16))
        .map(|(_, proof)| proof.receipt.inner.verifier_parameters())
        .expect("groth16 proof");
    assert_eq!(groth16_receipt, groth16_parameters.digest());
    let composite_receipt = proofs
        .iter()
        .find(|(format, _)| matches!(format, Format::Composite))
        .map(|(_, proof)| proof.receipt.inner.verifier_parameters())
        .expect("composite proof");
    assert_eq!(
        composite_receipt,
        CompositeReceiptVerifierParameters::default().digest()
    );
    let prover_lock = fs::read_to_string(repo_root.join("crates/exo-cgr-prover/Cargo.lock"))
        .expect("generator lock present");

    let trace = &proofs[0].1.trace;
    let lock_digest = |relative: &str| -> Value {
        let bytes = fs::read(repo_root.join(relative)).expect("lockfile present");
        json!({ "path": relative, "sha256": sha256_hex(&bytes) })
    };
    let guest_elf = exo_cgr_methods::EXOCHAIN_CGR_GUEST_ELF;
    let manifest = json!({
        "schema": "exochain.cgr_receipt_fixtures.v1",
        "statement": {
            "combinator": "Identity",
            "input": { "k": "v" },
            "trace_spec": exo_gatekeeper::CGR_TRACE_SPEC,
            "combinator_hash": trace.combinator_hash.to_string(),
            "input_hash": trace.input_hash.to_string(),
            "output_hash": trace.output_hash.to_string(),
            "trace_hash": trace.trace_hash.to_string(),
        },
        "envelope": {
            "file": ENVELOPE_FILE,
            "sha256": sha256_hex(&envelope_cbor),
            "binding_digest": envelope.binding_digest().expect("binding digest").to_string(),
            "binding_payload_sha256": sha256_hex(&envelope.binding_payload().expect("binding payload")),
        },
        "expected_journal": "canonical CBOR of ProofEnvelope::binding_payload(); BLAKE3(journal) == binding_digest",
        "guest": {
            "image_id": image_id_hex,
            "image_id_file": IMAGE_ID_FILE,
            "image_id_words": exo_cgr_methods::EXOCHAIN_CGR_GUEST_ID,
            "elf_sha256": sha256_hex(guest_elf),
            "elf_bytes": guest_elf.len(),
        },
        "receipts": receipts,
        "legacy_rejection_fixtures": legacy_before
            .iter()
            .map(|(name, digest)| json!({ "file": name, "sha256": digest }))
            .collect::<Vec<_>>(),
        "source": {
            "tree": source_tree,
            "commit": source_commit,
            "modified_tracked_paths_outside_fixtures": Vec::<String>::new(),
            "note": "tree is `git rev-parse HEAD^{tree}` of the generating checkout and identifies the source exactly, independent of commit signing; commit is informational. The generator refuses tracked modifications outside crates/exo-cgr-prover/fixtures/.",
        },
        "lockfiles": [
            lock_digest("Cargo.lock"),
            lock_digest("crates/exo-cgr-methods/guest/Cargo.lock"),
            lock_digest("crates/exo-cgr-prover/Cargo.lock"),
        ],
        "tools": {
            "risc0_zkvm_crate": risc0_zkvm::VERSION,
            "r0vm": tool_versions["r0vm"],
            "cargo_risczero": tool_versions["cargo_risczero"],
            "rzup": command_output("rzup", &["--version"]),
            "rzup_components": command_output("rzup", &["show"]),
            "host_rustc": command_output("rustc", &["-Vv"]),
            "docker": command_output("docker", &["version", "--format", "{{.Server.Version}}"]),
        },
        "verifier": {
            "note": "Verification key record of the locked risc0-zkvm 3.1.0 verifier. Each committed receipt's verifier_parameters was asserted equal to the matching digest before writing.",
            "groth16_verifying_key_digest": digest_hex(&groth16_parameters.verifying_key.digest()),
            "groth16_verifier_parameters_digest": digest_hex(&groth16_parameters.digest()),
            "groth16_control_root": digest_hex(&groth16_parameters.control_root),
            "groth16_bn254_control_id": digest_hex(&groth16_parameters.bn254_control_id),
            "composite_verifier_parameters_digest": digest_hex(&CompositeReceiptVerifierParameters::default().digest()),
            "groth16_receipt_verifier_parameters": digest_hex(&groth16_receipt),
            "composite_receipt_verifier_parameters": digest_hex(&composite_receipt),
            "locked_risc0_versions": locked_versions(&prover_lock),
        },
        "groth16": {
            "setup_id": GROTH16_SETUP_ID,
            "shrink_wrap": "docker (no CUDA on the proving host)",
            "prover_image": GROTH16_PROVER_IMAGE,
            "prover_image_repo_digests": groth16_repo_digests,
            "prover_image_id": groth16_image_id,
        },
        "note": "Fresh proof bytes vary between runs; the guest image id, statement, envelope and verified outcome must not.",
    });
    let mut manifest_text = serde_json::to_string_pretty(&manifest).expect("encode manifest");
    manifest_text.push('\n');
    fs::write(out_dir.join(MANIFEST_FILE), manifest_text).expect("write manifest");

    println!(
        "wrote CGR Identity RISC Zero 3.1.0 fixtures: image_id={image_id_hex} trace_hash={} {}={} bytes {}={} bytes",
        trace.trace_hash,
        COMPOSITE_FILE,
        proofs[0].1.receipt_bytes.len(),
        GROTH16_FILE,
        proofs[1].1.receipt_bytes.len(),
    );
}
