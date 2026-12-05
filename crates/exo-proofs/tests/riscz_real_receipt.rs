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

//! Committed RISC Zero receipts for CGR Identity reduction against the real
//! verifier: the regenerated RISC Zero 3.1.0 Composite and Groth16 fixtures
//! must verify for the reviewed guest and journal, and the pre-upgrade
//! receipt, a wrong guest, a mismatched journal or CGR context, a
//! development receipt, malformed bytes and trailing bytes after a valid
//! receipt must each be rejected.

#![cfg(feature = "risc0-verifier")]
#![allow(clippy::expect_used, clippy::unwrap_used)]

use exo_core::types::Hash256;
use exo_proofs::{
    cgr_guest_image::CGR_GUEST_IMAGE_ID,
    envelope::{BackendId, CgrZkPublicInputs, ProofEnvelope, ProofStatementKind},
    error::ProofError,
};
use risc0_zkvm::{
    CompositeReceiptVerifierParameters, Digest, FakeReceipt, Groth16ReceiptVerifierParameters,
    InnerReceipt, Receipt, sha::Digestible as _,
};
use sha2::{Digest as _, Sha256};

const CGR_TRACE_SPEC: &[u8] = b"exo.cgr.reduction_trace.v1";
const COMPOSITE: &str = "cgr_identity_v3_1_composite_receipt.cbor";
const GROTH16: &str = "cgr_identity_v3_1_groth16_receipt.cbor";
const ENVELOPE: &str = "cgr_identity_v3_1_envelope.cbor";
const LEGACY_RECEIPT: &str = "cgr_identity_receipt.cbor";
const LEGACY_ENVELOPE: &str = "cgr_identity_envelope.cbor";
const MANIFEST: &str = "cgr_receipt_fixtures_v3_1.json";

fn fixture(name: &str) -> Vec<u8> {
    let path = format!(
        "{}/../exo-cgr-prover/fixtures/{name}",
        env!("CARGO_MANIFEST_DIR")
    );
    std::fs::read(&path).unwrap_or_else(|err| {
        panic!(
            "missing CGR RISC Zero fixture {path}: {err}; regenerate with `RISC0_BUILD_GUEST=1 cargo run --locked --manifest-path crates/exo-cgr-prover/Cargo.toml --features prove --bin generate-cgr-receipt-fixture`"
        )
    })
}

fn envelope_fixture(name: &str) -> ProofEnvelope {
    ciborium::from_reader(fixture(name).as_slice()).expect("decode envelope fixture")
}

fn decode(bytes: &[u8]) -> Receipt {
    ciborium::from_reader(bytes).expect("decode receipt fixture")
}

fn encode(receipt: &Receipt) -> Vec<u8> {
    let mut out = Vec::new();
    ciborium::into_writer(receipt, &mut out).expect("encode receipt");
    out
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn manifest() -> serde_json::Value {
    serde_json::from_slice(&fixture(MANIFEST)).expect("parse fixture manifest")
}

#[test]
fn v3_1_envelope_is_the_reviewed_cgr_envelope() {
    let envelope = envelope_fixture(ENVELOPE);
    let public = CgrZkPublicInputs::from_public_inputs(&envelope.public_inputs).unwrap();
    assert_eq!(
        envelope,
        public.execution_receipt_envelope(&CGR_GUEST_IMAGE_ID, CGR_TRACE_SPEC)
    );
    assert_eq!(
        envelope.statement_kind,
        ProofStatementKind::ExecutionReceipt
    );
    assert_eq!(envelope.backend_id, BackendId::RiscZero);
    assert_eq!(envelope.version, 1);
    assert_eq!(envelope.commitment_roots, vec![public.trace_hash]);
}

#[test]
fn published_guest_image_id_matches_the_reviewed_constant() {
    let published = String::from_utf8(fixture("cgr_guest_image_id.hex")).unwrap();
    assert_eq!(published.trim(), hex(&CGR_GUEST_IMAGE_ID));
    let manifest = manifest();
    assert_eq!(manifest["guest"]["image_id"], hex(&CGR_GUEST_IMAGE_ID));
    let words: Vec<u32> = manifest["guest"]["image_id_words"]
        .as_array()
        .unwrap()
        .iter()
        .map(|w| u32::try_from(w.as_u64().unwrap()).unwrap())
        .collect();
    assert_eq!(
        words,
        exo_proofs::cgr_guest_image::CGR_GUEST_IMAGE_ID_WORDS.to_vec()
    );
    // The lightweight verifier build uses the same 32 bytes, little-endian
    // per word, as the id derived from the built guest ELF.
    let mut le = Vec::new();
    for word in words {
        le.extend_from_slice(&word.to_le_bytes());
    }
    assert_eq!(le, CGR_GUEST_IMAGE_ID.to_vec());
}

#[test]
fn manifest_digests_match_the_committed_fixtures() {
    let manifest = manifest();
    let sha = |name: &str| hex(&Sha256::digest(fixture(name)));
    assert_eq!(manifest["envelope"]["file"], ENVELOPE);
    assert_eq!(manifest["envelope"]["sha256"], sha(ENVELOPE));
    let envelope = envelope_fixture(ENVELOPE);
    assert_eq!(
        manifest["envelope"]["binding_digest"],
        envelope.binding_digest().unwrap().to_string()
    );
    let public = CgrZkPublicInputs::from_public_inputs(&envelope.public_inputs).unwrap();
    assert_eq!(
        manifest["statement"]["trace_hash"],
        public.trace_hash.to_string()
    );
    let receipts = manifest["receipts"].as_array().unwrap();
    assert_eq!(receipts.len(), 2);
    for (entry, (file, variant)) in receipts
        .iter()
        .zip([(COMPOSITE, "Composite"), (GROTH16, "Groth16")])
    {
        assert_eq!(entry["file"], file);
        assert_eq!(entry["receipt_variant"], variant);
        assert_eq!(entry["sha256"], sha(file));
        assert_eq!(entry["journal_is_binding_payload"], true);
    }
    for entry in manifest["legacy_rejection_fixtures"].as_array().unwrap() {
        let file = entry["file"].as_str().unwrap();
        assert_eq!(entry["sha256"], sha(file), "legacy fixture {file} changed");
    }
    assert_eq!(manifest["groth16"]["setup_id"], "v2026-10-20.1");
    assert_eq!(manifest["tools"]["risc0_zkvm_crate"], "3.1.0");
}

/// Reviewed verification key record of the locked risc0-zkvm 3.1.0
/// verifier (Groth16 setup v2026-10-20.1).
const REVIEWED_GROTH16_VERIFYING_KEY_DIGEST: &str =
    "18301ef2b357cbc41fbfb3ca5ba6bf0dc0711255eab37666f6b3672d44bf553a";
const REVIEWED_GROTH16_VERIFIER_PARAMETERS_DIGEST: &str =
    "e71e6620a834f4d8dc1998476b865a9a6437a14474f9442cf8664f9ec22a5eee";

fn digest_hex(digest: &Digest) -> String {
    hex(digest.as_bytes())
}

/// Version of each named package in the root workspace lock (the lock the
/// shipping verifier is built from).
fn root_locked_version(name: &str) -> String {
    let path = format!("{}/../../Cargo.lock", env!("CARGO_MANIFEST_DIR"));
    let lock = std::fs::read_to_string(&path).expect("root Cargo.lock");
    let mut versions = Vec::new();
    let mut current: Option<&str> = None;
    for line in lock.lines() {
        if let Some(value) = line.strip_prefix("name = ") {
            current = Some(value.trim_matches('"'));
        } else if let Some(value) = line.strip_prefix("version = ") {
            if current == Some(name) {
                versions.push(value.trim_matches('"').to_owned());
            }
            current = None;
        }
    }
    assert_eq!(
        versions.len(),
        1,
        "{name} must resolve exactly once: {versions:?}"
    );
    versions.remove(0)
}

/// The manifest's verification key record is the locked verifier's: the
/// Groth16 verifying-key and verifier-parameters digests (and the control
/// root and BN254 control id they cover), the Composite verifier-parameters
/// digest, and the circuit and proof-system versions. The committed
/// receipts name exactly those verifier parameters.
#[test]
fn manifest_verification_key_record_matches_the_locked_verifier() {
    let manifest = manifest();
    let record = &manifest["verifier"];
    let groth16 = Groth16ReceiptVerifierParameters::default();
    assert_eq!(
        digest_hex(&groth16.verifying_key.digest()),
        REVIEWED_GROTH16_VERIFYING_KEY_DIGEST
    );
    assert_eq!(
        digest_hex(&groth16.digest()),
        REVIEWED_GROTH16_VERIFIER_PARAMETERS_DIGEST
    );
    assert_eq!(
        record["groth16_verifying_key_digest"],
        REVIEWED_GROTH16_VERIFYING_KEY_DIGEST
    );
    assert_eq!(
        record["groth16_verifier_parameters_digest"],
        REVIEWED_GROTH16_VERIFIER_PARAMETERS_DIGEST
    );
    assert_eq!(
        record["groth16_control_root"],
        digest_hex(&groth16.control_root)
    );
    assert_eq!(
        record["groth16_bn254_control_id"],
        digest_hex(&groth16.bn254_control_id)
    );
    let composite = digest_hex(&CompositeReceiptVerifierParameters::default().digest());
    assert_eq!(record["composite_verifier_parameters_digest"], composite);

    let groth16_receipt = decode(&fixture(GROTH16));
    assert!(matches!(groth16_receipt.inner, InnerReceipt::Groth16(_)));
    assert_eq!(
        digest_hex(&groth16_receipt.inner.verifier_parameters()),
        REVIEWED_GROTH16_VERIFIER_PARAMETERS_DIGEST,
        "the committed Groth16 receipt must use the recorded verifier parameters"
    );
    assert_eq!(
        record["groth16_receipt_verifier_parameters"],
        REVIEWED_GROTH16_VERIFIER_PARAMETERS_DIGEST
    );
    let composite_receipt = decode(&fixture(COMPOSITE));
    assert_eq!(
        digest_hex(&composite_receipt.inner.verifier_parameters()),
        composite
    );
    assert_eq!(record["composite_receipt_verifier_parameters"], composite);

    let versions = record["locked_risc0_versions"].as_object().unwrap();
    for name in [
        "risc0-zkvm",
        "risc0-circuit-rv32im",
        "risc0-circuit-recursion",
        "risc0-circuit-keccak",
        "risc0-zkp",
        "risc0-binfmt",
        "risc0-groth16",
    ] {
        assert_eq!(
            versions[name].as_str().unwrap(),
            root_locked_version(name),
            "{name}: the generator lock and the verifier lock disagree"
        );
    }
    assert_eq!(versions.len(), 7);
    assert_eq!(versions["risc0-zkvm"], risc0_zkvm::VERSION);

    let source = &manifest["source"];
    let tree = source["tree"].as_str().unwrap();
    assert!(
        tree.len() == 40 && tree.bytes().all(|b| b.is_ascii_hexdigit()),
        "source.tree must be a git tree id: {tree}"
    );
    assert_eq!(
        source["modified_tracked_paths_outside_fixtures"],
        serde_json::json!([])
    );
    assert_eq!(manifest["tools"]["r0vm"], "risc0-r0vm 3.1.0");
    assert_eq!(manifest["tools"]["cargo_risczero"], "cargo-risczero 3.1.0");
}

fn assert_verifies(receipt_file: &str, variant: fn(&InnerReceipt) -> bool) {
    let receipt = fixture(receipt_file);
    assert!(
        variant(&decode(&receipt).inner),
        "{receipt_file} is not the expected receipt variant"
    );
    let envelope = envelope_fixture(ENVELOPE);
    assert!(envelope.verify(&receipt).expect("real receipt must verify"));
}

#[test]
fn verifies_v3_1_composite_cgr_identity_receipt() {
    assert_verifies(COMPOSITE, |inner| {
        matches!(inner, InnerReceipt::Composite(_))
    });
}

#[test]
fn verifies_v3_1_groth16_cgr_identity_receipt() {
    assert_verifies(GROTH16, |inner| matches!(inner, InnerReceipt::Groth16(_)));
}

/// The receipt committed before the RISC Zero 3.1.0 upgrade (proven with
/// risc0-zkvm 3.0.5 circuits) must never verify on the patched verifier,
/// neither under its own envelope nor under the current one.
#[test]
fn rejects_pre_upgrade_cgr_identity_receipt() {
    let receipt = fixture(LEGACY_RECEIPT);
    for envelope in [
        envelope_fixture(LEGACY_ENVELOPE),
        envelope_fixture(ENVELOPE),
    ] {
        let result = envelope.verify(&receipt);
        assert!(
            result.is_err(),
            "pre-upgrade RISC Zero receipt must be rejected by the 3.1.0 verifier, got {result:?}"
        );
    }
}

#[test]
fn rejects_current_receipts_for_a_wrong_guest() {
    for file in [COMPOSITE, GROTH16] {
        let receipt = fixture(file);
        let mut envelope = envelope_fixture(ENVELOPE);
        envelope.verifier_key_or_image_id[0] ^= 1;
        assert!(
            envelope.verify(&receipt).is_err(),
            "{file}: wrong guest accepted"
        );
        let legacy_guest = envelope_fixture(LEGACY_ENVELOPE);
        assert_ne!(
            legacy_guest.verifier_key_or_image_id,
            CGR_GUEST_IMAGE_ID.to_vec()
        );
        envelope.verifier_key_or_image_id = legacy_guest.verifier_key_or_image_id;
        assert!(
            envelope.verify(&receipt).is_err(),
            "{file}: pre-upgrade guest accepted"
        );
    }
}

#[test]
fn rejects_current_receipts_for_a_mismatched_journal_or_context() {
    for file in [COMPOSITE, GROTH16] {
        let receipt = fixture(file);
        let base = envelope_fixture(ENVELOPE);
        let mut wrong_input = base.clone();
        wrong_input.public_inputs[1] = vec![0xAB; 32];
        let mut wrong_root = base.clone();
        wrong_root.commitment_roots = vec![Hash256([0xCD; 32])];
        let mut wrong_domain = base.clone();
        wrong_domain.domain_separator = b"exo.cgr.reduction_trace.v0".to_vec();
        let mut wrong_kind = base.clone();
        wrong_kind.statement_kind = ProofStatementKind::DagInclusion;
        let mut wrong_version = base;
        wrong_version.version = 2;
        for (name, envelope) in [
            ("public input", wrong_input),
            ("commitment root", wrong_root),
            ("domain separator", wrong_domain),
            ("statement kind", wrong_kind),
            ("version", wrong_version),
        ] {
            assert!(
                envelope.verify(&receipt).is_err(),
                "{file}: receipt verified under a mismatched {name}"
            );
        }
    }
}

#[test]
fn rejects_a_receipt_whose_journal_was_replaced() {
    for file in [COMPOSITE, GROTH16] {
        let mut receipt = decode(&fixture(file));
        receipt.journal.bytes.push(0);
        assert!(
            envelope_fixture(ENVELOPE)
                .verify(&encode(&receipt))
                .is_err(),
            "{file}: receipt with an altered journal verified"
        );
    }
}

/// A development-mode receipt carrying the genuine claim and journal must
/// be rejected: the host verifier is built with `disable-dev-mode`.
#[test]
fn rejects_a_development_receipt() {
    let genuine = decode(&fixture(COMPOSITE));
    let claim = genuine.claim().expect("composite receipt claim");
    let fake = Receipt::new(
        InnerReceipt::Fake(FakeReceipt::new(claim)),
        genuine.journal.bytes.clone(),
    );
    let result = envelope_fixture(ENVELOPE).verify(&encode(&fake));
    assert!(result.is_err(), "development receipt accepted: {result:?}");
}

#[test]
fn rejects_malformed_receipt_bytes() {
    let envelope = envelope_fixture(ENVELOPE);
    let groth16 = fixture(GROTH16);
    for (name, bytes) in [
        ("empty", Vec::new()),
        ("truncated", groth16[..groth16.len() / 2].to_vec()),
        ("garbage", vec![0xFF; 64]),
    ] {
        assert!(
            envelope.verify(&bytes).is_err(),
            "{name} receipt bytes accepted"
        );
    }
}

/// The decoder must consume the whole input: the exact committed bytes
/// verify, and the same receipt followed by anything (a single byte, a
/// complete CBOR item, or a second copy of the receipt) is refused with a
/// normal deserialization error, never a panic.
#[test]
fn rejects_trailing_bytes_after_a_valid_receipt() {
    let envelope = envelope_fixture(ENVELOPE);
    for file in [COMPOSITE, GROTH16] {
        let exact = fixture(file);
        assert!(
            envelope.verify(&exact).expect("exact receipt bytes verify"),
            "{file}: exact receipt bytes did not verify"
        );
        let mut trailers: Vec<(&str, Vec<u8>)> = vec![
            ("zero byte", vec![0x00]),
            ("break byte", vec![0xFF]),
            ("CBOR null", vec![0xF6]),
        ];
        if file == GROTH16 {
            trailers.push(("second receipt", exact.clone()));
        }
        for (name, trailer) in trailers {
            let mut bytes = exact.clone();
            bytes.extend_from_slice(&trailer);
            match envelope.verify(&bytes) {
                Err(ProofError::DeserializationError(reason)) => assert!(
                    reason.contains(&format!("{} trailing byte(s)", trailer.len())),
                    "{file} + {name}: unexpected reason {reason}"
                ),
                other => panic!("{file} + {name}: trailing bytes not refused: {other:?}"),
            }
        }
    }
}
