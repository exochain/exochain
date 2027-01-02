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

//! The RISC Zero 3.1.0 CGR Identity receipts committed before the 3.2.0
//! upgrade are kept as legacy rejection fixtures. The risc0-zkvm 3.2.0
//! verifier must reject both of them, under the envelope they were proven
//! with and under the current envelope, while the regenerated 3.2.0
//! receipts still verify.

#![cfg(feature = "risc0-verifier")]
#![allow(clippy::expect_used, clippy::unwrap_used)]

use exo_proofs::{envelope::ProofEnvelope, error::ProofError};
use risc0_zkvm::{InnerReceipt, Receipt};
use sha2::{Digest as _, Sha256};

const LEGACY_COMPOSITE: &str = "cgr_identity_v3_1_composite_legacy_receipt.cbor";
const LEGACY_GROTH16: &str = "cgr_identity_v3_1_groth16_legacy_receipt.cbor";
const LEGACY_ENVELOPE: &str = "cgr_identity_v3_1_legacy_envelope.cbor";
const CURRENT_COMPOSITE: &str = "cgr_identity_v3_1_composite_receipt.cbor";
const CURRENT_GROTH16: &str = "cgr_identity_v3_1_groth16_receipt.cbor";
const CURRENT_ENVELOPE: &str = "cgr_identity_v3_1_envelope.cbor";

/// SHA-256 of the fixtures as committed before the 3.2.0 upgrade.
const LEGACY_COMPOSITE_SHA256: &str =
    "d003e310b476b60cb6d53c38ce72142771c39151cfb563d0fd836f0e7ee1ecf7";
const LEGACY_GROTH16_SHA256: &str =
    "2bcd12c9a3a613e8518db99835e605108804441c70fe6343e65f732b607cc64b";
const LEGACY_ENVELOPE_SHA256: &str =
    "6dc286dc2bbb73f7431e066c98882a932135cc85c0b119afdb166c60e6504469";

fn fixture(name: &str) -> Vec<u8> {
    let path = format!(
        "{}/../exo-cgr-prover/fixtures/{name}",
        env!("CARGO_MANIFEST_DIR")
    );
    std::fs::read(&path).unwrap_or_else(|err| panic!("missing CGR fixture {path}: {err}"))
}

fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn envelope(name: &str) -> ProofEnvelope {
    ciborium::from_reader(fixture(name).as_slice()).expect("decode envelope fixture")
}

fn receipt(name: &str) -> Receipt {
    ciborium::from_reader(fixture(name).as_slice()).expect("decode receipt fixture")
}

#[test]
fn legacy_v3_1_fixtures_are_the_receipts_committed_before_the_upgrade() {
    for (file, expected) in [
        (LEGACY_COMPOSITE, LEGACY_COMPOSITE_SHA256),
        (LEGACY_GROTH16, LEGACY_GROTH16_SHA256),
        (LEGACY_ENVELOPE, LEGACY_ENVELOPE_SHA256),
    ] {
        assert_eq!(sha256_hex(&fixture(file)), expected, "{file} changed");
    }
    assert!(matches!(
        receipt(LEGACY_COMPOSITE).inner,
        InnerReceipt::Composite(_)
    ));
    assert!(matches!(
        receipt(LEGACY_GROTH16).inner,
        InnerReceipt::Groth16(_)
    ));
}

/// Both legacy receipts must be rejected by the 3.2.0 verifier, under the
/// envelope committed with them and under the current envelope. The
/// regenerated receipts verify under the current envelope, so the rejection
/// is caused by the legacy proof, not by a broken fixture setup.
#[test]
fn rejects_v3_1_composite_and_groth16_legacy_receipts() {
    let current = envelope(CURRENT_ENVELOPE);
    let legacy = envelope(LEGACY_ENVELOPE);
    for file in [LEGACY_COMPOSITE, LEGACY_GROTH16] {
        let bytes = fixture(file);
        for (label, envelope) in [("legacy envelope", &legacy), ("current envelope", &current)] {
            let result = envelope.verify(&bytes);
            assert!(
                matches!(result, Err(ProofError::VerificationFailed(_))),
                "{file}: RISC Zero 3.1.0 receipt not rejected under the {label}: {result:?}"
            );
        }
    }
    for file in [CURRENT_COMPOSITE, CURRENT_GROTH16] {
        assert!(
            current
                .verify(&fixture(file))
                .expect("current receipt must verify"),
            "{file}: regenerated receipt did not verify"
        );
    }
}
