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

//! Verify a receipt bundle offline.
//!
//! ```text
//! cargo run -p exochain-verify --example verify_bundle -- \
//!     crates/exo-verify/fixtures/offline-bundle/receipt-bundle.json \
//!     crates/exo-verify/fixtures/offline-bundle/trust-inputs.json
//! ```
//!
//! Reads two local JSON files and opens no network connections. Exits 0
//! when all four properties verify and 1 otherwise, printing the failure.

use std::{fs, process::ExitCode};

use exo_verify::{
    ReceiptBundle, TrustInputs, VerifyError, decode_receipt_bundle, verify_receipt_bundle,
};

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args == ["--version"] {
        println!("verify_bundle {}", env!("CARGO_PKG_VERSION"));
        return ExitCode::SUCCESS;
    }
    let [bundle_path, trust_path] = args.as_slice() else {
        eprintln!("usage: verify_bundle <receipt-bundle.json> <trust-inputs.json>");
        return ExitCode::from(2);
    };
    let bundle = match fs::read_to_string(bundle_path) {
        Ok(text) => decode_bundle_text(&text),
        Err(error) => {
            eprintln!("cannot read receipt bundle {bundle_path}: {error}");
            return ExitCode::from(2);
        }
    };
    let bundle = match bundle {
        Ok(bundle) => bundle,
        Err(error @ VerifyError::UnsupportedBundleVersion { .. }) => {
            println!("receipt bundle {bundle_path}");
            println!("  FAILED: {error}");
            return ExitCode::from(1);
        }
        Err(error) => {
            eprintln!("cannot read receipt bundle {bundle_path}: {error}");
            return ExitCode::from(2);
        }
    };
    let trust: TrustInputs = match read_json(trust_path) {
        Ok(value) => value,
        Err(error) => {
            eprintln!("cannot read trust inputs {trust_path}: {error}");
            return ExitCode::from(2);
        }
    };
    match verify_receipt_bundle(&bundle, &trust) {
        Ok(verified) => {
            println!("receipt {}", verified.receipt_id);
            println!("  chain ID {}", verified.chain_id);
            println!(
                "  1. signatures       OK  validator {} and subject {} signed the stored bytes",
                verified.validator_did, verified.subject_did
            );
            println!(
                "     decision {:?}, reason codes {:?}",
                verified.decision, verified.reason_codes
            );
            println!(
                "     Verification authenticates the validator-signed outcome and does not itself re-evaluate policy."
            );
            println!(
                "  2. inclusion        OK  {} (zero-based position {} of {})",
                verified.inclusion, verified.leaf_index, verified.tree_size
            );
            println!("  3. signer identity  OK  both keys resolve in the key bundle");
            let evidence_time = verified.action_evidence_existed_by;
            let subject_time = verified.subject_declared_time;
            let evidence_time_label = if verified.tsa_accuracy.is_some() {
                "RFC 3161 upper bound"
            } else {
                "rounded TSA nominal time; accuracy unspecified"
            };
            println!(
                "  4. trusted time     OK  action evidence existed by {} ms ({evidence_time_label})",
                evidence_time.physical_ms
            );
            println!("     TSA nominal genTime {}", verified.tsa_gen_time);
            if let Some(accuracy) = verified.tsa_accuracy {
                println!(
                    "     TSA declared accuracy {} s, {} ms, {} µs",
                    accuracy.seconds, accuracy.millis, accuracy.micros
                );
            } else {
                println!(
                    "     A quantitative accuracy guarantee requires the token's accuracy field or independently trusted TSA policy evidence."
                );
            }
            println!(
                "     subject-declared time {} ms (logical {})",
                subject_time.physical_ms, subject_time.logical
            );
            println!("     The token establishes no decision or tree-head signing time.");
            println!(
                "  human approval present: {} (signature not verified offline; see #911)",
                verified.human_approval_present_unverified
            );
            ExitCode::SUCCESS
        }
        Err(error) => {
            println!("receipt {}", bundle.receipt.receipt_id);
            println!("  FAILED: {error}");
            ExitCode::from(1)
        }
    }
}

/// Decode a whole receipt bundle file.
///
/// The format tag is checked before version-specific fields, so an older
/// bundle reports its version instead of a missing field. After the bundle,
/// only whitespace may follow: trailing bytes or a second JSON value make the
/// file malformed, as whole-file parsing would.
pub fn decode_bundle_text(text: &str) -> Result<ReceiptBundle, VerifyError> {
    let mut deserializer = serde_json::Deserializer::from_str(text);
    let bundle = decode_receipt_bundle(&mut deserializer)?;
    deserializer
        .end()
        .map_err(|error| VerifyError::MalformedBundle {
            reason: format!("unexpected data after the receipt bundle: {error}"),
        })?;
    Ok(bundle)
}

fn read_json<T: serde::de::DeserializeOwned>(path: &str) -> Result<T, Box<dyn std::error::Error>> {
    Ok(serde_json::from_str(&fs::read_to_string(path)?)?)
}
