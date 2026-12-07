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

use std::{
    fs,
    io::{self, Write},
    process::ExitCode,
};

use exo_verify::{
    ReceiptBundle, TrustInputs, VerifiedReceipt, VerifyError, decode_receipt_bundle,
    verify_receipt_bundle,
};

fn main() -> io::Result<ExitCode> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    Ok(ExitCode::from(run(
        &args,
        &mut io::stdout().lock(),
        &mut io::stderr().lock(),
    )?))
}

/// Run the CLI with arguments excluding the executable name.
pub fn run(args: &[String], stdout: &mut impl Write, stderr: &mut impl Write) -> io::Result<u8> {
    if args == ["--version"] {
        writeln!(stdout, "verify_bundle {}", env!("CARGO_PKG_VERSION"))?;
        return Ok(0);
    }
    let [bundle_path, trust_path] = args else {
        writeln!(
            stderr,
            "usage: verify_bundle <receipt-bundle.json> <trust-inputs.json>"
        )?;
        return Ok(2);
    };
    let bundle = match fs::read_to_string(bundle_path) {
        Ok(text) => decode_bundle_text(&text),
        Err(error) => {
            writeln!(stderr, "cannot read receipt bundle {bundle_path}: {error}")?;
            return Ok(2);
        }
    };
    let bundle = match bundle {
        Ok(bundle) => bundle,
        Err(error @ VerifyError::UnsupportedBundleVersion { .. }) => {
            writeln!(stdout, "receipt bundle {bundle_path}")?;
            writeln!(stdout, "  FAILED: {error}")?;
            return Ok(1);
        }
        Err(error) => {
            writeln!(stderr, "cannot read receipt bundle {bundle_path}: {error}")?;
            return Ok(2);
        }
    };
    let trust: TrustInputs = match read_json(trust_path) {
        Ok(value) => value,
        Err(error) => {
            writeln!(stderr, "cannot read trust inputs {trust_path}: {error}")?;
            return Ok(2);
        }
    };
    match verify_receipt_bundle(&bundle, &trust) {
        Ok(verified) => {
            write!(stdout, "{}", verified_report(&verified))?;
            Ok(0)
        }
        Err(error) => {
            writeln!(stdout, "receipt {}", bundle.receipt.receipt_id)?;
            writeln!(stdout, "  FAILED: {error}")?;
            Ok(1)
        }
    }
}

/// Format the CLI's complete success report, including its final newline.
fn verified_report(verified: &VerifiedReceipt) -> String {
    let gen_time = &verified.tsa_gen_time;
    let timestamp = if let Some(bound) = verified.action_evidence_existed_by {
        format!(
            "  4. trusted time     OK  action evidence existed by {} ms (RFC 3161 upper bound)\n     TSA nominal genTime {gen_time}",
            bound.physical_ms
        )
    } else {
        format!(
            "  4. trusted time     OK  upper bound unknown (TSA token declares no accuracy)\n     TSA nominal genTime {gen_time} (nominal; not an upper bound)"
        )
    };
    let accuracy = verified.tsa_accuracy.map_or_else(String::new, |accuracy| {
        format!(
            "     TSA declared accuracy {} s, {} ms, {} µs\n",
            accuracy.seconds, accuracy.millis, accuracy.micros
        )
    });
    let subject_time = verified.subject_declared_time;

    format!(
        "receipt {}
  chain ID {}
  1. signatures       OK  validator {} and subject {} signed the stored bytes
     decision {:?}, reason codes {:?}
     Verification authenticates the validator-signed outcome and does not itself re-evaluate policy.
  2. inclusion        OK  {} (zero-based position {} of {})
  3. signer identity  OK  both keys resolve in the key bundle
{timestamp}
{accuracy}     subject-declared time {} ms (logical {})
     The token establishes no decision or tree-head signing time.
  human approval present: {} (signature not verified offline; see #911)
",
        verified.receipt_id,
        verified.chain_id,
        verified.validator_did,
        verified.subject_did,
        verified.decision,
        verified.reason_codes,
        verified.inclusion,
        verified.leaf_index,
        verified.tree_size,
        subject_time.physical_ms,
        subject_time.logical,
        verified.human_approval_present_unverified
    )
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
