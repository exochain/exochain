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

use std::{fs, path::Path, process::Command};

/// Example-arc OID (2.999) used as the test TSA policy.
pub const TEST_TSA_POLICY_OID: &str = "2.999.897.1";

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

fn openssl(dir: &Path, args: &[&str]) -> Result<()> {
    let output = Command::new("openssl")
        .current_dir(dir)
        .args(args)
        .output()?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!("openssl {args:?} failed with {}: {stderr}", output.status).into());
    }
    Ok(())
}

/// Read the certificate's public key as DER SPKI hex.
///
/// # Errors
/// Returns an error if OpenSSL cannot extract the key or a file operation fails.
pub fn spki_der_hex(dir: &Path, cert: &str) -> Result<String> {
    let pem = Command::new("openssl")
        .current_dir(dir)
        .args(["x509", "-in", cert, "-noout", "-pubkey"])
        .output()?;
    if !pem.status.success() {
        return Err("openssl x509 -pubkey failed".into());
    }
    let pubkey_pem = dir.join(format!("{cert}.pub.pem"));
    fs::write(&pubkey_pem, &pem.stdout)?;
    let der = Command::new("openssl")
        .current_dir(dir)
        .args(["pkey", "-pubin", "-in"])
        .arg(&pubkey_pem)
        .args(["-outform", "DER"])
        .output()?;
    if !der.status.success() {
        return Err("openssl pkey -outform DER failed".into());
    }
    Ok(hex::encode(der.stdout))
}

/// Create a temporary root CA and a TSA signing certificate in the given directory.
///
/// # Errors
/// Returns an error if OpenSSL fails or the directory cannot be written.
pub fn create_test_tsa(dir: &Path) -> Result<()> {
    openssl(
        dir,
        &[
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-sha256",
            "-nodes",
            "-keyout",
            "ca.key",
            "-out",
            "ca.crt",
            "-days",
            "36500",
            "-subj",
            "/CN=Test TSA Root CA",
            "-addext",
            "basicConstraints=critical,CA:TRUE",
            "-addext",
            "keyUsage=critical,keyCertSign,cRLSign",
        ],
    )?;
    openssl(
        dir,
        &[
            "req",
            "-newkey",
            "rsa:2048",
            "-sha256",
            "-nodes",
            "-keyout",
            "tsa.key",
            "-out",
            "tsa.csr",
            "-subj",
            "/CN=Test Timestamp Authority",
        ],
    )?;
    fs::write(
        dir.join("tsa-ext.cnf"),
        "basicConstraints=critical,CA:FALSE\n\
         keyUsage=critical,digitalSignature,nonRepudiation\n\
         extendedKeyUsage=critical,timeStamping\n\
         subjectKeyIdentifier=hash\n\
         authorityKeyIdentifier=keyid\n",
    )?;
    openssl(
        dir,
        &[
            "x509",
            "-req",
            "-in",
            "tsa.csr",
            "-CA",
            "ca.crt",
            "-CAkey",
            "ca.key",
            "-set_serial",
            "2",
            "-days",
            "36500",
            "-sha256",
            "-extfile",
            "tsa-ext.cnf",
            "-out",
            "tsa.crt",
        ],
    )?;
    fs::write(dir.join("tsaserial"), "01\n")?;
    Ok(())
}

/// Timing fields emitted by the local test authority.
pub struct TestTsaTiming {
    pub accuracy: Option<(u16, u16, u16)>,
    pub precision_digits: u8,
}

/// Sign the supplied DER timestamp query and return the RFC 3161 response.
///
/// # Errors
/// Returns an error if the authority cannot issue a response or a file operation fails.
pub fn timestamp_reply(dir: &Path, query: &[u8], timing: &TestTsaTiming) -> Result<Vec<u8>> {
    let accuracy = timing
        .accuracy
        .map_or_else(String::new, |(seconds, millis, micros)| {
            format!("accuracy = secs:{seconds}, millisecs:{millis}, microsecs:{micros}\n")
        });
    fs::write(
        dir.join("ts.cnf"),
        format!(
            "[ tsa ]\n\
             default_tsa = test_tsa\n\
             [ test_tsa ]\n\
             dir = .\n\
             serial = ./tsaserial\n\
             crypto_device = builtin\n\
             signer_cert = ./tsa.crt\n\
             certs = ./ca.crt\n\
             signer_key = ./tsa.key\n\
             signer_digest = sha256\n\
             default_policy = {TEST_TSA_POLICY_OID}\n\
             digests = sha256\n\
             {accuracy}clock_precision_digits = {}\n\
             ordering = no\n\
             tsa_name = no\n\
             ess_cert_id_chain = no\n\
             ess_cert_id_alg = sha256\n",
            timing.precision_digits,
        ),
    )?;
    fs::write(dir.join("req.tsq"), query)?;
    openssl(
        dir,
        &[
            "ts",
            "-reply",
            "-config",
            "ts.cnf",
            "-queryfile",
            "req.tsq",
            "-out",
            "resp.tsr",
        ],
    )?;
    Ok(fs::read(dir.join("resp.tsr"))?)
}
