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

//! Node API surface for Autonomous Volition Credentials.
//!
//! Routes are merged into the gateway's axum router via the same
//! `serve_with_extra_routes` pattern used by governance, passport, and
//! provenance. Mutating endpoints (`POST`) inherit bearer-token auth
//! from the merged write guard; ordinary AVC denials return HTTP `200`
//! with `decision: Deny` rather than `403` so callers see structured
//! reason codes.
//!
//! ## Routes
//!
//! | Method | Path | Purpose |
//! |--------|------|---------|
//! | `POST` | `/api/v1/avc/issue` | Register a signed credential. |
//! | `POST` | `/api/v1/avc/validate` | Validate a credential and optional action. |
//! | `POST` | `/api/v1/avc/receipts/emit` | Validate a subject-signed action and mint a node-signed receipt. |
//! | `POST` | `/api/v1/avc/claims/stamp` | Hash-only claim hop: stamp `preimage_hash` + `hash_profile` + `kind` with the existing Microsoft RFC 3161 TSA. Does not mint a TrustReceipt. |
//! | `POST` | `/api/v1/avc/llm-usage/receipts/emit` | Validate subject-signed EXOCHAIN LYNK Protocol evidence and mint a node-signed receipt. |
//! | `POST` | `/api/v1/avc/livesafe/public-adapter-output-authorization` | Mint/export the redacted LiveSafe public adapter-output authorization proof. |
//! | `GET`  | `/api/v1/avc/receipts/:hash` | Fetch a stored AVC trust receipt by hash. |
//! | `GET`  | `/api/v1/avc/receipts?actor=<did>&limit=N` | List stored AVC trust receipts for a subject DID. |
//! | `GET`  | `/api/v1/avc/protocol` | Discover node AVC protocol compatibility metadata. |
//! | `POST` | `/api/v1/avc/delegate` | Register a signed child narrowed to a live parent. |
//! | `POST` | `/api/v1/avc/revoke` | Register a signed revocation. |
//! | `POST` | `/api/v1/avc/issuers` | Register/rotate an issuer DID+public key at runtime; requires a DelegationRegistry-backed authority chain granting `Permission::Govern` (D3), not just the bearer token. |
//! | `GET`  | `/api/v1/avc/:id` | Fetch a registered credential by hex ID. |
//! | `GET`  | `/api/v1/agents/:did/avcs` | List credentials for a subject DID. |
//!
//! ## State
//!
//! The handlers operate against a shared [`AvcApiState`] that wraps an
//! `InMemoryAvcRegistry` behind `Arc<Mutex<_>>`. All synchronous store
//! access is performed inside `tokio::task::spawn_blocking` so async
//! workers are not held under the registry lock.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File},
    io::Write,
    path::{Path as FsPath, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, Path, Query, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::{get, post},
};
use exo_authority::permission::Permission;
use exo_avc::{
    AVC_MAX_SUPPORTED_PROTOCOL_VERSION, AVC_MIN_SUPPORTED_PROTOCOL_VERSION,
    AVC_PROTOCOL_DEPRECATION_WINDOW_DAYS, AVC_PROTOCOL_VERSION, AVC_SCHEMA_VERSION,
    AutonomousVolitionCredential, AvcActionDescriptor, AvcActionRequest, AvcDecision, AvcDraft,
    AvcReasonCode, AvcReceiptEvidenceSubject, AvcReceiptExternalTimestampProof,
    AvcReceiptRfc3161TimestampProof, AvcReceiptRfc3161TrustAnchorKind,
    AvcReceiptTimestampProvenance, AvcRegistryDurableState, AvcRegistryRead, AvcRegistryWrite,
    AvcRevocation, AvcSubjectAttestation, AvcTrustReceipt, AvcTrustReceiptEvidence,
    AvcValidationRequest, AvcValidationResult, AvcValidatorTreeHead, InMemoryAvcRegistry,
    LivesafePublicAdapterOutputAuthorizationDraft,
    LivesafePublicAdapterOutputAuthorizationEnvelope, LlmUsageEvidenceEnvelope,
    avc_action_commitment_hash, avc_action_descriptor_hash, avc_action_signature_payload,
    avc_llm_usage_action_request, create_trust_receipt_with_evidence,
    create_trust_receipt_with_subject_attestation, delegate_avc,
    livesafe_public_adapter_output_authorization_action_commitment_hash,
    livesafe_public_adapter_output_authorization_action_request,
    livesafe_public_adapter_output_authorization_idempotency_hash,
    livesafe_public_adapter_output_authorization_prior_action_commitment_hash,
    llm_usage_evidence_hash, llm_usage_evidence_signature_payload,
    mint_livesafe_public_adapter_output_authorization_proof,
    require_supported_avc_protocol_version, validate_avc,
    validate_livesafe_public_adapter_output_authorization,
};
use exo_core::{
    Did, Hash256, PublicKey, Signature, Timestamp, crypto,
    hash::hash_structured,
    hlc::HybridClock,
    types::{ReceiptOutcome, TrustReceipt},
};
use exo_dag::dag::{DagNode, compute_node_hash};
use exo_root::{RootSignature, RootTrustBundle, verify_root_bundle, verify_root_signature};
use exo_verify::{LeafPath, ReceiptInclusionProof, ReceiptTreeHead};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use sqlx::{PgPool, Postgres, Row, Transaction};
use tower::limit::ConcurrencyLimitLayer;

const MAX_AVC_API_BODY_BYTES: usize = 64 * 1024;
const MAX_AVC_API_CONCURRENT_REQUESTS: usize = 64;
const MAX_TIMESTAMP_RESPONSE_BYTES: usize = 1_048_576;
const AVC_EXTERNAL_TIMESTAMP_AUTHORITY_TIMEOUT: Duration = Duration::from_secs(10);
#[cfg(not(test))]
const AVC_RFC3161_TIMESTAMP_FETCH_RETRY_DELAYS: [Duration; 2] =
    [Duration::from_millis(250), Duration::from_millis(1_000)];
#[cfg(test)]
const AVC_RFC3161_TIMESTAMP_FETCH_RETRY_DELAYS: [Duration; 2] =
    [Duration::from_millis(0), Duration::from_millis(0)];
pub const AVC_ROOT_TRUST_BUNDLE_ENV: &str = "EXO_AVC_ROOT_TRUST_BUNDLE";
pub const AVC_REQUIRE_POSTGRES_DURABILITY_ENV: &str = "EXO_AVC_REQUIRE_POSTGRES_DURABILITY";
pub const AVC_REQUIRE_EXTERNAL_TIMESTAMP_AUTHORITY_ENV: &str =
    "EXO_AVC_REQUIRE_EXTERNAL_TIMESTAMP_AUTHORITY";
pub const AVC_ROOT_TRUST_CEREMONY_ID: &str = "avc-exo-ceremony-2026";
pub const AVC_ROOT_TRUST_BUNDLE_ID_HEX: &str =
    "7d9954a797ef244c15ad1b733cf77598125ccef0f812a404137e827c192d6a58";
pub const AVC_ROOT_TRUST_ISSUER_DID: &str = "did:exo:8EVGmqLo15JEnrbcrLo9r84qX1mtrVeBdPjHLUtb1sXX";
pub const AVC_ROOT_TRUST_ISSUER_PUBLIC_KEY_HEX: &str =
    "6b765381964de7f74e77e4f9d265105f415e58722d19ff71603f62c31d5aff32";

// VCG-006b / #734: hermetic conformance-test root-trust constants. These are
// an ADDITIVE alternate path — a separately-named constant set that only
// exists when `conformance-test-root` is compiled in — and are never
// substituted for the production `AVC_ROOT_TRUST_*` constants above. The
// production constants are referenced unconditionally, verbatim, exactly
// once each, regardless of whether this feature is enabled; see
// `conformance_test_root_feature_does_not_alter_production_root_trust`.
#[cfg(feature = "conformance-test-root")]
pub const AVC_CONFORMANCE_ROOT_TRUST_CEREMONY_ID: &str = "avc-exo-conformance-ceremony-2026";
#[cfg(feature = "conformance-test-root")]
pub const AVC_CONFORMANCE_ROOT_TRUST_BUNDLE_ID_HEX: &str =
    "0000000000000000000000000000000000000000000000000000000000000000000000";
#[cfg(feature = "conformance-test-root")]
pub const AVC_CONFORMANCE_ROOT_TRUST_ISSUER_DID: &str =
    "did:exo:conformance-test-root-issuer-0000000000000000000000000";
#[cfg(feature = "conformance-test-root")]
pub const AVC_CONFORMANCE_ROOT_TRUST_ISSUER_PUBLIC_KEY_HEX: &str =
    "0000000000000000000000000000000000000000000000000000000000000000000001";

/// Env var that opts a `conformance-test-root`-enabled binary into resolving
/// root trust against the conformance constants instead of production.
///
/// This is deliberately a *second* gate on top of the Cargo feature: simply
/// compiling the feature in must not silently change production behavior
/// for any binary that does not also set this variable at runtime. Only the
/// conjunction of (feature compiled in) AND (env var set) swaps the
/// resolved constants.
#[cfg(feature = "conformance-test-root")]
pub const AVC_CONFORMANCE_ROOT_TRUST_ENV: &str = "EXO_AVC_CONFORMANCE_ROOT_TRUST";

/// Effective root-trust constants after conformance resolution.
struct AvcRootTrustConstants {
    ceremony_id: &'static str,
    bundle_id_hex: &'static str,
    issuer_did: &'static str,
    issuer_public_key_hex: &'static str,
}

/// Resolve the root-trust constants to use for bundle verification.
///
/// Production behavior is unchanged unconditionally: this returns the real
/// `AVC_ROOT_TRUST_*` constants unless the `conformance-test-root` feature is
/// compiled in AND `EXO_AVC_CONFORMANCE_ROOT_TRUST` is set at runtime, in
/// which case it returns the separately-named conformance constants. The
/// production constants themselves are never edited, wrapped, or replaced —
/// only this resolver's return value branches.
fn resolve_avc_root_trust_constants() -> AvcRootTrustConstants {
    #[cfg(feature = "conformance-test-root")]
    {
        if std::env::var_os(AVC_CONFORMANCE_ROOT_TRUST_ENV).is_some() {
            return AvcRootTrustConstants {
                ceremony_id: AVC_CONFORMANCE_ROOT_TRUST_CEREMONY_ID,
                bundle_id_hex: AVC_CONFORMANCE_ROOT_TRUST_BUNDLE_ID_HEX,
                issuer_did: AVC_CONFORMANCE_ROOT_TRUST_ISSUER_DID,
                issuer_public_key_hex: AVC_CONFORMANCE_ROOT_TRUST_ISSUER_PUBLIC_KEY_HEX,
            };
        }
    }
    AvcRootTrustConstants {
        ceremony_id: AVC_ROOT_TRUST_CEREMONY_ID,
        bundle_id_hex: AVC_ROOT_TRUST_BUNDLE_ID_HEX,
        issuer_did: AVC_ROOT_TRUST_ISSUER_DID,
        issuer_public_key_hex: AVC_ROOT_TRUST_ISSUER_PUBLIC_KEY_HEX,
    }
}
pub const AVC_EXTERNAL_TIMESTAMP_AUTHORITY_URL_ENV: &str =
    "EXO_AVC_EXTERNAL_TIMESTAMP_AUTHORITY_URL";
pub const AVC_EXTERNAL_TIMESTAMP_AUTHORITY_KIND_ENV: &str =
    "EXO_AVC_EXTERNAL_TIMESTAMP_AUTHORITY_KIND";
pub const AVC_EXTERNAL_TIMESTAMP_AUTHORITY_KIND_JSON_ED25519: &str = "json-ed25519";
pub const AVC_EXTERNAL_TIMESTAMP_AUTHORITY_KIND_RFC3161: &str = "rfc3161";
pub const AVC_EXTERNAL_TIMESTAMP_AUTHORITY_DID_ENV: &str =
    "EXO_AVC_EXTERNAL_TIMESTAMP_AUTHORITY_DID";
pub const AVC_EXTERNAL_TIMESTAMP_AUTHORITY_PUBLIC_KEY_HEX_ENV: &str =
    "EXO_AVC_EXTERNAL_TIMESTAMP_AUTHORITY_PUBLIC_KEY_HEX";
pub const AVC_RFC3161_TIMESTAMP_CA_SPKI_HEX_ENV: &str = "EXO_AVC_RFC3161_TIMESTAMP_CA_SPKI_HEX";
pub const AVC_RFC3161_TIMESTAMP_POLICY_OID_ENV: &str = "EXO_AVC_RFC3161_TIMESTAMP_POLICY_OID";
/// DID to grant runtime AVC issuer-registration authority (`Permission::Govern`
/// per D3) to at startup, so operators can call `POST /api/v1/avc/issuers`
/// with a real DelegationRegistry-backed chain instead of relying solely on
/// the bare admin bearer token (VCG-006b / #736). Optional: when unset, no
/// operator delegation is granted and the endpoint refuses every request
/// until one is granted through some other channel (for example, a future
/// governance-approved delegation flow).
pub const AVC_ISSUER_REGISTRATION_OPERATOR_DID_ENV: &str =
    "EXO_AVC_ISSUER_REGISTRATION_OPERATOR_DID";
/// Unix-seconds expiry for the startup-granted issuer-registration
/// delegation. Required whenever `AVC_ISSUER_REGISTRATION_OPERATOR_DID_ENV`
/// is set.
pub const AVC_ISSUER_REGISTRATION_EXPIRES_UNIX_SECONDS_ENV: &str =
    "EXO_AVC_ISSUER_REGISTRATION_EXPIRES_UNIX_SECONDS";
const AVC_REGISTRY_DURABLE_STATE_FILE: &str = "avc-registry.cbor";
const AVC_REGISTRY_POSTGRES_TABLE: &str = "avc_registry_state";
const AVC_REGISTRY_POSTGRES_KEY: &str = "default";
const AVC_REGISTRY_POSTGRES_LOCK_KEY: i64 = 0x4156_435F_5245_4749;
const AVC_ROOT_BUNDLE_RECEIPT_SCHEMA_VERSION: &str = "dagdb_root_bundle_verification_receipt_v1";
const AVC_ROOT_BUNDLE_RECEIPT_VERIFIER_VERSION: &str = "exo-node-avc-root-trust-loader-v1";
const AVC_EXOCHAIN_FINALITY_DAG_DOMAIN: &str = "exo.avc.receipt.exochain_finality.v1";
const AVC_EXOCHAIN_FINALITY_ACTION_TYPE: &str = "avc.receipt.exochain_finality";
pub const LYNK_RECEIPT_RESPONSE_ATTESTATION_DOMAIN: &str =
    "exo.avc.lynk.receipt_response.attestation.v1";
pub const ACTION_RECEIPT_RESPONSE_ATTESTATION_DOMAIN: &str =
    "exo.avc.action.receipt_response.attestation.v1";
const DEFAULT_AVC_RECEIPT_LIST_LIMIT: u32 = 50;
const MAX_AVC_RECEIPT_LIST_LIMIT: u32 = 500;
const WASM_PACKAGE_NAME: &str = "@exochain/exochain-wasm";
const WASM_PACKAGE_VERSION: &str = env!("CARGO_PKG_VERSION");
const HASH_ONLY_CLAIM_DOMAIN: &str = "exo.avc.claim.evidence_subject.v1";
const HASH_ONLY_CLAIM_HASH_PROFILE: &str = "blake3-256";
const HASH_ONLY_CLAIM_KIND_ACTION_RECEIPT_V2: &str = "crosschecked.action_receipt.v2";
const HASH_ONLY_CLAIM_KIND_DECISION: &str = "crosschecked.decision.v1";
const HASH_ONLY_CLAIM_KIND_CLAIM: &str = "crosschecked.claim.v1";
const MICROSOFT_PUBLIC_RSA_TSA_DID: &str = "did:exo:microsoft-public-rsa-tsa";
const MICROSOFT_ARTIFACT_SIGNING_POLICY_OID: &str = "1.3.6.1.4.1.601.10.3.1";

pub type AvcReceiptSigner = Arc<dyn Fn(&[u8]) -> Signature + Send + Sync>;

#[derive(Clone)]
enum AvcReceiptExternalTimestampSource {
    Unconfigured,
    HttpJson {
        endpoint: Arc<String>,
        authority_did: Did,
        authority_public_key: PublicKey,
        client: reqwest::Client,
    },
    Rfc3161 {
        endpoint: Arc<String>,
        authority_did: Did,
        authority_public_key_spki_der_hexes: Arc<Vec<String>>,
        issuing_ca_spki_der_hexes: Arc<Vec<String>>,
        policy_oid: Arc<String>,
        client: reqwest::Client,
    },
    #[cfg(test)]
    Fixed {
        authority_did: Did,
        authority_public_key: PublicKey,
        issued_at: Timestamp,
        signer: AvcReceiptSigner,
    },
    #[cfg(test)]
    FixedRfc3161 {
        authority_did: Did,
        issued_at: Timestamp,
        token_der_base64: String,
        policy_oid: String,
        serial_number_hex: String,
        nonce_hex: String,
        tsa_subject: String,
        tsa_public_key_spki_der_hex: String,
    },
}

impl core::fmt::Debug for AvcReceiptExternalTimestampSource {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Unconfigured => f.write_str("AvcReceiptExternalTimestampSource::Unconfigured"),
            Self::HttpJson {
                endpoint,
                authority_did,
                ..
            } => f
                .debug_struct("AvcReceiptExternalTimestampSource::HttpJson")
                .field("endpoint", endpoint)
                .field("authority_did", authority_did)
                .finish_non_exhaustive(),
            Self::Rfc3161 {
                endpoint,
                authority_did,
                policy_oid,
                ..
            } => f
                .debug_struct("AvcReceiptExternalTimestampSource::Rfc3161")
                .field("endpoint", endpoint)
                .field("authority_did", authority_did)
                .field("policy_oid", policy_oid)
                .finish_non_exhaustive(),
            #[cfg(test)]
            Self::Fixed {
                authority_did,
                issued_at,
                ..
            } => f
                .debug_struct("AvcReceiptExternalTimestampSource::Fixed")
                .field("authority_did", authority_did)
                .field("issued_at", issued_at)
                .finish_non_exhaustive(),
            #[cfg(test)]
            Self::FixedRfc3161 {
                authority_did,
                issued_at,
                policy_oid,
                ..
            } => f
                .debug_struct("AvcReceiptExternalTimestampSource::FixedRfc3161")
                .field("authority_did", authority_did)
                .field("issued_at", issued_at)
                .field("policy_oid", policy_oid)
                .finish_non_exhaustive(),
        }
    }
}

#[derive(Serialize)]
struct AvcExternalTimestampRequest {
    schema_version: u16,
    domain: &'static str,
    subject_hash: String,
}

#[derive(Deserialize)]
struct AvcExternalTimestampResponse {
    authority_did: String,
    subject_hash: String,
    issued_at_physical_ms: u64,
    issued_at_logical: u32,
    signature_hex: String,
}

#[derive(Debug, thiserror::Error)]
enum AvcExternalTimestampFailure {
    #[error(
        "AVC external timestamp authority is not configured; set {AVC_EXTERNAL_TIMESTAMP_AUTHORITY_URL_ENV}, {AVC_EXTERNAL_TIMESTAMP_AUTHORITY_DID_ENV}, and {AVC_EXTERNAL_TIMESTAMP_AUTHORITY_PUBLIC_KEY_HEX_ENV}"
    )]
    Unconfigured,
    #[error("AVC external timestamp authority is unreachable: {reason}")]
    Unreachable { reason: String },
    #[error("AVC external timestamp authority returned non-success status {status}")]
    Rejected { status: String },
    #[error("AVC external timestamp authority response was invalid: {reason}")]
    InvalidResponse { reason: String },
    #[error("AVC external timestamp authority proof was invalid: {reason}")]
    InvalidProof { reason: String },
}

impl AvcExternalTimestampFailure {
    const fn operator_class(&self) -> &'static str {
        match self {
            Self::Unconfigured => "unconfigured",
            Self::Unreachable { .. } => "unreachable",
            Self::Rejected { .. } => "rejected",
            Self::InvalidResponse { .. } => "invalid_response",
            Self::InvalidProof { .. } => "invalid_proof",
        }
    }
}

fn external_timestamp_error_class(err: &anyhow::Error) -> &'static str {
    err.downcast_ref::<AvcExternalTimestampFailure>()
        .map_or("unknown", AvcExternalTimestampFailure::operator_class)
}

fn rfc3161_fetch_status_is_retryable(status: StatusCode) -> bool {
    status.is_server_error() || status == StatusCode::TOO_MANY_REQUESTS
}

fn rfc3161_fetch_retry_delay(attempt_index: usize) -> Option<Duration> {
    AVC_RFC3161_TIMESTAMP_FETCH_RETRY_DELAYS
        .get(attempt_index)
        .copied()
}

async fn wait_before_rfc3161_fetch_retry(delay: Duration) {
    if !delay.is_zero() {
        tokio::time::sleep(delay).await;
    }
}

async fn read_timestamp_response(
    mut response: reqwest::Response,
) -> Result<Vec<u8>, AvcExternalTimestampFailure> {
    let max_bytes_u64 = u64::try_from(MAX_TIMESTAMP_RESPONSE_BYTES).map_err(|error| {
        AvcExternalTimestampFailure::InvalidResponse {
            reason: format!("timestamp response limit conversion failed: {error}"),
        }
    })?;
    if response
        .content_length()
        .is_some_and(|content_length| content_length > max_bytes_u64)
    {
        return Err(AvcExternalTimestampFailure::InvalidResponse {
            reason: format!(
                "timestamp authority response Content-Length exceeds {MAX_TIMESTAMP_RESPONSE_BYTES} bytes"
            ),
        });
    }

    let limit_plus_one = MAX_TIMESTAMP_RESPONSE_BYTES.checked_add(1).ok_or_else(|| {
        AvcExternalTimestampFailure::InvalidResponse {
            reason: "timestamp response byte limit overflow".to_owned(),
        }
    })?;
    let initial_capacity = response
        .content_length()
        .and_then(|content_length| usize::try_from(content_length).ok())
        .map_or(0, |content_length| {
            content_length.min(MAX_TIMESTAMP_RESPONSE_BYTES)
        });
    let mut body = Vec::with_capacity(initial_capacity);
    while let Some(chunk) =
        response
            .chunk()
            .await
            .map_err(|error| AvcExternalTimestampFailure::InvalidResponse {
                reason: error.to_string(),
            })?
    {
        let remaining = limit_plus_one.checked_sub(body.len()).ok_or_else(|| {
            AvcExternalTimestampFailure::InvalidResponse {
                reason: "timestamp response byte limit accounting underflow".to_owned(),
            }
        })?;
        let accepted_from_chunk = chunk.len().min(remaining);
        body.extend_from_slice(&chunk[..accepted_from_chunk]);
        if body.len() > MAX_TIMESTAMP_RESPONSE_BYTES {
            return Err(AvcExternalTimestampFailure::InvalidResponse {
                reason: format!(
                    "timestamp authority response exceeds {MAX_TIMESTAMP_RESPONSE_BYTES} bytes"
                ),
            });
        }
    }
    Ok(body)
}

async fn fetch_rfc3161_timestamp_response(
    client: &reqwest::Client,
    endpoint: &str,
    request_der: &[u8],
) -> Result<Vec<u8>, AvcExternalTimestampFailure> {
    let max_attempts = AVC_RFC3161_TIMESTAMP_FETCH_RETRY_DELAYS.len() + 1;
    for attempt_index in 0..max_attempts {
        let attempt = attempt_index + 1;
        let response = client
            .post(endpoint)
            .header("Content-Type", "application/timestamp-query")
            .header("Accept", "application/timestamp-reply")
            .body(request_der.to_vec())
            .send()
            .await;
        let response = match response {
            Ok(response) => response,
            Err(error) => {
                if let Some(delay) = rfc3161_fetch_retry_delay(attempt_index) {
                    tracing::warn!(
                        attempt = attempt,
                        max_attempts = max_attempts,
                        err = %error,
                        "retrying RFC 3161 timestamp authority fetch after transport failure"
                    );
                    wait_before_rfc3161_fetch_retry(delay).await;
                    continue;
                }
                return Err(AvcExternalTimestampFailure::Unreachable {
                    reason: format!("after {attempt} attempts: {error}"),
                });
            }
        };

        let status = response.status();
        if status.is_success() {
            return read_timestamp_response(response).await;
        }
        if rfc3161_fetch_status_is_retryable(status)
            && let Some(delay) = rfc3161_fetch_retry_delay(attempt_index)
        {
            tracing::warn!(
                attempt = attempt,
                max_attempts = max_attempts,
                status = %status,
                "retrying RFC 3161 timestamp authority fetch after transient status"
            );
            wait_before_rfc3161_fetch_retry(delay).await;
            continue;
        }
        return Err(AvcExternalTimestampFailure::Rejected {
            status: status.to_string(),
        });
    }
    Err(AvcExternalTimestampFailure::Unreachable {
        reason: format!("exhausted {max_attempts} RFC 3161 timestamp fetch attempts"),
    })
}

impl AvcReceiptExternalTimestampSource {
    async fn issue_proof(
        &self,
        evidence_subject: &AvcReceiptEvidenceSubject,
    ) -> anyhow::Result<AvcReceiptExternalTimestampProof> {
        let subject_hash = evidence_subject.hash().map_err(|error| {
            anyhow::anyhow!("AVC timestamp evidence subject hash failed: {error}")
        })?;
        match self {
            Self::Unconfigured => Err(AvcExternalTimestampFailure::Unconfigured.into()),
            Self::HttpJson {
                endpoint,
                authority_did,
                authority_public_key,
                client,
            } => {
                let request = AvcExternalTimestampRequest {
                    schema_version: AVC_SCHEMA_VERSION,
                    domain: exo_avc::AVC_RECEIPT_EVIDENCE_SUBJECT_DOMAIN,
                    subject_hash: subject_hash.to_string(),
                };
                let response = client
                    .post(endpoint.as_str())
                    .json(&request)
                    .send()
                    .await
                    .map_err(|error| AvcExternalTimestampFailure::Unreachable {
                        reason: error.to_string(),
                    })?;
                let status = response.status();
                if !status.is_success() {
                    return Err(AvcExternalTimestampFailure::Rejected {
                        status: status.to_string(),
                    }
                    .into());
                }
                let response_bytes = read_timestamp_response(response).await?;
                let wire: AvcExternalTimestampResponse = serde_json::from_slice(&response_bytes)
                    .map_err(|error| AvcExternalTimestampFailure::InvalidResponse {
                        reason: error.to_string(),
                    })?;
                let proof = external_timestamp_proof_from_wire(wire).map_err(|error| {
                    AvcExternalTimestampFailure::InvalidResponse {
                        reason: error.to_string(),
                    }
                })?;
                validate_external_timestamp_proof(
                    &proof,
                    subject_hash,
                    authority_did,
                    authority_public_key,
                )
                .map_err(|error| AvcExternalTimestampFailure::InvalidProof {
                    reason: error.to_string(),
                })?;
                Ok(proof)
            }
            Self::Rfc3161 {
                endpoint,
                authority_did,
                authority_public_key_spki_der_hexes,
                issuing_ca_spki_der_hexes,
                policy_oid,
                client,
            } => {
                let request = crate::avc_rfc3161::build_timestamp_request(
                    evidence_subject,
                    policy_oid.as_str(),
                )
                .map_err(|error| AvcExternalTimestampFailure::InvalidProof {
                    reason: error.to_string(),
                })?;
                let response_der =
                    fetch_rfc3161_timestamp_response(client, endpoint.as_str(), &request.der)
                        .await?;
                let trust_anchors = crate::avc_rfc3161::Rfc3161TrustAnchors::new(
                    authority_public_key_spki_der_hexes.as_ref().clone(),
                    issuing_ca_spki_der_hexes.as_ref().clone(),
                )
                .map_err(|error| AvcExternalTimestampFailure::InvalidProof {
                    reason: error.to_string(),
                })?;
                let verified = crate::avc_rfc3161::verify_timestamp_response_with_trust_anchors(
                    &response_der,
                    subject_hash,
                    request.message_imprint_sha256,
                    &request.nonce_hex,
                    policy_oid.as_str(),
                    &trust_anchors,
                )
                .map_err(|error| AvcExternalTimestampFailure::InvalidProof {
                    reason: error.to_string(),
                })?;
                let (tsa_trust_anchor_kind, tsa_issuer_subject) = match verified.trust_anchor.kind {
                    crate::avc_rfc3161::Rfc3161TrustAnchorKind::SignerSpki => {
                        (AvcReceiptRfc3161TrustAnchorKind::SignerSpki, None)
                    }
                    crate::avc_rfc3161::Rfc3161TrustAnchorKind::IssuingCaSpki => (
                        AvcReceiptRfc3161TrustAnchorKind::IssuingCaSpki,
                        Some(verified.trust_anchor.subject.clone()),
                    ),
                };
                Ok(AvcReceiptExternalTimestampProof::rfc3161(
                    authority_did.clone(),
                    verified.subject_hash,
                    verified.issued_at,
                    AvcReceiptRfc3161TimestampProof {
                        message_imprint_sha256_hex: verified.message_imprint_sha256_hex,
                        token_der_base64: verified.token_der_base64,
                        policy_oid: verified.policy_oid,
                        serial_number_hex: verified.serial_number_hex,
                        nonce_hex: verified.nonce_hex,
                        tsa_subject: verified.tsa_subject,
                        tsa_public_key_spki_der_hex: verified.tsa_public_key_spki_der_hex,
                        tsa_trust_anchor_kind: Some(tsa_trust_anchor_kind),
                        tsa_trust_anchor_spki_der_hex: Some(verified.trust_anchor.spki_der_hex),
                        tsa_issuer_subject,
                    },
                ))
            }
            #[cfg(test)]
            Self::Fixed {
                authority_did,
                authority_public_key,
                issued_at,
                signer,
            } => {
                let proof = AvcReceiptExternalTimestampProof::signed(
                    authority_did.clone(),
                    subject_hash,
                    *issued_at,
                    |bytes| signer(bytes),
                )
                .map_err(|error| {
                    anyhow::anyhow!("fixed AVC external timestamp proof failed: {error}")
                })?;
                validate_external_timestamp_proof(
                    &proof,
                    subject_hash,
                    authority_did,
                    authority_public_key,
                )
                .map_err(|error| AvcExternalTimestampFailure::InvalidProof {
                    reason: error.to_string(),
                })?;
                Ok(proof)
            }
            #[cfg(test)]
            Self::FixedRfc3161 {
                authority_did,
                issued_at,
                token_der_base64,
                policy_oid,
                serial_number_hex,
                nonce_hex,
                tsa_subject,
                tsa_public_key_spki_der_hex,
            } => Ok(AvcReceiptExternalTimestampProof::rfc3161(
                authority_did.clone(),
                subject_hash,
                *issued_at,
                AvcReceiptRfc3161TimestampProof {
                    message_imprint_sha256_hex: hex::encode(
                        evidence_subject
                            .rfc3161_sha256_message_imprint()
                            .map_err(|error| AvcExternalTimestampFailure::InvalidProof {
                                reason: error.to_string(),
                            })?,
                    ),
                    token_der_base64: token_der_base64.clone(),
                    policy_oid: policy_oid.clone(),
                    serial_number_hex: serial_number_hex.clone(),
                    nonce_hex: nonce_hex.clone(),
                    tsa_subject: tsa_subject.clone(),
                    tsa_public_key_spki_der_hex: tsa_public_key_spki_der_hex.clone(),
                    tsa_trust_anchor_kind: Some(AvcReceiptRfc3161TrustAnchorKind::SignerSpki),
                    tsa_trust_anchor_spki_der_hex: Some(tsa_public_key_spki_der_hex.clone()),
                    tsa_issuer_subject: None,
                },
            )),
        }
    }

    async fn issue_hash_only_claim_proof(
        &self,
        subject_hash: Hash256,
        message_imprint_sha256: [u8; 32],
        nonce_material: &[u8],
    ) -> anyhow::Result<AvcReceiptExternalTimestampProof> {
        match self {
            Self::Rfc3161 {
                endpoint,
                authority_did,
                authority_public_key_spki_der_hexes,
                issuing_ca_spki_der_hexes,
                policy_oid,
                client,
            } => {
                let request = crate::avc_rfc3161::build_timestamp_request_from_imprint(
                    message_imprint_sha256,
                    nonce_material,
                    policy_oid.as_str(),
                )
                .map_err(|error| AvcExternalTimestampFailure::InvalidProof {
                    reason: error.to_string(),
                })?;
                let response_der =
                    fetch_rfc3161_timestamp_response(client, endpoint.as_str(), &request.der)
                        .await?;
                let trust_anchors = crate::avc_rfc3161::Rfc3161TrustAnchors::new(
                    authority_public_key_spki_der_hexes.as_ref().clone(),
                    issuing_ca_spki_der_hexes.as_ref().clone(),
                )
                .map_err(|error| AvcExternalTimestampFailure::InvalidProof {
                    reason: error.to_string(),
                })?;
                let verified = crate::avc_rfc3161::verify_timestamp_response_with_trust_anchors(
                    &response_der,
                    subject_hash,
                    request.message_imprint_sha256,
                    &request.nonce_hex,
                    policy_oid.as_str(),
                    &trust_anchors,
                )
                .map_err(|error| AvcExternalTimestampFailure::InvalidProof {
                    reason: error.to_string(),
                })?;
                let (tsa_trust_anchor_kind, tsa_issuer_subject) = match verified.trust_anchor.kind {
                    crate::avc_rfc3161::Rfc3161TrustAnchorKind::SignerSpki => {
                        (AvcReceiptRfc3161TrustAnchorKind::SignerSpki, None)
                    }
                    crate::avc_rfc3161::Rfc3161TrustAnchorKind::IssuingCaSpki => (
                        AvcReceiptRfc3161TrustAnchorKind::IssuingCaSpki,
                        Some(verified.trust_anchor.subject.clone()),
                    ),
                };
                Ok(AvcReceiptExternalTimestampProof::rfc3161(
                    authority_did.clone(),
                    verified.subject_hash,
                    verified.issued_at,
                    AvcReceiptRfc3161TimestampProof {
                        message_imprint_sha256_hex: verified.message_imprint_sha256_hex,
                        token_der_base64: verified.token_der_base64,
                        policy_oid: verified.policy_oid,
                        serial_number_hex: verified.serial_number_hex,
                        nonce_hex: verified.nonce_hex,
                        tsa_subject: verified.tsa_subject,
                        tsa_public_key_spki_der_hex: verified.tsa_public_key_spki_der_hex,
                        tsa_trust_anchor_kind: Some(tsa_trust_anchor_kind),
                        tsa_trust_anchor_spki_der_hex: Some(verified.trust_anchor.spki_der_hex),
                        tsa_issuer_subject,
                    },
                ))
            }
            #[cfg(test)]
            Self::FixedRfc3161 {
                authority_did,
                issued_at,
                token_der_base64,
                policy_oid,
                serial_number_hex,
                nonce_hex,
                tsa_subject,
                tsa_public_key_spki_der_hex,
            } => Ok(AvcReceiptExternalTimestampProof::rfc3161(
                authority_did.clone(),
                subject_hash,
                *issued_at,
                AvcReceiptRfc3161TimestampProof {
                    message_imprint_sha256_hex: hex::encode(message_imprint_sha256),
                    token_der_base64: token_der_base64.clone(),
                    policy_oid: policy_oid.clone(),
                    serial_number_hex: serial_number_hex.clone(),
                    nonce_hex: nonce_hex.clone(),
                    tsa_subject: tsa_subject.clone(),
                    tsa_public_key_spki_der_hex: tsa_public_key_spki_der_hex.clone(),
                    tsa_trust_anchor_kind: Some(AvcReceiptRfc3161TrustAnchorKind::SignerSpki),
                    tsa_trust_anchor_spki_der_hex: Some(tsa_public_key_spki_der_hex.clone()),
                    tsa_issuer_subject: None,
                },
            )),
            Self::Unconfigured | Self::HttpJson { .. } => {
                Err(AvcExternalTimestampFailure::Unconfigured.into())
            }
            #[cfg(test)]
            Self::Fixed { .. } => Err(AvcExternalTimestampFailure::InvalidProof {
                reason: "hash-only claim hop requires Microsoft RFC 3161, not json-ed25519"
                    .to_owned(),
            }
            .into()),
        }
    }
}

fn external_timestamp_proof_from_wire(
    wire: AvcExternalTimestampResponse,
) -> anyhow::Result<AvcReceiptExternalTimestampProof> {
    let authority_did = Did::new(&wire.authority_did).map_err(|error| {
        anyhow::anyhow!("invalid AVC external timestamp authority DID: {error}")
    })?;
    let subject_hash = parse_hash_anyhow(&wire.subject_hash, "AVC timestamp subject hash")?;
    let signature = parse_signature_hex(&wire.signature_hex, "AVC timestamp signature")?;
    let mut proof = AvcReceiptExternalTimestampProof::unsigned(
        authority_did,
        subject_hash,
        Timestamp::new(wire.issued_at_physical_ms, wire.issued_at_logical),
    );
    proof.signature = signature;
    Ok(proof)
}

fn validate_external_timestamp_proof(
    proof: &AvcReceiptExternalTimestampProof,
    expected_subject_hash: Hash256,
    expected_authority_did: &Did,
    authority_public_key: &PublicKey,
) -> anyhow::Result<()> {
    if proof.subject_hash != expected_subject_hash {
        anyhow::bail!(
            "AVC external timestamp proof subject {} did not match expected {}",
            proof.subject_hash,
            expected_subject_hash
        );
    }
    if proof.authority_did != *expected_authority_did {
        anyhow::bail!(
            "AVC external timestamp proof authority {} did not match expected {}",
            proof.authority_did,
            expected_authority_did
        );
    }
    let verified = proof
        .verify_signature(authority_public_key)
        .map_err(|error| {
            anyhow::anyhow!("AVC external timestamp signature payload failed: {error}")
        })?;
    if !verified {
        anyhow::bail!("AVC external timestamp proof signature is invalid");
    }
    Ok(())
}

fn parse_hash_anyhow(raw: &str, label: &str) -> anyhow::Result<Hash256> {
    let bytes = hex::decode(raw).map_err(|error| anyhow::anyhow!("{label} is not hex: {error}"))?;
    if bytes.len() != 32 {
        anyhow::bail!("{label} must be 32 bytes, got {}", bytes.len());
    }
    let mut buf = [0u8; 32];
    buf.copy_from_slice(&bytes);
    Ok(Hash256::from_bytes(buf))
}

fn parse_signature_hex(raw: &str, label: &str) -> anyhow::Result<Signature> {
    let bytes = hex::decode(raw).map_err(|error| anyhow::anyhow!("{label} is not hex: {error}"))?;
    if bytes.len() != 64 {
        anyhow::bail!("{label} must be 64 bytes, got {}", bytes.len());
    }
    let mut buf = [0u8; 64];
    buf.copy_from_slice(&bytes);
    Ok(Signature::from_bytes(buf))
}

#[derive(Serialize)]
struct AvcReceiptFinalityPayload<'a> {
    domain: &'static str,
    schema_version: u16,
    receipt: &'a AvcTrustReceipt,
    external_timestamp_subject_hash: Option<&'a Hash256>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct AvcExochainFinalityCommitment {
    finality_hash: Hash256,
    finality_height: u64,
    finality_receipt_hash: Hash256,
}

fn avc_receipt_finality_payload_hash(receipt: &AvcTrustReceipt) -> anyhow::Result<Hash256> {
    let external_timestamp_subject_hash = receipt
        .external_timestamp_proof
        .as_ref()
        .map(|proof| &proof.subject_hash);
    hash_structured(&AvcReceiptFinalityPayload {
        domain: AVC_EXOCHAIN_FINALITY_DAG_DOMAIN,
        schema_version: AVC_SCHEMA_VERSION,
        receipt,
        external_timestamp_subject_hash,
    })
    .map_err(|error| anyhow::anyhow!("AVC EXOCHAIN finality payload hash failed: {error}"))
}

fn exochain_finality_node_hash(receipt: &AvcTrustReceipt) -> anyhow::Result<Hash256> {
    let payload_hash = avc_receipt_finality_payload_hash(receipt)?;
    let parents = receipt
        .previous_receipt_hash
        .iter()
        .copied()
        .collect::<Vec<_>>();
    compute_node_hash(
        &parents,
        &payload_hash,
        &receipt.validator_did,
        &receipt.created_at,
    )
    .map_err(|error| anyhow::anyhow!("AVC EXOCHAIN finality node hash failed: {error}"))
}

fn build_exochain_finality_node_and_receipt(
    receipt: &AvcTrustReceipt,
    receipt_signer: &AvcReceiptSigner,
) -> anyhow::Result<(DagNode, TrustReceipt)> {
    let payload_hash = avc_receipt_finality_payload_hash(receipt)?;
    let parents = receipt
        .previous_receipt_hash
        .iter()
        .copied()
        .collect::<Vec<_>>();
    let validator_did = &receipt.validator_did;
    let node_hash = exochain_finality_node_hash(receipt)?;
    let node = DagNode {
        hash: node_hash,
        parents,
        payload_hash,
        creator_did: validator_did.clone(),
        timestamp: receipt.created_at,
        signature: (receipt_signer)(node_hash.as_bytes()),
    };
    let outcome = match receipt.decision {
        AvcDecision::Allow => ReceiptOutcome::Executed,
        AvcDecision::Deny => ReceiptOutcome::Denied,
        AvcDecision::HumanApprovalRequired | AvcDecision::ChallengeRequired => {
            ReceiptOutcome::Escalated
        }
    };
    let finality_receipt = TrustReceipt::new(
        validator_did.clone(),
        receipt.receipt_id,
        None,
        AVC_EXOCHAIN_FINALITY_ACTION_TYPE.to_owned(),
        node.hash,
        outcome,
        receipt.created_at,
        &|bytes| (receipt_signer)(bytes),
    )
    .map_err(|error| anyhow::anyhow!("AVC EXOCHAIN finality trust receipt failed: {error}"))?;
    Ok((node, finality_receipt))
}

/// Append-only Merkle Mountain Range over receipt IDs in chain order.
///
/// The registry enforces a linear chain of extended receipts linked by
/// `previous_receipt_hash`. The cache follows that chain from its head and
/// appends only receipts it has not seen. If the head no longer descends
/// from the cached tip (a terminal receipt was rolled back), it rebuilds.
#[derive(Default)]
struct ReceiptMmrCache {
    leaves: Vec<Hash256>,
    index: BTreeMap<Hash256, usize>,
    mmr: exo_dag::mmr::MerkleMountainRange,
    /// Tree head signed at the current size, reused until the chain changes.
    signed_head: Option<ReceiptTreeHead>,
}

impl ReceiptMmrCache {
    fn sync(&mut self, registry: &InMemoryAvcRegistry) -> anyhow::Result<()> {
        let tip = self.leaves.last().copied();
        let mut pending = Vec::new();
        let mut cursor = registry.receipt_chain_head();
        let mut reached_tip = false;
        let mut seen = BTreeSet::new();
        while let Some(receipt_id) = cursor {
            if Some(receipt_id) == tip {
                reached_tip = true;
                break;
            }
            if !seen.insert(receipt_id) {
                anyhow::bail!("AVC receipt chain contains a cycle at receipt {receipt_id}");
            }
            let receipt = registry.get_receipt(&receipt_id).ok_or_else(|| {
                anyhow::anyhow!("AVC receipt chain references missing receipt {receipt_id}")
            })?;
            pending.push(receipt_id);
            cursor = receipt.previous_receipt_hash;
        }
        if tip.is_some() && !reached_tip {
            *self = Self::default();
        }
        if !pending.is_empty() {
            self.signed_head = None;
        }
        for receipt_id in pending.into_iter().rev() {
            let position = exo_dag::mmr::append(&mut self.mmr, receipt_id);
            self.leaves.push(receipt_id);
            self.index.insert(receipt_id, position);
        }
        Ok(())
    }
}

/// Sign the tree head over the cache's current size, or reuse the one
/// already signed at that size. Returns `None` for an empty chain.
fn signed_current_tree_head(
    cache: &mut ReceiptMmrCache,
    validator_did: &Did,
    receipt_signer: &AvcReceiptSigner,
) -> anyhow::Result<Option<ReceiptTreeHead>> {
    let Some(&chain_head) = cache.leaves.last() else {
        return Ok(None);
    };
    let tree_size = u64::try_from(cache.leaves.len())?;
    if let Some(head) = cache.signed_head.as_ref()
        && head.tree_size == tree_size
        && head.chain_head == chain_head
        && &head.validator_did == validator_did
    {
        return Ok(Some(head.clone()));
    }
    let mut head = ReceiptTreeHead {
        validator_did: validator_did.clone(),
        tree_size,
        root: exo_dag::mmr::root(&cache.mmr),
        chain_head,
        chain_id: cache.leaves[0],
        signature: Signature::empty(),
    };
    let payload = head
        .signing_payload()
        .map_err(|error| anyhow::anyhow!("AVC receipt tree head encoding failed: {error}"))?;
    head.signature = receipt_signer(&payload);
    cache.signed_head = Some(head.clone());
    Ok(Some(head))
}

/// Records the validator's signed tree head in the registry whenever a
/// receipt is committed, in the same durable write as the receipt.
///
/// After a validator rotation the node no longer holds the earlier
/// validator's key. The stored head lets it keep serving proofs for that
/// validator's receipts under a head the same validator signed, so the
/// offline verifier's signer rule (tree head signer == receipt validator)
/// holds without any delegation statement.
#[derive(Clone)]
struct TreeHeadRecorder {
    mmr: Arc<Mutex<ReceiptMmrCache>>,
    validator_did: Did,
    receipt_signer: AvcReceiptSigner,
}

impl TreeHeadRecorder {
    fn record(&self, registry: &mut InMemoryAvcRegistry) -> ApiResult<()> {
        let tree_head_error = |error: anyhow::Error| {
            tracing::error!(err = %error, "AVC receipt tree head recording failed");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                "AVC receipt tree head recording failed".to_owned(),
            )
        };
        let Some(public_key) = registry.resolve_receipt_validator_public_key(&self.validator_did)
        else {
            return Ok(());
        };
        let mut cache = self
            .mmr
            .lock()
            .map_err(|_| tree_head_error(anyhow::anyhow!("AVC receipt MMR mutex poisoned")))?;
        cache.sync(registry).map_err(tree_head_error)?;
        let Some(head) =
            signed_current_tree_head(&mut cache, &self.validator_did, &self.receipt_signer)
                .map_err(tree_head_error)?
        else {
            return Ok(());
        };
        drop(cache);
        let already_recorded = registry.validator_tree_heads().iter().any(|stored| {
            stored.validator_did == head.validator_did
                && stored.validator_public_key == public_key
                && stored.tree_size == head.tree_size
                && stored.root == head.root
                && stored.chain_head == head.chain_head
        });
        if already_recorded {
            return Ok(());
        }
        if head.verify_signature(&public_key).is_err() {
            // The configured signer does not match the registered validator
            // key. Never store a head that the stored key cannot verify.
            tracing::warn!(
                validator = %self.validator_did,
                "AVC receipt tree head not recorded: signer does not match the registered validator key"
            );
            return Ok(());
        }
        registry.put_validator_tree_head(AvcValidatorTreeHead {
            validator_did: head.validator_did,
            validator_public_key: public_key,
            tree_size: head.tree_size,
            root: head.root,
            chain_head: head.chain_head,
            chain_id: head.chain_id,
            signature: head.signature,
        });
        Ok(())
    }
}

/// Whether `receipt` was signed by this node's current validator DID and,
/// when both are known, its current key.
fn signed_by_current_validator(
    state: &AvcApiState,
    registry: &InMemoryAvcRegistry,
    receipt: &AvcTrustReceipt,
) -> bool {
    if receipt.validator_did != state.validator_did {
        return false;
    }
    match (
        receipt.signed_payload.as_deref(),
        registry.resolve_receipt_validator_public_key(&state.validator_did),
    ) {
        (Some(bytes), Some(key)) => crypto::verify(bytes, &receipt.signature, &key),
        _ => true,
    }
}

/// The latest stored head signed by the receipt's own validator key that
/// covers the receipt's position.
fn stored_tree_head_for_receipt<'a>(
    registry: &'a InMemoryAvcRegistry,
    receipt: &AvcTrustReceipt,
    position: usize,
) -> Option<&'a AvcValidatorTreeHead> {
    registry
        .validator_tree_heads()
        .iter()
        .filter(|stored| {
            stored.validator_did == receipt.validator_did
                && usize::try_from(stored.tree_size).is_ok_and(|size| size > position)
                && receipt.signed_payload.as_deref().is_none_or(|bytes| {
                    crypto::verify(bytes, &receipt.signature, &stored.validator_public_key)
                })
        })
        .max_by_key(|stored| stored.tree_size)
}

/// Assemble the proof for the leaf at `position` of `mmr`, whose leaves are
/// `leaves`, against `tree_head` (which must commit to exactly that tree).
fn build_inclusion_proof(
    mmr: &exo_dag::mmr::MerkleMountainRange,
    leaves: &[Hash256],
    position: usize,
    tree_head: ReceiptTreeHead,
) -> anyhow::Result<ReceiptInclusionProof> {
    let leaf_path = |at: usize| -> anyhow::Result<LeafPath> {
        let path = exo_dag::mmr::prove(mmr, at)
            .map_err(|error| anyhow::anyhow!("AVC receipt MMR proof failed: {error}"))?;
        Ok(LeafPath {
            siblings: path.siblings,
            peak_index: u64::try_from(path.peak_index)?,
        })
    };
    let proof = exo_dag::mmr::prove(mmr, position)
        .map_err(|error| anyhow::anyhow!("AVC receipt MMR proof failed: {error}"))?;
    let last = leaves.len() - 1;
    let previous_leaf_path = position.checked_sub(1).map(leaf_path).transpose()?;
    let chain_head_path = (position < last).then(|| leaf_path(last)).transpose()?;
    let genesis_path = (position >= 2).then(|| leaf_path(0)).transpose()?;
    Ok(ReceiptInclusionProof {
        receipt_id: leaves[position],
        leaf_index: u64::try_from(position)?,
        siblings: proof.siblings,
        peak_index: u64::try_from(proof.peak_index)?,
        peaks: proof.peaks,
        tree_head,
        previous_leaf_path,
        chain_head_path,
        genesis_path,
    })
}

/// Build an inclusion proof for `receipt_id`.
///
/// Receipts signed by the current validator are proven against a freshly
/// signed head over the whole chain. Receipts from an earlier validator (or
/// an earlier key of this validator) are proven against the latest head that
/// validator key signed, as recorded at commit time, over the chain prefix it
/// covered. Returns `None` for receipts outside the extended receipt chain,
/// and for earlier-validator receipts with no stored head that still matches
/// the chain (for example receipts committed before heads were recorded).
fn receipt_inclusion_proof(
    state: &AvcApiState,
    registry: &InMemoryAvcRegistry,
    receipt_id: &Hash256,
) -> anyhow::Result<Option<ReceiptInclusionProof>> {
    let mut cache = state
        .receipt_mmr
        .lock()
        .map_err(|_| anyhow::anyhow!("AVC receipt MMR mutex poisoned"))?;
    cache.sync(registry)?;
    let Some(&position) = cache.index.get(receipt_id) else {
        return Ok(None);
    };
    let Some(receipt) = registry.get_receipt(receipt_id) else {
        return Ok(None);
    };
    if signed_by_current_validator(state, registry, &receipt) {
        let Some(tree_head) =
            signed_current_tree_head(&mut cache, &state.validator_did, &state.receipt_signer)?
        else {
            return Ok(None);
        };
        return build_inclusion_proof(&cache.mmr, &cache.leaves, position, tree_head).map(Some);
    }

    let Some(stored) = stored_tree_head_for_receipt(registry, &receipt, position) else {
        tracing::warn!(
            receipt = %receipt_id,
            validator = %receipt.validator_did,
            "AVC receipt has no stored tree head signed by its own validator"
        );
        return Ok(None);
    };
    let size = usize::try_from(stored.tree_size)?;
    if size > cache.leaves.len() {
        tracing::warn!(
            receipt = %receipt_id,
            "AVC stored tree head is larger than the current receipt chain"
        );
        return Ok(None);
    }
    let leaves = &cache.leaves[..size];
    let mut prefix = exo_dag::mmr::MerkleMountainRange::default();
    for leaf in leaves {
        exo_dag::mmr::append(&mut prefix, *leaf);
    }
    let tree_head = ReceiptTreeHead {
        validator_did: stored.validator_did.clone(),
        tree_size: stored.tree_size,
        root: stored.root,
        chain_head: stored.chain_head,
        chain_id: stored.chain_id,
        signature: stored.signature.clone(),
    };
    // A rollback can leave a stored head that no longer describes this
    // chain. Serve it only if it still commits to exactly these leaves.
    if exo_dag::mmr::root(&prefix) != tree_head.root
        || leaves[size - 1] != tree_head.chain_head
        || leaves[0] != tree_head.chain_id
        || tree_head
            .verify_signature(&stored.validator_public_key)
            .is_err()
    {
        tracing::warn!(
            receipt = %receipt_id,
            "AVC stored tree head no longer matches the receipt chain"
        );
        return Ok(None);
    }
    build_inclusion_proof(&prefix, leaves, position, tree_head).map(Some)
}

async fn attach_receipt_inclusion(
    state: &Arc<AvcApiState>,
    response: &mut EmitReceiptResponse,
) -> ApiResult<()> {
    let receipt_id = response.receipt.receipt_id;
    let proof_state = Arc::clone(state);
    let proof = with_registry_read_blocking(Arc::clone(state), move |registry| {
        receipt_inclusion_proof(&proof_state, registry, &receipt_id).map_err(|error| {
            tracing::error!(err = %error, "AVC receipt inclusion proof failed");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                "AVC receipt inclusion proof failed".into(),
            )
        })
    })
    .await?;
    response.receipt_inclusion = proof;
    Ok(())
}

fn commit_exochain_finality(
    finality_store: &Option<Arc<Mutex<crate::store::SqliteDagStore>>>,
    receipt: &AvcTrustReceipt,
    receipt_signer: &AvcReceiptSigner,
) -> anyhow::Result<Option<AvcExochainFinalityCommitment>> {
    let Some(finality_store) = finality_store else {
        return Ok(None);
    };
    let (node, finality_receipt) =
        build_exochain_finality_node_and_receipt(receipt, receipt_signer)?;
    let mut store = finality_store
        .lock()
        .map_err(|_| anyhow::anyhow!("AVC EXOCHAIN finality store mutex poisoned"))?;
    let finality_height = match store.committed_height_for(&node.hash)? {
        Some(height) => height,
        None => store
            .committed_height_value()?
            .checked_add(1)
            .ok_or_else(|| {
                anyhow::anyhow!("AVC EXOCHAIN finality height overflow for {}", node.hash)
            })?,
    };
    store.put_committed_node_with_receipt_sync(&node, finality_height, &finality_receipt)?;
    Ok(Some(AvcExochainFinalityCommitment {
        finality_hash: node.hash,
        finality_height,
        finality_receipt_hash: finality_receipt.receipt_hash,
    }))
}

fn anchor_persisted_deny_receipt(
    finality_store: &Option<Arc<Mutex<crate::store::SqliteDagStore>>>,
    receipt_signer: &AvcReceiptSigner,
    response: &mut EmitReceiptResponse,
) -> ApiResult<()> {
    if response.receipt.decision != AvcDecision::Deny {
        return Ok(());
    }
    // A denial receipt is evidence of the refused attempt. Keep it stored
    // when no finality store is configured, and when anchoring fails.
    let finality = match commit_exochain_finality(finality_store, &response.receipt, receipt_signer)
    {
        Ok(finality) => finality,
        Err(error) => {
            tracing::warn!(%error, "denial receipt was stored but finality anchoring failed");
            None
        }
    };
    if let Some(finality) = finality {
        attach_exochain_finality(response, Some(finality));
    }
    Ok(())
}

/// A stored denial that was not anchored is still a refusal.
/// Return 403 with the signed denial receipt so the caller can keep the evidence.
fn receipt_emission_http_response(response: EmitReceiptResponse) -> ApiResult<Response> {
    if response.receipt.decision == AvcDecision::Deny && response.exochain_finality_hash.is_none() {
        let body = serde_json::to_vec(&response).map_err(|_| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                "denial receipt response serialization failed".into(),
            )
        })?;
        return Ok((
            StatusCode::FORBIDDEN,
            [(axum::http::header::CONTENT_TYPE, "application/json")],
            body,
        )
            .into_response());
    }
    Ok(Json(response).into_response())
}

#[derive(Clone)]
enum AvcRegistryDurability {
    #[cfg(test)]
    None,
    File(Arc<PathBuf>),
    Postgres(PgPool),
}

/// Shared state for AVC route handlers.
#[derive(Clone)]
pub struct AvcApiState {
    pub registry: Arc<Mutex<InMemoryAvcRegistry>>,
    validator_did: Did,
    receipt_signer: AvcReceiptSigner,
    external_timestamp_source: AvcReceiptExternalTimestampSource,
    receipt_clock: Arc<Mutex<HybridClock>>,
    require_external_timestamp: bool,
    finality_store: Option<Arc<Mutex<crate::store::SqliteDagStore>>>,
    require_exochain_finality: bool,
    finality_anchor_faults_remaining: Arc<AtomicUsize>,
    lynk_response_attestation_faults_remaining: Arc<AtomicUsize>,
    durability: AvcRegistryDurability,
    /// `exo-authority` DelegationRegistry backing runtime issuer-registration
    /// authority (VCG-006b / #736, D3 one-authority-model rule). This is the
    /// single authority species for granting and verifying who may mutate the
    /// AVC issuer allow-list at runtime — the bare admin bearer token is
    /// deliberately insufficient on its own.
    authority: Arc<Mutex<exo_authority::delegation::DelegationRegistry>>,
    /// Append-only MMR over receipt IDs in chain order, used to issue
    /// receipt inclusion proofs with a signed tree head (issue #897).
    receipt_mmr: Arc<Mutex<ReceiptMmrCache>>,
}

impl AvcApiState {
    fn tree_head_recorder(&self) -> TreeHeadRecorder {
        TreeHeadRecorder {
            mmr: Arc::clone(&self.receipt_mmr),
            validator_did: self.validator_did.clone(),
            receipt_signer: Arc::clone(&self.receipt_signer),
        }
    }

    /// Wrap a fresh registry in the standard `Arc<Mutex<_>>` envelope.
    #[cfg(test)]
    #[must_use]
    pub fn new(validator_did: Did, receipt_signer: AvcReceiptSigner) -> Self {
        Self::new_with_external_timestamp_source(
            validator_did,
            receipt_signer,
            AvcReceiptExternalTimestampSource::Unconfigured,
        )
    }

    #[cfg(test)]
    fn new_with_external_timestamp_source(
        validator_did: Did,
        receipt_signer: AvcReceiptSigner,
        external_timestamp_source: AvcReceiptExternalTimestampSource,
    ) -> Self {
        Self::new_with_external_timestamp_source_and_finality_store(
            validator_did,
            receipt_signer,
            external_timestamp_source,
            None,
        )
    }

    #[cfg(test)]
    fn new_with_external_timestamp_source_and_finality_store(
        validator_did: Did,
        receipt_signer: AvcReceiptSigner,
        external_timestamp_source: AvcReceiptExternalTimestampSource,
        finality_store: Option<Arc<Mutex<crate::store::SqliteDagStore>>>,
    ) -> Self {
        Self {
            registry: Arc::new(Mutex::new(InMemoryAvcRegistry::new())),
            validator_did,
            receipt_signer,
            external_timestamp_source,
            receipt_clock: Arc::new(Mutex::new(HybridClock::new())),
            require_external_timestamp: false,
            finality_store,
            require_exochain_finality: false,
            finality_anchor_faults_remaining: Arc::new(AtomicUsize::new(0)),
            lynk_response_attestation_faults_remaining: Arc::new(AtomicUsize::new(0)),
            durability: AvcRegistryDurability::None,
            receipt_mmr: Arc::default(),
            authority: Arc::new(Mutex::new(
                exo_authority::delegation::DelegationRegistry::new(),
            )),
        }
    }

    /// Open the AVC registry with durable runtime-record persistence.
    ///
    /// Credentials, revocations, and receipts are restored from the configured
    /// Postgres database when available, otherwise from the node data directory.
    /// Public-key trust anchors are intentionally reloaded separately from
    /// verified startup configuration.
    ///
    /// When `require_postgres_durability` is `true` and no `database_pool` is
    /// supplied, startup fails closed with an `Err` instead of silently
    /// falling back to the local file-backed registry (VCG-006a / #735).
    pub async fn with_durable_registry(
        data_dir: &FsPath,
        validator_did: Did,
        receipt_signer: AvcReceiptSigner,
        database_pool: Option<PgPool>,
        finality_store: Option<Arc<Mutex<crate::store::SqliteDagStore>>>,
        require_postgres_durability: bool,
    ) -> anyhow::Result<Self> {
        let durable_state_path = data_dir.join(AVC_REGISTRY_DURABLE_STATE_FILE);
        let (registry, durability) = match database_pool {
            Some(pool) => {
                let registry =
                    load_postgres_durable_registry_or_import_file(&pool, &durable_state_path)
                        .await?;
                (registry, AvcRegistryDurability::Postgres(pool.clone()))
            }
            None => {
                if require_postgres_durability {
                    anyhow::bail!(
                        "{} is set but no Postgres database pool is configured; \
                         refusing to fall back to the local AVC file registry \
                         for production durability",
                        AVC_REQUIRE_POSTGRES_DURABILITY_ENV
                    );
                }
                tracing::warn!(
                    path = %durable_state_path.display(),
                    "AVC registry using local file fallback without Postgres-backed durability; set DATABASE_URL for production AVC registry durability"
                );
                (
                    load_file_durable_registry(&durable_state_path)?,
                    AvcRegistryDurability::File(Arc::new(durable_state_path)),
                )
            }
        };
        Ok(Self {
            registry: Arc::new(Mutex::new(registry)),
            validator_did,
            receipt_signer,
            external_timestamp_source: configured_external_timestamp_source_from_env()?,
            receipt_clock: Arc::new(Mutex::new(HybridClock::new())),
            require_external_timestamp: configured_require_external_timestamp_from_env()?,
            finality_store,
            require_exochain_finality: true,
            finality_anchor_faults_remaining: Arc::new(AtomicUsize::new(0)),
            lynk_response_attestation_faults_remaining: Arc::new(AtomicUsize::new(0)),
            durability,
            receipt_mmr: Arc::default(),
            authority: Arc::new(Mutex::new(
                exo_authority::delegation::DelegationRegistry::new(),
            )),
        })
    }

    pub fn register_validator_public_keys<I>(&self, public_keys: I) -> anyhow::Result<()>
    where
        I: IntoIterator<Item = (Did, PublicKey)>,
    {
        let mut registry = self.registry.lock().map_err(|_| {
            anyhow::anyhow!("AVC registry unavailable while registering validator public key")
        })?;
        let mut candidate = registry.clone();
        for (did, public_key) in public_keys {
            candidate.put_receipt_validator_public_key(did, public_key);
        }
        candidate.validate_loaded_receipts().map_err(|error| {
            anyhow::anyhow!(
                "AVC durable receipt validation failed after validator public key registration: {error}"
            )
        })?;
        *registry = candidate;
        Ok(())
    }

    /// Grant `Permission::Govern` issuer-registration authority from this
    /// node's `validator_did` to `delegate_did`, recorded in this node's own
    /// `exo-authority` DelegationRegistry (VCG-006b / #736, D3
    /// one-authority-model rule).
    ///
    /// This is the operator-facing side of the runtime issuer allow-list: it
    /// is how a real authority grant comes to exist in the first place, so
    /// that `POST /api/v1/avc/issuers` requests presenting the resulting
    /// signed `AuthorityChain` (obtained via `find_delegated_issuer_registration_chain`)
    /// can be verified against an actively-granted delegation rather than an
    /// unverifiable, self-asserted claim.
    ///
    /// `sign_fn` must sign with the private key corresponding to
    /// `validator_public_key` for `validator_did`.
    ///
    /// # Errors
    ///
    /// Returns an error if the delegation grant itself fails validation
    /// (for example, a non-monotonic expiry or an invalid signature).
    pub fn grant_issuer_registration_authority(
        &self,
        delegate_did: Did,
        delegate_kind: exo_authority::DelegateeKind,
        validator_public_key: &PublicKey,
        expires: Timestamp,
        now: &Timestamp,
        sign_fn: impl FnOnce(&[u8]) -> Signature,
    ) -> anyhow::Result<exo_authority::AuthorityLink> {
        let mut authority = self
            .authority
            .lock()
            .map_err(|_| anyhow::anyhow!("AVC authority registry unavailable"))?;
        authority
            .delegate(
                exo_authority::delegation::DelegationGrant {
                    from: &self.validator_did,
                    to: &delegate_did,
                    scope: &[Permission::Govern],
                    expires,
                    now,
                    parent_link_id: None,
                    delegatee_kind: delegate_kind,
                    delegator_public_key: validator_public_key,
                },
                sign_fn,
            )
            .map_err(|error| {
                anyhow::anyhow!("failed to grant AVC issuer-registration authority: {error}")
            })
    }

    /// Look up the actively-granted `AuthorityChain` from this node's
    /// `validator_did` to `delegate_did`, if one exists in this node's own
    /// `exo-authority` DelegationRegistry.
    ///
    /// Callers registering or rotating an AVC issuer at runtime attach this
    /// chain as `RegisterIssuerRequest::authority_chain` so the handler can
    /// verify it against the same registry that granted it.
    #[must_use]
    pub fn find_delegated_issuer_registration_chain(
        &self,
        delegate_did: &Did,
    ) -> Option<exo_authority::AuthorityChain> {
        let authority = self.authority.lock().ok()?;
        authority.find_chain(&self.validator_did, delegate_did)
    }

    /// Restore durable per-issuer runtime registrations (VCG-006b / #736
    /// hard requirement (a)) after a restart, re-verifying each stored
    /// `exo-authority` DelegationRegistry chain before admitting its key.
    ///
    /// Call this at startup AFTER every verified startup-config trust
    /// anchor that could be a chain root has been registered (validator
    /// public keys, the root-trust bundle issuer, etc.) — a stored chain
    /// can only re-verify once its root delegator's public key is
    /// resolvable. A stored record whose chain no longer verifies is
    /// rejected and its key never becomes resolvable, so restart can never
    /// resurrect an unauthorized key.
    ///
    /// Availability corrective (VCG-006b): a record that fails
    /// re-verification is skipped and logged at `warn` level — it is NOT
    /// fatal to startup. Before this fix, the very first legitimate
    /// `POST /api/v1/avc/issuers` registration made every subsequent restart
    /// fail outright, because the production validator key lives in
    /// `receipt_validator_public_keys`, never in the general resolvable
    /// `public_keys` map, so `validator_did`-rooted chains could never
    /// re-verify and the propagated error aborted the whole node. Only the
    /// per-record trust decision is unchanged: an unverifiable/tampered/
    /// expired key still never becomes resolvable.
    ///
    /// Returns an error only for genuine registry unavailability (e.g. a
    /// poisoned mutex), never for a record that simply failed
    /// re-verification.
    pub fn restore_registered_issuer_keys(&self, now: &Timestamp) -> anyhow::Result<()> {
        let mut registry = self.registry.lock().map_err(|_| {
            anyhow::anyhow!("AVC registry unavailable while restoring registered issuer keys")
        })?;
        let mut candidate = registry.clone();
        let skipped = candidate.restore_registered_issuer_keys(now);
        for (issuer_did, reason) in &skipped {
            tracing::warn!(
                issuer_did = %issuer_did,
                error = %reason,
                "skipped restoring a durable AVC registered issuer key: authority chain failed \
                 re-verification; the key remains unresolvable but node startup continues"
            );
        }
        *registry = candidate;
        Ok(())
    }
}

fn configured_external_timestamp_source_from_env()
-> anyhow::Result<AvcReceiptExternalTimestampSource> {
    configured_external_timestamp_source_from_reader(|name| match std::env::var(name) {
        Ok(value) => Ok(Some(value)),
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => anyhow::bail!("{name} must be valid UTF-8"),
    })
}

fn clean_optional_env_value(
    value: Option<String>,
    name: &'static str,
) -> anyhow::Result<Option<String>> {
    match value {
        Some(value) => {
            let trimmed = value.trim();
            if trimmed.is_empty() {
                anyhow::bail!("{name} must not be empty");
            }
            Ok(Some(trimmed.to_owned()))
        }
        None => Ok(None),
    }
}

fn require_optional_env_value(value: Option<String>, name: &'static str) -> anyhow::Result<String> {
    clean_optional_env_value(value, name)?
        .ok_or_else(|| anyhow::anyhow!("{name} is required for RFC 3161 AVC timestamp authority"))
}

fn parse_non_empty_hex_string(raw: &str, label: &str) -> anyhow::Result<String> {
    let bytes = hex::decode(raw)
        .map_err(|error| anyhow::anyhow!("invalid {label} hex constant: {error}"))?;
    if bytes.is_empty() {
        anyhow::bail!("invalid {label} hex constant: expected non-empty DER bytes");
    }
    Ok(hex::encode(bytes))
}

fn parse_non_empty_hex_string_set(raw: &str, label: &str) -> anyhow::Result<Vec<String>> {
    let mut pins = Vec::new();
    let mut seen = BTreeSet::new();
    for (index, part) in raw.split(',').enumerate() {
        let trimmed = part.trim();
        if trimmed.is_empty() {
            anyhow::bail!(
                "invalid {label} hex constant list: member {} is empty",
                index + 1
            );
        }
        let pin = parse_non_empty_hex_string(trimmed, label)?;
        if !seen.insert(pin.clone()) {
            anyhow::bail!(
                "invalid {label} hex constant list: duplicate member {}",
                index + 1
            );
        }
        pins.push(pin);
    }
    if pins.is_empty() {
        anyhow::bail!("invalid {label} hex constant list: expected at least one member");
    }
    Ok(pins)
}

fn external_timestamp_http_client() -> anyhow::Result<reqwest::Client> {
    reqwest::Client::builder()
        .timeout(AVC_EXTERNAL_TIMESTAMP_AUTHORITY_TIMEOUT)
        .build()
        .map_err(|error| anyhow::anyhow!("AVC external timestamp HTTP client failed: {error}"))
}

fn configured_external_timestamp_source_from_reader<F>(
    read: F,
) -> anyhow::Result<AvcReceiptExternalTimestampSource>
where
    F: Fn(&'static str) -> anyhow::Result<Option<String>>,
{
    let kind = clean_optional_env_value(
        read(AVC_EXTERNAL_TIMESTAMP_AUTHORITY_KIND_ENV)?,
        AVC_EXTERNAL_TIMESTAMP_AUTHORITY_KIND_ENV,
    )?;
    let endpoint = clean_optional_env_value(
        read(AVC_EXTERNAL_TIMESTAMP_AUTHORITY_URL_ENV)?,
        AVC_EXTERNAL_TIMESTAMP_AUTHORITY_URL_ENV,
    )?;
    let authority_did = clean_optional_env_value(
        read(AVC_EXTERNAL_TIMESTAMP_AUTHORITY_DID_ENV)?,
        AVC_EXTERNAL_TIMESTAMP_AUTHORITY_DID_ENV,
    )?;
    let authority_public_key = clean_optional_env_value(
        read(AVC_EXTERNAL_TIMESTAMP_AUTHORITY_PUBLIC_KEY_HEX_ENV)?,
        AVC_EXTERNAL_TIMESTAMP_AUTHORITY_PUBLIC_KEY_HEX_ENV,
    )?;
    let issuing_ca_spki = clean_optional_env_value(
        read(AVC_RFC3161_TIMESTAMP_CA_SPKI_HEX_ENV)?,
        AVC_RFC3161_TIMESTAMP_CA_SPKI_HEX_ENV,
    )?;
    let policy_oid = clean_optional_env_value(
        read(AVC_RFC3161_TIMESTAMP_POLICY_OID_ENV)?,
        AVC_RFC3161_TIMESTAMP_POLICY_OID_ENV,
    )?;

    if kind.is_none()
        && endpoint.is_none()
        && authority_did.is_none()
        && authority_public_key.is_none()
        && issuing_ca_spki.is_none()
        && policy_oid.is_none()
    {
        tracing::warn!(
            kind_env = AVC_EXTERNAL_TIMESTAMP_AUTHORITY_KIND_ENV,
            url_env = AVC_EXTERNAL_TIMESTAMP_AUTHORITY_URL_ENV,
            did_env = AVC_EXTERNAL_TIMESTAMP_AUTHORITY_DID_ENV,
            key_env = AVC_EXTERNAL_TIMESTAMP_AUTHORITY_PUBLIC_KEY_HEX_ENV,
            ca_env = AVC_RFC3161_TIMESTAMP_CA_SPKI_HEX_ENV,
            policy_env = AVC_RFC3161_TIMESTAMP_POLICY_OID_ENV,
            require_env = AVC_REQUIRE_EXTERNAL_TIMESTAMP_AUTHORITY_ENV,
            "AVC external timestamp authority is not configured; receipt emission fails closed unless {AVC_REQUIRE_EXTERNAL_TIMESTAMP_AUTHORITY_ENV} is set to false or 0"
        );
        return Ok(AvcReceiptExternalTimestampSource::Unconfigured);
    }

    let kind =
        kind.unwrap_or_else(|| AVC_EXTERNAL_TIMESTAMP_AUTHORITY_KIND_JSON_ED25519.to_owned());
    match kind.as_str() {
        AVC_EXTERNAL_TIMESTAMP_AUTHORITY_KIND_JSON_ED25519 => {
            if endpoint.is_none() || authority_did.is_none() || authority_public_key.is_none() {
                anyhow::bail!(
                    "AVC external timestamp authority configuration is incomplete for {AVC_EXTERNAL_TIMESTAMP_AUTHORITY_KIND_JSON_ED25519}; set {AVC_EXTERNAL_TIMESTAMP_AUTHORITY_URL_ENV}, {AVC_EXTERNAL_TIMESTAMP_AUTHORITY_DID_ENV}, and {AVC_EXTERNAL_TIMESTAMP_AUTHORITY_PUBLIC_KEY_HEX_ENV} together"
                );
            }
            if policy_oid.is_some() {
                anyhow::bail!(
                    "{AVC_RFC3161_TIMESTAMP_POLICY_OID_ENV} is only valid with {AVC_EXTERNAL_TIMESTAMP_AUTHORITY_KIND_ENV}={AVC_EXTERNAL_TIMESTAMP_AUTHORITY_KIND_RFC3161}"
                );
            }
            if issuing_ca_spki.is_some() {
                anyhow::bail!(
                    "{AVC_RFC3161_TIMESTAMP_CA_SPKI_HEX_ENV} is only valid with {AVC_EXTERNAL_TIMESTAMP_AUTHORITY_KIND_ENV}={AVC_EXTERNAL_TIMESTAMP_AUTHORITY_KIND_RFC3161}"
                );
            }
            let endpoint = endpoint.unwrap_or_default();
            let authority_did_raw = authority_did.unwrap_or_default();
            let authority_did = Did::new(&authority_did_raw).map_err(|error| {
                anyhow::anyhow!(
                    "{AVC_EXTERNAL_TIMESTAMP_AUTHORITY_DID_ENV} is not a valid DID: {error}"
                )
            })?;
            let authority_public_key = parse_expected_public_key(
                &authority_public_key.unwrap_or_default(),
                AVC_EXTERNAL_TIMESTAMP_AUTHORITY_PUBLIC_KEY_HEX_ENV,
            )?;
            Ok(AvcReceiptExternalTimestampSource::HttpJson {
                endpoint: Arc::new(endpoint),
                authority_did,
                authority_public_key,
                client: external_timestamp_http_client()?,
            })
        }
        AVC_EXTERNAL_TIMESTAMP_AUTHORITY_KIND_RFC3161 => {
            let endpoint =
                require_optional_env_value(endpoint, AVC_EXTERNAL_TIMESTAMP_AUTHORITY_URL_ENV)?;
            let authority_did_raw = require_optional_env_value(
                authority_did,
                AVC_EXTERNAL_TIMESTAMP_AUTHORITY_DID_ENV,
            )?;
            if authority_public_key.is_none() && issuing_ca_spki.is_none() {
                anyhow::bail!(
                    "RFC 3161 AVC timestamp authority requires at least one trust anchor; set either {AVC_EXTERNAL_TIMESTAMP_AUTHORITY_PUBLIC_KEY_HEX_ENV} for signer leaf SPKI pins or {AVC_RFC3161_TIMESTAMP_CA_SPKI_HEX_ENV} for issuing CA SPKI pins"
                );
            }
            let authority_public_key_spki_der_hexes = match authority_public_key {
                Some(authority_public_key) => parse_non_empty_hex_string_set(
                    &authority_public_key,
                    AVC_EXTERNAL_TIMESTAMP_AUTHORITY_PUBLIC_KEY_HEX_ENV,
                )?,
                None => Vec::new(),
            };
            let issuing_ca_spki_der_hexes = match issuing_ca_spki {
                Some(issuing_ca_spki) => parse_non_empty_hex_string_set(
                    &issuing_ca_spki,
                    AVC_RFC3161_TIMESTAMP_CA_SPKI_HEX_ENV,
                )?,
                None => Vec::new(),
            };
            crate::avc_rfc3161::Rfc3161TrustAnchors::new(
                authority_public_key_spki_der_hexes.clone(),
                issuing_ca_spki_der_hexes.clone(),
            )?;
            let policy_oid =
                require_optional_env_value(policy_oid, AVC_RFC3161_TIMESTAMP_POLICY_OID_ENV)?;
            let authority_did = Did::new(&authority_did_raw).map_err(|error| {
                anyhow::anyhow!(
                    "{AVC_EXTERNAL_TIMESTAMP_AUTHORITY_DID_ENV} is not a valid DID: {error}"
                )
            })?;
            Ok(AvcReceiptExternalTimestampSource::Rfc3161 {
                endpoint: Arc::new(endpoint),
                authority_did,
                authority_public_key_spki_der_hexes: Arc::new(authority_public_key_spki_der_hexes),
                issuing_ca_spki_der_hexes: Arc::new(issuing_ca_spki_der_hexes),
                policy_oid: Arc::new(policy_oid),
                client: external_timestamp_http_client()?,
            })
        }
        _ => anyhow::bail!(
            "{AVC_EXTERNAL_TIMESTAMP_AUTHORITY_KIND_ENV} must be {AVC_EXTERNAL_TIMESTAMP_AUTHORITY_KIND_JSON_ED25519} or {AVC_EXTERNAL_TIMESTAMP_AUTHORITY_KIND_RFC3161}"
        ),
    }
}

fn configured_require_external_timestamp_from_env() -> anyhow::Result<bool> {
    let value = match std::env::var(AVC_REQUIRE_EXTERNAL_TIMESTAMP_AUTHORITY_ENV) {
        Ok(value) => value,
        Err(std::env::VarError::NotPresent) => return Ok(true),
        Err(std::env::VarError::NotUnicode(_)) => {
            anyhow::bail!("{AVC_REQUIRE_EXTERNAL_TIMESTAMP_AUTHORITY_ENV} must be valid UTF-8");
        }
    };
    if value == "1" || value.eq_ignore_ascii_case("true") {
        return Ok(true);
    }
    if value == "0" || value.eq_ignore_ascii_case("false") {
        return Ok(false);
    }
    anyhow::bail!("{AVC_REQUIRE_EXTERNAL_TIMESTAMP_AUTHORITY_ENV} must be true/false or 1/0")
}

fn load_file_durable_registry(path: &FsPath) -> anyhow::Result<InMemoryAvcRegistry> {
    if !path.exists() {
        return Ok(InMemoryAvcRegistry::new());
    }
    let bytes = fs::read(path).map_err(|error| {
        anyhow::anyhow!(
            "failed to read AVC durable registry at {}: {error}",
            path.display()
        )
    })?;
    if bytes.is_empty() {
        anyhow::bail!("AVC durable registry at {} is empty", path.display());
    }
    decode_durable_registry_bytes(&bytes, &format!("{}", path.display()))
}

fn decode_durable_registry_bytes(
    bytes: &[u8],
    location: &str,
) -> anyhow::Result<InMemoryAvcRegistry> {
    let state: AvcRegistryDurableState = ciborium::from_reader(bytes).map_err(|error| {
        anyhow::anyhow!("failed to decode AVC durable registry at {location}: {error}")
    })?;
    InMemoryAvcRegistry::from_durable_state(state).map_err(|error| {
        anyhow::anyhow!("failed to validate AVC durable registry at {location}: {error}")
    })
}

fn durable_state_has_runtime_records(state: &AvcRegistryDurableState) -> bool {
    !(state.credentials.is_empty() && state.revocations.is_empty() && state.receipts.is_empty())
}

fn encode_durable_registry_state(state: &AvcRegistryDurableState) -> anyhow::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    ciborium::into_writer(state, &mut bytes)
        .map_err(|error| anyhow::anyhow!("failed to encode AVC durable registry: {error}"))?;
    Ok(bytes)
}

fn persist_file_durable_registry_state(
    state: &AvcRegistryDurableState,
    path: &FsPath,
) -> anyhow::Result<()> {
    let bytes = encode_durable_registry_state(state)?;

    let tmp_path = path.with_extension("cbor.tmp");
    {
        let mut file = File::create(&tmp_path).map_err(|error| {
            anyhow::anyhow!(
                "failed to create AVC durable registry temp file at {}: {error}",
                tmp_path.display()
            )
        })?;
        file.write_all(&bytes).map_err(|error| {
            anyhow::anyhow!(
                "failed to write AVC durable registry temp file at {}: {error}",
                tmp_path.display()
            )
        })?;
        file.sync_all().map_err(|error| {
            anyhow::anyhow!(
                "failed to sync AVC durable registry temp file at {}: {error}",
                tmp_path.display()
            )
        })?;
    }

    fs::rename(&tmp_path, path).map_err(|error| {
        anyhow::anyhow!(
            "failed to install AVC durable registry at {}: {error}",
            path.display()
        )
    })?;
    if let Some(parent) = path.parent() {
        let dir = File::open(parent).map_err(|error| {
            anyhow::anyhow!(
                "failed to open AVC durable registry directory {}: {error}",
                parent.display()
            )
        })?;
        dir.sync_all().map_err(|error| {
            anyhow::anyhow!(
                "failed to sync AVC durable registry directory {}: {error}",
                parent.display()
            )
        })?;
    }
    Ok(())
}

async fn begin_postgres_registry_transaction(
    pool: &PgPool,
) -> anyhow::Result<Transaction<'_, Postgres>> {
    let mut transaction = pool.begin().await.map_err(|error| {
        anyhow::anyhow!("failed to begin AVC Postgres registry transaction: {error}")
    })?;
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
        .bind(AVC_REGISTRY_POSTGRES_LOCK_KEY)
        .execute(&mut *transaction)
        .await
        .map_err(|error| anyhow::anyhow!("failed to lock AVC Postgres registry state: {error}"))?;
    Ok(transaction)
}

async fn load_postgres_durable_registry_in_transaction(
    transaction: &mut Transaction<'_, Postgres>,
) -> anyhow::Result<Option<InMemoryAvcRegistry>> {
    let statement = format!(
        "SELECT state_cbor FROM {AVC_REGISTRY_POSTGRES_TABLE} WHERE registry_key = $1 FOR UPDATE"
    );
    // Interpolates only the compile-time constant AVC_REGISTRY_POSTGRES_TABLE.
    let Some(row) = sqlx::query(sqlx::AssertSqlSafe(&statement[..]))
        .bind(AVC_REGISTRY_POSTGRES_KEY)
        .fetch_optional(&mut **transaction)
        .await
        .map_err(|error| anyhow::anyhow!("failed to load AVC Postgres registry state: {error}"))?
    else {
        return Ok(None);
    };

    let bytes: Vec<u8> = row.try_get("state_cbor").map_err(|error| {
        anyhow::anyhow!("failed to read AVC Postgres registry state bytes: {error}")
    })?;
    if bytes.is_empty() {
        anyhow::bail!("AVC Postgres registry state is empty");
    }
    decode_durable_registry_bytes(&bytes, AVC_REGISTRY_POSTGRES_TABLE).map(Some)
}

async fn persist_postgres_durable_registry_state_in_transaction(
    state: &AvcRegistryDurableState,
    transaction: &mut Transaction<'_, Postgres>,
) -> anyhow::Result<()> {
    let bytes = encode_durable_registry_state(state)?;
    let statement = format!(
        "INSERT INTO {AVC_REGISTRY_POSTGRES_TABLE} (registry_key, state_cbor)
         VALUES ($1, $2)
         ON CONFLICT (registry_key)
         DO UPDATE SET state_cbor = EXCLUDED.state_cbor"
    );
    // Interpolates only the compile-time constant AVC_REGISTRY_POSTGRES_TABLE.
    sqlx::query(sqlx::AssertSqlSafe(&statement[..]))
        .bind(AVC_REGISTRY_POSTGRES_KEY)
        .bind(bytes)
        .execute(&mut **transaction)
        .await
        .map_err(|error| {
            anyhow::anyhow!("failed to persist AVC Postgres registry state: {error}")
        })?;
    Ok(())
}

async fn persist_postgres_durable_registry_state(
    state: &AvcRegistryDurableState,
    pool: &PgPool,
) -> anyhow::Result<()> {
    let mut transaction = begin_postgres_registry_transaction(pool).await?;
    persist_postgres_durable_registry_state_in_transaction(state, &mut transaction).await?;
    transaction.commit().await.map_err(|error| {
        anyhow::anyhow!("failed to commit AVC Postgres registry state: {error}")
    })?;
    Ok(())
}

async fn load_postgres_durable_registry_or_import_file(
    pool: &PgPool,
    file_path: &FsPath,
) -> anyhow::Result<InMemoryAvcRegistry> {
    let mut transaction = begin_postgres_registry_transaction(pool).await?;
    if let Some(registry) = load_postgres_durable_registry_in_transaction(&mut transaction).await? {
        transaction.commit().await.map_err(|error| {
            anyhow::anyhow!("failed to commit AVC Postgres registry load: {error}")
        })?;
        return Ok(registry);
    }

    let registry = load_file_durable_registry(file_path)?;
    let state = registry.durable_state();
    if durable_state_has_runtime_records(&state) {
        persist_postgres_durable_registry_state_in_transaction(&state, &mut transaction).await?;
        tracing::info!(
            path = %file_path.display(),
            table = AVC_REGISTRY_POSTGRES_TABLE,
            "Imported existing AVC file registry state into Postgres"
        );
    }
    transaction.commit().await.map_err(|error| {
        anyhow::anyhow!("failed to commit AVC Postgres registry import: {error}")
    })?;
    Ok(registry)
}

fn persist_durable_registry(
    registry: &InMemoryAvcRegistry,
    durability: &AvcRegistryDurability,
) -> anyhow::Result<()> {
    let state = registry.durable_state();
    match durability {
        #[cfg(test)]
        AvcRegistryDurability::None => Ok(()),
        AvcRegistryDurability::File(path) => persist_file_durable_registry_state(&state, path),
        AvcRegistryDurability::Postgres(pool) => tokio::runtime::Handle::current()
            .block_on(persist_postgres_durable_registry_state(&state, pool)),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RootTrustIssuerRegistration {
    pub bundle_id: Hash256,
    pub ceremony_id: String,
    pub issuer_did: Did,
    pub issuer_public_key: PublicKey,
    pub granted_permissions: Vec<Permission>,
}

fn parse_expected_hash(hex_value: &str, label: &str) -> anyhow::Result<Hash256> {
    let bytes = hex::decode(hex_value)
        .map_err(|error| anyhow::anyhow!("invalid {label} hex constant: {error}"))?;
    if bytes.len() != 32 {
        anyhow::bail!(
            "invalid {label} hex constant: expected 32 bytes, got {}",
            bytes.len()
        );
    }
    let mut buf = [0u8; 32];
    buf.copy_from_slice(&bytes);
    Ok(Hash256::from_bytes(buf))
}

fn parse_expected_public_key(hex_value: &str, label: &str) -> anyhow::Result<PublicKey> {
    let bytes = hex::decode(hex_value)
        .map_err(|error| anyhow::anyhow!("invalid {label} hex constant: {error}"))?;
    if bytes.len() != 32 {
        anyhow::bail!(
            "invalid {label} hex constant: expected 32 bytes, got {}",
            bytes.len()
        );
    }
    let mut buf = [0u8; 32];
    buf.copy_from_slice(&bytes);
    Ok(PublicKey::from_bytes(buf))
}

#[derive(Serialize)]
struct LegacyRootArtifactPayload<'a> {
    domain: &'static str,
    config_hash: Hash256,
    public_key_package_hash: Hash256,
    transcript_hash: Hash256,
    issuer_delegation_hash: Hash256,
    issuer_did: &'a Did,
}

#[derive(Serialize)]
struct LegacyRootBundleIdPayload<'a> {
    domain: &'static str,
    artifact_payload_hash: Hash256,
    root_signature: &'a RootSignature,
}

fn avc_root_canonical_bytes<T: Serialize>(value: &T) -> anyhow::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    ciborium::into_writer(value, &mut bytes)
        .map_err(|error| anyhow::anyhow!("AVC root trust canonical encoding failed: {error}"))?;
    Ok(bytes)
}

fn avc_root_structured_hash<T: Serialize>(value: &T) -> anyhow::Result<Hash256> {
    hash_structured(value)
        .map_err(|error| anyhow::anyhow!("AVC root trust structured hash failed: {error}"))
}

fn legacy_avc_root_artifact_payload(bundle: &RootTrustBundle) -> anyhow::Result<Vec<u8>> {
    let payload = LegacyRootArtifactPayload {
        domain: "EXOCHAIN_ROOT_ARTIFACT_V1",
        config_hash: avc_root_structured_hash(&bundle.config)?,
        public_key_package_hash: avc_root_structured_hash(&bundle.public_key_package)?,
        transcript_hash: bundle.transcript_hash,
        issuer_delegation_hash: avc_root_structured_hash(&bundle.issuer_delegation)?,
        issuer_did: &bundle.issuer_delegation.issuer_did,
    };
    avc_root_canonical_bytes(&payload)
}

fn legacy_avc_root_bundle_id(bundle: &RootTrustBundle) -> anyhow::Result<Hash256> {
    let artifact_payload = legacy_avc_root_artifact_payload(bundle)?;
    let payload = LegacyRootBundleIdPayload {
        domain: "EXOCHAIN_ROOT_BUNDLE_V1",
        artifact_payload_hash: Hash256::digest(&artifact_payload),
        root_signature: &bundle.root_signature,
    };
    avc_root_structured_hash(&payload)
}

fn verify_pinned_legacy_avc_root_bundle(
    bundle: &RootTrustBundle,
    expected_bundle_id: Hash256,
) -> anyhow::Result<()> {
    if bundle.bundle_id != expected_bundle_id {
        anyhow::bail!(
            "legacy AVC root trust bundle id mismatch: expected {}, got {}",
            expected_bundle_id,
            bundle.bundle_id
        );
    }
    bundle
        .config
        .validate()
        .map_err(|error| anyhow::anyhow!("legacy AVC root trust config invalid: {error}"))?;
    if bundle.root_signature.signer_ids != bundle.config.signing_set {
        anyhow::bail!(
            "legacy AVC root trust signer metadata mismatch: root_signature.signer_ids must equal config.signing_set"
        );
    }
    let recomputed_bundle_id = legacy_avc_root_bundle_id(bundle)?;
    if recomputed_bundle_id != expected_bundle_id {
        anyhow::bail!(
            "legacy AVC root trust recomputed bundle id mismatch: expected {}, got {}",
            expected_bundle_id,
            recomputed_bundle_id
        );
    }
    let payload = legacy_avc_root_artifact_payload(bundle)?;
    verify_root_signature(
        &bundle.public_key_package.root_public_key,
        &payload,
        bundle.root_signature.signature.as_slice(),
    )
    .map_err(|error| anyhow::anyhow!("legacy AVC root trust signature rejected: {error}"))
}

fn verify_current_or_pinned_legacy_avc_root_bundle(
    bundle: &RootTrustBundle,
    expected_bundle_id: Hash256,
) -> anyhow::Result<()> {
    match verify_root_bundle(bundle) {
        Ok(()) => Ok(()),
        Err(strict_error) => {
            verify_pinned_legacy_avc_root_bundle(bundle, expected_bundle_id).map_err(
                |legacy_error| {
                    anyhow::anyhow!(
                        "strict root trust verification failed: {strict_error}; pinned legacy AVC root trust verification failed: {legacy_error}"
                    )
                },
            )
        }
    }
}

#[derive(Serialize)]
struct RootBundleReceiptHashMaterial<'a> {
    schema_version: &'static str,
    bundle_id: Hash256,
    root_bundle_hash: Hash256,
    ceremony_id: &'a str,
    issuer_did: &'a Did,
    issuer_public_key_hash: Hash256,
    signing_set_hash: Hash256,
    quorum_threshold: u16,
    verifier_version: &'static str,
    verified_at: Timestamp,
}

struct RootBundleReceiptRecord {
    root_bundle_hash: Hash256,
    issuer_public_key_hash: Hash256,
    signing_set_hash: Hash256,
    verification_receipt_hash: Hash256,
    verification_receipt_body: serde_json::Value,
    verified_at: Timestamp,
    created_at: Timestamp,
}

fn root_bundle_receipt_record(bundle: &RootTrustBundle) -> anyhow::Result<RootBundleReceiptRecord> {
    let root_bundle_hash = hash_structured(bundle)
        .map_err(|error| anyhow::anyhow!("AVC root bundle receipt hash failed: {error}"))?;
    let issuer_public_key_hash =
        Hash256::digest(bundle.issuer_delegation.issuer_public_key.as_bytes());
    let signing_set_hash = hash_structured(&bundle.config.signing_set)
        .map_err(|error| anyhow::anyhow!("AVC root bundle signing set hash failed: {error}"))?;
    let verified_at = bundle.issuer_delegation.effective_at;
    let material = RootBundleReceiptHashMaterial {
        schema_version: AVC_ROOT_BUNDLE_RECEIPT_SCHEMA_VERSION,
        bundle_id: bundle.bundle_id,
        root_bundle_hash,
        ceremony_id: &bundle.config.ceremony_id,
        issuer_did: &bundle.issuer_delegation.issuer_did,
        issuer_public_key_hash,
        signing_set_hash,
        quorum_threshold: bundle.config.threshold,
        verifier_version: AVC_ROOT_BUNDLE_RECEIPT_VERIFIER_VERSION,
        verified_at,
    };
    let verification_receipt_hash = hash_structured(&material).map_err(|error| {
        anyhow::anyhow!("AVC root bundle verification receipt hash failed: {error}")
    })?;
    let verification_receipt_body = serde_json::json!({
        "schema_version": AVC_ROOT_BUNDLE_RECEIPT_SCHEMA_VERSION,
        "bundle_id": bundle.bundle_id.to_string(),
        "root_bundle_hash": root_bundle_hash.to_string(),
        "ceremony_id": bundle.config.ceremony_id,
        "issuer_did": bundle.issuer_delegation.issuer_did.to_string(),
        "issuer_public_key_hash": issuer_public_key_hash.to_string(),
        "signing_set_hash": signing_set_hash.to_string(),
        "quorum_threshold": bundle.config.threshold,
        "verifier_version": AVC_ROOT_BUNDLE_RECEIPT_VERIFIER_VERSION,
        "verified_at": {
            "physical_ms": verified_at.physical_ms,
            "logical": verified_at.logical
        },
    });

    Ok(RootBundleReceiptRecord {
        root_bundle_hash,
        issuer_public_key_hash,
        signing_set_hash,
        verification_receipt_hash,
        verification_receipt_body,
        verified_at,
        created_at: verified_at,
    })
}

async fn insert_root_bundle_receipt(
    pool: &PgPool,
    bundle: &RootTrustBundle,
    record: RootBundleReceiptRecord,
) -> anyhow::Result<()> {
    let verified_at_logical = i32::try_from(record.verified_at.logical).map_err(|_| {
        anyhow::anyhow!("AVC root bundle verified_at logical counter is out of SQL range")
    })?;
    let created_at_logical = i32::try_from(record.created_at.logical).map_err(|_| {
        anyhow::anyhow!("AVC root bundle created_at logical counter is out of SQL range")
    })?;
    sqlx::query(
        "INSERT INTO dagdb_root_bundle_receipts \
         (bundle_id, root_bundle_hash, ceremony_id, issuer_did, issuer_public_key_hash, \
          signing_set_hash, quorum_threshold, verifier_version, verification_receipt_hash, \
          verification_receipt_body, verified_at_physical_ms, verified_at_logical, \
          created_at_physical_ms, created_at_logical, immutable) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, true) \
         ON CONFLICT (bundle_id) DO NOTHING",
    )
    .bind(bundle.bundle_id.as_bytes().to_vec())
    .bind(record.root_bundle_hash.as_bytes().to_vec())
    .bind(&bundle.config.ceremony_id)
    .bind(bundle.issuer_delegation.issuer_did.to_string())
    .bind(record.issuer_public_key_hash.as_bytes().to_vec())
    .bind(record.signing_set_hash.as_bytes().to_vec())
    .bind(i32::from(bundle.config.threshold))
    .bind(AVC_ROOT_BUNDLE_RECEIPT_VERIFIER_VERSION)
    .bind(record.verification_receipt_hash.as_bytes().to_vec())
    .bind(record.verification_receipt_body)
    .bind(i64::try_from(record.verified_at.physical_ms).map_err(|_| {
        anyhow::anyhow!("AVC root bundle verified_at physical_ms is out of SQL range")
    })?)
    .bind(verified_at_logical)
    .bind(i64::try_from(record.created_at.physical_ms).map_err(|_| {
        anyhow::anyhow!("AVC root bundle created_at physical_ms is out of SQL range")
    })?)
    .bind(created_at_logical)
    .execute(pool)
    .await
    .map_err(|error| {
        anyhow::anyhow!("failed to persist AVC root bundle DAG DB receipt: {error}")
    })?;
    Ok(())
}

fn persist_verified_root_bundle_receipt(
    state: &AvcApiState,
    bundle: &RootTrustBundle,
) -> anyhow::Result<()> {
    let AvcRegistryDurability::Postgres(pool) = &state.durability else {
        return Ok(());
    };
    let record = root_bundle_receipt_record(bundle)?;
    let pool = pool.clone();
    let bundle = bundle.clone();
    match tokio::runtime::Handle::try_current() {
        Ok(_) => std::thread::spawn(move || {
            let runtime = tokio::runtime::Runtime::new().map_err(|error| {
                anyhow::anyhow!("failed to create AVC root bundle receipt runtime: {error}")
            })?;
            runtime.block_on(insert_root_bundle_receipt(&pool, &bundle, record))
        })
        .join()
        .map_err(|_| anyhow::anyhow!("AVC root bundle receipt worker panicked"))?,
        Err(_) => {
            let runtime = tokio::runtime::Runtime::new().map_err(|error| {
                anyhow::anyhow!("failed to create AVC root bundle receipt runtime: {error}")
            })?;
            runtime.block_on(insert_root_bundle_receipt(&pool, &bundle, record))
        }
    }
}

/// Grant the configured operator DID runtime AVC issuer-registration
/// authority (`Permission::Govern`) from this node's own `validator_did`,
/// signed with this node's own operational key (VCG-006b / #736, D3
/// one-authority-model rule).
///
/// If `EXO_AVC_ISSUER_REGISTRATION_OPERATOR_DID_ENV` is absent, no grant is
/// made and `POST /api/v1/avc/issuers` refuses every request until a grant
/// is created through some other channel (see
/// `AvcApiState::grant_issuer_registration_authority`). If it is present,
/// `EXO_AVC_ISSUER_REGISTRATION_EXPIRES_UNIX_SECONDS_ENV` is required, and
/// any missing/malformed configuration or delegation-grant failure is fatal
/// to preserve fail-closed production startup — the same posture as
/// `load_configured_root_trust_bundle`.
pub fn configure_issuer_registration_authority_from_env(
    state: &AvcApiState,
    validator_public_key: &PublicKey,
    now: &Timestamp,
    sign_fn: impl FnOnce(&[u8]) -> Signature,
) -> anyhow::Result<Option<Did>> {
    let Some(operator_did_raw) = std::env::var_os(AVC_ISSUER_REGISTRATION_OPERATOR_DID_ENV) else {
        return Ok(None);
    };
    let operator_did_raw = operator_did_raw.to_string_lossy();
    if operator_did_raw.is_empty() {
        anyhow::bail!("{AVC_ISSUER_REGISTRATION_OPERATOR_DID_ENV} is set but empty");
    }
    let operator_did = Did::new(&operator_did_raw).map_err(|error| {
        anyhow::anyhow!("{AVC_ISSUER_REGISTRATION_OPERATOR_DID_ENV} is not a valid DID: {error}")
    })?;

    let expires_raw =
        std::env::var(AVC_ISSUER_REGISTRATION_EXPIRES_UNIX_SECONDS_ENV).map_err(|_| {
            anyhow::anyhow!(
                "{AVC_ISSUER_REGISTRATION_OPERATOR_DID_ENV} is set but \
                 {AVC_ISSUER_REGISTRATION_EXPIRES_UNIX_SECONDS_ENV} is not configured"
            )
        })?;
    let expires_seconds: u64 = expires_raw.trim().parse().map_err(|error| {
        anyhow::anyhow!(
            "{AVC_ISSUER_REGISTRATION_EXPIRES_UNIX_SECONDS_ENV} must be an unsigned integer \
             number of seconds: {error}"
        )
    })?;
    let expires = Timestamp::new(
        expires_seconds.checked_mul(1000).ok_or_else(|| {
            anyhow::anyhow!(
                "{AVC_ISSUER_REGISTRATION_EXPIRES_UNIX_SECONDS_ENV} overflows milliseconds"
            )
        })?,
        0,
    );

    state.grant_issuer_registration_authority(
        operator_did.clone(),
        exo_authority::DelegateeKind::Human,
        validator_public_key,
        expires,
        now,
        sign_fn,
    )?;
    Ok(Some(operator_did))
}

/// Load the configured AVC root trust bundle, verify it in-process, and
/// register the delegated operational issuer public key.
///
/// If `EXO_AVC_ROOT_TRUST_BUNDLE` is absent, no registration is performed.
/// If it is present, any read, parse, verification, or expected-identity
/// mismatch error is fatal to preserve fail-closed production startup.
pub fn load_configured_root_trust_bundle(
    state: &AvcApiState,
) -> anyhow::Result<Option<RootTrustIssuerRegistration>> {
    let Some(path) = std::env::var_os(AVC_ROOT_TRUST_BUNDLE_ENV) else {
        let registry = state.registry.lock().map_err(|_| {
            anyhow::anyhow!("AVC registry unavailable while checking durable revocations")
        })?;
        if registry.revocation_count() > 0 {
            anyhow::bail!(
                "AVC durable registry contains revocations but {AVC_ROOT_TRUST_BUNDLE_ENV} is not configured; durable revocation signatures cannot be verified"
            );
        }
        return Ok(None);
    };
    if path.is_empty() {
        anyhow::bail!("{AVC_ROOT_TRUST_BUNDLE_ENV} is set but empty");
    }
    load_root_trust_bundle_from_path(state, FsPath::new(&path)).map(Some)
}

pub fn load_root_trust_bundle_from_path(
    state: &AvcApiState,
    path: &FsPath,
) -> anyhow::Result<RootTrustIssuerRegistration> {
    let bytes = std::fs::read(path).map_err(|error| {
        anyhow::anyhow!(
            "failed to read AVC root trust bundle at {}: {error}",
            path.display()
        )
    })?;
    let bundle: RootTrustBundle = serde_json::from_slice(&bytes).map_err(|error| {
        anyhow::anyhow!(
            "failed to parse AVC root trust bundle at {}: {error}",
            path.display()
        )
    })?;
    let root_trust = resolve_avc_root_trust_constants();
    let expected_bundle_id =
        parse_expected_hash(root_trust.bundle_id_hex, "AVC root trust bundle id")?;
    verify_current_or_pinned_legacy_avc_root_bundle(&bundle, expected_bundle_id).map_err(
        |error| {
            anyhow::anyhow!(
                "AVC root trust bundle verification failed for {}: {error}",
                path.display()
            )
        },
    )?;

    if bundle.config.ceremony_id != root_trust.ceremony_id {
        anyhow::bail!(
            "AVC root trust bundle ceremony mismatch: expected {}, got {}",
            root_trust.ceremony_id,
            bundle.config.ceremony_id
        );
    }

    if bundle.bundle_id != expected_bundle_id {
        anyhow::bail!(
            "AVC root trust bundle id mismatch: expected {}, got {}",
            expected_bundle_id,
            bundle.bundle_id
        );
    }

    let expected_issuer_did = Did::new(root_trust.issuer_did)
        .map_err(|error| anyhow::anyhow!("invalid AVC root trust issuer DID constant: {error}"))?;
    if bundle.issuer_delegation.issuer_did != expected_issuer_did {
        anyhow::bail!(
            "AVC root trust issuer DID mismatch: expected {}, got {}",
            expected_issuer_did,
            bundle.issuer_delegation.issuer_did
        );
    }

    let expected_public_key = parse_expected_public_key(
        root_trust.issuer_public_key_hex,
        "AVC root trust issuer public key",
    )?;
    if bundle.issuer_delegation.issuer_public_key != expected_public_key {
        anyhow::bail!(
            "AVC root trust issuer public key mismatch for {}",
            expected_issuer_did
        );
    }

    let registration = RootTrustIssuerRegistration {
        bundle_id: bundle.bundle_id,
        ceremony_id: bundle.config.ceremony_id.clone(),
        issuer_did: bundle.issuer_delegation.issuer_did.clone(),
        issuer_public_key: bundle.issuer_delegation.issuer_public_key,
        granted_permissions: bundle.issuer_delegation.granted_permissions.clone(),
    };

    let mut registry = state.registry.lock().map_err(|_| {
        anyhow::anyhow!("AVC registry unavailable while registering root trust issuer")
    })?;
    let mut candidate = registry.clone();
    candidate.put_public_key(
        registration.issuer_did.clone(),
        registration.issuer_public_key,
    );
    candidate.put_issuer_permission_grant(
        registration.issuer_did.clone(),
        registration.granted_permissions.clone(),
    );
    candidate.validate_loaded_revocations().map_err(|error| {
        anyhow::anyhow!(
            "AVC durable revocation validation failed after root trust issuer registration: {error}"
        )
    })?;
    persist_verified_root_bundle_receipt(state, &bundle)?;
    *registry = candidate;

    Ok(registration)
}

// ---------------------------------------------------------------------------
// Request / Response shapes
// ---------------------------------------------------------------------------

#[derive(Debug, Serialize, Deserialize)]
pub struct IssueRequest {
    pub credential: AutonomousVolitionCredential,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct IssueResponse {
    pub credential_id: String,
    pub status: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct DelegateRequest {
    pub parent_credential_id: String,
    pub child_credential: AutonomousVolitionCredential,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct DelegateResponse {
    pub credential_id: String,
    pub parent_avc_id: Option<String>,
    pub status: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct RevokeRequest {
    pub revocation: AvcRevocation,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct RevokeResponse {
    pub credential_id: String,
    pub status: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct EmitReceiptRequest {
    pub validation: AvcValidationRequest,
    pub subject_signature: Signature,
    /// Optional subject public key for did:exo values derived from a key.
    /// If the registry already has a trusted key for the actor DID, that
    /// registered key wins and this field is ignored.
    pub subject_public_key: Option<PublicKey>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LlmUsageReceiptEmitRequest {
    pub validation: AvcValidationRequest,
    pub subject_signature: Signature,
    /// Optional subject public key for did:exo values derived from a key.
    /// If the registry already has a trusted key for the actor DID, that
    /// registered key wins and this field is ignored.
    pub subject_public_key: Option<PublicKey>,
    pub llm_usage_evidence: LlmUsageEvidenceEnvelope,
    pub adapter_signature: Signature,
    /// Optional adapter public key for did:exo values derived from a key.
    /// If the registry already has a trusted key for the adapter DID, that
    /// registered key wins and this field is ignored.
    pub adapter_public_key: Option<PublicKey>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LynkReceiptResponseAttestation {
    pub domain: String,
    pub schema_version: u16,
    pub validator_did: Did,
    pub signature: Signature,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EmitReceiptResponse {
    pub receipt_hash: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exochain_finality_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exochain_finality_height: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exochain_finality_receipt_hash: Option<String>,
    pub receipt: AvcTrustReceipt,
    pub validation: AvcValidationResult,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lynk_response_attestation: Option<LynkReceiptResponseAttestation>,
    /// Authenticates a generic action's request, decision and finality before dispatch.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action_response_attestation: Option<LynkReceiptResponseAttestation>,
    /// Inclusion proof for the receipt in the sealed receipt chain, with a
    /// validator-signed tree head (issue #897).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipt_inclusion: Option<ReceiptInclusionProof>,
}

/// Receipt plus its current inclusion proof, for offline verification.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReceiptProofResponse {
    pub receipt: AvcTrustReceipt,
    /// Absent for receipts outside the extended receipt chain.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inclusion_proof: Option<ReceiptInclusionProof>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PublicOutputAuthorizationRequest {
    pub credential_id: Hash256,
    pub subject: String,
    pub audience: String,
    pub evidence_hash: Hash256,
    pub idempotency_key: String,
    pub expires_at: Timestamp,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct ListAvcReceiptsResponse {
    pub did: String,
    pub receipts: Vec<AvcTrustReceipt>,
}

/// Runtime AVC issuer allow-list registration/rotation request
/// (VCG-006b / #736).
///
/// `authority_chain` must carry a real `exo-authority` DelegationRegistry
/// chain — verified against this node's own DelegationRegistry and
/// cryptographically re-verified against `resolve_key` — granting
/// `Permission::Govern` from this node's `validator_did` down to the
/// caller. The bare admin bearer token that gates every mutating AVC route
/// is necessary but not sufficient authority for this specific mutation
/// per the D3 one-authority-model rule (GAP-REGISTRY.md D3): absent,
/// malformed, or under-scoped chain evidence is rejected with
/// `StatusCode::FORBIDDEN` and never mutates the registry.
#[derive(Debug, Serialize, Deserialize)]
pub struct RegisterIssuerRequest {
    pub issuer_did: String,
    pub public_key_hex: String,
    #[serde(default)]
    pub authority_chain: Option<exo_authority::AuthorityChain>,
    #[serde(default)]
    pub granted_permissions: Vec<Permission>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct RegisterIssuerResponse {
    pub issuer_did: String,
    pub status: String,
}

#[derive(Debug, Deserialize)]
struct ListAvcReceiptsQuery {
    actor: Option<String>,
    limit: Option<u32>,
}

#[derive(Debug, Deserialize)]
struct AvcProtocolQuery {
    protocol_version: Option<u16>,
}

#[derive(Debug, Deserialize)]
struct IssuerRegistrationAuthorityQuery {
    operator_did: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct AvcProtocolInfo {
    pub protocol_version: u16,
    pub min_supported_protocol_version: u16,
    pub max_supported_protocol_version: u16,
    pub schema_version: u16,
    pub wasm_package_name: String,
    pub wasm_package_version: String,
    pub deprecation_window_days: u16,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct AvcSummary {
    pub credential_id: String,
    pub subject_did: String,
    pub issuer_did: String,
    pub principal_did: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct ListAvcResponse {
    pub did: String,
    pub credentials: Vec<AvcSummary>,
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

type ApiError = (StatusCode, String);
type ApiResult<T> = Result<T, ApiError>;

fn parse_did(raw: &str) -> ApiResult<Did> {
    Did::new(raw).map_err(|err| {
        tracing::warn!(%err, "rejected malformed AVC DID");
        (StatusCode::BAD_REQUEST, "Invalid DID".into())
    })
}

fn parse_hash(raw: &str) -> ApiResult<Hash256> {
    if !raw
        .as_bytes()
        .iter()
        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(byte))
    {
        return Err((
            StatusCode::BAD_REQUEST,
            "credential id must be lowercase hex".into(),
        ));
    }
    let bytes = hex::decode(raw).map_err(|_| {
        (
            StatusCode::BAD_REQUEST,
            "credential id must be lowercase hex".into(),
        )
    })?;
    if bytes.len() != 32 {
        return Err((
            StatusCode::BAD_REQUEST,
            "credential id must be 32 bytes (64 hex chars)".into(),
        ));
    }
    let mut buf = [0u8; 32];
    buf.copy_from_slice(&bytes);
    Ok(Hash256::from_bytes(buf))
}

fn persistence_error(err: anyhow::Error) -> ApiError {
    tracing::error!(err = %err, "AVC registry persistence failed");
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        "AVC registry persistence failed".into(),
    )
}

fn external_timestamp_error(err: anyhow::Error) -> ApiError {
    let error_class = external_timestamp_error_class(&err);
    tracing::error!(
        err = %err,
        error_class = error_class,
        "AVC external timestamp proof could not be obtained"
    );
    // Surface the stable operator class in the PUBLIC message too. Callers (the
    // emit smoke, operators) often see only the response, not the node logs, and
    // a blanket "authority unavailable" misreads a signer-SPKI pin rejection
    // (class=invalid_proof) or a TSA-returned error status (class=rejected) as
    // upstream downtime (class=unreachable) — exactly the misdiagnosis we hit in
    // production. The class tokens are already the sanctioned operator-facing
    // classification, so this leaks no response detail.
    (
        StatusCode::SERVICE_UNAVAILABLE,
        format!("AVC external timestamp proof could not be obtained (class: {error_class})"),
    )
}

fn exochain_finality_error(err: anyhow::Error) -> ApiError {
    tracing::error!(err = %err, "AVC EXOCHAIN finality persistence failed");
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        "AVC EXOCHAIN finality persistence failed".into(),
    )
}

fn local_hlc_timestamp_error(err: anyhow::Error) -> ApiError {
    tracing::error!(err = %err, "AVC local HLC timestamp failed");
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        "AVC local HLC timestamp failed".into(),
    )
}

struct AvcReceiptTimestampEvidence {
    trusted_now: Timestamp,
    provenance: AvcReceiptTimestampProvenance,
    external_timestamp_proof: Option<AvcReceiptExternalTimestampProof>,
}

/// This node's own trusted local hybrid-logical-clock timestamp.
///
/// Shared by AVC receipt emission and startup-time authority-grant
/// configuration (`configure_issuer_registration_authority_from_env`) as the
/// single source of "now" — never a direct `SystemTime`/`Instant` read.
pub fn trusted_local_hlc_timestamp(state: &AvcApiState) -> anyhow::Result<Timestamp> {
    let mut clock = state
        .receipt_clock
        .lock()
        .map_err(|_| anyhow::anyhow!("AVC receipt HLC mutex poisoned"))?;
    clock
        .now()
        .map_err(|error| anyhow::anyhow!("AVC receipt HLC could not advance: {error}"))
}

async fn trusted_external_timestamp_proof(
    state: &AvcApiState,
    evidence_subject: &AvcReceiptEvidenceSubject,
) -> ApiResult<AvcReceiptExternalTimestampProof> {
    state
        .external_timestamp_source
        .issue_proof(evidence_subject)
        .await
        .map_err(external_timestamp_error)
}

async fn trusted_receipt_timestamp_evidence(
    state: &AvcApiState,
    evidence_subject: &AvcReceiptEvidenceSubject,
) -> ApiResult<AvcReceiptTimestampEvidence> {
    if matches!(
        state.external_timestamp_source,
        AvcReceiptExternalTimestampSource::Unconfigured
    ) && !state.require_external_timestamp
    {
        let trusted_now = trusted_local_hlc_timestamp(state).map_err(local_hlc_timestamp_error)?;
        return Ok(AvcReceiptTimestampEvidence {
            trusted_now,
            provenance: AvcReceiptTimestampProvenance::LocalHybridLogicalClock,
            external_timestamp_proof: None,
        });
    }

    let external_timestamp_proof =
        trusted_external_timestamp_proof(state, evidence_subject).await?;
    Ok(AvcReceiptTimestampEvidence {
        trusted_now: external_timestamp_proof.issued_at,
        provenance: AvcReceiptTimestampProvenance::ExternalTimestampAuthority,
        external_timestamp_proof: Some(external_timestamp_proof),
    })
}

fn avc_receipt_list_limit(limit: Option<u32>) -> usize {
    let capped = limit
        .unwrap_or(DEFAULT_AVC_RECEIPT_LIST_LIMIT)
        .min(MAX_AVC_RECEIPT_LIST_LIMIT);
    match usize::try_from(capped) {
        Ok(value) => value,
        Err(_) => usize::from(u16::MAX),
    }
}

fn emit_receipt_response(
    receipt: AvcTrustReceipt,
    validation: AvcValidationResult,
) -> EmitReceiptResponse {
    EmitReceiptResponse {
        receipt_hash: format!("{}", receipt.receipt_id),
        exochain_finality_hash: None,
        exochain_finality_height: None,
        exochain_finality_receipt_hash: None,
        receipt,
        validation,
        lynk_response_attestation: None,
        action_response_attestation: None,
        receipt_inclusion: None,
    }
}

fn attach_exochain_finality(
    response: &mut EmitReceiptResponse,
    commitment: Option<AvcExochainFinalityCommitment>,
) {
    if let Some(commitment) = commitment {
        response.exochain_finality_hash = Some(format!("{}", commitment.finality_hash));
        response.exochain_finality_height = Some(commitment.finality_height);
        response.exochain_finality_receipt_hash =
            Some(format!("{}", commitment.finality_receipt_hash));
    }
}

fn sorted_json_cbor_value(value: &serde_json::Value) -> anyhow::Result<ciborium::value::Value> {
    use ciborium::value::Value;

    match value {
        serde_json::Value::Null => Ok(Value::Null),
        serde_json::Value::Bool(value) => Ok(Value::Bool(*value)),
        serde_json::Value::Number(value) => {
            if let Some(value) = value.as_u64() {
                Ok(Value::Integer(value.into()))
            } else if let Some(value) = value.as_i64() {
                Ok(Value::Integer(value.into()))
            } else {
                anyhow::bail!("LYNK response attestation rejects non-integer JSON numbers")
            }
        }
        serde_json::Value::String(value) => Ok(Value::Text(value.clone())),
        serde_json::Value::Array(values) => values
            .iter()
            .map(sorted_json_cbor_value)
            .collect::<anyhow::Result<Vec<_>>>()
            .map(Value::Array),
        serde_json::Value::Object(values) => {
            let mut entries = values.iter().collect::<Vec<_>>();
            entries.sort_by_key(|(key, _)| *key);
            entries
                .into_iter()
                .map(|(key, value)| Ok((Value::Text(key.clone()), sorted_json_cbor_value(value)?)))
                .collect::<anyhow::Result<Vec<_>>>()
                .map(Value::Map)
        }
    }
}

fn lynk_receipt_response_attestation_payload(
    response: &EmitReceiptResponse,
    receipt_request: &serde_json::Value,
    validator_did: &Did,
) -> anyhow::Result<Vec<u8>> {
    receipt_response_attestation_payload(
        response,
        receipt_request,
        validator_did,
        LYNK_RECEIPT_RESPONSE_ATTESTATION_DOMAIN,
    )
}

fn receipt_response_attestation_payload(
    response: &EmitReceiptResponse,
    receipt_request: &serde_json::Value,
    validator_did: &Did,
    domain: &str,
) -> anyhow::Result<Vec<u8>> {
    let finality_hash = response
        .exochain_finality_hash
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("LYNK response attestation requires finality hash"))?;
    let finality_height = response
        .exochain_finality_height
        .ok_or_else(|| anyhow::anyhow!("LYNK response attestation requires finality height"))?;
    let finality_receipt_hash = response
        .exochain_finality_receipt_hash
        .as_deref()
        .ok_or_else(|| {
            anyhow::anyhow!("LYNK response attestation requires finality receipt hash")
        })?;
    if response.receipt.decision != AvcDecision::Allow
        || response.validation.decision != AvcDecision::Allow
    {
        anyhow::bail!("LYNK response attestation requires an Allow decision");
    }
    if response.receipt.validator_did != *validator_did {
        anyhow::bail!("LYNK response validator DID does not match the attesting validator");
    }

    let payload = serde_json::json!({
        "decision": "Allow",
        "domain": domain,
        "exochain_finality": {
            "hash": finality_hash,
            "height": finality_height,
            "receipt_hash": finality_receipt_hash,
        },
        "receipt_request": receipt_request,
        "receipt": &response.receipt,
        "receipt_hash": &response.receipt_hash,
        "schema_version": AVC_SCHEMA_VERSION,
        "validation": &response.validation,
        "validator_did": validator_did,
    });
    let value = sorted_json_cbor_value(&payload)?;
    let mut bytes = Vec::new();
    ciborium::ser::into_writer(&value, &mut bytes)
        .map_err(|error| anyhow::anyhow!("LYNK response attestation CBOR failed: {error}"))?;
    Ok(bytes)
}

fn attach_lynk_receipt_response_attestation(
    response: &mut EmitReceiptResponse,
    receipt_request: &serde_json::Value,
    validator_did: &Did,
    receipt_signer: &AvcReceiptSigner,
) -> anyhow::Result<()> {
    if response.exochain_finality_hash.is_none()
        && response.exochain_finality_height.is_none()
        && response.exochain_finality_receipt_hash.is_none()
    {
        return Ok(());
    }
    let payload =
        lynk_receipt_response_attestation_payload(response, receipt_request, validator_did)?;
    response.lynk_response_attestation = Some(LynkReceiptResponseAttestation {
        domain: LYNK_RECEIPT_RESPONSE_ATTESTATION_DOMAIN.to_owned(),
        schema_version: AVC_SCHEMA_VERSION,
        validator_did: validator_did.clone(),
        signature: (receipt_signer)(&payload),
    });
    Ok(())
}

fn reject_unknown_lynk_request_fields(
    submitted: &serde_json::Value,
    typed_shape: &serde_json::Value,
    path: &str,
) -> ApiResult<()> {
    match (submitted, typed_shape) {
        (serde_json::Value::Object(submitted), serde_json::Value::Object(typed_shape)) => {
            for (key, value) in submitted {
                let expected = typed_shape.get(key).ok_or_else(|| {
                    tracing::warn!("rejected unknown LYNK request field");
                    (
                        StatusCode::UNPROCESSABLE_ENTITY,
                        "LYNK receipt request contains an unknown field".into(),
                    )
                })?;
                reject_unknown_lynk_request_fields(value, expected, &format!("{path}.{key}"))?;
            }
        }
        (serde_json::Value::Array(submitted), serde_json::Value::Array(typed_shape)) => {
            if submitted.len() != typed_shape.len() {
                return Err((
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "LYNK receipt request contains an invalid array".into(),
                ));
            }
            for (index, (value, expected)) in submitted.iter().zip(typed_shape).enumerate() {
                reject_unknown_lynk_request_fields(value, expected, &format!("{path}[{index}]"))?;
            }
        }
        _ => {}
    }
    Ok(())
}

fn avc_protocol_info() -> AvcProtocolInfo {
    AvcProtocolInfo {
        protocol_version: AVC_PROTOCOL_VERSION,
        min_supported_protocol_version: AVC_MIN_SUPPORTED_PROTOCOL_VERSION,
        max_supported_protocol_version: AVC_MAX_SUPPORTED_PROTOCOL_VERSION,
        schema_version: AVC_SCHEMA_VERSION,
        wasm_package_name: WASM_PACKAGE_NAME.into(),
        wasm_package_version: WASM_PACKAGE_VERSION.into(),
        deprecation_window_days: AVC_PROTOCOL_DEPRECATION_WINDOW_DAYS,
    }
}

fn roll_back_registry_mutation(
    guard: &mut InMemoryAvcRegistry,
    rollback: InMemoryAvcRegistry,
    mutated: InMemoryAvcRegistry,
    durability: &AvcRegistryDurability,
    persist_after: bool,
) -> Result<(), ApiError> {
    *guard = rollback;
    if !persist_after {
        return Ok(());
    }
    if let Err(error) = persist_durable_registry(guard, durability) {
        *guard = mutated;
        return Err(persistence_error(error));
    }
    Ok(())
}

fn mutate_postgres_registry_blocking<T, F, A>(
    pool: &PgPool,
    guard: &mut InMemoryAvcRegistry,
    op: F,
    after_persist: A,
) -> ApiResult<T>
where
    F: FnOnce(&mut InMemoryAvcRegistry) -> ApiResult<T>,
    A: FnOnce(T) -> ApiResult<T>,
{
    let handle = tokio::runtime::Handle::current();
    let mut transaction = handle
        .block_on(begin_postgres_registry_transaction(pool))
        .map_err(persistence_error)?;
    if let Some(fresh_registry) = handle
        .block_on(load_postgres_durable_registry_in_transaction(
            &mut transaction,
        ))
        .map_err(persistence_error)?
    {
        guard
            .apply_durable_state(fresh_registry.durable_state())
            .map_err(|error| {
                persistence_error(anyhow::anyhow!(
                    "failed to apply AVC Postgres registry state: {error}"
                ))
            })?;
    }

    let rollback = guard.clone();
    let result = match op(guard) {
        Ok(result) => result,
        Err(err) => {
            *guard = rollback;
            if let Err(rollback_error) = handle.block_on(transaction.rollback()) {
                tracing::error!(
                    err = %rollback_error,
                    "failed to roll back AVC Postgres registry transaction after rejected operation"
                );
            }
            return Err(err);
        }
    };

    let state = guard.durable_state();
    handle
        .block_on(async {
            persist_postgres_durable_registry_state_in_transaction(&state, &mut transaction)
                .await?;
            transaction.commit().await.map_err(|error| {
                anyhow::anyhow!("failed to commit AVC Postgres registry state: {error}")
            })?;
            Ok::<(), anyhow::Error>(())
        })
        .map_err(|err| {
            *guard = rollback.clone();
            persistence_error(err)
        })?;
    let mutated = guard.clone();
    match after_persist(result) {
        Ok(value) => Ok(value),
        Err(error) => {
            roll_back_registry_mutation(
                guard,
                rollback,
                mutated,
                &AvcRegistryDurability::Postgres(pool.clone()),
                true,
            )?;
            Err(error)
        }
    }
}

async fn with_registry_blocking<T, F>(
    state: Arc<AvcApiState>,
    persist_after: bool,
    op: F,
) -> ApiResult<T>
where
    T: Send + 'static,
    F: FnOnce(&mut InMemoryAvcRegistry) -> ApiResult<T> + Send + 'static,
{
    with_registry_blocking_then(state, persist_after, op, Ok).await
}

/// Run a read-only operation under the registry lock without the rollback
/// and post-op clones that mutating paths need.
async fn with_registry_read_blocking<T, F>(state: Arc<AvcApiState>, op: F) -> ApiResult<T>
where
    T: Send + 'static,
    F: FnOnce(&InMemoryAvcRegistry) -> ApiResult<T> + Send + 'static,
{
    tokio::task::spawn_blocking(move || {
        let guard = state.registry.lock().map_err(|_| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                "AVC registry unavailable".into(),
            )
        })?;
        op(&guard)
    })
    .await
    .map_err(|_| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            "AVC registry task failed".into(),
        )
    })?
}

async fn with_registry_blocking_then<T, F, A>(
    state: Arc<AvcApiState>,
    persist_after: bool,
    op: F,
    after_persist: A,
) -> ApiResult<T>
where
    T: Send + 'static,
    F: FnOnce(&mut InMemoryAvcRegistry) -> ApiResult<T> + Send + 'static,
    A: FnOnce(T) -> ApiResult<T> + Send + 'static,
{
    tokio::task::spawn_blocking(move || {
        let mut guard = state.registry.lock().map_err(|_| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                "AVC registry unavailable".into(),
            )
        })?;
        if persist_after && let AvcRegistryDurability::Postgres(pool) = &state.durability {
            return mutate_postgres_registry_blocking(pool, &mut guard, op, after_persist);
        }
        let rollback = guard.clone();
        let result = match op(&mut guard) {
            Ok(result) => result,
            Err(err) => {
                *guard = rollback;
                return Err(err);
            }
        };
        if persist_after {
            persist_durable_registry(&guard, &state.durability).map_err(|err| {
                *guard = rollback.clone();
                persistence_error(err)
            })?;
        }
        let mutated = guard.clone();
        match after_persist(result) {
            Ok(value) => Ok(value),
            Err(error) => {
                roll_back_registry_mutation(
                    &mut guard,
                    rollback,
                    mutated,
                    &state.durability,
                    persist_after,
                )?;
                Err(error)
            }
        }
    })
    .await
    .map_err(|err| {
        tracing::error!(err = %err, "AVC registry task failed");
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            "AVC registry task failed".into(),
        )
    })?
}

#[derive(Default)]
struct AllowAnchorSession {
    noted: Vec<NotedAllowReceipt>,
    staged: Vec<StagedAllowAnchor>,
    commitments: BTreeMap<Hash256, AvcExochainFinalityCommitment>,
    persist_removal: bool,
    postgres_pending: bool,
    postgres_planned: bool,
}

#[derive(Clone)]
struct NotedAllowReceipt {
    receipt: AvcTrustReceipt,
    already_stored: bool,
}

struct StagedAllowAnchor {
    node: DagNode,
    height: u64,
    finality_receipt: TrustReceipt,
}

impl AllowAnchorSession {
    fn note_allow(&mut self, receipt: AvcTrustReceipt, already_stored: bool) {
        if receipt.decision == AvcDecision::Allow {
            self.noted.push(NotedAllowReceipt {
                receipt,
                already_stored,
            });
        }
    }
}

fn allow_anchor_required(state: &AvcApiState) -> bool {
    state.finality_store.is_some() || state.require_exochain_finality
}

fn finality_store_missing_error() -> ApiError {
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        "AVC EXOCHAIN finality store is not configured".into(),
    )
}

fn finality_store_lock_error() -> ApiError {
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        "AVC EXOCHAIN finality persistence failed".into(),
    )
}

fn clear_failed_allow_residue(
    state: &AvcApiState,
    registry: &mut InMemoryAvcRegistry,
    session: &mut AllowAnchorSession,
) {
    let mut removed_terminal = false;
    for noted in &session.noted {
        if !noted.already_stored {
            continue;
        }
        if registry
            .remove_terminal_extended_receipt(&noted.receipt.receipt_id)
            .is_ok()
        {
            removed_terminal = true;
        }
    }
    session.staged.clear();
    session.commitments.clear();
    session.postgres_pending = false;
    session.postgres_planned = false;
    if removed_terminal {
        refresh_tree_head_after_rollback(state, registry);
        session.persist_removal = true;
    }
}

/// After a rollback removed terminal receipts, re-record the current
/// validator's head over the surviving chain, so the head persisted with the
/// removal still proves the remaining receipts after a later rotation. The
/// registry has already dropped the heads that named a removed receipt.
fn refresh_tree_head_after_rollback(state: &AvcApiState, registry: &mut InMemoryAvcRegistry) {
    // `record` logs its own failure. Without a refreshed head the earlier
    // receipts fall back to having no proof after rotation; nothing invalid
    // is stored.
    let _ = state.tree_head_recorder().record(registry);
}

fn record_allow_commitment(
    session: &mut AllowAnchorSession,
    receipt_id: Hash256,
    node: &DagNode,
    height: u64,
    finality_receipt: &TrustReceipt,
) {
    session.commitments.insert(
        receipt_id,
        AvcExochainFinalityCommitment {
            finality_hash: node.hash,
            finality_height: height,
            finality_receipt_hash: finality_receipt.receipt_hash,
        },
    );
}

fn allow_anchor_height(base: u64, staged_len: usize, node_hash: Hash256) -> ApiResult<u64> {
    let staged_len = u64::try_from(staged_len).map_err(|_| {
        exochain_finality_error(anyhow::anyhow!(
            "AVC EXOCHAIN finality height overflow for {node_hash}"
        ))
    })?;
    base.checked_add(staged_len)
        .and_then(|height| height.checked_add(1))
        .ok_or_else(|| {
            exochain_finality_error(anyhow::anyhow!(
                "AVC EXOCHAIN finality height overflow for {node_hash}"
            ))
        })
}

fn consume_counted_fault(faults: &AtomicUsize) -> bool {
    faults
        .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |current| {
            current.checked_sub(1)
        })
        .is_ok()
}

fn consume_allow_anchor_fault(state: &AvcApiState) -> bool {
    consume_counted_fault(&state.finality_anchor_faults_remaining)
}

fn consume_lynk_attestation_fault(state: &AvcApiState) -> bool {
    consume_counted_fault(&state.lynk_response_attestation_faults_remaining)
}

fn reject_missing_allow_anchor(
    state: &AvcApiState,
    registry: &mut InMemoryAvcRegistry,
    session: &mut AllowAnchorSession,
    receipt: &AvcTrustReceipt,
) -> ApiError {
    clear_failed_allow_residue(state, registry, session);
    exochain_finality_error(anyhow::anyhow!(
        "AVC Allow anchor is missing for receipt validator {}",
        receipt.validator_did
    ))
}

fn stage_sqlite_allow_anchors(
    state: &AvcApiState,
    registry: &mut InMemoryAvcRegistry,
    session: &mut AllowAnchorSession,
    store: &crate::store::SqliteDagStore,
) -> ApiResult<()> {
    let base = store
        .committed_height_value()
        .map_err(|error| exochain_finality_error(anyhow::anyhow!(error)))?;
    let noted_receipts = session.noted.clone();
    for noted in &noted_receipts {
        let (node, finality_receipt) =
            build_exochain_finality_node_and_receipt(&noted.receipt, &state.receipt_signer)
                .map_err(exochain_finality_error)?;
        let existing = store
            .committed_height_for(&node.hash)
            .map_err(|error| exochain_finality_error(anyhow::anyhow!(error)))?;
        if let Some(height) = existing {
            record_allow_commitment(
                session,
                noted.receipt.receipt_id,
                &node,
                height,
                &finality_receipt,
            );
            continue;
        }
        if noted.receipt.validator_did != state.validator_did || consume_allow_anchor_fault(state) {
            return Err(reject_missing_allow_anchor(
                state,
                registry,
                session,
                &noted.receipt,
            ));
        }
        let height = allow_anchor_height(base, session.staged.len(), node.hash)?;
        record_allow_commitment(
            session,
            noted.receipt.receipt_id,
            &node,
            height,
            &finality_receipt,
        );
        session.staged.push(StagedAllowAnchor {
            node,
            height,
            finality_receipt,
        });
    }
    Ok(())
}

fn stage_allow_anchor_plans(
    state: &AvcApiState,
    registry: &mut InMemoryAvcRegistry,
    session: &mut AllowAnchorSession,
) -> ApiResult<()> {
    if session.noted.is_empty() || !allow_anchor_required(state) {
        return Ok(());
    }
    let Some(store) = state.finality_store.clone() else {
        clear_failed_allow_residue(state, registry, session);
        return Err(finality_store_missing_error());
    };
    let store = store.lock().map_err(|_| finality_store_lock_error())?;
    if store.is_postgres_backed() {
        session.postgres_pending = true;
        return Ok(());
    }
    stage_sqlite_allow_anchors(state, registry, session, &store)
}

async fn stage_postgres_allow_anchors(
    state: &AvcApiState,
    registry: &mut InMemoryAvcRegistry,
    session: &mut AllowAnchorSession,
    tx: &mut Transaction<'_, Postgres>,
) -> ApiResult<()> {
    let Some(store) = state.finality_store.clone() else {
        clear_failed_allow_residue(state, registry, session);
        return Err(finality_store_missing_error());
    };
    let finality = {
        let store = store.lock().map_err(|_| finality_store_lock_error())?;
        store
            .postgres_finality_handle()
            .map_err(|error| exochain_finality_error(anyhow::anyhow!(error)))?
    };
    let base = finality
        .committed_height_on_transaction(tx)
        .await
        .map_err(|error| exochain_finality_error(anyhow::anyhow!(error)))?;
    let noted = session.noted.clone();
    for noted in &noted {
        let (node, finality_receipt) =
            build_exochain_finality_node_and_receipt(&noted.receipt, &state.receipt_signer)
                .map_err(exochain_finality_error)?;
        let existing = finality
            .committed_height_for_on_transaction(tx, &node.hash)
            .await
            .map_err(|error| exochain_finality_error(anyhow::anyhow!(error)))?;
        if let Some(height) = existing {
            record_allow_commitment(
                session,
                noted.receipt.receipt_id,
                &node,
                height,
                &finality_receipt,
            );
            continue;
        }
        if noted.receipt.validator_did != state.validator_did || consume_allow_anchor_fault(state) {
            return Err(reject_missing_allow_anchor(
                state,
                registry,
                session,
                &noted.receipt,
            ));
        }
        let height = allow_anchor_height(base, session.staged.len(), node.hash)?;
        record_allow_commitment(
            session,
            noted.receipt.receipt_id,
            &node,
            height,
            &finality_receipt,
        );
        session.staged.push(StagedAllowAnchor {
            node,
            height,
            finality_receipt,
        });
    }
    session.postgres_pending = false;
    session.postgres_planned = true;
    Ok(())
}

async fn insert_postgres_staged_anchors(
    state: &AvcApiState,
    session: &AllowAnchorSession,
    tx: &mut Transaction<'_, Postgres>,
) -> ApiResult<()> {
    if session.staged.is_empty() {
        return Ok(());
    }
    let Some(store) = state.finality_store.clone() else {
        return Err(finality_store_missing_error());
    };
    let finality = {
        let store = store.lock().map_err(|_| finality_store_lock_error())?;
        store
            .postgres_finality_handle()
            .map_err(|error| exochain_finality_error(anyhow::anyhow!(error)))?
    };
    for staged in &session.staged {
        finality
            .put_committed_node_with_receipt_on_transaction(
                tx,
                &staged.node,
                staged.height,
                &staged.finality_receipt,
            )
            .await
            .map_err(|error| exochain_finality_error(anyhow::anyhow!(error)))?;
    }
    Ok(())
}

fn rollback_postgres_transaction(transaction: Transaction<'_, Postgres>) {
    let handle = tokio::runtime::Handle::current();
    if let Err(error) = handle.block_on(transaction.rollback()) {
        tracing::error!(
            err = %error,
            "failed to roll back AVC Postgres registry transaction after rejected operation"
        );
    }
}

fn commit_sqlite_anchor_batch_before_registry(
    state: &AvcApiState,
    guard: &mut InMemoryAvcRegistry,
    session: &AllowAnchorSession,
    rollback: &InMemoryAvcRegistry,
) -> ApiResult<()> {
    let Some(store) = state.finality_store.clone() else {
        return Err(finality_store_missing_error());
    };
    let mut store = store.lock().map_err(|_| finality_store_lock_error())?;
    store
        .begin_anchor_batch()
        .map_err(|error| exochain_finality_error(anyhow::anyhow!(error)))?;
    for staged in &session.staged {
        if let Err(error) =
            store.insert_anchor_in_open_batch(&staged.node, staged.height, &staged.finality_receipt)
        {
            let _ = store.rollback_anchor_batch();
            *guard = rollback.clone();
            return Err(exochain_finality_error(anyhow::anyhow!(error)));
        }
    }
    if let Err(error) = store.commit_anchor_batch() {
        let _ = store.rollback_anchor_batch();
        *guard = rollback.clone();
        return Err(exochain_finality_error(anyhow::anyhow!(error)));
    }
    drop(store);
    if let Err(error) = persist_durable_registry(guard, &state.durability) {
        *guard = rollback.clone();
        if let Err(restore_error) = persist_durable_registry(guard, &state.durability) {
            tracing::error!(
                err = %restore_error,
                "failed to restore the previous AVC registry file after the anchor commit"
            );
        }
        return Err(persistence_error(error));
    }
    Ok(())
}

fn commit_registry_with_allow_anchors(
    state: &AvcApiState,
    guard: &mut InMemoryAvcRegistry,
    session: &mut AllowAnchorSession,
    transaction: Option<Transaction<'_, Postgres>>,
    rollback: &InMemoryAvcRegistry,
) -> ApiResult<()> {
    if let Some(mut transaction) = transaction {
        let handle = tokio::runtime::Handle::current();
        let sqlite_staged = !session.staged.is_empty() && !session.postgres_planned;
        if sqlite_staged {
            let prepared = handle.block_on(async {
                if session.postgres_pending {
                    stage_postgres_allow_anchors(state, guard, session, &mut transaction).await?;
                    insert_postgres_staged_anchors(state, session, &mut transaction).await?;
                }
                Ok::<(), ApiError>(())
            });
            if let Err(error) = prepared {
                rollback_postgres_transaction(transaction);
                if !session.persist_removal {
                    *guard = rollback.clone();
                }
                return Err(error);
            }
            let Some(store) = state.finality_store.clone() else {
                rollback_postgres_transaction(transaction);
                *guard = rollback.clone();
                return Err(finality_store_missing_error());
            };
            let mut store = store.lock().map_err(|_| finality_store_lock_error())?;
            if let Err(error) = store.begin_anchor_batch() {
                drop(store);
                rollback_postgres_transaction(transaction);
                *guard = rollback.clone();
                return Err(exochain_finality_error(anyhow::anyhow!(error)));
            }
            for staged in &session.staged {
                if let Err(error) = store.insert_anchor_in_open_batch(
                    &staged.node,
                    staged.height,
                    &staged.finality_receipt,
                ) {
                    let _ = store.rollback_anchor_batch();
                    drop(store);
                    rollback_postgres_transaction(transaction);
                    *guard = rollback.clone();
                    return Err(exochain_finality_error(anyhow::anyhow!(error)));
                }
            }
            if let Err(error) = store.commit_anchor_batch() {
                let _ = store.rollback_anchor_batch();
                drop(store);
                rollback_postgres_transaction(transaction);
                *guard = rollback.clone();
                return Err(exochain_finality_error(anyhow::anyhow!(error)));
            }
            drop(store);
            let outcome = handle.block_on(async {
                let durable = guard.durable_state();
                persist_postgres_durable_registry_state_in_transaction(&durable, &mut transaction)
                    .await
                    .map_err(persistence_error)?;
                transaction.commit().await.map_err(|error| {
                    persistence_error(anyhow::anyhow!(
                        "failed to commit AVC Postgres registry state: {error}"
                    ))
                })?;
                Ok::<(), ApiError>(())
            });
            if let Err(error) = outcome {
                if !session.persist_removal {
                    *guard = rollback.clone();
                }
                return Err(error);
            }
            Ok(())
        } else {
            let outcome = handle.block_on(async {
                if session.postgres_pending
                    && let Err(error) =
                        stage_postgres_allow_anchors(state, guard, session, &mut transaction).await
                {
                    if session.persist_removal {
                        let durable = guard.durable_state();
                        persist_postgres_durable_registry_state_in_transaction(
                            &durable,
                            &mut transaction,
                        )
                        .await
                        .map_err(persistence_error)?;
                        transaction.commit().await.map_err(|commit_error| {
                            persistence_error(anyhow::anyhow!(
                                "failed to commit AVC Postgres registry state: {commit_error}"
                            ))
                        })?;
                        return Err(error);
                    }
                    let _ = transaction.rollback().await;
                    return Err(error);
                }
                if let Err(error) =
                    insert_postgres_staged_anchors(state, session, &mut transaction).await
                {
                    if session.persist_removal {
                        let durable = guard.durable_state();
                        persist_postgres_durable_registry_state_in_transaction(
                            &durable,
                            &mut transaction,
                        )
                        .await
                        .map_err(persistence_error)?;
                        transaction.commit().await.map_err(|commit_error| {
                            persistence_error(anyhow::anyhow!(
                                "failed to commit AVC Postgres registry state: {commit_error}"
                            ))
                        })?;
                        return Err(error);
                    }
                    let _ = transaction.rollback().await;
                    return Err(error);
                }
                let durable = guard.durable_state();
                persist_postgres_durable_registry_state_in_transaction(&durable, &mut transaction)
                    .await
                    .map_err(persistence_error)?;
                transaction.commit().await.map_err(|error| {
                    persistence_error(anyhow::anyhow!(
                        "failed to commit AVC Postgres registry state: {error}"
                    ))
                })?;
                Ok(())
            });
            if let Err(error) = outcome {
                if !session.persist_removal {
                    *guard = rollback.clone();
                }
                return Err(error);
            }
            Ok(())
        }
    } else if !session.staged.is_empty() {
        commit_sqlite_anchor_batch_before_registry(state, guard, session, rollback)
    } else {
        persist_durable_registry(guard, &state.durability).map_err(|error| {
            *guard = rollback.clone();
            persistence_error(error)
        })
    }
}

fn discard_allow_finish_failure(
    state: &AvcApiState,
    guard: &mut InMemoryAvcRegistry,
    session: &mut AllowAnchorSession,
    transaction: Option<Transaction<'_, Postgres>>,
    rollback: &InMemoryAvcRegistry,
) -> ApiResult<()> {
    *guard = rollback.clone();
    let mut removed_terminal = false;
    for noted in &session.noted {
        if !noted.already_stored {
            continue;
        }
        let Ok((node, _)) =
            build_exochain_finality_node_and_receipt(&noted.receipt, &state.receipt_signer)
        else {
            continue;
        };
        if !session
            .staged
            .iter()
            .any(|staged| staged.node.hash == node.hash)
        {
            continue;
        }
        if guard
            .remove_terminal_extended_receipt(&noted.receipt.receipt_id)
            .is_ok()
        {
            removed_terminal = true;
        }
    }
    session.staged.clear();
    session.commitments.clear();
    session.postgres_pending = false;
    session.postgres_planned = false;
    if removed_terminal {
        refresh_tree_head_after_rollback(state, guard);
        session.persist_removal = true;
        return commit_registry_with_allow_anchors(state, guard, session, transaction, rollback);
    }
    if let Some(transaction) = transaction {
        rollback_postgres_transaction(transaction);
    }
    Ok(())
}

fn mutate_registry_with_allow_anchor<T, F, Finish, A>(
    state: &AvcApiState,
    guard: &mut InMemoryAvcRegistry,
    op: F,
    finish: Finish,
    after_persist: A,
) -> ApiResult<T>
where
    F: FnOnce(&mut InMemoryAvcRegistry, &mut AllowAnchorSession) -> ApiResult<T>,
    Finish: FnOnce(&AllowAnchorSession, T) -> ApiResult<T>,
    A: FnOnce(T) -> ApiResult<T>,
{
    let mut transaction = if let AvcRegistryDurability::Postgres(pool) = &state.durability {
        let handle = tokio::runtime::Handle::current();
        let mut transaction = handle
            .block_on(begin_postgres_registry_transaction(pool))
            .map_err(persistence_error)?;
        if let Some(fresh_registry) = handle
            .block_on(load_postgres_durable_registry_in_transaction(
                &mut transaction,
            ))
            .map_err(persistence_error)?
        {
            guard
                .apply_durable_state(fresh_registry.durable_state())
                .map_err(|error| {
                    persistence_error(anyhow::anyhow!(
                        "failed to apply AVC Postgres registry state: {error}"
                    ))
                })?;
        }
        Some(transaction)
    } else {
        None
    };
    let rollback = guard.clone();
    let mut session = AllowAnchorSession::default();
    let result = match op(guard, &mut session) {
        Ok(result) => result,
        Err(error) => {
            *guard = rollback;
            if let Some(transaction) = transaction.take() {
                rollback_postgres_transaction(transaction);
            }
            return Err(error);
        }
    };
    let mut anchor_error = None;
    if let Err(error) = stage_allow_anchor_plans(state, guard, &mut session) {
        if !session.persist_removal {
            *guard = rollback;
            if let Some(transaction) = transaction.take() {
                rollback_postgres_transaction(transaction);
            }
            return Err(error);
        }
        anchor_error = Some(error);
    }
    if anchor_error.is_none() && session.postgres_pending {
        let planned = if let Some(registry_tx) = transaction.as_mut() {
            let handle = tokio::runtime::Handle::current();
            handle.block_on(stage_postgres_allow_anchors(
                state,
                guard,
                &mut session,
                registry_tx,
            ))
        } else {
            Err(exochain_finality_error(anyhow::anyhow!(
                "Postgres Allow anchor requires the open AVC registry transaction"
            )))
        };
        if let Err(error) = planned {
            if !session.persist_removal {
                *guard = rollback;
                if let Some(transaction) = transaction.take() {
                    rollback_postgres_transaction(transaction);
                }
                return Err(error);
            }
            anchor_error = Some(error);
        }
    }
    let result = if anchor_error.is_none() {
        match finish(&session, result) {
            Ok(value) => value,
            Err(error) => {
                discard_allow_finish_failure(state, guard, &mut session, transaction, &rollback)?;
                return Err(error);
            }
        }
    } else {
        result
    };
    commit_registry_with_allow_anchors(state, guard, &mut session, transaction, &rollback)?;
    if let Some(error) = anchor_error {
        return Err(error);
    }
    let mutated = guard.clone();
    match after_persist(result) {
        Ok(value) => Ok(value),
        Err(error) => {
            roll_back_registry_mutation(guard, rollback, mutated, &state.durability, true)?;
            Err(error)
        }
    }
}

async fn with_registry_allow_anchor_then<T, F, Finish, A>(
    state: Arc<AvcApiState>,
    op: F,
    finish: Finish,
    after_persist: A,
) -> ApiResult<T>
where
    T: Send + 'static,
    F: FnOnce(&mut InMemoryAvcRegistry, &mut AllowAnchorSession) -> ApiResult<T> + Send + 'static,
    Finish: FnOnce(&AllowAnchorSession, T) -> ApiResult<T> + Send + 'static,
    A: FnOnce(T) -> ApiResult<T> + Send + 'static,
{
    tokio::task::spawn_blocking(move || {
        let mut guard = state.registry.lock().map_err(|_| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                "AVC registry unavailable".into(),
            )
        })?;
        mutate_registry_with_allow_anchor(&state, &mut guard, op, finish, after_persist)
    })
    .await
    .map_err(|err| {
        tracing::error!(err = %err, "AVC registry task failed");
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            "AVC registry task failed".into(),
        )
    })?
}

fn attach_allow_anchor_commitment(
    session: &AllowAnchorSession,
    mut response: EmitReceiptResponse,
) -> EmitReceiptResponse {
    if let Some(commitment) = session.commitments.get(&response.receipt.receipt_id) {
        attach_exochain_finality(&mut response, Some(commitment.clone()));
    }
    response
}

fn allow_receipt_is_anchored(state: &AvcApiState, receipt: &AvcTrustReceipt) -> ApiResult<bool> {
    if receipt.decision != AvcDecision::Allow || !allow_anchor_required(state) {
        return Ok(true);
    }
    let Some(store) = &state.finality_store else {
        return Ok(false);
    };
    let node_hash = exochain_finality_node_hash(receipt).map_err(exochain_finality_error)?;
    let store = store.lock().map_err(|_| finality_store_lock_error())?;
    store
        .committed_height_for(&node_hash)
        .map(|height| height.is_some())
        .map_err(|error| exochain_finality_error(anyhow::anyhow!(error)))
}

fn reject_unanchored_allow_receipt(
    state: &AvcApiState,
    receipt: &AvcTrustReceipt,
) -> ApiResult<()> {
    if allow_receipt_is_anchored(state, receipt)? {
        return Ok(());
    }
    Err((
        StatusCode::SERVICE_UNAVAILABLE,
        "AVC Allow receipt is not anchored".into(),
    ))
}

fn map_avc_error(err: exo_avc::AvcError) -> ApiError {
    tracing::warn!(?err, "AVC operation rejected");
    match err {
        exo_avc::AvcError::EmptyField { .. }
        | exo_avc::AvcError::UnsupportedSchema { .. }
        | exo_avc::AvcError::UnsupportedProtocol { .. }
        | exo_avc::AvcError::BasisPointOutOfRange { .. }
        | exo_avc::AvcError::InvalidTimestamp { .. }
        | exo_avc::AvcError::DelegationWidens { .. }
        | exo_avc::AvcError::DelegationRejected { .. }
        | exo_avc::AvcError::InvalidInput { .. } => (StatusCode::BAD_REQUEST, err.to_string()),
        exo_avc::AvcError::Registry { .. } | exo_avc::AvcError::Serialization { .. } => {
            (StatusCode::INTERNAL_SERVER_ERROR, "AVC error".into())
        }
    }
}

fn summary_of(credential: &AutonomousVolitionCredential) -> ApiResult<AvcSummary> {
    let id = credential.id().map_err(map_avc_error)?;
    Ok(AvcSummary {
        credential_id: format!("{id}"),
        subject_did: credential.subject_did.to_string(),
        issuer_did: credential.issuer_did.to_string(),
        principal_did: credential.principal_did.to_string(),
    })
}

fn require_action(request: &AvcValidationRequest) -> ApiResult<&AvcActionRequest> {
    request.action.as_ref().ok_or((
        StatusCode::BAD_REQUEST,
        "receipt emission requires an action".into(),
    ))
}

fn action_name_objective(action_name: Option<&str>) -> Option<&str> {
    action_name.map(|name| match name.split_once('@') {
        Some((objective, _)) => objective,
        None => name,
    })
}

fn bind_submitted_action_name(
    evidence_action: &mut AvcActionRequest,
    submitted_request: &AvcValidationRequest,
) {
    let Some(submitted_action) = submitted_request.action.as_ref() else {
        return;
    };
    if action_name_objective(evidence_action.action_name.as_deref())
        != action_name_objective(submitted_action.action_name.as_deref())
    {
        return;
    }
    evidence_action
        .action_name
        .clone_from(&submitted_action.action_name);
}

fn require_matching_llm_usage_action(
    request: &AvcValidationRequest,
    expected_action: &AvcActionRequest,
) -> ApiResult<()> {
    let submitted_action = require_action(request)?;
    if submitted_action != expected_action {
        return Err((
            StatusCode::BAD_REQUEST,
            "LLM usage receipt validation action must match canonical evidence-derived action"
                .into(),
        ));
    }
    Ok(())
}

fn resolve_subject_public_key(
    registry: &InMemoryAvcRegistry,
    action: &AvcActionRequest,
    supplied_public_key: Option<PublicKey>,
) -> ApiResult<PublicKey> {
    if let Some(public_key) = registry.resolve_public_key(&action.actor_did) {
        return Ok(public_key);
    }

    let Some(public_key) = supplied_public_key else {
        return Err((
            StatusCode::UNAUTHORIZED,
            "subject public key is unresolved".into(),
        ));
    };
    let derived_did = crate::identity::did_from_public_key(&public_key).map_err(|err| {
        tracing::warn!(%err, "rejected AVC receipt action public key");
        (
            StatusCode::UNAUTHORIZED,
            "subject public key is not a valid did:exo actor key".into(),
        )
    })?;
    if derived_did != action.actor_did {
        return Err((
            StatusCode::UNAUTHORIZED,
            "subject public key does not match action actor DID".into(),
        ));
    }
    Ok(public_key)
}

fn resolve_did_public_key(
    registry: &InMemoryAvcRegistry,
    did: &Did,
    supplied_public_key: Option<PublicKey>,
    unresolved_message: &'static str,
    mismatch_message: &'static str,
) -> ApiResult<PublicKey> {
    if let Some(public_key) = registry.resolve_public_key(did) {
        return Ok(public_key);
    }

    let Some(public_key) = supplied_public_key else {
        return Err((StatusCode::UNAUTHORIZED, unresolved_message.into()));
    };
    let derived_did = crate::identity::did_from_public_key(&public_key).map_err(|err| {
        tracing::warn!(%err, "rejected AVC DID-bound public key");
        (StatusCode::UNAUTHORIZED, mismatch_message.into())
    })?;
    if &derived_did != did {
        return Err((StatusCode::UNAUTHORIZED, mismatch_message.into()));
    }
    Ok(public_key)
}

/// Verify the subject's action signature and return the verified
/// attestation, including the exact bytes the subject signed, so the
/// receipt can preserve it (issue #897).
fn verify_subject_action_signature(
    registry: &InMemoryAvcRegistry,
    request: &AvcValidationRequest,
    subject_signature: &Signature,
    subject_public_key: Option<PublicKey>,
) -> ApiResult<AvcSubjectAttestation> {
    if subject_signature.is_empty() {
        return Err((
            StatusCode::BAD_REQUEST,
            "subject action signature must not be empty".into(),
        ));
    }
    let action = require_action(request)?;
    let public_key = resolve_subject_public_key(registry, action, subject_public_key)?;
    let payload = avc_action_signature_payload(&request.credential, action, &request.now)
        .map_err(map_avc_error)?;
    if !crypto::verify(&payload, subject_signature, &public_key) {
        return Err((
            StatusCode::UNAUTHORIZED,
            "subject action signature is invalid".into(),
        ));
    }
    Ok(AvcSubjectAttestation {
        subject_did: action.actor_did.clone(),
        subject_public_key: public_key,
        subject_signature: subject_signature.clone(),
        validation_now: request.now,
        signed_bytes: payload,
    })
}

/// Refuse to issue an externally timestamped receipt whose subject-signed
/// time is later than the trusted receipt time: offline verification would
/// reject it. Local-clock receipts never pass offline verification, so the
/// check does not apply to them.
fn reject_subject_time_after_trusted_time(
    attestation: &AvcSubjectAttestation,
    trusted_now: Timestamp,
) -> ApiResult<()> {
    if attestation.validation_now > trusted_now {
        return Err((
            StatusCode::BAD_REQUEST,
            "subject action time is after the trusted receipt time".into(),
        ));
    }
    Ok(())
}

fn verify_llm_usage_evidence_signature(
    registry: &InMemoryAvcRegistry,
    envelope: &LlmUsageEvidenceEnvelope,
    adapter_signature: &Signature,
    adapter_public_key: Option<PublicKey>,
) -> ApiResult<()> {
    if adapter_signature.is_empty() {
        return Err((
            StatusCode::BAD_REQUEST,
            "LLM usage adapter signature must not be empty".into(),
        ));
    }
    let public_key = resolve_did_public_key(
        registry,
        &envelope.adapter_did,
        adapter_public_key,
        "LLM usage adapter public key is unresolved",
        "LLM usage adapter public key does not match adapter DID",
    )?;
    let payload = llm_usage_evidence_signature_payload(envelope).map_err(map_avc_error)?;
    if !crypto::verify(&payload, adapter_signature, &public_key) {
        return Err((
            StatusCode::UNAUTHORIZED,
            "LLM usage adapter signature is invalid".into(),
        ));
    }
    Ok(())
}

fn require_registered_credential(
    registry: &InMemoryAvcRegistry,
    request: &AvcValidationRequest,
) -> ApiResult<Hash256> {
    let credential_id = request.credential.id().map_err(map_avc_error)?;
    let registered = registry
        .get_credential(&credential_id)
        .ok_or((StatusCode::NOT_FOUND, "credential is not registered".into()))?;
    if registered != request.credential {
        return Err((
            StatusCode::BAD_REQUEST,
            "credential does not match registered AVC".into(),
        ));
    }
    Ok(credential_id)
}

fn prior_allow_replay_is_stable_denial(
    receipt: &AvcTrustReceipt,
    credential_id: Hash256,
    action_id: Hash256,
    action_commitment_hash: Hash256,
    expected_llm_usage_evidence_hash: Option<Hash256>,
    validation: &AvcValidationResult,
) -> bool {
    if validation.decision != AvcDecision::Deny || receipt.decision == validation.decision {
        return false;
    }
    if receipt.credential_id != credential_id
        || receipt.action_id != Some(action_id)
        || receipt.action_commitment_hash != Some(action_commitment_hash)
    {
        return false;
    }
    if expected_llm_usage_evidence_hash.is_some()
        && receipt.llm_usage_evidence_hash != expected_llm_usage_evidence_hash
    {
        return false;
    }
    validation
        .reason_codes
        .iter()
        .any(|reason| matches!(reason, AvcReasonCode::Revoked | AvcReasonCode::Expired))
}

fn store_receipt_idempotent(
    registry: &mut InMemoryAvcRegistry,
    receipt: AvcTrustReceipt,
    tree_heads: &TreeHeadRecorder,
) -> ApiResult<()> {
    let receipt_id = receipt.receipt_id;
    match registry.put_receipt(receipt.clone()) {
        Ok(()) => tree_heads.record(registry),
        Err(exo_avc::AvcError::Registry { .. })
            if registry.get_receipt(&receipt_id).as_ref() == Some(&receipt) =>
        {
            Ok(())
        }
        Err(err) => Err(map_avc_error(err)),
    }
}

fn validate_idempotent_receipt_hit(
    receipt: &AvcTrustReceipt,
    credential_id: Hash256,
    action_id: Hash256,
    action_commitment_hash: Hash256,
    expected_llm_usage_evidence_hash: Option<Hash256>,
    validation: &AvcValidationResult,
) -> ApiResult<()> {
    let validation_hash = hash_structured(validation)
        .map_err(exo_avc::AvcError::from)
        .map_err(map_avc_error)?;
    if receipt.credential_id == credential_id
        && receipt.action_id == Some(action_id)
        && receipt.action_commitment_hash == Some(action_commitment_hash)
        && receipt.llm_usage_evidence_hash == expected_llm_usage_evidence_hash
        && receipt.validation_hash == validation_hash
        && receipt.decision == validation.decision
        && receipt.reason_codes == validation.reason_codes
    {
        return Ok(());
    }

    if expected_llm_usage_evidence_hash.is_some()
        && receipt.credential_id == credential_id
        && receipt.action_id == Some(action_id)
        && receipt.action_commitment_hash == Some(action_commitment_hash)
        && receipt.llm_usage_evidence_hash != expected_llm_usage_evidence_hash
    {
        tracing::warn!(
            receipt_id = %receipt.receipt_id,
            stored_llm_usage_evidence_hash = ?receipt.llm_usage_evidence_hash,
            expected_llm_usage_evidence_hash = ?expected_llm_usage_evidence_hash,
            "AVC LYNK idempotency evidence conflict"
        );
        return Err((
            StatusCode::CONFLICT,
            "AVC LYNK idempotency evidence conflict".into(),
        ));
    }

    tracing::error!(
        receipt_id = %receipt.receipt_id,
        stored_credential_id = %receipt.credential_id,
        expected_credential_id = %credential_id,
        stored_action_id = ?receipt.action_id,
        expected_action_id = %action_id,
        action_commitment_hash = %action_commitment_hash,
        "AVC receipt action commitment conflict"
    );
    Err((
        StatusCode::INTERNAL_SERVER_ERROR,
        "AVC receipt action commitment conflict".into(),
    ))
}

// ---------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------

async fn handle_issue(
    State(state): State<Arc<AvcApiState>>,
    Json(payload): Json<IssueRequest>,
) -> ApiResult<Json<IssueResponse>> {
    let credential = payload.credential;
    let id = with_registry_blocking(state, true, move |registry| {
        registry.put_credential(credential).map_err(map_avc_error)
    })
    .await?;
    Ok(Json(IssueResponse {
        credential_id: format!("{id}"),
        status: "registered".into(),
    }))
}

async fn handle_validate(
    State(state): State<Arc<AvcApiState>>,
    Json(request): Json<AvcValidationRequest>,
) -> ApiResult<Json<AvcValidationResult>> {
    let result = with_registry_blocking(state, false, move |registry| {
        validate_avc(&request, registry).map_err(map_avc_error)
    })
    .await?;
    Ok(Json(result))
}

async fn handle_emit_receipt(
    State(state): State<Arc<AvcApiState>>,
    Json(submitted_receipt_request): Json<serde_json::Value>,
) -> ApiResult<Response> {
    let payload: EmitReceiptRequest = serde_json::from_value(submitted_receipt_request.clone())
        .map_err(|_| {
            (
                StatusCode::BAD_REQUEST,
                "AVC action receipt request is malformed".into(),
            )
        })?;
    let typed_request_shape = serde_json::to_value(&payload).map_err(|_| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            "AVC action request serialization failed".into(),
        )
    })?;
    reject_unknown_lynk_request_fields(&submitted_receipt_request, &typed_request_shape, "request")
        .map_err(|_| {
            (
                StatusCode::BAD_REQUEST,
                "AVC action receipt request contains an unknown field".into(),
            )
        })?;
    let validator_did = state.validator_did.clone();
    let tree_heads = state.tree_head_recorder();
    let receipt_signer = Arc::clone(&state.receipt_signer);
    let attestation_validator = validator_did.clone();
    let attestation_signer = Arc::clone(&receipt_signer);
    let submitted_request = payload.validation.clone();
    let action = require_action(&submitted_request)?;
    let action_id = action.action_id;
    let action_commitment_hash = avc_action_commitment_hash(
        &submitted_request.credential,
        action,
        &submitted_request.now,
    )
    .map_err(map_avc_error)?;
    let action_descriptor = AvcActionDescriptor::from_action(action);
    let action_descriptor_hash =
        avc_action_descriptor_hash(&action_descriptor).map_err(map_avc_error)?;
    let subject_signature = payload.subject_signature.clone();
    let subject_public_key = payload.subject_public_key;
    let preflight_request = submitted_request.clone();
    let preflight_signature = subject_signature.clone();
    let preflight = with_registry_blocking(Arc::clone(&state), false, move |registry| {
        let credential_id = require_registered_credential(registry, &preflight_request)?;
        verify_subject_action_signature(
            registry,
            &preflight_request,
            &preflight_signature,
            subject_public_key,
        )?;
        Ok((credential_id, registry.receipt_chain_head()))
    })
    .await?;
    let (credential_id, previous_receipt_hash) = preflight;
    let evidence_subject = AvcReceiptEvidenceSubject {
        credential_id,
        action_id,
        action_commitment_hash,
        action_descriptor_hash,
        previous_receipt_hash,
    };
    let timestamp_evidence = trusted_receipt_timestamp_evidence(&state, &evidence_subject).await?;
    let trusted_now = timestamp_evidence.trusted_now;
    let externally_timestamped = timestamp_evidence.external_timestamp_proof.is_some();
    let finality_store = state.finality_store.clone();
    let anchor_store = finality_store.clone();
    let anchor_signer = Arc::clone(&receipt_signer);
    let state_for_registry = Arc::clone(&state);
    let response = with_registry_allow_anchor_then(
        state_for_registry,
        move |registry, allow_anchors| {
            let credential_id = require_registered_credential(registry, &submitted_request)?;
            let subject_attestation = verify_subject_action_signature(
                registry,
                &submitted_request,
                &subject_signature,
                subject_public_key,
            )?;
            if externally_timestamped {
                reject_subject_time_after_trusted_time(&subject_attestation, trusted_now)?;
            }
            let mut validation_request = submitted_request;
            validation_request.now = trusted_now;
            let validation = validate_avc(&validation_request, registry).map_err(map_avc_error)?;
            if validation.decision != AvcDecision::Allow && validation.decision != AvcDecision::Deny
            {
                return Err((
                    StatusCode::FORBIDDEN,
                    format!("AVC validation denied: {:?}", validation.reason_codes),
                ));
            }
            if let Some(receipt) =
                registry.get_receipt_by_action_commitment(&action_commitment_hash)
            {
                if prior_allow_replay_is_stable_denial(
                    &receipt,
                    credential_id,
                    action_id,
                    action_commitment_hash,
                    None,
                    &validation,
                ) {
                    return Err((
                        StatusCode::FORBIDDEN,
                        format!("AVC validation denied: {:?}", validation.reason_codes),
                    ));
                }
                validate_idempotent_receipt_hit(
                    &receipt,
                    credential_id,
                    action_id,
                    action_commitment_hash,
                    None,
                    &validation,
                )?;
                allow_anchors.note_allow(receipt.clone(), true);
                return Ok(emit_receipt_response(receipt, validation));
            }
            if registry.receipt_chain_head() != previous_receipt_hash {
                return Err((
                    StatusCode::CONFLICT,
                    "AVC receipt chain advanced during external timestamp attestation".into(),
                ));
            }
            let receipt = create_trust_receipt_with_subject_attestation(
                &validation,
                Some(action_id),
                AvcTrustReceiptEvidence {
                    action_commitment_hash: Some(action_commitment_hash),
                    action_descriptor: Some(action_descriptor),
                    llm_usage_evidence_hash: None,
                    payment_evidence_hash: None,
                    previous_receipt_hash,
                    timestamp_provenance: Some(timestamp_evidence.provenance),
                    external_timestamp_proof: timestamp_evidence.external_timestamp_proof,
                },
                subject_attestation,
                validator_did.clone(),
                trusted_now,
                |bytes| (receipt_signer)(bytes),
            )
            .map_err(map_avc_error)?;
            store_receipt_idempotent(registry, receipt.clone(), &tree_heads)?;
            allow_anchors.note_allow(receipt.clone(), false);
            Ok(emit_receipt_response(receipt, validation))
        },
        move |session, response| {
            let mut response = attach_allow_anchor_commitment(session, response);
            if response.receipt.decision == AvcDecision::Allow
                && response.exochain_finality_hash.is_some()
                // Historical receipts remain readable/replayable after validator
                // rotation, but cannot acquire a fresh execution attestation
                // from an identity that did not issue the original receipt.
                && response.receipt.validator_did == attestation_validator
            {
                let bytes = receipt_response_attestation_payload(
                    &response,
                    &submitted_receipt_request,
                    &attestation_validator,
                    ACTION_RECEIPT_RESPONSE_ATTESTATION_DOMAIN,
                )
                .map_err(exochain_finality_error)?;
                response.action_response_attestation = Some(LynkReceiptResponseAttestation {
                    domain: ACTION_RECEIPT_RESPONSE_ATTESTATION_DOMAIN.to_owned(),
                    schema_version: AVC_SCHEMA_VERSION,
                    validator_did: attestation_validator.clone(),
                    signature: (attestation_signer)(&bytes),
                });
            }
            Ok(response)
        },
        move |mut response| {
            anchor_persisted_deny_receipt(&anchor_store, &anchor_signer, &mut response)?;
            Ok(response)
        },
    )
    .await?;
    if response.receipt.decision == AvcDecision::Allow
        && response.exochain_finality_hash.is_none()
        && allow_anchor_required(&state)
    {
        return Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            "AVC Allow receipt is not anchored".into(),
        ));
    }
    let mut response = response;
    attach_receipt_inclusion(&state, &mut response).await?;
    receipt_emission_http_response(response)
}

async fn handle_llm_usage_emit_receipt(
    State(state): State<Arc<AvcApiState>>,
    Json(submitted_receipt_request): Json<serde_json::Value>,
) -> ApiResult<Response> {
    let payload: LlmUsageReceiptEmitRequest =
        serde_json::from_value(submitted_receipt_request.clone()).map_err(|_error| {
            tracing::warn!("rejected malformed LYNK receipt request");
            (
                StatusCode::UNPROCESSABLE_ENTITY,
                "LYNK receipt request is malformed".into(),
            )
        })?;
    let typed_request_shape = serde_json::to_value(&payload).map_err(|_error| {
        tracing::error!("could not normalize parsed LYNK receipt request");
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            "LYNK receipt request normalization failed".into(),
        )
    })?;
    reject_unknown_lynk_request_fields(
        &submitted_receipt_request,
        &typed_request_shape,
        "request",
    )?;
    let validator_did = state.validator_did.clone();
    let tree_heads = state.tree_head_recorder();
    let receipt_signer = Arc::clone(&state.receipt_signer);
    let envelope = payload.llm_usage_evidence.clone();
    let llm_evidence_hash = llm_usage_evidence_hash(&envelope.evidence).map_err(map_avc_error)?;
    let mut evidence_action =
        avc_llm_usage_action_request(&envelope.evidence).map_err(map_avc_error)?;
    let submitted_request = payload.validation.clone();
    bind_submitted_action_name(&mut evidence_action, &submitted_request);
    require_matching_llm_usage_action(&submitted_request, &evidence_action)?;
    let action_id = evidence_action.action_id;
    let action_commitment_hash = avc_action_commitment_hash(
        &submitted_request.credential,
        &evidence_action,
        &submitted_request.now,
    )
    .map_err(map_avc_error)?;
    let action_descriptor = AvcActionDescriptor::from_action(&evidence_action);
    let action_descriptor_hash =
        avc_action_descriptor_hash(&action_descriptor).map_err(map_avc_error)?;
    let subject_signature = payload.subject_signature.clone();
    let subject_public_key = payload.subject_public_key;
    let adapter_signature = payload.adapter_signature.clone();
    let adapter_public_key = payload.adapter_public_key;
    let preflight_request = submitted_request.clone();
    let preflight_subject_signature = subject_signature.clone();
    let preflight_adapter_signature = adapter_signature.clone();
    let preflight_envelope = envelope.clone();
    let preflight = with_registry_blocking(Arc::clone(&state), false, move |registry| {
        let credential_id = require_registered_credential(registry, &preflight_request)?;
        verify_llm_usage_evidence_signature(
            registry,
            &preflight_envelope,
            &preflight_adapter_signature,
            adapter_public_key,
        )?;
        verify_subject_action_signature(
            registry,
            &preflight_request,
            &preflight_subject_signature,
            subject_public_key,
        )?;
        Ok((credential_id, registry.receipt_chain_head()))
    })
    .await?;
    let (credential_id, previous_receipt_hash) = preflight;
    let evidence_subject = AvcReceiptEvidenceSubject {
        credential_id,
        action_id,
        action_commitment_hash,
        action_descriptor_hash,
        previous_receipt_hash,
    };
    let timestamp_evidence = trusted_receipt_timestamp_evidence(&state, &evidence_subject).await?;
    let trusted_now = timestamp_evidence.trusted_now;
    let externally_timestamped = timestamp_evidence.external_timestamp_proof.is_some();
    let finality_store = state.finality_store.clone();
    let anchor_store = finality_store.clone();
    let anchor_signer = Arc::clone(&receipt_signer);
    let lynk_request = submitted_receipt_request.clone();
    let lynk_validator = validator_did.clone();
    let lynk_signer = Arc::clone(&receipt_signer);
    let lynk_state = Arc::clone(&state);
    let state_for_registry = Arc::clone(&state);
    let response = with_registry_allow_anchor_then(
        state_for_registry,
        move |registry, allow_anchors| {
            let credential_id = require_registered_credential(registry, &submitted_request)?;
            verify_llm_usage_evidence_signature(
                registry,
                &envelope,
                &adapter_signature,
                adapter_public_key,
            )?;
            let subject_attestation = verify_subject_action_signature(
                registry,
                &submitted_request,
                &subject_signature,
                subject_public_key,
            )?;
            if externally_timestamped {
                reject_subject_time_after_trusted_time(&subject_attestation, trusted_now)?;
            }
            let mut validation_request = submitted_request;
            validation_request.now = trusted_now;
            let validation = validate_avc(&validation_request, registry).map_err(map_avc_error)?;
            if validation.decision != AvcDecision::Allow && validation.decision != AvcDecision::Deny
            {
                return Err((
                    StatusCode::FORBIDDEN,
                    format!("AVC validation denied: {:?}", validation.reason_codes),
                ));
            }
            if let Some(receipt) =
                registry.get_receipt_by_action_commitment(&action_commitment_hash)
            {
                if prior_allow_replay_is_stable_denial(
                    &receipt,
                    credential_id,
                    action_id,
                    action_commitment_hash,
                    Some(llm_evidence_hash),
                    &validation,
                ) {
                    return Err((
                        StatusCode::FORBIDDEN,
                        format!("AVC validation denied: {:?}", validation.reason_codes),
                    ));
                }
                validate_idempotent_receipt_hit(
                    &receipt,
                    credential_id,
                    action_id,
                    action_commitment_hash,
                    Some(llm_evidence_hash),
                    &validation,
                )?;
                allow_anchors.note_allow(receipt.clone(), true);
                return Ok(emit_receipt_response(receipt, validation));
            }
            if registry.receipt_chain_head() != previous_receipt_hash {
                return Err((
                    StatusCode::CONFLICT,
                    "AVC receipt chain advanced during external timestamp attestation".into(),
                ));
            }
            let receipt = create_trust_receipt_with_subject_attestation(
                &validation,
                Some(action_id),
                AvcTrustReceiptEvidence {
                    action_commitment_hash: Some(action_commitment_hash),
                    action_descriptor: Some(action_descriptor),
                    llm_usage_evidence_hash: Some(llm_evidence_hash),
                    payment_evidence_hash: None,
                    previous_receipt_hash,
                    timestamp_provenance: Some(timestamp_evidence.provenance),
                    external_timestamp_proof: timestamp_evidence.external_timestamp_proof,
                },
                subject_attestation,
                validator_did.clone(),
                trusted_now,
                |bytes| (receipt_signer)(bytes),
            )
            .map_err(map_avc_error)?;
            store_receipt_idempotent(registry, receipt.clone(), &tree_heads)?;
            allow_anchors.note_allow(receipt.clone(), false);
            Ok(emit_receipt_response(receipt, validation))
        },
        move |session, response| {
            let mut response = attach_allow_anchor_commitment(session, response);
            if response.receipt.decision == AvcDecision::Allow
                && response.exochain_finality_hash.is_some()
            {
                if consume_lynk_attestation_fault(&lynk_state) {
                    return Err((
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "AVC LYNK response attestation failed".into(),
                    ));
                }
                attach_lynk_receipt_response_attestation(
                    &mut response,
                    &lynk_request,
                    &lynk_validator,
                    &lynk_signer,
                )
                .map_err(exochain_finality_error)?;
            }
            Ok(response)
        },
        move |mut response| {
            anchor_persisted_deny_receipt(&anchor_store, &anchor_signer, &mut response)?;
            Ok(response)
        },
    )
    .await?;
    if response.receipt.decision == AvcDecision::Allow
        && response.exochain_finality_hash.is_none()
        && allow_anchor_required(&state)
    {
        return Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            "AVC Allow receipt is not anchored".into(),
        ));
    }
    let mut response = response;
    attach_receipt_inclusion(&state, &mut response).await?;
    receipt_emission_http_response(response)
}

#[derive(Clone)]
struct PublicOutputAuthorizationRequestParts {
    credential_id: Hash256,
    subject: String,
    audience: String,
    evidence_hash: Hash256,
    idempotency_key_hash: Hash256,
    expires_at: Timestamp,
    validator_did: Did,
    receipt_signer: AvcReceiptSigner,
    tree_heads: TreeHeadRecorder,
}

struct PublicOutputExternalMintPlan {
    credential: AutonomousVolitionCredential,
    action: AvcActionRequest,
    previous_receipt_hash: Option<Hash256>,
}

struct PublicOutputStoredReceipt {
    credential: AutonomousVolitionCredential,
    action: AvcActionRequest,
    action_commitment_hash: Hash256,
    previous_receipt_hash: Option<Hash256>,
    issued_at: Timestamp,
    provenance: AvcReceiptTimestampProvenance,
    external_timestamp_proof: Option<AvcReceiptExternalTimestampProof>,
}

enum PublicOutputExternalTimestampGate {
    Replayed(Box<LivesafePublicAdapterOutputAuthorizationEnvelope>),
    Mint(Box<PublicOutputExternalMintPlan>),
}

fn public_output_local_clock_refusal() -> ApiError {
    (
        StatusCode::SERVICE_UNAVAILABLE,
        format!(
            "public output authorization refused a local-clock receipt because {AVC_REQUIRE_EXTERNAL_TIMESTAMP_AUTHORITY_ENV} requires an external timestamp authority"
        ),
    )
}

fn public_output_stored_receipt_without_external_proof_refusal() -> ApiError {
    (
        StatusCode::SERVICE_UNAVAILABLE,
        format!(
            "public output authorization refused a stored receipt with no external timestamp proof because {AVC_REQUIRE_EXTERNAL_TIMESTAMP_AUTHORITY_ENV} requires an external timestamp authority"
        ),
    )
}

fn public_output_external_timestamp_mismatch_refusal() -> ApiError {
    (
        StatusCode::SERVICE_UNAVAILABLE,
        format!(
            "public output authorization refused to store a receipt because the external timestamp authority did not repeat the issued time required by {AVC_REQUIRE_EXTERNAL_TIMESTAMP_AUTHORITY_ENV}"
        ),
    )
}

fn public_output_credential_changed_during_timestamp_attestation() -> ApiError {
    (
        StatusCode::CONFLICT,
        "public output authorization credential changed during external timestamp attestation"
            .into(),
    )
}

fn predetermined_external_timestamp_issued_at(
    source: &AvcReceiptExternalTimestampSource,
) -> Option<Timestamp> {
    match source {
        AvcReceiptExternalTimestampSource::Unconfigured
        | AvcReceiptExternalTimestampSource::HttpJson { .. }
        | AvcReceiptExternalTimestampSource::Rfc3161 { .. } => None,
        #[cfg(test)]
        AvcReceiptExternalTimestampSource::Fixed { issued_at, .. } => Some(*issued_at),
        #[cfg(test)]
        AvcReceiptExternalTimestampSource::FixedRfc3161 { issued_at, .. } => Some(*issued_at),
    }
}

fn load_public_output_credential(
    registry: &InMemoryAvcRegistry,
    credential_id: &Hash256,
) -> ApiResult<AutonomousVolitionCredential> {
    registry.get_credential(credential_id).ok_or((
        StatusCode::NOT_FOUND,
        "public output authorization credential is not registered".into(),
    ))
}

fn public_output_action(
    credential: &AutonomousVolitionCredential,
    parts: &PublicOutputAuthorizationRequestParts,
) -> ApiResult<AvcActionRequest> {
    livesafe_public_adapter_output_authorization_action_request(
        credential,
        &parts.subject,
        &parts.audience,
        parts.evidence_hash,
        parts.idempotency_key_hash,
        &parts.expires_at,
    )
    .map_err(map_avc_error)
}

fn public_output_action_commitment(
    credential: &AutonomousVolitionCredential,
    parts: &PublicOutputAuthorizationRequestParts,
    issued_at: &Timestamp,
) -> ApiResult<Hash256> {
    livesafe_public_adapter_output_authorization_action_commitment_hash(
        credential,
        &parts.subject,
        &parts.audience,
        parts.evidence_hash,
        parts.idempotency_key_hash,
        issued_at,
        &parts.expires_at,
    )
    .map_err(map_avc_error)
}

fn public_output_evidence_subject(
    credential_id: Hash256,
    action: &AvcActionRequest,
    action_commitment_hash: Hash256,
    previous_receipt_hash: Option<Hash256>,
) -> ApiResult<AvcReceiptEvidenceSubject> {
    let action_descriptor = AvcActionDescriptor::from_action(action);
    let action_descriptor_hash =
        avc_action_descriptor_hash(&action_descriptor).map_err(map_avc_error)?;
    Ok(AvcReceiptEvidenceSubject {
        credential_id,
        action_id: action.action_id,
        action_commitment_hash,
        action_descriptor_hash,
        previous_receipt_hash,
    })
}

fn replay_stored_public_output_authorization(
    registry: &InMemoryAvcRegistry,
    require_external_timestamp: bool,
    credential: &AutonomousVolitionCredential,
    parts: &PublicOutputAuthorizationRequestParts,
) -> ApiResult<Option<LivesafePublicAdapterOutputAuthorizationEnvelope>> {
    let Some(existing) = registry.get_receipt_by_action_id(&parts.idempotency_key_hash) else {
        return Ok(None);
    };
    let Some(action_commitment_hash) = existing.action_commitment_hash else {
        return Err((
            StatusCode::CONFLICT,
            "public output authorization idempotency key conflict".into(),
        ));
    };
    let current_commitment =
        public_output_action_commitment(credential, parts, &existing.created_at)?;
    let prior_commitment =
        livesafe_public_adapter_output_authorization_prior_action_commitment_hash(
            credential,
            &parts.subject,
            &parts.audience,
            parts.evidence_hash,
            parts.idempotency_key_hash,
            &existing.created_at,
            &parts.expires_at,
        )
        .map_err(map_avc_error)?;
    if existing.credential_id != parts.credential_id
        || (action_commitment_hash != current_commitment
            && action_commitment_hash != prior_commitment)
    {
        return Err((
            StatusCode::CONFLICT,
            "public output authorization idempotency key conflict".into(),
        ));
    }
    if require_external_timestamp && existing.external_timestamp_proof.is_none() {
        return Err(public_output_stored_receipt_without_external_proof_refusal());
    }
    let draft = LivesafePublicAdapterOutputAuthorizationDraft {
        credential: credential.clone(),
        subject: parts.subject.clone(),
        audience: parts.audience.clone(),
        evidence_hash: parts.evidence_hash,
        credential_id: Some(parts.credential_id),
        receipt_id: existing.receipt_id,
        action_commitment_hash,
        idempotency_key_hash: parts.idempotency_key_hash,
        issued_at: existing.created_at,
        expires_at: parts.expires_at,
        signer_did: parts.validator_did.clone(),
    };
    mint_livesafe_public_adapter_output_authorization_proof(draft, registry, |bytes| {
        (parts.receipt_signer)(bytes)
    })
    .map(Some)
    .map_err(map_avc_error)
}

fn mint_stored_public_output_authorization(
    registry: &mut InMemoryAvcRegistry,
    parts: &PublicOutputAuthorizationRequestParts,
    stored: PublicOutputStoredReceipt,
) -> ApiResult<LivesafePublicAdapterOutputAuthorizationEnvelope> {
    let action_descriptor = AvcActionDescriptor::from_action(&stored.action);
    let pre_receipt_draft = LivesafePublicAdapterOutputAuthorizationDraft {
        credential: stored.credential,
        subject: parts.subject.clone(),
        audience: parts.audience.clone(),
        evidence_hash: parts.evidence_hash,
        credential_id: Some(parts.credential_id),
        receipt_id: Hash256::ZERO,
        action_commitment_hash: stored.action_commitment_hash,
        idempotency_key_hash: parts.idempotency_key_hash,
        issued_at: stored.issued_at,
        expires_at: parts.expires_at,
        signer_did: parts.validator_did.clone(),
    };
    let validation =
        validate_livesafe_public_adapter_output_authorization(&pre_receipt_draft, registry)
            .map_err(map_avc_error)?;
    let receipt = create_trust_receipt_with_evidence(
        &validation,
        Some(stored.action.action_id),
        AvcTrustReceiptEvidence {
            action_commitment_hash: Some(stored.action_commitment_hash),
            action_descriptor: Some(action_descriptor),
            llm_usage_evidence_hash: None,
            payment_evidence_hash: None,
            previous_receipt_hash: stored.previous_receipt_hash,
            timestamp_provenance: Some(stored.provenance),
            external_timestamp_proof: stored.external_timestamp_proof,
        },
        parts.validator_did.clone(),
        stored.issued_at,
        |bytes| (parts.receipt_signer)(bytes),
    )
    .map_err(map_avc_error)?;
    store_receipt_idempotent(registry, receipt.clone(), &parts.tree_heads)?;
    let draft = LivesafePublicAdapterOutputAuthorizationDraft {
        receipt_id: receipt.receipt_id,
        ..pre_receipt_draft
    };
    mint_livesafe_public_adapter_output_authorization_proof(draft, registry, |bytes| {
        (parts.receipt_signer)(bytes)
    })
    .map_err(map_avc_error)
}

async fn public_output_timestamp_evidence_for_issued_at(
    state: &AvcApiState,
    parts: &PublicOutputAuthorizationRequestParts,
    plan: &PublicOutputExternalMintPlan,
    issued_at: Timestamp,
) -> ApiResult<AvcReceiptTimestampEvidence> {
    let action_commitment_hash =
        public_output_action_commitment(&plan.credential, parts, &issued_at)?;
    let evidence_subject = public_output_evidence_subject(
        parts.credential_id,
        &plan.action,
        action_commitment_hash,
        plan.previous_receipt_hash,
    )?;
    trusted_receipt_timestamp_evidence(state, &evidence_subject).await
}

async fn public_output_required_timestamp_evidence(
    state: &AvcApiState,
    parts: &PublicOutputAuthorizationRequestParts,
    plan: &PublicOutputExternalMintPlan,
) -> ApiResult<AvcReceiptTimestampEvidence> {
    if matches!(
        state.external_timestamp_source,
        AvcReceiptExternalTimestampSource::Unconfigured
    ) {
        return Err(public_output_local_clock_refusal());
    }
    let issued_at =
        match predetermined_external_timestamp_issued_at(&state.external_timestamp_source) {
            Some(issued_at) => issued_at,
            None => {
                public_output_timestamp_evidence_for_issued_at(
                    state,
                    parts,
                    plan,
                    Timestamp::new(0, 0),
                )
                .await?
                .trusted_now
            }
        };
    let evidence =
        public_output_timestamp_evidence_for_issued_at(state, parts, plan, issued_at).await?;
    let action_commitment_hash =
        public_output_action_commitment(&plan.credential, parts, &issued_at)?;
    let evidence_subject = public_output_evidence_subject(
        parts.credential_id,
        &plan.action,
        action_commitment_hash,
        plan.previous_receipt_hash,
    )?;
    let evidence_subject_hash = evidence_subject.hash().map_err(map_avc_error)?;
    let proof_covers_commitment = evidence
        .external_timestamp_proof
        .as_ref()
        .is_some_and(|proof| {
            evidence.trusted_now == issued_at
                && evidence.provenance == AvcReceiptTimestampProvenance::ExternalTimestampAuthority
                && proof.issued_at == issued_at
                && proof.subject_hash == evidence_subject_hash
        });
    if !proof_covers_commitment {
        return Err(public_output_external_timestamp_mismatch_refusal());
    }
    Ok(evidence)
}

async fn prepare_public_output_external_timestamp_gate(
    state: Arc<AvcApiState>,
    parts: PublicOutputAuthorizationRequestParts,
) -> ApiResult<PublicOutputExternalTimestampGate> {
    let source_unconfigured = matches!(
        state.external_timestamp_source,
        AvcReceiptExternalTimestampSource::Unconfigured
    );
    with_registry_blocking(state, false, move |registry| {
        let credential = load_public_output_credential(registry, &parts.credential_id)?;
        let action = public_output_action(&credential, &parts)?;
        if let Some(envelope) =
            replay_stored_public_output_authorization(registry, true, &credential, &parts)?
        {
            return Ok(PublicOutputExternalTimestampGate::Replayed(Box::new(
                envelope,
            )));
        }
        if source_unconfigured {
            return Err(public_output_local_clock_refusal());
        }
        Ok(PublicOutputExternalTimestampGate::Mint(Box::new(
            PublicOutputExternalMintPlan {
                credential,
                action,
                previous_receipt_hash: registry.receipt_chain_head(),
            },
        )))
    })
    .await
}

async fn store_public_output_with_external_timestamp(
    state: Arc<AvcApiState>,
    parts: PublicOutputAuthorizationRequestParts,
    plan: PublicOutputExternalMintPlan,
    evidence: AvcReceiptTimestampEvidence,
) -> ApiResult<LivesafePublicAdapterOutputAuthorizationEnvelope> {
    let issued_at = evidence.trusted_now;
    let timestamped_commitment =
        public_output_action_commitment(&plan.credential, &parts, &issued_at)?;
    let evidence_subject = public_output_evidence_subject(
        parts.credential_id,
        &plan.action,
        timestamped_commitment,
        plan.previous_receipt_hash,
    )?;
    let evidence_subject_hash = evidence_subject.hash().map_err(map_avc_error)?;
    let Some(proof) = evidence.external_timestamp_proof else {
        return Err(public_output_external_timestamp_mismatch_refusal());
    };
    if evidence.provenance != AvcReceiptTimestampProvenance::ExternalTimestampAuthority
        || proof.issued_at != issued_at
        || proof.subject_hash != evidence_subject_hash
    {
        return Err(public_output_external_timestamp_mismatch_refusal());
    }
    let previous_receipt_hash = plan.previous_receipt_hash;
    let timestamped_credential = plan.credential;
    let action = plan.action;
    let provenance = evidence.provenance;
    with_registry_allow_anchor_then(
        state,
        move |registry, allow_anchors| {
            let credential = load_public_output_credential(registry, &parts.credential_id)?;
            if credential != timestamped_credential {
                return Err(public_output_credential_changed_during_timestamp_attestation());
            }
            if let Some(envelope) =
                replay_stored_public_output_authorization(registry, true, &credential, &parts)?
            {
                note_stored_public_output_allow(
                    registry,
                    allow_anchors,
                    &parts.idempotency_key_hash,
                    true,
                );
                return Ok(envelope);
            }
            if registry.receipt_chain_head() != previous_receipt_hash {
                return Err((
                    StatusCode::CONFLICT,
                    "AVC receipt chain advanced during external timestamp attestation".into(),
                ));
            }
            let action_commitment_hash =
                public_output_action_commitment(&credential, &parts, &issued_at)?;
            if action_commitment_hash != timestamped_commitment {
                return Err(public_output_credential_changed_during_timestamp_attestation());
            }
            let envelope = mint_stored_public_output_authorization(
                registry,
                &parts,
                PublicOutputStoredReceipt {
                    credential,
                    action,
                    action_commitment_hash,
                    previous_receipt_hash,
                    issued_at,
                    provenance,
                    external_timestamp_proof: Some(proof),
                },
            )?;
            note_stored_public_output_allow(
                registry,
                allow_anchors,
                &parts.idempotency_key_hash,
                false,
            );
            Ok(envelope)
        },
        |_session, envelope| Ok(envelope),
        Ok,
    )
    .await
}

fn note_stored_public_output_allow(
    registry: &InMemoryAvcRegistry,
    session: &mut AllowAnchorSession,
    idempotency_key_hash: &Hash256,
    already_stored: bool,
) {
    if let Some(receipt) = registry.get_receipt_by_action_id(idempotency_key_hash) {
        session.note_allow(receipt, already_stored);
    }
}

async fn republish_anchored_public_output(
    state: Arc<AvcApiState>,
    parts: PublicOutputAuthorizationRequestParts,
) -> ApiResult<LivesafePublicAdapterOutputAuthorizationEnvelope> {
    with_registry_allow_anchor_then(
        state,
        move |registry, allow_anchors| {
            let credential = load_public_output_credential(registry, &parts.credential_id)?;
            let Some(envelope) =
                replay_stored_public_output_authorization(registry, true, &credential, &parts)?
            else {
                return Err((
                    StatusCode::CONFLICT,
                    "public output authorization idempotency key conflict".into(),
                ));
            };
            note_stored_public_output_allow(
                registry,
                allow_anchors,
                &parts.idempotency_key_hash,
                true,
            );
            Ok(envelope)
        },
        |_session, envelope| Ok(envelope),
        Ok,
    )
    .await
}

async fn authorize_public_output_with_required_external_timestamp(
    state: Arc<AvcApiState>,
    parts: PublicOutputAuthorizationRequestParts,
) -> ApiResult<LivesafePublicAdapterOutputAuthorizationEnvelope> {
    let gate =
        prepare_public_output_external_timestamp_gate(Arc::clone(&state), parts.clone()).await?;
    let plan = match gate {
        PublicOutputExternalTimestampGate::Replayed(prepared) => {
            drop(prepared);
            return republish_anchored_public_output(state, parts).await;
        }
        PublicOutputExternalTimestampGate::Mint(plan) => *plan,
    };
    let evidence = public_output_required_timestamp_evidence(&state, &parts, &plan).await?;
    store_public_output_with_external_timestamp(state, parts, plan, evidence).await
}

async fn authorize_public_output_from_local_clock(
    state: Arc<AvcApiState>,
    parts: PublicOutputAuthorizationRequestParts,
) -> ApiResult<LivesafePublicAdapterOutputAuthorizationEnvelope> {
    let state_for_clock = Arc::clone(&state);
    with_registry_allow_anchor_then(
        state,
        move |registry, allow_anchors| {
            let credential = load_public_output_credential(registry, &parts.credential_id)?;
            let action = public_output_action(&credential, &parts)?;
            if let Some(envelope) =
                replay_stored_public_output_authorization(registry, false, &credential, &parts)?
            {
                note_stored_public_output_allow(
                    registry,
                    allow_anchors,
                    &parts.idempotency_key_hash,
                    true,
                );
                return Ok(envelope);
            }
            let issued_at =
                trusted_local_hlc_timestamp(&state_for_clock).map_err(local_hlc_timestamp_error)?;
            let action_commitment_hash =
                public_output_action_commitment(&credential, &parts, &issued_at)?;
            let previous_receipt_hash = registry.receipt_chain_head();
            let envelope = mint_stored_public_output_authorization(
                registry,
                &parts,
                PublicOutputStoredReceipt {
                    credential,
                    action,
                    action_commitment_hash,
                    previous_receipt_hash,
                    issued_at,
                    provenance: AvcReceiptTimestampProvenance::LocalHybridLogicalClock,
                    external_timestamp_proof: None,
                },
            )?;
            note_stored_public_output_allow(
                registry,
                allow_anchors,
                &parts.idempotency_key_hash,
                false,
            );
            Ok(envelope)
        },
        |_session, envelope| Ok(envelope),
        Ok,
    )
    .await
}

async fn handle_public_output_authorization(
    State(state): State<Arc<AvcApiState>>,
    Json(payload): Json<PublicOutputAuthorizationRequest>,
) -> ApiResult<Json<LivesafePublicAdapterOutputAuthorizationEnvelope>> {
    let parts = PublicOutputAuthorizationRequestParts {
        credential_id: payload.credential_id,
        subject: payload.subject,
        audience: payload.audience,
        evidence_hash: payload.evidence_hash,
        idempotency_key_hash: livesafe_public_adapter_output_authorization_idempotency_hash(
            &payload.idempotency_key,
        )
        .map_err(map_avc_error)?,
        expires_at: payload.expires_at,
        validator_did: state.validator_did.clone(),
        receipt_signer: Arc::clone(&state.receipt_signer),
        tree_heads: state.tree_head_recorder(),
    };
    let envelope = if state.require_external_timestamp {
        authorize_public_output_with_required_external_timestamp(state, parts).await?
    } else {
        authorize_public_output_from_local_clock(state, parts).await?
    };
    Ok(Json(envelope))
}

async fn handle_get_receipt(
    State(state): State<Arc<AvcApiState>>,
    Path(id): Path<String>,
) -> ApiResult<Json<AvcTrustReceipt>> {
    let hash = parse_hash(&id)?;
    let receipt = with_registry_blocking(Arc::clone(&state), false, move |registry| {
        registry
            .get_receipt(&hash)
            .ok_or((StatusCode::NOT_FOUND, "receipt not found".into()))
    })
    .await?;
    reject_unanchored_allow_receipt(&state, &receipt)?;
    Ok(Json(receipt))
}

async fn handle_get_receipt_proof(
    State(state): State<Arc<AvcApiState>>,
    Path(id): Path<String>,
) -> ApiResult<Json<ReceiptProofResponse>> {
    let hash = parse_hash(&id)?;
    let proof_state = Arc::clone(&state);
    let (receipt, inclusion_proof) =
        with_registry_read_blocking(Arc::clone(&state), move |registry| {
            let receipt = registry
                .get_receipt(&hash)
                .ok_or((StatusCode::NOT_FOUND, "receipt not found".into()))?;
            let proof =
                receipt_inclusion_proof(&proof_state, registry, &hash).map_err(|error| {
                    tracing::error!(err = %error, "AVC receipt inclusion proof failed");
                    (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "AVC receipt inclusion proof failed".into(),
                    )
                })?;
            Ok((receipt, proof))
        })
        .await?;
    reject_unanchored_allow_receipt(&state, &receipt)?;
    Ok(Json(ReceiptProofResponse {
        receipt,
        inclusion_proof,
    }))
}

async fn handle_list_receipts(
    State(state): State<Arc<AvcApiState>>,
    Query(query): Query<ListAvcReceiptsQuery>,
) -> ApiResult<Json<ListAvcReceiptsResponse>> {
    let actor = query.actor.ok_or((
        StatusCode::BAD_REQUEST,
        "actor query parameter is required".into(),
    ))?;
    let did = parse_did(&actor)?;
    let did_for_response = did.to_string();
    let did_for_lookup = did.clone();
    let limit = avc_receipt_list_limit(query.limit);
    let receipts = with_registry_blocking(Arc::clone(&state), false, move |registry| {
        Ok(registry.list_receipts_for_subject(&did_for_lookup, usize::MAX))
    })
    .await?;
    let mut anchored = Vec::new();
    for receipt in receipts {
        if allow_receipt_is_anchored(&state, &receipt)? {
            anchored.push(receipt);
            if anchored.len() == limit {
                break;
            }
        }
    }
    Ok(Json(ListAvcReceiptsResponse {
        did: did_for_response,
        receipts: anchored,
    }))
}

async fn handle_protocol_info(
    Query(query): Query<AvcProtocolQuery>,
) -> ApiResult<Json<AvcProtocolInfo>> {
    if query.protocol_version.is_none() {
        tracing::info!(
            protocol_version = AVC_PROTOCOL_VERSION,
            "served legacy AVC protocol discovery without explicit requested version"
        );
    }
    require_supported_avc_protocol_version(query.protocol_version).map_err(map_avc_error)?;
    Ok(Json(avc_protocol_info()))
}

fn draft_from_credential(credential: &AutonomousVolitionCredential) -> AvcDraft {
    AvcDraft {
        schema_version: credential.schema_version,
        issuer_did: credential.issuer_did.clone(),
        principal_did: credential.principal_did.clone(),
        subject_did: credential.subject_did.clone(),
        holder_did: credential.holder_did.clone(),
        subject_kind: credential.subject_kind.clone(),
        created_at: credential.created_at,
        expires_at: credential.expires_at,
        delegated_intent: credential.delegated_intent.clone(),
        authority_scope: credential.authority_scope.clone(),
        constraints: credential.constraints.clone(),
        authority_chain: credential.authority_chain.clone(),
        consent_refs: credential.consent_refs.clone(),
        policy_refs: credential.policy_refs.clone(),
        parent_avc_id: credential.parent_avc_id,
    }
}

fn delegation_rejected(reason: String) -> ApiError {
    map_avc_error(exo_avc::AvcError::DelegationRejected { reason })
}

fn register_delegated_child(
    registry: &mut InMemoryAvcRegistry,
    parent_id: Hash256,
    child: AutonomousVolitionCredential,
    now: Timestamp,
) -> ApiResult<Hash256> {
    let Some(parent) = registry.get_credential(&parent_id) else {
        return Err(delegation_rejected(format!(
            "parent credential {parent_id} is not registered"
        )));
    };
    if registry.is_revoked(&parent_id) {
        return Err(delegation_rejected(format!(
            "parent credential {parent_id} is revoked"
        )));
    }
    if let Some(expires_at) = parent.expires_at
        && expires_at <= now
    {
        return Err(delegation_rejected(format!(
            "parent credential {parent_id} is expired"
        )));
    }
    if child.parent_avc_id != Some(parent_id) {
        return Err(delegation_rejected(
            "child parent_avc_id does not match parent_credential_id".into(),
        ));
    }
    let child_signature = child.signature.clone();
    let draft = draft_from_credential(&child);
    let issued = delegate_avc(&parent, draft, |_| child_signature).map_err(map_avc_error)?;
    if issued != child {
        return Err(delegation_rejected(
            "submitted child does not match the narrowed credential".into(),
        ));
    }
    registry.put_credential(issued).map_err(map_avc_error)
}

async fn handle_delegate(
    State(state): State<Arc<AvcApiState>>,
    Json(payload): Json<DelegateRequest>,
) -> ApiResult<Json<DelegateResponse>> {
    let parent_id = parse_hash(&payload.parent_credential_id)?;
    let child = payload.child_credential;
    let now = trusted_local_hlc_timestamp(&state).map_err(local_hlc_timestamp_error)?;
    let parent_label = format!("{parent_id}");
    let id = with_registry_blocking(state, true, move |registry| {
        register_delegated_child(registry, parent_id, child, now)
    })
    .await?;
    Ok(Json(DelegateResponse {
        credential_id: format!("{id}"),
        parent_avc_id: Some(parent_label),
        status: "registered".into(),
    }))
}

async fn handle_revoke(
    State(state): State<Arc<AvcApiState>>,
    Json(payload): Json<RevokeRequest>,
) -> ApiResult<Json<RevokeResponse>> {
    let revocation = payload.revocation;
    let id = revocation.credential_id;
    with_registry_blocking(state, true, move |registry| {
        registry.put_revocation(revocation).map_err(map_avc_error)
    })
    .await?;
    Ok(Json(RevokeResponse {
        credential_id: format!("{id}"),
        status: "revoked".into(),
    }))
}

/// Verify that `chain` is a genuine, cryptographically-valid
/// `exo-authority` DelegationRegistry chain rooted at `state.validator_did`
/// that grants `Permission::Govern` to its leaf delegate, per the D3
/// one-authority-model rule.
///
/// Three independent checks all must pass, and none is satisfied by shape
/// alone:
///
/// 1. The chain's root must be this node's own `validator_did`.
/// 2. `state.authority` — this node's own `exo-authority` DelegationRegistry
///    (the single authority species per D3) — must have an actively granted
///    chain from that root to the issuer DID being registered (`find_chain`). A
///    syntactically valid, self-signed chain the caller fabricates out of
///    band, without ever having been granted a delegation by this node,
///    is rejected here even if its signatures independently verify.
/// 3. That registered chain must cryptographically verify
///    (`exo_authority::chain::verify_chain`, real Ed25519 verification over
///    every link, resolved against the AVC registry's own trusted-key
///    resolution) and must grant `Permission::Govern` at every link
///    (`exo_authority::chain::has_permission`).
fn verify_issuer_registration_authority(
    state: &AvcApiState,
    chain: &exo_authority::AuthorityChain,
) -> ApiResult<()> {
    let Some(root) = chain.root() else {
        return Err((
            StatusCode::FORBIDDEN,
            "issuer registration authority chain is empty".into(),
        ));
    };
    if root != &state.validator_did {
        return Err((
            StatusCode::FORBIDDEN,
            "issuer registration authority chain is not rooted at this node's validator DID".into(),
        ));
    }
    let Some(leaf) = chain.leaf() else {
        return Err((
            StatusCode::FORBIDDEN,
            "issuer registration authority chain has no leaf delegate".into(),
        ));
    };

    let authority = state.authority.lock().map_err(|_| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            "AVC authority registry unavailable while verifying issuer registration authority"
                .into(),
        )
    })?;
    let registered_chain = authority.find_chain(root, leaf).ok_or_else(|| {
        tracing::warn!(
            %root,
            %leaf,
            "rejected AVC issuer registration: no actively granted DelegationRegistry chain \
             from validator to caller"
        );
        (
            StatusCode::FORBIDDEN,
            "no actively granted DelegationRegistry chain exists from this node's validator \
             DID to the caller; a bare admin bearer token or a self-fabricated chain is not \
             sufficient authority"
                .into(),
        )
    })?;
    if &registered_chain != chain {
        return Err((
            StatusCode::FORBIDDEN,
            "presented authority chain does not match this node's actively granted \
             DelegationRegistry chain"
                .into(),
        ));
    }

    let now = trusted_local_hlc_timestamp(state).map_err(local_hlc_timestamp_error)?;
    let registry = state.registry.lock().map_err(|_| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            "AVC registry unavailable while verifying issuer registration authority".into(),
        )
    })?;
    exo_authority::chain::verify_chain(chain, &now, |did| {
        registry
            .resolve_public_key(did)
            .or_else(|| registry.resolve_receipt_validator_public_key(did))
    })
    .map_err(|error| {
        tracing::warn!(
            %error,
            "rejected AVC issuer registration: authority chain failed verification"
        );
        (
            StatusCode::FORBIDDEN,
            "issuer registration authority chain failed verification".into(),
        )
    })?;

    if !exo_authority::chain::has_permission(chain, &Permission::Govern) {
        return Err((
            StatusCode::FORBIDDEN,
            "issuer registration authority chain does not grant Permission::Govern".into(),
        ));
    }

    Ok(())
}

/// `POST /api/v1/avc/issuers` — register or rotate an AVC issuer's DID and
/// public key on the running node, usable for issuance and validation
/// immediately, with no restart or gateway redeploy (VCG-006b / #736).
///
/// This route sits behind the same bearer-token write guard as every other
/// mutating AVC route, but the bearer token alone is deliberately
/// insufficient here: per the ratified D3 one-authority-model decision
/// (GAP-REGISTRY.md), the request must also carry a real, cryptographically
/// verified `exo-authority` DelegationRegistry chain rooted at this node's
/// validator DID and granting `Permission::Govern`. A request presenting
/// only the bare admin bearer token — with no authority chain, or an
/// invalid/under-scoped one — is rejected with `StatusCode::FORBIDDEN`
/// before any registry mutation.
async fn handle_register_issuer(
    State(state): State<Arc<AvcApiState>>,
    Json(payload): Json<RegisterIssuerRequest>,
) -> ApiResult<Json<RegisterIssuerResponse>> {
    let issuer_did = parse_did(&payload.issuer_did)?;
    let public_key = parse_expected_public_key(&payload.public_key_hex, "AVC issuer public key")
        .map_err(|error| {
            tracing::warn!(%error, "rejected AVC issuer registration: malformed public key");
            (StatusCode::BAD_REQUEST, "invalid public_key_hex".into())
        })?;

    let Some(chain) = payload.authority_chain.as_ref() else {
        return Err((
            StatusCode::FORBIDDEN,
            "issuer registration requires a real DelegationRegistry-backed authority chain \
             (D3 one-authority-model rule); the bare admin bearer token is not sufficient"
                .into(),
        ));
    };
    if chain.leaf() != Some(&issuer_did) {
        return Err((
            StatusCode::FORBIDDEN,
            "issuer registration authority chain leaf must match issuer_did".into(),
        ));
    }
    verify_issuer_registration_authority(&state, chain)?;

    if payload.granted_permissions.is_empty() {
        return Err((
            StatusCode::BAD_REQUEST,
            "issuer registration requires a non-empty granted_permissions cap".into(),
        ));
    }
    let granted_permissions: BTreeSet<Permission> =
        payload.granted_permissions.iter().copied().collect();

    let registered_at = trusted_local_hlc_timestamp(&state).map_err(local_hlc_timestamp_error)?;
    let record = exo_avc::RegisteredIssuerKey {
        public_key,
        authority_chain: chain.clone(),
        registered_at,
        granted_permissions,
    };
    let issuer_did_for_registry = issuer_did.clone();
    with_registry_blocking(state, true, move |registry| {
        registry.put_registered_issuer_key(issuer_did_for_registry, record);
        Ok(())
    })
    .await?;

    Ok(Json(RegisterIssuerResponse {
        issuer_did: issuer_did.to_string(),
        status: "registered".into(),
    }))
}

async fn handle_get(
    State(state): State<Arc<AvcApiState>>,
    Path(id): Path<String>,
) -> ApiResult<Json<AutonomousVolitionCredential>> {
    let hash = parse_hash(&id)?;
    let credential = with_registry_blocking(state, false, move |registry| {
        registry
            .get_credential(&hash)
            .ok_or((StatusCode::NOT_FOUND, "credential not found".into()))
    })
    .await?;
    Ok(Json(credential))
}

async fn handle_list_for_subject(
    State(state): State<Arc<AvcApiState>>,
    Path(did_str): Path<String>,
) -> ApiResult<Json<ListAvcResponse>> {
    let did = parse_did(&did_str)?;
    let did_for_response = did.to_string();
    let did_for_lookup = did.clone();
    let credentials = with_registry_blocking(state, false, move |registry| {
        let creds = registry.list_credentials_for_subject(&did_for_lookup);
        let mut summaries = Vec::with_capacity(creds.len());
        for c in &creds {
            summaries.push(summary_of(c)?);
        }
        // Deterministic ordering by credential ID.
        summaries.sort_by(|a, b| a.credential_id.cmp(&b.credential_id));
        Ok(summaries)
    })
    .await?;
    Ok(Json(ListAvcResponse {
        did: did_for_response,
        credentials,
    }))
}

async fn handle_get_issuer_registration_authority_chain(
    State(state): State<Arc<AvcApiState>>,
    Query(query): Query<IssuerRegistrationAuthorityQuery>,
) -> ApiResult<Json<exo_authority::AuthorityChain>> {
    let operator_did_raw = query.operator_did.ok_or((
        StatusCode::BAD_REQUEST,
        "operator_did query parameter is required".into(),
    ))?;
    let operator_did = parse_did(&operator_did_raw)?;
    let chain = state
        .find_delegated_issuer_registration_chain(&operator_did)
        .ok_or((
            StatusCode::NOT_FOUND,
            "no active issuer-registration authority grant for that operator_did".into(),
        ))?;
    Ok(Json(chain))
}

// ---------------------------------------------------------------------------
// Router
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct HashOnlyClaimStampRequest {
    preimage_hash: String,
    hash_profile: String,
    kind: String,
}

#[derive(Serialize)]
struct HashOnlyClaimSubjectPayload<'a> {
    domain: &'static str,
    preimage_hash: &'a Hash256,
    hash_profile: &'a str,
    kind: &'a str,
}

#[derive(Debug, Serialize)]
struct HashOnlyClaimStampResponse {
    preimage_hash: String,
    hash_profile: String,
    kind: String,
    timestamp_provenance: AvcReceiptTimestampProvenance,
    proof_kind: &'static str,
    authority_did: String,
    subject_hash: String,
    issued_at_physical_ms: u64,
    rfc3161: AvcReceiptRfc3161TimestampProof,
}

fn hash_only_claim_canonical_bytes(
    preimage_hash: &Hash256,
    hash_profile: &str,
    kind: &str,
) -> anyhow::Result<Vec<u8>> {
    let payload = HashOnlyClaimSubjectPayload {
        domain: HASH_ONLY_CLAIM_DOMAIN,
        preimage_hash,
        hash_profile,
        kind,
    };
    let mut bytes = Vec::new();
    ciborium::into_writer(&payload, &mut bytes)
        .map_err(|error| anyhow::anyhow!("hash-only claim subject encoding failed: {error}"))?;
    Ok(bytes)
}

fn hash_only_claim_kind_is_supported(kind: &str) -> bool {
    matches!(
        kind,
        HASH_ONLY_CLAIM_KIND_ACTION_RECEIPT_V2
            | HASH_ONLY_CLAIM_KIND_DECISION
            | HASH_ONLY_CLAIM_KIND_CLAIM
    )
}

async fn handle_stamp_hash_only_claim(
    State(state): State<Arc<AvcApiState>>,
    Json(request): Json<HashOnlyClaimStampRequest>,
) -> ApiResult<Json<HashOnlyClaimStampResponse>> {
    if request.hash_profile != HASH_ONLY_CLAIM_HASH_PROFILE {
        return Err((
            StatusCode::BAD_REQUEST,
            format!("hash_profile must be {HASH_ONLY_CLAIM_HASH_PROFILE}"),
        ));
    }
    if !hash_only_claim_kind_is_supported(&request.kind) {
        return Err((
            StatusCode::BAD_REQUEST,
            "unsupported hash-only claim kind".into(),
        ));
    }
    let preimage_hash =
        parse_hash_anyhow(&request.preimage_hash, "preimage_hash").map_err(|error| {
            (
                StatusCode::BAD_REQUEST,
                format!("invalid preimage_hash: {error}"),
            )
        })?;
    if preimage_hash == Hash256::ZERO {
        return Err((
            StatusCode::BAD_REQUEST,
            "preimage_hash must be non-zero".into(),
        ));
    }
    let canonical =
        hash_only_claim_canonical_bytes(&preimage_hash, &request.hash_profile, &request.kind)
            .map_err(|error| {
                (
                    StatusCode::BAD_REQUEST,
                    format!("hash-only claim subject encoding failed: {error}"),
                )
            })?;
    let digest = Sha256::digest(&canonical);
    let mut message_imprint_sha256 = [0u8; 32];
    message_imprint_sha256.copy_from_slice(&digest);
    let subject_hash = Hash256::digest(&canonical);
    let proof = state
        .external_timestamp_source
        .issue_hash_only_claim_proof(subject_hash, message_imprint_sha256, &canonical)
        .await
        .map_err(external_timestamp_error)?;
    let rfc3161 = proof.rfc3161.clone().ok_or((
        StatusCode::SERVICE_UNAVAILABLE,
        "AVC external timestamp proof could not be obtained (class: invalid_proof)".to_string(),
    ))?;
    if proof.proof_kind != exo_avc::AvcReceiptExternalTimestampProofKind::Rfc3161
        || proof.authority_did.to_string() != MICROSOFT_PUBLIC_RSA_TSA_DID
        || rfc3161.policy_oid != MICROSOFT_ARTIFACT_SIGNING_POLICY_OID
        || rfc3161.token_der_base64.is_empty()
        || rfc3161.serial_number_hex.is_empty()
    {
        return Err((
            StatusCode::SERVICE_UNAVAILABLE,
            "AVC external timestamp proof could not be obtained (class: invalid_proof)".into(),
        ));
    }
    Ok(Json(HashOnlyClaimStampResponse {
        preimage_hash: format!("{preimage_hash}"),
        hash_profile: request.hash_profile,
        kind: request.kind,
        timestamp_provenance: AvcReceiptTimestampProvenance::ExternalTimestampAuthority,
        proof_kind: "Rfc3161",
        authority_did: proof.authority_did.to_string(),
        subject_hash: format!("{}", proof.subject_hash),
        issued_at_physical_ms: proof.issued_at.physical_ms,
        rfc3161,
    }))
}

/// Build the AVC API router. POST routes inherit bearer-token auth
/// from the merged write guard in `main.rs`. The validation route returns
/// ordinary AVC denials as `200 OK` with `decision: Deny`. Receipt emission
/// stores a signed, chained denial receipt for a Deny decision even when no
/// finality store is configured, and keeps that receipt if anchoring fails.
/// An anchored denial is returned as 200 OK. A denial that is stored but
/// not anchored is returned as 403 with the denial receipt in the body.
pub fn avc_router(state: Arc<AvcApiState>) -> Router {
    Router::new()
        .route("/api/v1/avc/issue", post(handle_issue))
        .route("/api/v1/avc/validate", post(handle_validate))
        .route("/api/v1/avc/receipts/emit", post(handle_emit_receipt))
        .route(
            "/api/v1/avc/claims/stamp",
            post(handle_stamp_hash_only_claim),
        )
        .route(
            "/api/v1/avc/llm-usage/receipts/emit",
            post(handle_llm_usage_emit_receipt),
        )
        .route(
            "/api/v1/avc/livesafe/public-adapter-output-authorization",
            post(handle_public_output_authorization),
        )
        .route("/api/v1/avc/receipts", get(handle_list_receipts))
        .route("/api/v1/avc/receipts/:hash", get(handle_get_receipt))
        .route(
            "/api/v1/avc/receipts/:hash/proof",
            get(handle_get_receipt_proof),
        )
        .route("/api/v1/avc/protocol", get(handle_protocol_info))
        .route("/api/v1/avc/delegate", post(handle_delegate))
        .route("/api/v1/avc/revoke", post(handle_revoke))
        .route("/api/v1/avc/issuers", post(handle_register_issuer))
        .route(
            "/api/v1/avc/issuer-registration-authority",
            get(handle_get_issuer_registration_authority_chain),
        )
        .route("/api/v1/avc/:id", get(handle_get))
        .route("/api/v1/agents/:did/avcs", get(handle_list_for_subject))
        .with_state(state)
        .layer(DefaultBodyLimit::max(MAX_AVC_API_BODY_BYTES))
        .layer(ConcurrencyLimitLayer::new(MAX_AVC_API_CONCURRENT_REQUESTS))
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use std::{
        collections::{BTreeMap, VecDeque},
        convert::Infallible,
        process::Command,
        sync::atomic::{AtomicUsize, Ordering},
    };

    use axum::{
        body::{self, Body, Bytes},
        http::{Method, Request},
        response::IntoResponse,
    };
    use exo_authority::permission::Permission;
    use exo_avc::{
        AVC_LLM_USAGE_EVIDENCE_DOMAIN, AVC_RECEIPT_SIGNING_DOMAIN, AVC_SCHEMA_VERSION,
        AuthorityScope, AutonomyLevel, AvcActionDescriptor, AvcActionRequest, AvcConstraints,
        AvcDecision, AvcDraft, AvcReasonCode, AvcReceiptEvidenceSubject,
        AvcReceiptExternalTimestampProofKind, AvcRevocationReason, AvcSubjectKind, DataClass,
        DelegatedIntent, EncryptedPayloadRef, LlmUsageCustodyMode, LlmUsageEvidence,
        LlmUsageEvidenceEnvelope, ProviderUsageMetrics, avc_action_descriptor_hash,
        avc_llm_usage_action_request, create_trust_receipt, issue_avc, llm_usage_evidence_hash,
        llm_usage_evidence_signature_payload, revoke_avc,
    };
    use exo_core::{Hash256, Signature, Timestamp, crypto, crypto::KeyPair};
    use tower::ServiceExt;

    use super::*;

    const ISSUER_SEED: [u8; 32] = [0x11; 32];
    const SUBJECT_SEED: [u8; 32] = [0x22; 32];
    const VALIDATOR_SEED: [u8; 32] = [0x33; 32];
    const TIMESTAMP_AUTHORITY_SEED: [u8; 32] = [0x44; 32];
    const LYNK_ADAPTER_SEED: [u8; 32] = [0x66; 32];
    const LYNK_RECEIPT_URI: &str = "/api/v1/avc/llm-usage/receipts/emit";
    const MICROSOFT_FIXTURE_SIGNER_SPKI_HEX: &str = "30820222300d06092a864886f70d01010105000382020f003082020a0282020100b4a59f9bfba5d36eff77c4656fc327fe0d1052fbcba98d95b32ded23c536b454aca53668999383dc11d3f0b911f91ae130981bd558c0285372b1a2bd70b49789f3c648806b3c282cf4fe32db896b2449ab57a439cf8066a8c8483eb66112f6675a9092e073bb8d849e8bf9f1982effd44afe9792e0dcf992c5bf1dd8855c011c52c350789b107a5c8d2791e97dc1ad5d61bdb07c6a687eb6859b164ec53f5e361b782c7d1105256e79b6ba64da634bfd20b5f9bbaa2222c8fea9e8f4734d36cc9d5aac1e757f77fad6d331f1f90f90359e7052a2a64d9241f6153ce77fb6a57e6b0df2b7dae358f7f5813809b36ea82911d4246e231abd43325034a19b2708be01dd4274b6d3bb138fc33e9092f7b4e75a84fb8fa8cc2c6820a075fc30431d0ef5329eec54af6c0118b3502795d0a5fca1c6642395bd436a8f22f5d092ded3ff860fdff29ea5c6585a573a36ae9ef67f70a44e8633783397bac71d1bda68aa70f8a2e3f8a2d9985e29a9652444fb08a96915286cdf0ca0e85fdfa2343142f3e76d60f8372c7a9618d68f09a82dcc7ac351520ad6af2c2972df704b452953538a8a53169af1ded837b12aa67f573b4498d2e98ebca157ad61fbaf197ef626a2722b5d9d34e4b009d18ef7a474a4f7960ee544c7e67d953cbd73623745182734fd123aa3466d2e37f874a17c4f84d7cf62a7856f23d7186c73698533eb3c77a9370203010001";
    const MICROSOFT_LIVE_SIGNER_SPKI_HEX_20260627: &str = "30820222300d06092a864886f70d01010105000382020f003082020a02820201009d7834a47690ecf5409659fe1d966b24570ba0a6de9215b5c8bf9034152014552c8d920a6aaa8de28209b09337a6cd2b24d48eee7742351b990d7d9682eaf7024efb797ae5a015ea6663ba6555de0cd4422e5756e00d3f35f8f327b5d791d1218ebf358215c4a51ef30bec1b68d37eb0f4b1ccb01905e89b0c53fb5f0b39c17d19b48b0dd5adbe5eae5bbd6a77911332b70b244e3ba746078b64bfed069db7ec955d44f14043d8d844aa42a94068fefd718c12d1095dcf6a52a39c67dbdcc37853b8d5caa89f1474a17275b9084451a019946bab32803cc54abf1ede0f774cf34b1548af504d0698b7db5f971e0f51add45719eb1fc92d5013ce4e7e0561db331c092159153d3a9248c8d0e8a4ca75c9eade91f4738005269fe096f729ab453d7f36488c9186bdda62b2195197bed142d5214a3c47bc29f72c2ff1a904303874900ec1a1e8d5f60f445fb12c84b53001c8069efb6c351c1c930d372695334b12e40b7828f580d05d2168f458e6320ed8e343ff224d663a7b2d6f6fda87963223e478089dd4f93fd318936560d9eee129464d04d6c0fe1b2006cba867e217f3d5af8c437d69b17dd52e0e255ba29e62ac2cefcc2db9e5ee292e0f474dea803461ec320d09dcb35dac33d1ceb6eef6400fd366579fbd6f2bf71b4c5c06284257068ec93c5b851cedc7ea56a6c83e376873c6710732dc5dc5723f8a797322f0be430203010001";
    const MICROSOFT_FIXTURE_CA_SPKI_HEX: &str = "30820222300d06092a864886f70d01010105000382020f003082020a02820201009e7ce75263fde0c59f057d63b50622a31c1ed7e79733d11305bd6546477791c15d706f7fb2ab43970c4aa1521c6aa0dbfa89858a8e431c2e1105c6f24078d70b0324fe5dd3398b60a018f19c6fde5624b8b0ec7ccb8812abc660e3d44401fe61b9784891044a7b7431b3c4a0a74d8a1c0ce711afd2b1a87c9d6a39849335c739e446c14fbbaadf0c7799786d566b5c084af964a4e428a1350b166f34f59d1962543c2e9ee2e45f58722165c802b09faca337f911e1f92ab9459f1a6328a4dabf07c53fa5da199196506f1365a893a20468025a9c7af6e2aa2a14cf562de0544ae773faa2f9d47c036322033d243749e1ed2a883466e6c39388442d04b19df5585dd4c69dc6819c1eb442b12e6b3bdca1bf67e3247ae6950d042179a9e0384306278a50647e799e02344ddcb56e2ebd20d055e4a9f61d5268f57c51611fc93c601a33ac46979ec48bde47530f4d57fb82df2163ae1734f3ba8b2506b0482df1cd8fc45f3b13e08eec0dbc4e98cdab978b8a2ba784a6ead176e390da14e4986d614ae59806e9c518dbf6d4ab78376d002a66deb929c69ec04277672344a1bbf7e4d7fac4de85ac0ea317de38efe347bc28de58b09067733c9607827279e14c5b72417dd7802a1ce88457bc539c3d5aebdc3f513c708c4ba0a483cc20813aed2159d8f328dbbc6394b007596de5d421001632cd1dddc443bf4f52bf055177ad5ebd0203010001";
    const MICROSOFT_FIXTURE_TSA_SUBJECT: &str = "C=US, ST=Washington, L=Redmond, O=Microsoft Corporation, OU=Microsoft America Operations, OU=nShield TSS ESN:A500-05E0-D947, CN=Microsoft Public RSA Time Stamping Authority";

    #[derive(Clone, Copy)]
    enum TestTimestampAuthorityMode {
        Valid,
        NonSuccess,
        InvalidJson,
        WrongSubject,
        WrongAuthority,
        BadSignature,
    }

    fn issuer_keypair() -> KeyPair {
        KeyPair::from_secret_bytes(ISSUER_SEED).expect("valid seed")
    }

    fn subject_keypair() -> KeyPair {
        KeyPair::from_secret_bytes(SUBJECT_SEED).expect("valid seed")
    }

    fn validator_keypair() -> KeyPair {
        KeyPair::from_secret_bytes(VALIDATOR_SEED).expect("valid seed")
    }

    fn timestamp_authority_keypair() -> KeyPair {
        KeyPair::from_secret_bytes(TIMESTAMP_AUTHORITY_SEED).expect("valid seed")
    }

    fn lynk_adapter_keypair() -> KeyPair {
        KeyPair::from_secret_bytes(LYNK_ADAPTER_SEED).expect("valid seed")
    }

    fn validator_did() -> Did {
        Did::new("did:exo:validator").unwrap()
    }

    fn timestamp_authority_did() -> Did {
        Did::new("did:exo:timestamp-authority").unwrap()
    }

    fn seed_avc_trust_keys(state: &AvcApiState) {
        let kp = issuer_keypair();
        let did = Did::new("did:exo:issuer").unwrap();
        let mut registry = state.registry.lock().unwrap();
        registry.put_public_key(did, kp.public);
        registry.put_public_key(Did::new("did:exo:agent").unwrap(), subject_keypair().public);
        registry.put_receipt_validator_public_key(validator_did(), validator_keypair().public);
    }

    fn fixed_external_timestamp_source(timestamp: Timestamp) -> AvcReceiptExternalTimestampSource {
        let signer: AvcReceiptSigner =
            Arc::new(|payload: &[u8]| timestamp_authority_keypair().sign(payload));
        AvcReceiptExternalTimestampSource::Fixed {
            authority_did: timestamp_authority_did(),
            authority_public_key: timestamp_authority_keypair().public,
            issued_at: timestamp,
            signer,
        }
    }

    fn http_external_timestamp_source(endpoint: String) -> AvcReceiptExternalTimestampSource {
        AvcReceiptExternalTimestampSource::HttpJson {
            endpoint: Arc::new(endpoint),
            authority_did: timestamp_authority_did(),
            authority_public_key: timestamp_authority_keypair().public,
            client: reqwest::Client::new(),
        }
    }

    fn rfc3161_external_timestamp_source(endpoint: String) -> AvcReceiptExternalTimestampSource {
        AvcReceiptExternalTimestampSource::Rfc3161 {
            endpoint: Arc::new(endpoint),
            authority_did: Did::new(MICROSOFT_PUBLIC_RSA_TSA_DID).unwrap(),
            authority_public_key_spki_der_hexes: Arc::new(vec![
                MICROSOFT_FIXTURE_SIGNER_SPKI_HEX.to_owned(),
            ]),
            issuing_ca_spki_der_hexes: Arc::new(Vec::new()),
            policy_oid: Arc::new(
                crate::avc_rfc3161::MICROSOFT_ARTIFACT_SIGNING_POLICY_OID.to_owned(),
            ),
            client: reqwest::Client::new(),
        }
    }

    fn fixed_rfc3161_external_timestamp_source() -> AvcReceiptExternalTimestampSource {
        AvcReceiptExternalTimestampSource::FixedRfc3161 {
            authority_did: Did::new(MICROSOFT_PUBLIC_RSA_TSA_DID).unwrap(),
            issued_at: Timestamp::new(1_782_571_620_539, 0),
            token_der_base64: crate::avc_rfc3161::microsoft_fixture_timestamp_token_der_base64()
                .unwrap(),
            policy_oid: crate::avc_rfc3161::MICROSOFT_ARTIFACT_SIGNING_POLICY_OID.to_owned(),
            serial_number_hex: "6a1c57054080".to_owned(),
            nonce_hex: "a173ce171bc853e8".to_owned(),
            tsa_subject: MICROSOFT_FIXTURE_TSA_SUBJECT.to_owned(),
            tsa_public_key_spki_der_hex: MICROSOFT_FIXTURE_SIGNER_SPKI_HEX.to_owned(),
        }
    }

    fn fresh_state() -> Arc<AvcApiState> {
        let signer: AvcReceiptSigner = Arc::new(|payload: &[u8]| validator_keypair().sign(payload));
        let state = AvcApiState::new_with_external_timestamp_source(
            validator_did(),
            signer,
            fixed_external_timestamp_source(Timestamp::new(1_600_000, 0)),
        );
        // Seed the issuer key so validate paths succeed.
        seed_avc_trust_keys(&state);
        Arc::new(state)
    }

    fn fresh_state_with_finality_store(
        finality_store: Arc<Mutex<crate::store::SqliteDagStore>>,
    ) -> Arc<AvcApiState> {
        let signer: AvcReceiptSigner = Arc::new(|payload: &[u8]| validator_keypair().sign(payload));
        let state = AvcApiState::new_with_external_timestamp_source_and_finality_store(
            validator_did(),
            signer,
            fixed_external_timestamp_source(Timestamp::new(1_600_000, 0)),
            Some(finality_store),
        );
        seed_avc_trust_keys(&state);
        Arc::new(state)
    }

    async fn durable_finality_state(
        data_dir: &FsPath,
    ) -> (Arc<AvcApiState>, Arc<Mutex<crate::store::SqliteDagStore>>) {
        let finality_store = Arc::new(Mutex::new(
            crate::store::SqliteDagStore::open(data_dir).unwrap(),
        ));
        let signer: AvcReceiptSigner = Arc::new(|payload: &[u8]| validator_keypair().sign(payload));
        let mut state = AvcApiState::with_durable_registry(
            data_dir,
            validator_did(),
            signer,
            None,
            Some(Arc::clone(&finality_store)),
            false,
        )
        .await
        .unwrap();
        state.external_timestamp_source =
            fixed_external_timestamp_source(Timestamp::new(1_600_000, 0));
        seed_avc_trust_keys(&state);
        (Arc::new(state), finality_store)
    }

    fn block_registry_persist(data_dir: &FsPath) {
        let path = data_dir.join(AVC_REGISTRY_DURABLE_STATE_FILE);
        if path.exists() {
            std::fs::remove_file(&path).unwrap();
        }
        std::fs::create_dir(&path).unwrap();
    }

    async fn fresh_unconfigured_durable_state(data_dir: &FsPath) -> Arc<AvcApiState> {
        let signer: AvcReceiptSigner = Arc::new(|payload: &[u8]| validator_keypair().sign(payload));
        let state = AvcApiState::with_durable_registry(
            data_dir,
            validator_did(),
            signer,
            None,
            None,
            false,
        )
        .await
        .expect("durable AVC state");
        seed_avc_trust_keys(&state);
        Arc::new(state)
    }

    async fn fresh_durable_state(data_dir: &FsPath) -> Arc<AvcApiState> {
        let signer: AvcReceiptSigner = Arc::new(|payload: &[u8]| validator_keypair().sign(payload));
        let mut state = AvcApiState::with_durable_registry(
            data_dir,
            validator_did(),
            signer,
            None,
            None,
            false,
        )
        .await
        .expect("durable AVC state");
        state.external_timestamp_source =
            fixed_external_timestamp_source(Timestamp::new(1_600_000, 0));
        seed_avc_trust_keys(&state);
        Arc::new(state)
    }

    async fn clear_postgres_avc_registry_state(pool: &PgPool) -> Result<(), sqlx::Error> {
        let statement =
            format!("DELETE FROM {AVC_REGISTRY_POSTGRES_TABLE} WHERE registry_key = $1");
        sqlx::query(sqlx::AssertSqlSafe(&statement[..]))
            .bind(AVC_REGISTRY_POSTGRES_KEY)
            .execute(pool)
            .await?;
        Ok(())
    }

    async fn postgres_avc_test_pool() -> Option<PgPool> {
        if std::env::var("EXO_TEST_AVC_POSTGRES_DURABILITY")
            .ok()
            .as_deref()
            != Some("1")
        {
            return None;
        }
        let database_url = std::env::var("DATABASE_URL").ok()?;
        let pool = exo_gateway::db::init_pool(&database_url).await.ok()?;
        clear_postgres_avc_registry_state(&pool).await.ok()?;
        Some(pool)
    }

    fn baseline_draft() -> AvcDraft {
        AvcDraft {
            schema_version: AVC_SCHEMA_VERSION,
            issuer_did: Did::new("did:exo:issuer").unwrap(),
            principal_did: Did::new("did:exo:issuer").unwrap(),
            subject_did: Did::new("did:exo:agent").unwrap(),
            holder_did: None,
            subject_kind: AvcSubjectKind::AiAgent {
                model_id: "alpha".into(),
                agent_version: None,
            },
            created_at: Timestamp::new(1_000_000, 0),
            expires_at: Some(Timestamp::new(2_000_000, 0)),
            delegated_intent: DelegatedIntent {
                intent_id: Hash256::from_bytes([0xAA; 32]),
                purpose: "research".into(),
                allowed_objectives: vec!["primary".into()],
                prohibited_objectives: vec![],
                autonomy_level: AutonomyLevel::Draft,
                delegation_allowed: false,
            },
            authority_scope: AuthorityScope {
                permissions: vec![Permission::Read],
                tools: vec![],
                data_classes: vec![],
                counterparties: vec![],
                jurisdictions: vec!["US".into()],
            },
            constraints: AvcConstraints::permissive(),
            authority_chain: None,
            consent_refs: vec![],
            policy_refs: vec![],
            parent_avc_id: None,
        }
    }

    fn baseline_credential() -> AutonomousVolitionCredential {
        let kp = issuer_keypair();
        issue_avc(baseline_draft(), |bytes| kp.sign(bytes)).unwrap()
    }

    fn credential_for_subject(subject_did: Did) -> AutonomousVolitionCredential {
        let mut draft = baseline_draft();
        draft.subject_did = subject_did;
        let kp = issuer_keypair();
        issue_avc(draft, |bytes| kp.sign(bytes)).unwrap()
    }

    fn credential_with_purpose(purpose: &str) -> AutonomousVolitionCredential {
        let mut draft = baseline_draft();
        draft.delegated_intent.purpose = purpose.into();
        let kp = issuer_keypair();
        issue_avc(draft, |bytes| kp.sign(bytes)).unwrap()
    }

    fn credential_expiring_at(expires_at: Timestamp) -> AutonomousVolitionCredential {
        let mut draft = baseline_draft();
        draft.expires_at = Some(expires_at);
        let kp = issuer_keypair();
        issue_avc(draft, |bytes| kp.sign(bytes)).unwrap()
    }

    fn baseline_action(actor_did: Did) -> AvcActionRequest {
        AvcActionRequest {
            action_id: Hash256::from_bytes([0x55; 32]),
            actor_did,
            requested_permission: Permission::Read,
            tool: None,
            target_did: None,
            data_class: None,
            estimated_budget_minor_units: None,
            estimated_risk_bp: None,
            human_approval: None,
            requires_human_approval: false,
            action_name: Some("primary@US".into()),
        }
    }

    fn lynk_credential() -> AutonomousVolitionCredential {
        lynk_credential_for_subject(Did::new("did:exo:agent").unwrap())
    }

    fn lynk_credential_for_subject(subject_did: Did) -> AutonomousVolitionCredential {
        let mut draft = baseline_draft();
        draft.subject_did = subject_did;
        draft.delegated_intent.purpose = "EXOCHAIN LYNK Protocol usage receipts".into();
        draft.delegated_intent.allowed_objectives = vec![exo_avc::AVC_LLM_USAGE_ACTION_NAME.into()];
        draft.authority_scope.permissions = vec![Permission::Execute];
        draft.authority_scope.tools = vec![AVC_LLM_USAGE_EVIDENCE_DOMAIN.into()];
        draft.authority_scope.data_classes = vec![
            DataClass::Internal,
            DataClass::Confidential,
            DataClass::Restricted,
        ];
        let kp = issuer_keypair();
        issue_avc(draft, |bytes| kp.sign(bytes)).unwrap()
    }

    fn test_hash(byte: u8) -> Hash256 {
        Hash256::from_bytes([byte; 32])
    }

    #[test]
    fn typescript_lynk_wire_fixture_deserializes_into_the_route_dto() {
        let fixture: serde_json::Value = serde_json::from_str(include_str!(
            "../fixtures/lynk/typescript_receipt_emit_request_v1.json"
        ))
        .expect("TypeScript LYNK request fixture must be valid JSON");
        let parsed: LlmUsageReceiptEmitRequest = serde_json::from_value(fixture.clone())
            .expect("TypeScript LYNK request fixture must deserialize into the Rust route DTO");

        assert_eq!(
            parsed.llm_usage_evidence.evidence.action_id,
            Hash256::from_bytes([2; 32])
        );
        assert_eq!(
            parsed
                .validation
                .action
                .as_ref()
                .map(|action| action.action_id),
            Some(parsed.llm_usage_evidence.evidence.action_id)
        );
        assert_eq!(parsed.subject_signature.algorithm(), "Ed25519");
        assert_eq!(parsed.adapter_signature.algorithm(), "Ed25519");
        assert_eq!(
            parsed.subject_public_key.map(|key| *key.as_bytes()),
            Some([13; 32])
        );
        assert_eq!(
            parsed.adapter_public_key.map(|key| *key.as_bytes()),
            Some([14; 32])
        );
        assert_eq!(
            serde_json::to_value(parsed).expect("Rust route DTO must serialize"),
            fixture,
            "the shared TypeScript fixture must use Rust's canonical JSON representation"
        );
    }

    #[test]
    fn rust_lynk_response_fixture_round_trips_with_nested_serde_types() {
        let fixture: serde_json::Value = serde_json::from_str(include_str!(
            "../fixtures/lynk/rust_receipt_emit_response_v1.json"
        ))
        .expect("Rust LYNK response fixture must be valid JSON");
        let parsed: EmitReceiptResponse = serde_json::from_value(fixture.clone())
            .expect("Rust LYNK response fixture must deserialize into the route response DTO");

        assert_eq!(parsed.receipt.receipt_id, Hash256::from_bytes([16; 32]));
        assert_eq!(parsed.receipt.signature.algorithm(), "Ed25519");
        assert_eq!(
            parsed.receipt.timestamp_provenance,
            Some(AvcReceiptTimestampProvenance::LocalHybridLogicalClock)
        );
        let request: serde_json::Value = serde_json::from_str(include_str!(
            "../fixtures/lynk/typescript_receipt_emit_request_v1.json"
        ))
        .expect("TypeScript LYNK request fixture must deserialize");
        let attestation = parsed
            .lynk_response_attestation
            .as_ref()
            .expect("Rust response fixture must carry the LYNK response attestation");
        assert_eq!(attestation.domain, LYNK_RECEIPT_RESPONSE_ATTESTATION_DOMAIN);
        assert_eq!(attestation.schema_version, AVC_SCHEMA_VERSION);
        assert_eq!(attestation.validator_did, validator_did());
        let payload =
            lynk_receipt_response_attestation_payload(&parsed, &request, &validator_did())
                .expect("shared response attestation payload must serialize");
        let expected_signature = validator_keypair().sign(&payload);
        assert_eq!(attestation.signature, expected_signature);
        assert!(crypto::verify(
            &payload,
            &attestation.signature,
            validator_keypair().public_key(),
        ));
        assert_eq!(
            serde_json::to_value(parsed).expect("Rust response DTO must serialize"),
            fixture,
            "the shared response fixture must be Rust's canonical JSON representation"
        );
    }

    fn lynk_encrypted_payload_ref() -> EncryptedPayloadRef {
        EncryptedPayloadRef {
            ref_id_hash: test_hash(0xA0),
            ciphertext_hash: test_hash(0xA1),
            storage_policy_hash: test_hash(0xA2),
            key_policy_hash: test_hash(0xA3),
            payload_kind: "provider_exchange".into(),
            byte_length: 512,
        }
    }

    fn lynk_usage_evidence(custody_mode: LlmUsageCustodyMode) -> LlmUsageEvidence {
        lynk_usage_evidence_for_actor(Did::new("did:exo:agent").unwrap(), custody_mode)
    }

    fn lynk_usage_evidence_for_actor(
        actor_did: Did,
        custody_mode: LlmUsageCustodyMode,
    ) -> LlmUsageEvidence {
        let encrypted_payload_refs = match custody_mode {
            LlmUsageCustodyMode::ExternalPayloadRef => vec![lynk_encrypted_payload_ref()],
            LlmUsageCustodyMode::ReceiptMinimized | LlmUsageCustodyMode::DagDbCustody => Vec::new(),
        };
        LlmUsageEvidence {
            schema_version: AVC_SCHEMA_VERSION,
            tenant_id: "tenant-alpha".into(),
            namespace: "default".into(),
            actor_did,
            provider: "openai".into(),
            provider_endpoint: "responses".into(),
            model_id: "gpt-4.1-mini".into(),
            provider_request_id_hash: Some(test_hash(0x80)),
            session_id_hash: Some(test_hash(0x81)),
            idempotency_key_hash: test_hash(0x82),
            action_id: test_hash(0x83),
            prompt_hash: test_hash(0x84),
            completion_hash: Some(test_hash(0x85)),
            tool_call_hash: None,
            tool_result_hash: None,
            usage: ProviderUsageMetrics {
                input_tokens: 321,
                output_tokens: 89,
                total_tokens: 410,
                cached_input_tokens: Some(21),
                reasoning_tokens: Some(13),
                cost_minor_units: Some(7),
                cost_currency: Some("USD".into()),
                usage_complete: true,
            },
            custody_mode,
            encrypted_payload_refs,
            custody_policy_hash: test_hash(0x86),
            created_at: Timestamp::new(1_500_100, 0),
        }
    }

    fn lynk_envelope(evidence: LlmUsageEvidence) -> LlmUsageEvidenceEnvelope {
        let adapter_did =
            crate::identity::did_from_public_key(lynk_adapter_keypair().public_key()).unwrap();
        LlmUsageEvidenceEnvelope {
            schema_version: AVC_SCHEMA_VERSION,
            adapter_did,
            issued_at: Timestamp::new(1_500_200, 0),
            evidence,
        }
    }

    fn sign_lynk_envelope(envelope: &LlmUsageEvidenceEnvelope, keypair: &KeyPair) -> Signature {
        let payload = llm_usage_evidence_signature_payload(envelope).unwrap();
        keypair.sign(&payload)
    }

    fn lynk_emit_request_for_evidence(
        credential: AutonomousVolitionCredential,
        evidence: LlmUsageEvidence,
    ) -> LlmUsageReceiptEmitRequest {
        let envelope = lynk_envelope(evidence);
        let mut action = avc_llm_usage_action_request(&envelope.evidence).unwrap();
        action.action_name = Some(format!("{}@US", exo_avc::AVC_LLM_USAGE_ACTION_NAME));
        let validation = AvcValidationRequest {
            credential,
            action: Some(action),
            now: Timestamp::new(1_500_000, 0),
        };
        LlmUsageReceiptEmitRequest {
            validation: validation.clone(),
            subject_signature: sign_action(&validation, &subject_keypair()),
            subject_public_key: None,
            adapter_signature: sign_lynk_envelope(&envelope, &lynk_adapter_keypair()),
            adapter_public_key: Some(lynk_adapter_keypair().public),
            llm_usage_evidence: envelope,
        }
    }

    async fn post_lynk_emit_request(
        app: Router,
        request: &LlmUsageReceiptEmitRequest,
    ) -> axum::response::Response {
        let body = serde_json::to_vec(request).unwrap();
        app.oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(LYNK_RECEIPT_URI)
                .header("content-type", "application/json")
                .body(Body::from(body))
                .unwrap(),
        )
        .await
        .unwrap()
    }

    async fn post_lynk_emit_json(app: Router, body: serde_json::Value) -> axum::response::Response {
        app.oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(LYNK_RECEIPT_URI)
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap()
    }

    fn sign_action(request: &AvcValidationRequest, keypair: &KeyPair) -> Signature {
        let action = request.action.as_ref().unwrap();
        let payload =
            exo_avc::avc_action_signature_payload(&request.credential, action, &request.now)
                .unwrap();
        keypair.sign(&payload)
    }

    async fn read_body(response: axum::response::Response) -> Vec<u8> {
        body::to_bytes(response.into_body(), 1024 * 1024)
            .await
            .unwrap()
            .to_vec()
    }

    async fn serve_test_timestamp_authority(
        mode: TestTimestampAuthorityMode,
    ) -> (String, tokio::task::JoinHandle<()>) {
        #[derive(Deserialize)]
        struct CapturedExternalTimestampRequest {
            schema_version: u16,
            domain: String,
            subject_hash: String,
        }

        async fn issue_timestamp(
            State(mode): State<TestTimestampAuthorityMode>,
            axum::Json(request): axum::Json<CapturedExternalTimestampRequest>,
        ) -> axum::response::Response {
            assert_eq!(request.schema_version, AVC_SCHEMA_VERSION);
            assert_eq!(request.domain, exo_avc::AVC_RECEIPT_EVIDENCE_SUBJECT_DOMAIN);
            if matches!(mode, TestTimestampAuthorityMode::NonSuccess) {
                return (StatusCode::BAD_GATEWAY, "timestamp authority unavailable")
                    .into_response();
            }
            if matches!(mode, TestTimestampAuthorityMode::InvalidJson) {
                return (StatusCode::OK, "not-json").into_response();
            }
            let subject_hash =
                parse_hash_anyhow(&request.subject_hash, "test timestamp subject hash").unwrap();
            let signed_subject_hash = match mode {
                TestTimestampAuthorityMode::WrongSubject => Hash256::from_bytes([0xAB; 32]),
                _ => subject_hash,
            };
            let authority_did = match mode {
                TestTimestampAuthorityMode::WrongAuthority => {
                    Did::new("did:exo:wrong-timestamp-authority").unwrap()
                }
                _ => timestamp_authority_did(),
            };
            let issued_at = Timestamp::new(1_700_000, 7);
            let mut proof = AvcReceiptExternalTimestampProof::signed(
                authority_did,
                signed_subject_hash,
                issued_at,
                |bytes| timestamp_authority_keypair().sign(bytes),
            )
            .unwrap();
            if matches!(mode, TestTimestampAuthorityMode::BadSignature) {
                proof.signature = Signature::empty();
            }

            axum::Json(serde_json::json!({
                "authority_did": proof.authority_did.to_string(),
                "subject_hash": proof.subject_hash.to_string(),
                "issued_at_physical_ms": proof.issued_at.physical_ms,
                "issued_at_logical": proof.issued_at.logical,
                "signature_hex": proof.signature.to_string(),
            }))
            .into_response()
        }

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let app = Router::new()
            .route("/", post(issue_timestamp))
            .with_state(mode);
        let handle = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        (format!("http://{address}"), handle)
    }

    async fn serve_test_rfc3161_timestamp_authority(
        status: StatusCode,
        response_der: Vec<u8>,
    ) -> (String, tokio::task::JoinHandle<()>) {
        async fn issue_timestamp(
            State((status, response_der)): State<(StatusCode, Vec<u8>)>,
            headers: axum::http::HeaderMap,
            body: axum::body::Bytes,
        ) -> axum::response::Response {
            assert_eq!(
                headers
                    .get("content-type")
                    .and_then(|value| value.to_str().ok()),
                Some("application/timestamp-query")
            );
            assert!(!body.is_empty(), "RFC 3161 request body must be DER");
            (
                status,
                [("content-type", "application/timestamp-reply")],
                response_der,
            )
                .into_response()
        }

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let app = Router::new()
            .route("/", post(issue_timestamp))
            .with_state((status, response_der));
        let handle = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        (format!("http://{address}"), handle)
    }

    async fn serve_test_timestamp_response_body(
        body_len: usize,
        chunked: bool,
    ) -> (String, tokio::task::JoinHandle<()>) {
        async fn issue_timestamp(
            State((body_len, chunked)): State<(usize, bool)>,
        ) -> axum::response::Response {
            if !chunked {
                return (StatusCode::OK, vec![0x30; body_len]).into_response();
            }

            let mut remaining = body_len;
            let mut chunks = Vec::new();
            while remaining > 0 {
                let chunk_len = remaining.min(64 * 1024);
                chunks.push(Ok::<_, Infallible>(Bytes::from(vec![0x30; chunk_len])));
                remaining -= chunk_len;
            }
            axum::response::Response::new(Body::from_stream(futures::stream::iter(chunks)))
        }

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let app = Router::new()
            .route("/", get(issue_timestamp))
            .with_state((body_len, chunked));
        let handle = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        (format!("http://{address}"), handle)
    }

    async fn assert_timestamp_response_body_boundary(chunked: bool) {
        for (body_len, accepted) in [
            (MAX_TIMESTAMP_RESPONSE_BYTES, true),
            (MAX_TIMESTAMP_RESPONSE_BYTES + 1, false),
        ] {
            let (endpoint, server) = serve_test_timestamp_response_body(body_len, chunked).await;
            let response = reqwest::Client::new().get(endpoint).send().await.unwrap();
            if chunked {
                assert_eq!(response.content_length(), None);
            } else {
                assert_eq!(
                    response.content_length(),
                    Some(u64::try_from(body_len).unwrap())
                );
            }

            let result = read_timestamp_response(response).await;
            if accepted {
                assert_eq!(result.unwrap().len(), MAX_TIMESTAMP_RESPONSE_BYTES);
            } else {
                let error = result.expect_err("timestamp response limit plus one must fail");
                assert!(error.to_string().contains("exceeds"));
            }
            server.abort();
        }
    }

    #[tokio::test]
    async fn timestamp_response_reader_bounds_fixed_length_bodies() {
        assert_timestamp_response_body_boundary(false).await;
    }

    #[tokio::test]
    async fn timestamp_response_reader_bounds_chunked_bodies() {
        assert_timestamp_response_body_boundary(true).await;
    }

    async fn serve_test_rfc3161_timestamp_authority_sequence(
        responses: Vec<(StatusCode, Vec<u8>)>,
    ) -> (String, Arc<AtomicUsize>, tokio::task::JoinHandle<()>) {
        async fn issue_timestamp(
            State((responses, attempts)): State<(
                Arc<Mutex<VecDeque<(StatusCode, Vec<u8>)>>>,
                Arc<AtomicUsize>,
            )>,
            headers: axum::http::HeaderMap,
            body: axum::body::Bytes,
        ) -> axum::response::Response {
            assert_eq!(
                headers
                    .get("content-type")
                    .and_then(|value| value.to_str().ok()),
                Some("application/timestamp-query")
            );
            assert!(!body.is_empty(), "RFC 3161 request body must be DER");
            attempts.fetch_add(1, Ordering::SeqCst);
            let (status, response_der) = responses
                .lock()
                .unwrap()
                .pop_front()
                .unwrap_or((StatusCode::INTERNAL_SERVER_ERROR, Vec::new()));
            (
                status,
                [("content-type", "application/timestamp-reply")],
                response_der,
            )
                .into_response()
        }

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let responses = Arc::new(Mutex::new(VecDeque::from(responses)));
        let attempts = Arc::new(AtomicUsize::new(0));
        let app = Router::new()
            .route("/", post(issue_timestamp))
            .with_state((responses, Arc::clone(&attempts)));
        let handle = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        (format!("http://{address}"), attempts, handle)
    }

    async fn emit_baseline_receipt_with_source(
        external_timestamp_source: AvcReceiptExternalTimestampSource,
    ) -> (StatusCode, Arc<AvcApiState>, Vec<u8>) {
        emit_baseline_receipt_with_source_and_strict(external_timestamp_source, false).await
    }

    async fn emit_baseline_receipt_with_source_and_strict(
        external_timestamp_source: AvcReceiptExternalTimestampSource,
        require_external_timestamp: bool,
    ) -> (StatusCode, Arc<AvcApiState>, Vec<u8>) {
        let signer: AvcReceiptSigner = Arc::new(|payload: &[u8]| validator_keypair().sign(payload));
        let mut state = AvcApiState::new_with_external_timestamp_source(
            validator_did(),
            signer,
            external_timestamp_source,
        );
        state.require_external_timestamp = require_external_timestamp;
        seed_avc_trust_keys(&state);
        let state = Arc::new(state);
        let credential = baseline_credential();
        state
            .registry
            .lock()
            .unwrap()
            .put_credential(credential.clone())
            .unwrap();
        let request = AvcValidationRequest {
            credential,
            action: Some(baseline_action(Did::new("did:exo:agent").unwrap())),
            now: Timestamp::new(1_500_000, 0),
        };
        let body = serde_json::to_vec(&EmitReceiptRequest {
            validation: request.clone(),
            subject_signature: sign_action(&request, &subject_keypair()),
            subject_public_key: None,
        })
        .unwrap();

        let response = avc_router(Arc::clone(&state))
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/avc/receipts/emit")
                    .header("content-type", "application/json")
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = response.status();
        let response_body = read_body(response).await;
        (status, state, response_body)
    }

    fn unreachable_postgres_pool() -> PgPool {
        sqlx::postgres::PgPoolOptions::new()
            .max_connections(1)
            .acquire_timeout(std::time::Duration::from_millis(100))
            .connect_lazy("postgres://exochain:test@127.0.0.1:1/exochain_test")
            .unwrap()
    }

    async fn stamp_hash_only_claim(
        source: AvcReceiptExternalTimestampSource,
        body: serde_json::Value,
    ) -> (StatusCode, Vec<u8>) {
        let signer: AvcReceiptSigner = Arc::new(|payload: &[u8]| validator_keypair().sign(payload));
        let state =
            AvcApiState::new_with_external_timestamp_source(validator_did(), signer, source);
        let response = avc_router(Arc::new(state))
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/avc/claims/stamp")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&body).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = response.status();
        (status, read_body(response).await)
    }

    fn hash_only_claim_body(preimage_hash: &str) -> serde_json::Value {
        serde_json::json!({
            "preimage_hash": preimage_hash,
            "hash_profile": "blake3-256",
            "kind": "crosschecked.action_receipt.v2"
        })
    }

    #[tokio::test]
    async fn hash_only_claim_stamp_returns_microsoft_rfc3161_leaf_without_trust_receipt() {
        let preimage = "e912bfa2388277537cca0f8dc67588d79b99e498cd14e1bb0ea1ab7298d64c12";
        let (status, body) = stamp_hash_only_claim(
            fixed_rfc3161_external_timestamp_source(),
            hash_only_claim_body(preimage),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(value["preimage_hash"], preimage);
        assert_eq!(value["hash_profile"], "blake3-256");
        assert_eq!(value["kind"], "crosschecked.action_receipt.v2");
        assert_eq!(value["proof_kind"], "Rfc3161");
        assert_eq!(value["authority_did"], MICROSOFT_PUBLIC_RSA_TSA_DID);
        assert_eq!(value["timestamp_provenance"], "ExternalTimestampAuthority");
        assert_eq!(
            value["rfc3161"]["policy_oid"],
            MICROSOFT_ARTIFACT_SIGNING_POLICY_OID
        );
        assert_eq!(value["rfc3161"]["serial_number_hex"], "6a1c57054080");
        assert!(
            !value["rfc3161"]["token_der_base64"]
                .as_str()
                .unwrap()
                .is_empty()
        );
        assert!(value.get("receipt").is_none());
        assert!(value.get("receipt_hash").is_none());
    }

    #[tokio::test]
    async fn hash_only_claim_stamp_fails_closed_when_rfc3161_is_unconfigured() {
        let (status, body) = stamp_hash_only_claim(
            AvcReceiptExternalTimestampSource::Unconfigured,
            hash_only_claim_body(
                "e912bfa2388277537cca0f8dc67588d79b99e498cd14e1bb0ea1ab7298d64c12",
            ),
        )
        .await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        let text = String::from_utf8_lossy(&body);
        assert!(text.contains("class: unconfigured"), "{text}");
    }

    #[tokio::test]
    async fn hash_only_claim_stamp_rejects_blob_fields_and_unknown_kind() {
        let mut body = hash_only_claim_body(
            "e912bfa2388277537cca0f8dc67588d79b99e498cd14e1bb0ea1ab7298d64c12",
        );
        body["blob"] = serde_json::json!("never-store-the-preimage");
        let (status, _) =
            stamp_hash_only_claim(fixed_rfc3161_external_timestamp_source(), body).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);

        let mut body = hash_only_claim_body(
            "e912bfa2388277537cca0f8dc67588d79b99e498cd14e1bb0ea1ab7298d64c12",
        );
        body["kind"] = serde_json::json!("not-a-supported-kind");
        let (status, _) =
            stamp_hash_only_claim(fixed_rfc3161_external_timestamp_source(), body).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    #[ignore = "live Microsoft TSA hash-only claim hop; set EXO_AVC_RFC3161_LIVE_PREFLIGHT=1"]
    async fn live_hash_only_claim_stamp_verifies_microsoft_rfc3161_token() {
        if std::env::var("EXO_AVC_RFC3161_LIVE_PREFLIGHT")
            .ok()
            .as_deref()
            != Some("1")
        {
            eprintln!("skipping live hash-only claim stamp; set EXO_AVC_RFC3161_LIVE_PREFLIGHT=1");
            return;
        }
        let preimage = Hash256::digest(b"crosschecked.anchor.exhibit.v1:2026-08-21");
        let canonical = hash_only_claim_canonical_bytes(
            &preimage,
            HASH_ONLY_CLAIM_HASH_PROFILE,
            HASH_ONLY_CLAIM_KIND_ACTION_RECEIPT_V2,
        )
        .unwrap();
        let digest = Sha256::digest(&canonical);
        let mut message_imprint_sha256 = [0u8; 32];
        message_imprint_sha256.copy_from_slice(&digest);
        let subject_hash = Hash256::digest(&canonical);
        let request = crate::avc_rfc3161::build_timestamp_request_from_imprint(
            message_imprint_sha256,
            &canonical,
            MICROSOFT_ARTIFACT_SIGNING_POLICY_OID,
        )
        .unwrap();
        let started = std::time::Instant::now();
        let response = reqwest::Client::new()
            .post(crate::avc_rfc3161::MICROSOFT_ARTIFACT_SIGNING_TIMESTAMP_URL)
            .header("Content-Type", "application/timestamp-query")
            .header("Accept", "application/timestamp-reply")
            .body(request.der.clone())
            .send()
            .await
            .expect("microsoft tsa transport");
        let http_status = response.status();
        let response_der = response.bytes().await.expect("microsoft tsa body").to_vec();
        println!(
            "live_hash_only_claim tsa_http={} bytes={} elapsed_ms={}",
            http_status.as_u16(),
            response_der.len(),
            started.elapsed().as_millis()
        );
        let inspected = crate::avc_rfc3161::inspect_timestamp_response_without_spki_pin(
            &response_der,
            subject_hash,
            request.message_imprint_sha256,
            &request.nonce_hex,
            MICROSOFT_ARTIFACT_SIGNING_POLICY_OID,
        );
        let inspected = match inspected {
            Ok(verified) => verified,
            Err(error) => {
                let reason = error.to_string();
                let redacted = if reason.len() > 240 {
                    format!("{}...(redacted)", &reason[..240])
                } else {
                    reason
                };
                panic!("microsoft token inspect failed: {redacted}");
            }
        };
        let signer_matches_fixture =
            inspected.tsa_public_key_spki_der_hex == MICROSOFT_FIXTURE_SIGNER_SPKI_HEX;
        let signer_matches_live_20260627 =
            inspected.tsa_public_key_spki_der_hex == MICROSOFT_LIVE_SIGNER_SPKI_HEX_20260627;
        println!(
            "live_hash_only_claim inspect serial={} oid={} did={} tsa_subject={} issued_at_ms={} signer_pin_fixture={} signer_pin_20260627={}",
            inspected.serial_number_hex,
            inspected.policy_oid,
            MICROSOFT_PUBLIC_RSA_TSA_DID,
            inspected.tsa_subject,
            inspected.issued_at.physical_ms,
            signer_matches_fixture,
            signer_matches_live_20260627
        );
        let source = AvcReceiptExternalTimestampSource::Rfc3161 {
            endpoint: Arc::new(
                crate::avc_rfc3161::MICROSOFT_ARTIFACT_SIGNING_TIMESTAMP_URL.to_owned(),
            ),
            authority_did: Did::new(MICROSOFT_PUBLIC_RSA_TSA_DID).unwrap(),
            authority_public_key_spki_der_hexes: Arc::new(vec![
                MICROSOFT_FIXTURE_SIGNER_SPKI_HEX.to_owned(),
                MICROSOFT_LIVE_SIGNER_SPKI_HEX_20260627.to_owned(),
            ]),
            issuing_ca_spki_der_hexes: Arc::new(vec![MICROSOFT_FIXTURE_CA_SPKI_HEX.to_owned()]),
            policy_oid: Arc::new(MICROSOFT_ARTIFACT_SIGNING_POLICY_OID.to_owned()),
            client: reqwest::Client::new(),
        };
        let proof = source
            .issue_hash_only_claim_proof(subject_hash, message_imprint_sha256, &canonical)
            .await;
        let proof = match proof {
            Ok(proof) => proof,
            Err(error) => {
                let reason = error.to_string();
                let redacted = if reason.len() > 240 {
                    format!("{}...(redacted)", &reason[..240])
                } else {
                    reason
                };
                panic!(
                    "hash-only stamp verify failed closed (inspect_ok serial={} fixture_pin={} live_20260627_pin={}): {redacted}",
                    inspected.serial_number_hex,
                    signer_matches_fixture,
                    signer_matches_live_20260627
                );
            }
        };
        assert_eq!(
            proof.proof_kind,
            exo_avc::AvcReceiptExternalTimestampProofKind::Rfc3161
        );
        assert_eq!(
            proof.authority_did.to_string(),
            MICROSOFT_PUBLIC_RSA_TSA_DID
        );
        let rfc3161 = proof.rfc3161.as_ref().expect("rfc3161 leaf");
        assert_eq!(rfc3161.policy_oid, MICROSOFT_ARTIFACT_SIGNING_POLICY_OID);
        assert!(!rfc3161.serial_number_hex.is_empty());
        assert!(!rfc3161.token_der_base64.is_empty());
        println!(
            "live_hash_only_claim verified serial={} oid={} did={} tsa_subject={}",
            rfc3161.serial_number_hex, rfc3161.policy_oid, proof.authority_did, rfc3161.tsa_subject
        );
    }

    async fn issue_credential(app: Router, credential: AutonomousVolitionCredential) -> StatusCode {
        let body = serde_json::to_vec(&IssueRequest { credential }).unwrap();
        app.oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/avc/issue")
                .header("content-type", "application/json")
                .body(Body::from(body))
                .unwrap(),
        )
        .await
        .unwrap()
        .status()
    }

    #[test]
    fn durable_state_runtime_record_detection_covers_each_record_kind() {
        assert!(!durable_state_has_runtime_records(
            &AvcRegistryDurableState::default()
        ));

        let credential = baseline_credential();
        let credential_id = credential.id().unwrap();
        let mut credential_state = AvcRegistryDurableState::default();
        credential_state
            .credentials
            .insert(credential_id, credential.clone());
        assert!(durable_state_has_runtime_records(&credential_state));

        let mut revocation_state = AvcRegistryDurableState::default();
        revocation_state.revocations.insert(
            credential_id,
            AvcRevocation {
                schema_version: AVC_SCHEMA_VERSION,
                credential_id,
                revoker_did: Did::new("did:exo:issuer").unwrap(),
                reason: AvcRevocationReason::IssuerRevoked,
                created_at: Timestamp::new(2, 0),
                signature: Signature::from_bytes([0x44; 64]),
            },
        );
        assert!(durable_state_has_runtime_records(&revocation_state));

        let validation = AvcValidationResult {
            credential_id,
            decision: AvcDecision::Allow,
            reason_codes: Vec::new(),
            normalized_holder_did: credential.subject_did.clone(),
            valid_until: credential.expires_at,
            receipt: None,
        };
        let receipt = create_trust_receipt(
            &validation,
            None,
            validator_did(),
            Timestamp::new(1_500_000, 0),
            |bytes| validator_keypair().sign(bytes),
        )
        .unwrap();
        let mut receipt_state = AvcRegistryDurableState::default();
        receipt_state.receipts.insert(receipt.receipt_id, receipt);
        assert!(durable_state_has_runtime_records(&receipt_state));
    }

    #[test]
    fn file_durable_registry_round_trips_records_and_rejects_bad_files() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(AVC_REGISTRY_DURABLE_STATE_FILE);
        let mut registry = InMemoryAvcRegistry::new();
        registry.put_public_key(Did::new("did:exo:issuer").unwrap(), issuer_keypair().public);
        let credential = baseline_credential();
        let credential_id = registry.put_credential(credential.clone()).unwrap();
        let state = registry.durable_state();

        persist_file_durable_registry_state(&state, &path).unwrap();
        let loaded = load_file_durable_registry(&path).unwrap();
        assert_eq!(loaded.credential_count(), 1);
        assert_eq!(loaded.get_credential(&credential_id), Some(credential));
        assert_eq!(
            loaded.resolve_public_key(&Did::new("did:exo:issuer").unwrap()),
            None,
            "durable files must not persist trust anchors"
        );

        let empty_path = dir.path().join("empty.cbor");
        std::fs::write(&empty_path, []).unwrap();
        let empty_error = load_file_durable_registry(&empty_path)
            .unwrap_err()
            .to_string();
        assert!(empty_error.contains("is empty"));

        let directory_error = load_file_durable_registry(dir.path())
            .unwrap_err()
            .to_string();
        assert!(directory_error.contains("failed to read AVC durable registry"));

        let corrupt_path = dir.path().join("corrupt.cbor");
        std::fs::write(&corrupt_path, b"not cbor").unwrap();
        let corrupt_error = load_file_durable_registry(&corrupt_path)
            .unwrap_err()
            .to_string();
        assert!(corrupt_error.contains("failed to decode AVC durable registry"));

        let mut invalid_state = AvcRegistryDurableState::default();
        invalid_state
            .credentials
            .insert(Hash256::from_bytes([0x99; 32]), baseline_credential());
        let invalid_bytes = encode_durable_registry_state(&invalid_state).unwrap();
        let invalid_error = decode_durable_registry_bytes(&invalid_bytes, "invalid")
            .unwrap_err()
            .to_string();
        assert!(invalid_error.contains("failed to validate AVC durable registry"));
    }

    #[test]
    fn file_durable_registry_loads_pre_lynk_receipt_without_rewriting_identity() {
        #[derive(Serialize)]
        struct PreLynkExtendedReceiptSigningPayload<'a> {
            domain: &'static str,
            schema_version: u16,
            credential_id: &'a Hash256,
            action_id: Option<&'a Hash256>,
            action_commitment_hash: Option<&'a Hash256>,
            action_descriptor: Option<&'a AvcActionDescriptor>,
            action_descriptor_hash: Option<&'a Hash256>,
            previous_receipt_hash: Option<&'a Hash256>,
            timestamp_provenance: Option<&'a AvcReceiptTimestampProvenance>,
            external_timestamp_proof: Option<&'a AvcReceiptExternalTimestampProof>,
            validator_did: &'a Did,
            decision: &'a AvcDecision,
            reason_codes: &'a [AvcReasonCode],
            created_at: &'a Timestamp,
            validation_hash: &'a Hash256,
        }

        #[derive(Serialize)]
        struct PreLynkReceiptWire<'a> {
            schema_version: u16,
            receipt_id: &'a Hash256,
            credential_id: &'a Hash256,
            action_id: Option<&'a Hash256>,
            action_commitment_hash: Option<&'a Hash256>,
            action_descriptor: Option<&'a AvcActionDescriptor>,
            action_descriptor_hash: Option<&'a Hash256>,
            previous_receipt_hash: Option<&'a Hash256>,
            timestamp_provenance: Option<&'a AvcReceiptTimestampProvenance>,
            external_timestamp_proof: Option<&'a AvcReceiptExternalTimestampProof>,
            validator_did: &'a Did,
            decision: &'a AvcDecision,
            reason_codes: &'a [AvcReasonCode],
            created_at: &'a Timestamp,
            validation_hash: &'a Hash256,
            signature: &'a Signature,
        }

        #[derive(Serialize)]
        struct PreLynkDurableStateWire<'a> {
            credentials: &'a BTreeMap<Hash256, AutonomousVolitionCredential>,
            revocations: &'a BTreeMap<Hash256, AvcRevocation>,
            receipts: BTreeMap<Hash256, PreLynkReceiptWire<'a>>,
            receipt_chain_head: Option<Hash256>,
        }

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(AVC_REGISTRY_DURABLE_STATE_FILE);
        let mut registry = InMemoryAvcRegistry::new();
        registry.put_public_key(Did::new("did:exo:issuer").unwrap(), issuer_keypair().public);
        let credential = baseline_credential();
        let credential_id = registry.put_credential(credential.clone()).unwrap();
        let validation = AvcValidationResult {
            credential_id,
            decision: AvcDecision::Allow,
            reason_codes: vec![AvcReasonCode::Valid],
            normalized_holder_did: credential.subject_did,
            valid_until: credential.expires_at,
            receipt: None,
        };
        let mut receipt = create_trust_receipt_with_evidence(
            &validation,
            Some(Hash256::from_bytes([0x71; 32])),
            AvcTrustReceiptEvidence {
                action_commitment_hash: Some(Hash256::from_bytes([0x72; 32])),
                action_descriptor: None,
                llm_usage_evidence_hash: None,
                payment_evidence_hash: None,
                previous_receipt_hash: None,
                timestamp_provenance: Some(AvcReceiptTimestampProvenance::FixedTestTimestamp),
                external_timestamp_proof: None,
            },
            validator_did(),
            Timestamp::new(1_500_001, 0),
            |payload| validator_keypair().sign(payload),
        )
        .unwrap();
        let historical_payload = PreLynkExtendedReceiptSigningPayload {
            domain: AVC_RECEIPT_SIGNING_DOMAIN,
            schema_version: receipt.schema_version,
            credential_id: &receipt.credential_id,
            action_id: receipt.action_id.as_ref(),
            action_commitment_hash: receipt.action_commitment_hash.as_ref(),
            action_descriptor: receipt.action_descriptor.as_ref(),
            action_descriptor_hash: receipt.action_descriptor_hash.as_ref(),
            previous_receipt_hash: receipt.previous_receipt_hash.as_ref(),
            timestamp_provenance: receipt.timestamp_provenance.as_ref(),
            external_timestamp_proof: receipt.external_timestamp_proof.as_ref(),
            validator_did: &receipt.validator_did,
            decision: &receipt.decision,
            reason_codes: &receipt.reason_codes,
            created_at: &receipt.created_at,
            validation_hash: &receipt.validation_hash,
        };
        let mut historical_bytes = Vec::new();
        ciborium::into_writer(&historical_payload, &mut historical_bytes).unwrap();
        receipt.receipt_id = Hash256::digest(&historical_bytes);
        receipt.signature = validator_keypair().sign(&historical_bytes);
        // Receipts stored before issue #897 never carried their signed bytes.
        receipt.signed_payload = None;
        let historical_id = receipt.receipt_id;
        let historical_signature = receipt.signature.clone();

        let durable = registry.durable_state();
        let historical_wire_receipt = PreLynkReceiptWire {
            schema_version: receipt.schema_version,
            receipt_id: &receipt.receipt_id,
            credential_id: &receipt.credential_id,
            action_id: receipt.action_id.as_ref(),
            action_commitment_hash: receipt.action_commitment_hash.as_ref(),
            action_descriptor: receipt.action_descriptor.as_ref(),
            action_descriptor_hash: receipt.action_descriptor_hash.as_ref(),
            previous_receipt_hash: receipt.previous_receipt_hash.as_ref(),
            timestamp_provenance: receipt.timestamp_provenance.as_ref(),
            external_timestamp_proof: receipt.external_timestamp_proof.as_ref(),
            validator_did: &receipt.validator_did,
            decision: &receipt.decision,
            reason_codes: &receipt.reason_codes,
            created_at: &receipt.created_at,
            validation_hash: &receipt.validation_hash,
            signature: &receipt.signature,
        };
        let mut historical_receipts = BTreeMap::new();
        historical_receipts.insert(historical_id, historical_wire_receipt);
        let historical_wire_state = PreLynkDurableStateWire {
            credentials: &durable.credentials,
            revocations: &durable.revocations,
            receipts: historical_receipts,
            receipt_chain_head: Some(historical_id),
        };
        let mut historical_durable_cbor = Vec::new();
        ciborium::into_writer(&historical_wire_state, &mut historical_durable_cbor).unwrap();
        assert!(
            !historical_durable_cbor
                .windows("llm_usage_evidence_hash".len())
                .any(|window| window == b"llm_usage_evidence_hash"),
            "the pre-LYNK durable fixture must omit the later wire field"
        );
        std::fs::write(&path, historical_durable_cbor).unwrap();

        let mut loaded = load_file_durable_registry(&path).unwrap();
        assert_eq!(loaded.get_receipt(&historical_id), Some(receipt));
        assert_eq!(loaded.receipt_chain_head(), Some(historical_id));
        loaded.put_receipt_validator_public_key(validator_did(), validator_keypair().public);
        loaded.validate_loaded_receipts().unwrap();
        let revalidated = loaded.get_receipt(&historical_id).unwrap();
        assert_eq!(revalidated.receipt_id, historical_id);
        assert_eq!(revalidated.signature, historical_signature);
    }

    #[tokio::test]
    async fn issue_registers_credential() {
        let state = fresh_state();
        let app = avc_router(Arc::clone(&state));
        let credential = baseline_credential();
        let cred_id = credential.id().unwrap();
        let body = serde_json::to_vec(&IssueRequest { credential }).unwrap();
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/avc/issue")
                    .header("content-type", "application/json")
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let resp_bytes = read_body(response).await;
        let parsed: IssueResponse = serde_json::from_slice(&resp_bytes).unwrap();
        assert_eq!(parsed.credential_id, format!("{cred_id}"));
        assert_eq!(parsed.status, "registered");
    }

    #[tokio::test]
    async fn durable_registry_restores_issued_credentials_for_receipt_emit_after_restart() {
        let dir = tempfile::tempdir().unwrap();
        let (state, _store) = durable_finality_state(dir.path()).await;
        let app = avc_router(Arc::clone(&state));
        let credential = baseline_credential();
        let credential_id = credential.id().unwrap();
        let body = serde_json::to_vec(&IssueRequest {
            credential: credential.clone(),
        })
        .unwrap();

        let response = app
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/avc/issue")
                    .header("content-type", "application/json")
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        let (restarted, _store) = durable_finality_state(dir.path()).await;
        assert_eq!(restarted.registry.lock().unwrap().credential_count(), 1);
        let request = AvcValidationRequest {
            credential,
            action: Some(baseline_action(Did::new("did:exo:agent").unwrap())),
            now: Timestamp::new(1_500_000, 0),
        };
        let action_id = request.action.as_ref().unwrap().action_id;
        let body = serde_json::to_vec(&EmitReceiptRequest {
            subject_signature: sign_action(&request, &subject_keypair()),
            validation: request,
            subject_public_key: None,
        })
        .unwrap();

        let app = avc_router(Arc::clone(&restarted));
        let response = app
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/avc/receipts/emit")
                    .header("content-type", "application/json")
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        let parsed: EmitReceiptResponse =
            serde_json::from_slice(&read_body(response).await).unwrap();
        assert_eq!(parsed.receipt.credential_id, credential_id);
        assert_eq!(parsed.receipt.action_id, Some(action_id));

        let (restarted_again, _store) = durable_finality_state(dir.path()).await;
        assert_eq!(
            restarted_again.registry.lock().unwrap().credential_count(),
            1
        );
        assert_eq!(restarted_again.registry.lock().unwrap().receipt_count(), 1);
    }

    #[tokio::test]
    async fn durable_registry_startup_rejects_empty_file() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join(AVC_REGISTRY_DURABLE_STATE_FILE), []).unwrap();
        let signer: AvcReceiptSigner = Arc::new(|payload: &[u8]| validator_keypair().sign(payload));

        let error = match AvcApiState::with_durable_registry(
            dir.path(),
            validator_did(),
            signer,
            None,
            None,
            false,
        )
        .await
        {
            Ok(_) => panic!("empty AVC durable registry file must fail closed at startup"),
            Err(error) => error.to_string(),
        };

        assert!(error.contains("AVC durable registry"));
        assert!(error.contains("is empty"));
    }

    #[tokio::test]
    async fn durable_registry_file_wrapper_restores_successful_mutation() {
        let dir = tempfile::tempdir().unwrap();
        let state = fresh_durable_state(dir.path()).await;
        let credential = baseline_credential();
        let credential_id = credential.id().unwrap();

        let stored_id = with_registry_blocking(Arc::clone(&state), true, move |registry| {
            registry.put_credential(credential).map_err(map_avc_error)
        })
        .await
        .unwrap();

        assert_eq!(stored_id, credential_id);
        let reloaded = fresh_durable_state(dir.path()).await;
        let registry = reloaded.registry.lock().unwrap();
        assert_eq!(registry.credential_count(), 1);
        assert!(
            registry.get_credential(&credential_id).is_some(),
            "file durability wrapper must persist accepted registry mutations"
        );
        assert_eq!(
            registry.resolve_public_key(&Did::new("did:exo:issuer").unwrap()),
            Some(issuer_keypair().public),
            "startup trust seeding remains separate from durable records"
        );
    }

    #[tokio::test]
    async fn durable_registry_read_only_access_does_not_create_runtime_file() {
        let dir = tempfile::tempdir().unwrap();
        let state = fresh_durable_state(dir.path()).await;
        let file_path = dir.path().join(AVC_REGISTRY_DURABLE_STATE_FILE);

        let count = with_registry_blocking(Arc::clone(&state), false, |registry| {
            Ok(registry.credential_count())
        })
        .await
        .unwrap();

        assert_eq!(count, 0);
        assert!(
            !file_path.exists(),
            "read-only registry access must not create an empty durable runtime file"
        );
    }

    #[tokio::test]
    async fn postgres_durable_registry_fails_closed_when_database_is_unreachable() {
        let dir = tempfile::tempdir().unwrap();
        let pool = unreachable_postgres_pool();
        let signer: AvcReceiptSigner = Arc::new(|payload: &[u8]| validator_keypair().sign(payload));
        let startup_error = match AvcApiState::with_durable_registry(
            dir.path(),
            validator_did(),
            Arc::clone(&signer),
            Some(pool.clone()),
            None,
            false,
        )
        .await
        {
            Ok(_) => panic!("unreachable Postgres pool must fail closed at AVC startup"),
            Err(error) => error.to_string(),
        };
        assert!(startup_error.contains("failed to begin AVC Postgres registry transaction"));

        let state = AvcApiState {
            registry: Arc::new(Mutex::new(InMemoryAvcRegistry::new())),
            validator_did: validator_did(),
            receipt_signer: signer,
            external_timestamp_source: AvcReceiptExternalTimestampSource::Unconfigured,
            receipt_clock: Arc::new(Mutex::new(HybridClock::new())),
            require_external_timestamp: false,
            finality_store: None,
            require_exochain_finality: false,
            finality_anchor_faults_remaining: Arc::new(AtomicUsize::new(0)),
            lynk_response_attestation_faults_remaining: Arc::new(AtomicUsize::new(0)),
            durability: AvcRegistryDurability::Postgres(pool.clone()),
            receipt_mmr: Arc::default(),
            authority: Arc::new(Mutex::new(
                exo_authority::delegation::DelegationRegistry::new(),
            )),
        };
        seed_avc_trust_keys(&state);
        let state = Arc::new(state);
        let app = avc_router(Arc::clone(&state));
        assert_eq!(
            issue_credential(app, baseline_credential()).await,
            StatusCode::INTERNAL_SERVER_ERROR
        );
        assert_eq!(state.registry.lock().unwrap().credential_count(), 0);

        let persist_error = tokio::task::spawn_blocking(move || {
            persist_durable_registry(
                &InMemoryAvcRegistry::new(),
                &AvcRegistryDurability::Postgres(pool),
            )
            .unwrap_err()
            .to_string()
        })
        .await
        .unwrap();
        assert!(persist_error.contains("failed to begin AVC Postgres registry transaction"));
    }

    #[tokio::test]
    async fn postgres_durable_registry_preserves_trust_anchors_across_multiple_mutations() {
        let pool = match postgres_avc_test_pool().await {
            Some(pool) => pool,
            None => return,
        };
        let dir = tempfile::tempdir().unwrap();
        let signer: AvcReceiptSigner = Arc::new(|payload: &[u8]| validator_keypair().sign(payload));
        let finality = Arc::new(Mutex::new(
            crate::store::SqliteDagStore::open(dir.path()).expect("sqlite finality store"),
        ));
        let mut state = AvcApiState::with_durable_registry(
            dir.path(),
            validator_did(),
            Arc::clone(&signer),
            Some(pool.clone()),
            Some(finality),
            false,
        )
        .await
        .expect("Postgres AVC state");
        let trusted_now = Timestamp::new(1_600_000, 0);
        state.external_timestamp_source = fixed_external_timestamp_source(trusted_now);
        seed_avc_trust_keys(&state);
        let state = Arc::new(state);
        let app = avc_router(Arc::clone(&state));

        let mut first_draft = baseline_draft();
        first_draft.delegated_intent.purpose = "postgres anchor persistence one".into();
        first_draft.expires_at = Some(Timestamp::new(trusted_now.physical_ms + 1_000_000, 0));
        let first = {
            let kp = issuer_keypair();
            issue_avc(first_draft, |bytes| kp.sign(bytes)).unwrap()
        };
        let mut second_draft = baseline_draft();
        second_draft.delegated_intent.purpose = "postgres anchor persistence two".into();
        second_draft.expires_at = Some(Timestamp::new(trusted_now.physical_ms + 1_000_000, 0));
        let second = {
            let kp = issuer_keypair();
            issue_avc(second_draft, |bytes| kp.sign(bytes)).unwrap()
        };
        assert_eq!(
            issue_credential(app.clone(), first).await,
            StatusCode::OK,
            "first Postgres-backed issue must persist"
        );
        assert_eq!(
            issue_credential(app.clone(), second.clone()).await,
            StatusCode::OK,
            "second Postgres-backed issue must not wipe issuer trust anchors"
        );

        {
            let registry = state.registry.lock().unwrap();
            assert_eq!(registry.credential_count(), 2);
            assert_eq!(
                registry.resolve_public_key(&Did::new("did:exo:issuer").unwrap()),
                Some(issuer_keypair().public)
            );
            assert_eq!(
                registry.resolve_public_key(&Did::new("did:exo:agent").unwrap()),
                Some(subject_keypair().public)
            );
        }

        let request = AvcValidationRequest {
            credential: second,
            action: Some(baseline_action(Did::new("did:exo:agent").unwrap())),
            now: Timestamp::new(1_500_000, 0),
        };
        let body = serde_json::to_vec(&EmitReceiptRequest {
            validation: request.clone(),
            subject_signature: sign_action(&request, &subject_keypair()),
            subject_public_key: None,
        })
        .unwrap();
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/avc/receipts/emit")
                    .header("content-type", "application/json")
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            response.status(),
            StatusCode::OK,
            "receipt emission after the second Postgres mutation must still resolve subject keys"
        );

        let reloaded = AvcApiState::with_durable_registry(
            dir.path(),
            validator_did(),
            signer,
            Some(pool.clone()),
            None,
            false,
        )
        .await
        .expect("reloaded Postgres AVC state");
        seed_avc_trust_keys(&reloaded);
        assert_eq!(reloaded.registry.lock().unwrap().credential_count(), 2);
        assert_eq!(reloaded.registry.lock().unwrap().receipt_count(), 1);
        clear_postgres_avc_registry_state(&pool)
            .await
            .expect("clean up Postgres AVC state");
    }

    #[tokio::test]
    async fn durable_registry_rolls_back_issue_when_persistence_fails() {
        let dir = tempfile::tempdir().unwrap();
        let state = fresh_durable_state(dir.path()).await;
        std::fs::remove_dir_all(dir.path()).unwrap();
        let app = avc_router(Arc::clone(&state));
        let credential = baseline_credential();
        let body = serde_json::to_vec(&IssueRequest { credential }).unwrap();

        let response = app
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/avc/issue")
                    .header("content-type", "application/json")
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(
            state.registry.lock().unwrap().credential_count(),
            0,
            "failed persistence must not leave an in-memory credential that callers think was rejected"
        );
    }

    #[tokio::test]
    async fn registry_operation_error_rolls_back_in_memory_mutation() {
        let state = fresh_state();
        let credential = baseline_credential();
        let credential_id = credential.id().unwrap();
        let error = with_registry_blocking(Arc::clone(&state), false, move |registry| {
            registry.put_credential(credential).unwrap();
            Err::<(), _>((StatusCode::BAD_REQUEST, "synthetic rejection".into()))
        })
        .await
        .unwrap_err();

        assert_eq!(error.0, StatusCode::BAD_REQUEST);
        assert!(
            state
                .registry
                .lock()
                .unwrap()
                .get_credential(&credential_id)
                .is_none()
        );
    }

    #[tokio::test]
    async fn registry_task_fails_closed_when_mutex_is_poisoned() {
        let state = fresh_state();
        let registry = Arc::clone(&state.registry);
        let _ = std::panic::catch_unwind(move || {
            let _guard = registry.lock().unwrap();
            panic!("poison AVC registry mutex for fail-closed test");
        });

        let error = with_registry_blocking(state, false, |_registry| Ok(()))
            .await
            .unwrap_err();
        assert_eq!(error.0, StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(error.1, "AVC registry unavailable");
    }

    #[tokio::test]
    async fn registry_task_panic_fails_closed() {
        let state = fresh_state();
        let error = with_registry_blocking(state, false, |_registry| -> ApiResult<()> {
            panic!("synthetic AVC registry worker panic")
        })
        .await
        .unwrap_err();

        assert_eq!(error.0, StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(error.1, "AVC registry task failed");
    }

    #[tokio::test]
    async fn issue_rejects_invalid_issuer_signature_without_storing_credential() {
        let state = fresh_state();
        let app = avc_router(Arc::clone(&state));
        let mut credential = baseline_credential();
        credential.delegated_intent.purpose = "tampered after signing".into();
        let forged_id = credential.id().unwrap();
        let body = serde_json::to_vec(&IssueRequest { credential }).unwrap();

        let response = app
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/avc/issue")
                    .header("content-type", "application/json")
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let registry = state.registry.lock().unwrap();
        assert_eq!(
            registry.credential_count(),
            0,
            "invalid issuer signatures must not be stored"
        );
        assert!(
            registry.get_credential(&forged_id).is_none(),
            "forged credential id must remain absent"
        );
    }

    #[tokio::test]
    async fn issue_rejects_unknown_issuer_without_storing_credential() {
        let state = fresh_state();
        let app = avc_router(Arc::clone(&state));
        let mut credential = baseline_credential();
        credential.issuer_did = Did::new("did:exo:unknown-issuer").unwrap();
        let forged_id = credential.id().unwrap();
        let body = serde_json::to_vec(&IssueRequest { credential }).unwrap();

        let response = app
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/avc/issue")
                    .header("content-type", "application/json")
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let registry = state.registry.lock().unwrap();
        assert_eq!(
            registry.credential_count(),
            0,
            "unresolved issuers must not be stored"
        );
        assert!(
            registry.get_credential(&forged_id).is_none(),
            "unknown-issuer credential id must remain absent"
        );
    }

    #[tokio::test]
    async fn delegate_rejects_invalid_child_signature_without_storing_credential() {
        let state = fresh_state();
        let parent = delegating_parent();
        let parent_id = parent.id().unwrap();
        state
            .registry
            .lock()
            .unwrap()
            .put_credential(parent.clone())
            .unwrap();
        let mut credential = delegated_child(&parent, AutonomyLevel::Draft, vec![Permission::Read]);
        credential.delegated_intent.purpose = "tampered delegated purpose".into();
        let forged_id = credential.id().unwrap();

        let response = post_delegate(&state, &parent_id, credential).await;

        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let registry = state.registry.lock().unwrap();
        assert!(
            registry.get_credential(&forged_id).is_none(),
            "forged delegated credential id must remain absent"
        );
        assert!(registry.get_credential(&parent_id).is_some());
        assert_eq!(registry.credential_count(), 1);
    }

    fn delegating_parent() -> AutonomousVolitionCredential {
        let mut draft = baseline_draft();
        draft.delegated_intent.delegation_allowed = true;
        draft.delegated_intent.autonomy_level = AutonomyLevel::ExecuteWithinBounds;
        draft.constraints.max_delegation_depth = 1;
        let kp = issuer_keypair();
        issue_avc(draft, |bytes| kp.sign(bytes)).unwrap()
    }

    fn delegated_child(
        parent: &AutonomousVolitionCredential,
        autonomy_level: AutonomyLevel,
        permissions: Vec<Permission>,
    ) -> AutonomousVolitionCredential {
        let mut draft = baseline_draft();
        draft.created_at = parent.created_at;
        draft.expires_at = parent.expires_at;
        draft.parent_avc_id = Some(parent.id().unwrap());
        draft.delegated_intent.autonomy_level = autonomy_level;
        draft.authority_scope.permissions = permissions;
        draft.constraints.max_delegation_depth = 0;
        let kp = issuer_keypair();
        issue_avc(draft, |bytes| kp.sign(bytes)).unwrap()
    }

    async fn post_delegate(
        state: &Arc<AvcApiState>,
        parent_credential_id: &Hash256,
        child_credential: AutonomousVolitionCredential,
    ) -> axum::http::Response<Body> {
        let app = avc_router(Arc::clone(state));
        let body = serde_json::to_vec(&DelegateRequest {
            parent_credential_id: format!("{parent_credential_id}"),
            child_credential,
        })
        .unwrap();
        app.oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/avc/delegate")
                .header("content-type", "application/json")
                .body(Body::from(body))
                .unwrap(),
        )
        .await
        .unwrap()
    }

    #[tokio::test]
    async fn delegate_rejects_missing_parent_without_storing_child() {
        let state = fresh_state();
        let mut draft = baseline_draft();
        let parent_id = Hash256::from_bytes([0x42; 32]);
        draft.parent_avc_id = Some(parent_id);
        let credential = {
            let kp = issuer_keypair();
            issue_avc(draft, |bytes| kp.sign(bytes)).unwrap()
        };
        let credential_id = credential.id().unwrap();

        let response = post_delegate(&state, &parent_id, credential).await;

        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let registry = state.registry.lock().unwrap();
        assert!(
            registry.get_credential(&credential_id).is_none(),
            "missing parent must not store the child"
        );
        assert_eq!(registry.credential_count(), 0);
    }

    #[tokio::test]
    async fn delegate_rejects_broader_child_without_storing_it() {
        let state = fresh_state();
        let parent = delegating_parent();
        let parent_id = parent.id().unwrap();
        state
            .registry
            .lock()
            .unwrap()
            .put_credential(parent.clone())
            .unwrap();
        let child = delegated_child(
            &parent,
            AutonomyLevel::DelegateWithinBounds,
            vec![Permission::Read, Permission::Write],
        );
        let child_id = child.id().unwrap();

        let response = post_delegate(&state, &parent_id, child).await;

        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let registry = state.registry.lock().unwrap();
        assert!(
            registry.get_credential(&child_id).is_none(),
            "broader child must not be stored"
        );
        assert!(registry.get_credential(&parent_id).is_some());
        assert_eq!(registry.credential_count(), 1);
    }

    #[tokio::test]
    async fn delegate_rejects_objective_outside_parent_without_storing_child() {
        let state = fresh_state();
        let parent = delegating_parent();
        let parent_id = parent.id().unwrap();
        state
            .registry
            .lock()
            .unwrap()
            .put_credential(parent.clone())
            .unwrap();
        let mut draft = baseline_draft();
        draft.created_at = parent.created_at;
        draft.expires_at = parent.expires_at;
        draft.parent_avc_id = Some(parent_id);
        draft.delegated_intent.autonomy_level = AutonomyLevel::Draft;
        draft.delegated_intent.allowed_objectives = vec!["extra".into(), "primary".into()];
        draft.authority_scope.permissions = vec![Permission::Read];
        draft.constraints.max_delegation_depth = 0;
        let child = {
            let kp = issuer_keypair();
            issue_avc(draft, |bytes| kp.sign(bytes)).unwrap()
        };
        let child_id = child.id().unwrap();

        let response = post_delegate(&state, &parent_id, child).await;

        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let registry = state.registry.lock().unwrap();
        assert!(registry.get_credential(&child_id).is_none());
        assert!(registry.get_credential(&parent_id).is_some());
        assert_eq!(registry.credential_count(), 1);
    }

    #[tokio::test]
    async fn delegate_rejects_dropped_parent_prohibition_without_storing_child() {
        let state = fresh_state();
        let mut draft = baseline_draft();
        draft.delegated_intent.delegation_allowed = true;
        draft.delegated_intent.autonomy_level = AutonomyLevel::ExecuteWithinBounds;
        draft.delegated_intent.prohibited_objectives = vec!["harm".into()];
        draft.constraints.max_delegation_depth = 1;
        let parent = {
            let kp = issuer_keypair();
            issue_avc(draft, |bytes| kp.sign(bytes)).unwrap()
        };
        let parent_id = parent.id().unwrap();
        state
            .registry
            .lock()
            .unwrap()
            .put_credential(parent.clone())
            .unwrap();
        let child = delegated_child(&parent, AutonomyLevel::Draft, vec![Permission::Read]);
        let child_id = child.id().unwrap();

        let response = post_delegate(&state, &parent_id, child).await;

        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let registry = state.registry.lock().unwrap();
        assert!(registry.get_credential(&child_id).is_none());
        assert!(registry.get_credential(&parent_id).is_some());
        assert_eq!(registry.credential_count(), 1);
    }

    #[tokio::test]
    async fn delegate_rejects_revoked_parent_without_storing_child() {
        let state = fresh_state();
        let parent = delegating_parent();
        let parent_id = parent.id().unwrap();
        let child = delegated_child(&parent, AutonomyLevel::Draft, vec![Permission::Read]);
        let child_id = child.id().unwrap();
        let revocation = revoke_avc(
            parent_id,
            parent.issuer_did.clone(),
            AvcRevocationReason::IssuerRevoked,
            Timestamp::new(1_500_000, 0),
            |bytes| issuer_keypair().sign(bytes),
        )
        .unwrap();
        {
            let mut registry = state.registry.lock().unwrap();
            registry.put_credential(parent).unwrap();
            registry.put_revocation(revocation).unwrap();
        }

        let response = post_delegate(&state, &parent_id, child).await;

        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let registry = state.registry.lock().unwrap();
        assert!(registry.get_credential(&child_id).is_none());
        assert_eq!(registry.credential_count(), 1);
    }

    #[tokio::test]
    async fn delegate_rejects_expired_parent_without_storing_child() {
        let state = fresh_state();
        let mut draft = baseline_draft();
        draft.created_at = Timestamp::new(999_999, 0);
        draft.expires_at = Some(Timestamp::new(1_000_000, 0));
        draft.delegated_intent.delegation_allowed = true;
        draft.delegated_intent.autonomy_level = AutonomyLevel::ExecuteWithinBounds;
        draft.constraints.max_delegation_depth = 1;
        let parent = {
            let kp = issuer_keypair();
            issue_avc(draft, |bytes| kp.sign(bytes)).unwrap()
        };
        let parent_id = parent.id().unwrap();
        let child = delegated_child(&parent, AutonomyLevel::Draft, vec![Permission::Read]);
        let child_id = child.id().unwrap();
        state
            .registry
            .lock()
            .unwrap()
            .put_credential(parent)
            .unwrap();

        let response = post_delegate(&state, &parent_id, child).await;

        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let registry = state.registry.lock().unwrap();
        assert!(registry.get_credential(&child_id).is_none());
        assert!(registry.get_credential(&parent_id).is_some());
    }

    #[tokio::test]
    async fn delegate_registers_narrower_child() {
        let state = fresh_state();
        let parent = delegating_parent();
        let parent_id = parent.id().unwrap();
        state
            .registry
            .lock()
            .unwrap()
            .put_credential(parent.clone())
            .unwrap();
        let child = delegated_child(&parent, AutonomyLevel::Draft, vec![Permission::Read]);
        let child_id = child.id().unwrap();

        let response = post_delegate(&state, &parent_id, child).await;

        assert_eq!(response.status(), StatusCode::OK);
        let parsed: DelegateResponse = serde_json::from_slice(&read_body(response).await).unwrap();
        assert_eq!(parsed.credential_id, format!("{child_id}"));
        assert_eq!(parsed.parent_avc_id, Some(format!("{parent_id}")));
        assert_eq!(parsed.status, "registered");
        let registry = state.registry.lock().unwrap();
        assert!(registry.get_credential(&child_id).is_some());
        assert!(registry.get_credential(&parent_id).is_some());
        assert_eq!(registry.credential_count(), 2);
    }

    #[tokio::test]
    async fn validate_returns_allow_for_valid_credential() {
        let state = fresh_state();
        let app = avc_router(Arc::clone(&state));
        let credential = baseline_credential();
        let request = AvcValidationRequest {
            credential,
            action: None,
            now: Timestamp::new(1_500_000, 0),
        };
        let body = serde_json::to_vec(&request).unwrap();
        let response = app
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/avc/validate")
                    .header("content-type", "application/json")
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let resp_bytes = read_body(response).await;
        let parsed: AvcValidationResult = serde_json::from_slice(&resp_bytes).unwrap();
        assert_eq!(parsed.decision, AvcDecision::Allow);
    }

    #[tokio::test]
    async fn validate_returns_structured_deny_for_unsigned_credential() {
        let state = fresh_state();
        let app = avc_router(Arc::clone(&state));
        let mut credential = baseline_credential();
        credential.signature = Signature::empty();
        let request = AvcValidationRequest {
            credential,
            action: None,
            now: Timestamp::new(1_500_000, 0),
        };
        let body = serde_json::to_vec(&request).unwrap();

        let response = app
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/avc/validate")
                    .header("content-type", "application/json")
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        let parsed: AvcValidationResult =
            serde_json::from_slice(&read_body(response).await).unwrap();
        assert_eq!(parsed.decision, AvcDecision::Deny);
    }

    #[tokio::test]
    async fn receipt_emit_mints_and_stores_node_signed_receipt_for_registered_credential() {
        let state = fresh_state();
        let credential = baseline_credential();
        let credential_id = credential.id().unwrap();
        state
            .registry
            .lock()
            .unwrap()
            .put_credential(credential.clone())
            .unwrap();
        let request = AvcValidationRequest {
            credential,
            action: Some(baseline_action(Did::new("did:exo:agent").unwrap())),
            now: Timestamp::new(1_500_000, 0),
        };
        let action_id = request.action.as_ref().unwrap().action_id;
        let action_commitment_hash = avc_action_commitment_hash(
            &request.credential,
            request.action.as_ref().unwrap(),
            &request.now,
        )
        .unwrap();
        let subject_signature = sign_action(&request, &subject_keypair());
        let body = serde_json::to_vec(&EmitReceiptRequest {
            validation: request.clone(),
            subject_signature,
            subject_public_key: None,
        })
        .unwrap();

        let app = avc_router(Arc::clone(&state));
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/avc/receipts/emit")
                    .header("content-type", "application/json")
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        let parsed: EmitReceiptResponse =
            serde_json::from_slice(&read_body(response).await).unwrap();
        assert_eq!(
            parsed.receipt_hash,
            format!("{}", parsed.receipt.receipt_id)
        );
        assert_eq!(parsed.receipt.credential_id, credential_id);
        assert_eq!(parsed.receipt.action_id, Some(action_id));
        assert_eq!(
            parsed.receipt.action_commitment_hash,
            Some(action_commitment_hash)
        );
        assert_eq!(parsed.receipt.previous_receipt_hash, None);
        assert!(parsed.action_response_attestation.is_none());
        assert_eq!(
            parsed.receipt.timestamp_provenance,
            Some(AvcReceiptTimestampProvenance::ExternalTimestampAuthority)
        );
        let action_descriptor =
            AvcActionDescriptor::from_action(request.action.as_ref().expect("receipt action"));
        let action_descriptor_hash = avc_action_descriptor_hash(&action_descriptor).unwrap();
        assert_eq!(parsed.receipt.action_descriptor, Some(action_descriptor));
        assert_eq!(
            parsed.receipt.action_descriptor_hash,
            Some(action_descriptor_hash)
        );
        let evidence_subject = AvcReceiptEvidenceSubject {
            credential_id,
            action_id,
            action_commitment_hash,
            action_descriptor_hash,
            previous_receipt_hash: None,
        };
        let evidence_subject_hash = evidence_subject.hash().unwrap();
        let external_timestamp_proof = parsed
            .receipt
            .external_timestamp_proof
            .as_ref()
            .expect("receipt must carry external timestamp proof");
        assert_eq!(
            external_timestamp_proof.authority_did,
            timestamp_authority_did()
        );
        assert_eq!(external_timestamp_proof.subject_hash, evidence_subject_hash);
        assert!(
            external_timestamp_proof
                .verify_signature(timestamp_authority_keypair().public_key())
                .unwrap()
        );
        assert_eq!(
            parsed.receipt.created_at,
            external_timestamp_proof.issued_at
        );
        assert_eq!(parsed.receipt.validator_did, validator_did());
        assert_eq!(parsed.validation.decision, AvcDecision::Allow);
        assert!(parsed.receipt.verify_id().unwrap());
        let signing_payload = parsed.receipt.signing_payload().unwrap();
        assert!(crypto::verify(
            &signing_payload,
            &parsed.receipt.signature,
            validator_keypair().public_key()
        ));
        assert_eq!(state.registry.lock().unwrap().receipt_count(), 1);
    }

    async fn emit_action_for_inclusion(
        state: &Arc<AvcApiState>,
        action_byte: u8,
    ) -> EmitReceiptResponse {
        let credential = baseline_credential();
        let mut action = baseline_action(Did::new("did:exo:agent").unwrap());
        action.action_id = Hash256::from_bytes([action_byte; 32]);
        let validation = AvcValidationRequest {
            credential,
            action: Some(action),
            now: Timestamp::new(1_500_000, 0),
        };
        let request = EmitReceiptRequest {
            subject_signature: sign_action(&validation, &subject_keypair()),
            validation,
            subject_public_key: None,
        };
        emit_for_inclusion(state, &request).await
    }

    async fn emit_for_inclusion(
        state: &Arc<AvcApiState>,
        request: &EmitReceiptRequest,
    ) -> EmitReceiptResponse {
        let response = avc_router(Arc::clone(state))
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/avc/receipts/emit")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(request).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        serde_json::from_slice(&read_body(response).await).unwrap()
    }

    #[tokio::test]
    async fn emit_rejects_subject_time_after_trusted_time() {
        let state = fresh_state();
        state
            .registry
            .lock()
            .unwrap()
            .put_credential(baseline_credential())
            .unwrap();
        let mut action = baseline_action(Did::new("did:exo:agent").unwrap());
        action.action_id = Hash256::from_bytes([0x6c; 32]);
        // The test timestamp authority answers 1_600_000; the agent claims later.
        let validation = AvcValidationRequest {
            credential: baseline_credential(),
            action: Some(action),
            now: Timestamp::new(1_600_001, 0),
        };
        let request = EmitReceiptRequest {
            subject_signature: sign_action(&validation, &subject_keypair()),
            validation,
            subject_public_key: None,
        };
        let response = avc_router(Arc::clone(&state))
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/avc/receipts/emit")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&request).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert!(
            state
                .registry
                .lock()
                .unwrap()
                .receipt_chain_head()
                .is_none()
        );
    }

    fn assert_inclusion_verifies(
        proof: &ReceiptInclusionProof,
        receipt: &AvcTrustReceipt,
        leaf_index: u64,
        tree_size: u64,
    ) {
        assert_eq!(proof.receipt_id, receipt.receipt_id);
        assert_eq!(proof.leaf_index, leaf_index);
        assert_eq!(proof.tree_head.tree_size, tree_size);
        assert_eq!(proof.tree_head.validator_did, validator_did());
        proof
            .verify_path(receipt.previous_receipt_hash.as_ref())
            .unwrap();
        proof
            .tree_head
            .verify_signature(&validator_keypair().public)
            .unwrap();
    }

    #[tokio::test]
    async fn emitted_receipts_carry_subject_attestation_and_verifiable_inclusion() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(Mutex::new(
            crate::store::SqliteDagStore::open(dir.path()).unwrap(),
        ));
        let state = fresh_state_with_finality_store(store);
        state
            .registry
            .lock()
            .unwrap()
            .put_credential(baseline_credential())
            .unwrap();

        let first = emit_action_for_inclusion(&state, 0x61).await;
        let second = emit_action_for_inclusion(&state, 0x62).await;

        for response in [&first, &second] {
            let attestation = response.receipt.subject_attestation.as_ref().unwrap();
            assert_eq!(attestation.subject_public_key, subject_keypair().public);
            assert_eq!(attestation.validation_now, Timestamp::new(1_500_000, 0));
            assert_ne!(attestation.validation_now, response.receipt.created_at);
            response.receipt.verify_subject_attestation().unwrap();
            response
                .receipt
                .verify_signed_payload(&validator_keypair().public)
                .unwrap();
        }
        assert_inclusion_verifies(
            first.receipt_inclusion.as_ref().unwrap(),
            &first.receipt,
            0,
            1,
        );
        let second_proof = second.receipt_inclusion.as_ref().unwrap();
        assert_inclusion_verifies(second_proof, &second.receipt, 1, 2);
        assert_eq!(second_proof.tree_head.chain_head, second.receipt.receipt_id);

        // The proof endpoint re-proves an earlier receipt against the newer head.
        let response = avc_router(Arc::clone(&state))
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(format!(
                        "/api/v1/avc/receipts/{}/proof",
                        first.receipt.receipt_id
                    ))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let proof: ReceiptProofResponse =
            serde_json::from_slice(&read_body(response).await).unwrap();
        assert_eq!(proof.receipt, first.receipt);
        assert_inclusion_verifies(
            proof.inclusion_proof.as_ref().unwrap(),
            &first.receipt,
            0,
            2,
        );

        // A third receipt needs the genesis path; every head names the chain
        // by its first receipt.
        let third = emit_action_for_inclusion(&state, 0x63).await;
        let third_proof = third.receipt_inclusion.as_ref().unwrap();
        assert_inclusion_verifies(third_proof, &third.receipt, 2, 3);
        assert!(third_proof.genesis_path.is_some());
        assert_eq!(third_proof.tree_head.chain_id, first.receipt.receipt_id);
        assert_eq!(second_proof.tree_head.chain_id, first.receipt.receipt_id);
    }

    /// Open the durable state in `data_dir` as validator `did`, signing with
    /// `keypair`, with every validator key in `validator_keys` registered the
    /// way startup configuration registers them.
    async fn durable_finality_state_as(
        data_dir: &FsPath,
        did: Did,
        keypair: KeyPair,
        validator_keys: Vec<(Did, PublicKey)>,
    ) -> (Arc<AvcApiState>, Arc<Mutex<crate::store::SqliteDagStore>>) {
        let finality_store = Arc::new(Mutex::new(
            crate::store::SqliteDagStore::open(data_dir).unwrap(),
        ));
        let signer: AvcReceiptSigner = Arc::new(move |payload: &[u8]| keypair.sign(payload));
        let mut state = AvcApiState::with_durable_registry(
            data_dir,
            did,
            signer,
            None,
            Some(Arc::clone(&finality_store)),
            false,
        )
        .await
        .unwrap();
        state.external_timestamp_source =
            fixed_external_timestamp_source(Timestamp::new(1_600_000, 0));
        {
            let mut registry = state.registry.lock().unwrap();
            registry.put_public_key(Did::new("did:exo:issuer").unwrap(), issuer_keypair().public);
            registry.put_public_key(Did::new("did:exo:agent").unwrap(), subject_keypair().public);
        }
        state
            .register_validator_public_keys(validator_keys)
            .unwrap();
        (Arc::new(state), finality_store)
    }

    async fn fetch_receipt_proof(
        state: &Arc<AvcApiState>,
        receipt_id: Hash256,
    ) -> ReceiptProofResponse {
        let response = avc_router(Arc::clone(state))
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(format!("/api/v1/avc/receipts/{receipt_id}/proof"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        serde_json::from_slice(&read_body(response).await).unwrap()
    }

    #[tokio::test]
    async fn receipt_proofs_survive_validator_rotation_with_rfc3161() {
        use exo_verify::{
            InclusionVerification, KeyBundle, KeyBundleEntry, KeyRole, ReceiptBundle, TrustInputs,
            TsaTrust, VerifyError, test_tsa,
        };

        let dir = tempfile::tempdir().unwrap();
        let tsa_dir = tempfile::tempdir().unwrap();
        let validator_a = validator_did();
        let validator_b = Did::new("did:exo:validator-b").unwrap();
        let key_a = validator_keypair().public;
        let key_b = KeyPair::from_secret_bytes([0x5b; 32]).unwrap();
        let public_b = key_b.public;
        let subject = Did::new("did:exo:agent").unwrap();
        let subject_key = subject_keypair();
        let mut draft = baseline_draft();
        draft.expires_at = None;
        let credential = issue_avc(draft, |bytes| issuer_keypair().sign(bytes)).unwrap();
        let credential_id = credential.id().unwrap();

        let request = |action_byte, permission| {
            let mut action = baseline_action(subject.clone());
            action.action_id = Hash256::from_bytes([action_byte; 32]);
            action.requested_permission = permission;
            let validation = AvcValidationRequest {
                credential: credential.clone(),
                action: Some(action),
                now: Timestamp::new(1_500_000, 0),
            };
            EmitReceiptRequest {
                subject_signature: sign_action(&validation, &subject_key),
                validation,
                subject_public_key: None,
            }
        };

        test_tsa::create_test_tsa(tsa_dir.path()).unwrap();
        let signer_pin = test_tsa::spki_der_hex(tsa_dir.path(), "tsa.crt").unwrap();
        let policy = test_tsa::TEST_TSA_POLICY_OID;
        let anchor =
            crate::avc_rfc3161::Rfc3161TrustAnchors::new(vec![signer_pin.clone()], Vec::new())
                .unwrap();

        let (receipts, checkpoint) = {
            let (mut state, _store) = durable_finality_state_as(
                dir.path(),
                validator_a.clone(),
                validator_keypair(),
                vec![(validator_a.clone(), key_a)],
            )
            .await;
            state
                .registry
                .lock()
                .unwrap()
                .put_credential(credential.clone())
                .unwrap();
            let mut receipts = Vec::<AvcTrustReceipt>::new();
            let mut checkpoint = None;
            for byte in 0x70..=0x73 {
                let permission = if byte == 0x72 {
                    Permission::Write
                } else {
                    Permission::Read
                };
                let request = request(byte, permission);
                let action = request.validation.action.as_ref().unwrap();
                let commitment =
                    avc_action_commitment_hash(&credential, action, &request.validation.now)
                        .unwrap();
                let evidence = public_output_evidence_subject(
                    credential_id,
                    action,
                    commitment,
                    receipts.last().map(|receipt| receipt.receipt_id),
                )
                .unwrap();
                let query = crate::avc_rfc3161::build_timestamp_request(&evidence, policy).unwrap();
                let timing = test_tsa::TestTsaTiming {
                    accuracy: (permission == Permission::Read).then_some((1, 234, 567)),
                    precision_digits: 6,
                };
                let reply = test_tsa::timestamp_reply(tsa_dir.path(), &query.der, &timing).unwrap();
                let stamp = crate::avc_rfc3161::verify_timestamp_response_with_trust_anchors(
                    &reply,
                    evidence.hash().unwrap(),
                    query.message_imprint_sha256,
                    &query.nonce_hex,
                    policy,
                    &anchor,
                )
                .unwrap();
                Arc::get_mut(&mut state).unwrap().external_timestamp_source =
                    AvcReceiptExternalTimestampSource::FixedRfc3161 {
                        authority_did: Did::new("did:exo:test-tsa").unwrap(),
                        issued_at: stamp.issued_at,
                        token_der_base64: stamp.token_der_base64,
                        policy_oid: stamp.policy_oid,
                        serial_number_hex: stamp.serial_number_hex,
                        nonce_hex: stamp.nonce_hex,
                        tsa_subject: stamp.tsa_subject,
                        tsa_public_key_spki_der_hex: stamp.tsa_public_key_spki_der_hex,
                    };
                let emitted = emit_for_inclusion(&state, &request).await;
                assert!(emitted.exochain_finality_hash.is_some());
                checkpoint = Some(emitted.receipt_inclusion.unwrap().tree_head);
                receipts.push(emitted.receipt);
            }
            (receipts, checkpoint.unwrap())
        };

        let (mut state, store) = durable_finality_state_as(
            dir.path(),
            validator_b.clone(),
            key_b,
            vec![
                (validator_a.clone(), key_a),
                (validator_b.clone(), public_b),
            ],
        )
        .await;
        let last = receipts.last().unwrap();
        Arc::get_mut(&mut state).unwrap().external_timestamp_source =
            fixed_external_timestamp_source(Timestamp::new(last.created_at.physical_ms + 1, 0));
        let next = emit_for_inclusion(&state, &request(0x74, Permission::Read)).await;
        assert_eq!(next.receipt.validator_did, validator_b);
        assert_eq!(next.receipt.previous_receipt_hash, Some(last.receipt_id));
        assert!(next.exochain_finality_hash.is_some());
        let new_head = next.receipt_inclusion.unwrap().tree_head;

        let mut bundle_json = Vec::new();
        for receipt in [&receipts[1], &receipts[2]] {
            let exported = fetch_receipt_proof(&state, receipt.receipt_id).await;
            assert_eq!(&exported.receipt, receipt);
            let proof = exported.inclusion_proof.unwrap();
            assert_eq!(proof.tree_head, checkpoint);
            assert!(!proof.siblings.is_empty());
            assert!(receipt.previous_receipt_hash.is_some());
            bundle_json.push(
                serde_json::to_vec(&ReceiptBundle {
                    format: exo_verify::RECEIPT_BUNDLE_FORMAT_V2.into(),
                    receipt: exported.receipt,
                    inclusion_proof: proof,
                })
                .unwrap(),
            );
        }
        drop(state);
        drop(store);

        let entry = |did, public_key, role| KeyBundleEntry {
            did,
            public_key,
            roles: vec![role],
            valid_from: None,
            valid_until: None,
        };
        let mut trust = TrustInputs {
            key_bundle: KeyBundle {
                format: exo_verify::KEY_BUNDLE_FORMAT_V1.into(),
                version: 1,
                keys: vec![
                    entry(validator_a, key_a, KeyRole::Validator),
                    entry(validator_b, public_b, KeyRole::Validator),
                    entry(subject.clone(), subject_key.public, KeyRole::Agent),
                ],
            },
            tsa: TsaTrust {
                signer_spki_der_hex: vec![signer_pin],
                allowed_policy_oids: vec![policy.into()],
                ..TsaTrust::default()
            },
            latest_tree_head: None,
            expected_chain_id: Some(receipts[0].receipt_id),
        };

        for (index, (json, decision)) in bundle_json
            .iter()
            .zip([AvcDecision::Allow, AvcDecision::Deny])
            .enumerate()
        {
            let bundle =
                exo_verify::decode_receipt_bundle(&mut serde_json::Deserializer::from_slice(json))
                    .unwrap();
            trust.latest_tree_head = None;
            let verified = exo_verify::verify_receipt_bundle(&bundle, &trust).unwrap();
            assert_eq!(verified.receipt_id, receipts[index + 1].receipt_id);
            assert_eq!(verified.leaf_index, u64::try_from(index + 1).unwrap());
            assert_eq!(verified.tree_size, 4);
            assert_eq!(
                verified.inclusion,
                InclusionVerification::HistoricalInclusion
            );
            assert_eq!(verified.decision, decision);
            assert_eq!(verified.subject_declared_time, Timestamp::new(1_500_000, 0));
            if decision == AvcDecision::Deny {
                assert!(
                    verified
                        .reason_codes
                        .contains(&AvcReasonCode::PermissionDenied)
                );
                assert_eq!(verified.tsa_accuracy, None);
            } else {
                let accuracy = verified.tsa_accuracy.unwrap();
                assert_eq!(
                    (accuracy.seconds, accuracy.millis, accuracy.micros),
                    (1, 234, 567)
                );
            }

            trust.latest_tree_head = Some(checkpoint.clone());
            assert_eq!(
                exo_verify::verify_receipt_bundle(&bundle, &trust)
                    .unwrap()
                    .inclusion,
                InclusionVerification::CheckpointMatched
            );
            trust.latest_tree_head = Some(new_head.clone());
            assert_eq!(
                exo_verify::verify_receipt_bundle(&bundle, &trust),
                Err(VerifyError::CheckpointMismatch {
                    proof_tree_size: 4,
                    latest_tree_size: 5
                })
            );
        }

        if let Some(out) = std::env::var_os("EXO_VERIFY_ROTATION_EXPORT_DIR") {
            let out = std::path::PathBuf::from(out);
            for (name, bytes) in [
                ("receipt-bundle.json", bundle_json.remove(0)),
                ("deny-receipt-bundle.json", bundle_json.remove(0)),
                (
                    "key-bundle.json",
                    serde_json::to_vec(&trust.key_bundle).unwrap(),
                ),
                ("tsa-trust.json", serde_json::to_vec(&trust.tsa).unwrap()),
                (
                    "expected-chain-id.json",
                    serde_json::to_vec(&trust.expected_chain_id.unwrap()).unwrap(),
                ),
                (
                    "checkpoint-a.json",
                    serde_json::to_vec(&checkpoint).unwrap(),
                ),
                ("checkpoint-b.json", serde_json::to_vec(&new_head).unwrap()),
            ] {
                std::fs::write(out.join(name), bytes).unwrap();
            }
            let vector_inputs = serde_json::json!({
                "tree_head_cbor_hex": hex::encode(checkpoint.signing_payload().unwrap()),
                "allow_action": request(0x71, Permission::Read).validation.action.unwrap(),
                "deny_action": request(0x72, Permission::Write).validation.action.unwrap(),
            });
            std::fs::write(
                out.join("vector-inputs.json"),
                serde_json::to_vec(&vector_inputs).unwrap(),
            )
            .unwrap();
        }
    }

    /// Emit and anchor under validator A, restart under validator B with
    /// both public keys registered, then export proofs and verify them
    /// offline. A's receipts are proven under the last head A signed, and
    /// B's under B's head, so the verifier's signer rule holds for both.
    #[tokio::test]
    async fn receipt_proofs_survive_validator_rotation_across_restart() {
        let dir = tempfile::tempdir().unwrap();
        let validator_a = validator_did();
        let key_a = validator_keypair();
        let validator_b = Did::new("did:exo:validator-b").unwrap();
        let key_b = KeyPair::from_secret_bytes([0x5b; 32]).unwrap();
        let both_keys = vec![
            (validator_a.clone(), key_a.public),
            (validator_b.clone(), key_b.public),
        ];

        let (first, second) = {
            let (state, store) = durable_finality_state_as(
                dir.path(),
                validator_a.clone(),
                validator_keypair(),
                vec![(validator_a.clone(), key_a.public)],
            )
            .await;
            state
                .registry
                .lock()
                .unwrap()
                .put_credential(baseline_credential())
                .unwrap();
            let first = emit_action_for_inclusion(&state, 0x71).await;
            let second = emit_action_for_inclusion(&state, 0x72).await;
            assert!(
                second.exochain_finality_hash.is_some(),
                "A's receipt is anchored"
            );
            drop(state);
            drop(store);
            (first.receipt, second.receipt)
        };

        let (state, _store) = durable_finality_state_as(
            dir.path(),
            validator_b.clone(),
            KeyPair::from_secret_bytes([0x5b; 32]).unwrap(),
            both_keys,
        )
        .await;
        let third = emit_action_for_inclusion(&state, 0x73).await;
        assert_eq!(third.receipt.validator_did, validator_b);
        assert_eq!(third.receipt.previous_receipt_hash, Some(second.receipt_id));

        let entry = |did: &Did, key: PublicKey, role| exo_verify::KeyBundleEntry {
            did: did.clone(),
            public_key: key,
            roles: vec![role],
            valid_from: None,
            valid_until: None,
        };
        let trust = exo_verify::TrustInputs {
            key_bundle: exo_verify::KeyBundle {
                format: exo_verify::KEY_BUNDLE_FORMAT_V1.into(),
                version: 1,
                keys: vec![
                    entry(
                        &Did::new("did:exo:agent").unwrap(),
                        subject_keypair().public,
                        exo_verify::KeyRole::Agent,
                    ),
                    entry(&validator_a, key_a.public, exo_verify::KeyRole::Validator),
                    entry(&validator_b, key_b.public, exo_verify::KeyRole::Validator),
                ],
            },
            tsa: exo_verify::TsaTrust::default(),
            latest_tree_head: None,
            expected_chain_id: Some(first.receipt_id),
        };

        for (receipt, leaf_index, signer, tree_size) in [
            (&first, 0, &validator_a, 2),
            (&second, 1, &validator_a, 2),
            (&third.receipt, 2, &validator_b, 3),
        ] {
            let exported = fetch_receipt_proof(&state, receipt.receipt_id).await;
            assert_eq!(&exported.receipt, receipt);
            // Export as a v2 bundle and read it back at the JSON boundary.
            let bundle_json = serde_json::to_string(&exo_verify::ReceiptBundle {
                format: exo_verify::RECEIPT_BUNDLE_FORMAT_V2.into(),
                receipt: exported.receipt,
                inclusion_proof: exported
                    .inclusion_proof
                    .expect("proof under the receipt's own validator"),
            })
            .unwrap();
            let bundle = exo_verify::decode_receipt_bundle(
                &mut serde_json::Deserializer::from_str(&bundle_json),
            )
            .unwrap();
            let proof = &bundle.inclusion_proof;
            assert_eq!(&proof.tree_head.validator_did, signer);
            assert_eq!(proof.leaf_index, leaf_index);
            assert_eq!(proof.tree_head.tree_size, tree_size);
            exo_verify::verify_receipt_inclusion(&bundle.receipt, proof, &trust).unwrap();
            bundle.receipt.verify_subject_attestation().unwrap();
            // The test node timestamps with an operator key, so the full
            // level-3 check stops at the time property, after identity.
            assert!(matches!(
                exo_verify::verify_receipt_bundle(&bundle, &trust),
                Err(exo_verify::VerifyError::TimestampNotRfc3161 { .. })
            ));
        }

        // Without the stored head, the current validator's head is the only
        // one available, and the verifier rejects it for A's receipt.
        let mut wrong = fetch_receipt_proof(&state, first.receipt_id)
            .await
            .inclusion_proof
            .unwrap();
        wrong.tree_head = fetch_receipt_proof(&state, third.receipt.receipt_id)
            .await
            .inclusion_proof
            .unwrap()
            .tree_head;
        assert_eq!(
            exo_verify::verify_receipt_inclusion(&first, &wrong, &trust),
            Err(exo_verify::VerifyError::TreeHeadValidatorMismatch)
        );
    }

    /// Emit two receipts under validator A, roll the second back through the
    /// failed re-anchor path, then restart under validator B with both keys
    /// registered. The first receipt is intact and anchored, so it must still
    /// be proven under a head A signed over the surviving chain.
    #[tokio::test]
    async fn receipt_proofs_survive_rollback_then_validator_rotation() {
        let dir = tempfile::tempdir().unwrap();
        let validator_a = validator_did();
        let key_a = validator_keypair();
        let validator_b = Did::new("did:exo:validator-b").unwrap();
        let key_b = KeyPair::from_secret_bytes([0x5b; 32]).unwrap();

        let first = {
            let (state, store) = durable_finality_state_as(
                dir.path(),
                validator_a.clone(),
                validator_keypair(),
                vec![(validator_a.clone(), key_a.public)],
            )
            .await;
            state
                .registry
                .lock()
                .unwrap()
                .put_credential(baseline_credential())
                .unwrap();
            let first = emit_action_for_inclusion(&state, 0x91).await;
            let second = emit_action_for_inclusion(&state, 0x92).await;
            assert!(first.exochain_finality_hash.is_some());

            // Re-emit the second action against an empty finality store with
            // an anchor fault: the existing recovery path removes it.
            let mut state = Arc::into_inner(state).unwrap();
            let replacement_dir = tempfile::tempdir().unwrap();
            state.finality_store = Some(open_finality_store(replacement_dir.path()));
            state
                .finality_anchor_faults_remaining
                .store(1, std::sync::atomic::Ordering::SeqCst);
            let state = Arc::new(state);
            let (status, body) = post_allow_emit(
                &state,
                &baseline_credential(),
                Hash256::from_bytes([0x92; 32]),
            )
            .await;
            assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
            assert!(
                state
                    .registry
                    .lock()
                    .unwrap()
                    .get_receipt(&second.receipt.receipt_id)
                    .is_none(),
                "the second receipt was rolled back"
            );
            // Back on the original finality store, where the first receipt's
            // anchor lives, A still proves the first receipt.
            let mut state = Arc::into_inner(state).unwrap();
            state.finality_store = Some(Arc::clone(&store));
            let state = Arc::new(state);
            let proof = fetch_receipt_proof(&state, first.receipt.receipt_id)
                .await
                .inclusion_proof
                .expect("proof while A is still active");
            assert_eq!(proof.tree_head.tree_size, 1);
            first.receipt
        };
        let durable =
            load_file_durable_registry(&dir.path().join(AVC_REGISTRY_DURABLE_STATE_FILE)).unwrap();
        assert!(
            durable
                .validator_tree_heads()
                .iter()
                .all(|head| head.tree_size == 1 && head.chain_head == first.receipt_id),
            "the retained head must describe the surviving chain"
        );

        let (state, _store) = durable_finality_state_as(
            dir.path(),
            validator_b.clone(),
            KeyPair::from_secret_bytes([0x5b; 32]).unwrap(),
            vec![
                (validator_a.clone(), key_a.public),
                (validator_b.clone(), key_b.public),
            ],
        )
        .await;
        let exported = fetch_receipt_proof(&state, first.receipt_id).await;
        let proof = exported
            .inclusion_proof
            .expect("intact anchored receipt keeps its proof after rotation");
        assert_eq!(proof.tree_head.validator_did, validator_a);
        assert_eq!(proof.tree_head.tree_size, 1);
        let trust = exo_verify::TrustInputs {
            key_bundle: exo_verify::KeyBundle {
                format: exo_verify::KEY_BUNDLE_FORMAT_V1.into(),
                version: 1,
                keys: vec![
                    exo_verify::KeyBundleEntry {
                        did: Did::new("did:exo:agent").unwrap(),
                        public_key: subject_keypair().public,
                        roles: vec![exo_verify::KeyRole::Agent],
                        valid_from: None,
                        valid_until: None,
                    },
                    exo_verify::KeyBundleEntry {
                        did: validator_a.clone(),
                        public_key: key_a.public,
                        roles: vec![exo_verify::KeyRole::Validator],
                        valid_from: None,
                        valid_until: None,
                    },
                ],
            },
            tsa: exo_verify::TsaTrust::default(),
            latest_tree_head: None,
            expected_chain_id: Some(first.receipt_id),
        };
        exo_verify::verify_receipt_inclusion(&first, &proof, &trust).unwrap();
    }

    #[tokio::test]
    async fn operator_signed_timestamps_do_not_satisfy_offline_verification() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(Mutex::new(
            crate::store::SqliteDagStore::open(dir.path()).unwrap(),
        ));
        let state = fresh_state_with_finality_store(store);
        state
            .registry
            .lock()
            .unwrap()
            .put_credential(baseline_credential())
            .unwrap();
        let emitted = emit_action_for_inclusion(&state, 0x81).await;
        let entry = |did: &str, key: PublicKey, role| exo_verify::KeyBundleEntry {
            did: Did::new(did).unwrap(),
            public_key: key,
            roles: vec![role],
            valid_from: None,
            valid_until: None,
        };
        let trust = exo_verify::TrustInputs {
            key_bundle: exo_verify::KeyBundle {
                format: exo_verify::KEY_BUNDLE_FORMAT_V1.into(),
                version: 1,
                keys: vec![
                    entry(
                        "did:exo:agent",
                        subject_keypair().public,
                        exo_verify::KeyRole::Agent,
                    ),
                    entry(
                        "did:exo:validator",
                        validator_keypair().public,
                        exo_verify::KeyRole::Validator,
                    ),
                ],
            },
            tsa: exo_verify::TsaTrust {
                signer_spki_der_hex: vec!["00".into()],
                ..Default::default()
            },
            latest_tree_head: None,
            expected_chain_id: None,
        };
        let bundle = exo_verify::ReceiptBundle {
            format: exo_verify::RECEIPT_BUNDLE_FORMAT_V2.into(),
            receipt: emitted.receipt,
            inclusion_proof: emitted.receipt_inclusion.unwrap(),
        };
        // The test node timestamps with an operator Ed25519 authority. That
        // proves identity and chain position, but it is not RFC 3161 time.
        assert!(matches!(
            exo_verify::verify_receipt_bundle(&bundle, &trust),
            Err(exo_verify::VerifyError::TimestampNotRfc3161 { .. })
        ));
    }

    #[tokio::test]
    async fn receipt_proof_endpoint_reports_missing_receipt() {
        let response = avc_router(fresh_state())
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(format!(
                        "/api/v1/avc/receipts/{}/proof",
                        Hash256::from_bytes([0x09; 32])
                    ))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn receipt_proof_endpoint_requires_bearer_in_production_stack() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(Mutex::new(
            crate::store::SqliteDagStore::open(dir.path()).unwrap(),
        ));
        let state = fresh_state_with_finality_store(store);
        state
            .registry
            .lock()
            .unwrap()
            .put_credential(baseline_credential())
            .unwrap();
        let emitted = emit_action_for_inclusion(&state, 0x69).await;
        let bearer = crate::auth::BearerAuth::from_bearer("proof-test-token");
        let app =
            avc_router(Arc::clone(&state)).layer(axum::middleware::from_fn(move |req, next| {
                let auth = bearer.clone();
                async move { crate::auth::require_bearer_on_writes(auth, req, next).await }
            }));
        let uri = format!("/api/v1/avc/receipts/{}/proof", emitted.receipt.receipt_id);
        for (authorization, expected) in [
            (None, StatusCode::UNAUTHORIZED),
            (Some("Bearer wrong-token"), StatusCode::FORBIDDEN),
            (Some("Bearer proof-test-token"), StatusCode::OK),
        ] {
            let mut request = Request::builder().method(Method::GET).uri(&uri);
            if let Some(value) = authorization {
                request = request.header("authorization", value);
            }
            let response = app
                .clone()
                .oneshot(request.body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(response.status(), expected, "{authorization:?}");
        }
    }

    #[tokio::test]
    async fn receipt_tree_head_is_signed_once_per_chain_size() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(Mutex::new(
            crate::store::SqliteDagStore::open(dir.path()).unwrap(),
        ));
        let state = fresh_state_with_finality_store(store);
        state
            .registry
            .lock()
            .unwrap()
            .put_credential(baseline_credential())
            .unwrap();
        let first = emit_action_for_inclusion(&state, 0x6a).await;
        let cached = |state: &AvcApiState| state.receipt_mmr.lock().unwrap().signed_head.clone();
        let head_after_emit = cached(&state).unwrap();
        assert_eq!(head_after_emit.tree_size, 1);
        {
            let registry = state.registry.lock().unwrap();
            let proof = receipt_inclusion_proof(&state, &registry, &first.receipt.receipt_id)
                .unwrap()
                .unwrap();
            assert_eq!(proof.tree_head, head_after_emit);
        }
        let second = emit_action_for_inclusion(&state, 0x6b).await;
        let head = cached(&state).unwrap();
        assert_eq!(head.tree_size, 2);
        assert_eq!(head.chain_head, second.receipt.receipt_id);
    }

    #[tokio::test]
    async fn receipt_mmr_rebuilds_after_terminal_receipt_rollback() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(Mutex::new(
            crate::store::SqliteDagStore::open(dir.path()).unwrap(),
        ));
        let state = fresh_state_with_finality_store(store);
        state
            .registry
            .lock()
            .unwrap()
            .put_credential(baseline_credential())
            .unwrap();
        let first = emit_action_for_inclusion(&state, 0x71).await;
        let second = emit_action_for_inclusion(&state, 0x72).await;
        assert_inclusion_verifies(
            second.receipt_inclusion.as_ref().unwrap(),
            &second.receipt,
            1,
            2,
        );

        {
            let mut registry = state.registry.lock().unwrap();
            registry
                .remove_terminal_extended_receipt(&second.receipt.receipt_id)
                .unwrap();
            assert!(
                receipt_inclusion_proof(&state, &registry, &second.receipt.receipt_id)
                    .unwrap()
                    .is_none()
            );
            let proof = receipt_inclusion_proof(&state, &registry, &first.receipt.receipt_id)
                .unwrap()
                .unwrap();
            assert_inclusion_verifies(&proof, &first.receipt, 0, 1);
        }

        let third = emit_action_for_inclusion(&state, 0x73).await;
        let third_proof = third.receipt_inclusion.as_ref().unwrap();
        assert_inclusion_verifies(third_proof, &third.receipt, 1, 2);
        assert_eq!(
            third.receipt.previous_receipt_hash,
            Some(first.receipt.receipt_id)
        );
    }

    #[tokio::test]
    async fn action_response_attestation_binds_exact_request_and_finality() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(Mutex::new(
            crate::store::SqliteDagStore::open(dir.path()).unwrap(),
        ));
        let state = fresh_state_with_finality_store(store);
        let credential = baseline_credential();
        state
            .registry
            .lock()
            .unwrap()
            .put_credential(credential.clone())
            .unwrap();
        let validation = AvcValidationRequest {
            credential,
            action: Some(baseline_action(Did::new("did:exo:agent").unwrap())),
            now: Timestamp::new(1_500_000, 0),
        };
        let request = serde_json::to_value(EmitReceiptRequest {
            subject_signature: sign_action(&validation, &subject_keypair()),
            validation,
            subject_public_key: None,
        })
        .unwrap();
        let response = avc_router(Arc::clone(&state))
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/avc/receipts/emit")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&request).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let response: serde_json::Value =
            serde_json::from_slice(&read_body(response).await).unwrap();
        let generated = serde_json::json!({ "request": request, "response": response });
        if std::env::var_os("EXO_UPDATE_LYNK_FIXTURES").is_some() {
            let mut text = serde_json::to_string_pretty(&generated).unwrap();
            text.push('\n');
            std::fs::write(
                concat!(
                    env!("CARGO_MANIFEST_DIR"),
                    "/fixtures/lynk/rust_action_receipt_v1.json"
                ),
                text,
            )
            .unwrap();
        }
        let fixture: serde_json::Value =
            serde_json::from_str(include_str!("../fixtures/lynk/rust_action_receipt_v1.json"))
                .unwrap();
        assert_eq!(fixture, generated);
        let attestation = &response["action_response_attestation"];
        assert_eq!(
            attestation["domain"],
            "exo.avc.action.receipt_response.attestation.v1"
        );
        let signature: Signature =
            serde_json::from_value(attestation["signature"].clone()).unwrap();
        let payload = serde_json::json!({
            "decision": "Allow",
            "domain": "exo.avc.action.receipt_response.attestation.v1",
            "schema_version": 1,
            "validator_did": validator_did(),
            "receipt_request": request,
            "receipt": response["receipt"],
            "receipt_hash": response["receipt_hash"],
            "validation": response["validation"],
            "exochain_finality": {
                "hash": response["exochain_finality_hash"],
                "height": response["exochain_finality_height"],
                "receipt_hash": response["exochain_finality_receipt_hash"],
            },
        });
        let encode = |value: &serde_json::Value| {
            let mut bytes = Vec::new();
            ciborium::ser::into_writer(&sorted_json_cbor_value(value).unwrap(), &mut bytes)
                .unwrap();
            bytes
        };
        assert!(crypto::verify(
            &encode(&payload),
            &signature,
            validator_keypair().public_key()
        ));
        for pointer in [
            "/receipt_request/validation/action/tool",
            "/receipt_request/validation/action/action_id",
            "/receipt_request/validation/now/logical",
            "/exochain_finality/height",
            "/receipt_hash",
            "/domain",
        ] {
            let mut altered = payload.clone();
            *altered.pointer_mut(pointer).unwrap() = serde_json::json!("tampered");
            assert!(
                !crypto::verify(
                    &encode(&altered),
                    &signature,
                    validator_keypair().public_key()
                ),
                "{pointer}"
            );
        }
        assert!(response.get("lynk_response_attestation").is_none());
    }

    #[tokio::test]
    async fn action_receipt_rejects_unknown_request_material_before_commit() {
        let state = fresh_state();
        let credential = baseline_credential();
        state
            .registry
            .lock()
            .unwrap()
            .put_credential(credential.clone())
            .unwrap();
        let validation = AvcValidationRequest {
            credential,
            action: Some(baseline_action(Did::new("did:exo:agent").unwrap())),
            now: Timestamp::new(1_500_000, 0),
        };
        let mut request = serde_json::to_value(EmitReceiptRequest {
            subject_signature: sign_action(&validation, &subject_keypair()),
            validation,
            subject_public_key: None,
        })
        .unwrap();
        request["validation"]["action"]["unrecognized_authority"] = serde_json::json!(true);
        let response = avc_router(Arc::clone(&state))
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/avc/receipts/emit")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&request).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(state.registry.lock().unwrap().receipt_count(), 0);
    }

    #[tokio::test]
    async fn avc_llm_usage_receipts_emit_accepts_valid_openai_style_evidence() {
        let state = fresh_state();
        let credential = lynk_credential();
        let credential_id = credential.id().unwrap();
        state
            .registry
            .lock()
            .unwrap()
            .put_credential(credential.clone())
            .unwrap();
        let request = lynk_emit_request_for_evidence(
            credential,
            lynk_usage_evidence(LlmUsageCustodyMode::ReceiptMinimized),
        );
        let expected_evidence_hash =
            llm_usage_evidence_hash(&request.llm_usage_evidence.evidence).unwrap();

        let response = post_lynk_emit_request(avc_router(Arc::clone(&state)), &request).await;

        assert_eq!(response.status(), StatusCode::OK);
        let response_body = read_body(response).await;
        let response_text = String::from_utf8(response_body.clone()).unwrap();
        assert!(!response_text.contains("secret-prompt"));
        assert!(!response_text.contains("secret-output"));
        assert!(!response_text.contains("provider_api_key"));
        assert!(!response_text.contains("bearer"));
        assert!(!response_text.contains("raw_prompt"));
        assert!(!response_text.contains("raw_output"));
        assert!(!response_text.contains("response_text"));
        assert!(!response_text.contains("kms_key"));
        assert!(!response_text.contains("https://customer.example"));
        let parsed: EmitReceiptResponse = serde_json::from_slice(&response_body).unwrap();
        assert_eq!(parsed.validation.decision, AvcDecision::Allow);
        assert_eq!(parsed.receipt.credential_id, credential_id);
        assert_eq!(
            parsed.receipt.llm_usage_evidence_hash,
            Some(expected_evidence_hash)
        );
        let action_descriptor = parsed
            .receipt
            .action_descriptor
            .as_ref()
            .expect("LYNK receipt must carry action descriptor");
        assert_eq!(action_descriptor.requested_permission, Permission::Execute);
        assert_eq!(
            action_descriptor.tool.as_deref(),
            Some(AVC_LLM_USAGE_EVIDENCE_DOMAIN)
        );
        assert_eq!(action_descriptor.data_class, Some(DataClass::Internal));
        let expected_action_name = format!("{}@US", exo_avc::AVC_LLM_USAGE_ACTION_NAME);
        assert_eq!(
            action_descriptor.action_name.as_deref(),
            Some(expected_action_name.as_str())
        );
        assert_eq!(
            parsed.receipt.timestamp_provenance,
            Some(AvcReceiptTimestampProvenance::ExternalTimestampAuthority)
        );
        assert!(
            parsed.lynk_response_attestation.is_none(),
            "a response without EXOCHAIN finality must not claim an authenticated finality tuple"
        );
        assert!(parsed.receipt.verify_id().unwrap());
        assert_eq!(state.registry.lock().unwrap().receipt_count(), 1);
    }

    #[tokio::test]
    async fn avc_llm_usage_receipts_emit_rejects_bare_action_name_when_credential_lists_us() {
        let state = fresh_state();
        let credential = lynk_credential();
        state
            .registry
            .lock()
            .unwrap()
            .put_credential(credential.clone())
            .unwrap();
        let mut request = lynk_emit_request_for_evidence(
            credential,
            lynk_usage_evidence(LlmUsageCustodyMode::ReceiptMinimized),
        );
        request.validation.action.as_mut().unwrap().action_name =
            Some(exo_avc::AVC_LLM_USAGE_ACTION_NAME.into());
        request.subject_signature = sign_action(&request.validation, &subject_keypair());

        let response = post_lynk_emit_request(avc_router(Arc::clone(&state)), &request).await;

        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        let body = String::from_utf8(read_body(response).await).unwrap();
        assert!(body.contains("JurisdictionDenied"));
        assert_eq!(state.registry.lock().unwrap().receipt_count(), 1);
    }

    #[tokio::test]
    async fn avc_llm_usage_response_attestation_binds_receipt_evidence_and_finality() {
        let dir = tempfile::tempdir().unwrap();
        let finality_store = Arc::new(Mutex::new(
            crate::store::SqliteDagStore::open(dir.path()).unwrap(),
        ));
        let state = fresh_state_with_finality_store(finality_store);
        let credential = lynk_credential();
        state
            .registry
            .lock()
            .unwrap()
            .put_credential(credential.clone())
            .unwrap();
        let request = lynk_emit_request_for_evidence(
            credential,
            lynk_usage_evidence(LlmUsageCustodyMode::ReceiptMinimized),
        );

        let response = post_lynk_emit_request(avc_router(Arc::clone(&state)), &request).await;

        assert_eq!(response.status(), StatusCode::OK);
        let mut parsed: EmitReceiptResponse =
            serde_json::from_slice(&read_body(response).await).unwrap();
        let attestation = parsed
            .lynk_response_attestation
            .clone()
            .expect("finalized LYNK response must carry a response attestation");
        assert_eq!(attestation.domain, LYNK_RECEIPT_RESPONSE_ATTESTATION_DOMAIN);
        assert_eq!(attestation.schema_version, AVC_SCHEMA_VERSION);
        assert_eq!(attestation.validator_did, validator_did());
        let request_value = serde_json::to_value(&request).unwrap();
        let payload =
            lynk_receipt_response_attestation_payload(&parsed, &request_value, &validator_did())
                .unwrap();
        assert!(crypto::verify(
            &payload,
            &attestation.signature,
            validator_keypair().public_key(),
        ));

        let original_height = parsed.exochain_finality_height;
        parsed.exochain_finality_height = original_height.and_then(|height| height.checked_add(1));
        let mutated_finality_payload =
            lynk_receipt_response_attestation_payload(&parsed, &request_value, &validator_did())
                .unwrap();
        assert!(!crypto::verify(
            &mutated_finality_payload,
            &attestation.signature,
            validator_keypair().public_key(),
        ));

        parsed.exochain_finality_height = original_height;
        let mut request_mutations = Vec::new();
        let mut changed_validation = request_value.clone();
        changed_validation["validation"]["now"]["logical"] = serde_json::json!(1);
        request_mutations.push(("validation", changed_validation));
        let mut changed_subject_signature = request_value.clone();
        changed_subject_signature["subject_signature"]["Ed25519"][0] = serde_json::json!(0xA1);
        request_mutations.push(("subject signature", changed_subject_signature));
        let mut changed_subject_key = request_value.clone();
        changed_subject_key["subject_public_key"] = serde_json::json!(vec![0xA2_u8; 32]);
        request_mutations.push(("subject public key", changed_subject_key));
        let mut changed_evidence = request_value.clone();
        changed_evidence["llm_usage_evidence"]["evidence"]["prompt_hash"][0] =
            serde_json::json!(0xA3);
        request_mutations.push(("LLM evidence", changed_evidence));
        let mut changed_adapter_signature = request_value.clone();
        changed_adapter_signature["adapter_signature"]["Ed25519"][0] = serde_json::json!(0xA4);
        request_mutations.push(("adapter signature", changed_adapter_signature));
        let mut changed_adapter_key = request_value.clone();
        changed_adapter_key["adapter_public_key"] = serde_json::json!(vec![0xA5_u8; 32]);
        request_mutations.push(("adapter public key", changed_adapter_key));
        for (label, changed_request) in request_mutations {
            let changed_payload = lynk_receipt_response_attestation_payload(
                &parsed,
                &changed_request,
                &validator_did(),
            )
            .unwrap();
            assert!(
                !crypto::verify(
                    &changed_payload,
                    &attestation.signature,
                    validator_keypair().public_key(),
                ),
                "attestation must reject mutated {label}"
            );
        }

        parsed.receipt.action_commitment_hash = Some(test_hash(0xA6));
        let forged_receipt_payload =
            lynk_receipt_response_attestation_payload(&parsed, &request_value, &validator_did())
                .unwrap();
        assert!(!crypto::verify(
            &forged_receipt_payload,
            &attestation.signature,
            validator_keypair().public_key(),
        ));
    }

    #[tokio::test]
    async fn avc_llm_usage_receipts_emit_uses_registry_adapter_key() {
        let state = fresh_state();
        let credential = lynk_credential();
        state
            .registry
            .lock()
            .unwrap()
            .put_credential(credential.clone())
            .unwrap();
        let mut request = lynk_emit_request_for_evidence(
            credential,
            lynk_usage_evidence(LlmUsageCustodyMode::ReceiptMinimized),
        );
        {
            let mut registry = state.registry.lock().unwrap();
            registry.put_public_key(
                request.llm_usage_evidence.adapter_did.clone(),
                lynk_adapter_keypair().public,
            );
        }
        request.adapter_public_key = None;

        let response = post_lynk_emit_request(avc_router(Arc::clone(&state)), &request).await;

        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(state.registry.lock().unwrap().receipt_count(), 1);
    }

    #[tokio::test]
    async fn avc_llm_usage_receipts_emit_uses_supplied_subject_key() {
        let state = fresh_state();
        let subject = crate::identity::did_from_public_key(subject_keypair().public_key()).unwrap();
        let credential = lynk_credential_for_subject(subject.clone());
        state
            .registry
            .lock()
            .unwrap()
            .put_credential(credential.clone())
            .unwrap();
        let mut request = lynk_emit_request_for_evidence(
            credential,
            lynk_usage_evidence_for_actor(subject, LlmUsageCustodyMode::ReceiptMinimized),
        );
        request.subject_public_key = Some(*subject_keypair().public_key());

        let response = post_lynk_emit_request(avc_router(Arc::clone(&state)), &request).await;

        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(state.registry.lock().unwrap().receipt_count(), 1);
    }

    #[tokio::test]
    async fn avc_llm_usage_receipts_emit_rejects_validation_action_mismatch() {
        let state = fresh_state();
        let credential = lynk_credential();
        state
            .registry
            .lock()
            .unwrap()
            .put_credential(credential.clone())
            .unwrap();
        let mut request = lynk_emit_request_for_evidence(
            credential,
            lynk_usage_evidence(LlmUsageCustodyMode::ReceiptMinimized),
        );
        request
            .validation
            .action
            .as_mut()
            .unwrap()
            .requested_permission = Permission::Read;

        let response = post_lynk_emit_request(avc_router(Arc::clone(&state)), &request).await;

        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(state.registry.lock().unwrap().receipt_count(), 0);
    }

    #[tokio::test]
    async fn avc_llm_usage_receipts_emit_rejects_missing_avc_credential() {
        let state = fresh_state();
        let request = lynk_emit_request_for_evidence(
            lynk_credential(),
            lynk_usage_evidence(LlmUsageCustodyMode::ReceiptMinimized),
        );

        let response = post_lynk_emit_request(avc_router(Arc::clone(&state)), &request).await;

        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        assert_eq!(state.registry.lock().unwrap().receipt_count(), 0);
    }

    #[tokio::test]
    async fn avc_llm_usage_receipts_emit_rejects_revoked_avc_credential() {
        let state = fresh_state();
        let credential = lynk_credential();
        let credential_id = credential.id().unwrap();
        {
            let kp = issuer_keypair();
            let mut registry = state.registry.lock().unwrap();
            registry.put_credential(credential.clone()).unwrap();
            let revocation = revoke_avc(
                credential_id,
                Did::new("did:exo:issuer").unwrap(),
                AvcRevocationReason::IssuerRevoked,
                Timestamp::new(1_100_000, 0),
                |bytes| kp.sign(bytes),
            )
            .unwrap();
            registry.put_revocation(revocation).unwrap();
        }
        let request = lynk_emit_request_for_evidence(
            credential,
            lynk_usage_evidence(LlmUsageCustodyMode::ReceiptMinimized),
        );

        let response = post_lynk_emit_request(avc_router(Arc::clone(&state)), &request).await;

        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        let parsed: EmitReceiptResponse =
            serde_json::from_slice(&read_body(response).await).unwrap();
        assert_eq!(parsed.receipt.decision, AvcDecision::Deny);
        assert!(parsed.receipt.verify_id().unwrap());
        assert_eq!(state.registry.lock().unwrap().receipt_count(), 1);
        assert_eq!(
            state.registry.lock().unwrap().receipt_chain_head(),
            Some(parsed.receipt.receipt_id)
        );
    }

    #[tokio::test]
    async fn avc_llm_usage_receipts_emit_persists_signed_deny_receipt_for_revoked_credential() {
        let dir = tempfile::tempdir().unwrap();
        let finality_store = Arc::new(Mutex::new(
            crate::store::SqliteDagStore::open(dir.path()).unwrap(),
        ));
        let state = fresh_state_with_finality_store(Arc::clone(&finality_store));
        let credential = lynk_credential();
        let credential_id = credential.id().unwrap();
        {
            let kp = issuer_keypair();
            let mut registry = state.registry.lock().unwrap();
            registry.put_credential(credential.clone()).unwrap();
            let revocation = revoke_avc(
                credential_id,
                Did::new("did:exo:issuer").unwrap(),
                AvcRevocationReason::IssuerRevoked,
                Timestamp::new(1_100_000, 0),
                |bytes| kp.sign(bytes),
            )
            .unwrap();
            registry.put_revocation(revocation).unwrap();
        }
        let request = lynk_emit_request_for_evidence(
            credential,
            lynk_usage_evidence(LlmUsageCustodyMode::ReceiptMinimized),
        );

        let response = post_lynk_emit_request(avc_router(Arc::clone(&state)), &request).await;

        assert_eq!(response.status(), StatusCode::OK);
        let parsed: EmitReceiptResponse =
            serde_json::from_slice(&read_body(response).await).unwrap();
        assert_eq!(parsed.validation.decision, AvcDecision::Deny);
        assert!(
            parsed
                .validation
                .reason_codes
                .contains(&AvcReasonCode::Revoked)
        );
        assert_eq!(parsed.receipt.decision, AvcDecision::Deny);
        assert_eq!(parsed.receipt.credential_id, credential_id);
        assert_eq!(parsed.receipt.previous_receipt_hash, None);
        assert!(parsed.lynk_response_attestation.is_none());
        assert!(parsed.receipt.verify_id().unwrap());
        assert_eq!(state.registry.lock().unwrap().receipt_count(), 1);
        assert_eq!(
            state.registry.lock().unwrap().receipt_chain_head(),
            Some(parsed.receipt.receipt_id)
        );
        let finality_receipt_hash = parse_hash_anyhow(
            parsed
                .exochain_finality_receipt_hash
                .as_deref()
                .expect("revoked LYNK denial must anchor a finality receipt"),
            "AVC EXOCHAIN finality receipt hash",
        )
        .unwrap();
        let finality_receipt = finality_store
            .lock()
            .unwrap()
            .load_receipt(&finality_receipt_hash)
            .unwrap()
            .expect("revoked LYNK denial must persist the finality receipt");
        assert_eq!(finality_receipt.outcome, ReceiptOutcome::Denied);
        assert_eq!(finality_receipt.challenge_reference, None);
    }

    #[tokio::test]
    async fn avc_llm_usage_receipts_emit_does_not_anchor_deny_when_registry_persist_fails() {
        let dir = tempfile::tempdir().unwrap();
        let (state, finality_store) = durable_finality_state(dir.path()).await;
        let credential = lynk_credential();
        let credential_id = credential.id().unwrap();
        {
            let kp = issuer_keypair();
            let mut registry = state.registry.lock().unwrap();
            registry.put_credential(credential.clone()).unwrap();
            let revocation = revoke_avc(
                credential_id,
                Did::new("did:exo:issuer").unwrap(),
                AvcRevocationReason::IssuerRevoked,
                Timestamp::new(1_100_000, 0),
                |bytes| kp.sign(bytes),
            )
            .unwrap();
            registry.put_revocation(revocation).unwrap();
        }
        let request = lynk_emit_request_for_evidence(
            credential,
            lynk_usage_evidence(LlmUsageCustodyMode::ReceiptMinimized),
        );
        block_registry_persist(dir.path());

        let response = post_lynk_emit_request(avc_router(Arc::clone(&state)), &request).await;

        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let response_text = String::from_utf8(read_body(response).await).unwrap();
        assert_eq!(response_text, "AVC registry persistence failed");
        assert!(!response_text.contains("receipt_hash"));
        assert_eq!(state.registry.lock().unwrap().receipt_count(), 0);
        assert_eq!(
            finality_store
                .lock()
                .unwrap()
                .committed_height_sync()
                .unwrap(),
            0
        );
    }

    #[tokio::test]
    async fn avc_llm_usage_receipts_emit_replay_of_allow_after_revocation_stays_denial() {
        let dir = tempfile::tempdir().unwrap();
        let finality_store = Arc::new(Mutex::new(
            crate::store::SqliteDagStore::open(dir.path()).unwrap(),
        ));
        let state = fresh_state_with_finality_store(Arc::clone(&finality_store));
        let credential = lynk_credential();
        let credential_id = credential.id().unwrap();
        state
            .registry
            .lock()
            .unwrap()
            .put_credential(credential.clone())
            .unwrap();
        let request = lynk_emit_request_for_evidence(
            credential,
            lynk_usage_evidence(LlmUsageCustodyMode::ReceiptMinimized),
        );
        let app = avc_router(Arc::clone(&state));
        let allow_response = post_lynk_emit_request(app.clone(), &request).await;
        assert_eq!(allow_response.status(), StatusCode::OK);
        let allow_parsed: EmitReceiptResponse =
            serde_json::from_slice(&read_body(allow_response).await).unwrap();
        assert_eq!(allow_parsed.receipt.decision, AvcDecision::Allow);
        let anchored_height = finality_store
            .lock()
            .unwrap()
            .committed_height_sync()
            .unwrap();
        {
            let kp = issuer_keypair();
            let revocation = revoke_avc(
                credential_id,
                Did::new("did:exo:issuer").unwrap(),
                AvcRevocationReason::IssuerRevoked,
                Timestamp::new(1_100_000, 0),
                |bytes| kp.sign(bytes),
            )
            .unwrap();
            state
                .registry
                .lock()
                .unwrap()
                .put_revocation(revocation)
                .unwrap();
        }

        let replay = post_lynk_emit_request(app, &request).await;

        assert_eq!(replay.status(), StatusCode::FORBIDDEN);
        let response_text = String::from_utf8(read_body(replay).await).unwrap();
        assert!(response_text.contains("Revoked"));
        assert!(!response_text.contains("action commitment conflict"));
        assert!(!response_text.contains("receipt_hash"));
        assert_eq!(state.registry.lock().unwrap().receipt_count(), 1);
        assert_eq!(
            state
                .registry
                .lock()
                .unwrap()
                .get_receipt(&allow_parsed.receipt.receipt_id)
                .expect("stored allow receipt must remain")
                .decision,
            AvcDecision::Allow
        );
        assert_eq!(
            finality_store
                .lock()
                .unwrap()
                .committed_height_sync()
                .unwrap(),
            anchored_height
        );
    }

    #[tokio::test]
    async fn avc_llm_usage_receipts_emit_rejects_empty_adapter_evidence_signature() {
        let state = fresh_state();
        let credential = lynk_credential();
        state
            .registry
            .lock()
            .unwrap()
            .put_credential(credential.clone())
            .unwrap();
        let mut request = lynk_emit_request_for_evidence(
            credential,
            lynk_usage_evidence(LlmUsageCustodyMode::ReceiptMinimized),
        );
        request.adapter_signature = Signature::empty();

        let response = post_lynk_emit_request(avc_router(Arc::clone(&state)), &request).await;

        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(state.registry.lock().unwrap().receipt_count(), 0);
    }

    #[tokio::test]
    async fn avc_llm_usage_receipts_emit_rejects_bad_adapter_evidence_signature() {
        let state = fresh_state();
        let credential = lynk_credential();
        state
            .registry
            .lock()
            .unwrap()
            .put_credential(credential.clone())
            .unwrap();
        let mut request = lynk_emit_request_for_evidence(
            credential,
            lynk_usage_evidence(LlmUsageCustodyMode::ReceiptMinimized),
        );
        request.adapter_signature = Signature::from_bytes([0x8A; 64]);

        let response = post_lynk_emit_request(avc_router(Arc::clone(&state)), &request).await;

        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(state.registry.lock().unwrap().receipt_count(), 0);
    }

    #[tokio::test]
    async fn avc_llm_usage_receipts_emit_rejects_unresolved_adapter_public_key() {
        let state = fresh_state();
        let credential = lynk_credential();
        state
            .registry
            .lock()
            .unwrap()
            .put_credential(credential.clone())
            .unwrap();
        let mut request = lynk_emit_request_for_evidence(
            credential,
            lynk_usage_evidence(LlmUsageCustodyMode::ReceiptMinimized),
        );
        request.adapter_public_key = None;

        let response = post_lynk_emit_request(avc_router(Arc::clone(&state)), &request).await;

        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(state.registry.lock().unwrap().receipt_count(), 0);
    }

    #[tokio::test]
    async fn avc_llm_usage_receipts_emit_rejects_mismatched_adapter_public_key() {
        let state = fresh_state();
        let credential = lynk_credential();
        state
            .registry
            .lock()
            .unwrap()
            .put_credential(credential.clone())
            .unwrap();
        let mut request = lynk_emit_request_for_evidence(
            credential,
            lynk_usage_evidence(LlmUsageCustodyMode::ReceiptMinimized),
        );
        request.adapter_public_key = Some(subject_keypair().public);

        let response = post_lynk_emit_request(avc_router(Arc::clone(&state)), &request).await;

        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(state.registry.lock().unwrap().receipt_count(), 0);
    }

    #[tokio::test]
    async fn avc_llm_usage_receipts_emit_rejects_bad_subject_signature() {
        let state = fresh_state();
        let credential = lynk_credential();
        state
            .registry
            .lock()
            .unwrap()
            .put_credential(credential.clone())
            .unwrap();
        let mut request = lynk_emit_request_for_evidence(
            credential,
            lynk_usage_evidence(LlmUsageCustodyMode::ReceiptMinimized),
        );
        request.subject_signature = Signature::from_bytes([0x8B; 64]);

        let response = post_lynk_emit_request(avc_router(Arc::clone(&state)), &request).await;

        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(state.registry.lock().unwrap().receipt_count(), 0);
    }

    #[tokio::test]
    async fn avc_llm_usage_receipts_emit_rejects_unresolved_subject_public_key() {
        let state = fresh_state();
        let subject = crate::identity::did_from_public_key(subject_keypair().public_key()).unwrap();
        let credential = lynk_credential_for_subject(subject.clone());
        state
            .registry
            .lock()
            .unwrap()
            .put_credential(credential.clone())
            .unwrap();
        let request = lynk_emit_request_for_evidence(
            credential,
            lynk_usage_evidence_for_actor(subject, LlmUsageCustodyMode::ReceiptMinimized),
        );

        let response = post_lynk_emit_request(avc_router(Arc::clone(&state)), &request).await;

        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(state.registry.lock().unwrap().receipt_count(), 0);
    }

    #[tokio::test]
    async fn avc_llm_usage_receipts_emit_rejects_mismatched_supplied_subject_key() {
        let state = fresh_state();
        let subject = Did::new("did:exo:detached-agent").unwrap();
        let credential = lynk_credential_for_subject(subject.clone());
        state
            .registry
            .lock()
            .unwrap()
            .put_credential(credential.clone())
            .unwrap();
        let mut request = lynk_emit_request_for_evidence(
            credential,
            lynk_usage_evidence_for_actor(subject, LlmUsageCustodyMode::ReceiptMinimized),
        );
        request.subject_public_key = Some(*subject_keypair().public_key());

        let response = post_lynk_emit_request(avc_router(Arc::clone(&state)), &request).await;

        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(state.registry.lock().unwrap().receipt_count(), 0);
    }

    #[tokio::test]
    async fn avc_llm_usage_receipts_emit_rejects_missing_idempotency_hash() {
        let state = fresh_state();
        let credential = lynk_credential();
        state
            .registry
            .lock()
            .unwrap()
            .put_credential(credential.clone())
            .unwrap();
        let mut request = lynk_emit_request_for_evidence(
            credential,
            lynk_usage_evidence(LlmUsageCustodyMode::ReceiptMinimized),
        );
        request.llm_usage_evidence.evidence.idempotency_key_hash = Hash256::ZERO;

        let response = post_lynk_emit_request(avc_router(Arc::clone(&state)), &request).await;

        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(state.registry.lock().unwrap().receipt_count(), 0);
    }

    #[tokio::test]
    async fn avc_llm_usage_receipts_emit_rejects_raw_payload_json_keys() {
        for forbidden_key in [
            "prompt",
            "messages",
            "completion",
            "response_text",
            "raw_output",
            "raw_prompt",
            "provider_api_key",
            "bearer_token",
            "kms_key",
            "object_uri",
        ] {
            let state = fresh_state();
            let credential = lynk_credential();
            state
                .registry
                .lock()
                .unwrap()
                .put_credential(credential.clone())
                .unwrap();
            let request = lynk_emit_request_for_evidence(
                credential,
                lynk_usage_evidence(LlmUsageCustodyMode::ReceiptMinimized),
            );
            let mut body = serde_json::to_value(&request).unwrap();
            body["llm_usage_evidence"]["evidence"][forbidden_key] =
                serde_json::Value::String("secret-prompt".into());

            let response = post_lynk_emit_json(avc_router(Arc::clone(&state)), body).await;

            assert_eq!(
                response.status(),
                StatusCode::UNPROCESSABLE_ENTITY,
                "forbidden LYNK evidence key `{forbidden_key}` must be rejected before receipt storage"
            );
            assert_eq!(state.registry.lock().unwrap().receipt_count(), 0);
        }
    }

    #[tokio::test]
    async fn avc_llm_usage_receipts_emit_rejects_unknown_nested_authorization_fields() {
        let state = fresh_state();
        let credential = lynk_credential();
        state
            .registry
            .lock()
            .unwrap()
            .put_credential(credential.clone())
            .unwrap();
        let request = lynk_emit_request_for_evidence(
            credential,
            lynk_usage_evidence(LlmUsageCustodyMode::ReceiptMinimized),
        );
        let mut body = serde_json::to_value(&request).unwrap();
        body["validation"]["credential"]["authorization_override"] = serde_json::Value::Bool(true);

        let response = post_lynk_emit_json(avc_router(Arc::clone(&state)), body).await;

        assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(state.registry.lock().unwrap().receipt_count(), 0);
    }

    #[tokio::test]
    async fn avc_llm_usage_receipts_emit_rejects_external_payload_ref_without_refs() {
        let state = fresh_state();
        let credential = lynk_credential();
        state
            .registry
            .lock()
            .unwrap()
            .put_credential(credential.clone())
            .unwrap();
        let mut evidence = lynk_usage_evidence(LlmUsageCustodyMode::ReceiptMinimized);
        evidence.custody_mode = LlmUsageCustodyMode::ExternalPayloadRef;
        evidence.encrypted_payload_refs = Vec::new();
        let request = lynk_emit_request_for_evidence(
            credential,
            lynk_usage_evidence(LlmUsageCustodyMode::ReceiptMinimized),
        );
        let mut body = serde_json::to_value(&request).unwrap();
        body["llm_usage_evidence"]["evidence"] = serde_json::to_value(evidence).unwrap();

        let response = post_lynk_emit_json(avc_router(Arc::clone(&state)), body).await;

        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(state.registry.lock().unwrap().receipt_count(), 0);
    }

    #[tokio::test]
    async fn avc_llm_usage_receipts_emit_rejects_dagdb_custody_without_policy_hash() {
        let state = fresh_state();
        let credential = lynk_credential();
        state
            .registry
            .lock()
            .unwrap()
            .put_credential(credential.clone())
            .unwrap();
        let mut evidence = lynk_usage_evidence(LlmUsageCustodyMode::DagDbCustody);
        evidence.custody_policy_hash = Hash256::ZERO;
        let request = lynk_emit_request_for_evidence(
            credential,
            lynk_usage_evidence(LlmUsageCustodyMode::ReceiptMinimized),
        );
        let mut body = serde_json::to_value(&request).unwrap();
        body["llm_usage_evidence"]["evidence"] = serde_json::to_value(evidence).unwrap();

        let response = post_lynk_emit_json(avc_router(Arc::clone(&state)), body).await;

        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(state.registry.lock().unwrap().receipt_count(), 0);
    }

    #[tokio::test]
    async fn avc_llm_usage_receipts_emit_rejects_duplicate_idempotency_with_different_evidence_hash()
     {
        let state = fresh_state();
        let credential = lynk_credential();
        state
            .registry
            .lock()
            .unwrap()
            .put_credential(credential.clone())
            .unwrap();
        let first_request = lynk_emit_request_for_evidence(
            credential.clone(),
            lynk_usage_evidence(LlmUsageCustodyMode::ReceiptMinimized),
        );
        let mut changed_evidence = lynk_usage_evidence(LlmUsageCustodyMode::ReceiptMinimized);
        changed_evidence.model_id = "gpt-4.1".into();
        let second_request = lynk_emit_request_for_evidence(credential, changed_evidence);
        assert_eq!(
            first_request.validation.action, second_request.validation.action,
            "model metadata must change evidence hash without changing the action commitment"
        );

        let app = avc_router(Arc::clone(&state));
        let first_response = post_lynk_emit_request(app.clone(), &first_request).await;
        let second_response = post_lynk_emit_request(app, &second_request).await;

        assert_eq!(first_response.status(), StatusCode::OK);
        assert_eq!(second_response.status(), StatusCode::CONFLICT);
        assert_eq!(state.registry.lock().unwrap().receipt_count(), 1);
    }

    #[tokio::test]
    async fn avc_llm_usage_receipts_emit_rejects_chain_advance_during_timestamp_attestation() {
        async fn timestamp_and_advance_chain(
            State((state, credential_id)): State<(Arc<AvcApiState>, Hash256)>,
            axum::Json(request): axum::Json<serde_json::Value>,
        ) -> axum::response::Response {
            let subject_hash = request
                .get("subject_hash")
                .and_then(serde_json::Value::as_str)
                .and_then(|raw| parse_hash_anyhow(raw, "test LYNK timestamp subject hash").ok())
                .unwrap();
            {
                let mut registry = state.registry.lock().unwrap();
                let validation = AvcValidationResult {
                    credential_id,
                    decision: AvcDecision::Allow,
                    reason_codes: Vec::new(),
                    normalized_holder_did: Did::new("did:exo:agent").unwrap(),
                    valid_until: Some(Timestamp::new(2_000_000, 0)),
                    receipt: None,
                };
                let advancing_receipt = create_trust_receipt_with_evidence(
                    &validation,
                    None,
                    AvcTrustReceiptEvidence {
                        action_commitment_hash: None,
                        action_descriptor: None,
                        llm_usage_evidence_hash: None,
                        payment_evidence_hash: None,
                        previous_receipt_hash: None,
                        timestamp_provenance: Some(
                            AvcReceiptTimestampProvenance::FixedTestTimestamp,
                        ),
                        external_timestamp_proof: None,
                    },
                    validator_did(),
                    Timestamp::new(1_599_999, 0),
                    |bytes| validator_keypair().sign(bytes),
                )
                .unwrap();
                registry.put_receipt(advancing_receipt).unwrap();
            }
            let issued_at = Timestamp::new(1_700_000, 0);
            let proof = AvcReceiptExternalTimestampProof::signed(
                timestamp_authority_did(),
                subject_hash,
                issued_at,
                |bytes| timestamp_authority_keypair().sign(bytes),
            )
            .unwrap();

            axum::Json(serde_json::json!({
                "authority_did": proof.authority_did.to_string(),
                "subject_hash": proof.subject_hash.to_string(),
                "issued_at_physical_ms": proof.issued_at.physical_ms,
                "issued_at_logical": proof.issued_at.logical,
                "signature_hex": proof.signature.to_string(),
            }))
            .into_response()
        }

        let mut state_inner = AvcApiState::new_with_external_timestamp_source(
            validator_did(),
            Arc::new(|payload: &[u8]| validator_keypair().sign(payload)),
            fixed_external_timestamp_source(Timestamp::new(1_600_000, 0)),
        );
        seed_avc_trust_keys(&state_inner);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        state_inner.external_timestamp_source =
            http_external_timestamp_source(format!("http://{address}"));
        let state = Arc::new(state_inner);
        let credential = lynk_credential();
        let credential_id = credential.id().unwrap();
        let timestamp_server = tokio::spawn({
            let state = Arc::clone(&state);
            async move {
                let app = Router::new()
                    .route("/", post(timestamp_and_advance_chain))
                    .with_state((state, credential_id));
                axum::serve(listener, app).await.unwrap();
            }
        });
        state
            .registry
            .lock()
            .unwrap()
            .put_credential(credential.clone())
            .unwrap();
        let request = lynk_emit_request_for_evidence(
            credential,
            lynk_usage_evidence(LlmUsageCustodyMode::ReceiptMinimized),
        );

        let response = post_lynk_emit_request(avc_router(Arc::clone(&state)), &request).await;

        assert_eq!(response.status(), StatusCode::CONFLICT);
        assert_eq!(state.registry.lock().unwrap().receipt_count(), 1);
        timestamp_server.abort();
    }

    #[tokio::test]
    async fn receipt_emit_commits_exochain_finality_node_and_trust_receipt() {
        let dir = tempfile::tempdir().unwrap();
        let finality_store = Arc::new(Mutex::new(
            crate::store::SqliteDagStore::open(dir.path()).unwrap(),
        ));
        let state = fresh_state_with_finality_store(Arc::clone(&finality_store));
        let credential = baseline_credential();
        state
            .registry
            .lock()
            .unwrap()
            .put_credential(credential.clone())
            .unwrap();
        let request = AvcValidationRequest {
            credential,
            action: Some(baseline_action(Did::new("did:exo:agent").unwrap())),
            now: Timestamp::new(1_500_000, 0),
        };
        let body = serde_json::to_vec(&EmitReceiptRequest {
            validation: request.clone(),
            subject_signature: sign_action(&request, &subject_keypair()),
            subject_public_key: None,
        })
        .unwrap();

        let app = avc_router(Arc::clone(&state));
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/avc/receipts/emit")
                    .header("content-type", "application/json")
                    .body(Body::from(body.clone()))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        let parsed: EmitReceiptResponse =
            serde_json::from_slice(&read_body(response).await).unwrap();
        let finality_hash = parse_hash_anyhow(
            parsed
                .exochain_finality_hash
                .as_deref()
                .expect("configured AVC receipt emission must return EXOCHAIN finality hash"),
            "AVC EXOCHAIN finality hash",
        )
        .unwrap();
        let finality_height = parsed
            .exochain_finality_height
            .expect("configured AVC receipt emission must return EXOCHAIN finality height");
        let finality_receipt_hash = parse_hash_anyhow(
            parsed.exochain_finality_receipt_hash.as_deref().expect(
                "configured AVC receipt emission must return EXOCHAIN finality receipt hash",
            ),
            "AVC EXOCHAIN finality receipt hash",
        )
        .unwrap();

        {
            let store = finality_store.lock().unwrap();
            assert!(
                store.contains_sync(&finality_hash).unwrap(),
                "EXOCHAIN finality DAG node must be durably stored"
            );
            assert_eq!(store.committed_height_sync().unwrap(), finality_height);
            let finality_receipt = store
                .load_receipt(&finality_receipt_hash)
                .unwrap()
                .expect("EXOCHAIN finality trust receipt must be durably stored");
            assert_eq!(finality_receipt.actor_did, validator_did());
            assert_eq!(
                finality_receipt.action_type,
                "avc.receipt.exochain_finality"
            );
            assert_eq!(finality_receipt.action_hash, finality_hash);
            assert!(finality_receipt.verify_hash().unwrap());
            assert!(crypto::verify(
                &finality_receipt.signing_payload().unwrap(),
                &finality_receipt.signature,
                validator_keypair().public_key()
            ));
        }

        let replay = app
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/avc/receipts/emit")
                    .header("content-type", "application/json")
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(replay.status(), StatusCode::OK);
        let replayed: EmitReceiptResponse =
            serde_json::from_slice(&read_body(replay).await).unwrap();
        assert_eq!(replayed.receipt_hash, parsed.receipt_hash);
        assert_eq!(
            replayed.exochain_finality_hash,
            parsed.exochain_finality_hash
        );
        assert_eq!(
            replayed.exochain_finality_height,
            parsed.exochain_finality_height
        );
        assert_eq!(
            replayed.exochain_finality_receipt_hash,
            parsed.exochain_finality_receipt_hash
        );
        assert_eq!(
            finality_store
                .lock()
                .unwrap()
                .committed_height_sync()
                .unwrap(),
            finality_height
        );
    }

    #[tokio::test]
    async fn receipt_emit_strict_rfc3161_attaches_microsoft_proof_action_meaning_and_finality() {
        let dir = tempfile::tempdir().unwrap();
        let finality_store = Arc::new(Mutex::new(
            crate::store::SqliteDagStore::open(dir.path()).unwrap(),
        ));
        let signer: AvcReceiptSigner = Arc::new(|payload: &[u8]| validator_keypair().sign(payload));
        let mut state = AvcApiState::new_with_external_timestamp_source_and_finality_store(
            validator_did(),
            signer,
            fixed_rfc3161_external_timestamp_source(),
            Some(Arc::clone(&finality_store)),
        );
        state.require_external_timestamp = true;
        seed_avc_trust_keys(&state);
        let state = Arc::new(state);
        let credential = credential_expiring_at(Timestamp::new(1_900_000_000_000, 0));
        let credential_id = credential.id().unwrap();
        state
            .registry
            .lock()
            .unwrap()
            .put_credential(credential.clone())
            .unwrap();
        let request = AvcValidationRequest {
            credential,
            action: Some(baseline_action(Did::new("did:exo:agent").unwrap())),
            now: Timestamp::new(1_500_000, 0),
        };
        let action = request.action.as_ref().unwrap();
        let action_id = action.action_id;
        let action_commitment_hash =
            avc_action_commitment_hash(&request.credential, action, &request.now).unwrap();
        let action_descriptor = AvcActionDescriptor::from_action(action);
        let action_descriptor_hash = avc_action_descriptor_hash(&action_descriptor).unwrap();
        let body = serde_json::to_vec(&EmitReceiptRequest {
            validation: request.clone(),
            subject_signature: sign_action(&request, &subject_keypair()),
            subject_public_key: None,
        })
        .unwrap();

        let response = avc_router(Arc::clone(&state))
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/avc/receipts/emit")
                    .header("content-type", "application/json")
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        let parsed: EmitReceiptResponse =
            serde_json::from_slice(&read_body(response).await).unwrap();
        assert_eq!(
            parsed.receipt.timestamp_provenance,
            Some(AvcReceiptTimestampProvenance::ExternalTimestampAuthority)
        );
        assert_eq!(parsed.receipt.action_descriptor, Some(action_descriptor));
        assert_eq!(
            parsed.receipt.action_descriptor_hash,
            Some(action_descriptor_hash)
        );
        assert_eq!(
            parsed.receipt.action_commitment_hash,
            Some(action_commitment_hash)
        );
        assert_eq!(parsed.receipt.previous_receipt_hash, None);
        let evidence_subject = AvcReceiptEvidenceSubject {
            credential_id,
            action_id,
            action_commitment_hash,
            action_descriptor_hash,
            previous_receipt_hash: None,
        };
        let evidence_subject_hash = evidence_subject.hash().unwrap();
        let external_timestamp_proof = parsed.receipt.external_timestamp_proof.as_ref().unwrap();
        assert_eq!(
            external_timestamp_proof.authority_did,
            Did::new(MICROSOFT_PUBLIC_RSA_TSA_DID).unwrap()
        );
        assert_eq!(external_timestamp_proof.subject_hash, evidence_subject_hash);
        assert_eq!(
            external_timestamp_proof.proof_kind,
            AvcReceiptExternalTimestampProofKind::Rfc3161
        );
        let rfc3161 = external_timestamp_proof.rfc3161.as_ref().unwrap();
        assert_eq!(
            rfc3161.message_imprint_sha256_hex,
            hex::encode(evidence_subject.rfc3161_sha256_message_imprint().unwrap())
        );
        assert_eq!(
            rfc3161.token_der_base64,
            crate::avc_rfc3161::microsoft_fixture_timestamp_token_der_base64().unwrap()
        );
        assert_eq!(
            rfc3161.policy_oid,
            crate::avc_rfc3161::MICROSOFT_ARTIFACT_SIGNING_POLICY_OID
        );
        assert_eq!(rfc3161.serial_number_hex, "6a1c57054080");
        assert_eq!(rfc3161.nonce_hex, "a173ce171bc853e8");
        assert_eq!(rfc3161.tsa_subject, MICROSOFT_FIXTURE_TSA_SUBJECT);
        assert_eq!(
            rfc3161.tsa_public_key_spki_der_hex,
            MICROSOFT_FIXTURE_SIGNER_SPKI_HEX
        );
        assert_eq!(
            parsed.receipt.created_at,
            external_timestamp_proof.issued_at
        );
        assert!(parsed.exochain_finality_hash.is_some());
        assert_eq!(parsed.exochain_finality_height, Some(1));
        assert!(parsed.exochain_finality_receipt_hash.is_some());
        let finality_hash = parse_hash_anyhow(
            parsed.exochain_finality_hash.as_deref().unwrap(),
            "strict RFC 3161 finality hash",
        )
        .unwrap();
        assert!(
            finality_store
                .lock()
                .unwrap()
                .contains_sync(&finality_hash)
                .unwrap()
        );
        assert_eq!(state.registry.lock().unwrap().receipt_count(), 1);
    }

    #[tokio::test]
    async fn receipt_emit_uses_local_hlc_finality_when_external_timestamp_not_configured() {
        let dir = tempfile::tempdir().unwrap();
        let finality_store = Arc::new(Mutex::new(
            crate::store::SqliteDagStore::open(dir.path()).unwrap(),
        ));
        let signer: AvcReceiptSigner = Arc::new(|payload: &[u8]| validator_keypair().sign(payload));
        let state = AvcApiState {
            registry: Arc::new(Mutex::new(InMemoryAvcRegistry::new())),
            validator_did: validator_did(),
            receipt_signer: signer,
            external_timestamp_source: AvcReceiptExternalTimestampSource::Unconfigured,
            receipt_clock: Arc::new(Mutex::new(HybridClock::new())),
            require_external_timestamp: false,
            finality_store: Some(Arc::clone(&finality_store)),
            require_exochain_finality: false,
            finality_anchor_faults_remaining: Arc::new(AtomicUsize::new(0)),
            lynk_response_attestation_faults_remaining: Arc::new(AtomicUsize::new(0)),
            durability: AvcRegistryDurability::None,
            receipt_mmr: Arc::default(),
            authority: Arc::new(Mutex::new(
                exo_authority::delegation::DelegationRegistry::new(),
            )),
        };
        seed_avc_trust_keys(&state);
        let state = Arc::new(state);
        let credential = baseline_credential();
        state
            .registry
            .lock()
            .unwrap()
            .put_credential(credential.clone())
            .unwrap();
        let request = AvcValidationRequest {
            credential,
            action: Some(baseline_action(Did::new("did:exo:agent").unwrap())),
            now: Timestamp::new(1_500_000, 0),
        };
        let body = serde_json::to_vec(&EmitReceiptRequest {
            validation: request.clone(),
            subject_signature: sign_action(&request, &subject_keypair()),
            subject_public_key: None,
        })
        .unwrap();

        let response = avc_router(Arc::clone(&state))
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/avc/receipts/emit")
                    .header("content-type", "application/json")
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        let parsed: EmitReceiptResponse =
            serde_json::from_slice(&read_body(response).await).unwrap();
        assert_eq!(
            parsed.receipt.timestamp_provenance,
            Some(AvcReceiptTimestampProvenance::LocalHybridLogicalClock)
        );
        assert_eq!(parsed.receipt.external_timestamp_proof, None);
        assert_eq!(parsed.receipt.created_at, Timestamp::new(1_000_000, 0));
        let finality_hash = parse_hash_anyhow(
            parsed
                .exochain_finality_hash
                .as_deref()
                .expect("local EXOCHAIN finality receipt must return finality hash"),
            "AVC EXOCHAIN finality hash",
        )
        .unwrap();
        let finality_receipt_hash = parse_hash_anyhow(
            parsed
                .exochain_finality_receipt_hash
                .as_deref()
                .expect("local EXOCHAIN finality receipt must return finality receipt hash"),
            "AVC EXOCHAIN finality receipt hash",
        )
        .unwrap();

        let store = finality_store.lock().unwrap();
        assert!(
            store.contains_sync(&finality_hash).unwrap(),
            "local-HLC AVC receipt must still commit an EXOCHAIN finality DAG node"
        );
        let finality_receipt = store
            .load_receipt(&finality_receipt_hash)
            .unwrap()
            .expect("local-HLC AVC finality trust receipt must be durably stored");
        assert_eq!(finality_receipt.action_hash, finality_hash);
        assert!(finality_receipt.verify_hash().unwrap());
    }

    #[tokio::test]
    async fn receipt_emit_links_sequential_receipts_to_previous_avc_receipt_hash() {
        let state = fresh_state();
        let first_credential = credential_with_purpose("first linked receipt");
        let second_credential = credential_with_purpose("second linked receipt");
        {
            let mut registry = state.registry.lock().unwrap();
            registry.put_credential(first_credential.clone()).unwrap();
            registry.put_credential(second_credential.clone()).unwrap();
        }

        let first_request = AvcValidationRequest {
            credential: first_credential,
            action: Some(baseline_action(Did::new("did:exo:agent").unwrap())),
            now: Timestamp::new(1_500_000, 0),
        };
        let mut second_action = baseline_action(Did::new("did:exo:agent").unwrap());
        second_action.action_id = Hash256::from_bytes([0x56; 32]);
        let second_request = AvcValidationRequest {
            credential: second_credential,
            action: Some(second_action),
            now: Timestamp::new(1_500_000, 0),
        };
        let first_body = serde_json::to_vec(&EmitReceiptRequest {
            validation: first_request.clone(),
            subject_signature: sign_action(&first_request, &subject_keypair()),
            subject_public_key: None,
        })
        .unwrap();
        let second_body = serde_json::to_vec(&EmitReceiptRequest {
            validation: second_request.clone(),
            subject_signature: sign_action(&second_request, &subject_keypair()),
            subject_public_key: None,
        })
        .unwrap();

        let app = avc_router(Arc::clone(&state));
        let first_response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/avc/receipts/emit")
                    .header("content-type", "application/json")
                    .body(Body::from(first_body))
                    .unwrap(),
            )
            .await
            .unwrap();
        let second_response = app
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/avc/receipts/emit")
                    .header("content-type", "application/json")
                    .body(Body::from(second_body))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(first_response.status(), StatusCode::OK);
        assert_eq!(second_response.status(), StatusCode::OK);
        let first: EmitReceiptResponse =
            serde_json::from_slice(&read_body(first_response).await).unwrap();
        let second: EmitReceiptResponse =
            serde_json::from_slice(&read_body(second_response).await).unwrap();

        assert_eq!(first.receipt.previous_receipt_hash, None);
        assert_eq!(
            second.receipt.previous_receipt_hash,
            Some(first.receipt.receipt_id)
        );
        assert_ne!(
            first.receipt.action_commitment_hash,
            second.receipt.action_commitment_hash
        );
        assert_eq!(
            state.registry.lock().unwrap().receipt_chain_head(),
            Some(second.receipt.receipt_id)
        );
    }

    #[tokio::test]
    async fn receipt_readback_returns_stored_avc_receipt_by_hash() {
        let state = fresh_state();
        let credential = baseline_credential();
        state
            .registry
            .lock()
            .unwrap()
            .put_credential(credential.clone())
            .unwrap();
        let request = AvcValidationRequest {
            credential,
            action: Some(baseline_action(Did::new("did:exo:agent").unwrap())),
            now: Timestamp::new(1_500_000, 0),
        };
        let body = serde_json::to_vec(&EmitReceiptRequest {
            validation: request.clone(),
            subject_signature: sign_action(&request, &subject_keypair()),
            subject_public_key: None,
        })
        .unwrap();

        let app = avc_router(Arc::clone(&state));
        let emitted = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/avc/receipts/emit")
                    .header("content-type", "application/json")
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(emitted.status(), StatusCode::OK);
        let emitted: EmitReceiptResponse =
            serde_json::from_slice(&read_body(emitted).await).unwrap();

        let read_back = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(format!("/api/v1/avc/receipts/{}", emitted.receipt_hash))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(read_back.status(), StatusCode::OK);
        let parsed: AvcTrustReceipt = serde_json::from_slice(&read_body(read_back).await).unwrap();
        assert_eq!(parsed, emitted.receipt);

        let non_avc_receipt_route = app
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(format!("/api/v1/receipts/{}", emitted.receipt_hash))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            non_avc_receipt_route.status(),
            StatusCode::NOT_FOUND,
            "AVC receipt read-back must not fall through to the DAG receipt store route"
        );
    }

    #[tokio::test]
    async fn receipt_readback_rejects_invalid_and_unknown_hashes() {
        let state = fresh_state();
        let app = avc_router(state);

        let invalid = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/api/v1/avc/receipts/not-hex")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(invalid.status(), StatusCode::BAD_REQUEST);

        let uppercase = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(format!("/api/v1/avc/receipts/{}", "AA".repeat(32)))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(uppercase.status(), StatusCode::BAD_REQUEST);

        let unknown = app
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(format!("/api/v1/avc/receipts/{}", "11".repeat(32)))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(unknown.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn receipt_list_filters_by_actor_caps_limit_and_orders_deterministically() {
        let state = fresh_state();
        let first = credential_with_purpose("receipt list first");
        let second = credential_with_purpose("receipt list second");
        let other = credential_for_subject(Did::new("did:exo:other-agent").unwrap());
        let first_id = first.id().unwrap();
        let second_id = second.id().unwrap();
        let other_id = other.id().unwrap();

        let make_receipt = |credential_id: Hash256, action_byte: u8| {
            let validation = AvcValidationResult {
                credential_id,
                decision: AvcDecision::Allow,
                reason_codes: Vec::new(),
                normalized_holder_did: Did::new("did:exo:agent").unwrap(),
                valid_until: Some(Timestamp::new(2_000_000, 0)),
                receipt: None,
            };
            create_trust_receipt(
                &validation,
                Some(Hash256::from_bytes([action_byte; 32])),
                validator_did(),
                Timestamp::new(1_600_000, 0),
                |bytes| validator_keypair().sign(bytes),
            )
            .unwrap()
        };
        let first_receipt = make_receipt(first_id, 0x21);
        let second_receipt = make_receipt(second_id, 0x22);
        let other_receipt = make_receipt(other_id, 0x23);
        {
            let mut registry = state.registry.lock().unwrap();
            registry.put_credential(second).unwrap();
            registry.put_credential(other).unwrap();
            registry.put_credential(first).unwrap();
            registry.put_receipt(second_receipt.clone()).unwrap();
            registry.put_receipt(other_receipt).unwrap();
            registry.put_receipt(first_receipt.clone()).unwrap();
        }

        let app = avc_router(Arc::clone(&state));
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/api/v1/avc/receipts?actor=did:exo:agent&limit=1")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let parsed: ListAvcReceiptsResponse =
            serde_json::from_slice(&read_body(response).await).unwrap();
        assert_eq!(parsed.did, "did:exo:agent");
        assert_eq!(parsed.receipts.len(), 1);
        let mut expected = [first_receipt, second_receipt];
        expected.sort_by_key(|receipt| receipt.receipt_id);
        assert_eq!(parsed.receipts[0], expected[0]);

        let missing_actor = app
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/api/v1/avc/receipts")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(missing_actor.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn protocol_discovery_accepts_legacy_and_current_rejects_future_version() {
        let state = fresh_state();
        let app = avc_router(state);

        let legacy = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/api/v1/avc/protocol")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(legacy.status(), StatusCode::OK);
        let legacy_info: AvcProtocolInfo =
            serde_json::from_slice(&read_body(legacy).await).unwrap();
        assert_eq!(legacy_info.protocol_version, AVC_PROTOCOL_VERSION);
        assert_eq!(
            legacy_info.min_supported_protocol_version,
            AVC_MIN_SUPPORTED_PROTOCOL_VERSION
        );
        assert_eq!(legacy_info.wasm_package_name, WASM_PACKAGE_NAME);

        let current = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(format!(
                        "/api/v1/avc/protocol?protocol_version={AVC_PROTOCOL_VERSION}"
                    ))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(current.status(), StatusCode::OK);

        let future = app
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(format!(
                        "/api/v1/avc/protocol?protocol_version={}",
                        AVC_MAX_SUPPORTED_PROTOCOL_VERSION + 1
                    ))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(future.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn receipt_emit_does_not_stamp_receipt_with_caller_validation_time() {
        let state = fresh_state();
        let credential = baseline_credential();
        state
            .registry
            .lock()
            .unwrap()
            .put_credential(credential.clone())
            .unwrap();
        let caller_supplied_now = Timestamp::new(1_500_000, 0);
        let request = AvcValidationRequest {
            credential,
            action: Some(baseline_action(Did::new("did:exo:agent").unwrap())),
            now: caller_supplied_now,
        };
        let body = serde_json::to_vec(&EmitReceiptRequest {
            validation: request.clone(),
            subject_signature: sign_action(&request, &subject_keypair()),
            subject_public_key: None,
        })
        .unwrap();

        let app = avc_router(Arc::clone(&state));
        let response = app
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/avc/receipts/emit")
                    .header("content-type", "application/json")
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        let parsed: EmitReceiptResponse =
            serde_json::from_slice(&read_body(response).await).unwrap();
        assert!(
            parsed.receipt.created_at > caller_supplied_now,
            "node-signed receipts must use a trusted node HLC timestamp, not caller validation.now"
        );
    }

    #[tokio::test]
    async fn receipt_emit_rejects_credential_expired_at_trusted_node_time() {
        let state = fresh_state();
        let credential = credential_expiring_at(Timestamp::new(1_550_000, 0));
        state
            .registry
            .lock()
            .unwrap()
            .put_credential(credential.clone())
            .unwrap();
        let backdated_now = Timestamp::new(1_500_000, 0);
        let request = AvcValidationRequest {
            credential,
            action: Some(baseline_action(Did::new("did:exo:agent").unwrap())),
            now: backdated_now,
        };
        let body = serde_json::to_vec(&EmitReceiptRequest {
            validation: request.clone(),
            subject_signature: sign_action(&request, &subject_keypair()),
            subject_public_key: None,
        })
        .unwrap();

        let app = avc_router(Arc::clone(&state));
        let response = app
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/avc/receipts/emit")
                    .header("content-type", "application/json")
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        let parsed: EmitReceiptResponse =
            serde_json::from_slice(&read_body(response).await).unwrap();
        assert_eq!(parsed.receipt.decision, AvcDecision::Deny);
        assert!(parsed.receipt.verify_id().unwrap());
        assert_eq!(state.registry.lock().unwrap().receipt_count(), 1);
    }

    #[tokio::test]
    async fn receipt_emit_denies_past_unix_expiry_under_the_default_clock() {
        let signer: AvcReceiptSigner = Arc::new(|payload: &[u8]| validator_keypair().sign(payload));
        let state = Arc::new(AvcApiState {
            registry: Arc::new(Mutex::new(InMemoryAvcRegistry::new())),
            validator_did: validator_did(),
            receipt_signer: signer,
            external_timestamp_source: AvcReceiptExternalTimestampSource::Unconfigured,
            receipt_clock: Arc::new(Mutex::new(HybridClock::new())),
            require_external_timestamp: false,
            finality_store: None,
            require_exochain_finality: false,
            finality_anchor_faults_remaining: Arc::new(AtomicUsize::new(0)),
            lynk_response_attestation_faults_remaining: Arc::new(AtomicUsize::new(0)),
            durability: AvcRegistryDurability::None,
            receipt_mmr: Arc::default(),
            authority: Arc::new(Mutex::new(
                exo_authority::delegation::DelegationRegistry::new(),
            )),
        });
        seed_avc_trust_keys(&state);
        let credential = credential_expiring_at(Timestamp::new(1_577_836_800_000, 0));
        state
            .registry
            .lock()
            .unwrap()
            .put_credential(credential.clone())
            .unwrap();
        let request = AvcValidationRequest {
            credential,
            action: Some(baseline_action(Did::new("did:exo:agent").unwrap())),
            now: Timestamp::new(1_500_000, 0),
        };
        let body = serde_json::to_vec(&EmitReceiptRequest {
            validation: request.clone(),
            subject_signature: sign_action(&request, &subject_keypair()),
            subject_public_key: None,
        })
        .unwrap();

        let response = avc_router(Arc::clone(&state))
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/avc/receipts/emit")
                    .header("content-type", "application/json")
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        let response_body = read_body(response).await;
        let response_text = String::from_utf8_lossy(&response_body);
        assert!(
            response_text.contains("Expired"),
            "a 2020 Unix expiry must be denied under the default clock: {response_text}"
        );
        assert_eq!(state.registry.lock().unwrap().receipt_count(), 1);
    }

    #[tokio::test]
    async fn receipt_emit_accepts_http_external_timestamp_authority_proof() {
        let (endpoint, timestamp_authority) =
            serve_test_timestamp_authority(TestTimestampAuthorityMode::Valid).await;
        let request = AvcValidationRequest {
            credential: baseline_credential(),
            action: Some(baseline_action(Did::new("did:exo:agent").unwrap())),
            now: Timestamp::new(1_500_000, 0),
        };
        let credential_id = request.credential.id().unwrap();
        let action_id = request.action.as_ref().unwrap().action_id;
        let action_commitment_hash = avc_action_commitment_hash(
            &request.credential,
            request.action.as_ref().unwrap(),
            &request.now,
        )
        .unwrap();
        let action_descriptor = AvcActionDescriptor::from_action(request.action.as_ref().unwrap());
        let action_descriptor_hash = avc_action_descriptor_hash(&action_descriptor).unwrap();
        let (status, state, response_body) =
            emit_baseline_receipt_with_source(http_external_timestamp_source(endpoint)).await;

        assert_eq!(status, StatusCode::OK);
        let parsed: EmitReceiptResponse = serde_json::from_slice(&response_body).unwrap();
        let proof = parsed.receipt.external_timestamp_proof.as_ref().unwrap();
        let evidence_subject_hash = AvcReceiptEvidenceSubject {
            credential_id,
            action_id,
            action_commitment_hash,
            action_descriptor_hash,
            previous_receipt_hash: None,
        }
        .hash()
        .unwrap();
        assert_eq!(proof.authority_did, timestamp_authority_did());
        assert_eq!(proof.subject_hash, evidence_subject_hash);
        assert_eq!(parsed.receipt.created_at, Timestamp::new(1_700_000, 7));
        assert_eq!(
            parsed.receipt.timestamp_provenance,
            Some(AvcReceiptTimestampProvenance::ExternalTimestampAuthority)
        );
        assert!(
            proof
                .verify_signature(timestamp_authority_keypair().public_key())
                .unwrap()
        );
        assert_eq!(state.registry.lock().unwrap().receipt_count(), 1);
        timestamp_authority.abort();
    }

    #[tokio::test]
    async fn receipt_emit_fails_closed_for_http_external_timestamp_non_success_status() {
        let (endpoint, timestamp_authority) =
            serve_test_timestamp_authority(TestTimestampAuthorityMode::NonSuccess).await;

        let (status, state, _) =
            emit_baseline_receipt_with_source(http_external_timestamp_source(endpoint)).await;

        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(state.registry.lock().unwrap().receipt_count(), 0);
        timestamp_authority.abort();
    }

    #[tokio::test]
    async fn receipt_emit_fails_closed_for_http_external_timestamp_invalid_json() {
        let (endpoint, timestamp_authority) =
            serve_test_timestamp_authority(TestTimestampAuthorityMode::InvalidJson).await;

        let (status, state, _) =
            emit_baseline_receipt_with_source(http_external_timestamp_source(endpoint)).await;

        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(state.registry.lock().unwrap().receipt_count(), 0);
        timestamp_authority.abort();
    }

    #[tokio::test]
    async fn receipt_emit_fails_closed_for_http_external_timestamp_wrong_subject() {
        let (endpoint, timestamp_authority) =
            serve_test_timestamp_authority(TestTimestampAuthorityMode::WrongSubject).await;

        let (status, state, _) =
            emit_baseline_receipt_with_source(http_external_timestamp_source(endpoint)).await;

        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(state.registry.lock().unwrap().receipt_count(), 0);
        timestamp_authority.abort();
    }

    #[tokio::test]
    async fn receipt_emit_fails_closed_for_http_external_timestamp_wrong_authority() {
        let (endpoint, timestamp_authority) =
            serve_test_timestamp_authority(TestTimestampAuthorityMode::WrongAuthority).await;

        let (status, state, _) =
            emit_baseline_receipt_with_source(http_external_timestamp_source(endpoint)).await;

        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(state.registry.lock().unwrap().receipt_count(), 0);
        timestamp_authority.abort();
    }

    #[tokio::test]
    async fn receipt_emit_fails_closed_for_http_external_timestamp_bad_signature() {
        let (endpoint, timestamp_authority) =
            serve_test_timestamp_authority(TestTimestampAuthorityMode::BadSignature).await;

        let (status, state, _) =
            emit_baseline_receipt_with_source(http_external_timestamp_source(endpoint)).await;

        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(state.registry.lock().unwrap().receipt_count(), 0);
        timestamp_authority.abort();
    }

    #[tokio::test]
    async fn receipt_emit_fails_closed_for_unreachable_http_external_timestamp_authority() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        drop(listener);

        let (status, state, _) = emit_baseline_receipt_with_source(http_external_timestamp_source(
            format!("http://{address}"),
        ))
        .await;

        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(state.registry.lock().unwrap().receipt_count(), 0);
    }

    #[tokio::test]
    async fn receipt_emit_fails_closed_for_strict_rfc3161_malformed_der_before_storage() {
        let (endpoint, timestamp_authority) =
            serve_test_rfc3161_timestamp_authority(StatusCode::OK, vec![0x30, 0x03, 0x02]).await;

        let (status, state, _) = emit_baseline_receipt_with_source_and_strict(
            rfc3161_external_timestamp_source(endpoint),
            true,
        )
        .await;

        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(state.registry.lock().unwrap().receipt_count(), 0);
        timestamp_authority.abort();
    }

    #[tokio::test]
    async fn rfc3161_timestamp_fetch_retries_transient_status_before_success() {
        let (endpoint, attempts, timestamp_authority) =
            serve_test_rfc3161_timestamp_authority_sequence(vec![
                (StatusCode::SERVICE_UNAVAILABLE, Vec::new()),
                (StatusCode::TOO_MANY_REQUESTS, Vec::new()),
                (StatusCode::OK, vec![0x30, 0x00]),
            ])
            .await;

        let response_der = fetch_rfc3161_timestamp_response(
            &reqwest::Client::new(),
            endpoint.as_str(),
            &[0x30, 0x01, 0x00],
        )
        .await
        .unwrap();

        assert_eq!(response_der, vec![0x30, 0x00]);
        assert_eq!(attempts.load(Ordering::SeqCst), 3);
        timestamp_authority.abort();
    }

    #[tokio::test]
    async fn receipt_emit_does_not_retry_rfc3161_verification_failures() {
        let (endpoint, attempts, timestamp_authority) =
            serve_test_rfc3161_timestamp_authority_sequence(vec![(
                StatusCode::OK,
                vec![0x30, 0x03, 0x02],
            )])
            .await;

        let (status, state, _) = emit_baseline_receipt_with_source_and_strict(
            rfc3161_external_timestamp_source(endpoint),
            true,
        )
        .await;

        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(state.registry.lock().unwrap().receipt_count(), 0);
        assert_eq!(attempts.load(Ordering::SeqCst), 1);
        timestamp_authority.abort();
    }

    #[test]
    fn external_timestamp_diagnostics_distinguish_unconfigured_from_unreachable() {
        let source = include_str!("avc.rs");
        let production = source
            .split("\n// ---------------------------------------------------------------------------\n// Tests")
            .next()
            .unwrap();
        assert!(
            production.contains("AvcExternalTimestampFailure::Unconfigured"),
            "operator diagnostics must keep missing TSA configuration distinct from runtime reachability failures"
        );
        assert!(
            production.contains("AvcExternalTimestampFailure::Unreachable"),
            "operator diagnostics must classify configured-but-unreachable TSA failures separately"
        );
        assert!(
            production.contains("external_timestamp_error_class"),
            "the 503 path must attach a stable operator-facing TSA error class before returning the generic public error"
        );
    }

    #[test]
    fn external_timestamp_error_surfaces_operator_class_in_public_message() {
        // A signer-SPKI pin rejection (the production misdiagnosis) must not read
        // as a generic "authority unavailable": the public 503 message carries the
        // stable operator class so callers seeing only the response — not the node
        // logs — can tell a verification/config failure from upstream downtime.
        // Cover every failure class so each operator_class arm is exercised.
        let cases = [
            (AvcExternalTimestampFailure::Unconfigured, "unconfigured"),
            (
                AvcExternalTimestampFailure::Unreachable {
                    reason: "connection refused".to_owned(),
                },
                "unreachable",
            ),
            (
                AvcExternalTimestampFailure::Rejected {
                    status: "503 Service Unavailable".to_owned(),
                },
                "rejected",
            ),
            (
                AvcExternalTimestampFailure::InvalidResponse {
                    reason: "malformed DER".to_owned(),
                },
                "invalid_response",
            ),
            (
                AvcExternalTimestampFailure::InvalidProof {
                    reason: "RFC 3161 TSA signer public key did not match any pinned SPKI DER"
                        .to_owned(),
                },
                "invalid_proof",
            ),
        ];
        for (failure, expected_class) in cases {
            let err: anyhow::Error = failure.into();
            let (status, message) = external_timestamp_error(err);
            assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
            assert!(
                message.contains(expected_class),
                "public TSA error must carry operator class '{expected_class}', got: {message}"
            );
        }
    }

    #[tokio::test]
    async fn receipt_emit_fails_closed_when_external_timestamp_authority_is_required_but_unconfigured()
     {
        let signer: AvcReceiptSigner = Arc::new(|payload: &[u8]| validator_keypair().sign(payload));
        let state = AvcApiState {
            registry: Arc::new(Mutex::new(InMemoryAvcRegistry::new())),
            validator_did: validator_did(),
            receipt_signer: signer,
            external_timestamp_source: AvcReceiptExternalTimestampSource::Unconfigured,
            receipt_clock: Arc::new(Mutex::new(HybridClock::new())),
            require_external_timestamp: true,
            finality_store: None,
            require_exochain_finality: false,
            finality_anchor_faults_remaining: Arc::new(AtomicUsize::new(0)),
            lynk_response_attestation_faults_remaining: Arc::new(AtomicUsize::new(0)),
            durability: AvcRegistryDurability::None,
            receipt_mmr: Arc::default(),
            authority: Arc::new(Mutex::new(
                exo_authority::delegation::DelegationRegistry::new(),
            )),
        };
        seed_avc_trust_keys(&state);
        let state = Arc::new(state);
        let credential = baseline_credential();
        state
            .registry
            .lock()
            .unwrap()
            .put_credential(credential.clone())
            .unwrap();
        let request = AvcValidationRequest {
            credential,
            action: Some(baseline_action(Did::new("did:exo:agent").unwrap())),
            now: Timestamp::new(1_500_000, 0),
        };
        let body = serde_json::to_vec(&EmitReceiptRequest {
            validation: request.clone(),
            subject_signature: sign_action(&request, &subject_keypair()),
            subject_public_key: None,
        })
        .unwrap();

        let app = avc_router(Arc::clone(&state));
        let response = app
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/avc/receipts/emit")
                    .header("content-type", "application/json")
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(state.registry.lock().unwrap().receipt_count(), 0);
    }

    #[tokio::test]
    async fn receipt_emit_is_idempotent_for_identical_request() {
        let state = fresh_state();
        let credential = baseline_credential();
        state
            .registry
            .lock()
            .unwrap()
            .put_credential(credential.clone())
            .unwrap();
        let request = AvcValidationRequest {
            credential,
            action: Some(baseline_action(Did::new("did:exo:agent").unwrap())),
            now: Timestamp::new(1_500_000, 0),
        };
        let body = serde_json::to_vec(&EmitReceiptRequest {
            validation: request.clone(),
            subject_signature: sign_action(&request, &subject_keypair()),
            subject_public_key: None,
        })
        .unwrap();
        let app = avc_router(Arc::clone(&state));

        let first = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/avc/receipts/emit")
                    .header("content-type", "application/json")
                    .body(Body::from(body.clone()))
                    .unwrap(),
            )
            .await
            .unwrap();
        let second = app
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/avc/receipts/emit")
                    .header("content-type", "application/json")
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(first.status(), StatusCode::OK);
        assert_eq!(second.status(), StatusCode::OK);
        assert_eq!(
            state.registry.lock().unwrap().receipt_count(),
            1,
            "identical receipt emission requests must remain idempotent"
        );
    }

    fn livesafe_public_output_credential() -> AutonomousVolitionCredential {
        livesafe_public_output_credential_for_evidence(Hash256::from_bytes([0xE1; 32]))
    }

    fn livesafe_public_output_credential_for_evidence(
        evidence_hash: Hash256,
    ) -> AutonomousVolitionCredential {
        livesafe_public_output_credential_with_window_for_evidence(
            Timestamp::new(1_000_000, 0),
            Timestamp::new(2_000_000, 0),
            evidence_hash,
        )
    }

    fn livesafe_public_output_credential_with_window_for_evidence(
        created_at: Timestamp,
        expires_at: Timestamp,
        evidence_hash: Hash256,
    ) -> AutonomousVolitionCredential {
        exo_avc::issue_livesafe_public_output_credential_ceremony(
            exo_avc::LivesafePublicOutputCredentialCeremonyInput {
                issuer_did: Did::new("did:exo:issuer").unwrap(),
                issuer_authority_scope: AuthorityScope {
                    permissions: vec![Permission::Read],
                    tools: vec![
                        exo_avc::LIVESAFE_PUBLIC_ADAPTER_OUTPUT_AUTHORIZATION_DOMAIN.into(),
                    ],
                    data_classes: vec![exo_avc::DataClass::Public],
                    counterparties: vec![],
                    jurisdictions: vec!["US".into()],
                },
                credential_subject_did: Did::new(
                    exo_avc::LIVESAFE_PUBLIC_ADAPTER_OUTPUT_CREDENTIAL_SUBJECT_DID,
                )
                .unwrap(),
                public_subject: exo_avc::LIVESAFE_PUBLIC_ADAPTER_OUTPUT_AUTHORIZATION_SUBJECT
                    .into(),
                public_audience: exo_avc::LIVESAFE_PUBLIC_ADAPTER_OUTPUT_AUTHORIZATION_AUDIENCE
                    .into(),
                allowed_claim_names: vec![
                    exo_avc::LIVESAFE_PUBLIC_ADAPTER_OUTPUT_AUTHORIZATION_DOMAIN.into(),
                ],
                evidence: exo_avc::LivesafePublicOutputCredentialCeremonyEvidence {
                    sha256_hash: evidence_hash,
                },
                not_before: created_at,
                expires_at,
                idempotency_key: "node-test-livesafe-public-output".into(),
            },
            |bytes| issuer_keypair().sign(bytes),
        )
        .unwrap()
        .credential
    }

    fn store_livesafe_public_output_credential_for_evidence(
        state: &AvcApiState,
        evidence_hash: Hash256,
    ) -> Hash256 {
        store_livesafe_public_output_credential(
            state,
            livesafe_public_output_credential_for_evidence(evidence_hash),
        )
    }

    fn store_livesafe_public_output_credential(
        state: &AvcApiState,
        credential: AutonomousVolitionCredential,
    ) -> Hash256 {
        let credential_id = credential.id().unwrap();
        let mut registry = state.registry.lock().unwrap();
        registry.put_issuer_permission_grant(
            Did::new("did:exo:issuer").unwrap(),
            vec![Permission::Read],
        );
        registry.put_credential(credential).unwrap();
        credential_id
    }

    fn public_output_authorization_request(
        credential_id: Hash256,
        idempotency_key: &str,
        evidence_hash: Hash256,
        audience: &str,
    ) -> PublicOutputAuthorizationRequest {
        PublicOutputAuthorizationRequest {
            credential_id,
            subject: exo_avc::LIVESAFE_PUBLIC_ADAPTER_OUTPUT_AUTHORIZATION_SUBJECT.into(),
            audience: audience.into(),
            evidence_hash,
            idempotency_key: idempotency_key.into(),
            expires_at: Timestamp::new(1_700_000, 0),
        }
    }

    async fn post_public_output_authorization(
        app: Router,
        request: PublicOutputAuthorizationRequest,
        bearer: Option<&str>,
    ) -> axum::response::Response {
        post_public_output_authorization_json(app, serde_json::to_value(request).unwrap(), bearer)
            .await
    }

    async fn post_public_output_authorization_json(
        app: Router,
        request: serde_json::Value,
        bearer: Option<&str>,
    ) -> axum::response::Response {
        let mut builder = Request::builder()
            .method(Method::POST)
            .uri("/api/v1/avc/livesafe/public-adapter-output-authorization")
            .header("content-type", "application/json");
        if let Some(token) = bearer {
            builder = builder.header("authorization", format!("Bearer {token}"));
        }
        app.oneshot(
            builder
                .body(Body::from(serde_json::to_vec(&request).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap()
    }

    const PUBLIC_OUTPUT_TIMESTAMP_PROBE_ENV: &str =
        "EXO_AVC_PUBLIC_OUTPUT_TIMESTAMP_REQUIREMENT_PROBE";
    const PUBLIC_OUTPUT_TIMESTAMP_TEST_NAME: &str = "avc::tests::public_output_authorization_stores_no_local_clock_receipt_when_external_timestamp_required";

    #[tokio::test]
    async fn public_output_authorization_stores_no_local_clock_receipt_when_external_timestamp_required()
     {
        match std::env::var(PUBLIC_OUTPUT_TIMESTAMP_PROBE_ENV) {
            Err(std::env::VarError::NotPresent) => {
                assert_public_output_timestamp_probe_passed();
            }
            Ok(mode) if mode == "required" => {
                assert_public_output_refuses_local_clock_receipt_when_requirement_on().await;
            }
            Ok(mode) => panic!("unknown public output timestamp probe mode {mode}"),
            Err(std::env::VarError::NotUnicode(_)) => {
                panic!("{PUBLIC_OUTPUT_TIMESTAMP_PROBE_ENV} must be valid UTF-8")
            }
        }
    }

    async fn assert_public_output_refuses_local_clock_receipt_when_requirement_on() {
        assert_eq!(
            std::env::var(AVC_REQUIRE_EXTERNAL_TIMESTAMP_AUTHORITY_ENV)
                .expect("timestamp authority requirement"),
            "true"
        );
        assert!(
            configured_require_external_timestamp_from_env()
                .expect("external timestamp authority requirement")
        );

        let dir = tempfile::tempdir().expect("temp data dir");
        let state = fresh_unconfigured_durable_state(dir.path()).await;
        assert!(
            matches!(
                state.external_timestamp_source,
                AvcReceiptExternalTimestampSource::Unconfigured
            ),
            "required probe must leave the timestamp authority unconfigured"
        );
        assert!(
            state.require_external_timestamp,
            "{AVC_REQUIRE_EXTERNAL_TIMESTAMP_AUTHORITY_ENV}=true must require an external timestamp authority on the public-output route"
        );
        let evidence_hash = Hash256::from_bytes([0xA7; 32]);
        let credential_id =
            store_livesafe_public_output_credential_for_evidence(&state, evidence_hash);
        let app = avc_router_with_bearer_gate(Arc::clone(&state));
        let request = public_output_authorization_request(
            credential_id,
            "public-output-idem-require-tsa",
            evidence_hash,
            exo_avc::LIVESAFE_PUBLIC_ADAPTER_OUTPUT_AUTHORIZATION_AUDIENCE,
        );

        let response =
            post_public_output_authorization(app, request, Some("vcg-006a-admin-token")).await;

        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        let body = String::from_utf8(read_body(response).await).expect("denial body is utf-8");
        assert!(
            body.contains(AVC_REQUIRE_EXTERNAL_TIMESTAMP_AUTHORITY_ENV),
            "denial must name the timestamp authority requirement, got {body}"
        );
        assert_eq!(
            state.registry.lock().unwrap().receipt_count(),
            0,
            "public output must store no signed receipt when the timestamp authority requirement is on"
        );
    }

    fn assert_public_output_timestamp_probe_passed() {
        let mut command = Command::new(std::env::current_exe().expect("test executable"));
        command
            .args(["--exact", PUBLIC_OUTPUT_TIMESTAMP_TEST_NAME, "--nocapture"])
            .env(PUBLIC_OUTPUT_TIMESTAMP_PROBE_ENV, "required")
            .env(AVC_REQUIRE_EXTERNAL_TIMESTAMP_AUTHORITY_ENV, "true")
            .env_remove(AVC_EXTERNAL_TIMESTAMP_AUTHORITY_URL_ENV)
            .env_remove(AVC_EXTERNAL_TIMESTAMP_AUTHORITY_KIND_ENV)
            .env_remove(AVC_EXTERNAL_TIMESTAMP_AUTHORITY_DID_ENV)
            .env_remove(AVC_EXTERNAL_TIMESTAMP_AUTHORITY_PUBLIC_KEY_HEX_ENV)
            .env_remove(AVC_RFC3161_TIMESTAMP_CA_SPKI_HEX_ENV)
            .env_remove(AVC_RFC3161_TIMESTAMP_POLICY_OID_ENV);
        let output = command
            .output()
            .expect("public output timestamp requirement probe");
        let combined = format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            output.status.success() && combined.contains("test result: ok. 1 passed;"),
            "required public-output probe failed\n{combined}"
        );
    }

    #[tokio::test]
    async fn public_output_authorization_stores_external_timestamp_proof_when_authority_configured()
    {
        let signer: AvcReceiptSigner = Arc::new(|payload: &[u8]| validator_keypair().sign(payload));
        let mut state = AvcApiState::new_with_external_timestamp_source(
            validator_did(),
            signer,
            fixed_external_timestamp_source(Timestamp::new(1_600_000, 0)),
        );
        state.require_external_timestamp = true;
        seed_avc_trust_keys(&state);
        let state = Arc::new(state);
        let evidence_hash = Hash256::from_bytes([0xA8; 32]);
        let credential_id =
            store_livesafe_public_output_credential_for_evidence(&state, evidence_hash);
        let app = avc_router_with_bearer_gate(Arc::clone(&state));
        let request = public_output_authorization_request(
            credential_id,
            "public-output-idem-configured-tsa",
            evidence_hash,
            exo_avc::LIVESAFE_PUBLIC_ADAPTER_OUTPUT_AUTHORIZATION_AUDIENCE,
        );

        let response = post_public_output_authorization(
            app.clone(),
            request.clone(),
            Some("vcg-006a-admin-token"),
        )
        .await;

        assert_eq!(response.status(), StatusCode::OK);
        let envelope: exo_avc::LivesafePublicAdapterOutputAuthorizationEnvelope =
            serde_json::from_slice(&read_body(response).await).expect("configured proof envelope");
        let receipt = state
            .registry
            .lock()
            .unwrap()
            .get_receipt(&envelope.proof.receipt_id)
            .expect("stored configured receipt");
        assert_eq!(state.registry.lock().unwrap().receipt_count(), 1);
        assert_eq!(
            receipt.timestamp_provenance,
            Some(AvcReceiptTimestampProvenance::ExternalTimestampAuthority)
        );
        assert!(receipt.external_timestamp_proof.is_some());
        assert_eq!(receipt.created_at, Timestamp::new(1_600_000, 0));
        assert_eq!(envelope.proof.issued_at, Timestamp::new(1_600_000, 0));

        let replay =
            post_public_output_authorization(app, request, Some("vcg-006a-admin-token")).await;
        assert_eq!(replay.status(), StatusCode::OK);
        assert_eq!(state.registry.lock().unwrap().receipt_count(), 1);
        let replayed = state
            .registry
            .lock()
            .unwrap()
            .get_receipt(&envelope.proof.receipt_id)
            .expect("replayed configured receipt");
        assert_eq!(
            replayed.timestamp_provenance,
            Some(AvcReceiptTimestampProvenance::ExternalTimestampAuthority)
        );
        assert!(replayed.external_timestamp_proof.is_some());
    }

    #[tokio::test]
    async fn public_output_authorization_denies_replay_of_local_clock_receipt_when_external_timestamp_required()
     {
        let state = fresh_state();
        let evidence_hash = Hash256::from_bytes([0xA9; 32]);
        let credential_id =
            store_livesafe_public_output_credential_for_evidence(&state, evidence_hash);
        let app = avc_router_with_bearer_gate(Arc::clone(&state));
        let request = public_output_authorization_request(
            credential_id,
            "public-output-idem-replay-local-clock",
            evidence_hash,
            exo_avc::LIVESAFE_PUBLIC_ADAPTER_OUTPUT_AUTHORIZATION_AUDIENCE,
        );

        let stored =
            post_public_output_authorization(app, request.clone(), Some("vcg-006a-admin-token"))
                .await;
        assert_eq!(stored.status(), StatusCode::OK);
        let envelope: exo_avc::LivesafePublicAdapterOutputAuthorizationEnvelope =
            serde_json::from_slice(&read_body(stored).await).expect("local-clock proof envelope");
        let stored_receipt = state
            .registry
            .lock()
            .unwrap()
            .get_receipt(&envelope.proof.receipt_id)
            .expect("stored local-clock receipt");
        assert_eq!(state.registry.lock().unwrap().receipt_count(), 1);
        assert_eq!(
            stored_receipt.timestamp_provenance,
            Some(AvcReceiptTimestampProvenance::LocalHybridLogicalClock)
        );
        assert!(stored_receipt.external_timestamp_proof.is_none());

        let mut required_state = (*state).clone();
        required_state.require_external_timestamp = true;
        let required_state = Arc::new(required_state);
        let required_app = avc_router_with_bearer_gate(required_state);
        let replay =
            post_public_output_authorization(required_app, request, Some("vcg-006a-admin-token"))
                .await;

        assert_eq!(replay.status(), StatusCode::SERVICE_UNAVAILABLE);
        let body = String::from_utf8(read_body(replay).await).expect("replay denial is utf-8");
        assert!(
            body.contains("stored receipt with no external timestamp proof"),
            "replay denial must name the stored receipt, got {body}"
        );
        assert!(
            serde_json::from_str::<exo_avc::LivesafePublicAdapterOutputAuthorizationEnvelope>(
                &body
            )
            .is_err(),
            "replay denial must not return the stored local-clock proof, got {body}"
        );
        assert_eq!(state.registry.lock().unwrap().receipt_count(), 1);
        let receipt_after_replay = state
            .registry
            .lock()
            .unwrap()
            .get_receipt(&envelope.proof.receipt_id)
            .expect("original local-clock receipt remains");
        assert_eq!(
            receipt_after_replay.timestamp_provenance,
            Some(AvcReceiptTimestampProvenance::LocalHybridLogicalClock)
        );
        assert!(receipt_after_replay.external_timestamp_proof.is_none());
        assert_eq!(receipt_after_replay, stored_receipt);
    }

    #[tokio::test]
    async fn public_output_authorization_bearer_required() {
        let state = fresh_state();
        let credential_id =
            store_livesafe_public_output_credential(&state, livesafe_public_output_credential());
        let app = avc_router_with_bearer_gate(Arc::clone(&state));
        let request = public_output_authorization_request(
            credential_id,
            "public-output-idem-1",
            Hash256::from_bytes([0xE1; 32]),
            exo_avc::LIVESAFE_PUBLIC_ADAPTER_OUTPUT_AUTHORIZATION_AUDIENCE,
        );

        let response = post_public_output_authorization(app, request, None).await;

        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(state.registry.lock().unwrap().receipt_count(), 0);
    }

    #[tokio::test]
    async fn livesafe_public_output_scoped_bearer_accepts_public_output_authorization_when_configured()
     {
        let state = fresh_state();
        let evidence_hash = Hash256::from_bytes([0xF1; 32]);
        let credential_id =
            store_livesafe_public_output_credential_for_evidence(&state, evidence_hash);
        let app = avc_router_with_bearer_gate(Arc::clone(&state));
        let request = public_output_authorization_request(
            credential_id,
            "public-output-scoped-bearer-idem",
            evidence_hash,
            exo_avc::LIVESAFE_PUBLIC_ADAPTER_OUTPUT_AUTHORIZATION_AUDIENCE,
        );

        let response = post_public_output_authorization(
            app,
            request,
            Some("livesafe-public-output-scoped-token"),
        )
        .await;

        assert_eq!(response.status(), StatusCode::OK);
        let envelope: exo_avc::LivesafePublicAdapterOutputAuthorizationEnvelope =
            serde_json::from_slice(&read_body(response).await).unwrap();
        assert_eq!(envelope.proof.credential_id, credential_id);
        assert_eq!(state.registry.lock().unwrap().receipt_count(), 1);
    }

    #[tokio::test]
    async fn public_output_authorization_exports_redacted_proof_happy_path() {
        let state = fresh_state();
        let evidence_hash = Hash256::from_bytes([0xE2; 32]);
        let credential_id =
            store_livesafe_public_output_credential_for_evidence(&state, evidence_hash);
        let app = avc_router_with_bearer_gate(Arc::clone(&state));
        let request = public_output_authorization_request(
            credential_id,
            "public-output-idem-2",
            evidence_hash,
            exo_avc::LIVESAFE_PUBLIC_ADAPTER_OUTPUT_AUTHORIZATION_AUDIENCE,
        );

        let response =
            post_public_output_authorization(app, request, Some("vcg-006a-admin-token")).await;

        assert_eq!(response.status(), StatusCode::OK);
        let body = read_body(response).await;
        let envelope: exo_avc::LivesafePublicAdapterOutputAuthorizationEnvelope =
            serde_json::from_slice(&body).unwrap();
        assert_eq!(
            envelope.proof.subject,
            exo_avc::LIVESAFE_PUBLIC_ADAPTER_OUTPUT_AUTHORIZATION_SUBJECT
        );
        assert_eq!(
            envelope.proof.audience,
            exo_avc::LIVESAFE_PUBLIC_ADAPTER_OUTPUT_AUTHORIZATION_AUDIENCE
        );
        assert_eq!(envelope.proof.credential_id, credential_id);
        assert!(
            !String::from_utf8(body).unwrap().contains("livesafe-issuer"),
            "redacted proof envelope must not return raw credential internals"
        );
        assert_eq!(state.registry.lock().unwrap().receipt_count(), 1);
    }

    #[tokio::test]
    async fn public_output_authorization_uses_trusted_local_hlc_for_proof_and_receipt_time() {
        let state = fresh_state();
        let trusted_floor = trusted_local_hlc_timestamp(&state).unwrap();
        let evidence_hash = Hash256::from_bytes([0xD1; 32]);
        let credential_id =
            store_livesafe_public_output_credential_for_evidence(&state, evidence_hash);
        let app = avc_router_with_bearer_gate(Arc::clone(&state));
        let caller_supplied_time = Timestamp::new(1_500_000, 0);
        let request = serde_json::json!({
            "credential_id": credential_id,
            "subject": exo_avc::LIVESAFE_PUBLIC_ADAPTER_OUTPUT_AUTHORIZATION_SUBJECT,
            "audience": exo_avc::LIVESAFE_PUBLIC_ADAPTER_OUTPUT_AUTHORIZATION_AUDIENCE,
            "evidence_hash": evidence_hash,
            "idempotency_key": "public-output-idem-trusted-hlc",
            "issued_at": caller_supplied_time,
            "expires_at": Timestamp::new(1_700_000, 0)
        });

        let response =
            post_public_output_authorization_json(app, request, Some("vcg-006a-admin-token")).await;

        assert_eq!(response.status(), StatusCode::OK);
        let envelope: exo_avc::LivesafePublicAdapterOutputAuthorizationEnvelope =
            serde_json::from_slice(&read_body(response).await).unwrap();
        let receipt = state
            .registry
            .lock()
            .unwrap()
            .get_receipt(&envelope.proof.receipt_id)
            .unwrap();
        assert_ne!(envelope.proof.issued_at, caller_supplied_time);
        assert!(
            envelope.proof.issued_at > trusted_floor,
            "public-output proof time must come from this node's trusted local HLC"
        );
        assert_eq!(receipt.created_at, envelope.proof.issued_at);
    }

    #[tokio::test]
    async fn public_output_authorization_rejects_backdated_resurrection_of_expired_credential() {
        let state = fresh_state();
        let evidence_hash = Hash256::from_bytes([0xD2; 32]);
        let credential = livesafe_public_output_credential_with_window_for_evidence(
            Timestamp::new(900_000, 0),
            Timestamp::new(1_000_000, 0),
            evidence_hash,
        );
        let credential_id = store_livesafe_public_output_credential(&state, credential);
        let app = avc_router_with_bearer_gate(Arc::clone(&state));
        let request = serde_json::json!({
            "credential_id": credential_id,
            "subject": exo_avc::LIVESAFE_PUBLIC_ADAPTER_OUTPUT_AUTHORIZATION_SUBJECT,
            "audience": exo_avc::LIVESAFE_PUBLIC_ADAPTER_OUTPUT_AUTHORIZATION_AUDIENCE,
            "evidence_hash": evidence_hash,
            "idempotency_key": "public-output-idem-backdate-expired",
            "issued_at": Timestamp::new(950_000, 0),
            "expires_at": Timestamp::new(999_000, 0)
        });

        let response =
            post_public_output_authorization_json(app, request, Some("vcg-006a-admin-token")).await;

        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(state.registry.lock().unwrap().receipt_count(), 0);
    }

    #[tokio::test]
    async fn public_output_authorization_rejects_future_dated_premature_not_yet_valid_credential() {
        let state = fresh_state();
        let evidence_hash = Hash256::from_bytes([0xD3; 32]);
        let credential = livesafe_public_output_credential_with_window_for_evidence(
            Timestamp::new(1_100_000, 0),
            Timestamp::new(1_700_000, 0),
            evidence_hash,
        );
        let credential_id = store_livesafe_public_output_credential(&state, credential);
        let app = avc_router_with_bearer_gate(Arc::clone(&state));
        let request = serde_json::json!({
            "credential_id": credential_id,
            "subject": exo_avc::LIVESAFE_PUBLIC_ADAPTER_OUTPUT_AUTHORIZATION_SUBJECT,
            "audience": exo_avc::LIVESAFE_PUBLIC_ADAPTER_OUTPUT_AUTHORIZATION_AUDIENCE,
            "evidence_hash": evidence_hash,
            "idempotency_key": "public-output-idem-future-date-not-yet-valid",
            "issued_at": Timestamp::new(1_200_000, 0),
            "expires_at": Timestamp::new(1_500_000, 0)
        });

        let response =
            post_public_output_authorization_json(app, request, Some("vcg-006a-admin-token")).await;

        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(state.registry.lock().unwrap().receipt_count(), 0);
    }

    #[tokio::test]
    async fn public_output_authorization_replay_omits_caller_time_and_reuses_trusted_receipt() {
        let state = fresh_state();
        let evidence_hash = Hash256::from_bytes([0xD4; 32]);
        let credential_id =
            store_livesafe_public_output_credential_for_evidence(&state, evidence_hash);
        let app = avc_router_with_bearer_gate(Arc::clone(&state));
        let request = serde_json::json!({
            "credential_id": credential_id,
            "subject": exo_avc::LIVESAFE_PUBLIC_ADAPTER_OUTPUT_AUTHORIZATION_SUBJECT,
            "audience": exo_avc::LIVESAFE_PUBLIC_ADAPTER_OUTPUT_AUTHORIZATION_AUDIENCE,
            "evidence_hash": evidence_hash,
            "idempotency_key": "public-output-idem-no-caller-time",
            "expires_at": Timestamp::new(1_700_000, 0)
        });

        let first = post_public_output_authorization_json(
            app.clone(),
            request.clone(),
            Some("vcg-006a-admin-token"),
        )
        .await;
        let second =
            post_public_output_authorization_json(app, request, Some("vcg-006a-admin-token")).await;

        assert_eq!(first.status(), StatusCode::OK);
        assert_eq!(second.status(), StatusCode::OK);
        assert_eq!(read_body(first).await, read_body(second).await);
        assert_eq!(state.registry.lock().unwrap().receipt_count(), 1);
    }

    #[tokio::test]
    async fn public_output_authorization_replay_same_body_returns_same_proof() {
        let state = fresh_state();
        let evidence_hash = Hash256::from_bytes([0xE3; 32]);
        let credential_id =
            store_livesafe_public_output_credential_for_evidence(&state, evidence_hash);
        let app = avc_router_with_bearer_gate(Arc::clone(&state));
        let request = public_output_authorization_request(
            credential_id,
            "public-output-idem-3",
            evidence_hash,
            exo_avc::LIVESAFE_PUBLIC_ADAPTER_OUTPUT_AUTHORIZATION_AUDIENCE,
        );

        let first = post_public_output_authorization(
            app.clone(),
            request.clone(),
            Some("vcg-006a-admin-token"),
        )
        .await;
        let second =
            post_public_output_authorization(app, request, Some("vcg-006a-admin-token")).await;

        assert_eq!(first.status(), StatusCode::OK);
        assert_eq!(second.status(), StatusCode::OK);
        assert_eq!(read_body(first).await, read_body(second).await);
        assert_eq!(
            state.registry.lock().unwrap().receipt_count(),
            1,
            "same public-output authorization body must reuse the same receipt/proof"
        );
    }

    #[tokio::test]
    async fn public_output_authorization_replays_receipt_committed_before_jurisdiction_suffix() {
        let state = fresh_state();
        let evidence_hash = Hash256::from_bytes([0xE8; 32]);
        let credential = livesafe_public_output_credential_for_evidence(evidence_hash);
        let credential_id = store_livesafe_public_output_credential(&state, credential.clone());
        let issued_at = Timestamp::new(1_500_000, 0);
        let expires_at = Timestamp::new(1_700_000, 0);
        let idempotency_key = "public-output-prior-action-name";
        let idempotency_key_hash =
            livesafe_public_adapter_output_authorization_idempotency_hash(idempotency_key).unwrap();
        let subject = exo_avc::LIVESAFE_PUBLIC_ADAPTER_OUTPUT_AUTHORIZATION_SUBJECT;
        let audience = exo_avc::LIVESAFE_PUBLIC_ADAPTER_OUTPUT_AUTHORIZATION_AUDIENCE;
        let prior = livesafe_public_adapter_output_authorization_prior_action_commitment_hash(
            &credential,
            subject,
            audience,
            evidence_hash,
            idempotency_key_hash,
            &issued_at,
            &expires_at,
        )
        .unwrap();
        let current = livesafe_public_adapter_output_authorization_action_commitment_hash(
            &credential,
            subject,
            audience,
            evidence_hash,
            idempotency_key_hash,
            &issued_at,
            &expires_at,
        )
        .unwrap();
        assert_ne!(prior, current);
        let validation = {
            let registry = state.registry.lock().unwrap();
            validate_avc(
                &AvcValidationRequest {
                    credential: credential.clone(),
                    action: None,
                    now: issued_at,
                },
                &*registry,
            )
            .unwrap()
        };
        let receipt = create_trust_receipt_with_evidence(
            &validation,
            Some(idempotency_key_hash),
            AvcTrustReceiptEvidence {
                action_commitment_hash: Some(prior),
                action_descriptor: None,
                llm_usage_evidence_hash: None,
                payment_evidence_hash: None,
                previous_receipt_hash: None,
                timestamp_provenance: Some(AvcReceiptTimestampProvenance::LocalHybridLogicalClock),
                external_timestamp_proof: None,
            },
            validator_did(),
            issued_at,
            |bytes| validator_keypair().sign(bytes),
        )
        .unwrap();
        state.registry.lock().unwrap().put_receipt(receipt).unwrap();

        let app = avc_router_with_bearer_gate(Arc::clone(&state));
        let request = public_output_authorization_request(
            credential_id,
            idempotency_key,
            evidence_hash,
            audience,
        );
        let response =
            post_public_output_authorization(app, request, Some("vcg-006a-admin-token")).await;
        assert_eq!(response.status(), StatusCode::OK);
        let envelope: LivesafePublicAdapterOutputAuthorizationEnvelope =
            serde_json::from_slice(&read_body(response).await).unwrap();
        assert_eq!(envelope.proof.action_commitment_hash, prior);
        assert_eq!(state.registry.lock().unwrap().receipt_count(), 1);
    }

    #[tokio::test]
    async fn public_output_authorization_conflicts_on_idempotency_key_reuse_with_changed_expiry() {
        let state = fresh_state();
        let evidence_hash = Hash256::from_bytes([0xE7; 32]);
        let credential_id =
            store_livesafe_public_output_credential_for_evidence(&state, evidence_hash);
        let app = avc_router_with_bearer_gate(Arc::clone(&state));
        let first_request = public_output_authorization_request(
            credential_id,
            "public-output-idem-expiry-conflict",
            evidence_hash,
            exo_avc::LIVESAFE_PUBLIC_ADAPTER_OUTPUT_AUTHORIZATION_AUDIENCE,
        );
        let mut changed_expiry = first_request.clone();
        changed_expiry.expires_at = Timestamp::new(1_800_000, 0);

        let first = post_public_output_authorization(
            app.clone(),
            first_request,
            Some("vcg-006a-admin-token"),
        )
        .await;
        let first_body = read_body(first).await;
        let first_proof: exo_avc::LivesafePublicAdapterOutputAuthorizationEnvelope =
            serde_json::from_slice(&first_body).unwrap();
        let changed =
            post_public_output_authorization(app, changed_expiry, Some("vcg-006a-admin-token"))
                .await;

        assert_eq!(changed.status(), StatusCode::CONFLICT);
        assert_eq!(
            state.registry.lock().unwrap().receipt_count(),
            1,
            "changed expires_at under the same idempotency key must not mint a second proof/receipt"
        );
        assert!(
            state
                .registry
                .lock()
                .unwrap()
                .get_receipt(&first_proof.proof.receipt_id)
                .is_some(),
            "original receipt must remain the only replay target"
        );
    }

    #[tokio::test]
    async fn public_output_authorization_conflicts_on_idempotency_key_reuse() {
        let state = fresh_state();
        let evidence_hash = Hash256::from_bytes([0xE4; 32]);
        let credential_id =
            store_livesafe_public_output_credential_for_evidence(&state, evidence_hash);
        let app = avc_router_with_bearer_gate(Arc::clone(&state));
        let first_request = public_output_authorization_request(
            credential_id,
            "public-output-idem-4",
            evidence_hash,
            exo_avc::LIVESAFE_PUBLIC_ADAPTER_OUTPUT_AUTHORIZATION_AUDIENCE,
        );
        let changed_evidence = public_output_authorization_request(
            credential_id,
            "public-output-idem-4",
            Hash256::from_bytes([0xE5; 32]),
            exo_avc::LIVESAFE_PUBLIC_ADAPTER_OUTPUT_AUTHORIZATION_AUDIENCE,
        );
        let changed_audience = public_output_authorization_request(
            credential_id,
            "public-output-idem-4",
            Hash256::from_bytes([0xE4; 32]),
            "https://example.invalid/api/trust/status",
        );

        let first = post_public_output_authorization(
            app.clone(),
            first_request,
            Some("vcg-006a-admin-token"),
        )
        .await;
        let evidence_conflict = post_public_output_authorization(
            app.clone(),
            changed_evidence,
            Some("vcg-006a-admin-token"),
        )
        .await;
        let audience_conflict =
            post_public_output_authorization(app, changed_audience, Some("vcg-006a-admin-token"))
                .await;

        assert_eq!(first.status(), StatusCode::OK);
        assert_eq!(evidence_conflict.status(), StatusCode::CONFLICT);
        assert_eq!(audience_conflict.status(), StatusCode::CONFLICT);
        assert_eq!(state.registry.lock().unwrap().receipt_count(), 1);
    }

    #[tokio::test]
    async fn public_output_authorization_is_not_receipts_emit_subject_signature_carve_out() {
        let state = fresh_state();
        let credential_id =
            store_livesafe_public_output_credential(&state, livesafe_public_output_credential());
        let app = avc_router_with_bearer_gate(Arc::clone(&state));
        let request = serde_json::json!({
            "credential_id": credential_id,
            "subject": exo_avc::LIVESAFE_PUBLIC_ADAPTER_OUTPUT_AUTHORIZATION_SUBJECT,
            "audience": exo_avc::LIVESAFE_PUBLIC_ADAPTER_OUTPUT_AUTHORIZATION_AUDIENCE,
            "evidence_hash": Hash256::from_bytes([0xE6; 32]),
            "idempotency_key": "public-output-idem-5",
            "issued_at": Timestamp::new(1_500_000, 0),
            "expires_at": Timestamp::new(1_700_000, 0),
            "subject_signature": Signature::from_bytes([0x7A; 64])
        });

        let response = app
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/avc/livesafe/public-adapter-output-authorization")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&request).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(
            response.status(),
            StatusCode::UNAUTHORIZED,
            "only /api/v1/avc/receipts/emit may use the subject-signature carve-out"
        );
        assert_eq!(state.registry.lock().unwrap().receipt_count(), 0);
    }

    #[tokio::test]
    async fn receipt_emit_rejects_conflicting_stored_action_commitment() {
        let state = fresh_state();
        let credential = baseline_credential();
        let request = AvcValidationRequest {
            credential: credential.clone(),
            action: Some(baseline_action(Did::new("did:exo:agent").unwrap())),
            now: Timestamp::new(1_500_000, 0),
        };
        let action_commitment_hash = avc_action_commitment_hash(
            &request.credential,
            request.action.as_ref().unwrap(),
            &request.now,
        )
        .unwrap();
        {
            let mut registry = state.registry.lock().unwrap();
            registry.put_credential(credential).unwrap();
            let mut trusted_request = request.clone();
            trusted_request.now = Timestamp::new(1_600_000, 0);
            let validation = validate_avc(&trusted_request, &*registry).unwrap();
            let conflicting_receipt = create_trust_receipt_with_evidence(
                &validation,
                Some(Hash256::from_bytes([0x99; 32])),
                AvcTrustReceiptEvidence {
                    action_commitment_hash: Some(action_commitment_hash),
                    action_descriptor: None,
                    llm_usage_evidence_hash: None,
                    payment_evidence_hash: None,
                    previous_receipt_hash: None,
                    timestamp_provenance: Some(AvcReceiptTimestampProvenance::FixedTestTimestamp),
                    external_timestamp_proof: None,
                },
                validator_did(),
                Timestamp::new(1_600_000, 0),
                |bytes| validator_keypair().sign(bytes),
            )
            .unwrap();
            registry.put_receipt(conflicting_receipt).unwrap();
        }
        let body = serde_json::to_vec(&EmitReceiptRequest {
            validation: request.clone(),
            subject_signature: sign_action(&request, &subject_keypair()),
            subject_public_key: None,
        })
        .unwrap();

        let app = avc_router(Arc::clone(&state));
        let response = app
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/avc/receipts/emit")
                    .header("content-type", "application/json")
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(state.registry.lock().unwrap().receipt_count(), 1);
    }

    #[tokio::test]
    async fn receipt_emit_accepts_derived_subject_public_key_when_registry_key_absent() {
        let state = fresh_state();
        let subject = crate::identity::did_from_public_key(subject_keypair().public_key()).unwrap();
        let credential = credential_for_subject(subject.clone());
        state
            .registry
            .lock()
            .unwrap()
            .put_credential(credential.clone())
            .unwrap();
        let request = AvcValidationRequest {
            credential,
            action: Some(baseline_action(subject)),
            now: Timestamp::new(1_500_000, 0),
        };
        let subject_signature = sign_action(&request, &subject_keypair());
        let body = serde_json::to_vec(&EmitReceiptRequest {
            validation: request,
            subject_signature,
            subject_public_key: Some(*subject_keypair().public_key()),
        })
        .unwrap();

        let app = avc_router(Arc::clone(&state));
        let response = app
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/avc/receipts/emit")
                    .header("content-type", "application/json")
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(state.registry.lock().unwrap().receipt_count(), 1);
    }

    #[test]
    fn duplicate_same_receipt_is_idempotent() {
        let mut registry = InMemoryAvcRegistry::new();
        registry.put_public_key(Did::new("did:exo:issuer").unwrap(), issuer_keypair().public);
        registry.put_receipt_validator_public_key(validator_did(), validator_keypair().public);
        let credential = baseline_credential();
        let credential_id = registry.put_credential(credential).unwrap();
        let validation = AvcValidationResult {
            credential_id,
            decision: AvcDecision::Allow,
            reason_codes: Vec::new(),
            normalized_holder_did: Did::new("did:exo:agent").unwrap(),
            valid_until: Some(Timestamp::new(2_000_000, 0)),
            receipt: None,
        };
        let receipt = create_trust_receipt(
            &validation,
            Some(Hash256::from_bytes([0x55; 32])),
            validator_did(),
            Timestamp::new(1_500_000, 0),
            |bytes| validator_keypair().sign(bytes),
        )
        .unwrap();

        store_receipt_idempotent(
            &mut registry,
            receipt.clone(),
            &fresh_state().tree_head_recorder(),
        )
        .unwrap();
        store_receipt_idempotent(&mut registry, receipt, &fresh_state().tree_head_recorder())
            .unwrap();
        assert_eq!(registry.receipt_count(), 1);
    }

    #[test]
    fn avc_registry_validator_key_registration_does_not_create_issuer_trust() {
        let signer: AvcReceiptSigner = Arc::new(|payload: &[u8]| validator_keypair().sign(payload));
        let state = AvcApiState::new(validator_did(), signer);

        state
            .register_validator_public_keys([(validator_did(), validator_keypair().public)])
            .unwrap();

        assert_eq!(
            state
                .registry
                .lock()
                .unwrap()
                .resolve_public_key(&validator_did()),
            None
        );
    }

    #[test]
    fn avc_registry_validator_key_registration_errors_when_mutex_is_poisoned() {
        let signer: AvcReceiptSigner = Arc::new(|payload: &[u8]| validator_keypair().sign(payload));
        let state = AvcApiState::new(validator_did(), signer);
        let registry = Arc::clone(&state.registry);
        let _ = std::panic::catch_unwind(move || {
            let _guard = registry.lock().unwrap();
            panic!("poison AVC registry mutex for validator key registration test");
        });

        let error = state
            .register_validator_public_keys([(validator_did(), validator_keypair().public)])
            .unwrap_err();

        assert_eq!(
            error.to_string(),
            "AVC registry unavailable while registering validator public key"
        );
    }

    #[test]
    fn avc_registry_validator_key_registration_rejects_loaded_receipt_without_swapping_state() {
        let other_validator_keypair = KeyPair::from_secret_bytes([0x44; 32]).unwrap();
        let credential = baseline_credential();
        let credential_id = credential.id().unwrap();
        let validation = AvcValidationResult {
            credential_id,
            decision: AvcDecision::Allow,
            reason_codes: Vec::new(),
            normalized_holder_did: Did::new("did:exo:agent").unwrap(),
            valid_until: Some(Timestamp::new(2_000_000, 0)),
            receipt: None,
        };
        let receipt = create_trust_receipt(
            &validation,
            None,
            validator_did(),
            Timestamp::new(1_500_000, 0),
            |bytes| other_validator_keypair.sign(bytes),
        )
        .unwrap();
        let mut durable_state = AvcRegistryDurableState::default();
        durable_state.credentials.insert(credential_id, credential);
        durable_state.receipts.insert(receipt.receipt_id, receipt);
        let loaded_registry = InMemoryAvcRegistry::from_durable_state(durable_state).unwrap();

        let signer: AvcReceiptSigner = Arc::new(|payload: &[u8]| validator_keypair().sign(payload));
        let state = AvcApiState::new(validator_did(), signer);
        *state.registry.lock().unwrap() = loaded_registry;

        let error = state
            .register_validator_public_keys([(validator_did(), validator_keypair().public)])
            .unwrap_err();
        let error = error.to_string();
        assert!(error.contains("AVC durable receipt validation failed"));
        assert!(error.contains("signature"));

        let post_failure_error = {
            let registry = state.registry.lock().unwrap();
            registry.validate_loaded_receipts().unwrap_err()
        };
        assert_eq!(
            post_failure_error.to_string(),
            "AVC invalid input: receipt validator public key for did:exo:validator is unresolved",
            "failed validator key registration must not replace the live registry with the candidate"
        );
    }

    #[test]
    fn avc_registry_registered_credential_mismatch_is_rejected() {
        let credential = baseline_credential();
        let credential_id = credential.id().unwrap();
        let mut submitted_credential = credential.clone();
        submitted_credential.signature = Signature::from_bytes([0x44; 64]);
        assert_eq!(submitted_credential.id().unwrap(), credential_id);

        let mut registry = InMemoryAvcRegistry::new();
        registry.put_public_key(Did::new("did:exo:issuer").unwrap(), issuer_keypair().public);
        registry.put_credential(credential).unwrap();
        let request = AvcValidationRequest {
            credential: submitted_credential,
            action: None,
            now: Timestamp::new(1_500_000, 0),
        };

        let error = require_registered_credential(&registry, &request).unwrap_err();

        assert_eq!(
            error,
            (
                StatusCode::BAD_REQUEST,
                "credential does not match registered AVC".into()
            )
        );
    }

    #[test]
    fn invalid_receipt_storage_maps_to_client_error_without_state_change() {
        let validation = AvcValidationResult {
            credential_id: Hash256::from_bytes([0x88; 32]),
            decision: AvcDecision::Allow,
            reason_codes: Vec::new(),
            normalized_holder_did: Did::new("did:exo:agent").unwrap(),
            valid_until: Some(Timestamp::new(2_000_000, 0)),
            receipt: None,
        };
        let receipt = create_trust_receipt(
            &validation,
            None,
            validator_did(),
            Timestamp::new(1_500_000, 0),
            |bytes| validator_keypair().sign(bytes),
        )
        .unwrap();
        let mut registry = InMemoryAvcRegistry::new();

        let error =
            store_receipt_idempotent(&mut registry, receipt, &fresh_state().tree_head_recorder())
                .unwrap_err();
        assert_eq!(error.0, StatusCode::BAD_REQUEST);
        assert_eq!(registry.receipt_count(), 0);
    }

    #[test]
    fn internal_avc_errors_are_redacted_for_clients() {
        let registry_error = map_avc_error(exo_avc::AvcError::Registry {
            reason: "duplicate".into(),
        });
        assert_eq!(
            registry_error,
            (StatusCode::INTERNAL_SERVER_ERROR, "AVC error".into())
        );

        let serialization_error = map_avc_error(exo_avc::AvcError::Serialization {
            reason: "cbor".into(),
        });
        assert_eq!(
            serialization_error,
            (StatusCode::INTERNAL_SERVER_ERROR, "AVC error".into())
        );
    }

    #[test]
    fn client_avc_errors_preserve_rejection_context() {
        let cases = vec![
            exo_avc::AvcError::EmptyField { field: "purpose" },
            exo_avc::AvcError::UnsupportedSchema {
                got: 99,
                supported: 1,
            },
            exo_avc::AvcError::UnsupportedProtocol {
                got: 99,
                min_supported: 1,
                max_supported: 1,
            },
            exo_avc::AvcError::BasisPointOutOfRange {
                field: "risk",
                value: 10_001,
            },
            exo_avc::AvcError::InvalidTimestamp {
                reason: "expired".into(),
            },
            exo_avc::AvcError::DelegationWidens {
                dimension: "permissions",
            },
            exo_avc::AvcError::DelegationRejected {
                reason: "missing parent".into(),
            },
            exo_avc::AvcError::InvalidInput {
                reason: "malformed".into(),
            },
        ];

        for err in cases {
            let (status, body) = map_avc_error(err);
            assert_eq!(status, StatusCode::BAD_REQUEST);
            assert!(!body.is_empty());
        }
    }

    #[test]
    fn hash_parser_requires_canonical_lowercase_hex() {
        let uppercase_id = "AA".repeat(32);
        let uppercase_error = parse_hash(&uppercase_id).unwrap_err();
        assert_eq!(
            uppercase_error,
            (
                StatusCode::BAD_REQUEST,
                "credential id must be lowercase hex".into()
            )
        );

        let short_error = parse_hash("11").unwrap_err();
        assert_eq!(
            short_error,
            (
                StatusCode::BAD_REQUEST,
                "credential id must be 32 bytes (64 hex chars)".into()
            )
        );
    }

    #[test]
    fn receipt_signature_requires_action_before_key_resolution() {
        let request = AvcValidationRequest {
            credential: baseline_credential(),
            action: None,
            now: Timestamp::new(1_500_000, 0),
        };
        let registry = InMemoryAvcRegistry::new();

        let error = verify_subject_action_signature(
            &registry,
            &request,
            &Signature::from_bytes([0x44; 64]),
            None,
        )
        .unwrap_err();

        assert_eq!(
            error,
            (
                StatusCode::BAD_REQUEST,
                "receipt emission requires an action".into()
            )
        );
    }

    #[test]
    fn api_error_helpers_are_deterministic_and_redacted() {
        let credential = baseline_credential();
        let id = credential.id().unwrap();
        let summary = summary_of(&credential).unwrap();
        assert_eq!(summary.credential_id, format!("{id}"));
        assert_eq!(summary.subject_did, "did:exo:agent");
        assert_eq!(summary.issuer_did, "did:exo:issuer");
        assert_eq!(summary.principal_did, "did:exo:issuer");

        let persistence = persistence_error(anyhow::anyhow!("database DSN"));
        assert_eq!(
            persistence,
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                "AVC registry persistence failed".into()
            )
        );
    }

    #[tokio::test]
    async fn receipt_emit_registry_subject_key_wins_over_supplied_public_key() {
        let state = fresh_state();
        let credential = baseline_credential();
        state
            .registry
            .lock()
            .unwrap()
            .put_credential(credential.clone())
            .unwrap();
        let request = AvcValidationRequest {
            credential,
            action: Some(baseline_action(Did::new("did:exo:agent").unwrap())),
            now: Timestamp::new(1_500_000, 0),
        };
        let attacker_keypair = KeyPair::from_secret_bytes([0x44; 32]).unwrap();
        let body = serde_json::to_vec(&EmitReceiptRequest {
            validation: request.clone(),
            subject_signature: sign_action(&request, &attacker_keypair),
            subject_public_key: Some(*attacker_keypair.public_key()),
        })
        .unwrap();

        let app = avc_router(Arc::clone(&state));
        let response = app
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/avc/receipts/emit")
                    .header("content-type", "application/json")
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(state.registry.lock().unwrap().receipt_count(), 0);
    }

    #[tokio::test]
    async fn receipt_emit_rejects_missing_action_without_receipt() {
        let state = fresh_state();
        let credential = baseline_credential();
        state
            .registry
            .lock()
            .unwrap()
            .put_credential(credential.clone())
            .unwrap();
        let request = AvcValidationRequest {
            credential,
            action: None,
            now: Timestamp::new(1_500_000, 0),
        };
        let body = serde_json::to_vec(&EmitReceiptRequest {
            validation: request,
            subject_signature: Signature::from_bytes([0x77; 64]),
            subject_public_key: None,
        })
        .unwrap();

        let app = avc_router(Arc::clone(&state));
        let response = app
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/avc/receipts/emit")
                    .header("content-type", "application/json")
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(state.registry.lock().unwrap().receipt_count(), 0);
    }

    #[tokio::test]
    async fn receipt_emit_rejects_missing_subject_public_key_without_receipt() {
        let state = fresh_state();
        let subject = crate::identity::did_from_public_key(subject_keypair().public_key()).unwrap();
        let credential = credential_for_subject(subject.clone());
        state
            .registry
            .lock()
            .unwrap()
            .put_credential(credential.clone())
            .unwrap();
        let request = AvcValidationRequest {
            credential,
            action: Some(baseline_action(subject)),
            now: Timestamp::new(1_500_000, 0),
        };
        let body = serde_json::to_vec(&EmitReceiptRequest {
            validation: request,
            subject_signature: Signature::from_bytes([0x77; 64]),
            subject_public_key: None,
        })
        .unwrap();

        let app = avc_router(Arc::clone(&state));
        let response = app
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/avc/receipts/emit")
                    .header("content-type", "application/json")
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(state.registry.lock().unwrap().receipt_count(), 0);
    }

    #[tokio::test]
    async fn receipt_emit_rejects_mismatched_supplied_subject_key_without_receipt() {
        let state = fresh_state();
        let subject = Did::new("did:exo:detached-agent").unwrap();
        let credential = credential_for_subject(subject.clone());
        state
            .registry
            .lock()
            .unwrap()
            .put_credential(credential.clone())
            .unwrap();
        let request = AvcValidationRequest {
            credential,
            action: Some(baseline_action(subject)),
            now: Timestamp::new(1_500_000, 0),
        };
        let body = serde_json::to_vec(&EmitReceiptRequest {
            validation: request.clone(),
            subject_signature: sign_action(&request, &subject_keypair()),
            subject_public_key: Some(*subject_keypair().public_key()),
        })
        .unwrap();

        let app = avc_router(Arc::clone(&state));
        let response = app
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/avc/receipts/emit")
                    .header("content-type", "application/json")
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(state.registry.lock().unwrap().receipt_count(), 0);
    }

    #[tokio::test]
    async fn receipt_emit_rejects_unregistered_credential_without_receipt() {
        let state = fresh_state();
        let credential = baseline_credential();
        let request = AvcValidationRequest {
            credential,
            action: Some(baseline_action(Did::new("did:exo:agent").unwrap())),
            now: Timestamp::new(1_500_000, 0),
        };
        let body = serde_json::to_vec(&EmitReceiptRequest {
            subject_signature: sign_action(&request, &subject_keypair()),
            validation: request,
            subject_public_key: None,
        })
        .unwrap();

        let app = avc_router(Arc::clone(&state));
        let response = app
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/avc/receipts/emit")
                    .header("content-type", "application/json")
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        assert_eq!(state.registry.lock().unwrap().receipt_count(), 0);
    }

    #[tokio::test]
    async fn receipt_emit_rejects_registered_credential_mismatch_without_receipt() {
        let state = fresh_state();
        let registered = baseline_credential();
        state
            .registry
            .lock()
            .unwrap()
            .put_credential(registered.clone())
            .unwrap();
        let mut submitted = registered;
        submitted.signature = Signature::empty();
        let request = AvcValidationRequest {
            credential: submitted,
            action: Some(baseline_action(Did::new("did:exo:agent").unwrap())),
            now: Timestamp::new(1_500_000, 0),
        };
        let body = serde_json::to_vec(&EmitReceiptRequest {
            subject_signature: sign_action(&request, &subject_keypair()),
            validation: request,
            subject_public_key: None,
        })
        .unwrap();

        let app = avc_router(Arc::clone(&state));
        let response = app
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/avc/receipts/emit")
                    .header("content-type", "application/json")
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(state.registry.lock().unwrap().receipt_count(), 0);
    }

    #[tokio::test]
    async fn receipt_emit_rejects_invalid_subject_signature_without_receipt() {
        let state = fresh_state();
        let credential = baseline_credential();
        state
            .registry
            .lock()
            .unwrap()
            .put_credential(credential.clone())
            .unwrap();
        let request = AvcValidationRequest {
            credential,
            action: Some(baseline_action(Did::new("did:exo:agent").unwrap())),
            now: Timestamp::new(1_500_000, 0),
        };
        let body = serde_json::to_vec(&EmitReceiptRequest {
            validation: request,
            subject_signature: Signature::from_bytes([0x99; 64]),
            subject_public_key: None,
        })
        .unwrap();

        let app = avc_router(Arc::clone(&state));
        let response = app
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/avc/receipts/emit")
                    .header("content-type", "application/json")
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(state.registry.lock().unwrap().receipt_count(), 0);
    }

    #[tokio::test]
    async fn receipt_emit_rejects_empty_subject_signature_without_receipt() {
        let state = fresh_state();
        let credential = baseline_credential();
        state
            .registry
            .lock()
            .unwrap()
            .put_credential(credential.clone())
            .unwrap();
        let request = AvcValidationRequest {
            credential,
            action: Some(baseline_action(Did::new("did:exo:agent").unwrap())),
            now: Timestamp::new(1_500_000, 0),
        };
        let body = serde_json::to_vec(&EmitReceiptRequest {
            validation: request,
            subject_signature: Signature::empty(),
            subject_public_key: None,
        })
        .unwrap();

        let app = avc_router(Arc::clone(&state));
        let response = app
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/avc/receipts/emit")
                    .header("content-type", "application/json")
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(state.registry.lock().unwrap().receipt_count(), 0);
    }

    #[tokio::test]
    async fn receipt_emit_denied_validation_without_finality_store_returns_signed_denial_receipt() {
        let state = fresh_state();
        let credential = baseline_credential();
        state
            .registry
            .lock()
            .unwrap()
            .put_credential(credential.clone())
            .unwrap();
        let mut action = baseline_action(Did::new("did:exo:agent").unwrap());
        action.requested_permission = Permission::Write;
        let request = AvcValidationRequest {
            credential,
            action: Some(action),
            now: Timestamp::new(1_500_000, 0),
        };
        let body = serde_json::to_vec(&EmitReceiptRequest {
            subject_signature: sign_action(&request, &subject_keypair()),
            validation: request,
            subject_public_key: None,
        })
        .unwrap();

        let app = avc_router(Arc::clone(&state));
        let response = app
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/avc/receipts/emit")
                    .header("content-type", "application/json")
                    .body(Body::from(body.clone()))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        let parsed: EmitReceiptResponse =
            serde_json::from_slice(&read_body(response).await).unwrap();
        assert_eq!(parsed.validation.decision, AvcDecision::Deny);
        assert_eq!(parsed.receipt.decision, AvcDecision::Deny);
        assert_eq!(parsed.receipt.previous_receipt_hash, None);
        assert!(parsed.exochain_finality_hash.is_none());
        assert!(parsed.receipt.verify_id().unwrap());
        parsed
            .receipt
            .verify_signed_payload(validator_keypair().public_key())
            .expect("denial receipt signature must verify");
        assert_eq!(
            parsed.receipt_hash,
            format!("{}", parsed.receipt.receipt_id)
        );
        {
            let registry = state.registry.lock().unwrap();
            assert_eq!(registry.receipt_count(), 1);
            assert_eq!(
                registry.receipt_chain_head(),
                Some(parsed.receipt.receipt_id)
            );
            let stored = registry
                .get_receipt(&parsed.receipt.receipt_id)
                .expect("denied attempt must persist the denial receipt");
            assert_eq!(stored, parsed.receipt);
        }

        let fetched = avc_router(Arc::clone(&state))
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(format!("/api/v1/avc/receipts/{}", parsed.receipt_hash))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(fetched.status(), StatusCode::OK);
        let fetched_receipt: AvcTrustReceipt =
            serde_json::from_slice(&read_body(fetched).await).unwrap();
        assert_eq!(fetched_receipt, parsed.receipt);

        let replay = avc_router(Arc::clone(&state))
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/avc/receipts/emit")
                    .header("content-type", "application/json")
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(replay.status(), StatusCode::FORBIDDEN);
        let replay_parsed: EmitReceiptResponse =
            serde_json::from_slice(&read_body(replay).await).unwrap();
        assert_eq!(replay_parsed.receipt, parsed.receipt);
        assert_eq!(state.registry.lock().unwrap().receipt_count(), 1);

        let mut decision_tampered = parsed.receipt.clone();
        decision_tampered.decision = AvcDecision::Allow;
        assert!(
            !decision_tampered.verify_id().unwrap(),
            "changing the denial decision must break the receipt id"
        );

        let mut signature_tampered = parsed.receipt.clone();
        match &mut signature_tampered.signature {
            Signature::Ed25519(bytes) => bytes[0] ^= 0x01,
            other => panic!("expected an Ed25519 denial receipt signature, got {other:?}"),
        }
        assert!(
            signature_tampered
                .verify_signed_payload(validator_keypair().public_key())
                .is_err(),
            "changing the signature must fail verification"
        );

        let mut chain_tampered = parsed.receipt.clone();
        chain_tampered.previous_receipt_hash = Some(Hash256::from_bytes([0x11; 32]));
        assert!(
            !chain_tampered.verify_id().unwrap(),
            "changing the chain link must break the receipt id"
        );
    }

    #[tokio::test]
    async fn receipt_emit_persists_signed_chained_deny_receipt() {
        let dir = tempfile::tempdir().unwrap();
        let finality_store = Arc::new(Mutex::new(
            crate::store::SqliteDagStore::open(dir.path()).unwrap(),
        ));
        let state = fresh_state_with_finality_store(Arc::clone(&finality_store));
        let credential = baseline_credential();
        let credential_id = credential.id().unwrap();
        state
            .registry
            .lock()
            .unwrap()
            .put_credential(credential.clone())
            .unwrap();

        let allow_request = AvcValidationRequest {
            credential: credential.clone(),
            action: Some(baseline_action(Did::new("did:exo:agent").unwrap())),
            now: Timestamp::new(1_500_000, 0),
        };
        let mut deny_action = baseline_action(Did::new("did:exo:agent").unwrap());
        deny_action.action_id = Hash256::from_bytes([0x66; 32]);
        deny_action.requested_permission = Permission::Write;
        let deny_request = AvcValidationRequest {
            credential,
            action: Some(deny_action),
            now: Timestamp::new(1_500_000, 0),
        };
        let allow_body = serde_json::to_vec(&EmitReceiptRequest {
            validation: allow_request.clone(),
            subject_signature: sign_action(&allow_request, &subject_keypair()),
            subject_public_key: None,
        })
        .unwrap();
        let deny_body = serde_json::to_vec(&EmitReceiptRequest {
            validation: deny_request.clone(),
            subject_signature: sign_action(&deny_request, &subject_keypair()),
            subject_public_key: None,
        })
        .unwrap();

        let app = avc_router(Arc::clone(&state));
        let allow_response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/avc/receipts/emit")
                    .header("content-type", "application/json")
                    .body(Body::from(allow_body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(allow_response.status(), StatusCode::OK);
        let allow_parsed: EmitReceiptResponse =
            serde_json::from_slice(&read_body(allow_response).await).unwrap();

        let deny_response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/avc/receipts/emit")
                    .header("content-type", "application/json")
                    .body(Body::from(deny_body.clone()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(deny_response.status(), StatusCode::OK);
        let deny_parsed: EmitReceiptResponse =
            serde_json::from_slice(&read_body(deny_response).await).unwrap();
        assert_eq!(deny_parsed.validation.decision, AvcDecision::Deny);
        assert!(
            deny_parsed
                .validation
                .reason_codes
                .contains(&AvcReasonCode::PermissionDenied)
        );
        assert_eq!(deny_parsed.receipt.decision, AvcDecision::Deny);
        assert_eq!(
            deny_parsed.receipt.reason_codes,
            deny_parsed.validation.reason_codes
        );
        assert_eq!(deny_parsed.receipt.credential_id, credential_id);
        assert_eq!(
            deny_parsed.receipt.previous_receipt_hash,
            Some(allow_parsed.receipt.receipt_id)
        );
        assert_eq!(
            deny_parsed.receipt.timestamp_provenance,
            Some(AvcReceiptTimestampProvenance::ExternalTimestampAuthority)
        );
        assert!(deny_parsed.receipt.verify_id().unwrap());
        let signing_payload = deny_parsed.receipt.signing_payload().unwrap();
        assert!(crypto::verify(
            &signing_payload,
            &deny_parsed.receipt.signature,
            validator_keypair().public_key()
        ));
        assert_eq!(
            deny_parsed.receipt_hash,
            format!("{}", deny_parsed.receipt.receipt_id)
        );
        assert!(deny_parsed.exochain_finality_hash.is_some());
        assert!(deny_parsed.exochain_finality_height.is_some());
        assert!(deny_parsed.exochain_finality_receipt_hash.is_some());

        {
            let registry = state.registry.lock().unwrap();
            assert_eq!(registry.receipt_count(), 2);
            assert_eq!(
                registry.receipt_chain_head(),
                Some(deny_parsed.receipt.receipt_id)
            );
            let stored = registry
                .get_receipt(&deny_parsed.receipt.receipt_id)
                .expect("denial must persist the deny receipt");
            assert_eq!(stored, deny_parsed.receipt);
        }

        let fetched = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(format!(
                        "/api/v1/avc/receipts/{}",
                        deny_parsed.receipt.receipt_id
                    ))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(fetched.status(), StatusCode::OK);
        let fetched_receipt: AvcTrustReceipt =
            serde_json::from_slice(&read_body(fetched).await).unwrap();
        assert_eq!(fetched_receipt, deny_parsed.receipt);

        let finality_hash = parse_hash_anyhow(
            deny_parsed
                .exochain_finality_hash
                .as_deref()
                .expect("anchored deny receipt must return a finality hash"),
            "AVC EXOCHAIN finality hash",
        )
        .unwrap();
        let finality_receipt_hash = parse_hash_anyhow(
            deny_parsed
                .exochain_finality_receipt_hash
                .as_deref()
                .expect("anchored deny receipt must return a finality receipt hash"),
            "AVC EXOCHAIN finality receipt hash",
        )
        .unwrap();
        {
            let store = finality_store.lock().unwrap();
            assert!(store.contains_sync(&finality_hash).unwrap());
            let finality_receipt = store
                .load_receipt(&finality_receipt_hash)
                .unwrap()
                .expect("deny receipt must be anchored");
            assert_eq!(finality_receipt.outcome, ReceiptOutcome::Denied);
            assert_eq!(finality_receipt.action_hash, finality_hash);
            assert_eq!(finality_receipt.challenge_reference, None);
            assert!(finality_receipt.verify_hash().unwrap());
        }

        let replay = app
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/avc/receipts/emit")
                    .header("content-type", "application/json")
                    .body(Body::from(deny_body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(replay.status(), StatusCode::OK);
        let replay_parsed: EmitReceiptResponse =
            serde_json::from_slice(&read_body(replay).await).unwrap();
        assert_eq!(replay_parsed.receipt, deny_parsed.receipt);
        assert_eq!(state.registry.lock().unwrap().receipt_count(), 2);
    }

    #[tokio::test]
    async fn receipt_emit_keeps_signed_denial_receipt_when_anchor_fails() {
        let dir = tempfile::tempdir().unwrap();
        let finality_store = Arc::new(Mutex::new(
            crate::store::SqliteDagStore::open(dir.path()).unwrap(),
        ));
        let state = fresh_state_with_finality_store(Arc::clone(&finality_store));
        let poison = Arc::clone(&finality_store);
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = poison.lock().unwrap();
            panic!("poison AVC finality store");
        }));
        let credential = baseline_credential();
        state
            .registry
            .lock()
            .unwrap()
            .put_credential(credential.clone())
            .unwrap();
        let mut action = baseline_action(Did::new("did:exo:agent").unwrap());
        action.requested_permission = Permission::Write;
        let request = AvcValidationRequest {
            credential,
            action: Some(action),
            now: Timestamp::new(1_500_000, 0),
        };
        let body = serde_json::to_vec(&EmitReceiptRequest {
            validation: request.clone(),
            subject_signature: sign_action(&request, &subject_keypair()),
            subject_public_key: None,
        })
        .unwrap();

        let response = avc_router(Arc::clone(&state))
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/avc/receipts/emit")
                    .header("content-type", "application/json")
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        let parsed: EmitReceiptResponse =
            serde_json::from_slice(&read_body(response).await).unwrap();
        assert_eq!(parsed.receipt.decision, AvcDecision::Deny);
        assert!(parsed.exochain_finality_hash.is_none());
        assert!(parsed.receipt.verify_id().unwrap());
        parsed
            .receipt
            .verify_signed_payload(validator_keypair().public_key())
            .expect("denial receipt signature must verify after anchor failure");
        assert_eq!(state.registry.lock().unwrap().receipt_count(), 1);
        assert_eq!(
            state
                .registry
                .lock()
                .unwrap()
                .get_receipt(&parsed.receipt.receipt_id)
                .expect("anchor failure must keep the stored denial receipt"),
            parsed.receipt
        );
        assert!(
            finality_store.lock().is_err(),
            "anchor failure must leave the finality store unusable"
        );
    }

    fn poison_finality_store(finality_store: &Arc<Mutex<crate::store::SqliteDagStore>>) {
        let poison = Arc::clone(finality_store);
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = poison.lock().unwrap();
            panic!("poison finality store for outage simulation");
        }));
        assert!(
            finality_store.lock().is_err(),
            "outage simulation must leave finality store mutex poisoned"
        );
    }

    async fn issue_durable_credential_via_route(
        state: &Arc<AvcApiState>,
        credential: &AutonomousVolitionCredential,
    ) {
        let body = serde_json::to_vec(&IssueRequest {
            credential: credential.clone(),
        })
        .unwrap();
        let response = avc_router(Arc::clone(state))
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/avc/issue")
                    .header("content-type", "application/json")
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
    }

    async fn revoke_durable_credential_via_route(
        state: &Arc<AvcApiState>,
        revocation: &AvcRevocation,
    ) {
        let body = serde_json::to_vec(&RevokeRequest {
            revocation: revocation.clone(),
        })
        .unwrap();
        let response = avc_router(Arc::clone(state))
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/avc/revoke")
                    .header("content-type", "application/json")
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
    }

    async fn post_general_emit_bytes(
        state: &Arc<AvcApiState>,
        body: &[u8],
    ) -> axum::response::Response {
        avc_router(Arc::clone(state))
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/avc/receipts/emit")
                    .header("content-type", "application/json")
                    .body(Body::from(body.to_vec()))
                    .unwrap(),
            )
            .await
            .unwrap()
    }

    fn denied_general_emit_request_bytes(credential: AutonomousVolitionCredential) -> Vec<u8> {
        let mut action = baseline_action(Did::new("did:exo:agent").unwrap());
        action.requested_permission = Permission::Write;
        let request = AvcValidationRequest {
            credential,
            action: Some(action),
            now: Timestamp::new(1_500_000, 0),
        };
        serde_json::to_vec(&EmitReceiptRequest {
            subject_signature: sign_action(&request, &subject_keypair()),
            validation: request,
            subject_public_key: None,
        })
        .unwrap()
    }

    async fn setup_revoked_lynk_credential_durably(
        state: &Arc<AvcApiState>,
    ) -> LlmUsageReceiptEmitRequest {
        let credential = lynk_credential();
        let credential_id = credential.id().unwrap();
        issue_durable_credential_via_route(state, &credential).await;
        let kp = issuer_keypair();
        let revocation = revoke_avc(
            credential_id,
            Did::new("did:exo:issuer").unwrap(),
            AvcRevocationReason::IssuerRevoked,
            Timestamp::new(1_100_000, 0),
            |bytes| kp.sign(bytes),
        )
        .unwrap();
        revoke_durable_credential_via_route(state, &revocation).await;
        lynk_emit_request_for_evidence(
            credential,
            lynk_usage_evidence(LlmUsageCustodyMode::ReceiptMinimized),
        )
    }

    #[tokio::test]
    async fn durable_receipt_emit_previously_anchored_deny_replays_403_during_outage_and_recovers_without_duplicate_anchor()
     {
        let dir = tempfile::tempdir().unwrap();
        let (state1, finality_store1) = durable_finality_state(dir.path()).await;
        let credential = baseline_credential();
        issue_durable_credential_via_route(&state1, &credential).await;
        let body = denied_general_emit_request_bytes(credential);

        // 1. Initial anchored denial returns HTTP 200 and commits height 1.
        let initial = post_general_emit_bytes(&state1, &body).await;
        assert_eq!(initial.status(), StatusCode::OK);
        let initial_parsed: EmitReceiptResponse =
            serde_json::from_slice(&read_body(initial).await).unwrap();
        assert_eq!(initial_parsed.validation.decision, AvcDecision::Deny);
        assert_eq!(initial_parsed.receipt.decision, AvcDecision::Deny);
        assert_eq!(initial_parsed.receipt.previous_receipt_hash, None);
        assert!(initial_parsed.receipt.verify_id().unwrap());
        initial_parsed
            .receipt
            .verify_signed_payload(validator_keypair().public_key())
            .expect("initial anchored denial signature must verify");
        let original_finality_hash = initial_parsed
            .exochain_finality_hash
            .clone()
            .expect("initial anchored denial must carry finality hash");
        assert_eq!(initial_parsed.exochain_finality_height, Some(1));
        let original_finality_receipt_hash = initial_parsed
            .exochain_finality_receipt_hash
            .clone()
            .expect("initial anchored denial must carry finality receipt hash");
        assert_eq!(
            finality_store1
                .lock()
                .unwrap()
                .committed_height_value()
                .unwrap(),
            1
        );
        assert_eq!(state1.registry.lock().unwrap().receipt_count(), 1);
        assert_eq!(
            state1.registry.lock().unwrap().receipt_chain_head(),
            Some(initial_parsed.receipt.receipt_id)
        );
        drop(state1);
        drop(finality_store1);

        // 2. Restart during an anchoring outage: replay returns HTTP 403 because
        // finality is unavailable on this response (not "never anchored").
        let (state2, finality_store2) = durable_finality_state(dir.path()).await;
        poison_finality_store(&finality_store2);
        let outage_replay = post_general_emit_bytes(&state2, &body).await;
        assert_eq!(outage_replay.status(), StatusCode::FORBIDDEN);
        assert_eq!(
            outage_replay
                .headers()
                .get(axum::http::header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok()),
            Some("application/json")
        );
        let outage_parsed: EmitReceiptResponse =
            serde_json::from_slice(&read_body(outage_replay).await).unwrap();
        assert_eq!(outage_parsed.validation.decision, AvcDecision::Deny);
        assert_eq!(outage_parsed.receipt, initial_parsed.receipt);
        assert_eq!(outage_parsed.receipt_hash, initial_parsed.receipt_hash);
        assert!(outage_parsed.exochain_finality_hash.is_none());
        assert!(outage_parsed.exochain_finality_height.is_none());
        assert!(outage_parsed.exochain_finality_receipt_hash.is_none());
        assert_eq!(state2.registry.lock().unwrap().receipt_count(), 1);
        assert_eq!(
            state2.registry.lock().unwrap().receipt_chain_head(),
            Some(initial_parsed.receipt.receipt_id)
        );
        drop(state2);
        drop(finality_store2);

        // 3. Restart after recovery: replay returns HTTP 200 with the exact same
        // signed receipt, chain position, denial decision, and finality height (no duplicate anchor).
        let (state3, finality_store3) = durable_finality_state(dir.path()).await;
        let recovered = post_general_emit_bytes(&state3, &body).await;
        assert_eq!(recovered.status(), StatusCode::OK);
        let recovered_parsed: EmitReceiptResponse =
            serde_json::from_slice(&read_body(recovered).await).unwrap();
        assert_eq!(recovered_parsed.validation.decision, AvcDecision::Deny);
        assert_eq!(recovered_parsed.receipt, initial_parsed.receipt);
        assert_eq!(recovered_parsed.receipt_hash, initial_parsed.receipt_hash);
        assert_eq!(
            recovered_parsed.exochain_finality_hash.as_deref(),
            Some(original_finality_hash.as_str())
        );
        assert_eq!(recovered_parsed.exochain_finality_height, Some(1));
        assert_eq!(
            recovered_parsed.exochain_finality_receipt_hash.as_deref(),
            Some(original_finality_receipt_hash.as_str())
        );
        assert_eq!(
            finality_store3
                .lock()
                .unwrap()
                .committed_height_value()
                .unwrap(),
            1,
            "recovery replay must not create a duplicate finality anchor"
        );
        assert_eq!(state3.registry.lock().unwrap().receipt_count(), 1);
        assert_eq!(
            state3.registry.lock().unwrap().receipt_chain_head(),
            Some(initial_parsed.receipt.receipt_id)
        );
    }

    #[tokio::test]
    async fn durable_receipt_emit_failed_first_anchor_persists_across_restart_and_recovers_without_duplicate_anchor()
     {
        let dir = tempfile::tempdir().unwrap();
        let (state1, finality_store1) = durable_finality_state(dir.path()).await;
        let credential = baseline_credential();
        issue_durable_credential_via_route(&state1, &credential).await;
        let body = denied_general_emit_request_bytes(credential);

        // 1. First attempt fails to anchor -> HTTP 403 with signed denial receipt persisted durably.
        poison_finality_store(&finality_store1);
        let first = post_general_emit_bytes(&state1, &body).await;
        assert_eq!(first.status(), StatusCode::FORBIDDEN);
        let first_parsed: EmitReceiptResponse =
            serde_json::from_slice(&read_body(first).await).unwrap();
        assert_eq!(first_parsed.validation.decision, AvcDecision::Deny);
        assert_eq!(first_parsed.receipt.decision, AvcDecision::Deny);
        assert_eq!(first_parsed.receipt.previous_receipt_hash, None);
        assert!(first_parsed.exochain_finality_hash.is_none());
        assert!(first_parsed.exochain_finality_height.is_none());
        assert!(first_parsed.exochain_finality_receipt_hash.is_none());
        assert!(first_parsed.receipt.verify_id().unwrap());
        first_parsed
            .receipt
            .verify_signed_payload(validator_keypair().public_key())
            .expect("unanchored denial receipt signature must verify");
        assert_eq!(state1.registry.lock().unwrap().receipt_count(), 1);
        drop(state1);
        drop(finality_store1);

        // 2. Restart with healthy durable storage: receipt is already persisted and unanchored.
        let (state2, finality_store2) = durable_finality_state(dir.path()).await;
        assert_eq!(state2.registry.lock().unwrap().receipt_count(), 1);
        assert_eq!(
            state2.registry.lock().unwrap().receipt_chain_head(),
            Some(first_parsed.receipt.receipt_id)
        );
        assert_eq!(
            state2
                .registry
                .lock()
                .unwrap()
                .get_receipt(&first_parsed.receipt.receipt_id),
            Some(first_parsed.receipt.clone())
        );
        assert_eq!(
            finality_store2
                .lock()
                .unwrap()
                .committed_height_value()
                .unwrap(),
            0
        );

        // Replay anchors the existing signed receipt once -> HTTP 200 at height 1.
        let recovered = post_general_emit_bytes(&state2, &body).await;
        assert_eq!(recovered.status(), StatusCode::OK);
        let recovered_parsed: EmitReceiptResponse =
            serde_json::from_slice(&read_body(recovered).await).unwrap();
        assert_eq!(recovered_parsed.validation.decision, AvcDecision::Deny);
        assert_eq!(recovered_parsed.receipt, first_parsed.receipt);
        assert_eq!(recovered_parsed.receipt_hash, first_parsed.receipt_hash);
        let anchored_hash = recovered_parsed
            .exochain_finality_hash
            .clone()
            .expect("recovered denial must carry finality hash");
        assert_eq!(recovered_parsed.exochain_finality_height, Some(1));
        assert_eq!(
            finality_store2
                .lock()
                .unwrap()
                .committed_height_value()
                .unwrap(),
            1
        );
        drop(state2);
        drop(finality_store2);

        // 3. Another restart and replay must keep the same receipt and not duplicate the anchor.
        let (state3, finality_store3) = durable_finality_state(dir.path()).await;
        let second_replay = post_general_emit_bytes(&state3, &body).await;
        assert_eq!(second_replay.status(), StatusCode::OK);
        let second_parsed: EmitReceiptResponse =
            serde_json::from_slice(&read_body(second_replay).await).unwrap();
        assert_eq!(second_parsed.receipt, first_parsed.receipt);
        assert_eq!(
            second_parsed.exochain_finality_hash.as_deref(),
            Some(anchored_hash.as_str())
        );
        assert_eq!(second_parsed.exochain_finality_height, Some(1));
        assert_eq!(
            finality_store3
                .lock()
                .unwrap()
                .committed_height_value()
                .unwrap(),
            1,
            "subsequent replay must not duplicate the finality anchor"
        );
        assert_eq!(state3.registry.lock().unwrap().receipt_count(), 1);
        assert_eq!(
            state3.registry.lock().unwrap().receipt_chain_head(),
            Some(first_parsed.receipt.receipt_id)
        );
    }

    #[tokio::test]
    async fn durable_llm_usage_emit_previously_anchored_deny_replays_403_during_outage_and_recovers_without_duplicate_anchor()
     {
        let dir = tempfile::tempdir().unwrap();
        let (state1, finality_store1) = durable_finality_state(dir.path()).await;
        let request = setup_revoked_lynk_credential_durably(&state1).await;

        // 1. Initial anchored denial on the LLM-usage emit route -> HTTP 200 at height 1.
        let initial = post_lynk_emit_request(avc_router(Arc::clone(&state1)), &request).await;
        assert_eq!(initial.status(), StatusCode::OK);
        let initial_parsed: EmitReceiptResponse =
            serde_json::from_slice(&read_body(initial).await).unwrap();
        assert_eq!(initial_parsed.validation.decision, AvcDecision::Deny);
        assert_eq!(initial_parsed.receipt.decision, AvcDecision::Deny);
        assert_eq!(initial_parsed.receipt.previous_receipt_hash, None);
        assert!(initial_parsed.lynk_response_attestation.is_none());
        assert!(initial_parsed.receipt.verify_id().unwrap());
        initial_parsed
            .receipt
            .verify_signed_payload(validator_keypair().public_key())
            .expect("initial anchored LLM-usage denial signature must verify");
        let original_finality_hash = initial_parsed
            .exochain_finality_hash
            .clone()
            .expect("initial anchored LLM-usage denial must carry finality hash");
        assert_eq!(initial_parsed.exochain_finality_height, Some(1));
        let original_finality_receipt_hash = initial_parsed
            .exochain_finality_receipt_hash
            .clone()
            .expect("initial anchored LLM-usage denial must carry finality receipt hash");
        assert_eq!(
            finality_store1
                .lock()
                .unwrap()
                .committed_height_value()
                .unwrap(),
            1
        );
        assert_eq!(state1.registry.lock().unwrap().receipt_count(), 1);
        drop(state1);
        drop(finality_store1);

        // 2. Restart during an anchoring outage -> HTTP 403 with unchanged signed receipt.
        let (state2, finality_store2) = durable_finality_state(dir.path()).await;
        poison_finality_store(&finality_store2);
        let outage_replay = post_lynk_emit_request(avc_router(Arc::clone(&state2)), &request).await;
        assert_eq!(outage_replay.status(), StatusCode::FORBIDDEN);
        assert_eq!(
            outage_replay
                .headers()
                .get(axum::http::header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok()),
            Some("application/json")
        );
        let outage_parsed: EmitReceiptResponse =
            serde_json::from_slice(&read_body(outage_replay).await).unwrap();
        assert_eq!(outage_parsed.validation.decision, AvcDecision::Deny);
        assert_eq!(outage_parsed.receipt, initial_parsed.receipt);
        assert_eq!(outage_parsed.receipt_hash, initial_parsed.receipt_hash);
        assert!(outage_parsed.exochain_finality_hash.is_none());
        assert!(outage_parsed.exochain_finality_height.is_none());
        assert!(outage_parsed.exochain_finality_receipt_hash.is_none());
        assert!(outage_parsed.lynk_response_attestation.is_none());
        assert_eq!(state2.registry.lock().unwrap().receipt_count(), 1);
        assert_eq!(
            state2.registry.lock().unwrap().receipt_chain_head(),
            Some(initial_parsed.receipt.receipt_id)
        );
        drop(state2);
        drop(finality_store2);

        // 3. Restart after recovery -> HTTP 200, unchanged receipt, no duplicate anchor.
        let (state3, finality_store3) = durable_finality_state(dir.path()).await;
        let recovered = post_lynk_emit_request(avc_router(Arc::clone(&state3)), &request).await;
        assert_eq!(recovered.status(), StatusCode::OK);
        let recovered_parsed: EmitReceiptResponse =
            serde_json::from_slice(&read_body(recovered).await).unwrap();
        assert_eq!(recovered_parsed.validation.decision, AvcDecision::Deny);
        assert_eq!(recovered_parsed.receipt, initial_parsed.receipt);
        assert_eq!(recovered_parsed.receipt_hash, initial_parsed.receipt_hash);
        assert_eq!(
            recovered_parsed.exochain_finality_hash.as_deref(),
            Some(original_finality_hash.as_str())
        );
        assert_eq!(recovered_parsed.exochain_finality_height, Some(1));
        assert_eq!(
            recovered_parsed.exochain_finality_receipt_hash.as_deref(),
            Some(original_finality_receipt_hash.as_str())
        );
        assert_eq!(
            finality_store3
                .lock()
                .unwrap()
                .committed_height_value()
                .unwrap(),
            1,
            "LLM-usage recovery replay must not create a duplicate finality anchor"
        );
        assert_eq!(state3.registry.lock().unwrap().receipt_count(), 1);
        assert_eq!(
            state3.registry.lock().unwrap().receipt_chain_head(),
            Some(initial_parsed.receipt.receipt_id)
        );
    }

    #[tokio::test]
    async fn durable_llm_usage_emit_failed_first_anchor_persists_across_restart_and_recovers_without_duplicate_anchor()
     {
        let dir = tempfile::tempdir().unwrap();
        let (state1, finality_store1) = durable_finality_state(dir.path()).await;
        let request = setup_revoked_lynk_credential_durably(&state1).await;

        // 1. First attempt fails to anchor -> HTTP 403 with signed denial receipt persisted durably.
        poison_finality_store(&finality_store1);
        let first = post_lynk_emit_request(avc_router(Arc::clone(&state1)), &request).await;
        assert_eq!(first.status(), StatusCode::FORBIDDEN);
        let first_parsed: EmitReceiptResponse =
            serde_json::from_slice(&read_body(first).await).unwrap();
        assert_eq!(first_parsed.validation.decision, AvcDecision::Deny);
        assert_eq!(first_parsed.receipt.decision, AvcDecision::Deny);
        assert_eq!(first_parsed.receipt.previous_receipt_hash, None);
        assert!(first_parsed.exochain_finality_hash.is_none());
        assert!(first_parsed.exochain_finality_height.is_none());
        assert!(first_parsed.exochain_finality_receipt_hash.is_none());
        assert!(first_parsed.lynk_response_attestation.is_none());
        assert!(first_parsed.receipt.verify_id().unwrap());
        first_parsed
            .receipt
            .verify_signed_payload(validator_keypair().public_key())
            .expect("unanchored LLM-usage denial signature must verify");
        assert_eq!(state1.registry.lock().unwrap().receipt_count(), 1);
        drop(state1);
        drop(finality_store1);

        // 2. Restart with healthy durable storage: receipt survived restart unanchored.
        let (state2, finality_store2) = durable_finality_state(dir.path()).await;
        assert_eq!(state2.registry.lock().unwrap().receipt_count(), 1);
        assert_eq!(
            state2.registry.lock().unwrap().receipt_chain_head(),
            Some(first_parsed.receipt.receipt_id)
        );
        assert_eq!(
            state2
                .registry
                .lock()
                .unwrap()
                .get_receipt(&first_parsed.receipt.receipt_id),
            Some(first_parsed.receipt.clone())
        );
        assert_eq!(
            finality_store2
                .lock()
                .unwrap()
                .committed_height_value()
                .unwrap(),
            0
        );

        // Replay anchors the persisted signed denial receipt once -> HTTP 200 at height 1.
        let recovered = post_lynk_emit_request(avc_router(Arc::clone(&state2)), &request).await;
        assert_eq!(recovered.status(), StatusCode::OK);
        let recovered_parsed: EmitReceiptResponse =
            serde_json::from_slice(&read_body(recovered).await).unwrap();
        assert_eq!(recovered_parsed.validation.decision, AvcDecision::Deny);
        assert_eq!(recovered_parsed.receipt, first_parsed.receipt);
        assert_eq!(recovered_parsed.receipt_hash, first_parsed.receipt_hash);
        let anchored_hash = recovered_parsed
            .exochain_finality_hash
            .clone()
            .expect("recovered LLM-usage denial must carry finality hash");
        assert_eq!(recovered_parsed.exochain_finality_height, Some(1));
        assert_eq!(
            finality_store2
                .lock()
                .unwrap()
                .committed_height_value()
                .unwrap(),
            1
        );
        drop(state2);
        drop(finality_store2);

        // 3. Another restart and replay must keep the same receipt and not duplicate the anchor.
        let (state3, finality_store3) = durable_finality_state(dir.path()).await;
        let second_replay = post_lynk_emit_request(avc_router(Arc::clone(&state3)), &request).await;
        assert_eq!(second_replay.status(), StatusCode::OK);
        let second_parsed: EmitReceiptResponse =
            serde_json::from_slice(&read_body(second_replay).await).unwrap();
        assert_eq!(second_parsed.receipt, first_parsed.receipt);
        assert_eq!(
            second_parsed.exochain_finality_hash.as_deref(),
            Some(anchored_hash.as_str())
        );
        assert_eq!(second_parsed.exochain_finality_height, Some(1));
        assert_eq!(
            finality_store3
                .lock()
                .unwrap()
                .committed_height_value()
                .unwrap(),
            1,
            "subsequent LLM-usage replay must not duplicate the finality anchor"
        );
        assert_eq!(state3.registry.lock().unwrap().receipt_count(), 1);
        assert_eq!(
            state3.registry.lock().unwrap().receipt_chain_head(),
            Some(first_parsed.receipt.receipt_id)
        );
    }

    #[tokio::test]
    async fn unanchored_deny_403_consumer_contract_fixture_matches_initial_and_replay_responses() {
        let fixture: serde_json::Value = serde_json::from_str(include_str!(
            "../fixtures/lynk/unanchored_deny_403_consumer_contract_v1.json"
        ))
        .expect("consumer contract fixture must be valid JSON");

        assert_eq!(fixture["schema_version"], 1);
        assert_eq!(fixture["http_status"], 403);
        assert_eq!(fixture["content_type"], "application/json");
        assert_eq!(
            fixture["contract_guarantees"]["provider_output_released"],
            false
        );
        assert_eq!(fixture["contract_guarantees"]["allow_granted"], false);
        assert_eq!(
            fixture["contract_guarantees"]["anchored_receipt_claimed"],
            false
        );
        assert_eq!(
            fixture["contract_guarantees"]["durable_denial_evidence_returned"],
            true
        );
        assert_eq!(
            fixture["contract_guarantees"]["finality_unavailable_on_this_response_only"],
            true
        );
        assert_eq!(
            fixture["contract_guarantees"]["implies_never_anchored"],
            false
        );
        assert_eq!(fixture["client_followup"]["changed_in_this_pr"], false);
        assert_eq!(
            fixture["client_followup"]["existing_client_path"],
            "packages/exochain-llm-proxy/src/receipt.ts"
        );

        let initial_fixture: EmitReceiptResponse =
            serde_json::from_value(fixture["initial_response"]["body"].clone())
                .expect("initial_response body must deserialize as EmitReceiptResponse");
        let replay_fixture: EmitReceiptResponse =
            serde_json::from_value(fixture["replay_response"]["body"].clone())
                .expect("replay_response body must deserialize as EmitReceiptResponse");

        assert_eq!(fixture["initial_response"]["http_status"], 403);
        assert_eq!(fixture["replay_response"]["http_status"], 403);
        assert_eq!(initial_fixture.receipt.decision, AvcDecision::Deny);
        assert_eq!(initial_fixture.validation.decision, AvcDecision::Deny);
        assert!(initial_fixture.exochain_finality_hash.is_none());
        assert!(initial_fixture.exochain_finality_height.is_none());
        assert!(initial_fixture.exochain_finality_receipt_hash.is_none());
        assert!(initial_fixture.lynk_response_attestation.is_none());
        assert!(initial_fixture.action_response_attestation.is_none());
        assert_eq!(replay_fixture.receipt, initial_fixture.receipt);
        assert_eq!(replay_fixture.receipt_hash, initial_fixture.receipt_hash);
        assert!(replay_fixture.exochain_finality_hash.is_none());
        assert!(replay_fixture.exochain_finality_height.is_none());
        assert!(replay_fixture.exochain_finality_receipt_hash.is_none());

        // Cross-check the contract against live initial and replay HTTP 403 responses.
        let dir = tempfile::tempdir().unwrap();
        let (state, finality_store) = durable_finality_state(dir.path()).await;
        let request = setup_revoked_lynk_credential_durably(&state).await;
        poison_finality_store(&finality_store);

        let live_initial = post_lynk_emit_request(avc_router(Arc::clone(&state)), &request).await;
        assert_eq!(live_initial.status(), StatusCode::FORBIDDEN);
        assert_eq!(
            live_initial
                .headers()
                .get(axum::http::header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok()),
            Some("application/json")
        );
        let live_initial_json: serde_json::Value =
            serde_json::from_slice(&read_body(live_initial).await).unwrap();
        let live_initial_parsed: EmitReceiptResponse =
            serde_json::from_value(live_initial_json.clone()).unwrap();

        let live_replay = post_lynk_emit_request(avc_router(Arc::clone(&state)), &request).await;
        assert_eq!(live_replay.status(), StatusCode::FORBIDDEN);
        assert_eq!(
            live_replay
                .headers()
                .get(axum::http::header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok()),
            Some("application/json")
        );
        let live_replay_json: serde_json::Value =
            serde_json::from_slice(&read_body(live_replay).await).unwrap();
        let live_replay_parsed: EmitReceiptResponse =
            serde_json::from_value(live_replay_json.clone()).unwrap();

        for (label, json, parsed) in [
            ("initial", &live_initial_json, &live_initial_parsed),
            ("replay", &live_replay_json, &live_replay_parsed),
        ] {
            assert_eq!(parsed.receipt.decision, AvcDecision::Deny, "{label}");
            assert_eq!(parsed.validation.decision, AvcDecision::Deny, "{label}");
            assert!(
                json.get("exochain_finality_hash").is_none(),
                "{label} must omit exochain_finality_hash when unanchored"
            );
            assert!(
                json.get("exochain_finality_height").is_none(),
                "{label} must omit exochain_finality_height when unanchored"
            );
            assert!(
                json.get("exochain_finality_receipt_hash").is_none(),
                "{label} must omit exochain_finality_receipt_hash when unanchored"
            );
            assert!(
                json.get("lynk_response_attestation").is_none(),
                "{label} must not attach an allow response attestation"
            );
            assert!(
                json.get("provider_output").is_none(),
                "{label} must not release provider output"
            );
            assert!(parsed.receipt.verify_id().unwrap(), "{label}");
            parsed
                .receipt
                .verify_signed_payload(validator_keypair().public_key())
                .expect("live 403 denial receipt signature must verify");
        }
        assert_eq!(live_replay_parsed.receipt, live_initial_parsed.receipt);
        assert_eq!(
            live_replay_parsed.receipt_hash,
            live_initial_parsed.receipt_hash
        );
    }

    #[tokio::test]
    async fn receipt_emit_does_not_sign_deny_receipt_from_local_clock_when_external_timestamp_required()
     {
        let dir = tempfile::tempdir().unwrap();
        let finality_store = Arc::new(Mutex::new(
            crate::store::SqliteDagStore::open(dir.path()).unwrap(),
        ));
        let signer: AvcReceiptSigner = Arc::new(|payload: &[u8]| validator_keypair().sign(payload));
        let mut state = AvcApiState::new_with_external_timestamp_source_and_finality_store(
            validator_did(),
            signer,
            AvcReceiptExternalTimestampSource::Unconfigured,
            Some(Arc::clone(&finality_store)),
        );
        state.require_external_timestamp = true;
        seed_avc_trust_keys(&state);
        let state = Arc::new(state);
        let credential = baseline_credential();
        state
            .registry
            .lock()
            .unwrap()
            .put_credential(credential.clone())
            .unwrap();
        let mut action = baseline_action(Did::new("did:exo:agent").unwrap());
        action.requested_permission = Permission::Write;
        let request = AvcValidationRequest {
            credential,
            action: Some(action),
            now: Timestamp::new(1_500_000, 0),
        };
        let body = serde_json::to_vec(&EmitReceiptRequest {
            validation: request.clone(),
            subject_signature: sign_action(&request, &subject_keypair()),
            subject_public_key: None,
        })
        .unwrap();

        let response = avc_router(Arc::clone(&state))
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/avc/receipts/emit")
                    .header("content-type", "application/json")
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        let response_text = String::from_utf8(read_body(response).await).unwrap();
        assert!(response_text.contains("unconfigured"));
        assert!(!response_text.contains("receipt_hash"));
        assert!(!response_text.contains("LocalHybridLogicalClock"));
        assert_eq!(state.registry.lock().unwrap().receipt_count(), 0);
        assert_eq!(
            finality_store
                .lock()
                .unwrap()
                .committed_height_sync()
                .unwrap(),
            0
        );
    }

    #[tokio::test]
    async fn receipt_emit_does_not_anchor_deny_when_registry_persist_fails() {
        let dir = tempfile::tempdir().unwrap();
        let (state, finality_store) = durable_finality_state(dir.path()).await;
        let credential = baseline_credential();
        state
            .registry
            .lock()
            .unwrap()
            .put_credential(credential.clone())
            .unwrap();
        let mut action = baseline_action(Did::new("did:exo:agent").unwrap());
        action.requested_permission = Permission::Write;
        let request = AvcValidationRequest {
            credential,
            action: Some(action),
            now: Timestamp::new(1_500_000, 0),
        };
        let body = serde_json::to_vec(&EmitReceiptRequest {
            validation: request.clone(),
            subject_signature: sign_action(&request, &subject_keypair()),
            subject_public_key: None,
        })
        .unwrap();
        block_registry_persist(dir.path());

        let response = avc_router(Arc::clone(&state))
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/avc/receipts/emit")
                    .header("content-type", "application/json")
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let response_text = String::from_utf8(read_body(response).await).unwrap();
        assert_eq!(response_text, "AVC registry persistence failed");
        assert!(!response_text.contains("receipt_hash"));
        assert_eq!(state.registry.lock().unwrap().receipt_count(), 0);
        assert_eq!(
            finality_store
                .lock()
                .unwrap()
                .committed_height_sync()
                .unwrap(),
            0
        );
    }

    #[tokio::test]
    async fn receipt_emit_replay_of_allow_after_revocation_stays_denial() {
        let dir = tempfile::tempdir().unwrap();
        let finality_store = Arc::new(Mutex::new(
            crate::store::SqliteDagStore::open(dir.path()).unwrap(),
        ));
        let state = fresh_state_with_finality_store(Arc::clone(&finality_store));
        let credential = baseline_credential();
        let credential_id = credential.id().unwrap();
        state
            .registry
            .lock()
            .unwrap()
            .put_credential(credential.clone())
            .unwrap();
        let request = AvcValidationRequest {
            credential,
            action: Some(baseline_action(Did::new("did:exo:agent").unwrap())),
            now: Timestamp::new(1_500_000, 0),
        };
        let body = serde_json::to_vec(&EmitReceiptRequest {
            validation: request.clone(),
            subject_signature: sign_action(&request, &subject_keypair()),
            subject_public_key: None,
        })
        .unwrap();
        let app = avc_router(Arc::clone(&state));
        let allow_response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/avc/receipts/emit")
                    .header("content-type", "application/json")
                    .body(Body::from(body.clone()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(allow_response.status(), StatusCode::OK);
        let allow_parsed: EmitReceiptResponse =
            serde_json::from_slice(&read_body(allow_response).await).unwrap();
        assert_eq!(allow_parsed.receipt.decision, AvcDecision::Allow);
        let anchored_height = finality_store
            .lock()
            .unwrap()
            .committed_height_sync()
            .unwrap();
        {
            let kp = issuer_keypair();
            let revocation = revoke_avc(
                credential_id,
                Did::new("did:exo:issuer").unwrap(),
                AvcRevocationReason::IssuerRevoked,
                Timestamp::new(1_100_000, 0),
                |bytes| kp.sign(bytes),
            )
            .unwrap();
            state
                .registry
                .lock()
                .unwrap()
                .put_revocation(revocation)
                .unwrap();
        }

        let replay = app
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/avc/receipts/emit")
                    .header("content-type", "application/json")
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(replay.status(), StatusCode::FORBIDDEN);
        let response_text = String::from_utf8(read_body(replay).await).unwrap();
        assert!(response_text.contains("Revoked"));
        assert!(!response_text.contains("action commitment conflict"));
        assert!(!response_text.contains("receipt_hash"));
        assert_eq!(state.registry.lock().unwrap().receipt_count(), 1);
        assert_eq!(
            state
                .registry
                .lock()
                .unwrap()
                .get_receipt(&allow_parsed.receipt.receipt_id)
                .expect("stored allow receipt must remain")
                .decision,
            AvcDecision::Allow
        );
        assert_eq!(
            finality_store
                .lock()
                .unwrap()
                .committed_height_sync()
                .unwrap(),
            anchored_height
        );
    }

    #[tokio::test]
    async fn receipt_emit_replay_of_allow_after_expiry_stays_denial() {
        let dir = tempfile::tempdir().unwrap();
        let finality_store = Arc::new(Mutex::new(
            crate::store::SqliteDagStore::open(dir.path()).unwrap(),
        ));
        let state = fresh_state_with_finality_store(Arc::clone(&finality_store));
        let credential = credential_expiring_at(Timestamp::new(1_500_000, 0));
        let credential_id = credential.id().unwrap();
        state
            .registry
            .lock()
            .unwrap()
            .put_credential(credential.clone())
            .unwrap();
        let action = baseline_action(Did::new("did:exo:agent").unwrap());
        let request = AvcValidationRequest {
            credential: credential.clone(),
            action: Some(action.clone()),
            now: Timestamp::new(1_500_000, 0),
        };
        let action_commitment_hash =
            avc_action_commitment_hash(&credential, &action, &request.now).unwrap();
        let allow = AvcValidationResult {
            credential_id,
            decision: AvcDecision::Allow,
            reason_codes: vec![AvcReasonCode::Valid],
            normalized_holder_did: credential.subject_did.clone(),
            valid_until: credential.expires_at,
            receipt: None,
        };
        let stored = create_trust_receipt_with_evidence(
            &allow,
            Some(action.action_id),
            AvcTrustReceiptEvidence {
                action_commitment_hash: Some(action_commitment_hash),
                action_descriptor: Some(AvcActionDescriptor::from_action(&action)),
                llm_usage_evidence_hash: None,
                payment_evidence_hash: None,
                previous_receipt_hash: None,
                timestamp_provenance: Some(AvcReceiptTimestampProvenance::FixedTestTimestamp),
                external_timestamp_proof: None,
            },
            validator_did(),
            Timestamp::new(1_400_000, 0),
            |bytes| validator_keypair().sign(bytes),
        )
        .unwrap();
        state
            .registry
            .lock()
            .unwrap()
            .put_receipt(stored.clone())
            .unwrap();
        let body = serde_json::to_vec(&EmitReceiptRequest {
            validation: request,
            subject_signature: sign_action(
                &AvcValidationRequest {
                    credential: credential.clone(),
                    action: Some(action),
                    now: Timestamp::new(1_500_000, 0),
                },
                &subject_keypair(),
            ),
            subject_public_key: None,
        })
        .unwrap();

        let response = avc_router(Arc::clone(&state))
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/avc/receipts/emit")
                    .header("content-type", "application/json")
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        let response_text = String::from_utf8(read_body(response).await).unwrap();
        assert!(response_text.contains("Expired"));
        assert!(!response_text.contains("action commitment conflict"));
        assert!(!response_text.contains("receipt_hash"));
        assert_eq!(state.registry.lock().unwrap().receipt_count(), 1);
        assert_eq!(
            state
                .registry
                .lock()
                .unwrap()
                .get_receipt(&stored.receipt_id)
                .expect("stored allow receipt must remain")
                .decision,
            AvcDecision::Allow
        );
        assert_eq!(
            finality_store
                .lock()
                .unwrap()
                .committed_height_sync()
                .unwrap(),
            0
        );
    }

    #[tokio::test]
    async fn validate_rejects_caller_claimed_human_approval_without_evidence() {
        let state = fresh_state();
        let app = avc_router(Arc::clone(&state));
        let mut draft = baseline_draft();
        draft.constraints.human_approval_required = true;
        let credential = {
            let kp = issuer_keypair();
            issue_avc(draft, |bytes| kp.sign(bytes)).unwrap()
        };
        let action = AvcActionRequest {
            action_id: Hash256::from_bytes([0x55; 32]),
            actor_did: credential.subject_did.clone(),
            requested_permission: Permission::Read,
            tool: None,
            target_did: None,
            data_class: None,
            estimated_budget_minor_units: None,
            estimated_risk_bp: None,
            human_approval: None,
            requires_human_approval: true,
            action_name: Some("primary@US".into()),
        };
        let request = AvcValidationRequest {
            credential,
            action: Some(action),
            now: Timestamp::new(1_500_000, 0),
        };
        let mut body_value = serde_json::to_value(&request).unwrap();
        body_value
            .get_mut("action")
            .and_then(serde_json::Value::as_object_mut)
            .unwrap()
            .remove("human_approval");
        let body = serde_json::to_vec(&body_value).unwrap();
        let response = app
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/avc/validate")
                    .header("content-type", "application/json")
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let parsed: AvcValidationResult =
            serde_json::from_slice(&read_body(response).await).unwrap();
        assert_eq!(parsed.decision, AvcDecision::HumanApprovalRequired);
        assert_eq!(
            parsed.reason_codes,
            vec![AvcReasonCode::HumanApprovalMissing]
        );
    }

    #[tokio::test]
    async fn validate_returns_200_with_deny_for_revoked() {
        let state = fresh_state();
        let app = avc_router(Arc::clone(&state));
        let credential = baseline_credential();
        let id = credential.id().unwrap();
        // Pre-register and revoke.
        {
            let kp = issuer_keypair();
            let mut reg = state.registry.lock().unwrap();
            reg.put_credential(credential.clone()).unwrap();
            let revocation = revoke_avc(
                id,
                Did::new("did:exo:issuer").unwrap(),
                AvcRevocationReason::IssuerRevoked,
                Timestamp::new(2, 0),
                |bytes| kp.sign(bytes),
            )
            .unwrap();
            reg.put_revocation(revocation).unwrap();
        }
        let request = AvcValidationRequest {
            credential,
            action: None,
            now: Timestamp::new(1_500_000, 0),
        };
        let body = serde_json::to_vec(&request).unwrap();
        let response = app
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/avc/validate")
                    .header("content-type", "application/json")
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let parsed: AvcValidationResult =
            serde_json::from_slice(&read_body(response).await).unwrap();
        assert_eq!(parsed.decision, AvcDecision::Deny);
    }

    #[tokio::test]
    async fn revoke_marks_credential_revoked() {
        let state = fresh_state();
        let app = avc_router(Arc::clone(&state));
        let credential = baseline_credential();
        let id = credential.id().unwrap();
        // Pre-register so we can revoke.
        state
            .registry
            .lock()
            .unwrap()
            .put_credential(credential)
            .unwrap();
        let kp = issuer_keypair();
        let revocation = revoke_avc(
            id,
            Did::new("did:exo:issuer").unwrap(),
            AvcRevocationReason::IssuerRevoked,
            Timestamp::new(2, 0),
            |bytes| kp.sign(bytes),
        )
        .unwrap();
        let body = serde_json::to_vec(&RevokeRequest { revocation }).unwrap();
        let response = app
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/avc/revoke")
                    .header("content-type", "application/json")
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert!(state.registry.lock().unwrap().is_revoked(&id));
    }

    #[tokio::test]
    async fn revoke_rejects_unsigned_revocation_without_marking_credential_revoked() {
        let state = fresh_state();
        let app = avc_router(Arc::clone(&state));
        let credential = baseline_credential();
        let id = credential.id().unwrap();
        state
            .registry
            .lock()
            .unwrap()
            .put_credential(credential)
            .unwrap();
        let kp = issuer_keypair();
        let mut revocation = revoke_avc(
            id,
            Did::new("did:exo:issuer").unwrap(),
            AvcRevocationReason::IssuerRevoked,
            Timestamp::new(2, 0),
            |bytes| kp.sign(bytes),
        )
        .unwrap();
        revocation.signature = Signature::empty();

        let body = serde_json::to_vec(&RevokeRequest { revocation }).unwrap();
        let response = app
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/avc/revoke")
                    .header("content-type", "application/json")
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert!(
            !state.registry.lock().unwrap().is_revoked(&id),
            "unsigned revocation must not create a tombstone"
        );
    }

    #[tokio::test]
    async fn get_returns_404_when_unknown() {
        let state = fresh_state();
        let app = avc_router(state);
        let response = app
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(format!("/api/v1/avc/{}", "11".repeat(32)))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn get_returns_400_for_short_hex() {
        let state = fresh_state();
        let app = avc_router(state);
        let response = app
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/api/v1/avc/11")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn get_returns_credential_when_known() {
        let state = fresh_state();
        let credential = baseline_credential();
        let id = credential.id().unwrap();
        state
            .registry
            .lock()
            .unwrap()
            .put_credential(credential.clone())
            .unwrap();
        let app = avc_router(Arc::clone(&state));
        let response = app
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(format!("/api/v1/avc/{id}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let parsed: AutonomousVolitionCredential =
            serde_json::from_slice(&read_body(response).await).unwrap();
        assert_eq!(parsed, credential);
    }

    #[tokio::test]
    async fn get_returns_400_for_bad_hex() {
        let state = fresh_state();
        let app = avc_router(state);
        let response = app
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/api/v1/avc/not-hex")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn get_returns_400_for_uppercase_hex() {
        let state = fresh_state();
        let app = avc_router(state);
        let response = app
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(format!("/api/v1/avc/{}", "AA".repeat(32)))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn list_returns_400_for_invalid_did() {
        let state = fresh_state();
        let app = avc_router(state);
        let response = app
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/api/v1/agents/not-a-did/avcs")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn list_returns_empty_credentials_for_subject_without_records() {
        let state = fresh_state();
        let app = avc_router(state);
        let response = app
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/api/v1/agents/did:exo:agent/avcs")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        let parsed: ListAvcResponse = serde_json::from_slice(&read_body(response).await).unwrap();
        assert_eq!(parsed.did, "did:exo:agent");
        assert!(parsed.credentials.is_empty());
    }

    #[tokio::test]
    async fn list_returns_credentials_for_subject() {
        let state = fresh_state();
        let credential = baseline_credential();
        state
            .registry
            .lock()
            .unwrap()
            .put_credential(credential.clone())
            .unwrap();
        let app = avc_router(Arc::clone(&state));
        let response = app
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/api/v1/agents/did:exo:agent/avcs")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let parsed: ListAvcResponse = serde_json::from_slice(&read_body(response).await).unwrap();
        assert_eq!(parsed.did, "did:exo:agent");
        assert_eq!(parsed.credentials.len(), 1);
    }

    #[tokio::test]
    async fn list_returns_credentials_in_deterministic_id_order() {
        let state = fresh_state();
        let first = credential_with_purpose("deterministic order first");
        let second = credential_with_purpose("deterministic order second");
        let first_id = first.id().unwrap();
        let second_id = second.id().unwrap();
        {
            let mut registry = state.registry.lock().unwrap();
            registry.put_credential(second).unwrap();
            registry.put_credential(first).unwrap();
        }
        let app = avc_router(Arc::clone(&state));
        let response = app
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/api/v1/agents/did:exo:agent/avcs")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        let parsed: ListAvcResponse = serde_json::from_slice(&read_body(response).await).unwrap();
        let mut expected = vec![format!("{first_id}"), format!("{second_id}")];
        expected.sort();
        let actual = parsed
            .credentials
            .into_iter()
            .map(|summary| summary.credential_id)
            .collect::<Vec<_>>();
        assert_eq!(actual, expected);
    }

    #[test]
    fn expected_root_trust_constants_reject_wrong_lengths() {
        let hash_error = parse_expected_hash("00", "test hash")
            .unwrap_err()
            .to_string();
        assert!(hash_error.contains("expected 32 bytes"));
        let key_error = parse_expected_public_key("00", "test key")
            .unwrap_err()
            .to_string();
        assert!(key_error.contains("expected 32 bytes"));
    }

    fn external_timestamp_source_from_pairs(
        pairs: Vec<(&'static str, &str)>,
    ) -> anyhow::Result<AvcReceiptExternalTimestampSource> {
        let values = pairs
            .iter()
            .copied()
            .collect::<std::collections::BTreeMap<_, _>>();
        configured_external_timestamp_source_from_reader(|name| {
            Ok(values.get(name).map(|value| (*value).to_owned()))
        })
    }

    #[test]
    fn rfc3161_env_config_requires_kind_triplet_policy_and_pinned_spki() {
        let err = external_timestamp_source_from_pairs(vec![
            (
                AVC_EXTERNAL_TIMESTAMP_AUTHORITY_KIND_ENV,
                AVC_EXTERNAL_TIMESTAMP_AUTHORITY_KIND_RFC3161,
            ),
            (
                AVC_EXTERNAL_TIMESTAMP_AUTHORITY_URL_ENV,
                "http://timestamp.acs.microsoft.com",
            ),
            (
                AVC_EXTERNAL_TIMESTAMP_AUTHORITY_DID_ENV,
                "did:exo:microsoft-public-rsa-tsa",
            ),
            (
                AVC_EXTERNAL_TIMESTAMP_AUTHORITY_PUBLIC_KEY_HEX_ENV,
                "30820122300d06092a864886f70d01010105000382010f",
            ),
        ])
        .unwrap_err()
        .to_string();
        assert!(err.contains(AVC_RFC3161_TIMESTAMP_POLICY_OID_ENV));

        let microsoft_tsa_pin_set = format!(
            "{MICROSOFT_FIXTURE_SIGNER_SPKI_HEX},{MICROSOFT_LIVE_SIGNER_SPKI_HEX_20260627}"
        );
        let source = external_timestamp_source_from_pairs(vec![
            (
                AVC_EXTERNAL_TIMESTAMP_AUTHORITY_KIND_ENV,
                AVC_EXTERNAL_TIMESTAMP_AUTHORITY_KIND_RFC3161,
            ),
            (
                AVC_EXTERNAL_TIMESTAMP_AUTHORITY_URL_ENV,
                "http://timestamp.acs.microsoft.com",
            ),
            (
                AVC_EXTERNAL_TIMESTAMP_AUTHORITY_DID_ENV,
                "did:exo:microsoft-public-rsa-tsa",
            ),
            (
                AVC_EXTERNAL_TIMESTAMP_AUTHORITY_PUBLIC_KEY_HEX_ENV,
                microsoft_tsa_pin_set.as_str(),
            ),
            (
                AVC_RFC3161_TIMESTAMP_POLICY_OID_ENV,
                crate::avc_rfc3161::MICROSOFT_ARTIFACT_SIGNING_POLICY_OID,
            ),
        ])
        .unwrap();

        match source {
            AvcReceiptExternalTimestampSource::Rfc3161 {
                endpoint,
                authority_did,
                authority_public_key_spki_der_hexes,
                policy_oid,
                ..
            } => {
                assert_eq!(endpoint.as_str(), "http://timestamp.acs.microsoft.com");
                assert_eq!(
                    authority_did.to_string(),
                    "did:exo:microsoft-public-rsa-tsa"
                );
                assert_eq!(
                    authority_public_key_spki_der_hexes.as_slice(),
                    &[
                        MICROSOFT_FIXTURE_SIGNER_SPKI_HEX.to_owned(),
                        MICROSOFT_LIVE_SIGNER_SPKI_HEX_20260627.to_owned(),
                    ]
                );
                assert_eq!(
                    policy_oid.as_str(),
                    crate::avc_rfc3161::MICROSOFT_ARTIFACT_SIGNING_POLICY_OID
                );
            }
            _ => panic!("rfc3161 kind must construct the RFC 3161 timestamp source"),
        }

        let duplicate_pin_set =
            format!("{MICROSOFT_FIXTURE_SIGNER_SPKI_HEX},{MICROSOFT_FIXTURE_SIGNER_SPKI_HEX}");
        let duplicate_pin_err = external_timestamp_source_from_pairs(vec![
            (
                AVC_EXTERNAL_TIMESTAMP_AUTHORITY_KIND_ENV,
                AVC_EXTERNAL_TIMESTAMP_AUTHORITY_KIND_RFC3161,
            ),
            (
                AVC_EXTERNAL_TIMESTAMP_AUTHORITY_URL_ENV,
                "http://timestamp.acs.microsoft.com",
            ),
            (
                AVC_EXTERNAL_TIMESTAMP_AUTHORITY_DID_ENV,
                "did:exo:microsoft-public-rsa-tsa",
            ),
            (
                AVC_EXTERNAL_TIMESTAMP_AUTHORITY_PUBLIC_KEY_HEX_ENV,
                duplicate_pin_set.as_str(),
            ),
            (
                AVC_RFC3161_TIMESTAMP_POLICY_OID_ENV,
                crate::avc_rfc3161::MICROSOFT_ARTIFACT_SIGNING_POLICY_OID,
            ),
        ])
        .unwrap_err()
        .to_string();
        assert!(duplicate_pin_err.contains("duplicate member"));

        let empty_pin_set = format!("{MICROSOFT_FIXTURE_SIGNER_SPKI_HEX},");
        let empty_pin_err = external_timestamp_source_from_pairs(vec![
            (
                AVC_EXTERNAL_TIMESTAMP_AUTHORITY_KIND_ENV,
                AVC_EXTERNAL_TIMESTAMP_AUTHORITY_KIND_RFC3161,
            ),
            (
                AVC_EXTERNAL_TIMESTAMP_AUTHORITY_URL_ENV,
                "http://timestamp.acs.microsoft.com",
            ),
            (
                AVC_EXTERNAL_TIMESTAMP_AUTHORITY_DID_ENV,
                "did:exo:microsoft-public-rsa-tsa",
            ),
            (
                AVC_EXTERNAL_TIMESTAMP_AUTHORITY_PUBLIC_KEY_HEX_ENV,
                empty_pin_set.as_str(),
            ),
            (
                AVC_RFC3161_TIMESTAMP_POLICY_OID_ENV,
                crate::avc_rfc3161::MICROSOFT_ARTIFACT_SIGNING_POLICY_OID,
            ),
        ])
        .unwrap_err()
        .to_string();
        assert!(empty_pin_err.contains("member 2 is empty"));
    }

    #[test]
    fn rfc3161_env_config_accepts_explicit_pinned_issuing_ca_without_leaf_pin() {
        let source = external_timestamp_source_from_pairs(vec![
            (
                AVC_EXTERNAL_TIMESTAMP_AUTHORITY_KIND_ENV,
                AVC_EXTERNAL_TIMESTAMP_AUTHORITY_KIND_RFC3161,
            ),
            (
                AVC_EXTERNAL_TIMESTAMP_AUTHORITY_URL_ENV,
                "http://timestamp.acs.microsoft.com",
            ),
            (
                AVC_EXTERNAL_TIMESTAMP_AUTHORITY_DID_ENV,
                "did:exo:microsoft-public-rsa-tsa",
            ),
            (
                AVC_RFC3161_TIMESTAMP_CA_SPKI_HEX_ENV,
                MICROSOFT_FIXTURE_CA_SPKI_HEX,
            ),
            (
                AVC_RFC3161_TIMESTAMP_POLICY_OID_ENV,
                crate::avc_rfc3161::MICROSOFT_ARTIFACT_SIGNING_POLICY_OID,
            ),
        ])
        .unwrap();

        match source {
            AvcReceiptExternalTimestampSource::Rfc3161 {
                authority_public_key_spki_der_hexes,
                issuing_ca_spki_der_hexes,
                ..
            } => {
                assert!(authority_public_key_spki_der_hexes.is_empty());
                assert_eq!(
                    issuing_ca_spki_der_hexes.as_slice(),
                    &[MICROSOFT_FIXTURE_CA_SPKI_HEX.to_owned()]
                );
            }
            _ => panic!("rfc3161 kind must construct the RFC 3161 timestamp source"),
        }
    }

    #[test]
    fn external_timestamp_source_debug_redacts_transport_clients_and_pin_material() {
        let rfc3161 = external_timestamp_source_from_pairs(vec![
            (
                AVC_EXTERNAL_TIMESTAMP_AUTHORITY_KIND_ENV,
                AVC_EXTERNAL_TIMESTAMP_AUTHORITY_KIND_RFC3161,
            ),
            (
                AVC_EXTERNAL_TIMESTAMP_AUTHORITY_URL_ENV,
                "http://timestamp.acs.microsoft.com",
            ),
            (
                AVC_EXTERNAL_TIMESTAMP_AUTHORITY_DID_ENV,
                "did:exo:microsoft-public-rsa-tsa",
            ),
            (
                AVC_RFC3161_TIMESTAMP_CA_SPKI_HEX_ENV,
                MICROSOFT_FIXTURE_CA_SPKI_HEX,
            ),
            (
                AVC_RFC3161_TIMESTAMP_POLICY_OID_ENV,
                crate::avc_rfc3161::MICROSOFT_ARTIFACT_SIGNING_POLICY_OID,
            ),
        ])
        .unwrap();
        let rfc3161_debug = format!("{rfc3161:?}");
        assert!(rfc3161_debug.contains("AvcReceiptExternalTimestampSource::Rfc3161"));
        assert!(rfc3161_debug.contains("http://timestamp.acs.microsoft.com"));
        assert!(rfc3161_debug.contains("did:exo:microsoft-public-rsa-tsa"));
        assert!(rfc3161_debug.contains(crate::avc_rfc3161::MICROSOFT_ARTIFACT_SIGNING_POLICY_OID));
        assert!(!rfc3161_debug.contains(MICROSOFT_FIXTURE_CA_SPKI_HEX));
        assert!(!rfc3161_debug.contains("client"));

        let http = external_timestamp_source_from_pairs(vec![
            (
                AVC_EXTERNAL_TIMESTAMP_AUTHORITY_URL_ENV,
                "http://127.0.0.1:3000",
            ),
            (
                AVC_EXTERNAL_TIMESTAMP_AUTHORITY_DID_ENV,
                "did:exo:timestamp-authority",
            ),
            (
                AVC_EXTERNAL_TIMESTAMP_AUTHORITY_PUBLIC_KEY_HEX_ENV,
                &timestamp_authority_keypair().public.to_string(),
            ),
        ])
        .unwrap();
        let http_debug = format!("{http:?}");
        assert!(http_debug.contains("AvcReceiptExternalTimestampSource::HttpJson"));
        assert!(http_debug.contains("http://127.0.0.1:3000"));
        assert!(http_debug.contains("did:exo:timestamp-authority"));
        assert!(!http_debug.contains(&timestamp_authority_keypair().public.to_string()));
        assert!(!http_debug.contains("client"));

        assert_eq!(
            format!("{:?}", AvcReceiptExternalTimestampSource::Unconfigured),
            "AvcReceiptExternalTimestampSource::Unconfigured"
        );

        let fixed = fixed_external_timestamp_source(Timestamp::new(1_600_000, 0));
        let fixed_debug = format!("{fixed:?}");
        assert!(fixed_debug.contains("AvcReceiptExternalTimestampSource::Fixed"));
        assert!(fixed_debug.contains("did:exo:timestamp-authority"));
        assert!(fixed_debug.contains("issued_at"));

        let fixed_rfc3161 = fixed_rfc3161_external_timestamp_source();
        let fixed_rfc3161_debug = format!("{fixed_rfc3161:?}");
        assert!(fixed_rfc3161_debug.contains("AvcReceiptExternalTimestampSource::FixedRfc3161"));
        assert!(fixed_rfc3161_debug.contains("did:exo:microsoft-public-rsa-tsa"));
        assert!(
            fixed_rfc3161_debug.contains(crate::avc_rfc3161::MICROSOFT_ARTIFACT_SIGNING_POLICY_OID)
        );
        assert!(!fixed_rfc3161_debug.contains(MICROSOFT_FIXTURE_SIGNER_SPKI_HEX));
    }

    #[test]
    fn rfc3161_env_config_rejects_missing_leaf_and_ca_trust_anchors() {
        let err = external_timestamp_source_from_pairs(vec![
            (
                AVC_EXTERNAL_TIMESTAMP_AUTHORITY_KIND_ENV,
                AVC_EXTERNAL_TIMESTAMP_AUTHORITY_KIND_RFC3161,
            ),
            (
                AVC_EXTERNAL_TIMESTAMP_AUTHORITY_URL_ENV,
                "http://timestamp.acs.microsoft.com",
            ),
            (
                AVC_EXTERNAL_TIMESTAMP_AUTHORITY_DID_ENV,
                "did:exo:microsoft-public-rsa-tsa",
            ),
            (
                AVC_RFC3161_TIMESTAMP_POLICY_OID_ENV,
                crate::avc_rfc3161::MICROSOFT_ARTIFACT_SIGNING_POLICY_OID,
            ),
        ])
        .unwrap_err()
        .to_string();

        assert!(err.contains(AVC_EXTERNAL_TIMESTAMP_AUTHORITY_PUBLIC_KEY_HEX_ENV));
        assert!(err.contains(AVC_RFC3161_TIMESTAMP_CA_SPKI_HEX_ENV));
    }

    #[test]
    fn external_timestamp_env_config_rejects_cross_protocol_and_malformed_values() {
        let json_ca_err = external_timestamp_source_from_pairs(vec![
            (
                AVC_EXTERNAL_TIMESTAMP_AUTHORITY_KIND_ENV,
                AVC_EXTERNAL_TIMESTAMP_AUTHORITY_KIND_JSON_ED25519,
            ),
            (
                AVC_EXTERNAL_TIMESTAMP_AUTHORITY_URL_ENV,
                "http://127.0.0.1:3000",
            ),
            (
                AVC_EXTERNAL_TIMESTAMP_AUTHORITY_DID_ENV,
                "did:exo:timestamp-authority",
            ),
            (
                AVC_EXTERNAL_TIMESTAMP_AUTHORITY_PUBLIC_KEY_HEX_ENV,
                &timestamp_authority_keypair().public.to_string(),
            ),
            (
                AVC_RFC3161_TIMESTAMP_CA_SPKI_HEX_ENV,
                MICROSOFT_FIXTURE_CA_SPKI_HEX,
            ),
        ])
        .unwrap_err()
        .to_string();
        assert!(json_ca_err.contains(AVC_RFC3161_TIMESTAMP_CA_SPKI_HEX_ENV));
        assert!(json_ca_err.contains(AVC_EXTERNAL_TIMESTAMP_AUTHORITY_KIND_RFC3161));

        let json_did_err = external_timestamp_source_from_pairs(vec![
            (
                AVC_EXTERNAL_TIMESTAMP_AUTHORITY_URL_ENV,
                "http://127.0.0.1:3000",
            ),
            (AVC_EXTERNAL_TIMESTAMP_AUTHORITY_DID_ENV, "not-a-did"),
            (
                AVC_EXTERNAL_TIMESTAMP_AUTHORITY_PUBLIC_KEY_HEX_ENV,
                &timestamp_authority_keypair().public.to_string(),
            ),
        ])
        .unwrap_err()
        .to_string();
        assert!(json_did_err.contains(AVC_EXTERNAL_TIMESTAMP_AUTHORITY_DID_ENV));

        let rfc3161_missing_endpoint_err = external_timestamp_source_from_pairs(vec![
            (
                AVC_EXTERNAL_TIMESTAMP_AUTHORITY_KIND_ENV,
                AVC_EXTERNAL_TIMESTAMP_AUTHORITY_KIND_RFC3161,
            ),
            (
                AVC_EXTERNAL_TIMESTAMP_AUTHORITY_DID_ENV,
                "did:exo:microsoft-public-rsa-tsa",
            ),
            (
                AVC_RFC3161_TIMESTAMP_CA_SPKI_HEX_ENV,
                MICROSOFT_FIXTURE_CA_SPKI_HEX,
            ),
            (
                AVC_RFC3161_TIMESTAMP_POLICY_OID_ENV,
                crate::avc_rfc3161::MICROSOFT_ARTIFACT_SIGNING_POLICY_OID,
            ),
        ])
        .unwrap_err()
        .to_string();
        assert!(rfc3161_missing_endpoint_err.contains(AVC_EXTERNAL_TIMESTAMP_AUTHORITY_URL_ENV));

        let rfc3161_did_err = external_timestamp_source_from_pairs(vec![
            (
                AVC_EXTERNAL_TIMESTAMP_AUTHORITY_KIND_ENV,
                AVC_EXTERNAL_TIMESTAMP_AUTHORITY_KIND_RFC3161,
            ),
            (
                AVC_EXTERNAL_TIMESTAMP_AUTHORITY_URL_ENV,
                "http://timestamp.acs.microsoft.com",
            ),
            (AVC_EXTERNAL_TIMESTAMP_AUTHORITY_DID_ENV, "not-a-did"),
            (
                AVC_RFC3161_TIMESTAMP_CA_SPKI_HEX_ENV,
                MICROSOFT_FIXTURE_CA_SPKI_HEX,
            ),
            (
                AVC_RFC3161_TIMESTAMP_POLICY_OID_ENV,
                crate::avc_rfc3161::MICROSOFT_ARTIFACT_SIGNING_POLICY_OID,
            ),
        ])
        .unwrap_err()
        .to_string();
        assert!(rfc3161_did_err.contains(AVC_EXTERNAL_TIMESTAMP_AUTHORITY_DID_ENV));

        let unknown_kind_err = external_timestamp_source_from_pairs(vec![(
            AVC_EXTERNAL_TIMESTAMP_AUTHORITY_KIND_ENV,
            "not-a-supported-kind",
        )])
        .unwrap_err()
        .to_string();
        assert!(unknown_kind_err.contains(AVC_EXTERNAL_TIMESTAMP_AUTHORITY_KIND_JSON_ED25519));
        assert!(unknown_kind_err.contains(AVC_EXTERNAL_TIMESTAMP_AUTHORITY_KIND_RFC3161));
    }

    #[test]
    fn json_ed25519_env_config_remains_backward_compatible_without_kind() {
        let source = external_timestamp_source_from_pairs(vec![
            (
                AVC_EXTERNAL_TIMESTAMP_AUTHORITY_URL_ENV,
                "http://127.0.0.1:3000",
            ),
            (
                AVC_EXTERNAL_TIMESTAMP_AUTHORITY_DID_ENV,
                "did:exo:timestamp-authority",
            ),
            (
                AVC_EXTERNAL_TIMESTAMP_AUTHORITY_PUBLIC_KEY_HEX_ENV,
                &timestamp_authority_keypair().public.to_string(),
            ),
        ])
        .unwrap();

        match source {
            AvcReceiptExternalTimestampSource::HttpJson { .. } => {}
            _ => panic!("missing kind must preserve the legacy JSON Ed25519 adapter"),
        }
    }

    #[test]
    fn router_uses_blocking_store_access() {
        let source = include_str!("avc.rs");
        let production = source
            .split("\n// ---------------------------------------------------------------------------\n// Tests")
            .next()
            .unwrap();
        assert!(
            production.contains("tokio::task::spawn_blocking"),
            "AVC handlers must isolate synchronous registry access from Tokio workers"
        );
        assert!(
            production.contains("DefaultBodyLimit::max(MAX_AVC_API_BODY_BYTES)"),
            "AVC router must cap request body size locally"
        );
        assert!(
            production.contains("ConcurrencyLimitLayer::new(MAX_AVC_API_CONCURRENT_REQUESTS)"),
            "AVC router must apply local request admission control"
        );
    }

    #[test]
    fn lynk_request_rejection_logs_never_interpolate_untrusted_values_or_keys() {
        let source = include_str!("avc.rs");
        let production = source
            .split("\n// ---------------------------------------------------------------------------\n// Tests")
            .next()
            .unwrap();
        let unknown_field_guard = production
            .split("fn reject_unknown_lynk_request_fields(")
            .nth(1)
            .and_then(|section| section.split("fn avc_protocol_info(").next())
            .expect("LYNK unknown-field guard must be present");
        let receipt_handler = production
            .split("async fn handle_llm_usage_emit_receipt(")
            .nth(1)
            .and_then(|section| section.split("let typed_request_shape").next())
            .expect("LYNK receipt handler must be present");

        assert!(
            !unknown_field_guard.contains("field = %format!"),
            "unknown attacker-controlled JSON keys must not be copied into logs"
        );
        assert!(
            !receipt_handler.contains("tracing::warn!(%error"),
            "serde errors can echo attacker-controlled scalar values and must not enter logs"
        );
        assert!(
            unknown_field_guard.contains("tracing::warn!(\"rejected unknown LYNK request field\")")
                && receipt_handler
                    .contains("tracing::warn!(\"rejected malformed LYNK receipt request\")"),
            "LYNK request rejection must retain stable operator-visible warning classes"
        );
    }

    #[test]
    fn durable_registry_prefers_postgres_and_keeps_file_fallback() {
        let source = include_str!("avc.rs");
        let production = source
            .split("\n// ---------------------------------------------------------------------------\n// Tests")
            .next()
            .unwrap();
        assert!(
            production.contains("database_pool: Option<PgPool>"),
            "AVC durable registry must accept the existing gateway Postgres pool"
        );
        assert!(
            production.contains("AvcRegistryDurability::Postgres(pool.clone())"),
            "AVC durable registry must persist to Postgres when DATABASE_URL is configured"
        );
        assert!(
            production.contains("configured_external_timestamp_source_from_env()?"),
            "AVC runtime receipt emission must load the external timestamp authority from explicit environment configuration"
        );
        assert!(
            production.contains("validate_external_timestamp_proof(")
                && production.contains("AVC_RECEIPT_EVIDENCE_SUBJECT_DOMAIN"),
            "AVC production receipt timestamps must verify a signed external evidence-subject proof"
        );
        assert!(
            !production.contains("SystemTime::now") && !production.contains("Instant::now"),
            "AVC production receipt emission must not read Rust system time directly"
        );
        assert!(
            production.contains("pg_advisory_xact_lock"),
            "AVC Postgres mutations must use a database transaction lock"
        );
        assert!(
            production.contains("load_postgres_durable_registry_in_transaction"),
            "AVC Postgres mutations must reload current durable state inside the lock"
        );
        assert!(
            production.contains(".apply_durable_state(fresh_registry.durable_state())"),
            "AVC Postgres reload must merge durable records without wiping trust anchors"
        );
        assert!(
            !production.contains("*guard = fresh_registry"),
            "AVC Postgres reload must not replace the full registry and drop startup trust anchors"
        );
        assert!(
            production.contains("load_postgres_durable_registry_or_import_file"),
            "AVC startup must import any existing file-backed state into Postgres"
        );
        let file_fallback = production
            .split("None => {")
            .nth(1)
            .and_then(|section| section.split("Ok(Self").next())
            .expect("AVC file fallback branch present");
        assert!(
            file_fallback.contains("tracing::warn!"),
            "AVC file fallback startup must warn operators that Postgres durability is unavailable"
        );
        assert!(
            production.contains("AvcRegistryDurability::File"),
            "AVC durable registry must keep a no-DATABASE_URL file fallback for local nodes"
        );
    }

    // -----------------------------------------------------------------------
    // VCG-006a RED — #735 Postgres durability requirement is inert
    // -----------------------------------------------------------------------
    //
    // `avc_require_postgres_durability_from_env()` is parsed at
    // `main.rs:514` but its `bool` result is discarded — the flag never
    // reaches `AvcApiState::with_durable_registry`, so a deployment that sets
    // `EXO_AVC_REQUIRE_POSTGRES_DURABILITY=true` without `DATABASE_URL`
    // silently falls back to the local file-backed registry instead of
    // failing closed at startup.
    //
    // This test is COMPILE-RED today: `with_durable_registry` has no
    // parameter through which to express "Postgres durability is required."
    // The fix must thread a `require_postgres_durability: bool` (or
    // equivalent) into `with_durable_registry`'s signature so that
    // `database_pool: None` plus `require_postgres_durability: true` returns
    // `Err` instead of constructing a file-backed registry. Until that
    // parameter exists, this call site fails to compile — that compile
    // failure IS the red evidence for #735.
    #[tokio::test]
    async fn avc_startup_fails_closed_when_durability_required_without_pool() {
        let dir = tempfile::tempdir().expect("temp data dir");
        let signer: AvcReceiptSigner = Arc::new(|payload: &[u8]| validator_keypair().sign(payload));

        let result = AvcApiState::with_durable_registry(
            dir.path(),
            validator_did(),
            signer,
            None, // database_pool
            None, // finality_store
            true, // require_postgres_durability — parameter does not exist yet
        )
        .await;

        assert!(
            result.is_err(),
            "startup must fail closed when Postgres durability is required but no database pool is configured"
        );
    }

    // -----------------------------------------------------------------------
    // VCG-006a RED — #737 subject-signed /receipts/emit blocked by admin bearer gate
    // -----------------------------------------------------------------------
    //
    // `handle_emit_receipt` already fully verifies the subject's Ed25519
    // signature over the requested action (see
    // `verify_subject_action_signature` calls at ~2282 and ~2304). The gap is
    // purely in the router wiring: `main.rs:1127-1136` merges `avc_router`
    // into `extra_router` and layers `auth::require_bearer_on_writes`
    // uniformly over the whole merged router with no carve-out for
    // subject-signed AVC writes — unlike the existing
    // `is_zerodentity_local_signed_write` carve-out for 0dentity attest/delete.
    //
    // These tests build the SAME middleware stack production uses (avc_router
    // wrapped in `require_bearer_on_writes`, not a bare handler call) so they
    // prove something about the wired stack, not just the handler in
    // isolation.
    fn avc_router_with_bearer_gate(state: Arc<AvcApiState>) -> Router {
        let auth = crate::auth::BearerAuth::from_bearer("vcg-006a-admin-token");
        let scoped_auth =
            crate::auth::ScopedBearerAuth::livesafe_public_adapter_output_authorization(
                zeroize::Zeroizing::new("livesafe-public-output-scoped-token".to_string()),
            );
        avc_router(state).layer(axum::middleware::from_fn(move |req, next| {
            let auth = auth.clone();
            let scoped_auth = scoped_auth.clone();
            crate::auth::require_bearer_on_writes_with_scoped_bearers(auth, scoped_auth, req, next)
        }))
    }

    #[tokio::test]
    async fn avc_receipts_emit_accepts_subject_signature_without_bearer() {
        let state = fresh_state();
        let credential = baseline_credential();
        state
            .registry
            .lock()
            .unwrap()
            .put_credential(credential.clone())
            .unwrap();
        let request = AvcValidationRequest {
            credential,
            action: Some(baseline_action(Did::new("did:exo:agent").unwrap())),
            now: Timestamp::new(1_500_000, 0),
        };
        let body = serde_json::to_vec(&EmitReceiptRequest {
            subject_signature: sign_action(&request, &subject_keypair()),
            validation: request,
            subject_public_key: None,
        })
        .unwrap();

        let app = avc_router_with_bearer_gate(Arc::clone(&state));
        let response = app
            .oneshot(
                // Deliberately NO Authorization header — only a valid subject
                // Ed25519 signature over the action authorizes this write.
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/avc/receipts/emit")
                    .header("content-type", "application/json")
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(
            response.status(),
            StatusCode::OK,
            "a request bearing a valid subject Ed25519 signature over the action must be \
             admitted through the production require_bearer_on_writes gate without an admin \
             bearer token, mirroring the existing is_zerodentity_local_signed_write carve-out"
        );
        assert_eq!(state.registry.lock().unwrap().receipt_count(), 1);
    }

    #[tokio::test]
    async fn avc_receipts_emit_lynk_accepts_subject_signature_without_bearer() {
        let state = fresh_state();
        let credential = lynk_credential();
        state
            .registry
            .lock()
            .unwrap()
            .put_credential(credential.clone())
            .unwrap();
        let request = lynk_emit_request_for_evidence(
            credential,
            lynk_usage_evidence(LlmUsageCustodyMode::ReceiptMinimized),
        );

        let app = avc_router_with_bearer_gate(Arc::clone(&state));
        let response = post_lynk_emit_request(app, &request).await;

        assert_eq!(
            response.status(),
            StatusCode::OK,
            "a LYNK receipt request with a genuine subject signature must be admitted through \
             the production bearer gate without an admin bearer token"
        );
        assert_eq!(state.registry.lock().unwrap().receipt_count(), 1);
    }

    #[tokio::test]
    async fn avc_receipts_emit_still_rejects_unsigned_without_bearer() {
        let state = fresh_state();
        let credential = baseline_credential();
        state
            .registry
            .lock()
            .unwrap()
            .put_credential(credential.clone())
            .unwrap();
        let request = AvcValidationRequest {
            credential,
            action: Some(baseline_action(Did::new("did:exo:agent").unwrap())),
            now: Timestamp::new(1_500_000, 0),
        };
        // No genuine subject signature (empty signature, no admin bearer
        // token) — this must NOT be admitted. Proves the carve-out only
        // exempts genuinely subject-signed emits and never opens an
        // unauthenticated hole.
        let body = serde_json::to_vec(&EmitReceiptRequest {
            subject_signature: Signature::empty(),
            validation: request,
            subject_public_key: None,
        })
        .unwrap();

        let app = avc_router_with_bearer_gate(Arc::clone(&state));
        let response = app
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/avc/receipts/emit")
                    .header("content-type", "application/json")
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(
            response.status(),
            StatusCode::UNAUTHORIZED,
            "an unsigned write with no admin bearer token must still be rejected by the \
             production require_bearer_on_writes gate"
        );
        assert_eq!(state.registry.lock().unwrap().receipt_count(), 0);
    }

    #[tokio::test]
    async fn avc_receipts_emit_lynk_still_rejects_unsigned_without_bearer() {
        let state = fresh_state();
        let credential = lynk_credential();
        state
            .registry
            .lock()
            .unwrap()
            .put_credential(credential.clone())
            .unwrap();
        let mut request = lynk_emit_request_for_evidence(
            credential,
            lynk_usage_evidence(LlmUsageCustodyMode::ReceiptMinimized),
        );
        request.subject_signature = Signature::empty();

        let app = avc_router_with_bearer_gate(Arc::clone(&state));
        let response = post_lynk_emit_request(app, &request).await;

        assert_eq!(
            response.status(),
            StatusCode::UNAUTHORIZED,
            "a LYNK receipt request with no admin bearer and no genuine subject signature must \
             stay outside the carve-out"
        );
        assert_eq!(state.registry.lock().unwrap().receipt_count(), 0);
    }

    async fn post_allow_emit(
        state: &Arc<AvcApiState>,
        credential: &AutonomousVolitionCredential,
        action_id: Hash256,
    ) -> (StatusCode, String) {
        let mut action = baseline_action(Did::new("did:exo:agent").unwrap());
        action.action_id = action_id;
        let request = AvcValidationRequest {
            credential: credential.clone(),
            action: Some(action),
            now: Timestamp::new(1_500_000, 0),
        };
        let body = serde_json::to_vec(&EmitReceiptRequest {
            validation: request.clone(),
            subject_signature: sign_action(&request, &subject_keypair()),
            subject_public_key: None,
        })
        .unwrap();
        let response = avc_router(Arc::clone(state))
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/avc/receipts/emit")
                    .header("content-type", "application/json")
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = response.status();
        let bytes = read_body(response).await;
        (status, String::from_utf8(bytes).unwrap())
    }

    fn open_finality_store(dir: &FsPath) -> Arc<Mutex<crate::store::SqliteDagStore>> {
        Arc::new(Mutex::new(crate::store::SqliteDagStore::open(dir).unwrap()))
    }

    fn finality_height(store: &Arc<Mutex<crate::store::SqliteDagStore>>) -> u64 {
        store.lock().unwrap().committed_height_value().unwrap()
    }

    #[tokio::test]
    async fn receipt_emit_anchor_failure_returns_no_allow_and_retry_anchors() {
        let dir = tempfile::tempdir().unwrap();
        let store = open_finality_store(dir.path());
        let state = fresh_state_with_finality_store(Arc::clone(&store));
        let credential = baseline_credential();
        state
            .registry
            .lock()
            .unwrap()
            .put_credential(credential.clone())
            .unwrap();
        state
            .finality_anchor_faults_remaining
            .store(1, std::sync::atomic::Ordering::SeqCst);
        let action_id = Hash256::from_bytes([0x55; 32]);

        let (status, body) = post_allow_emit(&state, &credential, action_id).await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
        assert!(!body.contains("Allow"), "{body}");
        assert_eq!(state.registry.lock().unwrap().receipt_count(), 0);
        assert_eq!(finality_height(&store), 0);

        let (status, body) = post_allow_emit(&state, &credential, action_id).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert!(body.contains("Allow"));
        assert_eq!(state.registry.lock().unwrap().receipt_count(), 1);
        assert_eq!(finality_height(&store), 1);
    }

    #[tokio::test]
    async fn receipt_emit_failed_reanchor_removes_stored_allow() {
        let dir = tempfile::tempdir().unwrap();
        let store = open_finality_store(dir.path());
        let state = fresh_state_with_finality_store(Arc::clone(&store));
        let credential = baseline_credential();
        state
            .registry
            .lock()
            .unwrap()
            .put_credential(credential.clone())
            .unwrap();
        let action_id = Hash256::from_bytes([0x56; 32]);
        let (status, body) = post_allow_emit(&state, &credential, action_id).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(finality_height(&store), 1);

        let mut state = Arc::into_inner(state).unwrap();
        let replacement_dir = tempfile::tempdir().unwrap();
        let replacement = open_finality_store(replacement_dir.path());
        state.finality_store = Some(Arc::clone(&replacement));
        state
            .finality_anchor_faults_remaining
            .store(1, std::sync::atomic::Ordering::SeqCst);
        let state = Arc::new(state);

        let (status, body) = post_allow_emit(&state, &credential, action_id).await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
        assert!(!body.contains("Allow"), "{body}");
        assert_eq!(state.registry.lock().unwrap().receipt_count(), 0);
        assert_eq!(finality_height(&replacement), 0);

        let (status, body) = post_allow_emit(&state, &credential, action_id).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(state.registry.lock().unwrap().receipt_count(), 1);
        assert_eq!(finality_height(&replacement), 1);
    }

    #[tokio::test]
    async fn receipt_emit_registry_persist_failure_leaves_anchor_without_allow_file() {
        let dir = tempfile::tempdir().unwrap();
        let (state, store) = durable_finality_state(dir.path()).await;
        let credential = baseline_credential();
        state
            .registry
            .lock()
            .unwrap()
            .put_credential(credential.clone())
            .unwrap();
        block_registry_persist(dir.path());

        let (status, body) =
            post_allow_emit(&state, &credential, Hash256::from_bytes([0x57; 32])).await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
        assert!(body.contains("AVC registry persistence failed"), "{body}");
        assert!(!body.contains("Allow"), "{body}");
        assert_eq!(state.registry.lock().unwrap().receipt_count(), 0);
        assert_eq!(finality_height(&store), 1);
        assert!(
            load_file_durable_registry(&dir.path().join(AVC_REGISTRY_DURABLE_STATE_FILE)).is_err()
        );
    }

    #[tokio::test]
    async fn durable_receipt_emit_fails_closed_when_finality_store_is_missing() {
        let dir = tempfile::tempdir().unwrap();
        let state = fresh_durable_state(dir.path()).await;
        let credential = baseline_credential();
        state
            .registry
            .lock()
            .unwrap()
            .put_credential(credential.clone())
            .unwrap();

        let (status, body) =
            post_allow_emit(&state, &credential, Hash256::from_bytes([0x58; 32])).await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
        assert!(
            body.contains("AVC EXOCHAIN finality store is not configured"),
            "{body}"
        );
        assert!(!body.contains("Allow"), "{body}");
        assert_eq!(state.registry.lock().unwrap().receipt_count(), 0);
    }

    #[tokio::test]
    async fn get_unanchored_allow_returns_503_and_retry_anchors() {
        let dir = tempfile::tempdir().unwrap();
        let store = open_finality_store(dir.path());
        let state = fresh_state_with_finality_store(Arc::clone(&store));
        let credential = baseline_credential();
        state
            .registry
            .lock()
            .unwrap()
            .put_credential(credential.clone())
            .unwrap();
        let (status, body) =
            post_allow_emit(&state, &credential, Hash256::from_bytes([0x59; 32])).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let emitted: EmitReceiptResponse = serde_json::from_str(&body).unwrap();
        let node_hash = exochain_finality_node_hash(&emitted.receipt).unwrap();
        store
            .lock()
            .unwrap()
            .forget_committed_hash_for_test(&node_hash)
            .unwrap();

        let response = avc_router(Arc::clone(&state))
            .oneshot(
                Request::builder()
                    .uri(format!(
                        "/api/v1/avc/receipts/{}",
                        emitted.receipt.receipt_id
                    ))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        let body = String::from_utf8(read_body(response).await).unwrap();
        assert!(body.contains("AVC Allow receipt is not anchored"), "{body}");

        let (status, body) =
            post_allow_emit(&state, &credential, Hash256::from_bytes([0x59; 32])).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(state.registry.lock().unwrap().receipt_count(), 1);
        assert_eq!(finality_height(&store), 1);
        let response = avc_router(Arc::clone(&state))
            .oneshot(
                Request::builder()
                    .uri(format!(
                        "/api/v1/avc/receipts/{}",
                        emitted.receipt.receipt_id
                    ))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn list_receipts_skips_unanchored_allow_inside_the_limit() {
        let dir = tempfile::tempdir().unwrap();
        let store = open_finality_store(dir.path());
        let state = fresh_state_with_finality_store(Arc::clone(&store));
        let credential = baseline_credential();
        state
            .registry
            .lock()
            .unwrap()
            .put_credential(credential.clone())
            .unwrap();
        let (status, body) =
            post_allow_emit(&state, &credential, Hash256::from_bytes([0x61; 32])).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let anchored: EmitReceiptResponse = serde_json::from_str(&body).unwrap();
        let mut hidden = None;
        for salt in 1u8..64 {
            let mut bytes = [0x62; 32];
            bytes[0] = salt;
            let (status, body) =
                post_allow_emit(&state, &credential, Hash256::from_bytes(bytes)).await;
            assert_eq!(status, StatusCode::OK, "{body}");
            let parsed: EmitReceiptResponse = serde_json::from_str(&body).unwrap();
            if parsed.receipt.receipt_id < anchored.receipt.receipt_id {
                hidden = Some(parsed);
                break;
            }
        }
        let hidden = hidden.expect("an earlier receipt id");
        let hidden_hash = exochain_finality_node_hash(&hidden.receipt).unwrap();
        store
            .lock()
            .unwrap()
            .forget_committed_hash_for_test(&hidden_hash)
            .unwrap();

        let response = avc_router(Arc::clone(&state))
            .oneshot(
                Request::builder()
                    .uri("/api/v1/avc/receipts?actor=did:exo:agent&limit=1")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let listed: ListAvcReceiptsResponse =
            serde_json::from_slice(&read_body(response).await).unwrap();
        assert_eq!(listed.receipts.len(), 1);
        assert_eq!(listed.receipts[0].receipt_id, anchored.receipt.receipt_id);
    }

    #[tokio::test]
    async fn allow_anchor_stays_bound_to_the_receipt_validator_did() {
        let dir = tempfile::tempdir().unwrap();
        let store = open_finality_store(dir.path());
        let state = fresh_state_with_finality_store(Arc::clone(&store));
        let credential = baseline_credential();
        state
            .registry
            .lock()
            .unwrap()
            .put_credential(credential.clone())
            .unwrap();
        let (status, body) =
            post_allow_emit(&state, &credential, Hash256::from_bytes([0x63; 32])).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let emitted: EmitReceiptResponse = serde_json::from_str(&body).unwrap();
        let original_did = emitted.receipt.validator_did.clone();
        assert!(emitted.action_response_attestation.is_some());
        let node_hash = exochain_finality_node_hash(&emitted.receipt).unwrap();

        let mut state = Arc::into_inner(state).unwrap();
        state.validator_did = Did::new("did:exo:other-validator").unwrap();
        let state = Arc::new(state);

        let response = avc_router(Arc::clone(&state))
            .oneshot(
                Request::builder()
                    .uri(format!(
                        "/api/v1/avc/receipts/{}",
                        emitted.receipt.receipt_id
                    ))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let (status, body) =
            post_allow_emit(&state, &credential, Hash256::from_bytes([0x63; 32])).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let replayed: EmitReceiptResponse = serde_json::from_str(&body).unwrap();
        assert!(replayed.action_response_attestation.is_none());
        assert_eq!(replayed.receipt, emitted.receipt);
        assert_eq!(
            replayed.exochain_finality_hash,
            emitted.exochain_finality_hash
        );
        assert_eq!(finality_height(&store), 1);
        let node = store
            .lock()
            .unwrap()
            .get_sync(&node_hash)
            .unwrap()
            .expect("original anchor");
        assert_eq!(node.creator_did, original_did);
        assert_eq!(emitted.receipt.validator_did, original_did);
    }

    #[tokio::test]
    async fn public_output_anchor_failure_stores_no_allow() {
        let dir = tempfile::tempdir().unwrap();
        let store = open_finality_store(dir.path());
        let state = fresh_state_with_finality_store(Arc::clone(&store));
        state
            .finality_anchor_faults_remaining
            .store(1, std::sync::atomic::Ordering::SeqCst);
        let evidence_hash = Hash256::from_bytes([0x71; 32]);
        let credential_id =
            store_livesafe_public_output_credential_for_evidence(&state, evidence_hash);
        let request = public_output_authorization_request(
            credential_id,
            "public-output-anchor-fault",
            evidence_hash,
            exo_avc::LIVESAFE_PUBLIC_ADAPTER_OUTPUT_AUTHORIZATION_AUDIENCE,
        );
        let response = post_public_output_authorization(
            avc_router_with_bearer_gate(Arc::clone(&state)),
            request,
            Some("vcg-006a-admin-token"),
        )
        .await;
        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let body = String::from_utf8(read_body(response).await).unwrap();
        assert!(!body.contains("Allow"), "{body}");
        assert_eq!(state.registry.lock().unwrap().receipt_count(), 0);
        assert_eq!(finality_height(&store), 0);
    }

    #[tokio::test]
    async fn public_output_required_timestamp_anchors_with_external_proof() {
        let dir = tempfile::tempdir().unwrap();
        let store = open_finality_store(dir.path());
        let signer: AvcReceiptSigner = Arc::new(|payload: &[u8]| validator_keypair().sign(payload));
        let mut state = AvcApiState::new_with_external_timestamp_source_and_finality_store(
            validator_did(),
            signer,
            fixed_external_timestamp_source(Timestamp::new(1_600_000, 0)),
            Some(Arc::clone(&store)),
        );
        state.require_external_timestamp = true;
        seed_avc_trust_keys(&state);
        let state = Arc::new(state);
        let evidence_hash = Hash256::from_bytes([0x72; 32]);
        let credential_id =
            store_livesafe_public_output_credential_for_evidence(&state, evidence_hash);
        let request = public_output_authorization_request(
            credential_id,
            "public-output-anchored-tsa",
            evidence_hash,
            exo_avc::LIVESAFE_PUBLIC_ADAPTER_OUTPUT_AUTHORIZATION_AUDIENCE,
        );
        let response = post_public_output_authorization(
            avc_router_with_bearer_gate(Arc::clone(&state)),
            request,
            Some("vcg-006a-admin-token"),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let envelope: exo_avc::LivesafePublicAdapterOutputAuthorizationEnvelope =
            serde_json::from_slice(&read_body(response).await).unwrap();
        let receipt = state
            .registry
            .lock()
            .unwrap()
            .get_receipt(&envelope.proof.receipt_id)
            .unwrap();
        assert!(receipt.external_timestamp_proof.is_some());
        assert_eq!(
            receipt.timestamp_provenance,
            Some(AvcReceiptTimestampProvenance::ExternalTimestampAuthority)
        );
        assert_eq!(state.registry.lock().unwrap().receipt_count(), 1);
        assert_eq!(finality_height(&store), 1);
    }

    #[tokio::test]
    async fn lynk_allow_anchor_failure_stores_no_receipt() {
        let dir = tempfile::tempdir().unwrap();
        let store = open_finality_store(dir.path());
        let state = fresh_state_with_finality_store(Arc::clone(&store));
        let credential = lynk_credential();
        state
            .registry
            .lock()
            .unwrap()
            .put_credential(credential.clone())
            .unwrap();
        state
            .finality_anchor_faults_remaining
            .store(1, std::sync::atomic::Ordering::SeqCst);
        let request = lynk_emit_request_for_evidence(
            credential,
            lynk_usage_evidence(LlmUsageCustodyMode::ReceiptMinimized),
        );
        let response = post_lynk_emit_request(avc_router(Arc::clone(&state)), &request).await;
        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let body = String::from_utf8(read_body(response).await).unwrap();
        assert!(!body.contains("Allow"), "{body}");
        assert_eq!(state.registry.lock().unwrap().receipt_count(), 0);
        assert_eq!(finality_height(&store), 0);

        let response = post_lynk_emit_request(avc_router(Arc::clone(&state)), &request).await;
        assert_eq!(response.status(), StatusCode::OK);
        let body = String::from_utf8(read_body(response).await).unwrap();
        assert!(body.contains("lynk_response_attestation"), "{body}");
        assert_eq!(state.registry.lock().unwrap().receipt_count(), 1);
        assert_eq!(finality_height(&store), 1);
    }

    #[tokio::test]
    async fn lynk_allow_attestation_failure_stores_no_receipt() {
        let dir = tempfile::tempdir().unwrap();
        let store = open_finality_store(dir.path());
        let state = fresh_state_with_finality_store(Arc::clone(&store));
        let credential = lynk_credential();
        state
            .registry
            .lock()
            .unwrap()
            .put_credential(credential.clone())
            .unwrap();
        state
            .lynk_response_attestation_faults_remaining
            .store(1, std::sync::atomic::Ordering::SeqCst);
        let request = lynk_emit_request_for_evidence(
            credential,
            lynk_usage_evidence(LlmUsageCustodyMode::ReceiptMinimized),
        );
        let response = post_lynk_emit_request(avc_router(Arc::clone(&state)), &request).await;
        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let body = String::from_utf8(read_body(response).await).unwrap();
        assert!(!body.contains("Allow"), "{body}");
        assert_eq!(state.registry.lock().unwrap().receipt_count(), 0);
        assert_eq!(finality_height(&store), 0);

        let response = post_lynk_emit_request(avc_router(Arc::clone(&state)), &request).await;
        assert_eq!(response.status(), StatusCode::OK);
        let body = String::from_utf8(read_body(response).await).unwrap();
        assert!(body.contains("lynk_response_attestation"), "{body}");
        assert_eq!(state.registry.lock().unwrap().receipt_count(), 1);
        assert_eq!(finality_height(&store), 1);
    }

    fn durable_receipt_count(dir: &FsPath) -> usize {
        load_file_durable_registry(&dir.join(AVC_REGISTRY_DURABLE_STATE_FILE))
            .map(|registry| registry.receipt_count())
            .unwrap_or(0)
    }

    #[tokio::test]
    async fn registry_file_stays_previous_until_sqlite_anchor_commit() {
        let dir = tempfile::tempdir().unwrap();
        let (state, store) = durable_finality_state(dir.path()).await;
        let credential = baseline_credential();
        state
            .registry
            .lock()
            .unwrap()
            .put_credential(credential.clone())
            .unwrap();
        let observed = Arc::new(AtomicUsize::new(usize::MAX));
        {
            let observed = Arc::clone(&observed);
            let path = dir.path().join(AVC_REGISTRY_DURABLE_STATE_FILE);
            store
                .lock()
                .unwrap()
                .set_before_anchor_commit_for_test(Some(Arc::new(move || {
                    let count = load_file_durable_registry(&path)
                        .map(|registry| registry.receipt_count())
                        .unwrap_or(0);
                    observed.store(count, Ordering::SeqCst);
                })));
        }

        let (status, body) =
            post_allow_emit(&state, &credential, Hash256::from_bytes([0x81; 32])).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(
            observed.load(Ordering::SeqCst),
            0,
            "the durable registry file must not contain the new Allow before the anchor COMMIT"
        );
        assert_eq!(finality_height(&store), 1);
        assert_eq!(durable_receipt_count(dir.path()), 1);
        assert_eq!(state.registry.lock().unwrap().receipt_count(), 1);
    }

    #[tokio::test]
    async fn failed_sqlite_anchor_commit_restores_the_previous_registry_file() {
        let dir = tempfile::tempdir().unwrap();
        let (state, store) = durable_finality_state(dir.path()).await;
        let credential = baseline_credential();
        state
            .registry
            .lock()
            .unwrap()
            .put_credential(credential.clone())
            .unwrap();
        let (status, body) =
            post_allow_emit(&state, &credential, Hash256::from_bytes([0x82; 32])).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(durable_receipt_count(dir.path()), 1);
        assert_eq!(finality_height(&store), 1);
        store.lock().unwrap().fail_next_anchor_commit_for_test();

        let (status, body) =
            post_allow_emit(&state, &credential, Hash256::from_bytes([0x83; 32])).await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
        assert!(!body.contains("Allow"), "{body}");
        assert_eq!(state.registry.lock().unwrap().receipt_count(), 1);
        assert_eq!(durable_receipt_count(dir.path()), 1);
        assert_eq!(finality_height(&store), 1);
        let loaded =
            load_file_durable_registry(&dir.path().join(AVC_REGISTRY_DURABLE_STATE_FILE)).unwrap();
        assert!(
            loaded
                .get_receipt_by_action_id(&Hash256::from_bytes([0x83; 32]))
                .is_none()
        );
    }

    #[tokio::test]
    async fn nonterminal_unanchored_allow_is_reanchored_in_place() {
        let dir = tempfile::tempdir().unwrap();
        let store = open_finality_store(dir.path());
        let state = fresh_state_with_finality_store(Arc::clone(&store));
        let credential = baseline_credential();
        state
            .registry
            .lock()
            .unwrap()
            .put_credential(credential.clone())
            .unwrap();
        for action_id in [
            Hash256::from_bytes([0x91; 32]),
            Hash256::from_bytes([0x92; 32]),
            Hash256::from_bytes([0x93; 32]),
        ] {
            let (status, body) = post_allow_emit(&state, &credential, action_id).await;
            assert_eq!(status, StatusCode::OK, "{body}");
        }
        let head_id = state.registry.lock().unwrap().receipt_chain_head().unwrap();
        let middle_id = state
            .registry
            .lock()
            .unwrap()
            .get_receipt(&head_id)
            .unwrap()
            .previous_receipt_hash
            .unwrap();
        let middle = state
            .registry
            .lock()
            .unwrap()
            .get_receipt(&middle_id)
            .unwrap();
        assert_ne!(middle.receipt_id, head_id);
        assert!(middle.previous_receipt_hash.is_some());
        let middle_action = middle.action_id.unwrap();
        let middle_node = exochain_finality_node_hash(&middle).unwrap();
        store
            .lock()
            .unwrap()
            .forget_committed_hash_for_test(&middle_node)
            .unwrap();

        let (status, body) = post_allow_emit(&state, &credential, middle_action).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let reanchored: EmitReceiptResponse = serde_json::from_str(&body).unwrap();
        assert_eq!(reanchored.receipt.receipt_id, middle_id);
        assert_eq!(state.registry.lock().unwrap().receipt_count(), 3);
        assert_eq!(
            state.registry.lock().unwrap().receipt_chain_head(),
            Some(head_id)
        );
        assert_eq!(finality_height(&store), 4);
        let response = avc_router(Arc::clone(&state))
            .oneshot(
                Request::builder()
                    .uri(format!("/api/v1/avc/receipts/{middle_id}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        store
            .lock()
            .unwrap()
            .forget_committed_hash_for_test(&middle_node)
            .unwrap();
        state
            .finality_anchor_faults_remaining
            .store(1, Ordering::SeqCst);
        let (status, body) = post_allow_emit(&state, &credential, middle_action).await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
        assert!(!body.contains("Allow"), "{body}");
        assert_eq!(state.registry.lock().unwrap().receipt_count(), 3);
        assert_eq!(
            state.registry.lock().unwrap().receipt_chain_head(),
            Some(head_id)
        );
        assert!(
            state
                .registry
                .lock()
                .unwrap()
                .get_receipt(&middle_id)
                .is_some()
        );
        assert_eq!(finality_height(&store), 3);
        let response = avc_router(Arc::clone(&state))
            .oneshot(
                Request::builder()
                    .uri(format!("/api/v1/avc/receipts/{middle_id}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        let response = avc_router(Arc::clone(&state))
            .oneshot(
                Request::builder()
                    .uri("/api/v1/avc/receipts?actor=did:exo:agent&limit=10")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let listed: ListAvcReceiptsResponse =
            serde_json::from_slice(&read_body(response).await).unwrap();
        assert_eq!(listed.receipts.len(), 2);
        assert!(
            listed
                .receipts
                .iter()
                .all(|receipt| receipt.receipt_id != middle_id)
        );
    }

    #[tokio::test]
    async fn allow_anchor_commits_on_the_shared_postgres_pool() {
        if std::env::var("EXO_TEST_AVC_POSTGRES_DURABILITY")
            .ok()
            .as_deref()
            != Some("1")
        {
            return;
        }
        let database_url = std::env::var("DATABASE_URL").expect("DATABASE_URL");
        let migrated = exo_gateway::db::init_pool(&database_url)
            .await
            .expect("migrated disposable Postgres pool");
        clear_postgres_avc_registry_state(&migrated).await.unwrap();
        let connect_options: sqlx::postgres::PgConnectOptions =
            database_url.parse().expect("DATABASE_URL");
        let connect_options = connect_options.options([("search_path", "dagdb,public".to_owned())]);
        let pool = sqlx::postgres::PgPoolOptions::new()
            .max_connections(1)
            .acquire_timeout(std::time::Duration::from_secs(2))
            .connect_with(connect_options)
            .await
            .expect("single-connection Postgres pool");
        let height_pool = pool.clone();
        let store = crate::store::DagDbNodeStore::open(
            pool.clone(),
            "dag_db-local".into(),
            "dag_db".into(),
        )
        .await
        .unwrap();
        let finality = Arc::new(Mutex::new(store));
        let dir = tempfile::tempdir().unwrap();
        let signer: AvcReceiptSigner = Arc::new(|payload: &[u8]| validator_keypair().sign(payload));
        let mut state = AvcApiState::with_durable_registry(
            dir.path(),
            validator_did(),
            signer,
            Some(pool),
            Some(finality),
            false,
        )
        .await
        .unwrap();
        state.external_timestamp_source =
            fixed_external_timestamp_source(Timestamp::new(1_600_000, 0));
        seed_avc_trust_keys(&state);
        let state = Arc::new(state);
        let credential = baseline_credential();
        assert_eq!(
            issue_credential(avc_router(Arc::clone(&state)), credential.clone()).await,
            StatusCode::OK
        );
        let (status, body) =
            post_allow_emit(&state, &credential, Hash256::from_bytes([0x64; 32])).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert!(body.contains("Allow"), "{body}");
        assert_eq!(state.registry.lock().unwrap().receipt_count(), 1);
        let height: i64 = sqlx::query_scalar(
            "SELECT COALESCE(MAX(height), 0) FROM dagdb_node_committed \
             WHERE tenant_id = $1 AND namespace = $2",
        )
        .bind("dag_db-local")
        .bind("dag_db")
        .fetch_one(&height_pool)
        .await
        .expect("shared-pool committed height");
        assert_eq!(height, 1);
    }

    #[test]
    fn allow_anchor_flush_uses_registry_transaction_api() {
        let source = include_str!("avc.rs");
        assert!(source.contains("put_committed_node_with_receipt_on_transaction"));
        assert!(source.contains("begin_anchor_batch"));
        assert!(source.contains("remove_terminal_extended_receipt"));
        let emit = source
            .split("async fn handle_emit_receipt(")
            .nth(1)
            .and_then(|section| {
                section
                    .split("async fn handle_llm_usage_emit_receipt(")
                    .next()
            })
            .unwrap();
        assert!(!emit.contains("commit_exochain_finality("));
    }
}

#[cfg(test)]
mod avc_root_trust_tests {
    use exo_authority::permission::Permission;
    use exo_avc::{
        AVC_SCHEMA_VERSION, AuthorityScope, AutonomyLevel, AvcConstraints, AvcDraft,
        AvcRegistryDurableState, AvcRegistryRead, AvcRevocationReason, AvcSubjectKind,
        DelegatedIntent, issue_avc, revoke_avc,
    };

    use super::*;

    fn avc_state_for_root_trust_test() -> AvcApiState {
        let signer: AvcReceiptSigner = Arc::new(|_| Signature::empty());
        AvcApiState::new(
            Did::new("did:exo:test-validator").expect("test DID"),
            signer,
        )
    }

    fn avc_state_with_registry(registry: InMemoryAvcRegistry) -> AvcApiState {
        let signer: AvcReceiptSigner = Arc::new(|_| Signature::empty());
        AvcApiState {
            registry: Arc::new(Mutex::new(registry)),
            validator_did: Did::new("did:exo:test-validator").expect("test DID"),
            receipt_signer: signer,
            external_timestamp_source: AvcReceiptExternalTimestampSource::Unconfigured,
            receipt_clock: Arc::new(Mutex::new(HybridClock::new())),
            require_external_timestamp: false,
            finality_store: None,
            require_exochain_finality: false,
            finality_anchor_faults_remaining: Arc::new(AtomicUsize::new(0)),
            lynk_response_attestation_faults_remaining: Arc::new(AtomicUsize::new(0)),
            durability: AvcRegistryDurability::None,
            receipt_mmr: Arc::default(),
            authority: Arc::new(Mutex::new(
                exo_authority::delegation::DelegationRegistry::new(),
            )),
        }
    }

    fn avc_state_with_unreachable_postgres() -> AvcApiState {
        let signer: AvcReceiptSigner = Arc::new(|_| Signature::empty());
        let pool = sqlx::postgres::PgPoolOptions::new()
            .max_connections(1)
            .acquire_timeout(std::time::Duration::from_millis(100))
            .connect_lazy("postgres://exochain:test@127.0.0.1:1/exochain_test")
            .expect("unreachable Postgres pool");
        AvcApiState {
            registry: Arc::new(Mutex::new(InMemoryAvcRegistry::new())),
            validator_did: Did::new("did:exo:test-validator").expect("test DID"),
            receipt_signer: signer,
            external_timestamp_source: AvcReceiptExternalTimestampSource::Unconfigured,
            receipt_clock: Arc::new(Mutex::new(HybridClock::new())),
            require_external_timestamp: false,
            finality_store: None,
            require_exochain_finality: false,
            finality_anchor_faults_remaining: Arc::new(AtomicUsize::new(0)),
            lynk_response_attestation_faults_remaining: Arc::new(AtomicUsize::new(0)),
            durability: AvcRegistryDurability::Postgres(pool),
            receipt_mmr: Arc::default(),
            authority: Arc::new(Mutex::new(
                exo_authority::delegation::DelegationRegistry::new(),
            )),
        }
    }

    fn repo_root() -> std::path::PathBuf {
        std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(std::path::Path::parent)
            .expect("crate has workspace root")
            .to_path_buf()
    }

    fn installed_bundle_path() -> std::path::PathBuf {
        repo_root().join("artifacts/trust/avc-exo-ceremony-2026/root-trust-bundle.canonical.json")
    }

    fn root_issuer_did() -> Did {
        Did::new(AVC_ROOT_TRUST_ISSUER_DID).expect("expected issuer DID")
    }

    fn forged_root_issuer_revocation_registry() -> InMemoryAvcRegistry {
        let issuer_did = root_issuer_did();
        let credential = issue_avc(
            AvcDraft {
                schema_version: AVC_SCHEMA_VERSION,
                issuer_did: issuer_did.clone(),
                principal_did: issuer_did.clone(),
                subject_did: Did::new("did:exo:agent").expect("agent DID"),
                holder_did: None,
                subject_kind: AvcSubjectKind::AiAgent {
                    model_id: "alpha".into(),
                    agent_version: None,
                },
                created_at: Timestamp::new(1_000_000, 0),
                expires_at: Some(Timestamp::new(2_000_000, 0)),
                delegated_intent: DelegatedIntent {
                    intent_id: Hash256::from_bytes([0xAA; 32]),
                    purpose: "research".into(),
                    allowed_objectives: vec!["primary".into()],
                    prohibited_objectives: vec![],
                    autonomy_level: AutonomyLevel::Draft,
                    delegation_allowed: false,
                },
                authority_scope: AuthorityScope {
                    permissions: vec![Permission::Read],
                    tools: vec![],
                    data_classes: vec![],
                    counterparties: vec![],
                    jurisdictions: vec!["US".into()],
                },
                constraints: AvcConstraints::permissive(),
                authority_chain: None,
                consent_refs: vec![],
                policy_refs: vec![],
                parent_avc_id: None,
            },
            |_| Signature::from_bytes([0x41; 64]),
        )
        .expect("test credential");
        let credential_id = credential.id().expect("credential id");
        let forged_revocation = revoke_avc(
            credential_id,
            issuer_did,
            AvcRevocationReason::IssuerRevoked,
            Timestamp::new(1_100_000, 0),
            |_| Signature::from_bytes([0x42; 64]),
        )
        .expect("forged revocation");

        let mut durable_state = AvcRegistryDurableState::default();
        durable_state
            .credentials
            .insert(credential_id, credential.clone());
        durable_state
            .revocations
            .insert(credential_id, forged_revocation);
        InMemoryAvcRegistry::from_durable_state(durable_state)
            .expect("current durable structural checks accept forged signature")
    }

    #[test]
    fn avc_root_trust_bundle_loader_registers_expected_issuer() {
        let state = avc_state_for_root_trust_test();
        let registration = load_root_trust_bundle_from_path(&state, &installed_bundle_path())
            .expect("load bundle");
        let expected_did = Did::new(AVC_ROOT_TRUST_ISSUER_DID).expect("expected issuer DID");
        let expected_public_key =
            parse_expected_public_key(AVC_ROOT_TRUST_ISSUER_PUBLIC_KEY_HEX, "expected issuer key")
                .expect("expected issuer key");
        let expected_permissions = vec![
            Permission::Read,
            Permission::Write,
            Permission::Execute,
            Permission::Delegate,
        ];

        assert_eq!(registration.ceremony_id, AVC_ROOT_TRUST_CEREMONY_ID);
        assert_eq!(registration.issuer_did, expected_did);
        assert_eq!(registration.issuer_public_key, expected_public_key);
        assert_eq!(registration.granted_permissions, expected_permissions);

        let registry = state.registry.lock().expect("registry lock");
        assert_eq!(
            registry.resolve_public_key(&expected_did),
            Some(expected_public_key)
        );
        assert_eq!(
            registry.resolve_issuer_permission_grant(&expected_did),
            Some(expected_permissions)
        );
    }

    #[tokio::test]
    async fn avc_root_trust_valid_bundle_requires_dagdb_receipt_before_registering_issuer() {
        let state = avc_state_with_unreachable_postgres();
        let error = load_root_trust_bundle_from_path(&state, &installed_bundle_path())
            .expect_err("valid bundle must not register without durable DAG DB receipt");
        assert!(
            error
                .to_string()
                .contains("failed to persist AVC root bundle DAG DB receipt"),
            "expected DAG DB receipt persistence failure, got: {error}"
        );

        let registry = state.registry.lock().expect("registry lock");
        assert_eq!(registry.resolve_public_key(&root_issuer_did()), None);
        assert_eq!(
            registry.resolve_issuer_permission_grant(&root_issuer_did()),
            None
        );
    }

    #[test]
    fn avc_root_trust_loader_records_dagdb_receipt_after_verification_before_registry_commit() {
        let source = include_str!("avc.rs");
        let function_start = source
            .find("pub fn load_root_trust_bundle_from_path(")
            .expect("root bundle loader function present");
        let function_tail = &source[function_start..];
        let function_end = function_tail
            .find(
                "\n// ---------------------------------------------------------------------------",
            )
            .expect("root bundle loader section ends before response shapes");
        let loader_source = &function_tail[..function_end];
        let verification_position = loader_source
            .find("verify_current_or_pinned_legacy_avc_root_bundle(&bundle, expected_bundle_id)")
            .expect("root bundle verification call present");
        let receipt_position = loader_source
            .find("persist_verified_root_bundle_receipt(state, &bundle)")
            .expect("DAG DB root bundle receipt persistence call present");
        let registry_commit_position = loader_source
            .find("*registry = candidate;")
            .expect("root issuer registry commit present");

        assert!(
            verification_position < receipt_position,
            "root bundle DAG DB receipt must be recorded only after verification"
        );
        assert!(
            receipt_position < registry_commit_position,
            "root bundle DAG DB receipt must be recorded before the issuer registry commit"
        );
    }

    #[test]
    fn avc_root_trust_bundle_tamper_fails_closed_without_registering_issuer() {
        let mut bundle: RootTrustBundle =
            serde_json::from_slice(&std::fs::read(installed_bundle_path()).expect("read bundle"))
                .expect("parse bundle");
        bundle.transcript_hash = Hash256::from_bytes([42u8; 32]);
        let temp = tempfile::NamedTempFile::new().expect("temp file");
        serde_json::to_writer(temp.as_file(), &bundle).expect("write tampered bundle");

        let state = avc_state_for_root_trust_test();
        let error = load_root_trust_bundle_from_path(&state, temp.path())
            .expect_err("tampered bundle must fail");
        assert!(
            error
                .to_string()
                .contains("AVC root trust bundle verification failed")
        );

        let expected_did = Did::new(AVC_ROOT_TRUST_ISSUER_DID).expect("expected issuer DID");
        let registry = state.registry.lock().expect("registry lock");
        assert_eq!(registry.resolve_public_key(&expected_did), None);
        assert_eq!(
            registry.resolve_issuer_permission_grant(&expected_did),
            None
        );
    }

    #[tokio::test]
    async fn avc_root_trust_tamper_fails_before_dagdb_receipt_insert() {
        let mut bundle: RootTrustBundle =
            serde_json::from_slice(&std::fs::read(installed_bundle_path()).expect("read bundle"))
                .expect("parse bundle");
        bundle.transcript_hash = Hash256::from_bytes([42u8; 32]);
        let temp = tempfile::NamedTempFile::new().expect("temp file");
        serde_json::to_writer(temp.as_file(), &bundle).expect("write tampered bundle");

        let state = avc_state_with_unreachable_postgres();
        let error = load_root_trust_bundle_from_path(&state, temp.path())
            .expect_err("tampered bundle must fail before DAG DB receipt insert");
        let message = error.to_string();
        assert!(
            message.contains("AVC root trust bundle verification failed"),
            "expected verification failure, got: {error}"
        );
        assert!(
            !message.contains("failed to persist AVC root bundle DAG DB receipt"),
            "tampered bundle must not reach DAG DB receipt persistence: {error}"
        );

        let registry = state.registry.lock().expect("registry lock");
        assert_eq!(registry.resolve_public_key(&root_issuer_did()), None);
        assert_eq!(
            registry.resolve_issuer_permission_grant(&root_issuer_did()),
            None
        );
    }

    #[test]
    fn avc_root_trust_legacy_bundle_rejects_relabelled_signer_metadata() {
        let mut bundle: RootTrustBundle =
            serde_json::from_slice(&std::fs::read(installed_bundle_path()).expect("read bundle"))
                .expect("parse bundle");
        bundle.root_signature.signer_ids = vec![1, 2, 3, 4, 5, 6, 8];
        let temp = tempfile::NamedTempFile::new().expect("temp file");
        serde_json::to_writer(temp.as_file(), &bundle).expect("write relabelled bundle");

        let state = avc_state_for_root_trust_test();
        let error = load_root_trust_bundle_from_path(&state, temp.path())
            .expect_err("legacy compatibility must not accept relabelled signer metadata");
        assert!(
            error.to_string().contains("signer metadata"),
            "expected signer metadata rejection, got: {error}"
        );

        let registry = state.registry.lock().expect("registry lock");
        assert_eq!(registry.resolve_public_key(&root_issuer_did()), None);
        assert_eq!(
            registry.resolve_issuer_permission_grant(&root_issuer_did()),
            None
        );
    }

    #[test]
    fn avc_root_trust_bundle_loader_revalidates_loaded_durable_revocations() {
        let state = avc_state_with_registry(forged_root_issuer_revocation_registry());
        let error = load_root_trust_bundle_from_path(&state, &installed_bundle_path())
            .expect_err("forged durable revocation must fail closed after issuer key registration");
        assert!(
            error.to_string().contains("revocation signature"),
            "root trust startup must surface durable revocation signature validation failure: {error}"
        );

        let registry = state.registry.lock().expect("registry lock");
        assert_eq!(
            registry.resolve_public_key(&root_issuer_did()),
            None,
            "root trust issuer key registration must roll back when durable revocation validation fails"
        );
        assert_eq!(
            registry.resolve_issuer_permission_grant(&root_issuer_did()),
            None,
            "root trust issuer permission grant must roll back when durable revocation validation fails"
        );
    }

    #[test]
    fn avc_root_trust_bundle_missing_required_path_fails_closed() {
        let state = avc_state_for_root_trust_test();
        let missing = repo_root().join("artifacts/trust/avc-exo-ceremony-2026/missing.json");
        let error = load_root_trust_bundle_from_path(&state, &missing)
            .expect_err("missing configured bundle path must fail");
        assert!(
            error
                .to_string()
                .contains("failed to read AVC root trust bundle")
        );
    }

    #[test]
    fn avc_root_trust_bundle_malformed_json_fails_closed() {
        let temp = tempfile::NamedTempFile::new().expect("temp file");
        std::fs::write(temp.path(), b"not json").expect("write malformed bundle");

        let state = avc_state_for_root_trust_test();
        let error = load_root_trust_bundle_from_path(&state, temp.path())
            .expect_err("malformed configured bundle must fail");
        assert!(
            error
                .to_string()
                .contains("failed to parse AVC root trust bundle")
        );
    }
}

// ---------------------------------------------------------------------------
// VCG-006b conformance tests — #736 (runtime issuer allow-list
// registration/rotation) and #734 (conformance-test-root feature source
// guard).
//
// `avc_issuer_registered_at_runtime_is_usable_without_restart` and
// `avc_issuer_registration_requires_real_authority` both exercise the real,
// D3-compliant `/api/v1/avc/issuers` route: registering (or rotating) an
// issuer succeeds ONLY when the request carries a genuine `exo-authority`
// DelegationRegistry-backed authority chain (granted via
// `AvcApiState::grant_issuer_registration_authority`, mirroring the pattern
// proven end-to-end in `avc_issuer_registration_authority_tests` below); a
// bare admin bearer token with no such chain must be rejected with
// `StatusCode::FORBIDDEN` and must never mutate the registry.
// `conformance_test_root_feature_does_not_alter_production_root_trust`
// (#734) proves the `conformance-test-root` Cargo feature only ADDS an
// alternate root-trust-constants path without altering the production
// `AVC_ROOT_TRUST_*` constants' compiled values when the feature is off.
// ---------------------------------------------------------------------------
#[cfg(test)]
mod avc_issuer_conformance_tests {
    use axum::{
        body::Body,
        http::{Method, Request},
    };
    use exo_authority::{DelegateeKind, permission::Permission};
    use exo_avc::{
        AVC_SCHEMA_VERSION, AuthorityScope, AutonomyLevel, AvcConstraints, AvcDraft,
        AvcSubjectKind, DelegatedIntent, issue_avc,
    };
    use exo_core::crypto::KeyPair;
    use tower::ServiceExt;

    use super::*;

    async fn read_body(response: axum::response::Response) -> Vec<u8> {
        axum::body::to_bytes(response.into_body(), 1024 * 1024)
            .await
            .unwrap()
            .to_vec()
    }

    const NEW_ISSUER_SEED: [u8; 32] = [0x77; 32];
    const LOCAL_VALIDATOR_SEED: [u8; 32] = [0x33; 32];

    fn new_issuer_keypair() -> KeyPair {
        KeyPair::from_secret_bytes(NEW_ISSUER_SEED).expect("valid seed")
    }

    fn new_issuer_did() -> Did {
        Did::new("did:exo:rotated-issuer").expect("valid DID")
    }

    fn validator_did() -> Did {
        Did::new("did:exo:validator").expect("valid DID")
    }

    /// Fresh `AvcApiState` local to this test module (the sibling `tests`
    /// module's `fresh_state` helper is private to that module).
    fn fresh_state() -> Arc<AvcApiState> {
        let validator_kp =
            KeyPair::from_secret_bytes(LOCAL_VALIDATOR_SEED).expect("valid validator seed");
        let signer: AvcReceiptSigner = Arc::new(move |payload: &[u8]| validator_kp.sign(payload));
        let state = AvcApiState::new(validator_did(), signer);
        Arc::new(state)
    }

    fn draft_for_issuer(issuer_did: Did) -> AvcDraft {
        AvcDraft {
            schema_version: AVC_SCHEMA_VERSION,
            issuer_did: issuer_did.clone(),
            principal_did: issuer_did,
            subject_did: Did::new("did:exo:agent").expect("agent DID"),
            holder_did: None,
            subject_kind: AvcSubjectKind::AiAgent {
                model_id: "alpha".into(),
                agent_version: None,
            },
            created_at: Timestamp::new(1_000_000, 0),
            expires_at: Some(Timestamp::new(2_000_000, 0)),
            delegated_intent: DelegatedIntent {
                intent_id: Hash256::from_bytes([0xAB; 32]),
                purpose: "research".into(),
                allowed_objectives: vec!["primary".into()],
                prohibited_objectives: vec![],
                autonomy_level: AutonomyLevel::Draft,
                delegation_allowed: false,
            },
            authority_scope: AuthorityScope {
                permissions: vec![Permission::Read],
                tools: vec![],
                data_classes: vec![],
                counterparties: vec![],
                jurisdictions: vec!["US".into()],
            },
            constraints: AvcConstraints::permissive(),
            authority_chain: None,
            consent_refs: vec![],
            policy_refs: vec![],
            parent_avc_id: None,
        }
    }

    fn issuer_router_with_bearer_gate(state: Arc<AvcApiState>) -> Router {
        let auth = crate::auth::BearerAuth::from_bearer("vcg-006b-admin-token");
        avc_router(state).layer(axum::middleware::from_fn(move |req, next| {
            let auth = auth.clone();
            crate::auth::require_bearer_on_writes(auth, req, next)
        }))
    }

    /// #736(a): a brand-new issuer DID+public key, registered at runtime
    /// through the real, D3-compliant issuer allow-list endpoint, must be
    /// usable to issue and validate an AVC credential on the SAME running
    /// node — no restart, no gateway redeploy.
    ///
    /// Registration itself requires a genuine `exo-authority`
    /// DelegationRegistry-backed authority chain (D3 one-authority-model
    /// rule) — the same requirement its sibling test,
    /// `avc_issuer_registration_requires_real_authority`, proves is
    /// enforced when that chain is ABSENT. This test supplies a real chain
    /// (granted via `AvcApiState::grant_issuer_registration_authority`,
    /// mirroring `avc_issuer_registration_authority_tests`) so the two
    /// tests are logically consistent: registration without authority is
    /// rejected (403), and registration WITH genuine authority succeeds
    /// (200) and is immediately usable.
    #[tokio::test]
    async fn avc_issuer_registered_at_runtime_is_usable_without_restart() {
        let state = fresh_state();
        let issuer_did = new_issuer_did();
        let issuer_kp = new_issuer_keypair();
        let validator_kp =
            KeyPair::from_secret_bytes(LOCAL_VALIDATOR_SEED).expect("valid validator seed");

        // Seed trust for the issuer-registration delegator key resolution, exactly
        // as `issuer_registration_with_genuine_delegated_authority_succeeds`
        // does: the chain-verification resolver in
        // `verify_issuer_registration_authority` resolves each link's
        // delegator public key via the AVC registry's `resolve_public_key`.
        state
            .registry
            .lock()
            .unwrap()
            .put_public_key(validator_did(), validator_kp.public);

        // Grant real, signed, auditable authority from this node's validator
        // to the issuer DID — the D3-compliant way authority comes to
        // exist, as opposed to a bare bearer token.
        let now = Timestamp::new(1_000, 0);
        let expires = Timestamp::new(9_000_000, 0);
        state
            .grant_issuer_registration_authority(
                issuer_did.clone(),
                DelegateeKind::Human,
                &validator_kp.public,
                expires,
                &now,
                |payload| validator_kp.sign(payload),
            )
            .expect("grant issuer-registration authority");
        let chain = state
            .find_delegated_issuer_registration_chain(&issuer_did)
            .expect("delegated issuer-registration chain must be resolvable after granting");

        // Register the new issuer's DID + public key through the runtime
        // endpoint, presenting the genuine authority chain obtained above.
        let register_body = serde_json::json!({
            "issuer_did": issuer_did.to_string(),
            "public_key_hex": hex::encode(issuer_kp.public.as_bytes()),
            "authority_chain": chain,
            "granted_permissions": ["Read", "Write"],
        });
        let app = issuer_router_with_bearer_gate(Arc::clone(&state));
        let register_response = app
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/avc/issuers")
                    .header("content-type", "application/json")
                    .header("Authorization", "Bearer vcg-006b-admin-token")
                    .body(Body::from(serde_json::to_vec(&register_body).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        let register_status = register_response.status();
        if register_status != StatusCode::OK {
            let body = read_body(register_response).await;
            panic!(
                "expected OK registering an issuer with a genuine delegated authority \
                 chain, got {register_status}: {}",
                String::from_utf8_lossy(&body)
            );
        }

        // Now issue a credential signed by the newly-registered issuer and
        // confirm it validates successfully on this same running instance —
        // proving the issuer is usable without a restart or redeploy.
        let credential = issue_avc(draft_for_issuer(issuer_did.clone()), |bytes| {
            issuer_kp.sign(bytes)
        })
        .expect("issue credential from newly registered issuer");

        let issue_app = issuer_router_with_bearer_gate(Arc::clone(&state));
        let issue_response = issue_app
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/avc/issue")
                    .header("content-type", "application/json")
                    .header("Authorization", "Bearer vcg-006b-admin-token")
                    .body(Body::from(
                        serde_json::to_vec(&IssueRequest {
                            credential: credential.clone(),
                        })
                        .unwrap(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            issue_response.status(),
            StatusCode::OK,
            "issuing a credential from the newly-registered issuer must succeed"
        );

        let validate_request = AvcValidationRequest {
            credential,
            action: None,
            now: Timestamp::new(1_500_000, 0),
        };
        let validate_app = issuer_router_with_bearer_gate(Arc::clone(&state));
        let validate_response = validate_app
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/avc/validate")
                    .header("content-type", "application/json")
                    .header("Authorization", "Bearer vcg-006b-admin-token")
                    .body(Body::from(serde_json::to_vec(&validate_request).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(validate_response.status(), StatusCode::OK);
        let body = read_body(validate_response).await;
        let result: AvcValidationResult =
            serde_json::from_slice(&body).expect("validation result body");
        assert_eq!(
            result.decision,
            AvcDecision::Allow,
            "a credential signed by an issuer registered at runtime (no restart) \
             must resolve its issuer key and validate successfully; decision \
             was {:?}",
            result.decision
        );
    }

    /// #736(b): the issuer registration endpoint must require real authority
    /// (an `exo-authority` DelegationRegistry-backed grant per D3's
    /// one-authority-model rule — GAP-REGISTRY.md D3, "Applies to VCG-007 and
    /// issue #736"), not merely the bare admin bearer token. A caller
    /// presenting only the admin bearer token (no delegated issuer-registration
    /// authority) must be rejected — this is the frozen counterpart to
    /// `avc_issuer_registered_at_runtime_is_usable_without_restart`, which
    /// proves the opposite: registration WITH a genuine authority chain
    /// succeeds.
    #[tokio::test]
    async fn avc_issuer_registration_requires_real_authority() {
        let state = fresh_state();
        let issuer_did = new_issuer_did();
        let issuer_kp = new_issuer_keypair();

        let register_body = serde_json::json!({
            "issuer_did": issuer_did.to_string(),
            "public_key_hex": hex::encode(issuer_kp.public.as_bytes()),
        });

        // Only the bare admin bearer token is presented — no delegated
        // issuer-registration authority (no DelegationRegistry grant/chain
        // evidence of any kind is attached to this request). Per D3, the
        // admin bearer token alone must NOT be sufficient authority to
        // register an issuer.
        let app = issuer_router_with_bearer_gate(Arc::clone(&state));
        let response = app
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/avc/issuers")
                    .header("content-type", "application/json")
                    .header("Authorization", "Bearer vcg-006b-admin-token")
                    .body(Body::from(serde_json::to_vec(&register_body).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();

        // The endpoint must exist AND must reject this request specifically
        // because it lacks real delegated authority — StatusCode::FORBIDDEN,
        // the same signal `verify_bearer_header` uses for "authenticated
        // caller, insufficient authority" elsewhere in this crate. A bare
        // route-absence rejection (404 Not Found / 405 Method Not Allowed)
        // must NOT satisfy this assertion — that would be a false green for
        // the wrong reason, proving nothing about a real authority check.
        assert_eq!(
            response.status(),
            StatusCode::FORBIDDEN,
            "issuer registration must be refused with FORBIDDEN specifically \
             because the request carries only the bare admin bearer token and \
             no real DelegationRegistry-backed authority grant (D3 \
             one-authority-model rule) — not merely because the route is \
             absent (got {}). The endpoint must not be an unauthenticated (or \
             under-authenticated) hole.",
            response.status()
        );
        assert_eq!(
            state
                .registry
                .lock()
                .unwrap()
                .resolve_public_key(&issuer_did),
            None,
            "an issuer registration lacking real delegated authority must never \
             mutate the registry"
        );
    }

    /// #734: a `conformance-test-root` Cargo feature must let hermetic
    /// conformance nodes swap in test root-trust constants, while a source
    /// guard proves the production `AVC_ROOT_TRUST_*` constants are referenced
    /// identically whether or not the feature is enabled — the feature may
    /// only ADD an alternate path, never replace or weaken the production
    /// constants' compiled values when off.
    ///
    /// Expected RED: `crates/exo-node/Cargo.toml` has no `conformance-test-root`
    /// feature entry yet, so this assertion fails today.
    #[test]
    fn conformance_test_root_feature_does_not_alter_production_root_trust() {
        let cargo_toml = include_str!("../Cargo.toml");
        assert!(
            cargo_toml.contains("conformance-test-root"),
            "crates/exo-node/Cargo.toml must declare a `conformance-test-root` \
             feature (#734); none exists yet"
        );

        let source = include_str!("avc.rs");
        let production = source
            .split("// ---------------------------------------------------------------------------\n// Tests")
            .next()
            .expect("tests marker present");

        // The production root-trust constants must appear, verbatim, exactly
        // once each, regardless of whether `conformance-test-root` is
        // compiled in. A `#[cfg(feature = "conformance-test-root")]` swap that
        // replaces these definitions (rather than adding an alternate,
        // separately-named path) would change or duplicate these occurrences.
        let production_constants = [
            (
                "AVC_ROOT_TRUST_CEREMONY_ID",
                "pub const AVC_ROOT_TRUST_CEREMONY_ID: &str = \"avc-exo-ceremony-2026\";",
            ),
            (
                "AVC_ROOT_TRUST_BUNDLE_ID_HEX",
                &format!(
                    "pub const AVC_ROOT_TRUST_BUNDLE_ID_HEX: &str =\n    \"{AVC_ROOT_TRUST_BUNDLE_ID_HEX}\";"
                ),
            ),
            (
                "AVC_ROOT_TRUST_ISSUER_DID",
                &format!(
                    "pub const AVC_ROOT_TRUST_ISSUER_DID: &str = \"{AVC_ROOT_TRUST_ISSUER_DID}\";"
                ),
            ),
            (
                "AVC_ROOT_TRUST_ISSUER_PUBLIC_KEY_HEX",
                &format!(
                    "pub const AVC_ROOT_TRUST_ISSUER_PUBLIC_KEY_HEX: &str =\n    \"{AVC_ROOT_TRUST_ISSUER_PUBLIC_KEY_HEX}\";"
                ),
            ),
        ];

        for (label, needle) in production_constants {
            assert_eq!(
                production.matches(needle).count(),
                1,
                "production AVC_ROOT_TRUST constant {label} must appear exactly \
                 once, unconditionally (not behind a feature-gated swap) — the \
                 conformance-test-root feature (#734) must only ADD an \
                 alternate path, never replace the production constant's \
                 compiled value when the feature is off"
            );
        }

        // The conformance path, once it exists, must be additive: it should
        // be introduced under its own explicitly-named cfg attribute rather
        // than wrapping the production constants themselves in a feature
        // gate. This is a placeholder guard that will need the real
        // conformance constant names once #734 lands; it currently fails
        // because no such names exist yet.
        assert!(
            source.contains("cfg(feature = \"conformance-test-root\")"),
            "avc.rs must contain a cfg(feature = \"conformance-test-root\") \
             alternate path for conformance root-trust constants (#734); none \
             exists yet"
        );
    }
}

// ---------------------------------------------------------------------------
// VCG-006b additional GREEN coverage — #736 genuine-authority happy path.
//
// The frozen red-stage tests in `avc_issuer_conformance_tests` establish two
// invariants in isolation: (a) a runtime issuer-registration endpoint must
// exist and admit a properly-authorized registration, and (b) the bare
// admin bearer token alone must never be sufficient authority for that
// endpoint. This module adds the missing end-to-end proof that a request
// presenting a REAL `exo-authority` DelegationRegistry-backed grant (created
// via `AvcApiState::grant_issuer_registration_authority`, per D3) succeeds,
// closing the loop between those two invariants without touching either
// frozen test.
// ---------------------------------------------------------------------------
#[cfg(test)]
mod avc_issuer_registration_authority_tests {
    use axum::{
        body::Body,
        http::{Method, Request},
    };
    use exo_authority::{DelegateeKind, permission::Permission};
    use exo_avc::{
        AVC_SCHEMA_VERSION, AuthorityScope, AutonomyLevel, AvcConstraints, AvcDraft,
        AvcSubjectKind, DelegatedIntent, issue_avc,
    };
    use exo_core::crypto::KeyPair;
    use tower::ServiceExt;

    use super::*;

    async fn read_body(response: axum::response::Response) -> Vec<u8> {
        axum::body::to_bytes(response.into_body(), 1024 * 1024)
            .await
            .unwrap()
            .to_vec()
    }

    const VALIDATOR_SEED: [u8; 32] = [0x33; 32];
    const NEW_ISSUER_SEED: [u8; 32] = [0x77; 32];

    fn validator_keypair() -> KeyPair {
        KeyPair::from_secret_bytes(VALIDATOR_SEED).expect("valid validator seed")
    }

    fn new_issuer_keypair() -> KeyPair {
        KeyPair::from_secret_bytes(NEW_ISSUER_SEED).expect("valid issuer seed")
    }

    fn validator_did() -> Did {
        Did::new("did:exo:validator").expect("valid DID")
    }

    fn operator_did() -> Did {
        Did::new("did:exo:issuer-registration-operator").expect("valid DID")
    }

    fn new_issuer_did() -> Did {
        Did::new("did:exo:genuinely-authorized-issuer").expect("valid DID")
    }

    fn fresh_state() -> Arc<AvcApiState> {
        let validator_kp = validator_keypair();
        let signer: AvcReceiptSigner = Arc::new(move |payload: &[u8]| validator_kp.sign(payload));
        Arc::new(AvcApiState::new(validator_did(), signer))
    }

    fn router_with_bearer_gate(state: Arc<AvcApiState>) -> Router {
        let auth = crate::auth::BearerAuth::from_bearer("vcg-006b-authority-test-token");
        avc_router(state).layer(axum::middleware::from_fn(move |req, next| {
            let auth = auth.clone();
            crate::auth::require_bearer_on_writes(auth, req, next)
        }))
    }

    fn draft_for_issuer(issuer_did: Did) -> AvcDraft {
        AvcDraft {
            schema_version: AVC_SCHEMA_VERSION,
            issuer_did: issuer_did.clone(),
            principal_did: issuer_did,
            subject_did: Did::new("did:exo:agent").expect("agent DID"),
            holder_did: None,
            subject_kind: AvcSubjectKind::AiAgent {
                model_id: "alpha".into(),
                agent_version: None,
            },
            created_at: Timestamp::new(1_000_000, 0),
            expires_at: Some(Timestamp::new(2_000_000, 0)),
            delegated_intent: DelegatedIntent {
                intent_id: Hash256::from_bytes([0xCD; 32]),
                purpose: "research".into(),
                allowed_objectives: vec!["primary".into()],
                prohibited_objectives: vec![],
                autonomy_level: AutonomyLevel::Draft,
                delegation_allowed: false,
            },
            authority_scope: AuthorityScope {
                permissions: vec![Permission::Read],
                tools: vec![],
                data_classes: vec![],
                counterparties: vec![],
                jurisdictions: vec!["US".into()],
            },
            constraints: AvcConstraints::permissive(),
            authority_chain: None,
            consent_refs: vec![],
            policy_refs: vec![],
            parent_avc_id: None,
        }
    }

    /// A request carrying a genuine `exo-authority` DelegationRegistry chain
    /// — granted via `grant_issuer_registration_authority` and resolved via
    /// `find_delegated_issuer_registration_chain`, exactly the operator-facing
    /// API a real deployment would use — succeeds, and the resulting issuer
    /// is immediately usable for issuance and validation without a restart.
    #[tokio::test]
    async fn issuer_registration_with_genuine_delegated_authority_succeeds() {
        let state = fresh_state();
        let validator_kp = validator_keypair();
        let issuer_did = new_issuer_did();
        let issuer_kp = new_issuer_keypair();

        // Seed trust for the operator's own delegator key resolution: the
        // chain-verification resolver in `verify_issuer_registration_authority`
        // resolves each link's delegator public key via the AVC registry's
        // `resolve_public_key`, so the validator's own key must be resolvable
        // there (mirrors how root trust bundles register the node's own
        // operational keys at startup).
        state
            .registry
            .lock()
            .unwrap()
            .put_public_key(validator_did(), validator_kp.public);

        // Grant real, signed, auditable authority from this node's validator
        // to the operator DID — the D3-compliant way authority comes to
        // exist, as opposed to a bare bearer token.
        let now = Timestamp::new(1_000, 0);
        let expires = Timestamp::new(9_000_000, 0);
        state
            .grant_issuer_registration_authority(
                issuer_did.clone(),
                DelegateeKind::Human,
                &validator_kp.public,
                expires,
                &now,
                |payload| validator_kp.sign(payload),
            )
            .expect("grant issuer-registration authority");

        let chain = state
            .find_delegated_issuer_registration_chain(&issuer_did)
            .expect("delegated issuer-registration chain must be resolvable after granting");

        let register_body = serde_json::json!({
            "issuer_did": issuer_did.to_string(),
            "public_key_hex": hex::encode(issuer_kp.public.as_bytes()),
            "authority_chain": chain,
            "granted_permissions": ["Read", "Write"],
        });
        let app = router_with_bearer_gate(Arc::clone(&state));
        let register_response = app
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/avc/issuers")
                    .header("content-type", "application/json")
                    .header("Authorization", "Bearer vcg-006b-authority-test-token")
                    .body(Body::from(serde_json::to_vec(&register_body).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = register_response.status();
        if status != StatusCode::OK {
            let body = read_body(register_response).await;
            panic!(
                "expected OK registering an issuer with genuine delegated authority, got {status}: {}",
                String::from_utf8_lossy(&body)
            );
        }

        let credential = issue_avc(draft_for_issuer(issuer_did.clone()), |bytes| {
            issuer_kp.sign(bytes)
        })
        .expect("issue credential from newly registered issuer");

        let issue_app = router_with_bearer_gate(Arc::clone(&state));
        let issue_response = issue_app
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/avc/issue")
                    .header("content-type", "application/json")
                    .header("Authorization", "Bearer vcg-006b-authority-test-token")
                    .body(Body::from(
                        serde_json::to_vec(&IssueRequest {
                            credential: credential.clone(),
                        })
                        .unwrap(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(issue_response.status(), StatusCode::OK);

        let validate_request = AvcValidationRequest {
            credential,
            action: None,
            now: Timestamp::new(1_500_000, 0),
        };
        let validate_app = router_with_bearer_gate(Arc::clone(&state));
        let validate_response = validate_app
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/avc/validate")
                    .header("content-type", "application/json")
                    .header("Authorization", "Bearer vcg-006b-authority-test-token")
                    .body(Body::from(serde_json::to_vec(&validate_request).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(validate_response.status(), StatusCode::OK);
        let body = read_body(validate_response).await;
        let result: AvcValidationResult =
            serde_json::from_slice(&body).expect("validation result body");
        assert_eq!(result.decision, AvcDecision::Allow);
    }

    #[tokio::test]
    async fn issuer_registration_authority_verifies_against_startup_validator_key_set() {
        let state = fresh_state();
        let validator_kp = validator_keypair();
        let issuer_did = new_issuer_did();
        let issuer_kp = new_issuer_keypair();

        state
            .register_validator_public_keys([(validator_did(), validator_kp.public)])
            .expect("startup validator public keys register");

        let now = Timestamp::new(1_000, 0);
        let expires = Timestamp::new(9_000_000, 0);
        state
            .grant_issuer_registration_authority(
                issuer_did.clone(),
                DelegateeKind::Human,
                &validator_kp.public,
                expires,
                &now,
                |payload| validator_kp.sign(payload),
            )
            .expect("grant issuer-registration authority");
        let chain = state
            .find_delegated_issuer_registration_chain(&issuer_did)
            .expect("delegated issuer-registration chain must be exportable");

        let register_body = serde_json::json!({
            "issuer_did": issuer_did.to_string(),
            "public_key_hex": hex::encode(issuer_kp.public.as_bytes()),
            "authority_chain": chain,
            "granted_permissions": ["Read", "Write"],
        });
        let app = router_with_bearer_gate(Arc::clone(&state));
        let response = app
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/avc/issuers")
                    .header("content-type", "application/json")
                    .header("Authorization", "Bearer vcg-006b-authority-test-token")
                    .body(Body::from(serde_json::to_vec(&register_body).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = response.status();
        if status != StatusCode::OK {
            let body = read_body(response).await;
            panic!(
                "expected startup validator key set to verify issuer-registration authority, got {status}: {}",
                String::from_utf8_lossy(&body)
            );
        }
    }

    /// A chain that verifies cryptographically but was never actually
    /// granted through this node's own `exo-authority` DelegationRegistry
    /// must be rejected — proving `find_chain` cross-checking (not merely
    /// signature verification) is load-bearing.
    #[tokio::test]
    async fn issuer_registration_rejects_chain_never_granted_by_this_node() {
        let state = fresh_state();
        let validator_kp = validator_keypair();
        let issuer_did = new_issuer_did();
        let issuer_kp = new_issuer_keypair();

        state
            .registry
            .lock()
            .unwrap()
            .put_public_key(validator_did(), validator_kp.public);

        // Build a syntactically valid link and chain out of band — signed
        // correctly, but never recorded via
        // `grant_issuer_registration_authority`, so it exists nowhere in
        // `state.authority`.
        let mut registry = exo_authority::delegation::DelegationRegistry::new();
        let link = registry
            .delegate(
                exo_authority::delegation::DelegationGrant {
                    from: &validator_did(),
                    to: &operator_did(),
                    scope: &[Permission::Govern],
                    expires: Timestamp::new(9_000_000, 0),
                    now: &Timestamp::new(1_000, 0),
                    parent_link_id: None,
                    delegatee_kind: DelegateeKind::Human,
                    delegator_public_key: &validator_kp.public,
                },
                |payload| validator_kp.sign(payload),
            )
            .expect("out-of-band grant construction");
        let fabricated_chain = exo_authority::AuthorityChain {
            links: vec![link],
            max_depth: exo_authority::chain::DEFAULT_MAX_DEPTH,
        };

        let register_body = serde_json::json!({
            "issuer_did": issuer_did.to_string(),
            "public_key_hex": hex::encode(issuer_kp.public.as_bytes()),
            "authority_chain": fabricated_chain,
        });
        let app = router_with_bearer_gate(Arc::clone(&state));
        let response = app
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/avc/issuers")
                    .header("content-type", "application/json")
                    .header("Authorization", "Bearer vcg-006b-authority-test-token")
                    .body(Body::from(serde_json::to_vec(&register_body).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        assert_eq!(
            state
                .registry
                .lock()
                .unwrap()
                .resolve_public_key(&issuer_did),
            None
        );
    }

    fn state_with_granted_operator() -> (Arc<AvcApiState>, exo_authority::AuthorityChain) {
        let state = fresh_state();
        let validator_kp = validator_keypair();
        state
            .registry
            .lock()
            .unwrap()
            .put_public_key(validator_did(), validator_kp.public);
        let now = Timestamp::new(1_000, 0);
        let expires = Timestamp::new(9_000_000, 0);
        state
            .grant_issuer_registration_authority(
                operator_did(),
                DelegateeKind::Human,
                &validator_kp.public,
                expires,
                &now,
                |payload| validator_kp.sign(payload),
            )
            .expect("grant issuer-registration authority");
        let chain = state
            .find_delegated_issuer_registration_chain(&operator_did())
            .expect("chain resolvable after grant");
        (state, chain)
    }

    #[tokio::test]
    async fn issuer_registration_rejects_empty_permission_cap() {
        let (state, chain) = state_with_granted_operator();
        let issuer_did = operator_did();
        let issuer_kp = new_issuer_keypair();
        let register_body = serde_json::json!({
            "issuer_did": issuer_did.to_string(),
            "public_key_hex": hex::encode(issuer_kp.public.as_bytes()),
            "authority_chain": chain,
            "granted_permissions": [],
        });
        let app = router_with_bearer_gate(Arc::clone(&state));
        let response = app
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/avc/issuers")
                    .header("content-type", "application/json")
                    .header("Authorization", "Bearer vcg-006b-authority-test-token")
                    .body(Body::from(serde_json::to_vec(&register_body).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(
            state
                .registry
                .lock()
                .unwrap()
                .resolve_public_key(&issuer_did),
            None,
            "a rejected registration must not register the key"
        );
    }

    #[tokio::test]
    async fn issuer_registration_rejects_authority_chain_leaf_that_differs_from_issuer_did() {
        let (state, chain) = state_with_granted_operator();
        let issuer_did = new_issuer_did();
        let issuer_kp = new_issuer_keypair();
        let register_body = serde_json::json!({
            "issuer_did": issuer_did.to_string(),
            "public_key_hex": hex::encode(issuer_kp.public.as_bytes()),
            "authority_chain": chain,
            "granted_permissions": ["Read", "Write"],
        });
        let app = router_with_bearer_gate(Arc::clone(&state));
        let response = app
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/avc/issuers")
                    .header("content-type", "application/json")
                    .header("Authorization", "Bearer vcg-006b-authority-test-token")
                    .body(Body::from(serde_json::to_vec(&register_body).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        assert_eq!(
            state
                .registry
                .lock()
                .unwrap()
                .resolve_public_key(&issuer_did),
            None,
            "a rejected issuer/authority leaf mismatch must not register the key"
        );
    }

    #[tokio::test]
    async fn issuer_registration_applies_permission_cap() {
        let (state, chain) = state_with_granted_operator();
        let issuer_did = operator_did();
        let issuer_kp = new_issuer_keypair();
        let register_body = serde_json::json!({
            "issuer_did": issuer_did.to_string(),
            "public_key_hex": hex::encode(issuer_kp.public.as_bytes()),
            "authority_chain": chain,
            "granted_permissions": ["Read", "Write"],
        });
        let app = router_with_bearer_gate(Arc::clone(&state));
        let response = app
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/avc/issuers")
                    .header("content-type", "application/json")
                    .header("Authorization", "Bearer vcg-006b-authority-test-token")
                    .body(Body::from(serde_json::to_vec(&register_body).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            state
                .registry
                .lock()
                .unwrap()
                .resolve_issuer_permission_grant(&issuer_did),
            Some(vec![Permission::Read, Permission::Write]),
            "the registered issuer must be capped to exactly the granted permissions"
        );
    }

    #[tokio::test]
    async fn issuer_registration_authority_chain_export_returns_granted_chain() {
        let (state, chain) = state_with_granted_operator();
        let app = router_with_bearer_gate(Arc::clone(&state));
        let uri = format!(
            "/api/v1/avc/issuer-registration-authority?operator_did={}",
            operator_did()
        );
        let response = app
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(uri)
                    .header("Authorization", "Bearer vcg-006b-authority-test-token")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = read_body(response).await;
        let exported: exo_authority::AuthorityChain =
            serde_json::from_slice(&body).expect("export body is an AuthorityChain");
        assert_eq!(exported, chain);
    }

    #[tokio::test]
    async fn issuer_registration_authority_chain_export_requires_operator_did() {
        let (state, _chain) = state_with_granted_operator();
        let app = router_with_bearer_gate(Arc::clone(&state));
        let response = app
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/api/v1/avc/issuer-registration-authority")
                    .header("Authorization", "Bearer vcg-006b-authority-test-token")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn issuer_registration_authority_chain_export_absent_grant_is_not_found() {
        let state = fresh_state();
        let app = router_with_bearer_gate(Arc::clone(&state));
        let uri = format!(
            "/api/v1/avc/issuer-registration-authority?operator_did={}",
            operator_did()
        );
        let response = app
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(uri)
                    .header("Authorization", "Bearer vcg-006b-authority-test-token")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn issuer_registration_authority_chain_export_requires_bearer() {
        let (state, _chain) = state_with_granted_operator();
        let app = router_with_bearer_gate(Arc::clone(&state));
        let uri = format!(
            "/api/v1/avc/issuer-registration-authority?operator_did={}",
            operator_did()
        );
        let response = app
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(uri)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }
}

#[cfg(test)]
mod external_timestamp_requirement_default_tests {
    use std::process::Command;

    use super::{
        AVC_REQUIRE_EXTERNAL_TIMESTAMP_AUTHORITY_ENV,
        configured_require_external_timestamp_from_env,
    };

    const PROBE_ENV: &str = "EXO_AVC_TIMESTAMP_REQUIREMENT_DEFAULT_PROBE";
    const TEST_NAME: &str = "avc::external_timestamp_requirement_default_tests::unset_env_requires_external_timestamp_authority_and_explicit_opt_out_disables_it";

    #[test]
    fn unset_env_requires_external_timestamp_authority_and_explicit_opt_out_disables_it() {
        match std::env::var(PROBE_ENV) {
            Err(std::env::VarError::NotPresent) => {
                assert_probe_passed("unset");
                assert_probe_passed("opt-out");
            }
            Ok(mode) if mode == "unset" => assert_unset_requires_external_timestamp_authority(),
            Ok(mode) if mode == "opt-out" => assert_explicit_opt_out_disables_requirement(),
            Ok(mode) => panic!("unknown timestamp requirement probe mode {mode}"),
            Err(std::env::VarError::NotUnicode(_)) => panic!("{PROBE_ENV} must be valid UTF-8"),
        }
    }

    #[allow(clippy::bool_assert_comparison)]
    fn assert_unset_requires_external_timestamp_authority() {
        assert!(
            std::env::var_os(AVC_REQUIRE_EXTERNAL_TIMESTAMP_AUTHORITY_ENV).is_none(),
            "{AVC_REQUIRE_EXTERNAL_TIMESTAMP_AUTHORITY_ENV} must be unset"
        );
        let required = configured_require_external_timestamp_from_env()
            .expect("unset external timestamp authority requirement");
        assert_eq!(required, true);
    }

    #[allow(clippy::bool_assert_comparison)]
    fn assert_explicit_opt_out_disables_requirement() {
        assert_eq!(
            std::env::var(AVC_REQUIRE_EXTERNAL_TIMESTAMP_AUTHORITY_ENV)
                .expect("opt-out probe sets the requirement"),
            "false"
        );
        let required = configured_require_external_timestamp_from_env()
            .expect("opt-out external timestamp authority requirement");
        assert_eq!(required, false);
    }

    fn assert_probe_passed(mode: &str) {
        let mut command = Command::new(std::env::current_exe().expect("test executable"));
        command
            .args(["--exact", TEST_NAME, "--nocapture"])
            .env(PROBE_ENV, mode);
        if mode == "opt-out" {
            command.env(AVC_REQUIRE_EXTERNAL_TIMESTAMP_AUTHORITY_ENV, "false");
        } else {
            command.env_remove(AVC_REQUIRE_EXTERNAL_TIMESTAMP_AUTHORITY_ENV);
        }
        let output = command.output().expect("timestamp requirement probe");
        let combined = format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            output.status.success() && combined.contains("test result: ok. 1 passed;"),
            "probe {mode} failed\n{combined}"
        );
    }

    #[test]
    fn unconfigured_authority_warning_fails_closed() {
        let source = include_str!("avc.rs");
        let production = source
            .split("\n// ---------------------------------------------------------------------------\n// Tests")
            .next()
            .expect("production section");
        assert!(
            !production.contains(
                "receipt emission will use local EXOCHAIN HLC finality unless external timestamp proof is explicitly required"
            ),
            "unconfigured timestamp authority must not warn that receipt emission uses the local HLC"
        );
        assert!(
            production.contains(
                "receipt emission fails closed unless {AVC_REQUIRE_EXTERNAL_TIMESTAMP_AUTHORITY_ENV} is set to false or 0"
            ),
            "unconfigured timestamp authority must warn that receipt emission fails closed"
        );
    }
}
