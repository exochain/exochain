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

//! AVC trust receipts.
//!
//! A trust receipt records a validation decision (or executed action)
//! and is signed by the validator. Receipts are deterministic and
//! domain-tagged so they cannot be confused with credentials or
//! revocations on the wire.

use exo_core::{Did, Hash256, PublicKey, Signature, Timestamp, crypto, hash::hash_structured};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use crate::{
    credential::AVC_SCHEMA_VERSION,
    error::AvcError,
    validation::{
        AvcActionDescriptor, AvcDecision, AvcReasonCode, AvcValidationResult,
        DecodedAvcActionSignaturePayload, avc_action_commitment_hash_for_credential_id,
        avc_action_descriptor_hash, decode_avc_action_signature_payload,
    },
};

/// Domain tag for AVC trust receipts.
pub const AVC_RECEIPT_SIGNING_DOMAIN: &str = "exo.avc.receipt.v1";
/// Domain tag for externally signed AVC receipt timestamp proofs.
pub const AVC_RECEIPT_EXTERNAL_TIMESTAMP_DOMAIN: &str = "exo.avc.receipt.external_timestamp.v1";
/// Domain tag for the receipt evidence subject sent to external timestamp
/// authorities.
pub const AVC_RECEIPT_EVIDENCE_SUBJECT_DOMAIN: &str = "exo.avc.receipt.evidence_subject.v1";
/// Domain tag for the versioned signing-payload variant used only when a
/// receipt preserves the subject (agent) action attestation. Receipts
/// without an attestation keep their original payloads byte-for-byte.
pub const AVC_RECEIPT_SUBJECT_ATTESTED_SIGNING_DOMAIN: &str = "exo.avc.receipt.subject_attested.v1";

/// Serde helpers for raw signed bytes: lowercase hex in human-readable
/// formats (JSON) and a CBOR byte string otherwise.
mod raw_bytes {
    use serde::{Deserialize, Deserializer, Serializer, de::Error as _};

    pub fn serialize<S: Serializer>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
        if serializer.is_human_readable() {
            serializer.serialize_str(&hex::encode(bytes))
        } else {
            serializer.serialize_bytes(bytes)
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<u8>, D::Error> {
        if deserializer.is_human_readable() {
            let text = String::deserialize(deserializer)?;
            hex::decode(text).map_err(D::Error::custom)
        } else {
            let bytes: serde_bytes_compat::ByteBuf = Deserialize::deserialize(deserializer)?;
            Ok(bytes.0)
        }
    }

    pub mod option {
        use serde::{Deserialize, Deserializer, Serializer};

        #[derive(serde::Serialize, serde::Deserialize)]
        struct Wrapped(#[serde(with = "super")] Vec<u8>);

        #[allow(clippy::ref_option)]
        pub fn serialize<S: Serializer>(
            bytes: &Option<Vec<u8>>,
            serializer: S,
        ) -> Result<S::Ok, S::Error> {
            match bytes {
                Some(bytes) => super::serialize(bytes, serializer),
                None => serializer.serialize_none(),
            }
        }

        pub fn deserialize<'de, D: Deserializer<'de>>(
            deserializer: D,
        ) -> Result<Option<Vec<u8>>, D::Error> {
            Ok(Option::<Wrapped>::deserialize(deserializer)?.map(|wrapped| wrapped.0))
        }
    }

    /// Minimal byte-buffer visitor so the crate needs no extra dependency.
    mod serde_bytes_compat {
        use serde::de::{Deserialize, Deserializer, SeqAccess, Visitor};

        pub struct ByteBuf(pub Vec<u8>);

        impl<'de> Deserialize<'de> for ByteBuf {
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                struct BytesVisitor;
                impl<'de> Visitor<'de> for BytesVisitor {
                    type Value = ByteBuf;
                    fn expecting(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
                        f.write_str("a byte string")
                    }
                    fn visit_bytes<E>(self, v: &[u8]) -> Result<ByteBuf, E> {
                        Ok(ByteBuf(v.to_vec()))
                    }
                    fn visit_byte_buf<E>(self, v: Vec<u8>) -> Result<ByteBuf, E> {
                        Ok(ByteBuf(v))
                    }
                    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<ByteBuf, A::Error> {
                        let mut out = Vec::new();
                        while let Some(byte) = seq.next_element::<u8>()? {
                            out.push(byte);
                        }
                        Ok(ByteBuf(out))
                    }
                }
                deserializer.deserialize_byte_buf(BytesVisitor)
            }
        }
    }
}

/// Verified subject (agent) action attestation preserved on a receipt.
///
/// `signed_bytes` are the exact bytes the subject signed — the canonical
/// [`crate::validation::avc_action_signature_payload`] — so an offline
/// verifier checks the signature over stored bytes rather than a
/// reconstruction. `validation_now` is the subject-signed time and is kept
/// distinct from the validator's trusted receipt `created_at`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AvcSubjectAttestation {
    pub subject_did: Did,
    pub subject_public_key: PublicKey,
    pub subject_signature: Signature,
    pub validation_now: Timestamp,
    #[serde(with = "raw_bytes")]
    pub signed_bytes: Vec<u8>,
}

impl AvcSubjectAttestation {
    /// Verify the subject signature over the stored bytes and decode them.
    ///
    /// Checks that the signature is valid for `subject_public_key`, that the
    /// bytes are a canonical subject action signing payload, that its actor
    /// is `subject_did`, and that its signed time equals `validation_now`.
    ///
    /// # Errors
    /// Returns [`AvcError::InvalidInput`] naming the failed check.
    pub fn verify(&self) -> Result<DecodedAvcActionSignaturePayload, AvcError> {
        if self.subject_signature.is_empty() {
            return Err(AvcError::InvalidInput {
                reason: "subject attestation signature is empty".into(),
            });
        }
        if !crypto::verify(
            &self.signed_bytes,
            &self.subject_signature,
            &self.subject_public_key,
        ) {
            return Err(AvcError::InvalidInput {
                reason: "subject attestation signature is invalid".into(),
            });
        }
        let decoded = decode_avc_action_signature_payload(&self.signed_bytes)?;
        if decoded.action.actor_did != self.subject_did {
            return Err(AvcError::InvalidInput {
                reason: "subject attestation actor does not match subject DID".into(),
            });
        }
        if decoded.validation_now != self.validation_now {
            return Err(AvcError::InvalidInput {
                reason: "subject attestation signed time does not match validation_now".into(),
            });
        }
        Ok(decoded)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AvcTrustReceipt {
    pub schema_version: u16,
    pub receipt_id: Hash256,
    pub credential_id: Hash256,
    pub action_id: Option<Hash256>,
    #[serde(default)]
    pub action_commitment_hash: Option<Hash256>,
    #[serde(default)]
    pub action_descriptor: Option<AvcActionDescriptor>,
    #[serde(default)]
    pub action_descriptor_hash: Option<Hash256>,
    #[serde(default)]
    pub llm_usage_evidence_hash: Option<Hash256>,
    /// Bound payment-evidence hash from the x402 adapter. Never a header.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payment_evidence_hash: Option<Hash256>,
    #[serde(default)]
    pub previous_receipt_hash: Option<Hash256>,
    #[serde(default)]
    pub timestamp_provenance: Option<AvcReceiptTimestampProvenance>,
    #[serde(default)]
    pub external_timestamp_proof: Option<AvcReceiptExternalTimestampProof>,
    pub validator_did: Did,
    pub decision: AvcDecision,
    pub reason_codes: Vec<AvcReasonCode>,
    pub created_at: Timestamp,
    pub validation_hash: Hash256,
    pub signature: Signature,
    /// Verified subject (agent) attestation. Present only on receipts emitted
    /// with the subject-attested signing payload.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject_attestation: Option<AvcSubjectAttestation>,
    /// Exact bytes the validator signed. Not part of the signing payload; a
    /// verifier must check these equal the recomputed payload whose digest
    /// is `receipt_id`, then check `signature` over them.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "raw_bytes::option"
    )]
    pub signed_payload: Option<Vec<u8>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AvcReceiptTimestampProvenance {
    PostgresClockTimestamp,
    LocalHybridLogicalClock,
    FixedTestTimestamp,
    ExternalTimestampAuthority,
}

/// Optional local evidence included in extended trust receipt payloads.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AvcTrustReceiptEvidence {
    /// Hash committing to the credential action being receipted.
    pub action_commitment_hash: Option<Hash256>,
    /// Minimal canonical action meaning embedded for audit reconstruction.
    pub action_descriptor: Option<AvcActionDescriptor>,
    /// EXOCHAIN LYNK Protocol evidence hash for LLM/MCP usage receipts.
    pub llm_usage_evidence_hash: Option<Hash256>,
    /// Bound payment-evidence hash recorded from the PDP/x402 adapter.
    pub payment_evidence_hash: Option<Hash256>,
    /// Previous receipt hash used to link extended receipts in order.
    pub previous_receipt_hash: Option<Hash256>,
    /// Source of the trusted timestamp used for this receipt.
    pub timestamp_provenance: Option<AvcReceiptTimestampProvenance>,
    /// Externally signed timestamp proof over the receipt evidence subject.
    pub external_timestamp_proof: Option<AvcReceiptExternalTimestampProof>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AvcReceiptEvidenceSubject {
    pub credential_id: Hash256,
    pub action_id: Hash256,
    pub action_commitment_hash: Hash256,
    pub action_descriptor_hash: Hash256,
    pub previous_receipt_hash: Option<Hash256>,
}

#[derive(Serialize)]
struct AvcReceiptEvidenceSubjectPayload<'a> {
    domain: &'static str,
    schema_version: u16,
    credential_id: &'a Hash256,
    action_id: &'a Hash256,
    action_commitment_hash: &'a Hash256,
    action_descriptor_hash: &'a Hash256,
    previous_receipt_hash: Option<&'a Hash256>,
}

impl AvcReceiptEvidenceSubject {
    /// Return the exact canonical byte payload committed by the EXOCHAIN
    /// subject hash and sent to RFC 3161 timestamp authorities as the
    /// SHA-256 message-imprint preimage.
    ///
    /// # Errors
    /// Returns [`AvcError::Serialization`] when CBOR encoding fails.
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, AvcError> {
        let payload = AvcReceiptEvidenceSubjectPayload {
            domain: AVC_RECEIPT_EVIDENCE_SUBJECT_DOMAIN,
            schema_version: AVC_SCHEMA_VERSION,
            credential_id: &self.credential_id,
            action_id: &self.action_id,
            action_commitment_hash: &self.action_commitment_hash,
            action_descriptor_hash: &self.action_descriptor_hash,
            previous_receipt_hash: self.previous_receipt_hash.as_ref(),
        };
        let mut bytes = Vec::new();
        ciborium::ser::into_writer(&payload, &mut bytes)?;
        Ok(bytes)
    }

    /// Hash the exact receipt evidence subject that an external timestamp
    /// authority signs. This subject intentionally excludes the node signature
    /// and final receipt hash to avoid circular evidence.
    ///
    /// # Errors
    /// Returns [`AvcError::Serialization`] when CBOR encoding fails.
    pub fn hash(&self) -> Result<Hash256, AvcError> {
        Ok(Hash256::digest(&self.canonical_bytes()?))
    }

    /// Compute the RFC 3161 SHA-256 `MessageImprint.hashedMessage` for the
    /// same canonical evidence-subject bytes committed by [`Self::hash`].
    ///
    /// # Errors
    /// Returns [`AvcError::Serialization`] when CBOR encoding fails.
    pub fn rfc3161_sha256_message_imprint(&self) -> Result<[u8; 32], AvcError> {
        let digest = Sha256::digest(self.canonical_bytes()?);
        let mut imprint = [0u8; 32];
        imprint.copy_from_slice(&digest);
        Ok(imprint)
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum AvcReceiptExternalTimestampProofKind {
    #[default]
    JsonEd25519,
    Rfc3161,
}

impl AvcReceiptExternalTimestampProofKind {
    const fn is_json_ed25519(&self) -> bool {
        matches!(self, Self::JsonEd25519)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AvcReceiptRfc3161TrustAnchorKind {
    SignerSpki,
    IssuingCaSpki,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AvcReceiptRfc3161TimestampProof {
    pub message_imprint_sha256_hex: String,
    pub token_der_base64: String,
    pub policy_oid: String,
    pub serial_number_hex: String,
    pub nonce_hex: String,
    pub tsa_subject: String,
    pub tsa_public_key_spki_der_hex: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tsa_trust_anchor_kind: Option<AvcReceiptRfc3161TrustAnchorKind>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tsa_trust_anchor_spki_der_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tsa_issuer_subject: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AvcReceiptExternalTimestampProof {
    pub authority_did: Did,
    pub subject_hash: Hash256,
    pub issued_at: Timestamp,
    pub signature: Signature,
    #[serde(
        default,
        skip_serializing_if = "AvcReceiptExternalTimestampProofKind::is_json_ed25519"
    )]
    pub proof_kind: AvcReceiptExternalTimestampProofKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rfc3161: Option<AvcReceiptRfc3161TimestampProof>,
}

#[derive(Serialize)]
struct AvcReceiptExternalTimestampSigningPayload<'a> {
    domain: &'static str,
    schema_version: u16,
    authority_did: &'a Did,
    subject_hash: &'a Hash256,
    issued_at: &'a Timestamp,
}

impl AvcReceiptExternalTimestampProof {
    #[must_use]
    pub fn unsigned(authority_did: Did, subject_hash: Hash256, issued_at: Timestamp) -> Self {
        Self {
            authority_did,
            subject_hash,
            issued_at,
            signature: Signature::empty(),
            proof_kind: AvcReceiptExternalTimestampProofKind::JsonEd25519,
            rfc3161: None,
        }
    }

    #[must_use]
    pub fn rfc3161(
        authority_did: Did,
        subject_hash: Hash256,
        issued_at: Timestamp,
        rfc3161: AvcReceiptRfc3161TimestampProof,
    ) -> Self {
        Self {
            authority_did,
            subject_hash,
            issued_at,
            signature: Signature::empty(),
            proof_kind: AvcReceiptExternalTimestampProofKind::Rfc3161,
            rfc3161: Some(rfc3161),
        }
    }

    /// Build and sign an external timestamp proof.
    ///
    /// # Errors
    /// Returns [`AvcError::Serialization`] when CBOR encoding fails.
    pub fn signed<F>(
        authority_did: Did,
        subject_hash: Hash256,
        issued_at: Timestamp,
        sign: F,
    ) -> Result<Self, AvcError>
    where
        F: FnOnce(&[u8]) -> Signature,
    {
        let mut proof = Self::unsigned(authority_did, subject_hash, issued_at);
        let payload = proof.signing_payload()?;
        proof.signature = sign(&payload);
        Ok(proof)
    }

    /// Return the canonical payload signed by the external timestamp
    /// authority.
    ///
    /// # Errors
    /// Returns [`AvcError::Serialization`] when CBOR encoding fails.
    pub fn signing_payload(&self) -> Result<Vec<u8>, AvcError> {
        let payload = AvcReceiptExternalTimestampSigningPayload {
            domain: AVC_RECEIPT_EXTERNAL_TIMESTAMP_DOMAIN,
            schema_version: AVC_SCHEMA_VERSION,
            authority_did: &self.authority_did,
            subject_hash: &self.subject_hash,
            issued_at: &self.issued_at,
        };
        let mut bytes = Vec::new();
        ciborium::ser::into_writer(&payload, &mut bytes)?;
        Ok(bytes)
    }

    /// Verify the external timestamp authority signature.
    ///
    /// # Errors
    /// Returns [`AvcError::Serialization`] when CBOR encoding fails.
    pub fn verify_signature(&self, public_key: &PublicKey) -> Result<bool, AvcError> {
        if self.proof_kind != AvcReceiptExternalTimestampProofKind::JsonEd25519 {
            return Ok(false);
        }
        if self.signature.is_empty() {
            return Ok(false);
        }
        Ok(crypto::verify(
            &self.signing_payload()?,
            &self.signature,
            public_key,
        ))
    }
}

#[derive(Serialize)]
struct ReceiptSigningPayload<'a> {
    domain: &'static str,
    schema_version: u16,
    credential_id: &'a Hash256,
    action_id: Option<&'a Hash256>,
    validator_did: &'a Did,
    decision: &'a AvcDecision,
    reason_codes: &'a [AvcReasonCode],
    created_at: &'a Timestamp,
    validation_hash: &'a Hash256,
}

#[derive(Serialize)]
struct ExtendedReceiptSigningPayload<'a> {
    domain: &'static str,
    schema_version: u16,
    credential_id: &'a Hash256,
    action_id: Option<&'a Hash256>,
    action_commitment_hash: Option<&'a Hash256>,
    action_descriptor: Option<&'a AvcActionDescriptor>,
    action_descriptor_hash: Option<&'a Hash256>,
    llm_usage_evidence_hash: Option<&'a Hash256>,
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
struct PaymentBoundExtendedReceiptSigningPayload<'a> {
    domain: &'static str,
    schema_version: u16,
    credential_id: &'a Hash256,
    action_id: Option<&'a Hash256>,
    action_commitment_hash: Option<&'a Hash256>,
    action_descriptor: Option<&'a AvcActionDescriptor>,
    action_descriptor_hash: Option<&'a Hash256>,
    llm_usage_evidence_hash: Option<&'a Hash256>,
    payment_evidence_hash: &'a Hash256,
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
struct SubjectAttestedReceiptSigningPayload<'a> {
    domain: &'static str,
    schema_version: u16,
    credential_id: &'a Hash256,
    action_id: Option<&'a Hash256>,
    action_commitment_hash: Option<&'a Hash256>,
    action_descriptor: Option<&'a AvcActionDescriptor>,
    action_descriptor_hash: Option<&'a Hash256>,
    llm_usage_evidence_hash: Option<&'a Hash256>,
    payment_evidence_hash: Option<&'a Hash256>,
    previous_receipt_hash: Option<&'a Hash256>,
    timestamp_provenance: Option<&'a AvcReceiptTimestampProvenance>,
    external_timestamp_proof: Option<&'a AvcReceiptExternalTimestampProof>,
    subject_attestation: &'a AvcSubjectAttestation,
    validator_did: &'a Did,
    decision: &'a AvcDecision,
    reason_codes: &'a [AvcReasonCode],
    created_at: &'a Timestamp,
    validation_hash: &'a Hash256,
}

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

impl AvcTrustReceipt {
    #[must_use]
    pub fn has_extended_evidence(&self) -> bool {
        self.action_commitment_hash.is_some()
            || self.action_descriptor.is_some()
            || self.action_descriptor_hash.is_some()
            || self.llm_usage_evidence_hash.is_some()
            || self.payment_evidence_hash.is_some()
            || self.previous_receipt_hash.is_some()
            || self.timestamp_provenance.is_some()
            || self.external_timestamp_proof.is_some()
            || self.subject_attestation.is_some()
    }

    /// Compute the canonical signing payload bytes for this receipt.
    ///
    /// # Errors
    /// Returns [`AvcError::Serialization`] when CBOR encoding fails.
    pub fn signing_payload(&self) -> Result<Vec<u8>, AvcError> {
        let mut buf = Vec::new();
        if let Some(subject_attestation) = self.subject_attestation.as_ref() {
            let payload = SubjectAttestedReceiptSigningPayload {
                domain: AVC_RECEIPT_SUBJECT_ATTESTED_SIGNING_DOMAIN,
                schema_version: self.schema_version,
                credential_id: &self.credential_id,
                action_id: self.action_id.as_ref(),
                action_commitment_hash: self.action_commitment_hash.as_ref(),
                action_descriptor: self.action_descriptor.as_ref(),
                action_descriptor_hash: self.action_descriptor_hash.as_ref(),
                llm_usage_evidence_hash: self.llm_usage_evidence_hash.as_ref(),
                payment_evidence_hash: self.payment_evidence_hash.as_ref(),
                previous_receipt_hash: self.previous_receipt_hash.as_ref(),
                timestamp_provenance: self.timestamp_provenance.as_ref(),
                external_timestamp_proof: self.external_timestamp_proof.as_ref(),
                subject_attestation,
                validator_did: &self.validator_did,
                decision: &self.decision,
                reason_codes: &self.reason_codes,
                created_at: &self.created_at,
                validation_hash: &self.validation_hash,
            };
            ciborium::ser::into_writer(&payload, &mut buf)?;
        } else if let Some(payment_evidence_hash) = self.payment_evidence_hash.as_ref() {
            let payload = PaymentBoundExtendedReceiptSigningPayload {
                domain: AVC_RECEIPT_SIGNING_DOMAIN,
                schema_version: self.schema_version,
                credential_id: &self.credential_id,
                action_id: self.action_id.as_ref(),
                action_commitment_hash: self.action_commitment_hash.as_ref(),
                action_descriptor: self.action_descriptor.as_ref(),
                action_descriptor_hash: self.action_descriptor_hash.as_ref(),
                llm_usage_evidence_hash: self.llm_usage_evidence_hash.as_ref(),
                payment_evidence_hash,
                previous_receipt_hash: self.previous_receipt_hash.as_ref(),
                timestamp_provenance: self.timestamp_provenance.as_ref(),
                external_timestamp_proof: self.external_timestamp_proof.as_ref(),
                validator_did: &self.validator_did,
                decision: &self.decision,
                reason_codes: &self.reason_codes,
                created_at: &self.created_at,
                validation_hash: &self.validation_hash,
            };
            ciborium::ser::into_writer(&payload, &mut buf)?;
        } else if self.has_extended_evidence() {
            let payload = ExtendedReceiptSigningPayload {
                domain: AVC_RECEIPT_SIGNING_DOMAIN,
                schema_version: self.schema_version,
                credential_id: &self.credential_id,
                action_id: self.action_id.as_ref(),
                action_commitment_hash: self.action_commitment_hash.as_ref(),
                action_descriptor: self.action_descriptor.as_ref(),
                action_descriptor_hash: self.action_descriptor_hash.as_ref(),
                llm_usage_evidence_hash: self.llm_usage_evidence_hash.as_ref(),
                previous_receipt_hash: self.previous_receipt_hash.as_ref(),
                timestamp_provenance: self.timestamp_provenance.as_ref(),
                external_timestamp_proof: self.external_timestamp_proof.as_ref(),
                validator_did: &self.validator_did,
                decision: &self.decision,
                reason_codes: &self.reason_codes,
                created_at: &self.created_at,
                validation_hash: &self.validation_hash,
            };
            ciborium::ser::into_writer(&payload, &mut buf)?;
        } else {
            let payload = ReceiptSigningPayload {
                domain: AVC_RECEIPT_SIGNING_DOMAIN,
                schema_version: self.schema_version,
                credential_id: &self.credential_id,
                action_id: self.action_id.as_ref(),
                validator_did: &self.validator_did,
                decision: &self.decision,
                reason_codes: &self.reason_codes,
                created_at: &self.created_at,
                validation_hash: &self.validation_hash,
            };
            ciborium::ser::into_writer(&payload, &mut buf)?;
        }
        Ok(buf)
    }

    /// Recompute the receipt's content-addressed hash from its signed
    /// fields. Used to detect tampering.
    ///
    /// # Errors
    /// Returns [`AvcError::Serialization`] when CBOR encoding fails.
    pub fn recompute_id(&self) -> Result<Hash256, AvcError> {
        Ok(Hash256::digest(&self.signing_payload()?))
    }

    /// Return the supported signing payload whose digest matches the stored
    /// receipt ID, preferring the current canonical representation.
    ///
    /// Pre-LYNK extended receipts are matched only when no LLM usage evidence
    /// hash is present. Current receipt generation remains canonical.
    ///
    /// # Errors
    /// Returns [`AvcError::Serialization`] when CBOR encoding fails.
    pub(crate) fn signing_payload_matching_receipt_id(&self) -> Result<Option<Vec<u8>>, AvcError> {
        let current_payload = self.signing_payload()?;
        if Hash256::digest(&current_payload) == self.receipt_id {
            return Ok(Some(current_payload));
        }

        if self.schema_version != AVC_SCHEMA_VERSION
            || !self.has_extended_evidence()
            || self.llm_usage_evidence_hash.is_some()
            || self.subject_attestation.is_some()
        {
            return Ok(None);
        }

        let historical_payload = PreLynkExtendedReceiptSigningPayload {
            domain: AVC_RECEIPT_SIGNING_DOMAIN,
            schema_version: self.schema_version,
            credential_id: &self.credential_id,
            action_id: self.action_id.as_ref(),
            action_commitment_hash: self.action_commitment_hash.as_ref(),
            action_descriptor: self.action_descriptor.as_ref(),
            action_descriptor_hash: self.action_descriptor_hash.as_ref(),
            previous_receipt_hash: self.previous_receipt_hash.as_ref(),
            timestamp_provenance: self.timestamp_provenance.as_ref(),
            external_timestamp_proof: self.external_timestamp_proof.as_ref(),
            validator_did: &self.validator_did,
            decision: &self.decision,
            reason_codes: &self.reason_codes,
            created_at: &self.created_at,
            validation_hash: &self.validation_hash,
        };
        let mut bytes = Vec::new();
        ciborium::ser::into_writer(&historical_payload, &mut bytes)?;
        if Hash256::digest(&bytes) == self.receipt_id {
            Ok(Some(bytes))
        } else {
            Ok(None)
        }
    }

    /// Returns true when `receipt_id` matches the current canonical signing payload.
    ///
    /// # Errors
    /// Returns [`AvcError::Serialization`] when CBOR encoding fails.
    pub fn verify_id(&self) -> Result<bool, AvcError> {
        Ok(self.recompute_id()? == self.receipt_id)
    }

    /// Verify the validator signature over the stored `signed_payload`.
    ///
    /// Requires that `signed_payload` is present, that it equals the
    /// recomputed canonical signing payload, that its digest is
    /// `receipt_id`, and that `signature` verifies over it.
    ///
    /// # Errors
    /// Returns [`AvcError::InvalidInput`] naming the failed check, or
    /// [`AvcError::Serialization`] when CBOR encoding fails.
    pub fn verify_signed_payload(&self, validator_public_key: &PublicKey) -> Result<(), AvcError> {
        let Some(signed_payload) = self.signed_payload.as_deref() else {
            return Err(AvcError::InvalidInput {
                reason: "receipt does not carry its validator signed bytes".into(),
            });
        };
        if self.signing_payload()? != signed_payload {
            return Err(AvcError::InvalidInput {
                reason: "receipt signed bytes do not match its signed fields".into(),
            });
        }
        if Hash256::digest(signed_payload) != self.receipt_id {
            return Err(AvcError::InvalidInput {
                reason: "receipt ID is not the digest of its signed bytes".into(),
            });
        }
        if self.signature.is_empty()
            || !crypto::verify(signed_payload, &self.signature, validator_public_key)
        {
            return Err(AvcError::InvalidInput {
                reason: "receipt validator signature is invalid".into(),
            });
        }
        Ok(())
    }

    /// Verify the preserved subject attestation and bind it to this receipt.
    ///
    /// Runs [`AvcSubjectAttestation::verify`], then requires the subject's
    /// signed action to match this receipt's credential ID, action ID,
    /// action commitment hash and (when present) action descriptor.
    ///
    /// # Errors
    /// Returns [`AvcError::InvalidInput`] naming the failed check.
    pub fn verify_subject_attestation(&self) -> Result<DecodedAvcActionSignaturePayload, AvcError> {
        let Some(attestation) = self.subject_attestation.as_ref() else {
            return Err(AvcError::InvalidInput {
                reason: "receipt does not carry a subject attestation".into(),
            });
        };
        let decoded = attestation.verify()?;
        if decoded.credential_id != self.credential_id {
            return Err(AvcError::InvalidInput {
                reason: "subject attestation credential does not match receipt".into(),
            });
        }
        if self.action_id != Some(decoded.action.action_id) {
            return Err(AvcError::InvalidInput {
                reason: "subject attestation action does not match receipt".into(),
            });
        }
        let commitment = avc_action_commitment_hash_for_credential_id(
            &decoded.credential_id,
            &decoded.action,
            &decoded.validation_now,
        )?;
        if self.action_commitment_hash != Some(commitment) {
            return Err(AvcError::InvalidInput {
                reason: "subject attestation does not match receipt action commitment".into(),
            });
        }
        let signed_descriptor = AvcActionDescriptor::from_action(&decoded.action);
        if let Some(descriptor) = self.action_descriptor.as_ref()
            && *descriptor != signed_descriptor
        {
            return Err(AvcError::InvalidInput {
                reason: "subject attestation does not match receipt action descriptor".into(),
            });
        }
        // The descriptor hash is what the RFC 3161 evidence subject covers, so
        // it must be the hash of the descriptor the subject actually signed.
        if let Some(descriptor_hash) = self.action_descriptor_hash
            && descriptor_hash != avc_action_descriptor_hash(&signed_descriptor)?
        {
            return Err(AvcError::InvalidInput {
                reason: "receipt action descriptor hash does not match the signed action".into(),
            });
        }
        Ok(decoded)
    }
}

/// Build and sign a trust receipt for the given validation result.
///
/// The receipt's `validation_hash` is a canonical hash over the
/// `AvcValidationResult` so auditors can later prove which decision
/// produced this receipt.
///
/// # Errors
/// Returns [`AvcError::Serialization`] when CBOR encoding fails.
pub fn create_trust_receipt<F>(
    validation: &AvcValidationResult,
    action_id: Option<Hash256>,
    validator_did: Did,
    now: Timestamp,
    sign: F,
) -> Result<AvcTrustReceipt, AvcError>
where
    F: FnOnce(&[u8]) -> Signature,
{
    create_trust_receipt_with_evidence(
        validation,
        action_id,
        AvcTrustReceiptEvidence::default(),
        validator_did,
        now,
        sign,
    )
}

/// Build and sign a trust receipt with local evidence fields.
///
/// When all evidence fields are absent, this preserves the legacy v1
/// signing payload exactly. When any evidence field is present, all
/// evidence fields are included in the signed payload and receipt ID.
///
/// # Errors
/// Returns [`AvcError::Serialization`] when CBOR encoding fails.
pub fn create_trust_receipt_with_evidence<F>(
    validation: &AvcValidationResult,
    action_id: Option<Hash256>,
    evidence: AvcTrustReceiptEvidence,
    validator_did: Did,
    now: Timestamp,
    sign: F,
) -> Result<AvcTrustReceipt, AvcError>
where
    F: FnOnce(&[u8]) -> Signature,
{
    build_trust_receipt(
        validation,
        action_id,
        evidence,
        None,
        validator_did,
        now,
        sign,
    )
}

/// Build and sign a trust receipt that preserves a verified subject (agent)
/// attestation, using the [`AVC_RECEIPT_SUBJECT_ATTESTED_SIGNING_DOMAIN`]
/// payload variant.
///
/// The attestation is verified and bound to the receipt before signing.
///
/// # Errors
/// Returns [`AvcError::InvalidInput`] when the attestation does not verify
/// or does not match the receipt, or [`AvcError::Serialization`] when CBOR
/// encoding fails.
pub fn create_trust_receipt_with_subject_attestation<F>(
    validation: &AvcValidationResult,
    action_id: Option<Hash256>,
    evidence: AvcTrustReceiptEvidence,
    subject_attestation: AvcSubjectAttestation,
    validator_did: Did,
    now: Timestamp,
    sign: F,
) -> Result<AvcTrustReceipt, AvcError>
where
    F: FnOnce(&[u8]) -> Signature,
{
    let receipt = build_trust_receipt(
        validation,
        action_id,
        evidence,
        Some(subject_attestation),
        validator_did,
        now,
        |_| Signature::empty(),
    )?;
    receipt.verify_subject_attestation()?;
    let mut receipt = receipt;
    let payload = receipt
        .signed_payload
        .clone()
        .ok_or_else(|| AvcError::InvalidInput {
            reason: "receipt signed bytes were not recorded".into(),
        })?;
    receipt.signature = sign(&payload);
    Ok(receipt)
}

fn build_trust_receipt<F>(
    validation: &AvcValidationResult,
    action_id: Option<Hash256>,
    evidence: AvcTrustReceiptEvidence,
    subject_attestation: Option<AvcSubjectAttestation>,
    validator_did: Did,
    now: Timestamp,
    sign: F,
) -> Result<AvcTrustReceipt, AvcError>
where
    F: FnOnce(&[u8]) -> Signature,
{
    let validation_hash = hash_structured(validation).map_err(AvcError::from)?;
    let action_descriptor_hash = evidence
        .action_descriptor
        .as_ref()
        .map(avc_action_descriptor_hash)
        .transpose()?;

    // Build the receipt with an empty signature first so we can compute
    // its content-addressed ID over the canonical signing payload.
    let mut receipt = AvcTrustReceipt {
        schema_version: AVC_SCHEMA_VERSION,
        receipt_id: Hash256::ZERO,
        credential_id: validation.credential_id,
        action_id,
        action_commitment_hash: evidence.action_commitment_hash,
        action_descriptor: evidence.action_descriptor,
        action_descriptor_hash,
        llm_usage_evidence_hash: evidence.llm_usage_evidence_hash,
        payment_evidence_hash: evidence.payment_evidence_hash,
        previous_receipt_hash: evidence.previous_receipt_hash,
        timestamp_provenance: evidence.timestamp_provenance,
        external_timestamp_proof: evidence.external_timestamp_proof,
        validator_did,
        decision: validation.decision,
        reason_codes: validation.reason_codes.clone(),
        created_at: now,
        validation_hash,
        signature: Signature::empty(),
        subject_attestation,
        signed_payload: None,
    };

    let payload = receipt.signing_payload()?;
    receipt.receipt_id = Hash256::digest(&payload);
    receipt.signature = sign(&payload);
    receipt.signed_payload = Some(payload);
    Ok(receipt)
}

#[cfg(test)]
mod tests {
    use exo_core::crypto::KeyPair;

    use super::*;
    use crate::{
        credential::{
            issue_avc,
            test_support::{baseline_draft, did, ts},
        },
        registry::AvcRegistryWrite,
        validation::{
            AvcActionDescriptor, AvcActionRequest, AvcDecision, AvcReasonCode,
            AvcValidationRequest, avc_action_descriptor_hash, validate_avc,
        },
    };

    fn fixed_signature() -> Signature {
        Signature::from_bytes([7u8; 64])
    }

    fn fresh_issuer() -> KeyPair {
        KeyPair::from_secret_bytes([0x11; 32]).expect("valid seed")
    }

    fn sample_validation() -> (AvcValidationResult, Hash256) {
        // Build a registry with a known issuer key, issue a credential,
        // and validate it so we have a real validation result.
        let issuer_kp = fresh_issuer();
        let mut registry = crate::registry::InMemoryAvcRegistry::new();
        registry.put_public_key(did("issuer"), issuer_kp.public);
        let cred = issue_avc(baseline_draft(), |bytes| issuer_kp.sign(bytes)).unwrap();
        let id = cred.id().unwrap();
        let request = AvcValidationRequest {
            credential: cred,
            action: None,
            now: ts(1_500_000),
        };
        let result = validate_avc(&request, &registry).unwrap();
        (result, id)
    }

    fn sample_action_descriptor() -> AvcActionDescriptor {
        let action = AvcActionRequest {
            action_id: Hash256::from_bytes([0x42; 32]),
            actor_did: did("agent"),
            requested_permission: exo_authority::permission::Permission::Read,
            tool: Some("records.search".into()),
            target_did: Some(did("target")),
            data_class: None,
            estimated_budget_minor_units: Some(125),
            estimated_risk_bp: Some(25),
            human_approval: None,
            requires_human_approval: false,
            action_name: Some("records.search.case".into()),
        };
        AvcActionDescriptor::from_action(&action)
    }

    struct AttestedFixture {
        validation: AvcValidationResult,
        action: AvcActionRequest,
        attestation: AvcSubjectAttestation,
        evidence: AvcTrustReceiptEvidence,
        validator: KeyPair,
    }

    fn attested_fixture() -> AttestedFixture {
        let issuer_kp = fresh_issuer();
        let subject_kp = KeyPair::from_secret_bytes([0x22; 32]).expect("valid seed");
        let mut registry = crate::registry::InMemoryAvcRegistry::new();
        registry.put_public_key(did("issuer"), issuer_kp.public);
        let credential = issue_avc(baseline_draft(), |bytes| issuer_kp.sign(bytes)).unwrap();
        let action = AvcActionRequest {
            action_id: Hash256::from_bytes([0x42; 32]),
            actor_did: did("agent"),
            requested_permission: exo_authority::permission::Permission::Read,
            tool: Some("records.search".into()),
            target_did: Some(did("target")),
            data_class: None,
            estimated_budget_minor_units: Some(125),
            estimated_risk_bp: Some(25),
            human_approval: Some(crate::validation::AvcHumanApproval {
                approver_did: did("approver"),
                approved_at: ts(1_400_000),
                expires_at: Some(ts(1_900_000)),
                signature: Signature::from_bytes([9u8; 64]),
            }),
            requires_human_approval: true,
            action_name: Some("records.search.case".into()),
        };
        // Agent-signed time differs from the validator's trusted time.
        let agent_now = ts(1_500_000);
        let signed_bytes =
            crate::validation::avc_action_signature_payload(&credential, &action, &agent_now)
                .unwrap();
        let attestation = AvcSubjectAttestation {
            subject_did: did("agent"),
            subject_public_key: subject_kp.public,
            subject_signature: subject_kp.sign(&signed_bytes),
            validation_now: agent_now,
            signed_bytes,
        };
        let commitment =
            crate::validation::avc_action_commitment_hash(&credential, &action, &agent_now)
                .unwrap();
        let request = AvcValidationRequest {
            credential,
            action: None,
            now: ts(1_500_000),
        };
        let validation = validate_avc(&request, &registry).unwrap();
        let evidence = AvcTrustReceiptEvidence {
            action_commitment_hash: Some(commitment),
            action_descriptor: Some(AvcActionDescriptor::from_action(&action)),
            timestamp_provenance: Some(AvcReceiptTimestampProvenance::ExternalTimestampAuthority),
            ..AvcTrustReceiptEvidence::default()
        };
        AttestedFixture {
            validation,
            action,
            attestation,
            evidence,
            validator: KeyPair::from_secret_bytes([0x33; 32]).expect("valid seed"),
        }
    }

    fn attested_receipt(f: &AttestedFixture) -> AvcTrustReceipt {
        create_trust_receipt_with_subject_attestation(
            &f.validation,
            Some(f.action.action_id),
            f.evidence.clone(),
            f.attestation.clone(),
            did("validator"),
            ts(1_600_000),
            |bytes| f.validator.sign(bytes),
        )
        .unwrap()
    }

    #[test]
    fn subject_attested_receipt_verifies_signature_and_attestation() {
        let f = attested_fixture();
        let receipt = attested_receipt(&f);
        assert!(receipt.verify_id().unwrap());
        receipt.verify_signed_payload(&f.validator.public).unwrap();
        let decoded = receipt.verify_subject_attestation().unwrap();
        assert!(decoded.action.human_approval.is_some());
        let attestation = receipt.subject_attestation.as_ref().unwrap();
        assert_ne!(attestation.validation_now, receipt.created_at);
        let payload = receipt.signing_payload().unwrap();
        let needle = AVC_RECEIPT_SUBJECT_ATTESTED_SIGNING_DOMAIN.as_bytes();
        assert!(payload.windows(needle.len()).any(|w| w == needle));
    }

    #[test]
    fn subject_attested_receipt_round_trips_json_and_cbor() {
        let f = attested_fixture();
        let receipt = attested_receipt(&f);
        let json = serde_json::to_string(&receipt).unwrap();
        let from_json: AvcTrustReceipt = serde_json::from_str(&json).unwrap();
        assert_eq!(from_json, receipt);
        let mut cbor = Vec::new();
        ciborium::ser::into_writer(&receipt, &mut cbor).unwrap();
        let from_cbor: AvcTrustReceipt = ciborium::de::from_reader(cbor.as_slice()).unwrap();
        assert_eq!(from_cbor, receipt);
        from_json
            .verify_signed_payload(&f.validator.public)
            .unwrap();
    }

    #[test]
    fn legacy_receipt_serialization_omits_new_fields() {
        let (validation, _) = sample_validation();
        let mut receipt =
            create_trust_receipt(&validation, None, did("validator"), ts(2_000), |_| {
                fixed_signature()
            })
            .unwrap();
        receipt.signed_payload = None;
        let json = serde_json::to_value(&receipt).unwrap();
        assert!(json.get("subject_attestation").is_none());
        assert!(json.get("signed_payload").is_none());
        // A stored receipt without the new fields still deserializes.
        let decoded: AvcTrustReceipt = serde_json::from_value(json).unwrap();
        assert_eq!(decoded.subject_attestation, None);
        assert_eq!(decoded.signed_payload, None);
        assert!(decoded.verify_id().unwrap());
    }

    #[test]
    fn new_receipts_record_validator_signed_bytes() {
        let (validation, _) = sample_validation();
        let validator = KeyPair::from_secret_bytes([0x33; 32]).unwrap();
        let receipt = create_trust_receipt(&validation, None, did("validator"), ts(2_000), |b| {
            validator.sign(b)
        })
        .unwrap();
        assert_eq!(
            receipt.signed_payload.as_deref(),
            Some(receipt.signing_payload().unwrap().as_slice())
        );
        receipt.verify_signed_payload(&validator.public).unwrap();
    }

    #[test]
    fn verify_signed_payload_rejects_missing_tampered_and_wrong_key() {
        let f = attested_fixture();
        let receipt = attested_receipt(&f);

        let mut missing = receipt.clone();
        missing.signed_payload = None;
        assert!(missing.verify_signed_payload(&f.validator.public).is_err());

        let mut tampered = receipt.clone();
        tampered.signed_payload.as_mut().unwrap()[10] ^= 0x01;
        assert!(tampered.verify_signed_payload(&f.validator.public).is_err());

        let mut field = receipt.clone();
        field.created_at = ts(1_600_001);
        assert!(field.verify_signed_payload(&f.validator.public).is_err());

        let other = KeyPair::from_secret_bytes([0x44; 32]).unwrap();
        assert!(receipt.verify_signed_payload(&other.public).is_err());
    }

    #[test]
    fn subject_attestation_mutations_fail_verification() {
        let f = attested_fixture();
        let receipt = attested_receipt(&f);
        let mutate = |edit: &dyn Fn(&mut AvcSubjectAttestation)| {
            let mut r = receipt.clone();
            edit(r.subject_attestation.as_mut().unwrap());
            r.verify_subject_attestation()
        };
        // key
        let other = KeyPair::from_secret_bytes([0x55; 32]).unwrap();
        assert!(mutate(&|a| a.subject_public_key = other.public).is_err());
        // signature
        assert!(mutate(&|a| a.subject_signature = Signature::from_bytes([1u8; 64])).is_err());
        assert!(mutate(&|a| a.subject_signature = Signature::empty()).is_err());
        // payload bytes
        assert!(
            mutate(&|a| {
                let last = a.signed_bytes.len() - 1;
                a.signed_bytes[last] ^= 0x01;
            })
            .is_err()
        );
        // signed time
        assert!(mutate(&|a| a.validation_now = ts(1_500_001)).is_err());
        // subject identity
        assert!(mutate(&|a| a.subject_did = did("someone-else")).is_err());
        // Any attestation mutation also changes the validator-signed payload.
        let mut r = receipt.clone();
        r.subject_attestation.as_mut().unwrap().validation_now = ts(1_500_001);
        assert!(r.verify_signed_payload(&f.validator.public).is_err());
    }

    /// Mutating the receipt-side commitment fields an attestation is bound to
    /// (credential, action ID, action commitment, descriptor) fails the
    /// subject check even though the subject signature itself still verifies.
    #[test]
    fn receipt_commitment_mutations_fail_subject_attestation() {
        let f = attested_fixture();
        let receipt = attested_receipt(&f);
        receipt.verify_subject_attestation().unwrap();
        let mutate = |edit: &dyn Fn(&mut AvcTrustReceipt)| {
            let mut r = receipt.clone();
            edit(&mut r);
            r.subject_attestation.as_ref().unwrap().verify().unwrap();
            (
                r.verify_subject_attestation().is_err(),
                r.verify_signed_payload(&f.validator.public).is_err(),
            )
        };
        assert_eq!(
            mutate(&|r| r.credential_id = Hash256::from_bytes([0x71; 32])),
            (true, true)
        );
        assert_eq!(
            mutate(&|r| r.action_id = Some(Hash256::from_bytes([0x72; 32]))),
            (true, true)
        );
        assert_eq!(mutate(&|r| r.action_id = None), (true, true));
        assert_eq!(
            mutate(&|r| r.action_commitment_hash = Some(Hash256::from_bytes([0x73; 32]))),
            (true, true)
        );
        assert_eq!(mutate(&|r| r.action_commitment_hash = None), (true, true));
        assert_eq!(
            mutate(&|r| {
                let descriptor = r.action_descriptor.as_mut().unwrap();
                descriptor.estimated_budget_minor_units = Some(126);
            }),
            (true, true)
        );
    }

    /// Subject-attested payload vector captured from this tree (base
    /// 2fdf7899). New receipts are issued with this variant, so its signed
    /// bytes and receipt ID must not drift any more than the historical
    /// variants pinned in `historical_payload_vectors_match_pre_897_main`.
    #[test]
    fn subject_attested_payload_vector_is_stable() {
        let f = attested_fixture();
        let receipt = attested_receipt(&f);
        let attestation = receipt.subject_attestation.as_ref().unwrap();
        let payload = receipt.signing_payload().unwrap();
        assert_eq!(receipt.signed_payload.as_deref(), Some(payload.as_slice()));
        assert_eq!(Hash256::digest(&payload), receipt.receipt_id);
        assert_eq!(
            (
                receipt.receipt_id.to_string(),
                payload.len(),
                Hash256::digest(&attestation.signed_bytes).to_string(),
                attestation.signed_bytes.len(),
            ),
            (
                "689af46ece5518398f54d7523adf77a1c7aed268a3ce0ae6e768f5ae30af24ca".to_string(),
                2075,
                "89917b8513f08e6342e956d48993fd3ee27f0ebc5e3ffd72d677d3999b9c2a9b".to_string(),
                671,
            )
        );
    }

    #[test]
    fn subject_attestation_must_match_receipt_action() {
        let f = attested_fixture();
        let mut evidence = f.evidence.clone();
        evidence.action_commitment_hash = Some(Hash256::from_bytes([0x99; 32]));
        let result = create_trust_receipt_with_subject_attestation(
            &f.validation,
            Some(f.action.action_id),
            evidence,
            f.attestation.clone(),
            did("validator"),
            ts(1_600_000),
            |bytes| f.validator.sign(bytes),
        );
        assert!(result.is_err());

        let wrong_action = create_trust_receipt_with_subject_attestation(
            &f.validation,
            Some(Hash256::from_bytes([0x43; 32])),
            f.evidence.clone(),
            f.attestation.clone(),
            did("validator"),
            ts(1_600_000),
            |bytes| f.validator.sign(bytes),
        );
        assert!(wrong_action.is_err());
    }

    #[test]
    fn descriptor_hash_must_be_the_hash_of_the_signed_action() {
        let f = attested_fixture();
        let receipt = attested_receipt(&f);
        receipt.verify_subject_attestation().unwrap();

        // Descriptor matches the signed action, but the hash the timestamp
        // authority covered is for a different descriptor.
        let mut swapped = receipt.clone();
        swapped.action_descriptor_hash = Some(Hash256::from_bytes([0x5a; 32]));
        let error = swapped.verify_subject_attestation().unwrap_err();
        assert!(error.to_string().contains("descriptor hash"), "{error}");

        let mut hash_only = swapped;
        hash_only.action_descriptor = None;
        assert!(hash_only.verify_subject_attestation().is_err());
    }

    #[test]
    fn decode_rejects_non_canonical_and_wrong_domain_bytes() {
        let f = attested_fixture();
        let mut bytes = f.attestation.signed_bytes.clone();
        bytes.push(0x00);
        assert!(crate::validation::decode_avc_action_signature_payload(&bytes).is_err());
        let mut other_domain = Vec::new();
        ciborium::ser::into_writer(
            &crate::validation::DecodedAvcActionSignaturePayload {
                domain: "exo.other.v1".into(),
                ..crate::validation::decode_avc_action_signature_payload(
                    &f.attestation.signed_bytes,
                )
                .unwrap()
            },
            &mut other_domain,
        )
        .unwrap();
        assert!(crate::validation::decode_avc_action_signature_payload(&other_domain).is_err());
    }

    fn external_timestamp_proof(subject_hash: Hash256) -> AvcReceiptExternalTimestampProof {
        let authority = fresh_issuer();
        AvcReceiptExternalTimestampProof::signed(
            did("timestamp-authority"),
            subject_hash,
            ts(2_500),
            |bytes| authority.sign(bytes),
        )
        .unwrap()
    }

    /// Payload digests and lengths for every historical receipt variant,
    /// built from fixed inputs.
    fn historical_payload_vectors() -> Vec<(&'static str, String, usize)> {
        let (validation, action_id) = sample_validation();
        let validator = KeyPair::from_secret_bytes([0x21; 32]).expect("valid seed");
        let validator_did = did("golden-validator");
        let now = ts(1_700_000);
        let sign = |bytes: &[u8]| validator.sign(bytes);
        let mut out = Vec::new();
        let mut record = |name: &'static str, receipt: &AvcTrustReceipt, bytes: Vec<u8>| {
            assert_eq!(Hash256::digest(&bytes), receipt.receipt_id, "{name}");
            assert_eq!(
                receipt.signing_payload_matching_receipt_id().unwrap(),
                Some(bytes.clone()),
                "{name}"
            );
            out.push((name, receipt.receipt_id.to_string(), bytes.len()));
        };

        let legacy = create_trust_receipt(
            &validation,
            Some(action_id),
            validator_did.clone(),
            now,
            sign,
        )
        .unwrap();
        record("legacy", &legacy, legacy.signing_payload().unwrap());

        let evidence = AvcTrustReceiptEvidence {
            action_commitment_hash: Some(Hash256::from_bytes([0x61; 32])),
            action_descriptor: Some(sample_action_descriptor()),
            previous_receipt_hash: Some(Hash256::from_bytes([0x62; 32])),
            timestamp_provenance: Some(AvcReceiptTimestampProvenance::ExternalTimestampAuthority),
            external_timestamp_proof: Some(external_timestamp_proof(Hash256::from_bytes(
                [0x63; 32],
            ))),
            ..AvcTrustReceiptEvidence::default()
        };
        let extended = create_trust_receipt_with_evidence(
            &validation,
            Some(action_id),
            evidence.clone(),
            validator_did.clone(),
            now,
            sign,
        )
        .unwrap();
        record("extended", &extended, extended.signing_payload().unwrap());

        let llm = create_trust_receipt_with_evidence(
            &validation,
            Some(action_id),
            AvcTrustReceiptEvidence {
                llm_usage_evidence_hash: Some(Hash256::from_bytes([0x64; 32])),
                ..evidence.clone()
            },
            validator_did.clone(),
            now,
            sign,
        )
        .unwrap();
        record("llm_usage", &llm, llm.signing_payload().unwrap());

        let payment = create_trust_receipt_with_evidence(
            &validation,
            Some(action_id),
            AvcTrustReceiptEvidence {
                payment_evidence_hash: Some(Hash256::from_bytes([0x65; 32])),
                ..evidence
            },
            validator_did,
            now,
            sign,
        )
        .unwrap();
        record(
            "payment_bound",
            &payment,
            payment.signing_payload().unwrap(),
        );

        let mut pre_lynk = extended.clone();
        let mut pre_lynk_bytes = Vec::new();
        ciborium::ser::into_writer(
            &PreLynkExtendedReceiptSigningPayload {
                domain: AVC_RECEIPT_SIGNING_DOMAIN,
                schema_version: pre_lynk.schema_version,
                credential_id: &pre_lynk.credential_id,
                action_id: pre_lynk.action_id.as_ref(),
                action_commitment_hash: pre_lynk.action_commitment_hash.as_ref(),
                action_descriptor: pre_lynk.action_descriptor.as_ref(),
                action_descriptor_hash: pre_lynk.action_descriptor_hash.as_ref(),
                previous_receipt_hash: pre_lynk.previous_receipt_hash.as_ref(),
                timestamp_provenance: pre_lynk.timestamp_provenance.as_ref(),
                external_timestamp_proof: pre_lynk.external_timestamp_proof.as_ref(),
                validator_did: &pre_lynk.validator_did,
                decision: &pre_lynk.decision,
                reason_codes: &pre_lynk.reason_codes,
                created_at: &pre_lynk.created_at,
                validation_hash: &pre_lynk.validation_hash,
            },
            &mut pre_lynk_bytes,
        )
        .unwrap();
        pre_lynk.receipt_id = Hash256::digest(&pre_lynk_bytes);
        record("pre_lynk", &pre_lynk, pre_lynk_bytes);
        out
    }

    /// Fixed vectors captured from `main` before issue #897. Every historical
    /// receipt variant must keep its exact payload bytes and receipt ID.
    #[test]
    fn historical_payload_vectors_match_pre_897_main() {
        let expected = [
            (
                "legacy",
                "294c8d35520225ea8c86498041b4d8cafc845b73d0e8e169560bf808c40a0f62",
                384,
            ),
            (
                "extended",
                "96768a7eb7499f20a8191f606baed8669e65cc4c4fc8352e67bfca1026d1f87c",
                1403,
            ),
            (
                "llm_usage",
                "1d1a9fb7c1cf0e04c826b61a64a41a21916d977594211fdea8c2cfa7b431669d",
                1468,
            ),
            (
                "payment_bound",
                "b0e0ca3b9ae9334ac4b4ac02a8842e9d79bfbb734a7c150359859057ed6fbcd2",
                1491,
            ),
            (
                "pre_lynk",
                "2a870a40c59bfffc5c6f25d476012f8287012d7c901595843d663599cbe9e648",
                1378,
            ),
        ];
        let actual = historical_payload_vectors();
        assert_eq!(actual.len(), expected.len());
        for ((name, id, len), (want_name, want_id, want_len)) in actual.iter().zip(expected) {
            assert_eq!((*name, id.as_str(), *len), (want_name, want_id, want_len));
        }
    }

    #[test]
    fn evidence_subject_canonical_bytes_drive_stable_exochain_and_rfc3161_imprints() {
        let subject = AvcReceiptEvidenceSubject {
            credential_id: Hash256::from_bytes([0x01; 32]),
            action_id: Hash256::from_bytes([0x02; 32]),
            action_commitment_hash: Hash256::from_bytes([0x03; 32]),
            action_descriptor_hash: Hash256::from_bytes([0x04; 32]),
            previous_receipt_hash: Some(Hash256::from_bytes([0x05; 32])),
        };
        let same_subject = subject;
        let mut changed_subject = subject;
        changed_subject.previous_receipt_hash = Some(Hash256::from_bytes([0x06; 32]));

        let canonical = subject.canonical_bytes().unwrap();
        assert_eq!(canonical, same_subject.canonical_bytes().unwrap());
        assert_eq!(subject.hash().unwrap(), Hash256::digest(&canonical));
        assert_eq!(
            subject.rfc3161_sha256_message_imprint().unwrap(),
            same_subject.rfc3161_sha256_message_imprint().unwrap()
        );
        assert_ne!(
            subject.rfc3161_sha256_message_imprint().unwrap(),
            changed_subject.rfc3161_sha256_message_imprint().unwrap()
        );
        assert_ne!(
            subject.hash().unwrap(),
            changed_subject.hash().unwrap(),
            "EXOCHAIN BLAKE3 subject commitment must also stay bound to the canonical evidence subject"
        );
    }

    #[test]
    fn legacy_ed25519_and_rfc3161_timestamp_proofs_round_trip_without_shape_loss() {
        let subject_hash = Hash256::from_bytes([0xA7; 32]);
        let legacy = external_timestamp_proof(subject_hash);
        let mut legacy_bytes = Vec::new();
        ciborium::ser::into_writer(&legacy, &mut legacy_bytes).unwrap();
        let decoded_legacy: AvcReceiptExternalTimestampProof =
            ciborium::de::from_reader(legacy_bytes.as_slice()).unwrap();

        assert_eq!(
            decoded_legacy.proof_kind,
            AvcReceiptExternalTimestampProofKind::JsonEd25519
        );
        assert_eq!(decoded_legacy.rfc3161, None);
        assert!(
            decoded_legacy
                .verify_signature(&fresh_issuer().public)
                .unwrap()
        );

        let rfc3161 = AvcReceiptExternalTimestampProof::rfc3161(
            did("microsoft-public-rsa-tsa"),
            subject_hash,
            ts(4_200),
            AvcReceiptRfc3161TimestampProof {
                message_imprint_sha256_hex: "3f786850e387550fdab836ed7e6dc881de23001b".to_owned()
                    + "4b96a0c7bb5f37c2fdc7c7ab",
                token_der_base64: "MIIBywYJKoZIhvcNAQcCoIIBvDCCAbgCAQMxDzANBglghkgBZQMEAgEFADCB"
                    .to_owned(),
                policy_oid: "1.3.6.1.4.1.601.10.3.1".to_owned(),
                serial_number_hex: "01".to_owned(),
                nonce_hex: "0102030405060708090a0b0c0d0e0f10".to_owned(),
                tsa_subject:
                    "CN=Microsoft Public RSA Time Stamping Authority,O=Microsoft Corporation,C=US"
                        .to_owned(),
                tsa_public_key_spki_der_hex: "30820122300d06092a864886f70d01010105000382010f"
                    .to_owned(),
                tsa_trust_anchor_kind: Some(AvcReceiptRfc3161TrustAnchorKind::IssuingCaSpki),
                tsa_trust_anchor_spki_der_hex: Some(
                    "30820222300d06092a864886f70d01010105000382020f".to_owned(),
                ),
                tsa_issuer_subject: Some(
                    "CN=Microsoft Public RSA Timestamping CA 2020,O=Microsoft Corporation,C=US"
                        .to_owned(),
                ),
            },
        );
        let mut rfc3161_bytes = Vec::new();
        ciborium::ser::into_writer(&rfc3161, &mut rfc3161_bytes).unwrap();
        let decoded_rfc3161: AvcReceiptExternalTimestampProof =
            ciborium::de::from_reader(rfc3161_bytes.as_slice()).unwrap();

        assert_eq!(
            decoded_rfc3161.proof_kind,
            AvcReceiptExternalTimestampProofKind::Rfc3161
        );
        assert!(decoded_rfc3161.signature.is_empty());
        assert_eq!(decoded_rfc3161.rfc3161, rfc3161.rfc3161);
        assert!(
            !decoded_rfc3161
                .verify_signature(&fresh_issuer().public)
                .unwrap()
        );
    }

    #[test]
    fn create_trust_receipt_produces_signed_record() {
        let (validation, id) = sample_validation();
        let receipt = create_trust_receipt(&validation, None, did("validator"), ts(2_000), |_| {
            fixed_signature()
        })
        .unwrap();
        assert_eq!(receipt.credential_id, id);
        assert_eq!(receipt.signature, fixed_signature());
        assert_eq!(receipt.decision, AvcDecision::Allow);
        assert_eq!(receipt.reason_codes, vec![AvcReasonCode::Valid]);
        assert_ne!(receipt.receipt_id, Hash256::ZERO);
    }

    #[test]
    fn receipt_id_is_deterministic_for_same_inputs() {
        let (validation, _id) = sample_validation();
        let r1 = create_trust_receipt(&validation, None, did("validator"), ts(2_000), |_| {
            fixed_signature()
        })
        .unwrap();
        let r2 = create_trust_receipt(&validation, None, did("validator"), ts(2_000), |_| {
            fixed_signature()
        })
        .unwrap();
        assert_eq!(r1.receipt_id, r2.receipt_id);
    }

    #[test]
    fn receipt_id_changes_when_validator_changes() {
        let (validation, _id) = sample_validation();
        let r1 = create_trust_receipt(&validation, None, did("alice"), ts(2_000), |_| {
            fixed_signature()
        })
        .unwrap();
        let r2 = create_trust_receipt(&validation, None, did("bob"), ts(2_000), |_| {
            fixed_signature()
        })
        .unwrap();
        assert_ne!(r1.receipt_id, r2.receipt_id);
    }

    #[test]
    fn signing_payload_contains_domain_tag() {
        let (validation, _id) = sample_validation();
        let receipt = create_trust_receipt(&validation, None, did("validator"), ts(2_000), |_| {
            fixed_signature()
        })
        .unwrap();
        let payload = receipt.signing_payload().unwrap();
        let needle = AVC_RECEIPT_SIGNING_DOMAIN.as_bytes();
        assert!(payload.windows(needle.len()).any(|w| w == needle));
    }

    #[test]
    fn verify_id_returns_true_for_unmodified_receipt() {
        let (validation, _id) = sample_validation();
        let receipt = create_trust_receipt(&validation, None, did("validator"), ts(2_000), |_| {
            fixed_signature()
        })
        .unwrap();
        assert!(receipt.verify_id().unwrap());
    }

    #[test]
    fn verify_id_returns_false_when_field_tampered() {
        let (validation, _id) = sample_validation();
        let mut receipt =
            create_trust_receipt(&validation, None, did("validator"), ts(2_000), |_| {
                fixed_signature()
            })
            .unwrap();
        receipt.created_at = ts(9_999_999);
        assert!(!receipt.verify_id().unwrap());
    }

    #[test]
    fn receipt_includes_action_id_when_provided() {
        let (validation, _id) = sample_validation();
        let action_id = Hash256::from_bytes([0x42; 32]);
        let r1 = create_trust_receipt(
            &validation,
            Some(action_id),
            did("validator"),
            ts(2_000),
            |_| fixed_signature(),
        )
        .unwrap();
        assert_eq!(r1.action_id, Some(action_id));
    }

    #[test]
    fn legacy_receipt_payload_stays_v1_when_evidence_absent() {
        let (validation, _id) = sample_validation();
        let receipt = create_trust_receipt(&validation, None, did("validator"), ts(2_000), |_| {
            fixed_signature()
        })
        .unwrap();
        assert!(!receipt.has_extended_evidence());

        let legacy_payload = ReceiptSigningPayload {
            domain: AVC_RECEIPT_SIGNING_DOMAIN,
            schema_version: receipt.schema_version,
            credential_id: &receipt.credential_id,
            action_id: receipt.action_id.as_ref(),
            validator_did: &receipt.validator_did,
            decision: &receipt.decision,
            reason_codes: &receipt.reason_codes,
            created_at: &receipt.created_at,
            validation_hash: &receipt.validation_hash,
        };
        let mut expected = Vec::new();
        ciborium::ser::into_writer(&legacy_payload, &mut expected).unwrap();

        assert_eq!(receipt.signing_payload().unwrap(), expected);
        assert!(receipt.verify_id().unwrap());
    }

    #[test]
    fn legacy_receipt_deserializes_with_absent_evidence_fields() {
        #[derive(Serialize)]
        struct LegacyReceiptWire<'a> {
            schema_version: u16,
            receipt_id: &'a Hash256,
            credential_id: &'a Hash256,
            action_id: Option<&'a Hash256>,
            validator_did: &'a Did,
            decision: &'a AvcDecision,
            reason_codes: &'a [AvcReasonCode],
            created_at: &'a Timestamp,
            validation_hash: &'a Hash256,
            signature: &'a Signature,
        }

        let (validation, _id) = sample_validation();
        let receipt = create_trust_receipt(&validation, None, did("validator"), ts(2_000), |_| {
            fixed_signature()
        })
        .unwrap();
        let legacy_wire = LegacyReceiptWire {
            schema_version: receipt.schema_version,
            receipt_id: &receipt.receipt_id,
            credential_id: &receipt.credential_id,
            action_id: receipt.action_id.as_ref(),
            validator_did: &receipt.validator_did,
            decision: &receipt.decision,
            reason_codes: &receipt.reason_codes,
            created_at: &receipt.created_at,
            validation_hash: &receipt.validation_hash,
            signature: &receipt.signature,
        };
        let mut bytes = Vec::new();
        ciborium::ser::into_writer(&legacy_wire, &mut bytes).unwrap();

        let decoded: AvcTrustReceipt = ciborium::de::from_reader(bytes.as_slice()).unwrap();

        assert_eq!(decoded.action_commitment_hash, None);
        assert_eq!(decoded.llm_usage_evidence_hash, None);
        assert_eq!(decoded.previous_receipt_hash, None);
        assert_eq!(decoded.timestamp_provenance, None);
        assert_eq!(
            decoded.signing_payload().unwrap(),
            receipt.signing_payload().unwrap()
        );
        assert!(decoded.verify_id().unwrap());
    }

    #[test]
    fn extended_evidence_changes_signed_receipt_payload_and_id() {
        let (validation, _id) = sample_validation();
        let action_id = Hash256::from_bytes([0x42; 32]);
        let legacy = create_trust_receipt(
            &validation,
            Some(action_id),
            did("validator"),
            ts(2_000),
            |_| fixed_signature(),
        )
        .unwrap();
        let extended = create_trust_receipt_with_evidence(
            &validation,
            Some(action_id),
            AvcTrustReceiptEvidence {
                action_commitment_hash: Some(Hash256::from_bytes([0xA1; 32])),
                action_descriptor: None,
                llm_usage_evidence_hash: None,
                payment_evidence_hash: None,
                previous_receipt_hash: None,
                timestamp_provenance: Some(AvcReceiptTimestampProvenance::LocalHybridLogicalClock),
                external_timestamp_proof: None,
            },
            did("validator"),
            ts(2_000),
            |_| fixed_signature(),
        )
        .unwrap();

        assert!(extended.has_extended_evidence());
        assert_ne!(
            legacy.signing_payload().unwrap(),
            extended.signing_payload().unwrap()
        );
        assert_ne!(legacy.receipt_id, extended.receipt_id);
        assert!(extended.verify_id().unwrap());
    }

    #[test]
    fn llm_usage_evidence_hash_changes_signed_receipt_payload_and_id() {
        let (validation, _id) = sample_validation();
        let action_id = Hash256::from_bytes([0x42; 32]);
        let baseline = create_trust_receipt_with_evidence(
            &validation,
            Some(action_id),
            AvcTrustReceiptEvidence {
                action_commitment_hash: Some(Hash256::from_bytes([0xA1; 32])),
                action_descriptor: None,
                llm_usage_evidence_hash: Some(Hash256::from_bytes([0xB1; 32])),
                payment_evidence_hash: None,
                previous_receipt_hash: None,
                timestamp_provenance: Some(AvcReceiptTimestampProvenance::LocalHybridLogicalClock),
                external_timestamp_proof: None,
            },
            did("validator"),
            ts(2_000),
            |_| fixed_signature(),
        )
        .unwrap();
        let changed = create_trust_receipt_with_evidence(
            &validation,
            Some(action_id),
            AvcTrustReceiptEvidence {
                action_commitment_hash: Some(Hash256::from_bytes([0xA1; 32])),
                action_descriptor: None,
                llm_usage_evidence_hash: Some(Hash256::from_bytes([0xB2; 32])),
                payment_evidence_hash: None,
                previous_receipt_hash: None,
                timestamp_provenance: Some(AvcReceiptTimestampProvenance::LocalHybridLogicalClock),
                external_timestamp_proof: None,
            },
            did("validator"),
            ts(2_000),
            |_| fixed_signature(),
        )
        .unwrap();

        assert_eq!(
            baseline.llm_usage_evidence_hash,
            Some(Hash256::from_bytes([0xB1; 32]))
        );
        assert_ne!(
            baseline.signing_payload().unwrap(),
            changed.signing_payload().unwrap()
        );
        assert_ne!(baseline.receipt_id, changed.receipt_id);
        assert!(baseline.verify_id().unwrap());
        assert!(changed.verify_id().unwrap());
    }

    #[test]
    fn payment_evidence_hash_is_recorded_without_breaking_legacy_payloads() {
        let (validation, _id) = sample_validation();
        let action_id = Hash256::from_bytes([0x42; 32]);
        let hash = Hash256::from_bytes([0xC1; 32]);
        let recorded = create_trust_receipt_with_evidence(
            &validation,
            Some(action_id),
            AvcTrustReceiptEvidence {
                action_commitment_hash: Some(Hash256::from_bytes([0xA1; 32])),
                action_descriptor: None,
                llm_usage_evidence_hash: None,
                payment_evidence_hash: Some(hash),
                previous_receipt_hash: None,
                timestamp_provenance: Some(AvcReceiptTimestampProvenance::LocalHybridLogicalClock),
                external_timestamp_proof: None,
            },
            did("validator"),
            ts(2_000),
            |_| fixed_signature(),
        )
        .unwrap();
        let legacy_extended = create_trust_receipt_with_evidence(
            &validation,
            Some(action_id),
            AvcTrustReceiptEvidence {
                action_commitment_hash: Some(Hash256::from_bytes([0xA1; 32])),
                action_descriptor: None,
                llm_usage_evidence_hash: None,
                payment_evidence_hash: None,
                previous_receipt_hash: None,
                timestamp_provenance: Some(AvcReceiptTimestampProvenance::LocalHybridLogicalClock),
                external_timestamp_proof: None,
            },
            did("validator"),
            ts(2_000),
            |_| fixed_signature(),
        )
        .unwrap();
        assert_eq!(recorded.payment_evidence_hash, Some(hash));
        assert!(recorded.verify_id().unwrap());
        assert!(legacy_extended.verify_id().unwrap());
        assert_ne!(
            recorded.signing_payload().unwrap(),
            legacy_extended.signing_payload().unwrap()
        );
    }

    #[test]
    fn verify_id_fails_when_llm_usage_evidence_hash_is_tampered() {
        let (validation, _id) = sample_validation();
        let mut receipt = create_trust_receipt_with_evidence(
            &validation,
            Some(Hash256::from_bytes([0x42; 32])),
            AvcTrustReceiptEvidence {
                action_commitment_hash: Some(Hash256::from_bytes([0xA1; 32])),
                action_descriptor: None,
                llm_usage_evidence_hash: Some(Hash256::from_bytes([0xB1; 32])),
                payment_evidence_hash: None,
                previous_receipt_hash: None,
                timestamp_provenance: Some(AvcReceiptTimestampProvenance::LocalHybridLogicalClock),
                external_timestamp_proof: None,
            },
            did("validator"),
            ts(2_000),
            |_| fixed_signature(),
        )
        .unwrap();

        assert!(receipt.verify_id().unwrap());
        receipt.llm_usage_evidence_hash = Some(Hash256::from_bytes([0xB2; 32]));
        assert!(!receipt.verify_id().unwrap());
    }

    #[test]
    fn extended_receipt_embeds_signed_action_descriptor_and_external_timestamp_proof() {
        let (validation, _id) = sample_validation();
        let action_descriptor = sample_action_descriptor();
        let action_descriptor_hash = avc_action_descriptor_hash(&action_descriptor).unwrap();
        let evidence_subject = AvcReceiptEvidenceSubject {
            credential_id: validation.credential_id,
            action_id: action_descriptor.action_id,
            action_commitment_hash: Hash256::from_bytes([0xA1; 32]),
            action_descriptor_hash,
            previous_receipt_hash: None,
        };
        let subject_hash = evidence_subject.hash().unwrap();
        let external_timestamp_proof = external_timestamp_proof(subject_hash);
        assert!(
            external_timestamp_proof
                .verify_signature(&fresh_issuer().public)
                .unwrap()
        );

        let receipt = create_trust_receipt_with_evidence(
            &validation,
            Some(action_descriptor.action_id),
            AvcTrustReceiptEvidence {
                action_commitment_hash: Some(evidence_subject.action_commitment_hash),
                action_descriptor: Some(action_descriptor.clone()),
                llm_usage_evidence_hash: None,
                payment_evidence_hash: None,
                previous_receipt_hash: None,
                timestamp_provenance: Some(
                    AvcReceiptTimestampProvenance::ExternalTimestampAuthority,
                ),
                external_timestamp_proof: Some(external_timestamp_proof.clone()),
            },
            did("validator"),
            external_timestamp_proof.issued_at,
            |_| fixed_signature(),
        )
        .unwrap();

        assert_eq!(receipt.action_descriptor, Some(action_descriptor));
        assert_eq!(receipt.action_descriptor_hash, Some(action_descriptor_hash));
        assert_eq!(
            receipt.timestamp_provenance,
            Some(AvcReceiptTimestampProvenance::ExternalTimestampAuthority)
        );
        assert_eq!(
            receipt.external_timestamp_proof,
            Some(external_timestamp_proof)
        );
        assert!(receipt.has_extended_evidence());
        assert!(receipt.verify_id().unwrap());
    }

    #[test]
    fn changing_embedded_action_descriptor_changes_receipt_identity() {
        let (validation, _id) = sample_validation();
        let mut action_descriptor = sample_action_descriptor();
        let baseline = create_trust_receipt_with_evidence(
            &validation,
            Some(action_descriptor.action_id),
            AvcTrustReceiptEvidence {
                action_commitment_hash: Some(Hash256::from_bytes([0xA1; 32])),
                action_descriptor: Some(action_descriptor.clone()),
                llm_usage_evidence_hash: None,
                payment_evidence_hash: None,
                previous_receipt_hash: None,
                timestamp_provenance: Some(
                    AvcReceiptTimestampProvenance::ExternalTimestampAuthority,
                ),
                external_timestamp_proof: None,
            },
            did("validator"),
            ts(2_500),
            |_| fixed_signature(),
        )
        .unwrap();

        action_descriptor.action_name = Some("records.search.changed".into());
        let changed = create_trust_receipt_with_evidence(
            &validation,
            Some(action_descriptor.action_id),
            AvcTrustReceiptEvidence {
                action_commitment_hash: Some(Hash256::from_bytes([0xA1; 32])),
                action_descriptor: Some(action_descriptor),
                llm_usage_evidence_hash: None,
                payment_evidence_hash: None,
                previous_receipt_hash: None,
                timestamp_provenance: Some(
                    AvcReceiptTimestampProvenance::ExternalTimestampAuthority,
                ),
                external_timestamp_proof: None,
            },
            did("validator"),
            ts(2_500),
            |_| fixed_signature(),
        )
        .unwrap();

        assert_ne!(baseline.receipt_id, changed.receipt_id);
    }
}
