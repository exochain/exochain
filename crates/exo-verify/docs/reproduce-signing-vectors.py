#!/usr/bin/env python3
"""Reproduce the receipt signing profile vectors with Python and b3sum."""
# SPDX-License-Identifier: Apache-2.0

import hashlib
import json
from pathlib import Path
import subprocess
import sys


DOCS = Path(__file__).resolve().parent
FIXTURES = DOCS.parent / "fixtures"
PREFIX = "domain schema_version credential_id action_id"
SUFFIX = "validator_did decision reason_codes created_at validation_hash"
DESCRIPTOR_FIELDS = """
schema_version action_id actor_did requested_permission tool target_did data_class
estimated_budget_minor_units estimated_risk_bp requires_human_approval
human_approval_present action_name
"""
ACTION_FIELDS = """
action_id actor_did requested_permission tool target_did data_class
estimated_budget_minor_units estimated_risk_bp human_approval requires_human_approval
action_name
"""
ATTESTATION_FIELDS = "subject_did subject_public_key subject_signature validation_now signed_bytes"
PROOF_FIELDS = "authority_did subject_hash issued_at signature"
RFC3161_FIELDS = """
message_imprint_sha256_hex token_der_base64 policy_oid serial_number_hex nonce_hex
tsa_subject tsa_public_key_spki_der_hex
"""
RFC3161_OPTIONAL = "tsa_trust_anchor_kind tsa_trust_anchor_spki_der_hex tsa_issuer_subject"
RECEIPT_EVIDENCE = "action_commitment_hash action_descriptor action_descriptor_hash"
CHAIN_EVIDENCE = "previous_receipt_hash timestamp_provenance external_timestamp_proof"
LAYOUTS = {
    "legacy": "",
    "pre_lynk": f"{RECEIPT_EVIDENCE} {CHAIN_EVIDENCE}",
    "extended": f"{RECEIPT_EVIDENCE} llm_usage_evidence_hash {CHAIN_EVIDENCE}",
    "llm_usage": f"{RECEIPT_EVIDENCE} llm_usage_evidence_hash {CHAIN_EVIDENCE}",
    "payment_bound": (
        f"{RECEIPT_EVIDENCE} llm_usage_evidence_hash payment_evidence_hash {CHAIN_EVIDENCE}"
    ),
    "subject_attested": (
        f"{RECEIPT_EVIDENCE} llm_usage_evidence_hash payment_evidence_hash "
        f"{CHAIN_EVIDENCE} subject_attestation"
    ),
}


def header(major, value):
    if value < 24:
        return bytes([(major << 5) | value])
    for tag, width in [(24, 1), (25, 2), (26, 4), (27, 8)]:
        if value < 1 << (8 * width):
            return bytes([(major << 5) | tag]) + value.to_bytes(width, "big")
    raise ValueError(f"CBOR argument out of range: {value}")


def encode(value):
    if value is None:
        return b"\xf6"
    if isinstance(value, bool):
        return b"\xf5" if value else b"\xf4"
    if isinstance(value, int):
        return header(0, value)
    if isinstance(value, str):
        raw = value.encode("utf-8")
        return header(3, len(raw)) + raw
    if isinstance(value, bytes):
        return header(2, len(value)) + value
    if isinstance(value, list):
        return header(4, len(value)) + b"".join(map(encode, value))
    if isinstance(value, dict):
        return header(5, len(value)) + b"".join(
            encode(key) + encode(item) for key, item in value.items()
        )
    raise TypeError(type(value))


def ordered(fields, values):
    return {name: values.get(name) for name in fields.split()}


def signature(value):
    # The hybrid variant has a fixed field order even if JSON was reordered.
    if isinstance(value, dict) and "Hybrid" in value:
        return {"Hybrid": ordered("classical pq", value["Hybrid"])}
    return value


def timestamp(value):
    return None if value is None else ordered("physical_ms logical", value)


def timestamp_proof(value):
    payload = ordered(PROOF_FIELDS, value)
    payload["issued_at"] = timestamp(payload["issued_at"])
    payload["signature"] = signature(payload["signature"])
    if value.get("proof_kind") == "Rfc3161":
        payload["proof_kind"] = "Rfc3161"
        rfc3161 = value["rfc3161"]
        payload["rfc3161"] = ordered(RFC3161_FIELDS, rfc3161)
        for name in RFC3161_OPTIONAL.split():
            if rfc3161.get(name) is not None:
                payload["rfc3161"][name] = rfc3161[name]
    return payload


def receipt_payload(receipt, variant):
    domain = "exo.avc.receipt.subject_attested.v1" if variant == "subject_attested" else (
        "exo.avc.receipt.v1"
    )
    payload = ordered(f"{PREFIX} {LAYOUTS[variant]} {SUFFIX}", {**receipt, "domain": domain})
    payload["created_at"] = timestamp(payload["created_at"])
    if payload.get("action_descriptor") is not None:
        payload["action_descriptor"] = ordered(DESCRIPTOR_FIELDS, payload["action_descriptor"])
    if payload.get("external_timestamp_proof") is not None:
        payload["external_timestamp_proof"] = timestamp_proof(payload["external_timestamp_proof"])
    if payload.get("subject_attestation") is not None:
        attestation = ordered(ATTESTATION_FIELDS, payload["subject_attestation"])
        attestation["signed_bytes"] = bytes.fromhex(attestation["signed_bytes"])
        attestation["validation_now"] = timestamp(attestation["validation_now"])
        attestation["subject_signature"] = signature(attestation["subject_signature"])
        payload["subject_attestation"] = attestation
    return encode(payload)


def action_payload(receipt, action, domain):
    action = ordered(ACTION_FIELDS, action)
    if action["human_approval"] is not None:
        approval = ordered("approver_did approved_at expires_at signature", action["human_approval"])
        approval["approved_at"] = timestamp(approval["approved_at"])
        approval["expires_at"] = timestamp(approval["expires_at"])
        approval["signature"] = signature(approval["signature"])
        action["human_approval"] = approval
    return encode({
        "domain": domain,
        "schema_version": receipt["schema_version"],
        "credential_id": receipt["credential_id"],
        "action": action,
        "validation_now": timestamp(receipt["subject_attestation"]["validation_now"]),
    })


def tree_head_payload(head, version):
    fields = {
        1: "domain validator_did tree_size root chain_head",
        2: "chain_head chain_id domain root tree_size validator_did",
    }
    values = {**head, "domain": f"exo.avc.receipt.tree_head.v{version}"}
    return encode(ordered(fields[version], values))


def digest(data):
    result = subprocess.run(["b3sum"], input=data, capture_output=True, check=True)
    return result.stdout.decode("ascii").split()[0]


def check(label, actual, expected):
    if actual != expected:
        raise ValueError(f"{label} differs from the published vector")


def read_json(path):
    return json.loads(path.read_text(encoding="utf-8"))


def check_fixture(vector):
    if "fixture" in vector:
        bundle_path = FIXTURES / vector["fixture"] / "receipt-bundle.json"
    else:
        bundle_path = DOCS / vector["pack_file"]
    directory = bundle_path.parent
    bundle = read_json(bundle_path)
    receipt = bundle["receipt"]
    name = vector.get("fixture", bundle_path.stem)
    if "decision" in vector:
        check(f"{name} decision", receipt["decision"], vector["decision"])
    encoded = receipt_payload(receipt, "subject_attested")
    check(f"{name} receipt bytes", encoded.hex(), receipt["signed_payload"])
    check(f"{name} receipt ID", bytes(receipt["receipt_id"]).hex(), vector["receipt_id"])
    check(f"{name} receipt digest", digest(encoded), vector["receipt_id"])
    if (directory / "validator-signed-bytes.cbor").exists():
        check(f"{name} raw validator bytes", encoded, (directory / "validator-signed-bytes.cbor").read_bytes())

    signed_action = action_payload(receipt, vector["action"], "exo.avc.action.v1")
    check(f"{name} subject bytes", signed_action.hex(), receipt["subject_attestation"]["signed_bytes"])
    commitment = action_payload(receipt, vector["action"], "exo.avc.action.commitment.v1")
    check(f"{name} action commitment", digest(commitment), bytes(receipt["action_commitment_hash"]).hex())
    descriptor = encode({
        "domain": "exo.avc.action.descriptor.v1",
        "descriptor": ordered(DESCRIPTOR_FIELDS, receipt["action_descriptor"]),
    })
    check(f"{name} descriptor hash", digest(descriptor), bytes(receipt["action_descriptor_hash"]).hex())
    evidence = encode(ordered(
        f"{PREFIX} action_commitment_hash action_descriptor_hash previous_receipt_hash",
        {**receipt, "domain": "exo.avc.receipt.evidence_subject.v1"},
    ))
    proof = receipt["external_timestamp_proof"]
    check(f"{name} evidence hash", digest(evidence), bytes(proof["subject_hash"]).hex())
    check(f"{name} RFC 3161 imprint", hashlib.sha256(evidence).hexdigest(),
          proof["rfc3161"]["message_imprint_sha256_hex"])
    head = tree_head_payload(bundle["inclusion_proof"]["tree_head"], vector["tree_head_version"])
    check(f"{name} tree head bytes", head.hex(), vector["tree_head_cbor_hex"])
    print(f"{name}: {vector['receipt_id']}")


def main():
    vectors = read_json(DOCS / "signing-vectors.json")
    for vector in vectors["historical_receipts"]:
        name = vector["variant"]
        encoded = receipt_payload(vector["receipt"], name)
        check(f"{name} receipt bytes", encoded.hex(), vector["signed_cbor_hex"])
        check(f"{name} receipt ID", digest(encoded), vector["receipt_id"])
        print(f"{name}: {vector['receipt_id']}")
    for vector in vectors["bundle_receipts"]:
        check_fixture(vector)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        sys.exit(str(error))
