# ExoChain Receipt Signing Profile

This profile names the existing wire encodings. Field order is fixed per
payload layout, including nested maps. The receipt starts with `domain`,
`schema_version`, `credential_id`, `action_id`. A v2 tree head starts with
`chain_head`, `chain_id`, `domain`, `root`. Any future adoption of RFC 8949
§4.2.1 key ordering requires a new signing domain.

## CBOR primitives

Emit definite-length maps, arrays, text strings and byte strings. Encode
unsigned integers and lengths in their shortest CBOR form. Use UTF-8 text
keys in the order listed below. Preserve array order. Encode booleans as
CBOR booleans and absent optional values as CBOR null, except for the
explicitly omitted timestamp-proof fields described below.

- DIDs and unit enum variants are text. Preserve the case and spelling of
  the wire values, for example `Read`, `Allow`, `Valid` and
  `ExternalTimestampAuthority`. The data-class variant
  `Custom("label")` is a one-entry map with text key `Custom` and text value
  `label`.
- A 256-bit hash or public key is an array of 32 unsigned integers in
  byte order. A byte with value 24 or higher uses the corresponding CBOR
  unsigned integer encoding.
- A timestamp is a two-entry map in order `physical_ms` (u64 milliseconds
  since the Unix epoch), `logical` (u32).
- A signature is text `Empty`, or a one-entry map keyed by `Ed25519`,
  `PostQuantum` or `Hybrid`. The first two values are arrays of unsigned
  bytes. The `Hybrid` value is a map in order `classical`, `pq`, both
  arrays of unsigned bytes. An Ed25519 signature has 64 bytes.
- The subject attestation's `signed_bytes` is a CBOR **byte string**.
  Decode the hex in the JSON field to obtain those bytes. The outer
  receipt's `signed_payload` JSON field also carries hex for the exact
  preimage and is excluded from the map being signed.

## Validator receipt layouts

Every layout uses this prefix and suffix. Insert the variant's middle
fields between them in the exact order shown.

```text
prefix: domain schema_version credential_id action_id
suffix: validator_did decision reason_codes created_at validation_hash
```

`schema_version` is u16, currently 1. `reason_codes` is an array of enum
text values in the receipt's stored order. `validation_hash` is carried as
the supplied validation result commitment. Read all other signed values
from the corresponding receipt fields. The validator signs the resulting
CBOR map and the receipt ID is the unkeyed BLAKE3-256 digest of those bytes.
The receipt ID and outer signature are excluded from the map.

| Layout | Domain | Middle fields in wire order |
| --- | --- | --- |
| Legacy | `exo.avc.receipt.v1` | No middle fields |
| Historical extended | `exo.avc.receipt.v1` | `action_commitment_hash`, `action_descriptor`, `action_descriptor_hash`, `previous_receipt_hash`, `timestamp_provenance`, `external_timestamp_proof` |
| Extended, including usage evidence | `exo.avc.receipt.v1` | `action_commitment_hash`, `action_descriptor`, `action_descriptor_hash`, `llm_usage_evidence_hash`, `previous_receipt_hash`, `timestamp_provenance`, `external_timestamp_proof` |
| Payment-bound extended | `exo.avc.receipt.v1` | `action_commitment_hash`, `action_descriptor`, `action_descriptor_hash`, `llm_usage_evidence_hash`, `payment_evidence_hash`, `previous_receipt_hash`, `timestamp_provenance`, `external_timestamp_proof` |
| Subject-attested | `exo.avc.receipt.subject_attested.v1` | `action_commitment_hash`, `action_descriptor`, `action_descriptor_hash`, `llm_usage_evidence_hash`, `payment_evidence_hash`, `previous_receipt_hash`, `timestamp_provenance`, `external_timestamp_proof`, `subject_attestation` |

For current issuance, select the subject-attested layout when the
attestation exists, otherwise the payment-bound layout when the payment
hash exists, otherwise extended when any other middle field has a value.
Use legacy when all middle fields are absent. Include every field in the
selected layout, even when its value is null. The historical extended
layout predates the usage hash and can be identified by its stored ID.
Full offline bundle verification requires the subject-attested layout
and RFC 3161 evidence.

The nested maps use these field orders.

```text
action_descriptor:
  schema_version action_id actor_did requested_permission tool target_did
  data_class estimated_budget_minor_units estimated_risk_bp
  requires_human_approval human_approval_present action_name

subject_attestation:
  subject_did subject_public_key subject_signature validation_now signed_bytes

external_timestamp_proof:
  authority_did subject_hash issued_at signature [proof_kind] [rfc3161]

rfc3161:
  message_imprint_sha256_hex token_der_base64 policy_oid serial_number_hex
  nonce_hex tsa_subject tsa_public_key_spki_der_hex [tsa_trust_anchor_kind]
  [tsa_trust_anchor_spki_der_hex] [tsa_issuer_subject]
```

For the operator signature proof, omit `proof_kind` and `rfc3161`.
For an RFC 3161 proof, encode `proof_kind` as `Rfc3161`, include the
`rfc3161` map and encode the proof's signature as `Empty`.
Omit each absent bracketed field in the `rfc3161` map. Its fields are
text, including the DER token's base64 string, the hex strings and the
trust anchor kind (`signer_spki` or `issuing_ca_spki`).

## Subject signature and evidence commitments

The action signature (`exo.avc.action.v1`) and action commitment
(`exo.avc.action.commitment.v1`) use the same field layout, with the
indicated domain in the first field.

```text
domain schema_version credential_id action validation_now

action:
  action_id actor_did requested_permission tool target_did data_class
  estimated_budget_minor_units estimated_risk_bp human_approval
  requires_human_approval action_name

human_approval:
  approver_did approved_at expires_at signature
```

The subject signs the action-signature CBOR bytes. Hash the
action-commitment bytes with BLAKE3-256 to obtain
`action_commitment_hash`. To obtain `action_descriptor_hash`, hash the
CBOR map `domain descriptor` with domain `exo.avc.action.descriptor.v1`
and the action descriptor in the nested order specified above.

Use the following two layouts for the timestamp evidence and the
historical operator proof. The evidence subject uses schema version 1.

```text
exo.avc.receipt.evidence_subject.v1:
  domain schema_version credential_id action_id action_commitment_hash
  action_descriptor_hash previous_receipt_hash

exo.avc.receipt.external_timestamp.v1:
  domain schema_version authority_did subject_hash issued_at
```

`subject_hash` is BLAKE3-256 of the evidence-subject bytes. The RFC 3161
message imprint is SHA-256 of those same bytes. For the historical
operator proof, the operator signs the external-timestamp payload.

## Validator tree-head layouts

Sign these maps directly. Their signatures are excluded.

```text
exo.avc.receipt.tree_head.v1:
  domain validator_did tree_size root chain_head

exo.avc.receipt.tree_head.v2:
  chain_head chain_id domain root tree_size validator_did
```

`tree_size` is u64. `root` is the MMR root, `chain_head` is the last
receipt ID, and `chain_id` is the genesis receipt ID. Current verification
accepts v2 bundles. The v1 vector records historical signing bytes.

## Byte-for-byte vectors

`signing-vectors.json` publishes five golden historical receipt payloads,
their input fields and their expected IDs. The rotation pack also supplies
Allow and Deny vectors. Extended and usage evidence
share a layout and exercise absent and present usage hashes. The v1 and v2
bundle vectors supply independent subject action inputs and both expected
tree-head encodings. Their expected receipt and subject signing bytes are
the hex strings in the checked-in bundle JSON, also available as raw CBOR
files for the v2 fixture. [Vectors](signing-vectors.json) · [v1 bundle](../fixtures/v1-bundle/receipt-bundle.json) · [v2 bundle](../fixtures/offline-bundle/receipt-bundle.json)

With Python 3 and `b3sum` installed, run from the repository root.

```sh
unshare -Urn python3 -B crates/exo-verify/docs/reproduce-signing-vectors.py
```

The Python program encodes fields, compares exact payload bytes, and
checks the receipt IDs and action and timestamp-evidence commitments.
It uses no Rust workspace code.
