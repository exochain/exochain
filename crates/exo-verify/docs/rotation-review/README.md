# Offline receipt verification after validator rotation

Verifier version `0.4.0`. This pack was prepared from the local issue #917
working tree based on `195e5a607ab21c22cc03fb6c4bb69d904bcbc9ed`.

Create a separate release-review record after committing the candidate.
Record the candidate commit SHA, pack digest, how the trust material was
obtained separately, the reviewer, and the exact commands and output with
exit codes. Keep this checksummed pack immutable. A commit cannot contain
its own SHA, and editing this README changes its checksum.

The test obtains genuine RFC 3161 tokens from a local test TSA for the
node's evidence subjects and supplies them through the node's timestamp
source. Validator A signs four receipts. Validator B restarts on the same
store, appends a fifth receipt and exports A's Allow and Deny receipts
from the interior of the chain. Checkpoint A is the size-four head saved
before rotation. Checkpoint B is the size-five head after rotation.

- [Allow receipt bundle](receipt-bundle.json)
- [Deny receipt bundle](deny-receipt-bundle.json)
- [Validator and agent public keys](key-bundle.json)
- [TSA signer SPKI and allowed policy](tsa-trust.json)
- [Expected chain ID](expected-chain-id.json)
- [Checkpoint A](checkpoint-a.json) and [checkpoint B](checkpoint-b.json)
- [SHA-256 checksums](SHA256SUMS) for this README and every JSON file in the pack

The key bundle, TSA pin, expected chain ID and checkpoints are local test
material produced in the same test run as the bundles. The run creates a
local test PKI for the TSA. These files let reviewers exercise the inputs
separately. For a release review, obtain the validator and agent public
keys, TSA signer SPKI or issuing CA SPKI, expected chain ID and any
checkpoint through a separate authenticated channel, such as a signed
release trust record from the responsible issuer. The verifier checks
the supplied keys and anchors against the bundle. It does not
authenticate the channels or sources that supplied those inputs.

## Export and prepare trust inputs

For a fresh export, use the node's authenticated
`GET /api/v1/avc/receipts/{receipt_id}/proof` endpoint. Save its response as
`proof-response.json` and wrap the receipt and inclusion proof in a v2 bundle.

```sh
jq -e 'select(.inclusion_proof != null)
       | {format: "exo.verify.receipt_bundle.v2", receipt, inclusion_proof}' \
    proof-response.json > receipt-bundle.json
```

The CLI reads one local trust file assembled from the separate inputs.
Use `tsa.signer_spki_der_hex` for a signer pin or
`tsa.issuing_ca_spki_der_hex` for a direct issuing CA pin. Issuing CA mode
expects the token to carry the issuer certificate. An empty
`allowed_policy_oids` accepts any policy authenticated by a trusted TSA.
Omitting both pin lists gives `MissingTsaTrustAnchors`.

## Run with networking disabled

Use Linux with `unshare`, `jq` and Rust 1.98.1. Provision locked build
dependencies before disconnecting the build host. Run from the repository
root.

```sh
source ~/.cargo/env
export CARGO_BUILD_JOBS=2
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$PWD/target}"
unshare -Urn cargo +1.98.1 build --locked --offline -p exochain-verify --example verify_bundle

verify="$CARGO_TARGET_DIR/debug/examples/verify_bundle"
pack=crates/exo-verify/docs/rotation-review
review=$(mktemp -d)

(cd "$pack" && sha256sum -c SHA256SUMS)
unshare -Urn "$verify" --version
jq -n --slurpfile keys "$pack/key-bundle.json" --slurpfile tsa "$pack/tsa-trust.json" \
   --slurpfile chain "$pack/expected-chain-id.json" \
   '{key_bundle: $keys[0], tsa: $tsa[0], expected_chain_id: $chain[0]}' > "$review/trust.json"
jq --slurpfile checkpoint "$pack/checkpoint-a.json" \
   '.latest_tree_head = $checkpoint[0]' "$review/trust.json" > "$review/pin-a.json"
jq --slurpfile checkpoint "$pack/checkpoint-b.json" \
   '.latest_tree_head = $checkpoint[0]' "$review/trust.json" > "$review/pin-b.json"

unshare -Urn "$verify" "$pack/receipt-bundle.json" "$review/trust.json"
unshare -Urn "$verify" "$pack/receipt-bundle.json" "$review/pin-a.json"
unshare -Urn "$verify" "$pack/receipt-bundle.json" "$review/pin-b.json"
unshare -Urn "$verify" "$pack/deny-receipt-bundle.json" "$review/trust.json"
```

Record the version, complete output and exit status of each run. The
first run should exit 0 for historical inclusion of Allow at zero-based
position 1 of 4. The second should exit 0 for the same receipt under the
caller's pinned head. The third should exit 1 with checkpoint mismatch
after an append and rotation. Equal tree sizes can also mismatch.
Diagnosing rollback requires additional evidence. The last run should
exit 0 for historical inclusion of Deny at position 2 of 4.
Verification authenticates the validator-signed outcome and does not
itself re-evaluate policy.

**Action evidence existed by** is the nominal RFC 3161 genTime plus any
declared accuracy, rounded up to a millisecond. When accuracy is absent,
the CLI labels the value **rounded TSA nominal time; accuracy unspecified**.
A quantitative accuracy guarantee requires the token's accuracy field or
independently trusted TSA policy evidence. The verifier reports the exact nominal genTime
and the declared accuracy separately. The Allow token declares accuracy.
The Deny token omits it. **Subject-declared time** comes from the signed
action. The TSA token establishes no signing time for the decision, the
subject signature or the tree head.

The independent Python script checks exact receipt bytes and IDs,
subject signing bytes, action and descriptor commitments, timestamp
evidence commitments and imprints, and tree-head CBOR bytes. It does
not verify signatures or validate trust anchors. Record its output
alongside the offline verifier results.
[Signing profile and reproduction command](../signing-profile.md)

## Regenerate the rotation export

Use a fresh output directory. The test generates fresh TSA keys and
timestamp evidence for each run. Retain the matching bundle, trust and
checkpoint files together as test evidence.

```sh
export EXO_VERIFY_ROTATION_EXPORT_DIR="$(mktemp -d)"
unshare -Urn cargo +1.98.1 test --locked --offline -p exochain-node --bin exochain \
    receipt_proofs_survive_validator_rotation_with_rfc3161
```
