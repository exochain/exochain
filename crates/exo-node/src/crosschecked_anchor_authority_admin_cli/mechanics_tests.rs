// Copyright 2026 Exochain Foundation
// SPDX-License-Identifier: Apache-2.0

#![allow(clippy::expect_used, clippy::unwrap_used)]

#[path = "../../tests/support/crosschecked_anchor_governance.rs"]
mod governance_support;

use std::{
    collections::BTreeMap,
    fs,
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};

use ciborium::Value;
use exo_authority::{AuthorityChain, AuthorityLink, DelegateeKind, Permission};
use exo_core::{
    crypto::KeyPair,
    types::{Did, Hash256, PublicKey, Signature, Timestamp},
};
use exo_identity::did::{DidDocument, VerificationMethod};
use exo_node::crosschecked_anchor_store::{
    AnchorNodeIdentity, AnchorStoreConfig, AuthorityProvisioningV1, AuthorityRetirementV1,
    CrossCheckedScopeBindingV1, authority_chain_fingerprint,
};
use frost_ed25519 as frost;
use governance_support::governance_group_public_key;
use rand::{SeedableRng, rngs::StdRng};
use serde_json::json;
use sha2::{Digest, Sha256};
use tempfile::TempDir;

const AUDIENCE: &str = "crosschecked.production";
const INTERMEDIATE_DID: &str = "did:exo:crosschecked-intermediate";
const INTERMEDIATE_KEY_ID: &str = "did:exo:crosschecked-intermediate#key-1";
const NODE_DID: &str = "did:exo:anchor-node";
const NODE_KEY_ID: &str = "did:exo:anchor-node#response-2026";
const AUTHORITY_DID: &str = "did:exo:crosschecked-workspace-a";
const AUTHORITY_KEY_ID: &str = "did:exo:crosschecked-workspace-a#anchor-1";
const ISSUED_AT: u64 = 1_800_000_000_000;
const GOVERNANCE_KEY_EPOCH: u64 = 7;
const GOVERNANCE_THRESHOLD: u16 = 7;
const GOVERNANCE_PARTICIPANTS: u16 = 13;
const GOVERNANCE_SIGNATURE_ALGORITHM: &str = "frost-ed25519-sha512-rfc9591";

struct GovernanceTestKeys {
    key_packages: BTreeMap<frost::Identifier, frost::keys::KeyPackage>,
    public_key_package: frost::keys::PublicKeyPackage,
}

fn frost_test_keys(seed: u64) -> GovernanceTestKeys {
    let mut rng = StdRng::seed_from_u64(seed);
    let mut round1_secrets = BTreeMap::new();
    let mut round1_public = BTreeMap::new();
    for value in 1..=GOVERNANCE_PARTICIPANTS {
        let identifier = frost::Identifier::try_from(value).expect("FROST identifier");
        let (secret, package) = frost::keys::dkg::part1(
            identifier,
            GOVERNANCE_PARTICIPANTS,
            GOVERNANCE_THRESHOLD,
            &mut rng,
        )
        .expect("FROST DKG round one");
        round1_secrets.insert(identifier, secret);
        round1_public.insert(identifier, package);
    }

    let mut round2_secrets = BTreeMap::new();
    let mut round2_by_recipient: BTreeMap<
        frost::Identifier,
        BTreeMap<frost::Identifier, frost::keys::dkg::round2::Package>,
    > = BTreeMap::new();
    for (identifier, secret) in round1_secrets {
        let peers = round1_public
            .iter()
            .filter(|(peer, _)| **peer != identifier)
            .map(|(peer, package)| (*peer, package.clone()))
            .collect();
        let (round2_secret, outbound) =
            frost::keys::dkg::part2(secret, &peers).expect("FROST DKG round two");
        for (recipient, package) in outbound {
            round2_by_recipient
                .entry(recipient)
                .or_default()
                .insert(identifier, package);
        }
        round2_secrets.insert(identifier, round2_secret);
    }

    let mut key_packages = BTreeMap::new();
    let mut public_key_package = None;
    for (identifier, secret) in round2_secrets {
        let round1_peers = round1_public
            .iter()
            .filter(|(peer, _)| **peer != identifier)
            .map(|(peer, package)| (*peer, package.clone()))
            .collect();
        let round2_peers = round2_by_recipient
            .remove(&identifier)
            .expect("recipient round-two packages");
        let (key_package, candidate_public) =
            frost::keys::dkg::part3(&secret, &round1_peers, &round2_peers)
                .expect("FROST DKG round three");
        if let Some(expected) = &public_key_package {
            assert_eq!(expected, &candidate_public, "all DKG participants agree");
        } else {
            public_key_package = Some(candidate_public.clone());
        }
        key_packages.insert(identifier, key_package);
    }
    GovernanceTestKeys {
        key_packages,
        public_key_package: public_key_package.expect("FROST public key package"),
    }
}

fn frost_sign(
    keys: &GovernanceTestKeys,
    message: &[u8],
    signer_count: usize,
    seed: u64,
) -> Vec<u8> {
    let mut rng = StdRng::seed_from_u64(seed);
    let selected: BTreeMap<_, _> = keys
        .key_packages
        .iter()
        .take(signer_count)
        .map(|(identifier, package)| (*identifier, package.clone()))
        .collect();
    let mut nonces = BTreeMap::new();
    let mut commitments = BTreeMap::new();
    for (identifier, package) in &selected {
        let (signing_nonces, signing_commitments) =
            frost::round1::commit(package.signing_share(), &mut rng);
        nonces.insert(*identifier, signing_nonces);
        commitments.insert(*identifier, signing_commitments);
    }
    let signing_package = frost::SigningPackage::new(commitments, message);
    let mut shares = BTreeMap::new();
    for (identifier, package) in &selected {
        shares.insert(
            *identifier,
            frost::round2::sign(&signing_package, &nonces[identifier], package)
                .expect("FROST signature share"),
        );
    }
    frost::aggregate(&signing_package, &shares, &keys.public_key_package)
        .expect("FROST aggregate signature")
        .serialize()
        .expect("FROST signature bytes")
}

fn encoded_array(values: Vec<Value>) -> Vec<u8> {
    let mut bytes = Vec::new();
    ciborium::into_writer(&Value::Array(values), &mut bytes).expect("canonical CBOR array");
    bytes
}

fn text(value: &str) -> Value {
    Value::Text(value.to_owned())
}

fn bytes(value: &[u8]) -> Value {
    Value::Bytes(value.to_vec())
}

fn unsigned(value: u64) -> Value {
    Value::Integer(value.into())
}

fn did(value: &str) -> Did {
    Did::new(value).expect("valid DID")
}

fn did_document(
    did_value: &str,
    key_id: &str,
    public_key: PublicKey,
    version: u64,
    valid_from_ms: u64,
) -> DidDocument {
    let controller = did(did_value);
    DidDocument {
        id: controller.clone(),
        public_keys: vec![public_key],
        authentication: vec![],
        verification_methods: vec![VerificationMethod {
            id: key_id.to_owned(),
            key_type: "Ed25519VerificationKey2020".to_owned(),
            controller,
            public_key_multibase: format!("z{}", bs58::encode(public_key.as_bytes()).into_string()),
            version,
            active: true,
            valid_from: valid_from_ms,
            revoked_at: None,
        }],
        hybrid_verification_methods: vec![],
        service_endpoints: vec![],
        created: Timestamp::new(valid_from_ms, 0),
        updated: Timestamp::new(valid_from_ms, 0),
        revoked: false,
    }
}

fn cli_provisioning(
    intermediate_key: &KeyPair,
    authority_key: &KeyPair,
    valid_from_ms: u64,
    valid_until_ms: u64,
) -> AuthorityProvisioningV1 {
    let intermediate_did = did(INTERMEDIATE_DID);
    let authority_did = did(AUTHORITY_DID);
    let mut link = AuthorityLink {
        delegator_did: intermediate_did.clone(),
        delegate_did: authority_did.clone(),
        scope: vec![Permission::AnchorReceiptCommitment],
        created: Timestamp::new(valid_from_ms, 0),
        expires: Some(Timestamp::new(valid_until_ms, 0)),
        signature: Signature::empty(),
        depth: 0,
        delegatee_kind: DelegateeKind::Unknown,
    };
    link.signature = intermediate_key.sign(&link.signing_payload().expect("link payload"));
    let chain = AuthorityChain {
        links: vec![link],
        max_depth: 5,
    };
    let mut binding = CrossCheckedScopeBindingV1 {
        protocol_version: 1,
        authority_did: authority_did.clone(),
        authority_key_id: AUTHORITY_KEY_ID.to_owned(),
        grant_id: [0x31; 32],
        scope_alias: [0x42; 32],
        audience: AUDIENCE.to_owned(),
        permission: Permission::AnchorReceiptCommitment,
        key_epoch: 1,
        valid_from_ms,
        valid_until_ms,
        chain_fingerprint: authority_chain_fingerprint(&chain).expect("chain fingerprint"),
        binding_signer_did: intermediate_did.clone(),
        binding_signer_key_id: INTERMEDIATE_KEY_ID.to_owned(),
        signature: Signature::empty(),
    };
    binding.signature = intermediate_key.sign(
        &binding
            .signing_preimage()
            .expect("scope binding signing preimage"),
    );
    AuthorityProvisioningV1 {
        protocol_version: 1,
        did_documents: vec![
            did_document(
                INTERMEDIATE_DID,
                INTERMEDIATE_KEY_ID,
                *intermediate_key.public_key(),
                1,
                0,
            ),
            did_document(
                AUTHORITY_DID,
                AUTHORITY_KEY_ID,
                *authority_key.public_key(),
                1,
                valid_from_ms,
            ),
        ],
        authority_chain: chain,
        scope_binding: binding,
    }
}

fn cli_retirement(intermediate_key: &KeyPair, retired_at_ms: u64) -> AuthorityRetirementV1 {
    let mut retirement = AuthorityRetirementV1 {
        protocol_version: 1,
        authority_did: did(AUTHORITY_DID),
        authority_key_id: AUTHORITY_KEY_ID.to_owned(),
        key_epoch: 1,
        retired_at_ms,
        signer_did: did(INTERMEDIATE_DID),
        signer_key_id: INTERMEDIATE_KEY_ID.to_owned(),
        signature: Signature::empty(),
    };
    retirement.signature = intermediate_key.sign(
        &retirement
            .signing_preimage()
            .expect("retirement signing preimage"),
    );
    retirement
}

fn governance_retirement_authorization_json(
    keys: &GovernanceTestKeys,
    lifecycle_event: &str,
    package_hash: Hash256,
    node_policy_hash: Hash256,
    prior_authorization_hash: Hash256,
    application_time_ms: u64,
) -> serde_json::Value {
    let preimage = encoded_array(vec![
        text("exo.crosschecked.authority_governance.v1"),
        unsigned(1),
        bytes(&[0x73; 32]),
        bytes(&[0x74; 32]),
        unsigned(GOVERNANCE_KEY_EPOCH),
        unsigned(u64::from(GOVERNANCE_THRESHOLD)),
        unsigned(u64::from(GOVERNANCE_PARTICIPANTS)),
        Value::Array(
            (1..=GOVERNANCE_THRESHOLD)
                .map(|value| unsigned(u64::from(value)))
                .collect(),
        ),
        text(lifecycle_event),
        text(AUTHORITY_DID),
        text(AUTHORITY_KEY_ID),
        unsigned(1),
        bytes(&[0x42; 32]),
        bytes(package_hash.as_bytes()),
        bytes(node_policy_hash.as_bytes()),
        unsigned(2),
        bytes(prior_authorization_hash.as_bytes()),
        unsigned(application_time_ms - 1_000),
        unsigned(application_time_ms + 300_000),
        text(GOVERNANCE_SIGNATURE_ALGORITHM),
    ]);
    let signature = frost_sign(keys, &preimage, usize::from(GOVERNANCE_THRESHOLD), 9003);
    json!({
        "protocol_version": 1,
        "authorization_id_hex": hex::encode([0x73; 32]),
        "ceremony_id_hex": hex::encode([0x74; 32]),
        "governance_key_epoch": GOVERNANCE_KEY_EPOCH,
        "threshold": GOVERNANCE_THRESHOLD,
        "participant_count": GOVERNANCE_PARTICIPANTS,
        "signer_ids": [1, 2, 3, 4, 5, 6, 7],
        "lifecycle_event": lifecycle_event,
        "authority_did": AUTHORITY_DID,
        "authority_key_id": AUTHORITY_KEY_ID,
        "authority_key_epoch": 1,
        "scope_alias_hex": hex::encode([0x42; 32]),
        "package_hash_hex": hex::encode(package_hash.as_bytes()),
        "node_policy_hash_hex": hex::encode(node_policy_hash.as_bytes()),
        "authorization_sequence": 2,
        "prior_authorization_hash_hex": hex::encode(prior_authorization_hash.as_bytes()),
        "valid_from_ms": application_time_ms - 1_000,
        "valid_until_ms": application_time_ms + 300_000,
        "signature_algorithm": GOVERNANCE_SIGNATURE_ALGORITHM,
        "signature_hex": hex::encode(signature),
    })
}

fn governance_node_policy_hash(
    node_key: &KeyPair,
    intermediate_key: &KeyPair,
    governance_group_public_key: &[u8],
) -> Hash256 {
    Hash256::digest(&governance_node_policy_preimage(
        node_key,
        intermediate_key,
        governance_group_public_key,
    ))
}

fn governance_node_policy_preimage(
    node_key: &KeyPair,
    intermediate_key: &KeyPair,
    governance_group_public_key: &[u8],
) -> Vec<u8> {
    encoded_array(vec![
        text("exo.crosschecked.anchor_node_policy.v1"),
        text(AUDIENCE),
        text(INTERMEDIATE_DID),
        text(INTERMEDIATE_KEY_ID),
        bytes(intermediate_key.public_key().as_bytes()),
        text(NODE_DID),
        text(NODE_KEY_ID),
        bytes(node_key.public_key().as_bytes()),
        unsigned(GOVERNANCE_KEY_EPOCH),
        unsigned(u64::from(GOVERNANCE_THRESHOLD)),
        unsigned(u64::from(GOVERNANCE_PARTICIPANTS)),
        bytes(governance_group_public_key),
    ])
}

fn governance_authorization_preimage(
    package_hash: Hash256,
    node_policy_hash: Hash256,
    authorization_valid_from_ms: u64,
    authorization_valid_until_ms: u64,
) -> Vec<u8> {
    encoded_array(vec![
        text("exo.crosschecked.authority_governance.v1"),
        unsigned(1),
        bytes(&[0x71; 32]),
        bytes(&[0x72; 32]),
        unsigned(GOVERNANCE_KEY_EPOCH),
        unsigned(u64::from(GOVERNANCE_THRESHOLD)),
        unsigned(u64::from(GOVERNANCE_PARTICIPANTS)),
        Value::Array(
            (1..=GOVERNANCE_THRESHOLD)
                .map(|value| unsigned(u64::from(value)))
                .collect(),
        ),
        text("provision"),
        text(AUTHORITY_DID),
        text(AUTHORITY_KEY_ID),
        unsigned(1),
        bytes(&[0x42; 32]),
        bytes(package_hash.as_bytes()),
        bytes(node_policy_hash.as_bytes()),
        unsigned(1),
        bytes(&[0; 32]),
        unsigned(authorization_valid_from_ms),
        unsigned(authorization_valid_until_ms),
        text(GOVERNANCE_SIGNATURE_ALGORITHM),
    ])
}

fn governance_authorization_json(
    keys: &GovernanceTestKeys,
    package_hash: Hash256,
    node_policy_hash: Hash256,
    application_time_ms: u64,
) -> serde_json::Value {
    let preimage = governance_authorization_preimage(
        package_hash,
        node_policy_hash,
        application_time_ms - 1_000,
        application_time_ms + 300_000,
    );
    let signature = frost_sign(keys, &preimage, usize::from(GOVERNANCE_THRESHOLD), 9002);
    json!({
        "protocol_version": 1,
        "authorization_id_hex": hex::encode([0x71; 32]),
        "ceremony_id_hex": hex::encode([0x72; 32]),
        "governance_key_epoch": GOVERNANCE_KEY_EPOCH,
        "threshold": GOVERNANCE_THRESHOLD,
        "participant_count": GOVERNANCE_PARTICIPANTS,
        "signer_ids": [1, 2, 3, 4, 5, 6, 7],
        "lifecycle_event": "provision",
        "authority_did": AUTHORITY_DID,
        "authority_key_id": AUTHORITY_KEY_ID,
        "authority_key_epoch": 1,
        "scope_alias_hex": hex::encode([0x42; 32]),
        "package_hash_hex": hex::encode(package_hash.as_bytes()),
        "node_policy_hash_hex": hex::encode(node_policy_hash.as_bytes()),
        "authorization_sequence": 1,
        "prior_authorization_hash_hex": hex::encode([0; 32]),
        "valid_from_ms": application_time_ms - 1_000,
        "valid_until_ms": application_time_ms + 300_000,
        "signature_algorithm": GOVERNANCE_SIGNATURE_ALGORITHM,
        "signature_hex": hex::encode(signature),
    })
}

fn current_time_ms() -> u64 {
    u64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("test clock after Unix epoch")
            .as_millis(),
    )
    .expect("test clock fits u64")
}

fn governance_authorization_artifact_hash(
    authorization_json: &serde_json::Value,
    preimage: &[u8],
) -> Hash256 {
    let signature = hex::decode(
        authorization_json["signature_hex"]
            .as_str()
            .expect("signature hex"),
    )
    .expect("signature bytes");
    Hash256::digest(&encoded_array(vec![bytes(preimage), bytes(&signature)]))
}

fn write_private(path: &Path, value: &serde_json::Value) {
    let bytes = serde_json::to_vec_pretty(value).expect("serialize private test input");
    #[cfg(unix)]
    {
        use std::{io::Write, os::unix::fs::OpenOptionsExt};
        let mut file = fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(path)
            .expect("create private test input");
        file.write_all(&bytes).expect("write private test input");
    }
    #[cfg(not(unix))]
    fs::write(path, bytes).expect("write private test input");
}

struct Output {
    status: Status,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
}

struct Status(bool);

impl Status {
    fn success(&self) -> bool {
        self.0
    }
}

/// Parse as the binary does. Arguments it would reject before running any
/// command come back as the failed output it would exit with.
fn parse_admin(args: &[&str]) -> Result<crate::cli::CrossCheckedAnchorAuthorityCommand, Output> {
    use clap::Parser;
    let cli =
        crate::cli::Cli::try_parse_from(std::iter::once("exochain").chain(args.iter().copied()))
            .map_err(|error| Output {
                status: Status(false),
                stdout: Vec::new(),
                stderr: error.to_string().into_bytes(),
            })?;
    match cli.command {
        crate::cli::Command::CrossCheckedAnchorAuthority { command } => Ok(command),
        _ => panic!("not an owner command"),
    }
}

fn finished(result: anyhow::Result<()>) -> Output {
    Output {
        status: Status(result.is_ok()),
        stdout: result
            .err()
            .map(|error| format!("{error:#}").into_bytes())
            .unwrap_or_default(),
        stderr: Vec::new(),
    }
}

/// Run an owner command past the dispatch refusal, to exercise its input
/// validation and signing. The registry it reaches is the production one and
/// still refuses every change.
fn run_admin(args: &[&str]) -> Output {
    match parse_admin(args) {
        Ok(command) => finished(super::dispatch(
            command,
            super::OwnerCommandBoundary::InputValidation,
        )),
        Err(rejected) => rejected,
    }
}

fn store_config(node_key: &KeyPair, intermediate_key: &KeyPair) -> AnchorStoreConfig {
    AnchorStoreConfig {
        expected_audience: AUDIENCE.to_owned(),
        crosschecked_intermediate_did: INTERMEDIATE_DID.to_owned(),
        crosschecked_intermediate_key_id: INTERMEDIATE_KEY_ID.to_owned(),
        crosschecked_intermediate_public_key: *intermediate_key.public_key(),
        governance_frost_group_public_key: governance_group_public_key(),
        governance_frost_key_epoch: GOVERNANCE_KEY_EPOCH,
        node_identity: AnchorNodeIdentity {
            did: NODE_DID.to_owned(),
            key_id: NODE_KEY_ID.to_owned(),
            public_key: *node_key.public_key(),
        },
    }
}

fn command_policy(node_key: &KeyPair, intermediate_key: &KeyPair) -> serde_json::Value {
    json!({
        "protocol_version": 1,
        "expected_audience": AUDIENCE,
        "intermediate_did": INTERMEDIATE_DID,
        "intermediate_key_id": INTERMEDIATE_KEY_ID,
        "intermediate_public_key_hex": hex::encode(intermediate_key.public_key().as_bytes()),
        "node_did": NODE_DID,
        "node_key_id": NODE_KEY_ID,
        "node_public_key_hex": hex::encode(node_key.public_key().as_bytes()),
        "governance_group_public_key_hex": hex::encode(governance_group_public_key()),
        "governance_key_epoch": GOVERNANCE_KEY_EPOCH,
    })
}

fn assert_redacted(output: &Output, secret_hex: &str) {
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let intermediate_key = KeyPair::from_secret_bytes([0x41; 32]).expect("intermediate key");
    let node_key = KeyPair::from_secret_bytes([0x29; 32]).expect("node key");
    let authority_key = KeyPair::from_secret_bytes([0x17; 32]).expect("authority key");
    let prohibited = vec![
        secret_hex.to_owned(),
        INTERMEDIATE_DID.to_owned(),
        INTERMEDIATE_KEY_ID.to_owned(),
        NODE_DID.to_owned(),
        NODE_KEY_ID.to_owned(),
        AUTHORITY_DID.to_owned(),
        AUTHORITY_KEY_ID.to_owned(),
        hex::encode(intermediate_key.public_key().as_bytes()),
        hex::encode(node_key.public_key().as_bytes()),
        hex::encode(authority_key.public_key().as_bytes()),
        hex::encode([0x31; 32]),
        hex::encode([0x42; 32]),
    ];
    for prohibited in prohibited {
        assert!(
            !combined.contains(&prohibited),
            "owner command output disclosed prohibited material: {prohibited}"
        );
    }
}

#[tokio::test]
async fn owner_cli_validates_then_refuses_provision_retire_and_revoke() {
    let temp = TempDir::new().expect("temp directory");
    let data_dir = temp.path().join("node-data");
    fs::create_dir(&data_dir).expect("create node data directory");
    let provision_path = temp.path().join("provision.json");
    let retirement_path = temp.path().join("retire.json");
    let provision_authorization_path = temp.path().join("provision-governance.json");
    let secret_path = temp.path().join("intermediate.secret.json");
    let provisioning_artifact = temp.path().join("provisioning.cbor");
    let retirement_artifact = temp.path().join("retirement.cbor");

    let node_key = KeyPair::from_secret_bytes([0x29; 32]).expect("node key");
    let intermediate_key = KeyPair::from_secret_bytes([0x41; 32]).expect("intermediate key");
    let authority_key = KeyPair::from_secret_bytes([0x17; 32]).expect("authority key");
    let governance_keys = frost_test_keys(9001);
    let governance_public_key = governance_keys
        .public_key_package
        .verifying_key()
        .serialize()
        .expect("FROST group public key");
    let mut pinned_config = store_config(&node_key, &intermediate_key);
    pinned_config.governance_frost_group_public_key = governance_public_key
        .as_slice()
        .try_into()
        .expect("32-byte governance group public key");
    let registry_dir = data_dir.join("crosschecked_anchor");
    fs::create_dir(&registry_dir).expect("create registry directory");
    let records_path = registry_dir.join("records.sqlite3");
    initialize_registry_for_tests(&records_path, &pinned_config);
    let owner_command_time_ms = current_time_ms();
    let secret_hex = hex::encode([0x41; 32]);
    write_private(
        &secret_path,
        &json!({
            "protocol_version": 1,
            "intermediate_did": INTERMEDIATE_DID,
            "intermediate_key_id": INTERMEDIATE_KEY_ID,
            "signing_secret_hex": secret_hex,
        }),
    );

    let mut provision = command_policy(&node_key, &intermediate_key);
    provision.as_object_mut().expect("object").extend(
        json!({
            "governance_group_public_key_hex": hex::encode(&governance_public_key),
            "authority_did": AUTHORITY_DID,
            "authority_key_id": AUTHORITY_KEY_ID,
            "authority_public_key_hex": hex::encode(authority_key.public_key().as_bytes()),
            "grant_id_hex": hex::encode([0x31; 32]),
            "scope_alias_hex": hex::encode([0x42; 32]),
            "key_epoch": 1,
            "valid_from_ms": ISSUED_AT - 1_000,
            "valid_until_ms": ISSUED_AT + 600_000,
        })
        .as_object()
        .expect("object")
        .clone(),
    );
    write_private(&provision_path, &provision);
    let provisioning_package = cli_provisioning(
        &intermediate_key,
        &authority_key,
        ISSUED_AT - 1_000,
        ISSUED_AT + 600_000,
    );
    let provisioning_package_hash = Hash256::digest(
        &provisioning_package
            .to_cbor_bytes()
            .expect("provisioning package CBOR"),
    );
    let node_policy_hash =
        governance_node_policy_hash(&node_key, &intermediate_key, &governance_public_key);
    let provisioning_authorization = governance_authorization_json(
        &governance_keys,
        provisioning_package_hash,
        node_policy_hash,
        owner_command_time_ms,
    );
    write_private(&provision_authorization_path, &provisioning_authorization);
    let provisioning_authorization_hash = governance_authorization_artifact_hash(
        &provisioning_authorization,
        &governance_authorization_preimage(
            provisioning_package_hash,
            node_policy_hash,
            owner_command_time_ms - 1_000,
            owner_command_time_ms + 300_000,
        ),
    );

    let provision_output = run_admin(&[
        "crosschecked-anchor-authority",
        "provision",
        "--data-dir",
        data_dir.to_str().expect("data dir path"),
        "--command",
        provision_path.to_str().expect("provision path"),
        "--intermediate-secret-file",
        secret_path.to_str().expect("secret path"),
        "--governance-authorization",
        provision_authorization_path
            .to_str()
            .expect("provision authorization path"),
        "--signed-package-out",
        provisioning_artifact
            .to_str()
            .expect("provisioning artifact path"),
    ]);
    assert!(
        !provision_output.status.success(),
        "v0.4.0: provision must be refused by the registry"
    );
    let refusal = String::from_utf8_lossy(&provision_output.stdout);
    assert!(
        refusal.contains("signed authority provisioning rejected"),
        "valid inputs must pass validation and be refused by the registry: {refusal}"
    );
    assert_redacted(&provision_output, &secret_hex);
    assert!(
        !provisioning_artifact.exists(),
        "a refused provision must not export a package"
    );
    let counts: (i64, i64) = rusqlite::Connection::open(&records_path)
        .expect("open owner registry")
        .query_row(
            "SELECT
                (SELECT COUNT(*) FROM crosschecked_anchor_authorities),
                (SELECT COUNT(*) FROM crosschecked_anchor_governance_authorizations)",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .expect("count authority and authorization rows");
    assert_eq!(counts, (0, 0), "a refused provision must persist nothing");

    // The same holds for retire and revoke with otherwise valid inputs.
    let mut retirement = command_policy(&node_key, &intermediate_key);
    retirement.as_object_mut().expect("object").extend(
        json!({
            "governance_group_public_key_hex": hex::encode(&governance_public_key),
            "authority_did": AUTHORITY_DID,
            "authority_key_id": AUTHORITY_KEY_ID,
            "key_epoch": 1,
            "retired_at_ms": ISSUED_AT + 200,
        })
        .as_object()
        .expect("object")
        .clone(),
    );
    write_private(&retirement_path, &retirement);
    let retirement_package = cli_retirement(&intermediate_key, ISSUED_AT + 200);
    let retirement_package_hash = Hash256::digest(
        &retirement_package
            .to_cbor_bytes()
            .expect("retirement package CBOR"),
    );
    for event in ["retire", "revoke"] {
        // A governance authorization signed for this exact event, so the
        // refusal below comes from the registry and not from input checks.
        let retirement_authorization = governance_retirement_authorization_json(
            &governance_keys,
            event,
            retirement_package_hash,
            node_policy_hash,
            provisioning_authorization_hash,
            owner_command_time_ms,
        );
        let retirement_authorization_path = temp.path().join(format!("{event}-governance.json"));
        write_private(&retirement_authorization_path, &retirement_authorization);
        let output = run_admin(&[
            "crosschecked-anchor-authority",
            event,
            "--data-dir",
            data_dir.to_str().expect("data dir path"),
            "--command",
            retirement_path.to_str().expect("retirement path"),
            "--intermediate-secret-file",
            secret_path.to_str().expect("secret path"),
            "--governance-authorization",
            retirement_authorization_path
                .to_str()
                .expect("retirement authorization path"),
            "--signed-package-out",
            retirement_artifact
                .to_str()
                .expect("retirement artifact path"),
        ]);
        assert!(!output.status.success(), "v0.4.0: {event} must be refused");
        let refusal = String::from_utf8_lossy(&output.stdout);
        assert!(
            refusal.contains("signed authority retirement rejected"),
            "{event}: valid inputs must pass validation and be refused by the registry: {refusal}"
        );
        assert_redacted(&output, &secret_hex);
        assert!(!retirement_artifact.exists(), "{event} exported a package");
    }
}

#[cfg(unix)]
#[test]
fn owner_cli_rejects_permissive_or_symlinked_secret_files_and_unknown_command_fields() {
    use std::os::unix::fs::{PermissionsExt, symlink};

    let temp = TempDir::new().expect("temp directory");
    let data_dir = temp.path().join("node-data");
    fs::create_dir(&data_dir).expect("create node data directory");
    let command_path = temp.path().join("provision.json");
    let unknown_command_path = temp.path().join("provision-unknown.json");
    let secret_path = temp.path().join("intermediate.secret.json");
    let secret_link = temp.path().join("intermediate.secret.link.json");
    let wrong_secret_path = temp.path().join("wrong-intermediate.secret.json");
    let node_key = KeyPair::from_secret_bytes([0x29; 32]).expect("node key");
    let intermediate_key = KeyPair::from_secret_bytes([0x41; 32]).expect("intermediate key");
    let authority_key = KeyPair::from_secret_bytes([0x17; 32]).expect("authority key");
    let secret_hex = hex::encode([0x41; 32]);

    let mut command = command_policy(&node_key, &intermediate_key);
    command.as_object_mut().expect("object").extend(
        json!({
            "authority_did": AUTHORITY_DID,
            "authority_key_id": AUTHORITY_KEY_ID,
            "authority_public_key_hex": hex::encode(authority_key.public_key().as_bytes()),
            "grant_id_hex": hex::encode([0x31; 32]),
            "scope_alias_hex": hex::encode([0x42; 32]),
            "key_epoch": 1,
            "valid_from_ms": ISSUED_AT - 1_000,
            "valid_until_ms": ISSUED_AT + 600_000,
        })
        .as_object()
        .expect("object")
        .clone(),
    );
    write_private(&command_path, &command);
    let mut unknown_command = command.clone();
    unknown_command
        .as_object_mut()
        .expect("object")
        .insert("unexpected_field".to_owned(), json!("must-fail-closed"));
    write_private(&unknown_command_path, &unknown_command);
    write_private(
        &secret_path,
        &json!({
            "protocol_version": 1,
            "intermediate_did": INTERMEDIATE_DID,
            "intermediate_key_id": INTERMEDIATE_KEY_ID,
            "signing_secret_hex": secret_hex,
        }),
    );
    write_private(
        &wrong_secret_path,
        &json!({
            "protocol_version": 1,
            "intermediate_did": INTERMEDIATE_DID,
            "intermediate_key_id": INTERMEDIATE_KEY_ID,
            "signing_secret_hex": hex::encode([0x43; 32]),
        }),
    );
    fs::set_permissions(&secret_path, fs::Permissions::from_mode(0o644))
        .expect("make secret permissive");

    let permissive = run_admin(&[
        "crosschecked-anchor-authority",
        "provision",
        "--data-dir",
        data_dir.to_str().expect("data dir path"),
        "--command",
        command_path.to_str().expect("command path"),
        "--intermediate-secret-file",
        secret_path.to_str().expect("secret path"),
    ]);
    assert!(!permissive.status.success());
    assert_redacted(&permissive, &secret_hex);

    fs::set_permissions(&secret_path, fs::Permissions::from_mode(0o600))
        .expect("restore secret mode");
    symlink(&secret_path, &secret_link).expect("create secret symlink");
    let symlinked = run_admin(&[
        "crosschecked-anchor-authority",
        "provision",
        "--data-dir",
        data_dir.to_str().expect("data dir path"),
        "--command",
        command_path.to_str().expect("command path"),
        "--intermediate-secret-file",
        secret_link.to_str().expect("secret link"),
    ]);
    assert!(!symlinked.status.success());
    assert_redacted(&symlinked, &secret_hex);

    let unknown_field = run_admin(&[
        "crosschecked-anchor-authority",
        "provision",
        "--data-dir",
        data_dir.to_str().expect("data dir path"),
        "--command",
        unknown_command_path.to_str().expect("unknown command path"),
        "--intermediate-secret-file",
        secret_path.to_str().expect("secret path"),
    ]);
    assert!(!unknown_field.status.success());
    assert_redacted(&unknown_field, &secret_hex);

    let substituted_signer = run_admin(&[
        "crosschecked-anchor-authority",
        "provision",
        "--data-dir",
        data_dir.to_str().expect("data dir path"),
        "--command",
        command_path.to_str().expect("command path"),
        "--intermediate-secret-file",
        wrong_secret_path.to_str().expect("wrong secret path"),
    ]);
    assert!(!substituted_signer.status.success());
    assert_redacted(&substituted_signer, &secret_hex);
    assert!(
        !String::from_utf8_lossy(&substituted_signer.stderr).contains(&hex::encode([0x43; 32])),
        "substituted signing secret must remain redacted"
    );
    assert!(
        !data_dir
            .join("crosschecked_anchor/records.sqlite3")
            .exists(),
        "rejected owner commands must not create registry state"
    );
}

#[test]
fn owner_cli_rejects_intermediate_only_provisioning_without_governance_authorization() {
    let temp = TempDir::new().expect("temp directory");
    let data_dir = temp.path().join("node-data");
    fs::create_dir(&data_dir).expect("create node data directory");
    let command_path = temp.path().join("provision.json");
    let secret_path = temp.path().join("intermediate.secret.json");
    let node_key = KeyPair::from_secret_bytes([0x29; 32]).expect("node key");
    let intermediate_key = KeyPair::from_secret_bytes([0x41; 32]).expect("intermediate key");
    let authority_key = KeyPair::from_secret_bytes([0x17; 32]).expect("authority key");
    let secret_hex = hex::encode([0x41; 32]);

    let mut command = command_policy(&node_key, &intermediate_key);
    command.as_object_mut().expect("object").extend(
        json!({
            "authority_did": AUTHORITY_DID,
            "authority_key_id": AUTHORITY_KEY_ID,
            "authority_public_key_hex": hex::encode(authority_key.public_key().as_bytes()),
            "grant_id_hex": hex::encode([0x31; 32]),
            "scope_alias_hex": hex::encode([0x42; 32]),
            "key_epoch": 1,
            "valid_from_ms": ISSUED_AT - 1_000,
            "valid_until_ms": ISSUED_AT + 600_000,
        })
        .as_object()
        .expect("object")
        .clone(),
    );
    write_private(&command_path, &command);
    write_private(
        &secret_path,
        &json!({
            "protocol_version": 1,
            "intermediate_did": INTERMEDIATE_DID,
            "intermediate_key_id": INTERMEDIATE_KEY_ID,
            "signing_secret_hex": secret_hex,
        }),
    );

    let output = run_admin(&[
        "crosschecked-anchor-authority",
        "provision",
        "--data-dir",
        data_dir.to_str().expect("data dir path"),
        "--command",
        command_path.to_str().expect("command path"),
        "--intermediate-secret-file",
        secret_path.to_str().expect("secret path"),
    ]);
    assert!(
        !output.status.success(),
        "intermediate signer possession without threshold authorization must fail closed"
    );
    assert_redacted(&output, &secret_hex);
    assert!(
        !data_dir
            .join("crosschecked_anchor/records.sqlite3")
            .exists(),
        "no-FROST provisioning must leave no registry state"
    );
}

#[test]
fn owner_cli_rejects_malformed_governance_authorization_before_registry_mutation() {
    let temp = TempDir::new().expect("temp directory");
    let data_dir = temp.path().join("node-data");
    fs::create_dir(&data_dir).expect("create node data directory");
    let command_path = temp.path().join("provision.json");
    let secret_path = temp.path().join("intermediate.secret.json");
    let authorization_path = temp.path().join("governance-authorization.json");
    let node_key = KeyPair::from_secret_bytes([0x29; 32]).expect("node key");
    let intermediate_key = KeyPair::from_secret_bytes([0x41; 32]).expect("intermediate key");
    let authority_key = KeyPair::from_secret_bytes([0x17; 32]).expect("authority key");
    let secret_hex = hex::encode([0x41; 32]);

    let mut command = command_policy(&node_key, &intermediate_key);
    command.as_object_mut().expect("object").extend(
        json!({
            "authority_did": AUTHORITY_DID,
            "authority_key_id": AUTHORITY_KEY_ID,
            "authority_public_key_hex": hex::encode(authority_key.public_key().as_bytes()),
            "grant_id_hex": hex::encode([0x31; 32]),
            "scope_alias_hex": hex::encode([0x42; 32]),
            "key_epoch": 1,
            "valid_from_ms": ISSUED_AT - 1_000,
            "valid_until_ms": ISSUED_AT + 600_000,
        })
        .as_object()
        .expect("object")
        .clone(),
    );
    write_private(&command_path, &command);
    write_private(
        &secret_path,
        &json!({
            "protocol_version": 1,
            "intermediate_did": INTERMEDIATE_DID,
            "intermediate_key_id": INTERMEDIATE_KEY_ID,
            "signing_secret_hex": secret_hex,
        }),
    );
    write_private(&authorization_path, &json!({"protocol_version": 1}));

    let output = run_admin(&[
        "crosschecked-anchor-authority",
        "provision",
        "--data-dir",
        data_dir.to_str().expect("data dir path"),
        "--command",
        command_path.to_str().expect("command path"),
        "--intermediate-secret-file",
        secret_path.to_str().expect("secret path"),
        "--governance-authorization",
        authorization_path.to_str().expect("authorization path"),
    ]);
    assert!(
        !output.status.success(),
        "malformed threshold authorization must fail closed"
    );
    assert_redacted(&output, &secret_hex);
    assert!(
        !data_dir
            .join("crosschecked_anchor/records.sqlite3")
            .exists(),
        "malformed threshold authorization must leave no registry state"
    );
}

#[test]
fn owner_cli_validates_exact_seven_of_thirteen_frost_authorization_then_refuses() {
    let temp = TempDir::new().expect("temp directory");
    let data_dir = temp.path().join("node-data");
    fs::create_dir(&data_dir).expect("create node data directory");
    let command_path = temp.path().join("provision.json");
    let secret_path = temp.path().join("intermediate.secret.json");
    let authorization_path = temp.path().join("governance-authorization.json");
    let node_key = KeyPair::from_secret_bytes([0x29; 32]).expect("node key");
    let intermediate_key = KeyPair::from_secret_bytes([0x41; 32]).expect("intermediate key");
    let authority_key = KeyPair::from_secret_bytes([0x17; 32]).expect("authority key");
    let governance_keys = frost_test_keys(9001);
    let governance_public_key = governance_keys
        .public_key_package
        .verifying_key()
        .serialize()
        .expect("FROST group public key");
    let valid_from_ms = ISSUED_AT - 1_000;
    let valid_until_ms = ISSUED_AT + 600_000;
    let provisioning = cli_provisioning(
        &intermediate_key,
        &authority_key,
        valid_from_ms,
        valid_until_ms,
    );
    let package_bytes = provisioning.to_cbor_bytes().expect("provisioning CBOR");
    let package_hash = Hash256::digest(&package_bytes);
    let node_policy_hash =
        governance_node_policy_hash(&node_key, &intermediate_key, &governance_public_key);
    let registry_dir = data_dir.join("crosschecked_anchor");
    fs::create_dir(&registry_dir).expect("create registry directory");
    let mut pinned_config = store_config(&node_key, &intermediate_key);
    pinned_config.governance_frost_group_public_key = governance_public_key
        .as_slice()
        .try_into()
        .expect("32-byte governance group public key");
    initialize_registry_for_tests(&registry_dir.join("records.sqlite3"), &pinned_config);

    let mut command = command_policy(&node_key, &intermediate_key);
    command.as_object_mut().expect("object").extend(
        json!({
            "governance_group_public_key_hex": hex::encode(&governance_public_key),
            "governance_key_epoch": GOVERNANCE_KEY_EPOCH,
            "authority_did": AUTHORITY_DID,
            "authority_key_id": AUTHORITY_KEY_ID,
            "authority_public_key_hex": hex::encode(authority_key.public_key().as_bytes()),
            "grant_id_hex": hex::encode([0x31; 32]),
            "scope_alias_hex": hex::encode([0x42; 32]),
            "key_epoch": 1,
            "valid_from_ms": valid_from_ms,
            "valid_until_ms": valid_until_ms,
        })
        .as_object()
        .expect("object")
        .clone(),
    );
    write_private(&command_path, &command);
    let secret_hex = hex::encode([0x41; 32]);
    write_private(
        &secret_path,
        &json!({
            "protocol_version": 1,
            "intermediate_did": INTERMEDIATE_DID,
            "intermediate_key_id": INTERMEDIATE_KEY_ID,
            "signing_secret_hex": secret_hex,
        }),
    );
    write_private(
        &authorization_path,
        &governance_authorization_json(
            &governance_keys,
            package_hash,
            node_policy_hash,
            current_time_ms(),
        ),
    );

    let output = run_admin(&[
        "crosschecked-anchor-authority",
        "provision",
        "--data-dir",
        data_dir.to_str().expect("data dir path"),
        "--command",
        command_path.to_str().expect("command path"),
        "--intermediate-secret-file",
        secret_path.to_str().expect("secret path"),
        "--governance-authorization",
        authorization_path.to_str().expect("authorization path"),
    ]);
    assert!(
        !output.status.success(),
        "v0.4.0: threshold-authorized provisioning must still be refused"
    );
    assert!(
        String::from_utf8_lossy(&output.stdout).contains("signed authority provisioning rejected"),
        "the exact seven-of-thirteen authorization must pass validation and be refused by the registry: {}",
        String::from_utf8_lossy(&output.stdout)
    );
    assert_redacted(&output, &secret_hex);
    let records_path = data_dir.join("crosschecked_anchor/records.sqlite3");
    let connection = rusqlite::Connection::open(records_path).expect("open registry");
    let counts: (i64, i64) = connection
        .query_row(
            "SELECT
                (SELECT COUNT(*) FROM crosschecked_anchor_authorities),
                (SELECT COUNT(*) FROM crosschecked_anchor_governance_authorizations)",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .expect("count atomically persisted authority and authorization");
    assert_eq!(counts, (0, 0), "a refused provision must persist nothing");
}

#[test]
fn cross_implementation_governance_fixture_is_exact_and_self_verifying() {
    let node_key = KeyPair::from_secret_bytes([0x29; 32]).expect("node key");
    let intermediate_key = KeyPair::from_secret_bytes([0x41; 32]).expect("intermediate key");
    let authority_key = KeyPair::from_secret_bytes([0x17; 32]).expect("authority key");
    let governance_keys = frost_test_keys(9001);
    let governance_public_key = governance_keys
        .public_key_package
        .verifying_key()
        .serialize()
        .expect("FROST group public key");
    let valid_from_ms = ISSUED_AT - 1_000;
    let provisioning = cli_provisioning(
        &intermediate_key,
        &authority_key,
        valid_from_ms,
        ISSUED_AT + 600_000,
    );
    let package_cbor = provisioning.to_cbor_bytes().expect("provisioning CBOR");
    let package_hash = Hash256::digest(&package_cbor);
    let node_policy_preimage =
        governance_node_policy_preimage(&node_key, &intermediate_key, &governance_public_key);
    let node_policy_hash = Hash256::digest(&node_policy_preimage);
    let authorization_preimage = governance_authorization_preimage(
        package_hash,
        node_policy_hash,
        valid_from_ms - 1_000,
        valid_from_ms + 300_000,
    );
    let authorization = governance_authorization_json(
        &governance_keys,
        package_hash,
        node_policy_hash,
        valid_from_ms,
    );
    let signature = hex::decode(
        authorization["signature_hex"]
            .as_str()
            .expect("signature hex"),
    )
    .expect("signature bytes");
    let authorization_artifact_cbor =
        encoded_array(vec![bytes(&authorization_preimage), bytes(&signature)]);
    let fixture = json!({
        "fixture_version": "crosschecked_anchor_authority_governance_v1",
        "protocol_version": 1,
        "signature_algorithm": GOVERNANCE_SIGNATURE_ALGORITHM,
        "governance_key_epoch": GOVERNANCE_KEY_EPOCH,
        "threshold": GOVERNANCE_THRESHOLD,
        "participant_count": GOVERNANCE_PARTICIPANTS,
        "signer_ids": [1, 2, 3, 4, 5, 6, 7],
        "governance_group_public_key_hex": hex::encode(&governance_public_key),
        "provisioning_package_cbor_hex": hex::encode(&package_cbor),
        "provisioning_package_blake3_hex": hex::encode(package_hash.as_bytes()),
        "node_policy_preimage_cbor_hex": hex::encode(&node_policy_preimage),
        "node_policy_blake3_hex": hex::encode(node_policy_hash.as_bytes()),
        "authorization_signing_preimage_cbor_hex": hex::encode(&authorization_preimage),
        "authorization_signature_hex": hex::encode(&signature),
        "authorization_artifact_cbor_hex": hex::encode(&authorization_artifact_cbor),
        "authorization_artifact_blake3_hex": hex::encode(Hash256::digest(&authorization_artifact_cbor).as_bytes()),
        "authorization_artifact_sha256_hex": hex::encode(Sha256::digest(&authorization_artifact_cbor)),
    });
    let locked: serde_json::Value = serde_json::from_str(include_str!(
        "../../../../tools/cross-impl-test/fixtures/crosschecked_anchor_authority_governance_v1.json"
    ))
    .expect("locked cross-implementation fixture JSON");
    assert_eq!(
        fixture, locked,
        "golden authority governance fixture drifted"
    );
    let verifying_key = frost::VerifyingKey::deserialize(&governance_public_key)
        .expect("fixture FROST group public key");
    let signature = frost::Signature::deserialize(&signature).expect("fixture FROST signature");
    verifying_key
        .verify(&authorization_preimage, &signature)
        .expect("fixture RFC 9591 FROST authorization verification");
}

/// Test-only setup: create and pin an empty registry the way the earlier
/// release did. The shipped `AnchorStore::open` no longer creates one.
fn initialize_registry_for_tests(path: &Path, config: &AnchorStoreConfig) {
    let connection = rusqlite::Connection::open(path).expect("create registry");
    connection
        .execute_batch(r#"PRAGMA journal_mode = WAL;
             PRAGMA foreign_keys = ON;
             PRAGMA synchronous = FULL;
             CREATE TABLE IF NOT EXISTS crosschecked_anchor_store_config (
                 singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
                 schema_version TEXT NOT NULL,
                 expected_audience TEXT NOT NULL,
                 intermediate_did TEXT NOT NULL,
                 intermediate_key_id TEXT NOT NULL,
                 intermediate_public_key BLOB NOT NULL CHECK (length(intermediate_public_key) = 32),
                 governance_frost_group_public_key BLOB NOT NULL CHECK (length(governance_frost_group_public_key) = 32),
                 governance_frost_key_epoch INTEGER NOT NULL CHECK (governance_frost_key_epoch > 0),
                 governance_threshold INTEGER NOT NULL CHECK (governance_threshold = 7),
                 governance_participant_count INTEGER NOT NULL CHECK (governance_participant_count = 13),
                 node_did TEXT NOT NULL,
                 node_key_id TEXT NOT NULL,
                 node_public_key BLOB NOT NULL CHECK (length(node_public_key) = 32)
             );
             CREATE TABLE IF NOT EXISTS crosschecked_anchor_authorities (
                 authority_did TEXT NOT NULL,
                 authority_key_id TEXT NOT NULL,
                 grant_id BLOB NOT NULL UNIQUE CHECK (length(grant_id) = 32),
                 scope_alias BLOB NOT NULL CHECK (length(scope_alias) = 32),
                 audience TEXT NOT NULL,
                 permission_code TEXT NOT NULL CHECK (permission_code = 'anchor_receipt_commitment'),
                 key_epoch INTEGER NOT NULL CHECK (key_epoch > 0),
                 valid_from_ms INTEGER NOT NULL CHECK (valid_from_ms >= 0),
                 valid_until_ms INTEGER NOT NULL CHECK (valid_until_ms > valid_from_ms),
                 retired_at_ms INTEGER,
                 authority_public_key BLOB NOT NULL CHECK (length(authority_public_key) = 32),
                 authority_chain_hash BLOB NOT NULL CHECK (length(authority_chain_hash) = 32),
                 provisioning_cbor BLOB NOT NULL,
                 retirement_cbor BLOB,
                 PRIMARY KEY (authority_did, authority_key_id),
                 UNIQUE (authority_did, key_epoch)
             );
             CREATE TABLE IF NOT EXISTS crosschecked_anchor_governance_authorizations (
                 authorization_id BLOB PRIMARY KEY CHECK (length(authorization_id) = 32),
                 ceremony_id BLOB NOT NULL UNIQUE CHECK (length(ceremony_id) = 32),
                 scope_alias BLOB NOT NULL CHECK (length(scope_alias) = 32),
                 authorization_sequence INTEGER NOT NULL CHECK (authorization_sequence > 0),
                 prior_authorization_hash BLOB NOT NULL CHECK (length(prior_authorization_hash) = 32),
                 authorization_hash BLOB NOT NULL UNIQUE CHECK (length(authorization_hash) = 32),
                 governance_key_epoch INTEGER NOT NULL CHECK (governance_key_epoch > 0),
                 lifecycle_event TEXT NOT NULL CHECK (lifecycle_event IN ('provision', 'retire', 'revoke')),
                 authority_did TEXT NOT NULL,
                 authority_key_id TEXT NOT NULL,
                 authority_key_epoch INTEGER NOT NULL CHECK (authority_key_epoch > 0),
                 package_hash BLOB NOT NULL UNIQUE CHECK (length(package_hash) = 32),
                 node_policy_hash BLOB NOT NULL CHECK (length(node_policy_hash) = 32),
                 valid_from_ms INTEGER NOT NULL CHECK (valid_from_ms >= 0),
                 valid_until_ms INTEGER NOT NULL CHECK (valid_until_ms > valid_from_ms),
                 applied_at_ms INTEGER NOT NULL CHECK (applied_at_ms >= valid_from_ms AND applied_at_ms < valid_until_ms),
                 authorization_cbor BLOB NOT NULL,
                 authorization_record_cbor BLOB NOT NULL,
                 UNIQUE (scope_alias, authorization_sequence)
             );
             CREATE TABLE IF NOT EXISTS crosschecked_anchor_requests (
                 request_hash BLOB PRIMARY KEY CHECK (length(request_hash) = 32),
                 authority_did TEXT NOT NULL,
                 authority_key_id TEXT NOT NULL,
                 source_code TEXT NOT NULL CHECK (source_code = 'crosschecked'),
                 action_hash BLOB NOT NULL CHECK (length(action_hash) = 32),
                 canonical_request_body BLOB NOT NULL,
                 accepted_physical_ms INTEGER NOT NULL CHECK (accepted_physical_ms >= 0),
                 accepted_logical INTEGER NOT NULL CHECK (accepted_logical >= 0),
                 UNIQUE (source_code, action_hash),
                 FOREIGN KEY (authority_did, authority_key_id)
                     REFERENCES crosschecked_anchor_authorities(authority_did, authority_key_id)
             );
             CREATE TABLE IF NOT EXISTS crosschecked_anchor_idempotency (
                 authority_did TEXT NOT NULL,
                 idempotency_key BLOB NOT NULL CHECK (length(idempotency_key) = 32),
                 request_hash BLOB NOT NULL UNIQUE,
                 PRIMARY KEY (authority_did, idempotency_key),
                 FOREIGN KEY (request_hash) REFERENCES crosschecked_anchor_requests(request_hash)
             );
             CREATE TABLE IF NOT EXISTS crosschecked_anchor_receipts (
                 receipt_hash BLOB PRIMARY KEY CHECK (length(receipt_hash) = 32),
                 request_hash BLOB NOT NULL UNIQUE,
                 authority_chain_hash BLOB NOT NULL CHECK (length(authority_chain_hash) = 32),
                 canonical_receipt_body BLOB NOT NULL,
                 FOREIGN KEY (request_hash) REFERENCES crosschecked_anchor_requests(request_hash)
             );
             CREATE TABLE IF NOT EXISTS crosschecked_anchor_signatures (
                 operation_id BLOB PRIMARY KEY CHECK (length(operation_id) = 32),
                 request_hash BLOB NOT NULL,
                 purpose_code TEXT NOT NULL CHECK (purpose_code IN ('receipt', 'response')),
                 payload_hash BLOB NOT NULL CHECK (length(payload_hash) = 32),
                 signature BLOB NOT NULL CHECK (length(signature) = 64),
                 UNIQUE (request_hash, purpose_code),
                 FOREIGN KEY (request_hash) REFERENCES crosschecked_anchor_requests(request_hash)
             );
             CREATE TABLE IF NOT EXISTS crosschecked_anchor_responses (
                 request_hash BLOB PRIMARY KEY,
                 receipt_hash BLOB NOT NULL UNIQUE,
                 canonical_response_body BLOB NOT NULL,
                 node_did TEXT NOT NULL,
                 node_key_id TEXT NOT NULL,
                 node_recorded_physical_ms INTEGER NOT NULL CHECK (node_recorded_physical_ms >= 0),
                 node_recorded_logical INTEGER NOT NULL CHECK (node_recorded_logical >= 0),
                 FOREIGN KEY (request_hash) REFERENCES crosschecked_anchor_requests(request_hash),
                 FOREIGN KEY (receipt_hash) REFERENCES crosschecked_anchor_receipts(receipt_hash)
             );"#)
        .expect("registry schema");
    connection
        .execute(
            "INSERT OR IGNORE INTO crosschecked_anchor_store_config (
                singleton, schema_version, expected_audience, intermediate_did,
                intermediate_key_id, intermediate_public_key, node_did,
                governance_frost_group_public_key, governance_frost_key_epoch,
                governance_threshold, governance_participant_count,
                node_key_id, node_public_key
             ) VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 7, 13, ?9, ?10)",
            rusqlite::params![
                "crosschecked_anchor_store_v2_frost_governed",
                config.expected_audience,
                config.crosschecked_intermediate_did,
                config.crosschecked_intermediate_key_id,
                config
                    .crosschecked_intermediate_public_key
                    .as_bytes()
                    .as_slice(),
                config.node_identity.did,
                config.governance_frost_group_public_key.as_slice(),
                i64::try_from(config.governance_frost_key_epoch).expect("epoch"),
                config.node_identity.key_id,
                config.node_identity.public_key.as_bytes().as_slice(),
            ],
        )
        .expect("pin registry policy");
}
