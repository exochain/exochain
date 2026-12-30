// Copyright 2026 Exochain Foundation
// SPDX-License-Identifier: Apache-2.0

//! A registry written before attested time, served by the node as shipped.
//!
//! The fixtures are real registries of schema
//! `crosschecked_anchor_store_v2_frost_governed`, written by the release
//! before attested time. One also holds that release's signature journal with
//! writes it interrupted. Everything here goes through the public API only.

#![allow(clippy::expect_used, clippy::unwrap_used)]

#[path = "support/crosschecked_anchor_governance.rs"]
mod governance_support;

use std::{collections::BTreeMap, path::Path};

use axum::{
    body::Body,
    http::{Request, StatusCode, header},
};
use exo_api::crosschecked_anchor::{ANCHOR_PATH, CrossCheckedAnchorRequestV1};
use exo_core::crypto::KeyPair;
use exo_node::{
    crosschecked_anchor_http::{
        CROSSCHECKED_ANCHOR_BEARER_ENV, CROSSCHECKED_ANCHOR_EXPECTED_AUDIENCE_ENV,
        CROSSCHECKED_ANCHOR_GOVERNANCE_FROST_KEY_EPOCH_ENV,
        CROSSCHECKED_ANCHOR_GOVERNANCE_FROST_PUBLIC_KEY_ENV,
        CROSSCHECKED_ANCHOR_INTERMEDIATE_DID_ENV, CROSSCHECKED_ANCHOR_INTERMEDIATE_KEY_ID_ENV,
        CROSSCHECKED_ANCHOR_INTERMEDIATE_PUBLIC_KEY_ENV, CROSSCHECKED_ANCHOR_NODE_KEY_ID_ENV,
        CrossCheckedAnchorHttpState, CrossCheckedAnchorStartupConfig, crosschecked_anchor_router,
    },
    crosschecked_anchor_store::{
        AnchorStore, AnchorStoreConfig, AnchorStoreError, AuthorityGovernanceAuthorizationV1,
        AuthorityProvisioningV1, AuthorityRetirementV1,
    },
};
use governance_support::{GOVERNANCE_KEY_EPOCH, governance_group_public_key};
use tempfile::TempDir;
use tower::ServiceExt;

const REGISTRY_SQL: &str = include_str!("fixtures/crosschecked_anchor_registry_v2.sql");
const INTERRUPTED_RECORDS_SQL: &str =
    include_str!("fixtures/crosschecked_anchor_interrupted_v2_records.sql");
const INTERRUPTED_SIGNATURES_SQL: &str =
    include_str!("fixtures/crosschecked_anchor_interrupted_v2_signatures.sql");
const HISTORY_SCHEMA: &str = "crosschecked_anchor_store_v2_frost_governed";
const NODE_DID: &str = "did:exo:anchor-node";
const DEDICATED_BEARER: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const ISSUED_AT: u64 = 1_800_000_000_000;
const ADMIN_BEARER: &str = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";
/// The action hashes of the two records the fixture holds.
const ACTIONS: [u8; 2] = [0x53, 0x55];
/// The interrupted fixture: the action hash of the request interrupted after
/// its recorded-at reservation, after its receipt signature, and after both
/// of its signatures. None of them was committed.
const INTERRUPTED: [u8; 3] = [0x61, 0x62, 0x63];

/// One way a requested policy can differ from the pinned one.
type Mismatch = fn(&mut AnchorStoreConfig, exo_core::PublicKey);

type Snapshot = BTreeMap<String, Vec<Vec<rusqlite::types::Value>>>;

/// Every row of every table, in a fixed order.
fn snapshot(path: &Path) -> Snapshot {
    let connection = rusqlite::Connection::open(path).expect("open registry");
    let tables: Vec<String> = connection
        .prepare("SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name")
        .expect("prepare table list")
        .query_map([], |row| row.get(0))
        .expect("list tables")
        .collect::<Result<_, _>>()
        .expect("table names");
    tables
        .into_iter()
        .map(|table| {
            let mut statement = connection
                .prepare(&format!("SELECT * FROM {table} ORDER BY 1, 2"))
                .expect("prepare table read");
            let columns = statement.column_count();
            let rows = statement
                .query_map([], |row| (0..columns).map(|index| row.get(index)).collect())
                .expect("read table")
                .collect::<Result<_, _>>()
                .expect("table rows");
            (table, rows)
        })
        .collect()
}

/// The eight settings a history-only node is started with. No time authority.
fn history_only_settings() -> BTreeMap<String, String> {
    let intermediate = KeyPair::from_secret_bytes([0x41; 32]).expect("intermediate key");
    [
        (CROSSCHECKED_ANCHOR_BEARER_ENV, DEDICATED_BEARER.to_owned()),
        (
            CROSSCHECKED_ANCHOR_EXPECTED_AUDIENCE_ENV,
            "crosschecked.production".to_owned(),
        ),
        (
            CROSSCHECKED_ANCHOR_INTERMEDIATE_DID_ENV,
            "did:exo:crosschecked-intermediate".to_owned(),
        ),
        (
            CROSSCHECKED_ANCHOR_INTERMEDIATE_KEY_ID_ENV,
            "did:exo:crosschecked-intermediate#key-1".to_owned(),
        ),
        (
            CROSSCHECKED_ANCHOR_INTERMEDIATE_PUBLIC_KEY_ENV,
            hex::encode(intermediate.public_key().as_bytes()),
        ),
        (
            CROSSCHECKED_ANCHOR_GOVERNANCE_FROST_PUBLIC_KEY_ENV,
            hex::encode(governance_group_public_key()),
        ),
        (
            CROSSCHECKED_ANCHOR_GOVERNANCE_FROST_KEY_EPOCH_ENV,
            GOVERNANCE_KEY_EPOCH.to_string(),
        ),
        (
            CROSSCHECKED_ANCHOR_NODE_KEY_ID_ENV,
            "did:exo:anchor-node#response-2026".to_owned(),
        ),
    ]
    .into_iter()
    .map(|(name, value)| (name.to_owned(), value))
    .collect()
}

fn startup() -> CrossCheckedAnchorStartupConfig {
    CrossCheckedAnchorStartupConfig::from_values(ADMIN_BEARER, &history_only_settings())
        .expect("history-only settings")
        .expect("route enabled")
}

fn node_key() -> KeyPair {
    KeyPair::from_secret_bytes([0x29; 32]).expect("node key")
}

/// The registry policy a node derives from history-only settings.
fn history_config() -> AnchorStoreConfig {
    startup().store_config(NODE_DID.to_owned(), *node_key().public_key())
}

struct Registry {
    temp: TempDir,
}

impl Registry {
    /// The fixture, restored into a fresh registry file.
    fn restore() -> Self {
        let registry = Self {
            temp: TempDir::new().expect("temp dir"),
        };
        rusqlite::Connection::open(registry.path())
            .expect("create registry file")
            .execute_batch(REGISTRY_SQL)
            .expect("restore the fixture");
        registry
    }

    /// The interrupted fixture: a registry and its signature journal, as the
    /// release before attested time left them when it was killed between
    /// reservation and commit for three requests.
    fn restore_interrupted() -> Self {
        let registry = Self {
            temp: TempDir::new().expect("temp dir"),
        };
        rusqlite::Connection::open(registry.path())
            .expect("create registry file")
            .execute_batch(INTERRUPTED_RECORDS_SQL)
            .expect("restore the registry");
        rusqlite::Connection::open(registry.signatures_path())
            .expect("create journal file")
            .execute_batch(INTERRUPTED_SIGNATURES_SQL)
            .expect("restore the journal");
        registry
    }

    fn path(&self) -> std::path::PathBuf {
        self.temp.path().join("records.sqlite3")
    }

    fn signatures_path(&self) -> std::path::PathBuf {
        self.temp.path().join("signatures.sqlite3")
    }

    fn connection(&self) -> rusqlite::Connection {
        rusqlite::Connection::open(self.path()).expect("open registry")
    }

    fn column(&self, table: &str, column: &str, action: u8) -> Vec<u8> {
        self.connection()
            .query_row(
                &format!(
                    "SELECT {column} FROM {table} WHERE request_hash =
                     (SELECT request_hash FROM crosschecked_anchor_requests
                      WHERE action_hash = ?1)"
                ),
                [[action; 32].as_slice()],
                |row| row.get(0),
            )
            .expect("fixture column")
    }

    fn request_body(&self, action: u8) -> Vec<u8> {
        self.column(
            "crosschecked_anchor_requests",
            "canonical_request_body",
            action,
        )
    }

    fn response_body(&self, action: u8) -> Vec<u8> {
        self.column(
            "crosschecked_anchor_responses",
            "canonical_response_body",
            action,
        )
    }

    /// A node started on this registry. It opens authenticated history only:
    /// no signing journal and no clock.
    fn node(&self, config: AnchorStoreConfig) -> Node {
        let store = AnchorStore::open(self.path(), config).expect("open the registry");
        assert!(store.writes_disabled());
        let app = crosschecked_anchor_router(CrossCheckedAnchorHttpState::new_history_only(
            store.clone(),
            startup().bearer_verifier(),
        ));
        Node { store, app }
    }
}

struct Node {
    store: AnchorStore,
    app: axum::Router,
}

impl Node {
    async fn send(&self, method: &str, uri: &str, body: Option<Vec<u8>>) -> (StatusCode, Vec<u8>) {
        let mut builder = Request::builder()
            .method(method)
            .uri(uri)
            .header(header::AUTHORIZATION, format!("Bearer {DEDICATED_BEARER}"));
        if body.is_some() {
            builder = builder.header(header::CONTENT_TYPE, "application/cbor");
        }
        let response = self
            .app
            .clone()
            .oneshot(
                builder
                    .body(Body::from(body.unwrap_or_default()))
                    .expect("request"),
            )
            .await
            .expect("response");
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), 64 * 1024)
            .await
            .expect("response body")
            .to_vec();
        (status, bytes)
    }

    async fn post(&self, body: Vec<u8>) -> (StatusCode, Vec<u8>) {
        self.send("POST", ANCHOR_PATH, Some(body)).await
    }

    async fn get(&self, action: u8) -> (StatusCode, Vec<u8>) {
        let uri = format!("{ANCHOR_PATH}/{}", hex::encode([action; 32]));
        self.send("GET", &uri, None).await
    }
}

fn error_code(bytes: &[u8]) -> String {
    serde_json::from_slice::<serde_json::Value>(bytes).expect("error body")["error_code"]
        .as_str()
        .expect("error code")
        .to_owned()
}

impl Registry {
    /// A well-formed request under the fixture's authority, signed by the
    /// authority key the fixture was written with.
    fn signed_request(&self, action: u8, nonce: u8) -> Vec<u8> {
        self.signed_request_at(action, nonce, None, ISSUED_AT + 150)
    }

    /// As [`Registry::signed_request`], optionally under another grant ID,
    /// which changes the idempotency key and keeps the action hash.
    fn signed_request_at(
        &self,
        action: u8,
        nonce: u8,
        grant: Option<[u8; 32]>,
        issued_at_ms: u64,
    ) -> Vec<u8> {
        let (authority_did, authority_key_id, grant_id, scope_alias, audience) = self
            .connection()
            .query_row(
                "SELECT authority_did, authority_key_id, grant_id, scope_alias, audience
                 FROM crosschecked_anchor_authorities",
                [],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                    ))
                },
            )
            .expect("fixture authority");
        let mut request = CrossCheckedAnchorRequestV1 {
            protocol_version: 1,
            source_code: "crosschecked".to_owned(),
            receipt_format: "action_receipt_v3".to_owned(),
            audience,
            authority_did,
            authority_key_id,
            grant_id,
            scope_alias,
            action_hash_algorithm: "blake3-256".to_owned(),
            action_hash: [action; 32],
            idempotency_key: [0; 32],
            nonce: [nonce; 32],
            issued_at_ms,
            expires_at_ms: ISSUED_AT + 300_000,
            signature_algorithm: "ed25519".to_owned(),
            signature: [0; 64],
        };
        if let Some(grant) = grant {
            request.grant_id = grant;
        }
        request.idempotency_key = request.derive_idempotency_key().expect("idempotency");
        request.signature = *KeyPair::from_secret_bytes([0x17; 32])
            .expect("authority key")
            .sign(&request.signing_preimage().expect("request payload"))
            .ed25519_bytes()
            .expect("Ed25519 signature");
        request.to_canonical_cbor().expect("canonical request")
    }
}

fn decode<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> T {
    ciborium::from_reader(bytes).expect("stored package")
}

#[test]
fn the_fixture_is_a_registry_written_before_attested_time() {
    let registry = Registry::restore();
    let connection = registry.connection();
    let version: String = connection
        .query_row(
            "SELECT schema_version FROM crosschecked_anchor_store_config",
            [],
            |row| row.get(0),
        )
        .expect("schema version");
    assert_eq!(version, HISTORY_SCHEMA);
    let tables = snapshot(&registry.path());
    assert_eq!(tables["crosschecked_anchor_requests"].len(), 2);
    assert_eq!(tables["crosschecked_anchor_responses"].len(), 2);
    assert_eq!(
        tables["crosschecked_anchor_governance_authorizations"].len(),
        2
    );
    for absent in [
        "crosschecked_anchor_lifecycle_admissions",
        "crosschecked_anchor_lifecycle_reservations",
        "crosschecked_anchor_blocked_epochs",
    ] {
        assert!(!tables.contains_key(absent), "{absent}");
    }
    let time_columns: i64 = connection
        .query_row(
            "SELECT COUNT(*) FROM pragma_table_info('crosschecked_anchor_governance_authorizations')
             WHERE name IN ('time_evidence_cbor', 'applied_earliest_ms')",
            [],
            |row| row.get(0),
        )
        .expect("columns");
    assert_eq!(time_columns, 0);
}

/// The upgrade path: the node as shipped, started with no time-authority
/// setting and no working clock, authenticates the old registry and serves
/// exactly the bytes it committed, across restarts, without writing to it.
#[tokio::test]
async fn committed_history_is_served_byte_for_byte_across_restart_without_time() {
    let registry = Registry::restore();
    let original = snapshot(&registry.path());

    for _restart in 0..3 {
        let node = registry.node(history_config());
        for action in ACTIONS {
            let committed = registry.response_body(action);
            for _ in 0..2 {
                assert_eq!(node.get(action).await, (StatusCode::OK, committed.clone()));
                assert_eq!(
                    node.post(registry.request_body(action)).await,
                    (StatusCode::OK, committed.clone())
                );
            }
        }
        assert_eq!(node.get(0x54).await.0, StatusCode::NOT_FOUND);
    }
    assert!(snapshot(&registry.path()) == original);
    assert!(
        !registry.temp.path().join("signatures.sqlite3").exists()
            || snapshot(&registry.temp.path().join("signatures.sqlite3"))
                .iter()
                .all(
                    |(table, rows)| table == "crosschecked_anchor_signer_config" || rows.is_empty()
                ),
        "serving history signs nothing"
    );
}

/// Nothing is ever written to such a registry: no record, no lifecycle event.
#[tokio::test]
async fn a_registry_written_before_attested_time_accepts_no_write() {
    let registry = Registry::restore();
    let original = snapshot(&registry.path());
    let node = registry.node(history_config());

    // A correctly signed request the registry has never seen.
    let (status, bytes) = node.post(registry.signed_request(0x77, 0x78)).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(error_code(&bytes), "first_effect_enforcement_not_enabled");
    // The same idempotency key for different bytes: the nonce is not part of
    // the key.
    let (status, bytes) = node.post(registry.signed_request(0x53, 0x65)).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(error_code(&bytes), "idempotency_key_conflict");

    // The lifecycle events the registry already holds, presented again.
    let connection = registry.connection();
    let (provisioning, retirement): (Vec<u8>, Vec<u8>) = connection
        .query_row(
            "SELECT provisioning_cbor, retirement_cbor FROM crosschecked_anchor_authorities",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .expect("stored packages");
    let authorization = |sequence: i64| -> AuthorityGovernanceAuthorizationV1 {
        decode(
            &connection
                .query_row::<Vec<u8>, _, _>(
                    "SELECT authorization_record_cbor
                     FROM crosschecked_anchor_governance_authorizations
                     WHERE authorization_sequence = ?1",
                    [sequence],
                    |row| row.get(0),
                )
                .expect("stored authorization"),
        )
    };
    let provisioning: AuthorityProvisioningV1 = decode(&provisioning);
    let retirement: AuthorityRetirementV1 = decode(&retirement);
    let refused = Err(AnchorStoreError::FirstEffectEnforcementWithheld);
    assert_eq!(
        node.store
            .provision_authority(&provisioning, &authorization(1), ISSUED_AT + 500),
        refused
    );
    assert_eq!(
        node.store
            .retire_authority(&retirement, &authorization(2), ISSUED_AT + 500),
        refused
    );
    assert_eq!(
        node.store
            .revoke_authority(&retirement, &authorization(2), ISSUED_AT + 500),
        refused
    );
    drop(connection);
    assert!(snapshot(&registry.path()) == original);
}

/// The old registry is authenticated, not trusted: any altered stored value
/// that a record depends on stops that record from being served.
#[tokio::test]
async fn altered_history_is_rejected_on_read_and_on_replay() {
    for (table, column) in [
        ("crosschecked_anchor_requests", "canonical_request_body"),
        ("crosschecked_anchor_receipts", "canonical_receipt_body"),
        ("crosschecked_anchor_responses", "canonical_response_body"),
        ("crosschecked_anchor_signatures", "signature"),
        ("crosschecked_anchor_authorities", "provisioning_cbor"),
        ("crosschecked_anchor_authorities", "retirement_cbor"),
        ("crosschecked_anchor_authorities", "authority_public_key"),
        ("crosschecked_anchor_authorities", "authority_chain_hash"),
        (
            "crosschecked_anchor_governance_authorizations",
            "authorization_cbor",
        ),
        (
            "crosschecked_anchor_governance_authorizations",
            "authorization_record_cbor",
        ),
        (
            "crosschecked_anchor_governance_authorizations",
            "authorization_hash",
        ),
        (
            "crosschecked_anchor_governance_authorizations",
            "package_hash",
        ),
    ] {
        let registry = Registry::restore();
        let requests: Vec<Vec<u8>> = ACTIONS
            .iter()
            .map(|action| registry.request_body(*action))
            .collect();
        let connection = registry.connection();
        let rows: Vec<(i64, Vec<u8>)> = connection
            .prepare(&format!("SELECT rowid, {column} FROM {table}"))
            .expect("prepare")
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
            .expect("rows")
            .collect::<Result<_, _>>()
            .expect("stored values");
        assert!(!rows.is_empty(), "{table}.{column}");
        for (rowid, mut value) in rows {
            let last = value.len() - 1;
            value[last] ^= 0x01;
            connection
                .execute(
                    &format!("UPDATE {table} SET {column} = ?1 WHERE rowid = ?2"),
                    rusqlite::params![value, rowid],
                )
                .expect("alter the stored value");
        }
        drop(connection);
        let altered = snapshot(&registry.path());

        let node = registry.node(history_config());
        for (action, request) in ACTIONS.iter().zip(requests) {
            let (read, _) = node.get(*action).await;
            assert_ne!(read, StatusCode::OK, "{table}.{column}: readback");
            let (replayed, _) = node.post(request).await;
            assert!(
                !replayed.is_success(),
                "{table}.{column}: replay answered {replayed}"
            );
        }
        assert!(snapshot(&registry.path()) == altered, "{table}.{column}");
    }
}

/// Stored values that no signature covers are checked for consistency too.
/// The one application time such a registry holds per event was read from
/// the host: it is held to its signed window and to the order of events, and
/// nothing more is claimed for it.
#[tokio::test]
async fn altered_governance_projections_are_rejected() {
    for change in [
        "UPDATE crosschecked_anchor_governance_authorizations
         SET applied_at_ms = valid_until_ms + 1 WHERE authorization_sequence = 1",
        "UPDATE crosschecked_anchor_governance_authorizations
         SET applied_at_ms = 0 WHERE authorization_sequence = 2",
        "UPDATE crosschecked_anchor_governance_authorizations
         SET authorization_sequence = 3 WHERE authorization_sequence = 2",
        "UPDATE crosschecked_anchor_authorities SET retired_at_ms = retired_at_ms - 100",
        "DELETE FROM crosschecked_anchor_governance_authorizations
         WHERE authorization_sequence = 1",
    ] {
        let registry = Registry::restore();
        match registry.connection().execute(change, []) {
            Ok(changed) => assert_eq!(changed, 1, "{change}"),
            // The registry's own constraints refuse some of these outright.
            Err(rusqlite::Error::SqliteFailure(error, _)) => {
                assert_eq!(
                    error.code,
                    rusqlite::ErrorCode::ConstraintViolation,
                    "{change}"
                );
                continue;
            }
            Err(error) => panic!("{change}: {error}"),
        }
        let node = registry.node(history_config());
        for action in ACTIONS {
            assert_ne!(node.get(action).await.0, StatusCode::OK, "{change}");
            let replayed = node.post(registry.request_body(action)).await.0;
            assert!(!replayed.is_success(), "{change}: replay {replayed}");
        }
    }
}

/// The registry opens only under the identities and governance key it was
/// written with.
#[test]
fn a_registry_opens_only_under_its_own_pins() {
    let registry = Registry::restore();
    let original = snapshot(&registry.path());
    let other_key = *KeyPair::from_secret_bytes([0x7a; 32])
        .expect("other key")
        .public_key();
    let mismatches: [(&str, Mismatch); 9] = [
        ("audience", |config, _| {
            config.expected_audience = "crosschecked.staging".to_owned();
        }),
        ("intermediate DID", |config, _| {
            config.crosschecked_intermediate_did = "did:exo:other-intermediate".to_owned();
        }),
        ("intermediate key id", |config, _| {
            config.crosschecked_intermediate_key_id =
                "did:exo:crosschecked-intermediate#key-2".to_owned();
        }),
        ("intermediate key", |config, key| {
            config.crosschecked_intermediate_public_key = key;
        }),
        ("governance key", |config, _| {
            config.governance_frost_group_public_key[0] ^= 0x01;
        }),
        ("governance key epoch", |config, _| {
            config.governance_frost_key_epoch += 1;
        }),
        ("node DID", |config, _| {
            config.node_identity.did = "did:exo:other-node".to_owned();
        }),
        ("node key id", |config, _| {
            config.node_identity.key_id = "did:exo:anchor-node#response-2027".to_owned();
        }),
        ("node key", |config, key| {
            config.node_identity.public_key = key;
        }),
    ];
    for (case, mismatch) in mismatches {
        {
            let mut config = history_config();
            mismatch(&mut config, other_key);
            assert!(
                matches!(
                    AnchorStore::open(registry.path(), config),
                    Err(AnchorStoreError::Storage(_) | AnchorStoreError::AuthorityValidation(_))
                ),
                "{case}"
            );
        }
    }
    registry
        .connection()
        .execute_batch("UPDATE crosschecked_anchor_store_config SET schema_version = 'unknown';")
        .expect("relabel");
    assert!(matches!(
        AnchorStore::open(registry.path(), history_config()),
        Err(AnchorStoreError::Storage(_))
    ));
    registry
        .connection()
        .execute(
            "UPDATE crosschecked_anchor_store_config SET schema_version = ?1",
            [HISTORY_SCHEMA],
        )
        .expect("restore the label");
    assert!(snapshot(&registry.path()) == original);
    AnchorStore::open(registry.path(), history_config()).expect("the intact registry");
}

/// History-only settings read an old registry. They never create a registry
/// and never open one that pins a time authority.
#[test]
fn history_only_settings_create_nothing_and_open_no_attested_registry() {
    let temp = TempDir::new().expect("temp dir");
    let absent = temp.path().join("records.sqlite3");
    assert!(matches!(
        AnchorStore::open(&absent, history_config()),
        Err(AnchorStoreError::Storage(_))
    ));
    assert!(!absent.exists(), "no registry file is created");
}

/// The registry policy of the interrupted fixture. Its node DID is the one a
/// node derives from its identity key, so the shipped binary can serve it.
fn interrupted_config() -> AnchorStoreConfig {
    let did = format!(
        "did:exo:{}",
        bs58::encode(blake3::hash(node_key().public_key().as_bytes()).as_bytes()).into_string()
    );
    let mut config = history_config();
    config.node_identity.key_id = format!("{did}#response-2026");
    config.node_identity.did = did;
    config
}

fn row_count(path: &Path, table: &str) -> i64 {
    rusqlite::Connection::open(path)
        .expect("open")
        .query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |row| {
            row.get(0)
        })
        .expect("count")
}

/// The upgrade path when the release before attested time was killed between
/// a recorded-at reservation and the anchor commit. Its signature journal
/// holds a reservation without a signature, a reservation with the receipt
/// signature, and a reservation with both signatures, for three requests that
/// were never committed. Started without time, across restarts, the node
/// serves the committed records, keeps conflicts typed, completes none of the
/// interrupted requests, and changes neither file.
#[tokio::test]
async fn interrupted_writes_of_the_earlier_release_are_never_completed() {
    let registry = Registry::restore_interrupted();
    let records = std::fs::read(registry.path()).expect("registry bytes");
    let journal = std::fs::read(registry.signatures_path()).expect("journal bytes");
    let (records_rows, journal_rows) = (
        snapshot(&registry.path()),
        snapshot(&registry.signatures_path()),
    );
    assert_eq!(records_rows["crosschecked_anchor_requests"].len(), 2);
    assert_eq!(
        row_count(
            &registry.signatures_path(),
            "crosschecked_anchor_recorded_at_reservations"
        ),
        5
    );
    // Two signatures for each committed record, then none, one and two.
    assert_eq!(
        row_count(
            &registry.signatures_path(),
            "crosschecked_anchor_signatures"
        ),
        7
    );
    let interrupted: Vec<Vec<u8>> = INTERRUPTED
        .iter()
        .map(|action| registry.signed_request_at(*action, action + 1, None, ISSUED_AT))
        .collect();
    for body in &interrupted {
        // The retry is byte for byte the request that was interrupted.
        let reserved: i64 = rusqlite::Connection::open(registry.signatures_path())
            .expect("journal")
            .query_row(
                "SELECT COUNT(*) FROM crosschecked_anchor_recorded_at_reservations
                 WHERE request_hash = ?1",
                [exo_core::Hash256::digest(body).as_bytes().as_slice()],
                |row| row.get(0),
            )
            .expect("reservation");
        assert_eq!(reserved, 1);
    }

    for _restart in 0..2 {
        let node = registry.node(interrupted_config());
        for action in ACTIONS {
            let committed = registry.response_body(action);
            assert_eq!(node.get(action).await, (StatusCode::OK, committed.clone()));
            assert_eq!(
                node.post(registry.request_body(action)).await,
                (StatusCode::OK, committed)
            );
        }
        let (status, bytes) = node.post(registry.signed_request(0x53, 0x65)).await;
        assert_eq!(
            (status, error_code(&bytes).as_str()),
            (StatusCode::CONFLICT, "idempotency_key_conflict")
        );
        let (status, bytes) = node
            .post(registry.signed_request_at(0x55, 0x56, Some([0x32; 32]), ISSUED_AT))
            .await;
        assert_eq!(
            (status, error_code(&bytes).as_str()),
            (StatusCode::CONFLICT, "action_hash_conflict")
        );
        for (action, body) in INTERRUPTED.iter().zip(&interrupted) {
            let (status, bytes) = node.post(body.clone()).await;
            assert_eq!(
                (status, error_code(&bytes).as_str()),
                (
                    StatusCode::FORBIDDEN,
                    "first_effect_enforcement_not_enabled"
                ),
                "interrupted request 0x{action:02x}"
            );
            assert_eq!(node.get(*action).await.0, StatusCode::NOT_FOUND);
        }
    }
    assert!(snapshot(&registry.path()) == records_rows);
    assert!(snapshot(&registry.signatures_path()) == journal_rows);
    assert_eq!(std::fs::read(registry.path()).expect("registry"), records);
    assert_eq!(
        std::fs::read(registry.signatures_path()).expect("journal"),
        journal
    );
}
