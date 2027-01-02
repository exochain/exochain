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

//! SQLite-backed `DagStore` implementation.
//!
//! Each node persists the DAG and committed state in a local SQLite database.
//! This implementation mirrors `MemoryStore` from `exo-dag` but uses durable
//! storage so state survives restarts.
//!
//! The live-DB Postgres adapter methods on [`PostgresDagNodeStore`] live in
//! [`store_postgres`] — split out because they require `DATABASE_URL` and a
//! live, migrated Postgres instance to exercise, and are excluded from the
//! scoped tarpaulin coverage gate (see `tarpaulin.toml`).

mod store_postgres;

#[cfg_attr(not(test), allow(unused_imports))]
use std::sync::Arc;
use std::{collections::BTreeSet, future::Future, path::Path};

use exo_core::types::{Did, Hash256, Signature, Timestamp, TrustReceipt};
use exo_dag::{
    consensus::{CommitCertificate, Vote},
    dag::DagNode,
    error::{DagError, Result as DagResult},
};
use exo_economy::{EconomyObjectKind, EconomyRecordAnchor};
use serde::{Serialize, de::DeserializeOwned};
use sqlx::PgPool;

/// Map a SQLite / CBOR error into `DagError::StoreError`.
fn store_err(e: impl std::fmt::Display) -> DagError {
    DagError::StoreError(e.to_string())
}
use rusqlite::{Connection, params};

fn sqlite_u64_to_i64(value: u64, field: &str) -> DagResult<i64> {
    i64::try_from(value)
        .map_err(|_| store_err(format!("{field} value {value} exceeds SQLite INTEGER max")))
}

fn sqlite_i64_to_u64(value: i64, field: &str) -> DagResult<u64> {
    u64::try_from(value).map_err(|_| store_err(format!("{field} value {value} is negative")))
}

/// Key used to stash a governance proposal's raw payload bytes in the
/// generic consensus-meta key/value store, keyed by the proposed DAG node's
/// hash. The node hash only commits to `payload_hash` (a one-way digest), so
/// the committed governance path needs the original bytes back to decode a
/// `ValidatorChange` and apply it after quorum commit.
fn governance_payload_meta_key(node_hash: &Hash256) -> String {
    format!("governance_payload:{node_hash}")
}

fn decode_hash_bytes(bytes: &[u8], field: &str) -> DagResult<Hash256> {
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| store_err(format!("{field} must be 32 bytes, got {}", bytes.len())))?;
    Ok(Hash256::from_bytes(arr))
}

fn decode_signature_bytes(bytes: &[u8], field: &str) -> DagResult<Signature> {
    let arr: [u8; 64] = bytes
        .try_into()
        .map_err(|_| store_err(format!("{field} must be 64 bytes, got {}", bytes.len())))?;
    let signature = Signature::from_bytes(arr);
    validate_signature(&signature, field)?;
    Ok(signature)
}

fn validate_signature(signature: &Signature, field: &str) -> DagResult<()> {
    if signature.is_empty() {
        return Err(store_err(format!("{field} must not be empty or all-zero")));
    }
    Ok(())
}

fn encode_cbor<T: Serialize>(value: &T, field: &str) -> DagResult<Vec<u8>> {
    let mut buf = Vec::new();
    ciborium::into_writer(value, &mut buf)
        .map_err(|e| store_err(format!("{field} CBOR encode: {e}")))?;
    Ok(buf)
}

fn decode_cbor<T: DeserializeOwned>(bytes: &[u8], field: &str) -> DagResult<T> {
    ciborium::from_reader(bytes).map_err(|e| store_err(format!("{field} CBOR decode: {e}")))
}

fn validate_ed25519_signature<'a>(
    signature: &'a Signature,
    field: &str,
) -> DagResult<&'a [u8; 64]> {
    let Signature::Ed25519(bytes) = signature else {
        return Err(store_err(format!(
            "{field} must be an Ed25519 signature for consensus persistence"
        )));
    };
    if bytes.iter().all(|b| *b == 0) {
        return Err(store_err(format!("{field} must not be empty or all-zero")));
    }
    Ok(bytes)
}

fn decode_did(value: &str, field: &str) -> DagResult<Did> {
    Did::new(value).map_err(|e| store_err(format!("{field} is invalid: {e}")))
}

fn validate_vote(vote: &Vote, context: &str) -> DagResult<()> {
    validate_ed25519_signature(&vote.signature, &format!("{context}.signature"))?;
    Ok(())
}

fn validate_commit_certificate(cert: &CommitCertificate) -> DagResult<()> {
    if cert.votes.is_empty() {
        return Err(store_err("commit_certificates.votes must not be empty"));
    }

    for (idx, vote) in cert.votes.iter().enumerate() {
        let context = format!("commit_certificates.votes[{idx}]");
        if vote.round != cert.round {
            return Err(store_err(format!(
                "{context}.round {} does not match certificate round {}",
                vote.round, cert.round
            )));
        }
        if vote.node_hash != cert.node_hash {
            return Err(store_err(format!(
                "{context}.node_hash does not match certificate node_hash"
            )));
        }
        validate_vote(vote, &context)?;
    }

    Ok(())
}

/// Compatibility handle for node DAG persistence.
///
/// Test/dev callers may still construct the legacy SQLite backend directly via
/// [`SqliteDagStore::open`]. Production startup uses [`DagDbNodeStore::open`],
/// which returns this same handle backed by the tenant-scoped DAG DB tables.
pub struct SqliteDagStore {
    backend: NodeStoreBackend,
    anchor_batch_open: bool,
    #[cfg(test)]
    before_anchor_commit: Option<Arc<dyn Fn() + Send + Sync>>,
    #[cfg(test)]
    fail_next_anchor_commit: bool,
}

enum NodeStoreBackend {
    #[allow(dead_code)]
    LegacySqlite(Connection),
    DagDb(PostgresDagNodeStore),
}

#[derive(Clone)]
pub struct PostgresFinalityHandle {
    store: PostgresDagNodeStore,
}

#[derive(Clone)]
struct PostgresDagNodeStore {
    pool: PgPool,
    tenant_id: String,
    namespace: String,
}

/// Production DAG DB-backed node store constructor.
pub struct DagDbNodeStore;

impl DagDbNodeStore {
    /// Open the tenant-scoped DAG DB node store from an already-migrated pool.
    pub async fn open(
        pool: PgPool,
        tenant_id: String,
        namespace: String,
    ) -> anyhow::Result<SqliteDagStore> {
        validate_scope_component("tenant_id", &tenant_id)?;
        validate_scope_component("namespace", &namespace)?;
        let store = PostgresDagNodeStore {
            pool,
            tenant_id,
            namespace,
        };
        store.verify_schema().await?;
        Ok(SqliteDagStore {
            backend: NodeStoreBackend::DagDb(store),
            anchor_batch_open: false,
            #[cfg(test)]
            before_anchor_commit: None,
            #[cfg(test)]
            fail_next_anchor_commit: false,
        })
    }
}

fn validate_scope_component(field: &str, value: &str) -> anyhow::Result<()> {
    if value.trim().is_empty() {
        anyhow::bail!("DAG DB node store {field} must not be empty");
    }
    Ok(())
}

fn block_on_dagdb<T, F>(future: F) -> DagResult<T>
where
    T: Send + 'static,
    F: Future<Output = DagResult<T>> + Send + 'static,
{
    match tokio::runtime::Handle::try_current() {
        Ok(_) => std::thread::spawn(move || {
            let runtime = tokio::runtime::Runtime::new()
                .map_err(|error| store_err(format!("DAG DB node store runtime: {error}")))?;
            runtime.block_on(future)
        })
        .join()
        .map_err(|_| store_err("DAG DB node store worker panicked"))?,
        Err(_) => {
            let runtime = tokio::runtime::Runtime::new()
                .map_err(|error| store_err(format!("DAG DB node store runtime: {error}")))?;
            runtime.block_on(future)
        }
    }
}

impl SqliteDagStore {
    fn dagdb(&self) -> Option<&PostgresDagNodeStore> {
        match &self.backend {
            NodeStoreBackend::LegacySqlite(_) => None,
            NodeStoreBackend::DagDb(store) => Some(store),
        }
    }

    pub fn postgres_finality_handle(&self) -> DagResult<PostgresFinalityHandle> {
        let Some(store) = self.dagdb() else {
            return Err(store_err(
                "Postgres finality handle requires a Postgres-backed store",
            ));
        };
        Ok(PostgresFinalityHandle {
            store: store.clone(),
        })
    }

    fn sqlite_conn(&self) -> DagResult<&Connection> {
        match &self.backend {
            NodeStoreBackend::LegacySqlite(conn) => Ok(conn),
            NodeStoreBackend::DagDb(_) => Err(store_err(
                "legacy SQLite connection is unavailable for DAG DB-backed node store",
            )),
        }
    }

    fn sqlite_conn_mut(&mut self) -> DagResult<&mut Connection> {
        match &mut self.backend {
            NodeStoreBackend::LegacySqlite(conn) => Ok(conn),
            NodeStoreBackend::DagDb(_) => Err(store_err(
                "legacy SQLite connection is unavailable for DAG DB-backed node store",
            )),
        }
    }
}

impl SqliteDagStore {
    /// Open (or create) the SQLite database in the given data directory.
    #[allow(dead_code)]
    pub fn open(data_dir: &Path) -> anyhow::Result<Self> {
        let db_path = data_dir.join("dag.db");
        let conn = Connection::open(&db_path)?;

        // WAL mode for concurrent reads.
        conn.execute_batch("PRAGMA journal_mode=WAL;")?;
        conn.execute_batch("PRAGMA synchronous=NORMAL;")?;

        // Create tables if they don't exist.
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS dag_nodes (
                hash         BLOB PRIMARY KEY NOT NULL,
                cbor_payload BLOB NOT NULL
            );

            -- Raw application payload bytes for governance-mutating DAG nodes
            -- (e.g. canonical ValidatorChange CBOR), keyed by node hash. The
            -- node hash only commits to `payload_hash` (a one-way digest), so
            -- the committed governance path needs the original bytes to
            -- decode and apply a ValidatorChange after quorum commit.
            CREATE TABLE IF NOT EXISTS governance_payloads (
                node_hash BLOB PRIMARY KEY NOT NULL,
                payload   BLOB NOT NULL
            );

            CREATE TABLE IF NOT EXISTS dag_parents (
                child_hash   BLOB NOT NULL,
                parent_hash  BLOB NOT NULL,
                PRIMARY KEY (child_hash, parent_hash)
            );

            CREATE TABLE IF NOT EXISTS committed (
                hash   BLOB PRIMARY KEY NOT NULL,
                height INTEGER NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_parents_parent ON dag_parents(parent_hash);
            CREATE INDEX IF NOT EXISTS idx_committed_height ON committed(height);

            -- Persistent consensus state: survives restarts.
            CREATE TABLE IF NOT EXISTS consensus_meta (
                key   TEXT PRIMARY KEY NOT NULL,
                value TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS consensus_votes (
                round     INTEGER NOT NULL,
                node_hash BLOB    NOT NULL,
                voter_did TEXT    NOT NULL,
                signature BLOB   NOT NULL,
                PRIMARY KEY (round, node_hash, voter_did)
            );

            CREATE TABLE IF NOT EXISTS commit_certificates (
                node_hash BLOB PRIMARY KEY NOT NULL,
                round     INTEGER NOT NULL,
                cbor_data BLOB    NOT NULL
            );

            CREATE TABLE IF NOT EXISTS validators (
                did TEXT PRIMARY KEY NOT NULL
            );

            CREATE TABLE IF NOT EXISTS trust_receipts (
                receipt_hash BLOB PRIMARY KEY NOT NULL,
                actor_did    TEXT    NOT NULL,
                action_type  TEXT    NOT NULL,
                outcome      TEXT    NOT NULL,
                timestamp_ms INTEGER NOT NULL,
                cbor_data    BLOB    NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_receipts_actor
                ON trust_receipts(actor_did);
            CREATE INDEX IF NOT EXISTS idx_receipts_ts
                ON trust_receipts(timestamp_ms);

            CREATE TABLE IF NOT EXISTS economy_objects (
                object_kind          TEXT    NOT NULL,
                object_id            BLOB    NOT NULL,
                content_hash         BLOB    NOT NULL,
                created_physical_ms  INTEGER NOT NULL,
                created_logical      INTEGER NOT NULL,
                cbor_data            BLOB    NOT NULL,
                PRIMARY KEY (object_kind, object_id)
            );

            CREATE INDEX IF NOT EXISTS idx_economy_objects_hash
                ON economy_objects(content_hash);

            CREATE TABLE IF NOT EXISTS economy_anchors (
                anchor_hash          BLOB PRIMARY KEY NOT NULL,
                previous_anchor_hash BLOB NOT NULL,
                object_kind          TEXT NOT NULL,
                object_id            BLOB NOT NULL,
                object_hash          BLOB NOT NULL,
                created_physical_ms  INTEGER NOT NULL,
                created_logical      INTEGER NOT NULL,
                cbor_data            BLOB NOT NULL
            );

            CREATE TABLE IF NOT EXISTS economy_meta (
                key   TEXT PRIMARY KEY NOT NULL,
                value BLOB NOT NULL
            );",
        )?;

        Ok(Self {
            backend: NodeStoreBackend::LegacySqlite(conn),
            anchor_batch_open: false,
            #[cfg(test)]
            before_anchor_commit: None,
            #[cfg(test)]
            fail_next_anchor_commit: false,
        })
    }

    pub fn is_postgres_backed(&self) -> bool {
        self.dagdb().is_some()
    }

    pub fn begin_anchor_batch(&mut self) -> DagResult<()> {
        if self.is_postgres_backed() {
            return Err(store_err(
                "SQLite anchor batch is unavailable for a Postgres-backed finality store",
            ));
        }
        if self.anchor_batch_open {
            return Err(store_err("SQLite anchor batch is already open"));
        }
        self.sqlite_conn_mut()?
            .execute_batch("BEGIN IMMEDIATE")
            .map_err(store_err)?;
        self.anchor_batch_open = true;
        Ok(())
    }

    pub fn insert_anchor_in_open_batch(
        &mut self,
        node: &DagNode,
        height: u64,
        receipt: &TrustReceipt,
    ) -> DagResult<()> {
        if !self.anchor_batch_open {
            return Err(store_err("SQLite anchor batch is not open"));
        }
        if receipt.action_hash != node.hash {
            return Err(store_err(
                "trust_receipts.action_hash must match committed node hash",
            ));
        }
        Self::insert_node_tx(self.sqlite_conn_mut()?, node)?;
        Self::insert_committed_tx(self.sqlite_conn_mut()?, &node.hash, height)?;
        Self::insert_receipt_tx(self.sqlite_conn_mut()?, receipt)?;
        Ok(())
    }

    pub fn commit_anchor_batch(&mut self) -> DagResult<()> {
        if !self.anchor_batch_open {
            return Ok(());
        }
        #[cfg(test)]
        {
            if let Some(probe) = self.before_anchor_commit.clone() {
                probe();
            }
            if self.fail_next_anchor_commit {
                self.fail_next_anchor_commit = false;
                return Err(store_err("injected sqlite anchor commit failure"));
            }
        }
        self.sqlite_conn_mut()?
            .execute_batch("COMMIT")
            .map_err(store_err)?;
        self.anchor_batch_open = false;
        Ok(())
    }

    #[cfg(test)]
    pub fn set_before_anchor_commit_for_test(
        &mut self,
        probe: Option<Arc<dyn Fn() + Send + Sync>>,
    ) {
        self.before_anchor_commit = probe;
    }

    #[cfg(test)]
    pub fn fail_next_anchor_commit_for_test(&mut self) {
        self.fail_next_anchor_commit = true;
    }

    pub fn rollback_anchor_batch(&mut self) -> DagResult<()> {
        if !self.anchor_batch_open {
            return Ok(());
        }
        self.sqlite_conn_mut()?
            .execute_batch("ROLLBACK")
            .map_err(store_err)?;
        self.anchor_batch_open = false;
        Ok(())
    }

    #[cfg(test)]
    pub fn forget_committed_hash_for_test(&mut self, hash: &Hash256) -> DagResult<()> {
        self.sqlite_conn_mut()?
            .execute(
                "DELETE FROM committed WHERE hash = ?1",
                params![hash.0.as_slice()],
            )
            .map_err(store_err)?;
        Ok(())
    }

    /// Convenience accessor for the current committed height.
    pub fn committed_height_value(&self) -> DagResult<u64> {
        if let Some(store) = self.dagdb() {
            let store = store.clone();
            return block_on_dagdb(async move { store.committed_height_sync_async().await });
        }
        self.committed_height_sync()
    }

    /// Serialize a `DagNode` to CBOR bytes.
    fn encode_node(node: &DagNode) -> DagResult<Vec<u8>> {
        let mut buf = Vec::new();
        ciborium::into_writer(node, &mut buf)
            .map_err(|e| store_err(format!("CBOR encode: {e}")))?;
        Ok(buf)
    }

    /// Deserialize a `DagNode` from CBOR bytes.
    fn decode_node(bytes: &[u8]) -> DagResult<DagNode> {
        ciborium::from_reader(bytes).map_err(|e| store_err(format!("CBOR decode: {e}")))
    }

    /// Query committed nodes in a height range (inclusive), ordered by height.
    ///
    /// Returns `(hash, height)` pairs. Used by state sync to serve snapshot chunks.
    pub fn committed_nodes_in_range(
        &self,
        from_height: u64,
        to_height: u64,
    ) -> DagResult<Vec<(Hash256, u64)>> {
        if let Some(store) = self.dagdb() {
            let store = store.clone();
            return block_on_dagdb(async move {
                store
                    .committed_nodes_in_range_async(from_height, to_height)
                    .await
            });
        }
        let from_height = sqlite_u64_to_i64(from_height, "committed.from_height")?;
        let to_height = sqlite_u64_to_i64(to_height, "committed.to_height")?;
        let mut stmt = self
            .sqlite_conn()?
            .prepare_cached(
                "SELECT hash, height FROM committed
                 WHERE height >= ?1 AND height <= ?2
                 ORDER BY height ASC",
            )
            .map_err(store_err)?;

        let rows = stmt
            .query_map(params![from_height, to_height], |row| {
                let bytes: Vec<u8> = row.get(0)?;
                let height: i64 = row.get(1)?;
                Ok((bytes, height))
            })
            .map_err(store_err)?;

        let mut result = Vec::new();
        for row in rows {
            let (bytes, height) = row.map_err(store_err)?;
            result.push((
                decode_hash_bytes(&bytes, "committed.hash")?,
                sqlite_i64_to_u64(height, "committed.height")?,
            ));
        }
        Ok(result)
    }

    // -----------------------------------------------------------------
    // Consensus state persistence
    // -----------------------------------------------------------------

    /// Save the current consensus round number.
    pub fn save_consensus_round(&mut self, round: u64) -> DagResult<()> {
        if let Some(store) = self.dagdb() {
            let store = store.clone();
            return block_on_dagdb(async move { store.save_consensus_round_async(round).await });
        }
        self.sqlite_conn_mut()?
            .execute(
                "INSERT OR REPLACE INTO consensus_meta (key, value) VALUES ('round', ?1)",
                params![round.to_string()],
            )
            .map_err(store_err)?;
        Ok(())
    }

    /// Load the persisted consensus round number (0 if none).
    pub fn load_consensus_round(&self) -> DagResult<u64> {
        if let Some(store) = self.dagdb() {
            let store = store.clone();
            return block_on_dagdb(async move { store.load_consensus_round_async().await });
        }
        let result: Result<String, _> = self.sqlite_conn()?.query_row(
            "SELECT value FROM consensus_meta WHERE key = 'round'",
            [],
            |row| row.get(0),
        );
        match result {
            Ok(s) => s.parse::<u64>().map_err(store_err),
            Err(rusqlite::Error::QueryReturnedNoRows) => Ok(0),
            Err(e) => Err(store_err(e)),
        }
    }

    /// Persist a consensus vote.
    pub fn save_vote(&mut self, vote: &Vote) -> DagResult<()> {
        if let Some(store) = self.dagdb() {
            let store = store.clone();
            let vote = vote.clone();
            return block_on_dagdb(async move { store.save_vote_async(vote).await });
        }
        let round = sqlite_u64_to_i64(vote.round, "consensus_votes.round")?;
        validate_vote(vote, "consensus_votes")?;
        let signature = validate_ed25519_signature(&vote.signature, "consensus_votes.signature")?;

        self.sqlite_conn_mut()?
            .execute(
                "INSERT OR IGNORE INTO consensus_votes (round, node_hash, voter_did, signature) VALUES (?1, ?2, ?3, ?4)",
                params![
                    round,
                    vote.node_hash.0.as_slice(),
                    vote.voter.to_string(),
                    signature,
                ],
            )
            .map_err(store_err)?;
        Ok(())
    }

    /// Load all votes for a given round.
    pub fn load_votes_for_round(&self, round: u64) -> DagResult<Vec<Vote>> {
        if let Some(store) = self.dagdb() {
            let store = store.clone();
            return block_on_dagdb(async move { store.load_votes_for_round_async(round).await });
        }
        let round_i64 = sqlite_u64_to_i64(round, "consensus_votes.round")?;
        let mut stmt = self
            .sqlite_conn()?
            .prepare_cached(
                "SELECT node_hash, voter_did, signature FROM consensus_votes WHERE round = ?1",
            )
            .map_err(store_err)?;

        let rows = stmt
            .query_map(params![round_i64], |row| {
                let hash_bytes: Vec<u8> = row.get(0)?;
                let voter_str: String = row.get(1)?;
                let sig_bytes: Vec<u8> = row.get(2)?;
                Ok((hash_bytes, voter_str, sig_bytes))
            })
            .map_err(store_err)?;

        let mut votes = Vec::new();
        for row in rows {
            let (hash_bytes, voter_str, sig_bytes) = row.map_err(store_err)?;
            votes.push(Vote {
                voter: decode_did(&voter_str, "consensus_votes.voter_did")?,
                round,
                node_hash: decode_hash_bytes(&hash_bytes, "consensus_votes.node_hash")?,
                signature: decode_signature_bytes(&sig_bytes, "consensus_votes.signature")?,
            });
        }
        Ok(votes)
    }

    /// Persist a commit certificate.
    #[allow(dead_code)]
    pub fn save_certificate(&mut self, cert: &CommitCertificate) -> DagResult<()> {
        if let Some(store) = self.dagdb() {
            let store = store.clone();
            let cert = cert.clone();
            return block_on_dagdb(async move { store.save_certificate_async(cert).await });
        }
        let round = sqlite_u64_to_i64(cert.round, "commit_certificates.round")?;
        validate_commit_certificate(cert)?;

        let mut cbor_buf = Vec::new();
        ciborium::into_writer(cert, &mut cbor_buf)
            .map_err(|e| store_err(format!("CBOR encode certificate: {e}")))?;

        self.sqlite_conn_mut()?
            .execute(
                "INSERT OR IGNORE INTO commit_certificates (node_hash, round, cbor_data) VALUES (?1, ?2, ?3)",
                params![
                    cert.node_hash.0.as_slice(),
                    round,
                    cbor_buf,
                ],
            )
            .map_err(store_err)?;
        Ok(())
    }

    fn ensure_node_exists_tx(tx: &Connection, hash: &Hash256) -> DagResult<()> {
        match tx.query_row(
            "SELECT 1 FROM dag_nodes WHERE hash = ?1",
            params![hash.0.as_slice()],
            |_| Ok(()),
        ) {
            Ok(()) => Ok(()),
            Err(rusqlite::Error::QueryReturnedNoRows) => Err(DagError::NodeNotFound(*hash)),
            Err(e) => Err(store_err(format!("dag_nodes.hash presence query: {e}"))),
        }
    }

    fn insert_committed_tx(tx: &Connection, hash: &Hash256, height: u64) -> DagResult<()> {
        let height = sqlite_u64_to_i64(height, "committed.height")?;
        tx.execute(
            "INSERT OR REPLACE INTO committed (hash, height) VALUES (?1, ?2)",
            params![hash.0.as_slice(), height],
        )
        .map_err(store_err)?;
        Ok(())
    }

    fn insert_certificate_tx(tx: &Connection, cert: &CommitCertificate) -> DagResult<()> {
        let round = sqlite_u64_to_i64(cert.round, "commit_certificates.round")?;
        validate_commit_certificate(cert)?;
        let cbor_buf = encode_cbor(cert, "commit_certificates.cbor_data")?;
        tx.execute(
            "INSERT OR IGNORE INTO commit_certificates (node_hash, round, cbor_data) VALUES (?1, ?2, ?3)",
            params![cert.node_hash.0.as_slice(), round, cbor_buf],
        )
        .map_err(store_err)?;
        Ok(())
    }

    fn insert_receipt_tx(tx: &Connection, receipt: &TrustReceipt) -> DagResult<()> {
        validate_signature(&receipt.signature, "trust_receipts.signature")?;
        let timestamp_ms =
            sqlite_u64_to_i64(receipt.timestamp.physical_ms, "trust_receipts.timestamp_ms")?;
        let buf = encode_cbor(receipt, "trust_receipts.cbor_data")?;
        tx.execute(
            "INSERT OR IGNORE INTO trust_receipts (receipt_hash, actor_did, action_type, outcome, timestamp_ms, cbor_data) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                receipt.receipt_hash.0.as_slice(),
                receipt.actor_did.to_string(),
                receipt.action_type.as_str(),
                receipt.outcome.to_string(),
                timestamp_ms,
                buf,
            ],
        )
        .map_err(store_err)?;
        Ok(())
    }

    /// Load all persisted commit certificates.
    pub fn load_certificates(&self) -> DagResult<Vec<CommitCertificate>> {
        if let Some(store) = self.dagdb() {
            let store = store.clone();
            return block_on_dagdb(async move { store.load_certificates_async().await });
        }
        let mut stmt = self
            .sqlite_conn()?
            .prepare_cached("SELECT cbor_data FROM commit_certificates ORDER BY round ASC")
            .map_err(store_err)?;

        let rows = stmt
            .query_map([], |row| {
                let bytes: Vec<u8> = row.get(0)?;
                Ok(bytes)
            })
            .map_err(store_err)?;

        let mut certs = Vec::new();
        for row in rows {
            let bytes = row.map_err(store_err)?;
            let cert: CommitCertificate = ciborium::from_reader(bytes.as_slice())
                .map_err(|e| store_err(format!("CBOR decode certificate: {e}")))?;
            validate_commit_certificate(&cert)?;
            certs.push(cert);
        }
        Ok(certs)
    }

    /// Load the persisted commit certificate for a committed node hash.
    pub fn load_certificate_for_hash(
        &self,
        hash: &Hash256,
    ) -> DagResult<Option<CommitCertificate>> {
        if let Some(store) = self.dagdb() {
            let store = store.clone();
            let hash = *hash;
            return block_on_dagdb(
                async move { store.load_certificate_for_hash_async(hash).await },
            );
        }
        let mut stmt = self
            .sqlite_conn()?
            .prepare_cached("SELECT cbor_data FROM commit_certificates WHERE node_hash = ?1")
            .map_err(store_err)?;

        let result: Result<Vec<u8>, rusqlite::Error> =
            stmt.query_row(params![hash.0.as_slice()], |row| row.get(0));

        match result {
            Ok(bytes) => {
                let certificate: CommitCertificate = ciborium::from_reader(bytes.as_slice())
                    .map_err(|e| store_err(format!("CBOR decode certificate: {e}")))?;
                if certificate.node_hash != *hash {
                    return Err(store_err(
                        "commit_certificates.node_hash does not match CBOR certificate node_hash",
                    ));
                }
                validate_commit_certificate(&certificate)?;
                Ok(Some(certificate))
            }
            Err(rusqlite::Error::QueryReturnedNoRows) => Ok(None),
            Err(e) => Err(store_err(format!("commit_certificates.cbor_data: {e}"))),
        }
    }

    // -----------------------------------------------------------------
    // Validator set persistence
    // -----------------------------------------------------------------

    /// Save the current validator set to the database.
    ///
    /// Called by the committed governance path (`check_and_commit` /
    /// `handle_commit` in the reactor) that applies validator-set updates
    /// after quorum commit. The HTTP validator endpoint must not call this
    /// directly.
    pub fn save_validator_set(&mut self, validators: &BTreeSet<Did>) -> DagResult<()> {
        if let Some(store) = self.dagdb() {
            let store = store.clone();
            let validators = validators.clone();
            return block_on_dagdb(async move { store.save_validator_set_async(validators).await });
        }
        let tx = self.sqlite_conn_mut()?.transaction().map_err(store_err)?;
        tx.execute("DELETE FROM validators", [])
            .map_err(store_err)?;
        for did in validators {
            tx.execute(
                "INSERT INTO validators (did) VALUES (?1)",
                params![did.to_string()],
            )
            .map_err(store_err)?;
        }
        tx.commit().map_err(store_err)?;
        Ok(())
    }

    /// Load the persisted validator set (empty if none saved).
    pub fn load_validator_set(&self) -> DagResult<BTreeSet<Did>> {
        if let Some(store) = self.dagdb() {
            let store = store.clone();
            return block_on_dagdb(async move { store.load_validator_set_async().await });
        }
        let mut stmt = self
            .sqlite_conn()?
            .prepare_cached("SELECT did FROM validators ORDER BY did ASC")
            .map_err(store_err)?;

        let rows = stmt
            .query_map([], |row| {
                let did_str: String = row.get(0)?;
                Ok(did_str)
            })
            .map_err(store_err)?;

        let mut set = BTreeSet::new();
        for row in rows {
            let did_str = row.map_err(store_err)?;
            let did = decode_did(&did_str, "validators.did")?;
            set.insert(did);
        }
        Ok(set)
    }

    /// Save the raw application payload bytes for a proposed governance DAG
    /// node, keyed by node hash.
    ///
    /// The DAG node itself only commits to `payload_hash` (a one-way
    /// digest), so the committed governance path (`check_and_commit` /
    /// `handle_commit` in the reactor) needs the original bytes back to
    /// decode a canonical `ValidatorChange` and apply it to live consensus
    /// state after quorum commit. Callers that submit or receive a
    /// governance proposal must persist its payload here before (or as
    /// part of) storing the DAG node so the payload is available once the
    /// node commits.
    pub fn save_governance_payload(
        &mut self,
        node_hash: &Hash256,
        payload: &[u8],
    ) -> DagResult<()> {
        if let Some(store) = self.dagdb() {
            let store = store.clone();
            let node_hash = *node_hash;
            let payload = payload.to_vec();
            return block_on_dagdb(async move {
                store
                    .save_governance_payload_async(node_hash, payload)
                    .await
            });
        }
        self.sqlite_conn_mut()?
            .execute(
                "INSERT OR REPLACE INTO governance_payloads (node_hash, payload) VALUES (?1, ?2)",
                params![node_hash.0.as_slice(), payload],
            )
            .map_err(store_err)?;
        Ok(())
    }

    /// Load the raw application payload bytes for a proposed governance DAG
    /// node, if one was persisted via `save_governance_payload`.
    pub fn load_governance_payload(&self, node_hash: &Hash256) -> DagResult<Option<Vec<u8>>> {
        if let Some(store) = self.dagdb() {
            let store = store.clone();
            let node_hash = *node_hash;
            return block_on_dagdb(
                async move { store.load_governance_payload_async(node_hash).await },
            );
        }
        let mut stmt = self
            .sqlite_conn()?
            .prepare_cached("SELECT payload FROM governance_payloads WHERE node_hash = ?1")
            .map_err(store_err)?;

        let result: Result<Vec<u8>, rusqlite::Error> =
            stmt.query_row(params![node_hash.0.as_slice()], |row| row.get(0));

        match result {
            Ok(bytes) => Ok(Some(bytes)),
            Err(rusqlite::Error::QueryReturnedNoRows) => Ok(None),
            Err(e) => Err(store_err(format!("governance_payloads.payload: {e}"))),
        }
    }

    /// Save a trust receipt to the database.
    ///
    /// Unlike [`Self::mark_committed_with_receipt_sync`] and
    /// [`Self::persist_commit_certificate_with_receipt_sync`], this does not
    /// require (or check) an associated committed DAG node — it is the
    /// standalone insert path for receipts that anchor an adjacent-surface
    /// event rather than a DAG commit (e.g. the VCG-007 CrossChecked
    /// receipt-anchor intake).
    #[cfg(test)]
    pub fn save_receipt(&mut self, receipt: &TrustReceipt) -> DagResult<()> {
        if let Some(store) = self.dagdb() {
            let store = store.clone();
            let receipt = receipt.clone();
            return block_on_dagdb(async move {
                let mut tx = store.begin().await?;
                store.insert_receipt_tx(&mut tx, &receipt).await?;
                tx.commit().await.map_err(store_err)?;
                Ok(())
            });
        }
        validate_signature(&receipt.signature, "trust_receipts.signature")?;
        let timestamp_ms =
            sqlite_u64_to_i64(receipt.timestamp.physical_ms, "trust_receipts.timestamp_ms")?;

        let mut buf = Vec::new();
        ciborium::into_writer(receipt, &mut buf)
            .map_err(|e| store_err(format!("CBOR encode receipt: {e}")))?;

        self.sqlite_conn_mut()?
            .execute(
                "INSERT OR IGNORE INTO trust_receipts (receipt_hash, actor_did, action_type, outcome, timestamp_ms, cbor_data) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    receipt.receipt_hash.0.as_slice(),
                    receipt.actor_did.to_string(),
                    receipt.action_type,
                    receipt.outcome.to_string(),
                    timestamp_ms,
                    buf,
                ],
            )
            .map_err(store_err)?;
        Ok(())
    }

    /// Atomically persist a committed marker with the trust receipt that proves it.
    pub fn mark_committed_with_receipt_sync(
        &mut self,
        hash: &Hash256,
        height: u64,
        receipt: &TrustReceipt,
    ) -> DagResult<()> {
        if let Some(store) = self.dagdb() {
            let store = store.clone();
            let hash = *hash;
            let receipt = receipt.clone();
            return block_on_dagdb(async move {
                store
                    .mark_committed_with_receipt_sync_async(hash, height, receipt)
                    .await
            });
        }
        if receipt.action_hash != *hash {
            return Err(store_err(
                "trust_receipts.action_hash must match committed node hash",
            ));
        }

        let tx = self.sqlite_conn_mut()?.transaction().map_err(store_err)?;
        Self::ensure_node_exists_tx(&tx, hash)?;
        Self::insert_committed_tx(&tx, hash, height)?;
        Self::insert_receipt_tx(&tx, receipt)?;
        tx.commit().map_err(store_err)?;
        Ok(())
    }

    /// Atomically persist a committed marker, its certificate, and its trust receipt.
    pub fn persist_commit_certificate_with_receipt_sync(
        &mut self,
        hash: &Hash256,
        height: u64,
        cert: &CommitCertificate,
        receipt: &TrustReceipt,
    ) -> DagResult<()> {
        if let Some(store) = self.dagdb() {
            let store = store.clone();
            let hash = *hash;
            let cert = cert.clone();
            let receipt = receipt.clone();
            return block_on_dagdb(async move {
                store
                    .persist_commit_certificate_with_receipt_sync_async(hash, height, cert, receipt)
                    .await
            });
        }
        if cert.node_hash != *hash {
            return Err(store_err(
                "commit_certificates.node_hash must match committed node hash",
            ));
        }
        if receipt.action_hash != *hash {
            return Err(store_err(
                "trust_receipts.action_hash must match committed node hash",
            ));
        }

        let tx = self.sqlite_conn_mut()?.transaction().map_err(store_err)?;
        Self::ensure_node_exists_tx(&tx, hash)?;
        Self::insert_committed_tx(&tx, hash, height)?;
        Self::insert_certificate_tx(&tx, cert)?;
        Self::insert_receipt_tx(&tx, receipt)?;
        tx.commit().map_err(store_err)?;
        Ok(())
    }

    /// Load a trust receipt by its hash.
    pub fn load_receipt(
        &self,
        receipt_hash: &Hash256,
    ) -> DagResult<Option<exo_core::types::TrustReceipt>> {
        if let Some(store) = self.dagdb() {
            let store = store.clone();
            let receipt_hash = *receipt_hash;
            return block_on_dagdb(async move { store.load_receipt_async(receipt_hash).await });
        }
        let mut stmt = self
            .sqlite_conn()?
            .prepare_cached("SELECT cbor_data FROM trust_receipts WHERE receipt_hash = ?1")
            .map_err(store_err)?;

        let mut rows = stmt
            .query_map(params![receipt_hash.0.as_slice()], |row| {
                let data: Vec<u8> = row.get(0)?;
                Ok(data)
            })
            .map_err(store_err)?;

        match rows.next() {
            Some(row) => {
                let data = row.map_err(store_err)?;
                let receipt: exo_core::types::TrustReceipt = ciborium::from_reader(&data[..])
                    .map_err(|e| store_err(format!("CBOR decode receipt: {e}")))?;
                Ok(Some(receipt))
            }
            None => Ok(None),
        }
    }

    /// Load receipts by actor DID, ordered by timestamp descending.
    pub fn load_receipts_by_actor(
        &self,
        actor_did: &str,
        limit: u32,
    ) -> DagResult<Vec<exo_core::types::TrustReceipt>> {
        if let Some(store) = self.dagdb() {
            let store = store.clone();
            let actor_did = actor_did.to_owned();
            return block_on_dagdb(async move {
                store.load_receipts_by_actor_async(actor_did, limit).await
            });
        }
        let mut stmt = self
            .sqlite_conn()?
            .prepare_cached(
                "SELECT cbor_data FROM trust_receipts WHERE actor_did = ?1 ORDER BY timestamp_ms DESC LIMIT ?2",
            )
            .map_err(store_err)?;

        let rows = stmt
            .query_map(params![actor_did, limit], |row| {
                let data: Vec<u8> = row.get(0)?;
                Ok(data)
            })
            .map_err(store_err)?;

        let mut receipts = Vec::new();
        for row in rows {
            let data = row.map_err(store_err)?;
            let receipt: exo_core::types::TrustReceipt = ciborium::from_reader(&data[..])
                .map_err(|e| store_err(format!("CBOR decode receipt: {e}")))?;
            receipts.push(receipt);
        }
        Ok(receipts)
    }

    /// Load recent trust receipts across all actors, ordered deterministically.
    pub fn load_recent_receipts(
        &self,
        limit: u32,
    ) -> DagResult<Vec<exo_core::types::TrustReceipt>> {
        if let Some(store) = self.dagdb() {
            let store = store.clone();
            return block_on_dagdb(async move { store.load_recent_receipts_async(limit).await });
        }
        let mut stmt = self
            .sqlite_conn()?
            .prepare_cached(
                "SELECT cbor_data FROM trust_receipts
                 ORDER BY timestamp_ms DESC, receipt_hash ASC
                 LIMIT ?1",
            )
            .map_err(store_err)?;

        let rows = stmt
            .query_map(params![limit], |row| {
                let data: Vec<u8> = row.get(0)?;
                Ok(data)
            })
            .map_err(store_err)?;

        let mut receipts = Vec::new();
        for row in rows {
            let data = row.map_err(store_err)?;
            let receipt: exo_core::types::TrustReceipt = ciborium::from_reader(&data[..])
                .map_err(|e| store_err(format!("CBOR decode receipt: {e}")))?;
            receipts.push(receipt);
        }
        Ok(receipts)
    }

    /// Find all child nodes of a given parent hash.
    pub fn children(&self, parent_hash: &Hash256) -> DagResult<Vec<Hash256>> {
        if let Some(store) = self.dagdb() {
            let store = store.clone();
            let parent_hash = *parent_hash;
            return block_on_dagdb(async move { store.children_async(parent_hash).await });
        }
        let mut stmt = self
            .sqlite_conn()?
            .prepare_cached("SELECT child_hash FROM dag_parents WHERE parent_hash = ?1")
            .map_err(store_err)?;

        let rows = stmt
            .query_map(params![parent_hash.0.as_slice()], |row| {
                let bytes: Vec<u8> = row.get(0)?;
                Ok(bytes)
            })
            .map_err(store_err)?;

        let mut result = Vec::new();
        for row in rows {
            let bytes = row.map_err(store_err)?;
            result.push(decode_hash_bytes(&bytes, "dag_parents.child_hash")?);
        }
        Ok(result)
    }

    /// Check whether a node hash is committed.
    #[allow(dead_code)]
    pub fn is_committed(&self, hash: &Hash256) -> DagResult<bool> {
        if let Some(store) = self.dagdb() {
            let store = store.clone();
            let hash = *hash;
            return block_on_dagdb(async move {
                Ok(store.committed_height_for_async(hash).await?.is_some())
            });
        }
        let mut stmt = self
            .sqlite_conn()?
            .prepare_cached("SELECT 1 FROM committed WHERE hash = ?1")
            .map_err(store_err)?;
        match stmt.query_row(params![hash.0.as_slice()], |_| Ok(())) {
            Ok(()) => Ok(true),
            Err(rusqlite::Error::QueryReturnedNoRows) => Ok(false),
            Err(e) => Err(store_err(format!("committed.hash presence query: {e}"))),
        }
    }

    /// Get the committed height for a specific hash (if committed).
    pub fn committed_height_for(&self, hash: &Hash256) -> DagResult<Option<u64>> {
        if let Some(store) = self.dagdb() {
            let store = store.clone();
            let hash = *hash;
            return block_on_dagdb(async move { store.committed_height_for_async(hash).await });
        }
        let mut stmt = self
            .sqlite_conn()?
            .prepare_cached("SELECT height FROM committed WHERE hash = ?1")
            .map_err(store_err)?;

        match stmt.query_row(params![hash.0.as_slice()], |row| {
            let h: i64 = row.get(0)?;
            Ok(h)
        }) {
            Ok(h) => Ok(Some(sqlite_i64_to_u64(h, "committed.height")?)),
            Err(rusqlite::Error::QueryReturnedNoRows) => Ok(None),
            Err(e) => Err(store_err(e)),
        }
    }

    /// Get all committed nodes with their full DagNode data, ordered by height.
    ///
    /// Used by state sync to serve snapshot chunks with actual node payloads.
    pub fn committed_dag_nodes_in_range(
        &self,
        from_height: u64,
        to_height: u64,
    ) -> DagResult<Vec<DagNode>> {
        let committed = self.committed_nodes_in_range(from_height, to_height)?;
        let mut nodes = Vec::with_capacity(committed.len());
        for (hash, _height) in committed {
            if let Some(node) = self.get_sync(&hash)? {
                nodes.push(node);
            }
        }
        Ok(nodes)
    }
}

// ---------------------------------------------------------------------------
// Sync helper methods — used by callers holding std::sync::Mutex locks.
// The async DagStore trait impl delegates to these.
// ---------------------------------------------------------------------------

impl SqliteDagStore {
    fn insert_node_tx(tx: &Connection, node: &DagNode) -> DagResult<()> {
        let cbor = Self::encode_node(node)?;

        tx.execute(
            "INSERT OR IGNORE INTO dag_nodes (hash, cbor_payload) VALUES (?1, ?2)",
            params![node.hash.0.as_slice(), cbor],
        )
        .map_err(store_err)?;

        for parent in &node.parents {
            tx.execute(
                "INSERT OR IGNORE INTO dag_parents (child_hash, parent_hash) VALUES (?1, ?2)",
                params![node.hash.0.as_slice(), parent.0.as_slice()],
            )
            .map_err(store_err)?;
        }

        Ok(())
    }

    /// Sync version of `DagStore::get`.
    pub fn get_sync(&self, hash: &Hash256) -> DagResult<Option<DagNode>> {
        if let Some(store) = self.dagdb() {
            let store = store.clone();
            let hash = *hash;
            return block_on_dagdb(async move { store.get_sync_async(&hash).await });
        }
        let mut stmt = self
            .sqlite_conn()?
            .prepare_cached("SELECT cbor_payload FROM dag_nodes WHERE hash = ?1")
            .map_err(store_err)?;

        let result: Result<Vec<u8>, rusqlite::Error> =
            stmt.query_row(params![hash.0.as_slice()], |row| row.get(0));

        match result {
            Ok(bytes) => Ok(Some(Self::decode_node(&bytes)?)),
            Err(rusqlite::Error::QueryReturnedNoRows) => Ok(None),
            Err(e) => Err(store_err(format!("dag_nodes.cbor_payload: {e}"))),
        }
    }

    /// Sync version of `DagStore::put`.
    pub fn put_sync(&mut self, node: DagNode) -> DagResult<()> {
        self.put_many_sync(&[node])
    }

    /// Persist a batch of DAG nodes atomically.
    pub fn put_many_sync(&mut self, nodes: &[DagNode]) -> DagResult<()> {
        if let Some(store) = self.dagdb() {
            let store = store.clone();
            let nodes = nodes.to_vec();
            return block_on_dagdb(async move { store.put_many_sync_async(nodes).await });
        }
        let tx = self.sqlite_conn_mut()?.transaction().map_err(store_err)?;
        for node in nodes {
            Self::insert_node_tx(&tx, node)?;
        }
        tx.commit().map_err(store_err)?;
        Ok(())
    }

    /// Atomically persist a DAG node, committed marker, and proving trust receipt.
    pub fn put_committed_node_with_receipt_sync(
        &mut self,
        node: &DagNode,
        height: u64,
        receipt: &TrustReceipt,
    ) -> DagResult<()> {
        if let Some(store) = self.dagdb() {
            let store = store.clone();
            let node = node.clone();
            let receipt = receipt.clone();
            return block_on_dagdb(async move {
                store
                    .put_committed_node_with_receipt_sync_async(node, height, receipt)
                    .await
            });
        }
        if receipt.action_hash != node.hash {
            return Err(store_err(
                "trust_receipts.action_hash must match committed node hash",
            ));
        }

        let tx = self.sqlite_conn_mut()?.transaction().map_err(store_err)?;
        Self::insert_node_tx(&tx, node)?;
        Self::insert_committed_tx(&tx, &node.hash, height)?;
        Self::insert_receipt_tx(&tx, receipt)?;
        tx.commit().map_err(store_err)?;
        Ok(())
    }

    /// Persist nodes, commit markers, and finality certificates atomically.
    pub fn put_committed_many_with_certificates_sync(
        &mut self,
        nodes: &[(DagNode, u64)],
        certificates: &[CommitCertificate],
    ) -> DagResult<()> {
        if let Some(store) = self.dagdb() {
            let store = store.clone();
            let nodes = nodes.to_vec();
            let certificates = certificates.to_vec();
            return block_on_dagdb(async move {
                store
                    .put_committed_many_with_certificates_sync_async(nodes, certificates)
                    .await
            });
        }
        if nodes.len() != certificates.len() {
            return Err(store_err(format!(
                "committed batch must include one certificate per node: got {} certificates for {} nodes",
                certificates.len(),
                nodes.len()
            )));
        }

        let tx = self.sqlite_conn_mut()?.transaction().map_err(store_err)?;
        for ((node, height), certificate) in nodes.iter().zip(certificates) {
            if certificate.node_hash != node.hash {
                return Err(store_err(format!(
                    "commit certificate node_hash {} does not match DAG node hash {}",
                    certificate.node_hash, node.hash
                )));
            }
            Self::insert_node_tx(&tx, node)?;
            Self::insert_committed_tx(&tx, &node.hash, *height)?;
            Self::insert_certificate_tx(&tx, certificate)?;
        }
        tx.commit().map_err(store_err)?;
        Ok(())
    }

    /// Sync version of `DagStore::contains`.
    #[allow(dead_code)]
    pub fn contains_sync(&self, hash: &Hash256) -> DagResult<bool> {
        if let Some(store) = self.dagdb() {
            let store = store.clone();
            let hash = *hash;
            return block_on_dagdb(async move { store.contains_sync_async(&hash).await });
        }
        let mut stmt = self
            .sqlite_conn()?
            .prepare_cached("SELECT 1 FROM dag_nodes WHERE hash = ?1")
            .map_err(store_err)?;

        match stmt.query_row(params![hash.0.as_slice()], |_| Ok(())) {
            Ok(()) => Ok(true),
            Err(rusqlite::Error::QueryReturnedNoRows) => Ok(false),
            Err(e) => Err(store_err(format!("dag_nodes.hash presence query: {e}"))),
        }
    }

    /// Sync version of `DagStore::tips`.
    pub fn tips_sync(&self) -> DagResult<Vec<Hash256>> {
        if let Some(store) = self.dagdb() {
            let store = store.clone();
            return block_on_dagdb(async move { store.tips_sync_async().await });
        }
        let mut stmt = self
            .sqlite_conn()?
            .prepare_cached(
                "SELECT hash FROM dag_nodes
                 WHERE hash NOT IN (SELECT parent_hash FROM dag_parents)
                 ORDER BY hash",
            )
            .map_err(store_err)?;

        let rows = stmt
            .query_map([], |row| {
                let bytes: Vec<u8> = row.get(0)?;
                Ok(bytes)
            })
            .map_err(store_err)?;

        let mut tips = Vec::new();
        for row in rows {
            let bytes = row.map_err(store_err)?;
            tips.push(decode_hash_bytes(&bytes, "dag_nodes.hash")?);
        }
        Ok(tips)
    }

    /// Sync version of `DagStore::committed_height`.
    pub fn committed_height_sync(&self) -> DagResult<u64> {
        if let Some(store) = self.dagdb() {
            let store = store.clone();
            return block_on_dagdb(async move { store.committed_height_sync_async().await });
        }
        let mut stmt = self
            .sqlite_conn()?
            .prepare_cached("SELECT COALESCE(MAX(height), 0) FROM committed")
            .map_err(store_err)?;

        let height: i64 = stmt.query_row([], |row| row.get(0)).map_err(store_err)?;

        sqlite_i64_to_u64(height, "committed.height")
    }

    /// Sync version of `DagStore::mark_committed`.
    #[allow(dead_code)]
    pub fn mark_committed_sync(&mut self, hash: &Hash256, height: u64) -> DagResult<()> {
        if let Some(store) = self.dagdb() {
            let store = store.clone();
            let hash = *hash;
            return block_on_dagdb(
                async move { store.mark_committed_sync_async(hash, height).await },
            );
        }
        if !self.contains_sync(hash)? {
            return Err(DagError::NodeNotFound(*hash));
        }

        let height = sqlite_u64_to_i64(height, "committed.height")?;
        self.sqlite_conn_mut()?
            .execute(
                "INSERT OR REPLACE INTO committed (hash, height) VALUES (?1, ?2)",
                params![hash.0.as_slice(), height],
            )
            .map_err(store_err)?;

        Ok(())
    }

    /// Return the latest deterministic HonorGood/economy object anchor hash.
    pub fn latest_economy_anchor_hash_sync(&self) -> DagResult<Hash256> {
        if let Some(store) = self.dagdb() {
            let store = store.clone();
            return block_on_dagdb(
                async move { store.latest_economy_anchor_hash_sync_async().await },
            );
        }
        let result: Result<Vec<u8>, rusqlite::Error> = self.sqlite_conn()?.query_row(
            "SELECT value FROM economy_meta WHERE key = 'latest_anchor_hash'",
            [],
            |row| row.get(0),
        );
        match result {
            Ok(bytes) => decode_hash_bytes(&bytes, "economy_meta.latest_anchor_hash"),
            Err(rusqlite::Error::QueryReturnedNoRows) => Ok(Hash256::ZERO),
            Err(e) => Err(store_err(format!("economy_meta.latest_anchor_hash: {e}"))),
        }
    }

    /// Index one economy object body. This does not append an anchor and does
    /// not move a tip. Organism growth goes through [`Self::insert_admitted_anchor_sync`].
    pub fn put_economy_object_sync<T: Serialize>(
        &mut self,
        object_kind: EconomyObjectKind,
        object_id: &Hash256,
        content_hash: &Hash256,
        created_at: Timestamp,
        object: &T,
    ) -> DagResult<()> {
        if let Some(store) = self.dagdb() {
            let store = store.clone();
            let object_id = *object_id;
            let content_hash = *content_hash;
            let object_cbor = encode_cbor(object, "dagdb_node_economy_objects.cbor_data")?;
            return block_on_dagdb(async move {
                store
                    .index_economy_object_body_sync_async(
                        object_kind,
                        object_id,
                        content_hash,
                        created_at,
                        object_cbor,
                    )
                    .await
            });
        }
        if *object_id == Hash256::ZERO {
            return Err(store_err("economy object_id must not be Hash256::ZERO"));
        }
        if *content_hash == Hash256::ZERO {
            return Err(store_err("economy content_hash must not be Hash256::ZERO"));
        }
        if created_at == Timestamp::ZERO {
            return Err(store_err("economy created_at must not be Timestamp::ZERO"));
        }

        let object_cbor = encode_cbor(object, "economy_objects.cbor_data")?;
        let tx = self.sqlite_conn_mut()?.transaction().map_err(store_err)?;
        let created_physical_ms =
            sqlite_u64_to_i64(created_at.physical_ms, "economy.created_physical_ms")?;
        let created_logical =
            sqlite_u64_to_i64(u64::from(created_at.logical), "economy.created_logical")?;

        tx.execute(
            "INSERT INTO economy_objects (
                object_kind, object_id, content_hash, created_physical_ms,
                created_logical, cbor_data
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                object_kind.label(),
                object_id.0.as_slice(),
                content_hash.0.as_slice(),
                created_physical_ms,
                created_logical,
                object_cbor
            ],
        )
        .map_err(|e| store_err(format!("insert economy object: {e}")))?;
        tx.commit().map_err(store_err)?;
        Ok(())
    }

    /// Store an anchor the organism admission already linked.
    ///
    /// The previous hash is the one on `anchor`. It is checked, not replaced,
    /// and `latest_anchor_hash` is not written.
    pub fn insert_admitted_anchor_sync(
        &mut self,
        anchor: &EconomyRecordAnchor,
        head: &exo_economy::OrganismHead,
        binds_child: Option<Hash256>,
    ) -> DagResult<()> {
        if let Some(store) = self.dagdb() {
            let store = store.clone();
            let anchor = anchor.clone();
            let head = head.clone();
            return block_on_dagdb(async move {
                store
                    .insert_admitted_anchor_sync_async(anchor, head, binds_child)
                    .await
            });
        }
        let recomputed = anchor
            .recompute_anchor_hash()
            .map_err(|err| store_err(err.to_string()))?;
        if anchor.anchor_hash != recomputed {
            return Err(store_err(
                "admitted anchor hash does not match its previous link",
            ));
        }
        anchor
            .validate()
            .map_err(|err| store_err(err.to_string()))?;
        let anchor_cbor = encode_cbor(anchor, "economy_anchors.cbor_data")?;
        let head_cbor = encode_cbor(head, "economy_meta.organism")?;
        let created_physical_ms =
            sqlite_u64_to_i64(anchor.created_at.physical_ms, "economy.created_physical_ms")?;
        let created_logical = sqlite_u64_to_i64(
            u64::from(anchor.created_at.logical),
            "economy.created_logical",
        )?;
        let tx = self.sqlite_conn_mut()?.transaction().map_err(store_err)?;
        tx.execute(
            "INSERT INTO economy_anchors (
                anchor_hash, previous_anchor_hash, object_kind, object_id,
                object_hash, created_physical_ms, created_logical, cbor_data
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                anchor.anchor_hash.0.as_slice(),
                anchor.previous_anchor_hash.0.as_slice(),
                anchor.object_kind.label(),
                anchor.object_id.0.as_slice(),
                anchor.object_hash.0.as_slice(),
                created_physical_ms,
                created_logical,
                anchor_cbor
            ],
        )
        .map_err(|e| store_err(format!("insert admitted economy anchor: {e}")))?;
        tx.execute(
            "INSERT OR REPLACE INTO economy_meta (key, value) VALUES (?1, ?2)",
            params![format!("organism:{}", head.organism_id), head_cbor],
        )
        .map_err(store_err)?;
        if let Some(child) = binds_child {
            tx.execute(
                "INSERT OR REPLACE INTO economy_meta (key, value) VALUES (?1, ?2)",
                params![
                    format!("replication:{}", anchor.anchor_hash),
                    child.0.as_slice()
                ],
            )
            .map_err(store_err)?;
        }
        tx.commit().map_err(store_err)?;
        Ok(())
    }

    /// Load an organism head previously written by admission.
    pub fn load_organism_head_sync(
        &self,
        organism_id: &Hash256,
    ) -> DagResult<Option<exo_economy::OrganismHead>> {
        if let Some(store) = self.dagdb() {
            let store = store.clone();
            let organism_id = *organism_id;
            return block_on_dagdb(async move {
                store.load_organism_head_sync_async(organism_id).await
            });
        }
        self.load_meta_cbor(&format!("organism:{organism_id}"))
    }

    /// Load the child organism a replication anchor names.
    pub fn load_replication_child_sync(
        &self,
        anchor_hash: &Hash256,
    ) -> DagResult<Option<Hash256>> {
        if let Some(store) = self.dagdb() {
            let store = store.clone();
            let anchor_hash = *anchor_hash;
            return block_on_dagdb(async move {
                store.load_replication_child_sync_async(anchor_hash).await
            });
        }
        let key = format!("replication:{anchor_hash}");
        let result: Result<Vec<u8>, rusqlite::Error> = self.sqlite_conn()?.query_row(
            "SELECT value FROM economy_meta WHERE key = ?1",
            params![key],
            |row| row.get(0),
        );
        match result {
            Ok(bytes) => Ok(Some(decode_hash_bytes(
                &bytes,
                "economy_meta.replication",
            )?)),
            Err(rusqlite::Error::QueryReturnedNoRows) => Ok(None),
            Err(e) => Err(store_err(format!("economy_meta.replication: {e}"))),
        }
    }

    fn load_meta_cbor<T: DeserializeOwned>(&self, key: &str) -> DagResult<Option<T>> {
        let result: Result<Vec<u8>, rusqlite::Error> = self.sqlite_conn()?.query_row(
            "SELECT value FROM economy_meta WHERE key = ?1",
            params![key],
            |row| row.get(0),
        );
        match result {
            Ok(bytes) => Ok(Some(decode_cbor(&bytes, "economy_meta")?)),
            Err(rusqlite::Error::QueryReturnedNoRows) => Ok(None),
            Err(e) => Err(store_err(format!("economy_meta: {e}"))),
        }
    }

    /// Load one persisted economy object by kind and canonical object id.
    pub fn get_economy_object_sync<T: DeserializeOwned + Send + 'static>(
        &self,
        object_kind: EconomyObjectKind,
        object_id: &Hash256,
    ) -> DagResult<Option<T>> {
        if let Some(store) = self.dagdb() {
            let store = store.clone();
            let object_id = *object_id;
            return block_on_dagdb(async move {
                store
                    .get_economy_object_sync_async(object_kind, object_id)
                    .await
            });
        }
        let result: Result<Vec<u8>, rusqlite::Error> = self.sqlite_conn()?.query_row(
            "SELECT cbor_data FROM economy_objects
             WHERE object_kind = ?1 AND object_id = ?2",
            params![object_kind.label(), object_id.0.as_slice()],
            |row| row.get(0),
        );
        match result {
            Ok(bytes) => Ok(Some(decode_cbor(&bytes, "economy_objects.cbor_data")?)),
            Err(rusqlite::Error::QueryReturnedNoRows) => Ok(None),
            Err(e) => Err(store_err(format!("economy_objects.cbor_data: {e}"))),
        }
    }

    /// Load a persisted economy anchor by its hash.
    pub fn get_economy_anchor_sync(
        &self,
        anchor_hash: &Hash256,
    ) -> DagResult<Option<EconomyRecordAnchor>> {
        if let Some(store) = self.dagdb() {
            let store = store.clone();
            let anchor_hash = *anchor_hash;
            return block_on_dagdb(async move {
                store.get_economy_anchor_sync_async(anchor_hash).await
            });
        }
        let result: Result<Vec<u8>, rusqlite::Error> = self.sqlite_conn()?.query_row(
            "SELECT cbor_data FROM economy_anchors WHERE anchor_hash = ?1",
            params![anchor_hash.0.as_slice()],
            |row| row.get(0),
        );
        match result {
            Ok(bytes) => Ok(Some(decode_cbor(&bytes, "economy_anchors.cbor_data")?)),
            Err(rusqlite::Error::QueryReturnedNoRows) => Ok(None),
            Err(e) => Err(store_err(format!("economy_anchors.cbor_data: {e}"))),
        }
    }
}

// NOTE: SqliteDagStore does NOT implement the async DagStore trait because
// rusqlite::Connection is !Sync. Callers use the _sync methods directly
// (via Arc<Mutex<SqliteDagStore>>). The async DagStore trait is implemented
// by MemoryStore (exo-dag) and PostgresStore (exo-dag, postgres feature).

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::collections::BTreeSet;

    use exo_core::types::{Did, Signature};
    use exo_dag::dag::{Dag, DeterministicDagClock, append};
    use exo_economy::{
        EconomyObjectKind, LegacyReceipt, Mission, apex_velocity_catalyst_client_services_mission,
        archon_exoforge_legacy_receipt,
    };

    use super::*;

    type SignFn = Box<dyn Fn(&[u8]) -> Signature>;

    fn make_sign_fn() -> SignFn {
        Box::new(|data: &[u8]| {
            let h = blake3::hash(data);
            let mut sig = [0u8; 64];
            sig[..32].copy_from_slice(h.as_bytes());
            Signature::from_bytes(sig)
        })
    }

    fn make_test_node() -> DagNode {
        let mut dag = Dag::new();
        let mut clock = DeterministicDagClock::new();
        let creator = Did::new("did:exo:test").expect("valid");
        let sign_fn = make_sign_fn();
        append(&mut dag, &[], b"genesis", &creator, &*sign_fn, &mut clock).unwrap()
    }

    fn commit_certificate_for(hash: Hash256, round: u64) -> CommitCertificate {
        CommitCertificate {
            node_hash: hash,
            round,
            votes: vec![Vote {
                voter: Did::new("did:exo:v0").unwrap(),
                round,
                node_hash: hash,
                signature: Signature::from_bytes([7u8; 64]),
            }],
        }
    }

    fn temp_store() -> SqliteDagStore {
        let dir = tempfile::tempdir().unwrap();
        SqliteDagStore::open(dir.path()).unwrap()
    }

    #[test]
    fn production_store_source_does_not_suppress_or_use_truncating_sqlite_integer_casts() {
        let source = include_str!("store.rs");
        let production = source
            .split("\n#[cfg(test)]")
            .next()
            .expect("production section");

        assert!(
            !production.contains("clippy::as_conversions"),
            "production store source must not suppress integer conversion lints"
        );
        assert!(
            !production.contains("value as u64"),
            "SQLite INTEGER conversion must use checked conversion, not an as cast"
        );
    }

    #[test]
    fn production_store_presence_checks_do_not_squash_sqlite_errors() {
        let source = include_str!("store.rs");
        let production = source
            .split("\n#[cfg(test)]")
            .next()
            .expect("production section");

        assert!(
            !production.contains(
                ".query_row(params![hash.0.as_slice()], |_| Ok(()))\n            .is_ok()"
            ),
            "presence checks must distinguish missing rows from SQLite read errors"
        );
        assert!(
            production.contains("Err(rusqlite::Error::QueryReturnedNoRows) => Ok(false)"),
            "missing rows may map to false, but other SQLite errors must propagate"
        );
    }

    #[test]
    fn new_store_is_empty() {
        let store = temp_store();
        assert_eq!(store.committed_height_sync().unwrap(), 0);
        assert!(store.tips_sync().unwrap().is_empty());
    }

    #[test]
    fn put_and_get() {
        let mut store = temp_store();
        let node = make_test_node();

        store.put_sync(node.clone()).unwrap();
        let retrieved = store.get_sync(&node.hash).unwrap();
        assert!(retrieved.is_some());
        assert_eq!(retrieved.unwrap().hash, node.hash);
    }

    #[test]
    fn economy_object_persistence_indexes_without_forging_an_anchor_chain() {
        let mut store = temp_store();
        let mission = apex_velocity_catalyst_client_services_mission(Some(1_000_000)).unwrap();
        store
            .put_economy_object_sync(
                EconomyObjectKind::Mission,
                &mission.mission_id,
                &mission.content_hash,
                mission.created_at,
                &mission,
            )
            .unwrap();

        let legacy = archon_exoforge_legacy_receipt().unwrap();
        store
            .put_economy_object_sync(
                EconomyObjectKind::LegacyReceipt,
                &legacy.legacy_receipt_id,
                &legacy.content_hash,
                legacy.created_at,
                &legacy,
            )
            .unwrap();

        let loaded_mission: Mission = store
            .get_economy_object_sync(EconomyObjectKind::Mission, &mission.mission_id)
            .unwrap()
            .unwrap();
        let loaded_legacy: LegacyReceipt = store
            .get_economy_object_sync(EconomyObjectKind::LegacyReceipt, &legacy.legacy_receipt_id)
            .unwrap()
            .unwrap();

        assert_eq!(loaded_mission, mission);
        assert_eq!(loaded_legacy, legacy);
        assert_eq!(
            store.latest_economy_anchor_hash_sync().unwrap(),
            Hash256::ZERO
        );
        let anchor_count: i64 = store
            .sqlite_conn()
            .unwrap()
            .query_row("SELECT COUNT(*) FROM economy_anchors", [], |row| row.get(0))
            .unwrap();
        assert_eq!(anchor_count, 0);
    }

    #[test]
    fn admitted_anchor_keeps_the_previous_hash_it_was_born_with() {
        use std::collections::{BTreeMap, BTreeSet};

        use exo_core::types::Timestamp;
        use exo_economy::{OrganismHead, OrganismPhase};

        let mut store = temp_store();
        let previous = Hash256::from_bytes([0xAB; 32]);
        let anchor = EconomyRecordAnchor {
            anchor_hash: Hash256::ZERO,
            previous_anchor_hash: previous,
            object_kind: EconomyObjectKind::Heartbeat,
            object_id: Hash256::from_bytes([0x11; 32]),
            object_hash: Hash256::from_bytes([0x22; 32]),
            created_at: Timestamp::new(9_000, 0),
        }
        .anchor()
        .unwrap();
        let child = Hash256::from_bytes([0xCD; 32]);
        let organism_id = Hash256::from_bytes([0x44; 32]);
        let head = OrganismHead {
            organism_id,
            tip: anchor.anchor_hash,
            tip_time: Timestamp::new(9_000, 0),
            phase: OrganismPhase::Execution,
            authority_root: Did::new("did:exo:root").unwrap(),
            constitution_hash: organism_id,
            parent_anchor: Hash256::ZERO,
            roster: BTreeMap::new(),
            bailment_active: false,
            bailment_hash: Hash256::ZERO,
            spent_cents: 40,
            open_goals: BTreeSet::new(),
            heartbeats: BTreeMap::new(),
        };
        store
            .insert_admitted_anchor_sync(&anchor, &head, Some(child))
            .unwrap();

        let loaded = store
            .get_economy_anchor_sync(&anchor.anchor_hash)
            .unwrap()
            .unwrap();
        assert_eq!(loaded.previous_anchor_hash, previous);
        assert_ne!(loaded.previous_anchor_hash, anchor.anchor_hash);
        assert_eq!(
            store.latest_economy_anchor_hash_sync().unwrap(),
            Hash256::ZERO
        );
        let loaded_head = store.load_organism_head_sync(&organism_id).unwrap().unwrap();
        assert_eq!(loaded_head.spent_cents, 40);
        assert_eq!(loaded_head.tip, anchor.anchor_hash);
        assert_eq!(
            store.load_replication_child_sync(&anchor.anchor_hash).unwrap(),
            Some(child)
        );
    }

    #[test]
    fn economy_object_persistence_rejects_duplicate_or_zero_ids() {
        let mut store = temp_store();
        let mission = apex_velocity_catalyst_client_services_mission(None).unwrap();
        store
            .put_economy_object_sync(
                EconomyObjectKind::Mission,
                &mission.mission_id,
                &mission.content_hash,
                mission.created_at,
                &mission,
            )
            .unwrap();

        assert!(
            store
                .put_economy_object_sync(
                    EconomyObjectKind::Mission,
                    &mission.mission_id,
                    &mission.content_hash,
                    mission.created_at,
                    &mission,
                )
                .is_err()
        );
        assert!(
            store
                .put_economy_object_sync(
                    EconomyObjectKind::Mission,
                    &Hash256::ZERO,
                    &mission.content_hash,
                    mission.created_at,
                    &mission,
                )
                .is_err()
        );
    }

    #[test]
    fn get_nonexistent() {
        let store = temp_store();
        let result = store.get_sync(&Hash256::ZERO).unwrap();
        assert!(result.is_none());
    }

    #[test]
    fn get_sync_propagates_payload_read_errors() {
        let store = temp_store();
        let mut hash = [0u8; 32];
        hash[0] = 0xD0;
        let hash = Hash256::from_bytes(hash);
        store
            .sqlite_conn()
            .unwrap()
            .execute(
                "INSERT INTO dag_nodes (hash, cbor_payload) VALUES (?1, ?2)",
                rusqlite::params![hash.0.as_slice(), 7_i64],
            )
            .unwrap();

        let err = store.get_sync(&hash).unwrap_err();

        assert!(
            err.to_string().contains("dag_nodes.cbor_payload"),
            "malformed persisted payload must surface as a store error"
        );
    }

    #[test]
    fn contains() {
        let mut store = temp_store();
        let node = make_test_node();

        assert!(!store.contains_sync(&node.hash).unwrap());
        store.put_sync(node.clone()).unwrap();
        assert!(store.contains_sync(&node.hash).unwrap());
    }

    #[test]
    fn tips_single_node() {
        let mut store = temp_store();
        let node = make_test_node();
        store.put_sync(node.clone()).unwrap();
        let t = store.tips_sync().unwrap();
        assert_eq!(t, vec![node.hash]);
    }

    #[test]
    fn tips_with_children() {
        let mut dag = Dag::new();
        let mut clock = DeterministicDagClock::new();
        let creator = Did::new("did:exo:test").expect("valid");
        let sign_fn = make_sign_fn();

        let genesis = append(&mut dag, &[], b"genesis", &creator, &*sign_fn, &mut clock).unwrap();
        let child = append(
            &mut dag,
            &[genesis.hash],
            b"child",
            &creator,
            &*sign_fn,
            &mut clock,
        )
        .unwrap();

        let mut store = temp_store();
        store.put_sync(genesis).unwrap();
        store.put_sync(child.clone()).unwrap();

        let t = store.tips_sync().unwrap();
        assert_eq!(t, vec![child.hash]);
    }

    #[test]
    fn committed_height_tracking() {
        let mut store = temp_store();
        let node = make_test_node();
        store.put_sync(node.clone()).unwrap();

        assert_eq!(store.committed_height_sync().unwrap(), 0);

        store.mark_committed_sync(&node.hash, 1).unwrap();
        assert_eq!(store.committed_height_sync().unwrap(), 1);
    }

    #[test]
    fn mark_committed_nonexistent_fails() {
        let mut store = temp_store();
        let err = store.mark_committed_sync(&Hash256::ZERO, 1).unwrap_err();
        assert!(matches!(err, DagError::NodeNotFound(_)));
    }

    #[test]
    fn consensus_round_persistence() {
        let mut store = temp_store();
        assert_eq!(store.load_consensus_round().unwrap(), 0);
        store.save_consensus_round(42).unwrap();
        assert_eq!(store.load_consensus_round().unwrap(), 42);
        store.save_consensus_round(100).unwrap();
        assert_eq!(store.load_consensus_round().unwrap(), 100);
    }

    #[test]
    fn load_consensus_round_propagates_store_errors() {
        let store = temp_store();
        store
            .sqlite_conn()
            .unwrap()
            .execute("DROP TABLE consensus_meta", [])
            .unwrap();

        let err = store.load_consensus_round().unwrap_err();

        assert!(err.to_string().contains("consensus_meta"));
    }

    #[test]
    fn vote_persistence_roundtrip() {
        use exo_core::types::Signature;
        let mut store = temp_store();
        let did = Did::new("did:exo:voter1").unwrap();
        let mut hash = [0u8; 32];
        hash[0] = 0xAB;
        let vote = Vote {
            voter: did.clone(),
            round: 5,
            node_hash: Hash256::from_bytes(hash),
            signature: Signature::from_bytes([7u8; 64]),
        };
        store.save_vote(&vote).unwrap();

        let loaded = store.load_votes_for_round(5).unwrap();
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].voter, did);
        assert_eq!(loaded[0].round, 5);
        assert_eq!(loaded[0].node_hash, Hash256::from_bytes(hash));

        // Different round returns empty.
        let empty = store.load_votes_for_round(6).unwrap();
        assert!(empty.is_empty());
    }

    #[test]
    fn load_votes_for_round_rejects_short_hash() {
        let store = temp_store();
        store
            .sqlite_conn()
            .unwrap()
            .execute(
                "INSERT INTO consensus_votes (round, node_hash, voter_did, signature)
                 VALUES (?1, ?2, ?3, ?4)",
                rusqlite::params![7_i64, vec![0xABu8; 31], "did:exo:voter1", vec![7u8; 64]],
            )
            .unwrap();

        let err = store.load_votes_for_round(7).unwrap_err();

        assert!(err.to_string().contains("consensus_votes.node_hash"));
    }

    #[test]
    fn load_votes_for_round_rejects_short_signature() {
        let store = temp_store();
        let mut hash = [0u8; 32];
        hash[0] = 0xAB;
        store
            .sqlite_conn()
            .unwrap()
            .execute(
                "INSERT INTO consensus_votes (round, node_hash, voter_did, signature)
                 VALUES (?1, ?2, ?3, ?4)",
                rusqlite::params![7_i64, hash.as_slice(), "did:exo:voter1", vec![7u8; 63]],
            )
            .unwrap();

        let err = store.load_votes_for_round(7).unwrap_err();

        assert!(err.to_string().contains("consensus_votes.signature"));
    }

    #[test]
    fn load_votes_for_round_rejects_zero_signature() {
        let store = temp_store();
        let mut hash = [0u8; 32];
        hash[0] = 0xAB;
        store
            .sqlite_conn()
            .unwrap()
            .execute(
                "INSERT INTO consensus_votes (round, node_hash, voter_did, signature)
                 VALUES (?1, ?2, ?3, ?4)",
                rusqlite::params![7_i64, hash.as_slice(), "did:exo:voter1", vec![0u8; 64]],
            )
            .unwrap();

        let err = store.load_votes_for_round(7).unwrap_err();

        assert!(err.to_string().contains("consensus_votes.signature"));
    }

    #[test]
    fn load_votes_for_round_rejects_invalid_voter_did() {
        let store = temp_store();
        let mut hash = [0u8; 32];
        hash[0] = 0xAB;
        store
            .sqlite_conn()
            .unwrap()
            .execute(
                "INSERT INTO consensus_votes (round, node_hash, voter_did, signature)
                 VALUES (?1, ?2, ?3, ?4)",
                rusqlite::params![7_i64, hash.as_slice(), "not-a-did", vec![7u8; 64]],
            )
            .unwrap();

        let err = store.load_votes_for_round(7).unwrap_err();

        assert!(err.to_string().contains("consensus_votes.voter_did"));
    }

    #[test]
    fn save_vote_rejects_empty_signature() {
        let mut store = temp_store();
        let vote = Vote {
            voter: Did::new("did:exo:voter1").unwrap(),
            round: 5,
            node_hash: Hash256::digest(b"vote-target"),
            signature: Signature::from_bytes([0u8; 64]),
        };

        let err = store.save_vote(&vote).unwrap_err();

        assert!(err.to_string().contains("consensus_votes.signature"));
    }

    #[test]
    fn save_vote_rejects_signature_variants_that_cannot_roundtrip() {
        let mut store = temp_store();
        let vote = Vote {
            voter: Did::new("did:exo:voter1").unwrap(),
            round: 5,
            node_hash: Hash256::digest(b"vote-target"),
            signature: Signature::PostQuantum(vec![7u8; 64]),
        };

        let err = store.save_vote(&vote).unwrap_err();

        assert!(err.to_string().contains("consensus_votes.signature"));
    }

    #[test]
    fn save_vote_rejects_rounds_that_do_not_fit_sqlite_integer() {
        let mut store = temp_store();
        let vote = Vote {
            voter: Did::new("did:exo:voter1").unwrap(),
            round: u64::MAX,
            node_hash: Hash256::digest(b"vote-target"),
            signature: Signature::from_bytes([7u8; 64]),
        };

        let err = store.save_vote(&vote).unwrap_err();

        assert!(err.to_string().contains("consensus_votes.round"));
    }

    #[test]
    fn certificate_persistence_roundtrip() {
        let mut store = temp_store();
        let mut hash = [0u8; 32];
        hash[0] = 0xCD;
        let cert = commit_certificate_for(Hash256::from_bytes(hash), 3);
        store.save_certificate(&cert).unwrap();

        let loaded = store.load_certificates().unwrap();
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].round, 3);
        assert_eq!(loaded[0].node_hash, Hash256::from_bytes(hash));
        assert_eq!(loaded[0].votes.len(), 1);
    }

    #[test]
    fn load_certificate_for_hash_returns_matching_certificate_only() {
        let mut store = temp_store();
        let hash = Hash256::digest(b"cert-target");
        let cert = commit_certificate_for(hash, 3);
        store.save_certificate(&cert).unwrap();

        let loaded = store
            .load_certificate_for_hash(&hash)
            .unwrap()
            .expect("certificate should exist");
        assert_eq!(loaded, cert);
        assert!(
            store
                .load_certificate_for_hash(&Hash256::digest(b"missing-cert"))
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn load_certificate_for_hash_rejects_cbor_node_hash_mismatch() {
        let store = temp_store();
        let row_hash = Hash256::digest(b"row-node");
        let cert = commit_certificate_for(Hash256::digest(b"cbor-node"), 3);
        let mut cbor = Vec::new();
        ciborium::into_writer(&cert, &mut cbor).unwrap();
        store
            .sqlite_conn()
            .unwrap()
            .execute(
                "INSERT INTO commit_certificates (node_hash, round, cbor_data)
                 VALUES (?1, ?2, ?3)",
                rusqlite::params![row_hash.0.as_slice(), 3_i64, cbor],
            )
            .unwrap();

        let err = store.load_certificate_for_hash(&row_hash).unwrap_err();

        assert!(err.to_string().contains("CBOR certificate node_hash"));
    }

    #[test]
    fn put_committed_many_with_certificates_persists_finality_rows() {
        let mut store = temp_store();
        let node = make_test_node();
        let certificate = commit_certificate_for(node.hash, 1);

        store
            .put_committed_many_with_certificates_sync(
                &[(node.clone(), 1)],
                std::slice::from_ref(&certificate),
            )
            .unwrap();

        assert!(store.contains_sync(&node.hash).unwrap());
        assert!(store.is_committed(&node.hash).unwrap());
        assert_eq!(
            store.load_certificate_for_hash(&node.hash).unwrap(),
            Some(certificate)
        );
    }

    #[test]
    fn put_committed_many_with_certificates_rejects_mismatched_certificate_without_partial_rows() {
        let mut store = temp_store();
        let node = make_test_node();
        let certificate = commit_certificate_for(Hash256::digest(b"wrong-node"), 1);

        let err = store
            .put_committed_many_with_certificates_sync(&[(node.clone(), 1)], &[certificate])
            .unwrap_err();

        assert!(err.to_string().contains("does not match DAG node hash"));
        assert!(!store.contains_sync(&node.hash).unwrap());
        assert!(!store.is_committed(&node.hash).unwrap());
        assert!(store.load_certificates().unwrap().is_empty());
    }

    #[test]
    fn put_committed_many_with_certificates_rolls_back_when_certificate_is_rejected() {
        let mut store = temp_store();
        let node = make_test_node();
        let mut certificate = commit_certificate_for(node.hash, 1);
        certificate.votes[0].signature = Signature::Empty;

        let err = store
            .put_committed_many_with_certificates_sync(&[(node.clone(), 1)], &[certificate])
            .unwrap_err();

        assert!(
            err.to_string()
                .contains("commit_certificates.votes[0].signature")
        );
        assert!(!store.contains_sync(&node.hash).unwrap());
        assert!(!store.is_committed(&node.hash).unwrap());
        assert!(store.load_certificates().unwrap().is_empty());
    }

    #[test]
    fn save_certificate_rejects_empty_vote_signature() {
        let mut store = temp_store();
        let hash = Hash256::digest(b"cert-target");
        let cert = CommitCertificate {
            node_hash: hash,
            round: 3,
            votes: vec![Vote {
                voter: Did::new("did:exo:v0").unwrap(),
                round: 3,
                node_hash: hash,
                signature: Signature::Empty,
            }],
        };

        let err = store.save_certificate(&cert).unwrap_err();

        assert!(
            err.to_string()
                .contains("commit_certificates.votes[0].signature")
        );
    }

    #[test]
    fn save_certificate_rejects_signature_variants_that_cannot_verify() {
        let mut store = temp_store();
        let hash = Hash256::digest(b"cert-target");
        let cert = CommitCertificate {
            node_hash: hash,
            round: 3,
            votes: vec![Vote {
                voter: Did::new("did:exo:v0").unwrap(),
                round: 3,
                node_hash: hash,
                signature: Signature::PostQuantum(vec![7u8; 64]),
            }],
        };

        let err = store.save_certificate(&cert).unwrap_err();

        assert!(
            err.to_string()
                .contains("commit_certificates.votes[0].signature")
        );
    }

    #[test]
    fn load_certificates_rejects_empty_vote_signature() {
        let store = temp_store();
        let hash = Hash256::digest(b"cert-target");
        let cert = CommitCertificate {
            node_hash: hash,
            round: 3,
            votes: vec![Vote {
                voter: Did::new("did:exo:v0").unwrap(),
                round: 3,
                node_hash: hash,
                signature: Signature::Empty,
            }],
        };
        let mut cbor = Vec::new();
        ciborium::into_writer(&cert, &mut cbor).unwrap();
        store
            .sqlite_conn()
            .unwrap()
            .execute(
                "INSERT INTO commit_certificates (node_hash, round, cbor_data)
                 VALUES (?1, ?2, ?3)",
                rusqlite::params![hash.0.as_slice(), 3_i64, cbor],
            )
            .unwrap();

        let err = store.load_certificates().unwrap_err();

        assert!(
            err.to_string()
                .contains("commit_certificates.votes[0].signature")
        );
    }

    #[test]
    fn save_certificate_rejects_rounds_that_do_not_fit_sqlite_integer() {
        let mut store = temp_store();
        let hash = Hash256::digest(b"cert-target");
        let cert = CommitCertificate {
            node_hash: hash,
            round: u64::MAX,
            votes: vec![Vote {
                voter: Did::new("did:exo:v0").unwrap(),
                round: u64::MAX,
                node_hash: hash,
                signature: Signature::from_bytes([1u8; 64]),
            }],
        };

        let err = store.save_certificate(&cert).unwrap_err();

        assert!(err.to_string().contains("commit_certificates.round"));
    }

    #[test]
    fn validator_set_persistence() {
        let mut store = temp_store();
        let empty = store.load_validator_set().unwrap();
        assert!(empty.is_empty());

        let mut set = BTreeSet::new();
        set.insert(Did::new("did:exo:v0").unwrap());
        set.insert(Did::new("did:exo:v1").unwrap());
        set.insert(Did::new("did:exo:v2").unwrap());
        store.save_validator_set(&set).unwrap();

        let loaded = store.load_validator_set().unwrap();
        assert_eq!(loaded.len(), 3);
        assert!(loaded.contains(&Did::new("did:exo:v0").unwrap()));
        assert!(loaded.contains(&Did::new("did:exo:v2").unwrap()));

        // Overwrite with smaller set.
        let mut smaller = BTreeSet::new();
        smaller.insert(Did::new("did:exo:v0").unwrap());
        store.save_validator_set(&smaller).unwrap();
        let loaded2 = store.load_validator_set().unwrap();
        assert_eq!(loaded2.len(), 1);
    }

    #[test]
    fn save_validator_set_preserves_existing_set_if_replacement_insert_fails() {
        let mut store = temp_store();
        let mut original = BTreeSet::new();
        original.insert(Did::new("did:exo:v0").unwrap());
        original.insert(Did::new("did:exo:v1").unwrap());
        store.save_validator_set(&original).unwrap();

        store
            .sqlite_conn()
            .unwrap()
            .execute_batch(
                "CREATE TEMP TRIGGER fail_validator_insert
                 BEFORE INSERT ON validators
                 WHEN NEW.did = 'did:exo:blocked'
                 BEGIN
                     SELECT RAISE(ABORT, 'injected validator insert failure');
                 END;",
            )
            .unwrap();

        let mut replacement = BTreeSet::new();
        replacement.insert(Did::new("did:exo:blocked").unwrap());
        replacement.insert(Did::new("did:exo:z").unwrap());

        let err = store.save_validator_set(&replacement).unwrap_err();

        assert!(
            err.to_string()
                .contains("injected validator insert failure")
        );
        let loaded = store.load_validator_set().unwrap();
        assert_eq!(loaded, original);
    }

    #[test]
    fn governance_payload_round_trips_and_overwrites_on_sqlite() {
        let mut store = temp_store();
        let hash_a = Hash256::from_bytes([0xA1u8; 32]);
        let hash_b = Hash256::from_bytes([0xB2u8; 32]);

        // Not-found path: load before any save returns None. The reactor
        // commit path only ever loads a payload it just persisted (the Some
        // branch), so this None branch is exercised only here.
        assert_eq!(store.load_governance_payload(&hash_a).unwrap(), None);

        // Save then load round-trips the raw bytes.
        let payload_v1 = b"validator-change-payload-v1".to_vec();
        store.save_governance_payload(&hash_a, &payload_v1).unwrap();
        assert_eq!(
            store.load_governance_payload(&hash_a).unwrap(),
            Some(payload_v1.clone())
        );

        // A different hash is still absent (per-node keying).
        assert_eq!(store.load_governance_payload(&hash_b).unwrap(), None);

        // INSERT OR REPLACE: re-saving the same hash overwrites in place.
        let payload_v2 = b"validator-change-payload-v2-longer".to_vec();
        store.save_governance_payload(&hash_a, &payload_v2).unwrap();
        assert_eq!(
            store.load_governance_payload(&hash_a).unwrap(),
            Some(payload_v2)
        );

        // Empty payload is a valid, retrievable value (distinct from absent).
        store.save_governance_payload(&hash_b, &[]).unwrap();
        assert_eq!(
            store.load_governance_payload(&hash_b).unwrap(),
            Some(Vec::new())
        );
    }

    #[test]
    fn governance_payload_meta_key_is_stable_and_node_scoped() {
        let hash_a = Hash256::from_bytes([0x01u8; 32]);
        let hash_b = Hash256::from_bytes([0x02u8; 32]);
        let key_a = governance_payload_meta_key(&hash_a);
        assert!(key_a.starts_with("governance_payload:"));
        assert_eq!(key_a, governance_payload_meta_key(&hash_a));
        assert_ne!(key_a, governance_payload_meta_key(&hash_b));
    }

    #[test]
    fn load_validator_set_rejects_invalid_did() {
        let store = temp_store();
        store
            .sqlite_conn()
            .unwrap()
            .execute("INSERT INTO validators (did) VALUES (?1)", ["not-a-did"])
            .unwrap();

        let err = store.load_validator_set().unwrap_err();

        assert!(err.to_string().contains("validators.did"));
    }

    #[test]
    fn receipt_save_and_load_by_hash() {
        use exo_core::types::{ReceiptOutcome, Timestamp, TrustReceipt};
        let mut store = temp_store();
        let sign_fn = make_sign_fn();

        let receipt = TrustReceipt::new(
            Did::new("did:exo:agent-a").unwrap(),
            Hash256::ZERO,
            None,
            "dag.commit".to_string(),
            Hash256::digest(b"action-payload"),
            ReceiptOutcome::Executed,
            Timestamp {
                physical_ms: 1_700_000_000_000,
                logical: 0,
            },
            &*sign_fn,
        )
        .expect("test trust receipt should encode");

        let hash = receipt.receipt_hash;
        store.save_receipt(&receipt).unwrap();

        let loaded = store.load_receipt(&hash).unwrap();
        assert!(loaded.is_some());
        let loaded = loaded.unwrap();
        assert_eq!(loaded.receipt_hash, hash);
        assert_eq!(loaded.actor_did.to_string(), "did:exo:agent-a");
        assert_eq!(loaded.action_type, "dag.commit");
        assert_eq!(loaded.outcome, ReceiptOutcome::Executed);
    }

    #[test]
    fn save_receipt_rejects_empty_signature() {
        use exo_core::types::{ReceiptOutcome, Timestamp, TrustReceipt};
        let mut store = temp_store();

        let receipt = TrustReceipt::new(
            Did::new("did:exo:agent-a").unwrap(),
            Hash256::digest(b"authority"),
            None,
            "dag.commit".to_string(),
            Hash256::digest(b"action-payload"),
            ReceiptOutcome::Executed,
            Timestamp {
                physical_ms: 1_700_000_000_000,
                logical: 0,
            },
            &|_| Signature::Empty,
        )
        .expect("test trust receipt should encode");

        let err = store.save_receipt(&receipt).unwrap_err();

        assert!(err.to_string().contains("trust_receipts.signature"));
    }

    #[test]
    fn save_receipt_rejects_timestamps_that_do_not_fit_sqlite_integer() {
        use exo_core::types::{ReceiptOutcome, Timestamp, TrustReceipt};
        let mut store = temp_store();
        let sign_fn = make_sign_fn();

        let receipt = TrustReceipt::new(
            Did::new("did:exo:agent-a").unwrap(),
            Hash256::digest(b"authority"),
            None,
            "dag.commit".to_string(),
            Hash256::digest(b"action-payload"),
            ReceiptOutcome::Executed,
            Timestamp {
                physical_ms: u64::MAX,
                logical: 0,
            },
            &*sign_fn,
        )
        .expect("test trust receipt should encode");

        let err = store.save_receipt(&receipt).unwrap_err();

        assert!(err.to_string().contains("trust_receipts.timestamp_ms"));
    }

    #[test]
    fn receipt_load_nonexistent() {
        let store = temp_store();
        let result = store.load_receipt(&Hash256::ZERO).unwrap();
        assert!(result.is_none());
    }

    #[test]
    fn receipt_load_by_actor_filters_and_limits() {
        use exo_core::types::{ReceiptOutcome, Timestamp, TrustReceipt};
        let mut store = temp_store();
        let sign_fn = make_sign_fn();

        // Save 3 receipts for actor-a at different timestamps.
        for i in 0u64..3 {
            let receipt = TrustReceipt::new(
                Did::new("did:exo:actor-a").unwrap(),
                Hash256::ZERO,
                None,
                format!("action.{i}"),
                Hash256::digest(format!("payload-{i}").as_bytes()),
                ReceiptOutcome::Executed,
                Timestamp {
                    physical_ms: 1_000_000 + i * 1000,
                    logical: 0,
                },
                &*sign_fn,
            )
            .expect("test trust receipt should encode");
            store.save_receipt(&receipt).unwrap();
        }

        // Save 1 receipt for actor-b.
        let other = TrustReceipt::new(
            Did::new("did:exo:actor-b").unwrap(),
            Hash256::ZERO,
            None,
            "other.action".to_string(),
            Hash256::digest(b"other"),
            ReceiptOutcome::Denied,
            Timestamp {
                physical_ms: 2_000_000,
                logical: 0,
            },
            &*sign_fn,
        )
        .expect("test trust receipt should encode");
        store.save_receipt(&other).unwrap();

        // Query actor-a — should get 3 receipts.
        let results = store.load_receipts_by_actor("did:exo:actor-a", 10).unwrap();
        assert_eq!(results.len(), 3);

        // Query with limit 2 — should get 2 (most recent first).
        let limited = store.load_receipts_by_actor("did:exo:actor-a", 2).unwrap();
        assert_eq!(limited.len(), 2);
        // Ordered by timestamp descending.
        assert!(limited[0].timestamp.physical_ms >= limited[1].timestamp.physical_ms);

        // Query actor-b — should get 1 receipt.
        let b_results = store.load_receipts_by_actor("did:exo:actor-b", 10).unwrap();
        assert_eq!(b_results.len(), 1);
        assert_eq!(b_results[0].outcome, ReceiptOutcome::Denied);

        // Query unknown actor — should get 0.
        let none = store.load_receipts_by_actor("did:exo:unknown", 10).unwrap();
        assert!(none.is_empty());
    }

    #[test]
    fn receipt_load_recent_across_actors_orders_and_limits() {
        use exo_core::types::{ReceiptOutcome, Timestamp, TrustReceipt};
        let mut store = temp_store();
        let sign_fn = make_sign_fn();

        let actors = [
            "did:exo:actor-a",
            "did:exo:actor-b",
            "did:exo:actor-c",
            "did:exo:actor-d",
        ];
        for (idx, actor) in actors.iter().enumerate() {
            let timestamp = Timestamp {
                physical_ms: 1_000_000 + u64::try_from(idx).unwrap() * 1000,
                logical: 0,
            };
            let receipt = TrustReceipt::new(
                Did::new(actor).unwrap(),
                Hash256::digest(format!("authority-{idx}").as_bytes()),
                None,
                format!("action.{idx}"),
                Hash256::digest(format!("payload-{idx}").as_bytes()),
                ReceiptOutcome::Executed,
                timestamp,
                &*sign_fn,
            )
            .expect("test trust receipt should encode");
            store.save_receipt(&receipt).unwrap();
        }

        let recent = store.load_recent_receipts(3).unwrap();

        assert_eq!(recent.len(), 3);
        assert_eq!(recent[0].actor_did.to_string(), "did:exo:actor-d");
        assert_eq!(recent[1].actor_did.to_string(), "did:exo:actor-c");
        assert_eq!(recent[2].actor_did.to_string(), "did:exo:actor-b");
        assert!(recent.iter().all(|receipt| receipt.verify_hash().unwrap()));
    }

    #[test]
    fn multiple_tips() {
        let mut dag = Dag::new();
        let mut clock = DeterministicDagClock::new();
        let creator = Did::new("did:exo:test").expect("valid");
        let sign_fn = make_sign_fn();

        let genesis = append(&mut dag, &[], b"genesis", &creator, &*sign_fn, &mut clock).unwrap();
        let c1 = append(
            &mut dag,
            &[genesis.hash],
            b"c1",
            &creator,
            &*sign_fn,
            &mut clock,
        )
        .unwrap();
        let c2 = append(
            &mut dag,
            &[genesis.hash],
            b"c2",
            &creator,
            &*sign_fn,
            &mut clock,
        )
        .unwrap();

        let mut store = temp_store();
        store.put_sync(genesis).unwrap();
        store.put_sync(c1.clone()).unwrap();
        store.put_sync(c2.clone()).unwrap();

        let t = store.tips_sync().unwrap();
        assert_eq!(t.len(), 2);
        assert!(t.contains(&c1.hash));
        assert!(t.contains(&c2.hash));
    }

    #[test]
    fn committed_nodes_in_range_rejects_short_hash() {
        let store = temp_store();
        store
            .sqlite_conn()
            .unwrap()
            .execute(
                "INSERT INTO committed (hash, height) VALUES (?1, ?2)",
                rusqlite::params![vec![0xCDu8; 31], 1_i64],
            )
            .unwrap();

        let err = store.committed_nodes_in_range(0, 10).unwrap_err();

        assert!(err.to_string().contains("committed.hash"));
    }

    #[test]
    fn committed_height_for_rejects_negative_height() {
        let store = temp_store();
        let hash = Hash256::digest(b"committed-node");
        store
            .sqlite_conn()
            .unwrap()
            .execute(
                "INSERT INTO committed (hash, height) VALUES (?1, ?2)",
                rusqlite::params![hash.0.as_slice(), -1_i64],
            )
            .unwrap();

        let err = store.committed_height_for(&hash).unwrap_err();

        assert!(err.to_string().contains("committed.height"));
    }

    #[test]
    fn committed_height_value_rejects_negative_height() {
        let store = temp_store();
        let hash = Hash256::digest(b"committed-node");
        store
            .sqlite_conn()
            .unwrap()
            .execute(
                "INSERT INTO committed (hash, height) VALUES (?1, ?2)",
                rusqlite::params![hash.0.as_slice(), -1_i64],
            )
            .unwrap();

        let err = store.committed_height_value().unwrap_err();

        assert!(err.to_string().contains("committed.height"));
    }

    #[test]
    fn committed_height_sync_rejects_negative_height() {
        let store = temp_store();
        let hash = Hash256::digest(b"committed-node");
        store
            .sqlite_conn()
            .unwrap()
            .execute(
                "INSERT INTO committed (hash, height) VALUES (?1, ?2)",
                rusqlite::params![hash.0.as_slice(), -1_i64],
            )
            .unwrap();

        let err = store.committed_height_sync().unwrap_err();

        assert!(err.to_string().contains("committed.height"));
    }

    #[test]
    fn mark_committed_rejects_heights_that_do_not_fit_sqlite_integer() {
        let mut store = temp_store();
        let node = make_test_node();
        store.put_sync(node.clone()).unwrap();

        let err = store.mark_committed_sync(&node.hash, u64::MAX).unwrap_err();

        assert!(err.to_string().contains("committed.height"));
    }

    #[test]
    fn mark_committed_with_receipt_rolls_back_when_receipt_is_rejected() {
        use exo_core::types::{ReceiptOutcome, Timestamp, TrustReceipt};
        let mut store = temp_store();
        let node = make_test_node();
        store.put_sync(node.clone()).unwrap();
        let receipt = TrustReceipt::new(
            Did::new("did:exo:test").unwrap(),
            Hash256::digest(b"authority"),
            None,
            "dag.commit".to_string(),
            node.hash,
            ReceiptOutcome::Executed,
            Timestamp {
                physical_ms: 1_700_000_000_000,
                logical: 0,
            },
            &|_| Signature::empty(),
        )
        .expect("test receipt should encode");

        let err = store
            .mark_committed_with_receipt_sync(&node.hash, 1, &receipt)
            .unwrap_err();

        assert!(err.to_string().contains("trust_receipts.signature"));
        assert!(
            !store.is_committed(&node.hash).unwrap(),
            "commit marker must not persist when receipt insert fails"
        );
        assert!(
            store.load_receipt(&receipt.receipt_hash).unwrap().is_none(),
            "rejected receipt must not persist partial receipt data"
        );
    }

    #[test]
    fn certificate_commit_with_receipt_rolls_back_every_row_when_receipt_is_rejected() {
        use exo_core::types::{ReceiptOutcome, Timestamp, TrustReceipt};
        let mut store = temp_store();
        let node = make_test_node();
        store.put_sync(node.clone()).unwrap();
        let cert = CommitCertificate {
            node_hash: node.hash,
            round: 0,
            votes: vec![Vote {
                voter: Did::new("did:exo:v0").unwrap(),
                round: 0,
                node_hash: node.hash,
                signature: Signature::from_bytes([7u8; 64]),
            }],
        };
        let receipt = TrustReceipt::new(
            Did::new("did:exo:test").unwrap(),
            Hash256::digest(b"authority"),
            None,
            "dag.commit".to_string(),
            node.hash,
            ReceiptOutcome::Executed,
            Timestamp {
                physical_ms: 1_700_000_000_000,
                logical: 0,
            },
            &|_| Signature::empty(),
        )
        .expect("test receipt should encode");

        let err = store
            .persist_commit_certificate_with_receipt_sync(&node.hash, 1, &cert, &receipt)
            .unwrap_err();

        assert!(err.to_string().contains("trust_receipts.signature"));
        assert!(
            !store.is_committed(&node.hash).unwrap(),
            "commit marker must not persist when receipt insert fails"
        );
        assert!(
            store.load_certificates().unwrap().is_empty(),
            "certificate must not persist without its matching receipt"
        );
        assert!(
            store.load_receipt(&receipt.receipt_hash).unwrap().is_none(),
            "rejected receipt must not persist partial receipt data"
        );
    }

    #[test]
    fn children_rejects_short_child_hash() {
        let store = temp_store();
        let parent = Hash256::digest(b"parent");
        store
            .sqlite_conn()
            .unwrap()
            .execute(
                "INSERT INTO dag_parents (child_hash, parent_hash) VALUES (?1, ?2)",
                rusqlite::params![vec![0xABu8; 31], parent.0.as_slice()],
            )
            .unwrap();

        let err = store.children(&parent).unwrap_err();

        assert!(err.to_string().contains("dag_parents.child_hash"));
    }

    #[test]
    fn tips_rejects_short_hash() {
        let store = temp_store();
        store
            .sqlite_conn()
            .unwrap()
            .execute(
                "INSERT INTO dag_nodes (hash, cbor_payload) VALUES (?1, ?2)",
                rusqlite::params![vec![0xABu8; 31], vec![0x00u8]],
            )
            .unwrap();

        let err = store.tips_sync().unwrap_err();

        assert!(err.to_string().contains("dag_nodes.hash"));
    }
}
