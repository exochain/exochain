# CrossChecked Anchor Authority Owner Runbook

This runbook describes how one CrossChecked child authority is provisioned,
rotated, or retired in
the node-local durable `crosschecked_anchor_authorities` registry. It does not
issue a receipt, establish consensus finality, or make an underlying
CrossChecked conclusion true.

The owner command signs the existing `AuthorityProvisioningV1` or
`AuthorityRetirementV1` protocol object with the configured CrossChecked
intermediate key. It will make that object route-effective only when a
separate RFC 9591 FROST(Ed25519, SHA-512) 7-of-13 authorization verifies under
the group public key and epoch already pinned in the registry. The protocol
object, FROST artifact, lifecycle state, and first-application time commit in
one SQLite transaction. The normal commitment route remains commitment-only.

## Commitment hash contract

The commitment API is `POST /api/v1/anchors/crosschecked`, with authenticated
readback at `GET /api/v1/anchors/crosschecked/:action_hash`. POST requests use
canonical CBOR with `Content-Type: application/cbor`. Protocol version 1 requires
`source_code = "crosschecked"`, `receipt_format = "action_receipt_v3"`,
`action_hash_algorithm = "blake3-256"`, and `signature_algorithm = "ed25519"`.
`action_hash` is a nonzero 32-byte commitment. The algorithm identifier is part
of the signed request payload, and unsupported identifiers are rejected.

These requirements are enforced by `CrossCheckedAnchorRequestV1` and
`validate_request_static_fields` in `crates/exo-api/src/crosschecked_anchor.rs`.
The route neither negotiates hash algorithms nor converts a SHA-256 digest into
a BLAKE3 commitment. A local log may have its own integrity scheme, but anchoring
its bytes alone does not prove that log's chain or make its digest interchangeable
with the required CrossChecked action commitment. Consumers must construct the
commitment required by this versioned contract; changing accepted algorithms
requires a separately specified and reviewed protocol change.

This is the specialized CrossChecked commitment contract. EXOCHAIN 0.2.6 has no
generic `TransparencyLog` or `/v1/anchor` API, shared fleet sequence namespace,
batch-anchor endpoint, or measured fleet-throughput guarantee.

## v0.4.0 boundary: lifecycle changes and new admissions are disabled

In v0.4.0 the node does not claim independently verifiable first-effect
enforcement, and everything that would rely on that claim is turned off:

- `exochain crosschecked-anchor-authority provision`, `retire`, and `revoke`
  are refused. The command exits with an error, prints
  `CrossChecked anchor authority provision, retire and revoke are disabled in
  v0.4.0`, changes no authority state, and writes no package. An exact rerun
  of an earlier command is refused as well. The refusal comes first, at
  dispatch: the command reads no command file, no key file and no
  authorization file, and it neither opens nor creates anything in the data
  directory. Missing or malformed inputs get the same refusal.
- `POST /api/v1/anchors/crosschecked` admits no new record. A valid new
  request gets `403` with `error_code`
  `first_effect_enforcement_not_enabled`. Nothing is reserved, signed, or
  stored for it.
- The registry refuses `provision_authority`, `retire_authority`,
  `revoke_authority`, and every new admission when it is called directly, so
  no other entry point of the node reaches them.

This holds when every route setting is present and every input is valid and
correctly signed. No environment variable, configuration value, command
option, Cargo feature, or build of the node enables these operations. The one
registry constructor that permits writes is private to the node crate and
exists only while that crate's own unit tests are compiled. A program that
depends on the crate cannot name it.

What stays available with the route configured:

- authenticated readback, `GET /api/v1/anchors/crosschecked/:action_hash`;
- exact replay: a `POST` of the byte-identical request of a committed record
  returns `200` with the byte-identical stored response;
- typed `409` conflicts for a request that reuses a committed idempotency key
  (`idempotency_key_conflict`) or action hash (`action_hash_conflict`).

None of these needs fresh time. Configured startup opens the existing
registry read-only. It creates no directory and no registry, does not open or
create the signing journal `signatures.sqlite3`, and does not read database
time. Replay and conflict checks run in a read-only transaction. At start the
node checks the registry's schema version and compares its stored policy with
the configured pins; a registry that is missing, or whose stored policy
differs, stops startup. Every stored record is authenticated again whenever it
is read, and a record that fails this check is not served. At start the node
logs a warning that new admissions and lifecycle changes are disabled.

The registry keeps the schema it was written with
(`crosschecked_anchor_store_v2_frost_governed`). The node never migrates it
and never writes to it. A lifecycle event in it holds one application time,
read from the host that wrote it. The node checks only that this time lies in
the signed authorization window. It is not evidence of when an event took
effect and must not be presented as such.

The operations stay disabled, and the first-effect claim stays withheld, until
independently verifiable first-effect enforcement exists and has been
reviewed. The sections below describe the lifecycle procedures as they were
designed. Do not read any of them as available in v0.4.0, and do not attempt
to work around a refusal.

### Upgrade and rollback: keeping older writers out

Read-only serving is a property of this release's binary, not of the files.
SQLite has no owner: the read-only connection and the disabled operations
apply only to the connections this node opens, and because the node writes
nothing, nothing in the files records that they were upgraded. Any other
process that opens the same files can still write to them. Builds without
this boundary, including commit `2fdf7899`, admit new records and run
`provision`, `retire`, and `revoke`. A read-only process alone therefore
cannot keep older writers out across versions; the procedure below has to
fence them.

This matters for writes an older node left unfinished. That node reserves a
recorded time in `signatures.sqlite3`, signs the receipt and the response
there, and only then commits the record to `records.sqlite3`. If it was
stopped in between, the journal holds a reservation, and possibly one or both
signatures, for a request that has no record. This release never finishes such
a request and never opens the journal: an identical retry gets
`403 first_effect_enforcement_not_enabled`, readback gets
`404 anchor_not_found`, and no row of either file changes. An older node
given the same files finishes it on the next identical retry and commits a
new record.

Enforced by this binary: it opens the registry read-only, never migrates it,
refuses every admission and lifecycle change, never opens the signing
journal, never uses an interrupted reservation or signature, does not create
a registry, and refuses to start on a registry written under different pins.

Enforced only by operations: that no other process, of any version, opens
these files for writing, now or after a rollback.

Upgrade:

1. List every writer of the node data directory: each service, container,
   replica, and host that runs a node on it, and every script or scheduled job
   that runs `exochain crosschecked-anchor-authority`.
2. Stop all of them and make sure they cannot start again: disable and mask the
   service unit, scale the old deployment to zero and remove it from
   orchestration, and remove the old binary or image from every place that can
   start it against this directory. Confirm that no process has
   `records.sqlite3`, `records.sqlite3-wal`, `records.sqlite3-shm`, or
   `signatures.sqlite3` open, for example with `fuser`.
3. While everything is stopped, back up those files, and any `-journal` file,
   together as one set, and record their SHA-256 digests and the row count of
   every table. Include the WAL, shared-memory, and rollback-journal sidecars
   of both `records.sqlite3` and `signatures.sqlite3` whenever they exist, and
   restore the complete set together. Leave interrupted reservations and
   signatures in place.
4. Install the new binary. Before starting it, verify its SHA-256 against the
   recorded digest of a verified build known to enforce the disabled-write
   boundary and to include the RISC Zero 3.2.0 verifier, as in rollback
   step 8. Complete the pre-start CGR acceptance and rejection check below.
   If the digest does not match or that check does not pass, leave the node
   stopped. Then start exactly one node on the directory, with the same route
   settings the registry was written under: the bearer token, expected
   audience, intermediate DID, key ID and public key, node key ID, and the
   governance FROST public key and key epoch.
5. Confirm the start log carries the warning that new admissions and
   lifecycle changes are disabled. Check one `GET` and one byte-identical
   `POST` replay against responses you hold, and compare the row counts and
   table contents of both files with the backup. Compare tables, not file
   digests: SQLite read-only access may create `records.sqlite3-wal` and
   `records.sqlite3-shm`, or update the shared-memory file. Do not rely on a
   reader to checkpoint or remove the WAL. Retain all sidecars present.
   This release leaves the logical rows unchanged; it does not guarantee that
   every sidecar byte remains unchanged. Complete the post-start confirmation
   below before resuming traffic, and follow the CGR acceptance and rejection
   check before and after every restart.
6. Keep the old binary and deployment unavailable for as long as the registry
   is kept.

Rollback: route-off fallback

Reverting the binary must not restore writes while the first-effect boundary
is withheld, and it must not bring back a CGR proof verifier from before the
RISC Zero 3.2.0 upgrade. The only permitted rollback in that state is the
route-off fallback below, and only onto a build that includes both the
RISC Zero 3.2.0 verifier and the disabled-write boundary. An earlier binary
without the RISC Zero 3.2.0 upgrade, including commit `2fdf7899`, must not be
started at all, even with the route off and the stores fenced: that binary
registers the CGR proof verification tool independently of the CrossChecked
route and verifies receipts with RISC Zero 3.1.0. Turning the route off
therefore does not disable that tool, and starting the binary could change
which receipts are trusted.
If no permitted fallback build is available, leave the node stopped. Do not
start an older writer with access to the retained stores, and do not exercise
a write-enabling rollback on operational files.

1. Stop the node and every other process, scheduled job, replica, and script
   that can access its data directory. Prevent automatic restarts while
   switching. Confirm that no process has either database or any sidecar open.
2. Before changing the installed binary or any startup configuration, remove
   all CrossChecked anchor route settings from every service, container,
   deployment template, and environment file that can start the node:
   `EXOCHAIN_CROSSCHECKED_ANCHOR_BEARER_TOKEN`,
   `EXOCHAIN_CROSSCHECKED_ANCHOR_EXPECTED_AUDIENCE`,
   `EXOCHAIN_CROSSCHECKED_ANCHOR_INTERMEDIATE_DID`,
   `EXOCHAIN_CROSSCHECKED_ANCHOR_INTERMEDIATE_KEY_ID`,
   `EXOCHAIN_CROSSCHECKED_ANCHOR_INTERMEDIATE_PUBLIC_KEY_HEX`,
   `EXOCHAIN_CROSSCHECKED_ANCHOR_NODE_KEY_ID`,
   `EXOCHAIN_CROSSCHECKED_ANCHOR_GOVERNANCE_FROST_PUBLIC_KEY_HEX`, and
   `EXOCHAIN_CROSSCHECKED_ANCHOR_GOVERNANCE_FROST_KEY_EPOCH`.
   Unset them entirely; leaving only some of them makes startup fail.
3. While everything is stopped, back up `records.sqlite3` and
   `signatures.sqlite3` together with every `-wal`, `-shm`, and `-journal`
   file present for either database, as one consistent set. Do not copy only
   the main database files or discard sidecars: a WAL or rollback journal can
   contain data needed to recover the database. Record the row contents of
   every table, including interrupted reservations and signatures.
4. While everything remains stopped, move the entire
   `<data-dir>/crosschecked_anchor` directory, including all sidecars, outside
   the node data directory to a protected location. Keep the backup protected
   as well. Use operating-system ownership and permissions, or a mount
   namespace or container volume configuration, to deny the old service
   account and every old process access to both locations. Do not leave a
   symlink, hard link, or mount that exposes them. The old process must not be
   root or otherwise able to bypass or remove this restriction. Disabling the
   HTTP route alone does not disable the older binary's owner commands
   (`provision`, `retire`, and `revoke`); keep those commands, their scripts,
   and their scheduled jobs disabled too.
5. Record proof under the old process's service identity and isolation
   settings that it cannot read, write, or replace either retained location
   or any file in it. If the fence cannot be established or verified, leave
   the node stopped.
6. Do not install or start an earlier binary that lacks the RISC Zero 3.2.0
   upgrade. Install only a fallback build from a source commit that includes
   both the RISC Zero 3.2.0 verifier and the disabled-write boundary. Before
   starting it, verify that the installed binary's SHA-256 matches the
   recorded digest of a verified build from such a source commit, as in
   step 8. Before starting it, also complete the pre-start CGR acceptance and
   rejection check below. If no such build is available, the digest does not
   match, or that check does not pass, leave the node stopped and the stores
   fenced. Start the verified fallback with
   the route settings still absent. Using the former route bearer only for
   these probes, send GET to
   `/api/v1/anchors/crosschecked/<action_hash>` for a known committed action,
   and send the byte-identical committed request to POST
   `/api/v1/anchors/crosschecked`. Neither request may succeed or return the
   stored response. A 403 alone does not prove that the route is off, because
   an enabled route can also return 403. Confirm in the effective process
   environment that all eight route settings are absent, and that the startup
   log does not say the CrossChecked route is enabled. Keep the bearer out of
   logs and command-line arguments. The fallback node will not serve
   CrossChecked history while the route is off. Keep the route off and the
   stores fenced across every restart, reboot, redeployment, and automatic
   recovery. Check again after
   each restart. If the node creates a new `crosschecked_anchor` directory or
   serves the route, stop it: the fallback is not safely configured.
   Withhold traffic until the post-start confirmation below passes. Follow the
   CGR acceptance and rejection check before and after every restart, reboot,
   redeployment, and automatic recovery. If that check does not pass, stop the
   node.
7. From a separate trusted operator account, compare the logical rows with
   the backup by inspecting a disposable copy of the complete file set.
   Unchanged rows do not imply unchanged file bytes: SQLite read-only access
   can create auxiliary WAL and shared-memory files or update shared memory.
   WAL and shared-memory files may remain after the reader closes.
8. To return to history-only service, stop the fallback node and confirm that
   it and all old commands cannot restart. Install the reviewed build that
   enforces the disabled-write boundary and includes the RISC Zero 3.2.0
   verifier. Do not rely on the version string:
   the earlier write-enabled commit `2fdf7899` also reports `exochain 0.4.0`.
   Before restoring any store or route setting, verify that the installed
   binary's SHA-256 matches the recorded digest of a verified build from a
   source commit known to enforce this boundary and to include the
   RISC Zero 3.2.0 verifier. Also complete the pre-start CGR acceptance and
   rejection check below. If the digest does not match or that check does not
   pass, leave the node stopped and the stores fenced. Only then restore the
   retained directory with all sidecars to its original location, and restore the
   original custody permissions and route settings only for that build.
   Start it read-only, confirm that the startup log warns that new admissions
   and authority lifecycle changes are disabled, and compare the rows again.
   If that warning is absent, stop the node and restore the fence. Complete
   the post-start confirmation below before resuming traffic. Follow the CGR
   acceptance and rejection check before and after every restart. Restoring
   route settings to an older binary is not permitted while the first-effect
   boundary is withheld.

CGR acceptance and rejection check

Apply this check to the release candidate and to every fallback build. The
required results are:

- Both current receipts succeed: the Composite receipt
  `cgr_identity_v3_1_composite_receipt.cbor` and the Groth16 receipt
  `cgr_identity_v3_1_groth16_receipt.cbor`, each under the current envelope
  `cgr_identity_v3_1_envelope.cbor`, return success with `replay_ok=true`
  and `risc0_ok=true`.
- Both prior RISC Zero 3.1.0 receipts are rejected: the Composite legacy
  receipt `cgr_identity_v3_1_composite_legacy_receipt.cbor` and the Groth16
  legacy receipt `cgr_identity_v3_1_groth16_legacy_receipt.cbor`, each under
  the current envelope and under the legacy envelope
  `cgr_identity_v3_1_legacy_envelope.cbor`, return a tool error with
  `risc0_ok=false` even though `replay_ok=true`.

The fixtures are in `crates/exo-cgr-prover/fixtures/`. The two current receipts
named above were generated with RISC Zero 3.2.0, although their file names
still contain `v3_1`; the two prior receipts named above are the
`_legacy_receipt` files. The node test
`execute_verify_cgr_proof_accepts_current_and_rejects_v3_1_legacy_receipts` in
`crates/exo-node/src/mcp/tools/proofs.rs` makes exactly these six calls to the
handler of `exochain_verify_cgr_proof`. It compiles a separate test executable
from the source and does not run the installed binary.

This node limits each MCP JSON-RPC message to 65,536 bytes
(`MAX_JSON_RPC_MESSAGE_BYTES` in `crates/exo-node/src/mcp/handler.rs`), on both
stdio and HTTP+SSE. A request carries the receipt as hexadecimal text, two
characters per byte. The current and legacy Composite fixture receipts named
above are 317,208 and 317,218 bytes, so even their hexadecimal text alone
exceeds that limit. This node refuses those requests as too large without
verifying the receipt. The current and legacy Groth16 fixture receipts are
3,285 and 3,291 bytes, and their requests fit within the limit.

Pre-start check. Before the first start, and before every restart, complete
these steps while the node is stopped:

1. Run that node test from the exact source commit of the installed build.
   Record the result with that source commit, the build configuration (target,
   profile, and Cargo features), and the SHA-256 of the binary verified as
   built from that source commit and configuration. A recorded passing result
   may be reused only if the source commit, build configuration, and binary
   digest are unchanged.
2. Verify that the installed binary's SHA-256 matches that recorded digest. Do
   this before running the installed binary.
3. Start a separate `exochain mcp` process over stdio from that installed
   binary. Set `--data-dir` to a new disposable directory, separate from the
   node's data directory and without access to the retained stores. Unset all
   eight CrossChecked route settings and `RISC0_DEV_MODE` for that process.
   Send `tools/call` requests to `exochain_verify_cgr_proof` for the three
   Groth16 cases above: the current Groth16 receipt under the current envelope,
   and the legacy Groth16 receipt under the current envelope and under the
   legacy envelope. Compare the results with the required results above. Record
   the three results with the same binary SHA-256, and stop that process
   afterwards.

The node test covers both receipt kinds at the source level. The separate
process shows that the installed binary itself accepts and rejects the Groth16
receipts; it cannot receive the Composite fixture receipts as MCP requests. A
refusal because a request is too large, or a rejection caused by
`RISC0_DEV_MODE`, is not one of the six required results. Send the Groth16
requests with the authorization that the MCP server requires for tool calls.

Post-start confirmation. After every start or restart, withhold traffic until
the running node's executable is confirmed to have the same recorded SHA-256
(on Linux, hash `/proc/<pid>/exe`), and `RISC0_DEV_MODE` is confirmed not to be
enabled in its effective environment. If automatic restart, reboot, or recovery
cannot enforce the pre-start check and withhold traffic until this confirmation
passes, prevent automatic restarts and start the node manually while this
procedure applies.

If any digest differs, any required result is missing or different, or any part
of the check cannot be completed, stop the node or leave it stopped, and keep
the CrossChecked stores fenced. Do not serve CGR proof verification from a
build that has not passed this check.

Rehearse this route-off rollback and a restart on a disposable copy made from
a consistent backup of both databases and all sidecars. Use only a permitted
fallback build for the rehearsal; do not start a binary without the
RISC Zero 3.2.0 upgrade, even on a disposable copy. Record each binary's
source commit and SHA-256, the route responses before and after restart,
proof that the old writer cannot access the retained stores, the logical
row comparison, and the CGR acceptance and rejection check result after each
start.
Keep other disposable copies and backups inaccessible to that old writer as
well. Check the fence under the old process's service identity without
starting the old binary. This rehearsal is operator evidence; merging a
package does not require a live rollback.

- Never run an old and a new node on the same files at once. A running new
  node does not stop an old one from writing.
- A later change that enables writes requires independently verifiable
  first-effect enforcement and a separate reviewed release. Reverting a
  binary is not that change.

## Safety boundary

- Run this only on the owner-controlled EXOCHAIN node host.
- Use an existing node data directory. Do not point the command at a copied,
  temporary, or standby directory and describe that as production activation.
- Obtain the node DID, node response key ID, node public key, audience, and
  CrossChecked intermediate identity from the reviewed production
  configuration. The owner command file must match the values used by node
  startup exactly.
- The intermediate signer, owner command, and governance authorization files
  must each be a regular,
  non-symlinked, single-link file with mode `0400` or `0600`. The command
  refuses group/world access, unknown JSON fields, oversized files, uppercase
  or non-exact hex, and file substitution detected while reading.
- Never place a signing secret, DID, key ID, grant, scope alias, or public key
  on the command line. Do not paste the signer file into a shell heredoc.
- Treat the signed CBOR package as private operational evidence. It contains
  stable authority and scope correlation material and is not a public receipt.
- Keep the intermediate signer and all FROST participant shares offline except
  for the bounded owner ceremony. The node and owner command receive only the
  aggregate signature and signer-ID manifest, never participant shares.
  Remove the online working copy after independently preserving the approved
  secret custody copy and signed evidence.
- Supply all target times as reviewed Unix epoch milliseconds. The owner
  command reads the host clock only to prove that the first application falls
  within the FROST authorization's signed validity window. An exact durable
  replay remains valid after that window; an unused expired authorization does
  not.

The three JSON inputs below are schemas, not production values. Create the files
through the approved secrets/configuration workflow under an owner-only
directory, then apply `chmod 0400` or `chmod 0600` before execution.

## Intermediate signer input

```json
{
  "protocol_version": 1,
  "intermediate_did": "<configured CrossChecked intermediate DID>",
  "intermediate_key_id": "<configured intermediate key ID>",
  "signing_secret_hex": "<exact 32-byte lowercase Ed25519 secret hex>"
}
```

The command derives the public key from `signing_secret_hex` and requires it to
equal the separately pinned `intermediate_public_key_hex` in the owner command.
Possession of this key alone cannot provision, retire, or revoke an authority.

## Persistently pin the FROST governance group

Complete the independently controlled RFC 9591 distributed key generation
ceremony with 13 participants and threshold 7. Do not use a trusted dealer.
Before the first authority operation, start the node once with the exact
reviewed group public key and positive epoch in:

```text
EXOCHAIN_CROSSCHECKED_ANCHOR_GOVERNANCE_FROST_PUBLIC_KEY_HEX
EXOCHAIN_CROSSCHECKED_ANCHOR_GOVERNANCE_FROST_KEY_EPOCH
```

Startup persists these values in the empty authority registry. Stop the node
before the owner command. The owner command refuses to create a fresh registry,
and a command-supplied group key or epoch that differs from the persisted pin
fails closed. A group-key or group-epoch change therefore requires a separately
reviewed registry transition; it cannot be smuggled into an authority command.

## Provision one authority epoch

Prepare the following owner command. `grant_id_hex` and `scope_alias_hex` are
independent cryptographically random 32-byte values. The authority key ID must
be rooted at `authority_did`. `key_epoch` must be positive and greater than any
previous epoch stored for the same authority DID.

```json
{
  "protocol_version": 1,
  "expected_audience": "<configured closed audience>",
  "intermediate_did": "<configured CrossChecked intermediate DID>",
  "intermediate_key_id": "<configured intermediate key ID>",
  "intermediate_public_key_hex": "<exact 32-byte lowercase public key hex>",
  "node_did": "<production node DID>",
  "node_key_id": "<configured node response key ID>",
  "node_public_key_hex": "<exact 32-byte lowercase node public key hex>",
  "governance_group_public_key_hex": "<persistently pinned 32-byte FROST group public key hex>",
  "governance_key_epoch": 1,
  "authority_did": "<CrossChecked child authority DID>",
  "authority_key_id": "<child authority key ID>",
  "authority_public_key_hex": "<exact 32-byte lowercase child public key hex>",
  "grant_id_hex": "<32 random bytes as lowercase hex>",
  "scope_alias_hex": "<32 random bytes as lowercase hex>",
  "key_epoch": 1,
  "valid_from_ms": 0,
  "valid_until_ms": 1
}
```

The offline 7-of-13 ceremony signs the exact deterministic governance
preimage produced for this package and supplies a separate owner-only file:

```json
{
  "protocol_version": 1,
  "authorization_id_hex": "<single-use 32 random bytes as lowercase hex>",
  "ceremony_id_hex": "<32 random ceremony bytes as lowercase hex>",
  "governance_key_epoch": 1,
  "threshold": 7,
  "participant_count": 13,
  "signer_ids": [1, 2, 3, 4, 5, 6, 7],
  "lifecycle_event": "provision",
  "authority_did": "<exact child authority DID>",
  "authority_key_id": "<exact child authority key ID>",
  "authority_key_epoch": 1,
  "scope_alias_hex": "<exact scope alias from the command>",
  "package_hash_hex": "<BLAKE3-256 of exact signed provisioning CBOR>",
  "node_policy_hash_hex": "<BLAKE3-256 of the exact pinned node-policy preimage>",
  "authorization_sequence": 1,
  "prior_authorization_hash_hex": "0000000000000000000000000000000000000000000000000000000000000000",
  "valid_from_ms": 0,
  "valid_until_ms": 1,
  "signature_algorithm": "frost-ed25519-sha512-rfc9591",
  "signature_hex": "<exact 64-byte aggregate signature as lowercase hex>"
}
```

The first event for a scope is sequence 1 with a zero predecessor. Every later
event increments the sequence by exactly one and commits to the BLAKE3-256 hash
of the complete prior canonical authorization artifact. Authorization IDs and
ceremony IDs are each single-use globally. The seven signer IDs must be
strictly increasing, unique, and within 1 through 13.

Replace the illustrative time and epoch values with the reviewed production
values. Then execute:

```text
exochain crosschecked-anchor-authority provision \
  --data-dir <production-node-data-directory> \
  --command <owner-only-provision-command.json> \
  --intermediate-secret-file <owner-only-intermediate-secret.json> \
  --governance-authorization <owner-only-frost-authorization.json> \
  --signed-package-out <new-private-provisioning-evidence.cbor>
```

The command creates the registry directory with mode `0700`, persists the
signed package transactionally, restricts the SQLite file to `0600`, writes the
optional evidence with create-new `0600` semantics, and emits only:

```json
{
  "protocol_version": 1,
  "operation": "provision",
  "persistence_status": "committed_or_exact_replay",
  "package_sha256": "sha256:<digest>"
}
```

Re-running the exact command without reusing an existing evidence output path
is safe. The signed bytes are deterministic, and `AnchorStore` returns success
only for the byte-identical stored package. A different package under the same
authority DID/key ID is rejected.

Before enabling CrossChecked traffic:

1. Independently hash the private signed-CBOR evidence and compare it with
   `package_sha256`.
2. Confirm node startup uses the same audience, intermediate DID, intermediate
   key ID/public key, node key ID, and node identity represented in the owner
   command. A mismatch makes the node fail closed when opening the registry.
3. Start or restart the node with all eight commitment-route settings:
   `EXOCHAIN_CROSSCHECKED_ANCHOR_BEARER_TOKEN`,
   `EXOCHAIN_CROSSCHECKED_ANCHOR_EXPECTED_AUDIENCE`,
   `EXOCHAIN_CROSSCHECKED_ANCHOR_INTERMEDIATE_DID`,
   `EXOCHAIN_CROSSCHECKED_ANCHOR_INTERMEDIATE_KEY_ID`,
   `EXOCHAIN_CROSSCHECKED_ANCHOR_INTERMEDIATE_PUBLIC_KEY_HEX`,
   `EXOCHAIN_CROSSCHECKED_ANCHOR_NODE_KEY_ID`,
   `EXOCHAIN_CROSSCHECKED_ANCHOR_GOVERNANCE_FROST_PUBLIC_KEY_HEX`, and
   `EXOCHAIN_CROSSCHECKED_ANCHOR_GOVERNANCE_FROST_KEY_EPOCH`. The route bearer must be an
   independent 256-bit lowercase-hex secret. Never reuse the node admin
   bearer.
4. Submit one synthetic, non-user-data CrossChecked v3 receipt commitment.
5. Verify exact request acceptance, authenticated readback, receipt and wrapper
   signatures, and the truthful state `node_recorded`; do not claim consensus
   finality.

## Retire or revoke one exact authority epoch

Pause new CrossChecked anchor submissions at the caller before retirement so
the operational cutoff has an unambiguous boundary. Already committed exact
replays remain readable by design; retirement blocks new records.

```json
{
  "protocol_version": 1,
  "expected_audience": "<configured closed audience>",
  "intermediate_did": "<configured CrossChecked intermediate DID>",
  "intermediate_key_id": "<configured intermediate key ID>",
  "intermediate_public_key_hex": "<exact 32-byte lowercase public key hex>",
  "node_did": "<production node DID>",
  "node_key_id": "<configured node response key ID>",
  "node_public_key_hex": "<exact 32-byte lowercase node public key hex>",
  "governance_group_public_key_hex": "<persistently pinned 32-byte FROST group public key hex>",
  "governance_key_epoch": 1,
  "authority_did": "<exact child authority DID>",
  "authority_key_id": "<exact child authority key ID>",
  "key_epoch": 1,
  "retired_at_ms": 1
}
```

Replace the illustrative epoch and time. Create a new FROST authorization file
with lifecycle `retire` or `revoke`, sequence equal to the prior sequence plus
one, and `prior_authorization_hash_hex` equal to the exact prior artifact hash.
The two lifecycle events are distinct and cannot be substituted or replayed as
one another.

```text
exochain crosschecked-anchor-authority retire \
  --data-dir <production-node-data-directory> \
  --command <owner-only-retirement-command.json> \
  --intermediate-secret-file <owner-only-intermediate-secret.json> \
  --governance-authorization <owner-only-frost-authorization.json> \
  --signed-package-out <new-private-retirement-evidence.cbor>
```

Use the `revoke` subcommand with a separately signed `revoke` authorization for
revocation. The redacted result names the exact lifecycle event. Repeat execution is idempotent only
when the retirement bytes are exact. A different retirement time, target,
epoch, signer, or signature conflicts and is rejected.

After retirement:

1. Reopen or restart the node against the same registry.
2. Confirm a new, correctly signed commitment for the retired key epoch is
   rejected.
3. Confirm authenticated readback of records committed before retirement still
   returns the original canonical response bytes.
4. Resume traffic only through a separately provisioned and canary-verified new
   key epoch.

Retirement is forward-only. Do not edit `retired_at_ms` or
`retirement_cbor`, restore a pre-retirement database, or treat removal of the
evidence file as unretirement. Rotation provisions a new key ID and strictly
higher epoch, proves a canary, and then retires the old epoch.

## Failure and recovery

- A rejected command does not persist an authority package or lifecycle
  mutation. Correct the
  reviewed input and rerun; do not edit the database directly.
- If persistence succeeds but writing the optional evidence output fails, rerun
  the exact command with a fresh output path. Byte-exact idempotency prevents a
  second authority or retirement record.
- If the node cannot reopen the registry after the operation, leave the
  commitment route disabled. Reconcile the owner command with the pinned node
  runtime configuration; do not loosen validation or substitute a new
  intermediate key.
- Preserve the redacted command result, signed CBOR evidence hash, canonical
  FROST authorization artifact/hash, exact source commit, node identity/key
  fingerprint, and canary/readback result as separate
  release evidence. None of these alone proves deployment, production key
  provisioning, node recording, or consensus finality.
