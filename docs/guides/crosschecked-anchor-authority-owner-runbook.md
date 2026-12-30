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
   every table. Leave interrupted reservations and signatures in place.
4. Install the new binary and start exactly one node on the directory, with
   the same route settings the registry was written under: the bearer token,
   expected audience, intermediate DID, key ID and public key, node key ID,
   and the governance FROST public key and key epoch.
5. Confirm the start log carries the warning that new admissions and
   lifecycle changes are disabled. Check one `GET` and one byte-identical
   `POST` replay against responses you hold, and compare the row counts and
   table contents of both files with the backup. Compare tables, not file
   digests: SQLite may check-point or remove `records.sqlite3-wal` and
   `records.sqlite3-shm` files left by an older node. That changes no row.
6. Keep the old binary and deployment unavailable for as long as the registry
   is kept.

Rollback:

- Do not assume that an earlier build serves this registry without writing to
  it. Commit `2fdf7899` does not: started on it, it reopens admissions and
  lifecycle changes, and finishes interrupted requests when they are retried.
- If the registry must stay read-only, do not roll back to an earlier build.
  Keep the route off instead (stop the node, or start it without the route
  settings, in which case it does not open these files) until this release or
  a later one serves it again.
- Roll back to an earlier build only as a decision to resume writing under
  its rules, and fence it the same way in reverse: stop and disable every new
  node, confirm that no process has the files open, check them against the
  upgrade backup, and start exactly one old node.
- Never run an old and a new node on the same files at once. A running new
  node does not stop an old one from writing.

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
