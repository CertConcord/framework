# Durable state and indexed transparency

The storage contract preserves the core's atomic nonce consumption, revision checks, trust watermarks and immutable operation results. `Journal` provides local SQLite WAL persistence. `PostgresJournal` implements the same contract against PostgreSQL for multiple service processes/hosts. `IndexedMerkleLog` stores individual leaves, idempotency mappings and complete subtree hashes using either journal.

## PostgreSQL setup

Apply [schema.sql](../reference/storage/schema.sql) with a migration owner. Give runtime roles `USAGE` on `certconcord_storage`, `SELECT` on `schema_version`, and `SELECT, INSERT, UPDATE` on the state, nonce and operation tables. Runtime roles do not require schema creation, deletion or superuser privileges. Separate mutually untrusted operators into separately authorized databases/roles. The role that runs retention (below) also needs `DELETE` on the state and nonce tables; request-path roles do not.

```js
import { PostgresJournal } from './storage/postgres.mjs';

const journal = new PostgresJournal({
  tenant: 'trust-domain-a:issuer',
  connection: {
    host: databaseHost,
    database: databaseName,
    user: runtimeUser,
    password: runtimeSecret,
    ssl: { ca: databaseCA, rejectUnauthorized: true },
  },
  timeoutMs: 10000,
});
```

All trust services accept this journal through their existing constructor. The complete exchanges in `storage/postgres.test.mjs` use it for authority, issuance log and independent mirror stores. Connection strings are disallowed to keep TLS and host policy explicit. `allowLoopback:true` permits unencrypted isolated local tests only for a literal approved loopback host; it does not allow arbitrary plaintext database endpoints.

The compatibility facade is synchronous. A private database worker owns its PostgreSQL connection, communicates through bounded shared-memory responses and uses parameterized SQL. Service hosts must place the facade in a dedicated service worker/process, because synchronous waits block that worker's event loop. Multiple hosts share database serialization, not process memory. State that another host must respect is therefore durable: an execution gateway stores a dispatch lease with each reservation, and no host abandons or marks uncertain a provider call under a live lease until the lease expires or the dispatching host records the outcome ([EBP section 6](../spec/bindings/EBP-draft-03.md#6-persistent-execution-state)). The lease must exceed the longest provider call, and host clocks must agree within the remaining margin. A transaction-scoped advisory lock serializes writes within the selected tenant. This deliberately favors auditable atomicity over concurrent write throughput in one tenant; independent tenants can progress independently.

Nested transactions use savepoints. Every mutation obtains the same scoped lock. `synchronous_commit=on` is set for each transaction. This guarantees the configured database's acknowledgement behavior; a high-availability deployment must additionally configure synchronous standby requirements and fence the old primary. [PostgreSQL synchronous replication](https://www.postgresql.org/docs/18/warm-standby.html#SYNCHRONOUS-REPLICATION) documents those separate choices. The local acceptance job exercises real PostgreSQL process concurrency and crashes, while topology-specific failover and backup restoration remain deployment acceptance requirements.

On transport timeout the facade is poisoned and the worker terminated. Callers must reconcile durable state through a new connection. A lost commit acknowledgement is never treated as permission to repeat a signing invocation. `complete` accepts only a dispatched operation. `reconcile` accepts dispatched or uncertain operations only after the caller has verified the original result; completed records cannot be overwritten. No SQL adapter can make an external HSM call atomic with a database commit.

An atomic wake notification alone does not establish that the current RPC response is ready: a delayed notification from the previous operation can wake a later wait. The facade checks the current response's ready flag before reading its payload, and repeated wakes share one monotonic transport deadline. Waiting again never redispatches the database operation or extends its timeout budget.

## Retention

OpenID4VCI and OpenID4VP rows are short-lived. `CredentialIssuer.purge`, `PresentationVerifier.purge` and `AnnexCVerifier.purge` delete the rows no request can use any more, at most `limit` (default 1000) per call; a deployment runs them periodically, off the request path. `delete` removes a row only at the revision the caller read, so a concurrent update keeps it.

- DPoP, client assertion and wallet attestation PoP replay records stay 30 seconds past their expiry, because a proof's `iat` may lead the clock by that much.
- PAR requests, unused authorization codes, access and refresh tokens and deferred transactions go at their expiry.
- An offer goes with its used codes, credential results and notifications 660 seconds after it expires: a code is redeemable for 60 seconds after the offer, an access token lives 300 seconds and a deferred transaction 300 seconds after issuance. Until then a replayed code still revokes the tokens issued from it.
- Nonces go once expired, consumed or not. A nonce is valid only while the current time is before its expiry.
- An OpenID4VP or Annex C row, with its verified result, goes when its request expires.
- `PersonalMdocCA.purge` also deletes credential-log reservations once the issuer journal holds the delivered result for the offer or the offer has expired. A reservation written before this release, without an expiry, goes when its credential expires. Until its deletion a reservation keeps its [status index](status-lists.md#indexes-held-by-log-reservations) from every other credential.

Pre-authorized codes, `issuer_state` values and authorization codes are bearer values, so the journal keys their rows by SHA-256, as it does for tokens, and salts each offer's `tx_code` hash. `PersonalMdocCA` keeps an approved offer without its bearer value: an identical offer request moves the unredeemed grant to a new value, which stops the earlier one from redeeming, and is refused with `PERSONAL_MDOC_OFFER_CONSUMED` once the grant is redeemed or expired.

Upgrading changes these keys. Offers and authorization codes that are in flight at the upgrade were stored under their raw values by the earlier release, and they are not found afterwards. An offer lives 300 seconds by default and a code 60 seconds, so drain them or let them expire before upgrading. Access and refresh tokens issued before the upgrade keep working, because their rows were already keyed by hash; an earlier refresh token is refused once its offer has expired.

A deferred transaction row now keeps the holder keys of its request, so `deferred` can ask `authorizeCredential` again before it delivers the stored credentials. A row written by an earlier release has no holder keys and is refused with `DEFERRED_TRANSACTION_FORMAT`; it lives 300 seconds, so drain deferred transactions or let them expire before upgrading.

`POST /nonce` is unauthenticated, and every call stores a nonce until it expires (120 seconds). Deployments rate-limit it per client address in front of the service, sized to the expected issuance rate, and run retention often enough to keep the table bounded.

## Indexed logs and snapshots

Append atomically stores the leaf, its idempotency mapping, newly completed subtree hashes and the updated head. Inclusion and consistency proofs read retained hashes at an explicit prefix size. C2SP uploads use bounded 256-entry bundles; mirrors independently verify consistency and keep their own indexed leaves. Total log size is not capped by a single CBOR state value. Per-entry wire limits, safe index ranges, configured capacity and storage quotas still apply.

C2SP mirror checkpoint admission commits pending consistency state and checkpoint history in one transaction. A failed write or a conflicting historical checkpoint leaves both states unchanged. A completed upload receives a mirror cosignature only after the retained prefix root matches the selected checkpoint, including the canonical SHA-256 empty-tree root. A pending checkpoint alone does not establish durable possession; a partial upload retains only fully verified bundles and does not publish a new receipt.

Issuance allocation remains in the same journal transaction as the issuance record. Merkle tree shape and wire proofs match the existing recursive implementation across power-of-two and tile boundaries. A retry returns the original allocation. A concurrent append cannot change the root of a retained prefix.

Legacy array-backed logs require an explicit offline migration using `migrateArrayLog`. Stop writers, retain a complete database/WAL backup, supply the original idempotency identifiers, migrate, compare every retained checkpoint/root and restart under the new implementation. Source rows remain available for verification. Tlog and MTC mirror metadata must be migrated using `migrateMirrorLog`; these helpers preserve the source rows in the migration archive before replacing array metadata. Migration to a different database additionally transfers all authority, operation, nonce and lifecycle namespaces in one consistent snapshot. Copying just log leaves or silently starting an empty log is prohibited.

The migration marker records the revision and entry count of the source row it migrated. `MTCIssuer` and `CredentialLog` refuse to start with `LOG_MIGRATION_REQUIRED` when the source row differs from the marker, and the MTC issuer checks again before each append. A rollback to the old release writes the source row again, so an upgrade after a rollback repeats the migration: stop the writers of both releases, retain a backup, run `migrateArrayLog` with the same arguments, compare the retained roots and restart under the new implementation. That run appends the entries the old release added at the indices it gave them and moves the marker to the row it read, so later serials follow them. Roll back only while the log head size equals the marker size. Once the new release has appended, the old release would allocate the same indices and MTC serials again; if both releases appended, the repeated migration stops with `LOG_MIGRATION_CONFLICT` and the reused serials must be handled as an incident. A tlog or MTC mirror whose source row holds entries again refuses with `LOG_MIGRATION_REQUIRED` until `migrateMirrorLog` runs again, which appends the new entries and archives that row.

## Acceptance

`npm run test:postgres` requires a reachable database configured by `CERTCONCORD_PG_HOST`, `CERTCONCORD_PG_PORT`, `CERTCONCORD_PG_USER`, `CERTCONCORD_PG_PASSWORD` and `CERTCONCORD_PG_DATABASE`; it never substitutes an in-memory backend. The tests use random isolated tenant names and synthetic keys. They cover concurrent nonce consumption, competing process appends, crash rollback, CAS, nested transactions, lock timeout, uncertain/completed outcomes, restart persistence and complete MTC/mdoc exchanges. The CI service is pinned by container digest.
