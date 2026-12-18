# SuSagi TrustLedger Shared Cryptographic Contract (V1)

**Owner (Cryptographic Security Engine & Backend):** Harsh (`feature/trustledger-security-engine`)  
**Partner (Android Recorder, UI & Offline Sync):** Anmol (`origin/feature/trustledger-android-integration`)  
**Schema:** [`trustledger/schema/trustledger_event_v1.schema.json`](../../trustledger/schema/trustledger_event_v1.schema.json)  
**Deterministic Test Vectors:** [`trustledger/vectors/trustledger_v1_test_vectors.json`](../../trustledger/vectors/trustledger_v1_test_vectors.json)  
**Server Engine & API:** `server/services/trustledger_engine.js`, `server/routes/trustledger.js`

---

## 1. Purpose
SuSagi TrustLedger records an append-only, hash-chained audit trail of protective call security events (`CALL_STARTED`, `TRANSCRIPT_CAPTURED`, `AI_ASSESSMENT`, `TOOL_EXECUTED`, `WARNING_PRESENTED`, `ACTION_AUTHORIZED`, `ACTION_EXECUTED`, `NOTIFICATION_DISPATCHED`, `CALL_ENDED`).

This contract defines the wire schema, byte-exact canonical serialization, SHA-256 hash chaining, owner authorization, HMAC-signed independent verification checkpoints, and offline synchronization semantics between Android (`TrustLedgerEvent.kt` / `TrustLedgerApiClient.kt`) and the backend (`server/routes/trustledger.js`).

---

## 2. Canonical Serialization & Hash Chaining (`v1`)

Matches `TrustLedgerCanonicalizer` in `TrustLedgerEvent.kt`:

- **Genesis hash (`seq = 1`):** `0000000000000000000000000000000000000000000000000000000000000000` (64 lowercase `'0'` hex chars)
- **Summary privacy redaction (`sanitizeSummary`):** before signing, replace `\b\d{4,12}\b` with `[REDACTED_DIGITS]`, convert `\n` to space `' '`, trim outer whitespace, and truncate to 220 characters.
- **`evidenceRefs` ordering:** sort ascending by UTF-16 code unit order (`String.compareTo` / `(a, b) => (a < b ? -1 : a > b ? 1 : 0)`), then join with `","`.
- **Canonical payload string (`|` delimiter, UTF-8):**
  ```text
  v1|<prevHash>|<incidentId>|<sessionId>|<sequenceNumber>|<eventType>|<timestampMs>|<actor>|<modelIdentity>|<riskBand>|<summary>|<sortedEvidenceRefsCsv>
  ```
- **Event hash (`eventHash`):** lowercase 64-char hex `SHA-256(UTF8(canonicalPayload))`.
- **Compatibility note for future `v2` hardening:** In `v1`, callers must avoid unescaped `|` characters in free-text fields (`summary`, `actor`, `modelIdentity`, `evidenceRefs`) and commas in individual `evidenceRefs` items to preserve injective canonical framing. `v1` maintains exact byte compatibility with existing Kotlin `TrustLedgerCanonicalizer`.

---

## 3. Authenticated Backend Endpoints

All mutating and incident-read routes require `verifyAuthToken` (`Authorization: Bearer ...`), resolving `req.user.uid`. Incident records are strictly bound to the creating `ownerUid`; cross-account reads or batch appends fail with HTTP `403 UNAUTHORIZED_INCIDENT_OWNER`.

| Method & Path | Auth | Purpose | Response DTO Compatibility |
|---|---|---|---|
| `GET /api/trustledger/spec` | Public | Contract & hash spec discovery | `{ schemaVersion, genesisHash, canonicalFormat, endpoints }` |
| `POST /api/trustledger/events/batch` | Bearer UID | Verify, deduplicate, chain-check, persist batch, mint HMAC checkpoint | Matches `TrustLedgerBatchSyncResult`: `acceptedIds`, `rejectedIds`, `checkpoint`, `providerLabel`, `isProductionBackend`, `error`, plus `duplicateIds`, `rejectedReasons`, `incidentSyncStates` |
| `GET /api/trustledger/incidents/:incidentId/checkpoint` | Bearer UID (owner) | Fetch latest signed checkpoint | Matches `TrustLedgerCheckpoint` (+ HMAC metadata) |
| `GET /api/trustledger/incidents/:incidentId` | Bearer UID (owner) | Fetch persisted events, chain verification report & checkpoint | `{ incidentId, ownerUid, events, verification, checkpoint, syncState }` |
| `GET /api/trustledger/sync/status/:incidentId` | Bearer UID (owner) | Query server sync cursor before uploading queued offline events | `{ exists, persistedEventCount, expectedNextSequence, expectedPrevHash, rootHash, latestCheckpoint }` |
| `POST /api/trustledger/verify` | Bearer UID (owner if stored) | Independent verification of `{ events }` or stored `{ incidentId }` + optional `checkpoint` HMAC check | `{ status, checkedEvents, violationCount, violations, rootHash, checkpointVerification }` |

---

## 4. Tamper, Gap, Replay, and Offline Sync Semantics

- **Offline retry / idempotency:** Re-uploading an already-committed event with matching `(incidentId, eventId, sequenceNumber, prevHash, eventHash)` returns that `eventId` in BOTH `acceptedIds` and `duplicateIds`, allowing `TrustLedgerSyncManager` to safely flip local `PENDING_SYNC` rows to `SYNCED` after transient network failures.
- **Conflicting `eventId` replay:** Reusing an already-committed `eventId` with modified payload/sequence/hash rejects with `CONFLICTING_EVENT_ID_REPLAY`.
- **Replayed `eventHash`:** Re-submitting an existing `eventHash` under a new `eventId` or `sequenceNumber` rejects with `REPLAYED_EVENT_HASH`.
- **Missing intermediate event (`SEQUENCE_GAP`):** If the server expects `seq = k` (e.g. `k = 2`) and receives `seq > k` (e.g. `seq = 3`), the chain halts for that incident, rejects `seq >= 3` with `SEQUENCE_GAP`, and returns `expectedNextSequence` and `expectedPrevHash` in `incidentSyncStates[incidentId]`.
- **Checkpoint signing:** Every newly accepted contiguous batch produces an updated `TrustLedgerCheckpoint` (`providerLabel = SUSAGI_HARSH_TRUSTLEDGER_ENGINE_V1`, `isProductionBackend = true`) signed with HMAC-SHA256 (`TRUSTLEDGER_CHECKPOINT_SECRET` in production; explicit `EPHEMERAL_DEV_SECRET` mode in non-configured dev instances).
- **Persistence:** Atomic temp-file write + rename into `server/.data/trustledger_store.json` (configurable via `TRUSTLEDGER_STORE_PATH`) serialized behind an in-process mutex lock (`withLock`).

---

## 5. How Anmol Integrates `TrustLedgerApiClient`

1. Replace or inject beside `DevTrustLedgerSyncAdapter` an HTTP implementation calling:
   - `POST <baseUrl>/api/trustledger/events/batch` with `Authorization: Bearer <token>` and JSON `{ "events": [...] }`
   - `GET <baseUrl>/api/trustledger/incidents/<incidentId>/checkpoint`
   - Optional pre-sync cursor reconciliation via `GET <baseUrl>/api/trustledger/sync/status/<incidentId>`
2. Treat both HTTP `200` and HTTP `207` (partial acceptance / partial conflict in multi-event batches) as parseable `TrustLedgerBatchSyncResult` payloads; on HTTP `409` or `400`, parse the same error JSON payload so `rejectedIds` become `CONFLICT` in `TrustLedgerSyncManager` instead of blind retries.
3. Import `trustledger/vectors/trustledger_v1_test_vectors.json` in `app/src/test/...` to assert byte-exact Kotlin-to-Node hash parity across all 4 reference vectors.
