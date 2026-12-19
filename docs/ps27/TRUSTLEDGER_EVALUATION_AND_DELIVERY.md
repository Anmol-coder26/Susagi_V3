# SuSagi Guardian V3 + TrustLedger (Nexathon 2026 · PS-27)

## 1. Architecture Overview

```mermaid
flowchart LR
    OBS["Messages / URLs / Streaming Call Audio"] --> FAST["Fast Path (<10ms)<br/>GuardianPipelineCoordinator + UnifiedThreatEngine"]
    OBS --> DEEP["Deep Agentic Path<br/>SgiGuardianRuntime + GuardianAgentOrchestrator + Qwen / ExecuTorch"]
    FAST -->|Non-blocking warnings| UI["Call / Shield / Assistant UI"]
    DEEP -->|Tools + Evidence| UI
    UI -->|Observer hook only| REC["TrustLedgerRecorder (Bounded Queue, Loss Tracked)"]
    REC --> SQL["SQLite Hash Chain (ORDER BY rowid ASC)"]
    SQL --> SYNC["TrustLedgerSyncManager"]
    SYNC -->|Authenticated TLS / HTTP + Bearer| ENG["Harsh Crypto Ledger (/api/trustledger/*)<br/>HMAC-SHA256 Checkpoints"]
    SYNC -->|Offline / Unmounted fallback| DEV["DevTrustLedgerSyncAdapter (Local Chain Only)"]
    UI -->|Authorized fallback| SMS["Native Android ACTION_SENDTO Composer<br/>(ALERT_PREPARED -> SMS_COMPOSER_OPENED -> DELIVERY_UNVERIFIED)"]
```

## 2. Threat Model, Cryptographic Guarantees & Explicit Limitations

### What TrustLedger Guarantees
1. **Per-event canonical SHA-256 commitment (`trustledger-v1`):** Serializes `"v1|<prevHash>|<incidentId>|<sessionId>|<sequenceNumber>|<eventType>|<timestampMs>|<actor>|<modelIdentity>|<riskBand>|<summary>|<sortedEvidenceRefsCsv>"` identically in Android (`TrustLedgerCanonicalizer`) and Node.js (`trustledger_engine.js`).
2. **Strict storage-order chain verification (`TrustLedgerVerifier`):** Evaluates SQLite rows strictly in committed order (`ORDER BY rowid ASC`) without pre-sorting, catching payload edits, hash edits, middle deletions, storage-order swaps, duplicates, and replays.
3. **Retained checkpoint anti-truncation & HMAC-SHA256 signing:** Anchors the highest synchronized sequence/rootHash with a server-signed HMAC checkpoint (`CONFIGURED_HMAC_SECRET`), catching tail truncation relative to a retained checkpoint.
4. **Six distinct integrity states:** Separates `AUTHENTICATED_BACKEND_VERIFIED`, `LOCALLY_VERIFIED_HASH_CHAIN`, `PENDING_BACKEND_VERIFICATION`, `INCOMPLETE_AUDIT_HISTORY`, `INTEGRITY_VIOLATION`, and `VERIFICATION_UNAVAILABLE`.
5. **Cross-user access isolation & privacy minimization:** Incident endpoints enforce `ownerUid` (`403 UNAUTHORIZED_INCIDENT_OWNER`); ledger summaries and native SMS fallbacks redact OTPs, URLs, transcripts, UPI IDs, and phone digits.

### Explicit Limitations & Trust Assumptions
- **Complete local wipe without retained server checkpoint:** A local hash chain alone cannot detect a full database erase-and-rewrite unless at least one prior server-signed checkpoint was retained outside the device.
- **Bounded queue loss honesty:** Under extreme burst load (`>128` queued events), `TrustLedgerRecorder` tracks missed/failed events in `trustledger_incident_health` and forces `INCOMPLETE_AUDIT_HISTORY` so dropped histories never report `VERIFIED`.
- **SMS composer fallback honesty:** Opening Android's messaging composer (`ACTION_SENDTO`) records `ALERT_PREPARED -> SMS_COMPOSER_OPENED -> DELIVERY_UNVERIFIED` and **never** marks `SENT` or `DELIVERED`.

## 3. Honest Feature Availability Matrix

| Capability | Current Status | Notes |
| :--- | :--- | :--- |
| PS-27 Hash Chain, SQLite Persistence, Offline Queue, Tamper Sandbox | **Operational (Android + CI + Emulator)** | 6-state verifier, whole-incident pruning, 4 Harsh V1 vectors passing |
| PS-27 Backend Sync & HMAC Checkpoints (`/api/trustledger/*`) | **Operational on Joint Candidate** | `integration/trustledger/v3-ps27-candidate` verified via live HTTP + 18/18 Node tests |
| Non-VOIP AI Message & URL Investigation -> TrustLedger | **Operational (Hosted Qwen + Emulator)** | Tested without Agora via `SgiGuardianRuntime.submitInputObservation` |
| Two-Path Call Protection (Fast Partial Warnings + Deep AI + Controls) | **Operational (Dev Audio Relay + Whisper + Qwen)** | Fast path runs non-blocking on rolling partials & finals; deep Qwen runs asynchronously |
| Native SMS Composer Fallback (`ACTION_SENDTO`, no `SEND_SMS` perm) | **Operational (Android App + Unit + Device Tests)** | Delivery remains `DELIVERY_UNVERIFIED` unless confirmed by external webhook |
| Production Agora PSTN/Mobile Calling | **Externally Blocked (Credentials / Physical Peer)** | Backend fail-closed when `APP_ID`/`APP_CERTIFICATE` unconfigured; tested via Dev Relay |
| Automatic Carrier SMS / FCM Push | **Conditionally Wired (`NOT_CONFIGURED` without secrets)** | Verified sandbox SMS webhook & authenticated `/family/register` code path |
| Physical ARM64 Native `.pte` Inference | **Pending Authorized Physical Handset** | Emulator x86_64 runs hosted TLS Qwen2.5-1.5B + faster-whisper |

## 4. Reproducible Evaluation Summary (`tools/benchmarks/trustledger_eval.js`)

Run on any Node.js >= 20 environment:
```bash
node tools/benchmarks/trustledger_eval.js --out docs/ps27/trustledger_benchmark_results.json
```

Measured baseline (Unprotected JSON log) vs SuSagi TrustLedger (`N = 100, 1,000, 10,000`, `20` tamper trials/attack):
- **Detection rates (20 trials each):** Conventional Baseline = `0.00` across Modified / Missing / Reordered / Replayed; SuSagi TrustLedger = `1.00` across all 4 attack classes at `N = 100`, `1,000`, and `10,000` (with server cross-check on candidate branch).
- **Throughput & latency:** `100` events (`3.51 ms` gen, `1.071 ms` verify), `1,000` events (`8.56 ms` gen, `7.005 ms` verify), `10,000` events (`97.025 ms` gen, `51.249 ms` verify).
- **Storage & memory overhead:** `~526-540 bytes/event` (`+144%-147%` over minimal unprotected log JSON due to SHA-256 `eventHash`, `prevHash`, provenance, and schema fields), `~7.5 MB` JS heap at `10,000` events.

## 5. Judge Installation & Evaluation Procedure

1. **Start Backend (PS-27 Joint Candidate Branch `integration/trustledger/v3-ps27-candidate`):**
   ```bash
   cd server
   npm ci --omit=dev
   PORT=3001 SESSION_TOKEN_SECRET="dev-session-secret" TRUSTLEDGER_CHECKPOINT_SECRET="dev-hmac-secret" CALLING_APP_KEY="demo-app-key" node server.js
   ```
   (Optionally export `ALLOW_CONTROLLED_SANDBOX_SMS=true` for sandbox trusted-contact webhook testing.)
2. **Install Debug APK:**
   `adb install -r app/build/outputs/apk/debug/app-debug.apk`
3. **Run Judge Demonstrations in the App:**
   - **Demo 1 (Normal) & Demo 2 (Suspicious):** Open **SuSagi TrustLedger** from navigation (`TrustLedger` toggle ON), run benign & scam investigations via Message Shield / Assistant or Call Protection, then inspect recorded `TOOL_EXECUTED`, `AI_ASSESSMENT`, and `ACTION_EXECUTED` events without raw PII/OTPs.
   - **Demo 3 (Tampering):** Switch to the **Demo Sandbox** tab, tap **Modify Event** / **Delete Middle** / **Truncate Tail** / **Reorder Events** / **Replay Event** -> observe real `INTEGRITY_VIOLATION` verifier output, while genuine incidents in **Overview** stay unaffected. Tap **Restore Clean Demo** to reset.
   - **Demo 4 (Offline & Reconnect Sync):** Toggle **Delay Sync**, record events, restart app, toggle **Resume Sync** and tap **Sync & Verify** -> verifies preserved sequence order and transitions to `AUTHENTICATED_BACKEND_VERIFIED` (`VERIFIED`) against Harsh's backend.
   - **Demo 5 (SMS Composer Fallback):** On any incident Timeline card, tap **Send SMS Alert** to review the pre-filled redacted warning in Android Messages and verify TrustLedger records `ALERT_PREPARED -> SMS_COMPOSER_OPENED -> DELIVERY_UNVERIFIED`.
