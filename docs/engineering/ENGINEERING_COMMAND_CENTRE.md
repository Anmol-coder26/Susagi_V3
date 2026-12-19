# SuSagi Guardian V3 — Permanent Engineering Command Centre

**Last Updated:** Directive 019 Acceptance Pass  
**Allowed Status Vocabulary:** `NOT IMPLEMENTED` · `IMPLEMENTED — UNTESTED` · `UNIT VERIFIED` · `INTEGRATION VERIFIED` · `EMULATOR VERIFIED` · `PHYSICAL DEVICE VERIFIED` · `LIVE BACKEND VERIFIED` · `BLOCKED`

> **Governance Rule:** UI presence, mocks, or passing JVM tests alone never justify `PHYSICAL DEVICE VERIFIED` or `LIVE BACKEND VERIFIED`. Every status cites direct verified evidence.

---

## 1. Capability Acceptance Matrix

| Capability | Status | Owner | Direct Evidence & Notes |
| :--- | :--- | :--- | :--- |
| **TrustLedger V1 Canonical Hashing & Vectors** | `LIVE BACKEND VERIFIED` | Joint (Harsh + Anmol) | `TrustLedgerCoreTest` (`4/4` V1 vectors exact SHA-256 match) + `server/test/trustledger.test.js` (`18/18` backend tests passing) |
| **SQLite Persistent Hash Chain & Loss Tracking** | `EMULATOR VERIFIED` | Anmol | `TrustLedgerRepository` (`ORDER BY rowid ASC`, `trustledger_incident_health`, rollback/equivocation reject, 40-thread concurrency + DB reopen in `TrustLedgerDeviceTest`) |
| **Adversarial Integrity Defenses (18 Scenarios)** | `INTEGRATION VERIFIED` | Anmol | `TrustLedgerAdversarialSuiteTest` (JVM + embedded `HttpServer` 401/403/207 recovery) + `TrustLedgerDeviceTest` + `/api/trustledger/verify` negative checks |
| **Harsh TrustLedger HTTP Backend & HMAC Checkpoints** | `LIVE BACKEND VERIFIED` | Harsh (backend) / Anmol (client) | Executed live on API 34 emulator against `server.js` (`SUSAGI_HARSH_TRUSTLEDGER_ENGINE_V1`, `AUTHENTICATED_BACKEND_VERIFIED`, `403 UNAUTHORIZED_INCIDENT_OWNER` cross-user isolation) |
| **Guardian Lifecycle Hooks (`OBSERVATION_RECEIVED` -> `ACTION_EXECUTED`)** | `EMULATOR VERIFIED` | Anmol | `SgiGuardianRuntime.kt` + `VoipCallViewModel.kt` emitting privacy-redacted metadata stages without blocking audio or UI |
| **Non-VOIP Evidence-Dependent Agentic Investigation** | `EMULATOR VERIFIED` | Anmol / Harsh | Hosted `Qwen/Qwen2.5-1.5B-Instruct` via pinned TLS (`analyze_message`, `inspect_url` on malicious SMS+URL `HIGH` vs benign workshop SMS `LOW`) |
| **Security Incident Intelligence & Tamper Sandbox UI** | `EMULATOR VERIFIED` | Anmol | `TrustLedgerActivity.kt` (`IncidentIntelligenceCard`, 6-state `IntegrityBadge`, isolated Demo Sandbox, screenshots captured on API 34 emulator) |
| **Two-Path Call Intelligence (Fast Partial + Deep Qwen)** | `EMULATOR VERIFIED` | Anmol | `GuardianPipelineCoordinator.kt` partial fast warning (`9,690 ms`) + async Qwen deep assessment (`70,173 ms`) via Whisper + Dev Audio Relay |
| **Device-Based Native SMS Composer Fallback** | `EMULATOR VERIFIED` | Anmol | `TrustedContactAlertSender.prepareNativeSmsAlert` / `launchNativeSmsComposer` (`ACTION_SENDTO` `smsto:`, redacted `sms_body`, `DELIVERY_UNVERIFIED` honest state) |
| **Automatic Backend SMS Alerts (Twilio / MSG91 / Sandbox)** | `LIVE BACKEND VERIFIED` (Sandbox) / `BLOCKED` (Carrier PSTN) | Anmol / Harsh | Sandbox webhook HMAC-SHA256 verified in Node + emulator; real carrier PSTN SMS `BLOCKED` pending Twilio/MSG91 production secrets |
| **Firebase Cloud Messaging Push Integration** | `IMPLEMENTED — UNTESTED` (Live FCM) / `BLOCKED` (Creds) | Anmol | `GuardianFirebaseMessagingService` fixed for Bearer `/family/register`; live push `BLOCKED` pending `google-services.json` & `firebase-service-account.json` |
| **Production Agora Two-Way Mobile/PSTN Calling** | `BLOCKED` (External Creds & Peer) | Anmol | Dev Audio Relay verified on emulator (`server/server.js`); live Agora production calls `BLOCKED` until `AGORA_APP_ID` / `APP_CERTIFICATE` and 2 physical peers exist |
| **On-Device Native `.pte` Inference (V3.4-r2)** | `BLOCKED` (ARM64 Handset) | Harsh (model) / Anmol (app) | `ExecuTorchLlamaEngine` + `WhisperSttEngine` wired; `NATIVE_ARM64_HANDSET_STATUS=PENDING_AUTHORIZED_ARM64_HANDSET_AND_PROVISIONED_PTE` |

---

## 2. Known Defects, Limitations & Security Assumptions

1. **Local Wipe Threat Limit:** Without at least one retained server-signed checkpoint anchored outside the device, complete deletion and local rewrite of SQLite cannot be detected locally.
2. **Backend vs Client Ordering Check:** Harsh's `verifyChain()` in `server/services/trustledger_engine.js` sorts events by `sequenceNumber` before verification; strict committed-storage row-order tampering without sequence gaps is enforced on Android in `TrustLedgerVerifier` (`ORDER BY rowid ASC`).
3. **Physical ARM64 Hardware Absence:** Remote labs run on `ubuntu-latest` x86_64 API 34 emulators (`faster-whisper` base int8 + hosted `Qwen/Qwen2.5-1.5B-Instruct` via pinned self-signed TLS). Emulator timing cannot be reported as physical phone performance.
4. **Notification / Messaging Platform Constraints:** Android 10+ restricts raw cellular PSTN audio capture, and `ACTION_SENDTO` hands control to external messaging apps without a delivery receipt callback (`DELIVERY_UNVERIFIED`).
5. **Ownership Boundaries:**
   - **Harsh owns:** Specialized Qwen V3.4-r2 model training/qualification/export, `server/services/trustledger_engine.js`, `/api/trustledger/*` routes, V1 test vectors, and `reference_inference_server.py`.
   - **Anmol owns:** Android application integration, `TrustLedger*` client/SQLite/verifier/UI modules, SGI lifecycle hooks, two-path coordinator, native SMS composer fallback, Dev Audio Relay / Agora client wiring, and remote Android CI labs.
