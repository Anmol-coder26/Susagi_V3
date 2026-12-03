# Project State — SuSagi Guardian V3 (Living Status)

**Last Updated:** 2026-12-03  
**Authoritative Remote:** `https://github.com/Anmol-coder26/Susagi_V3`  
**Local Workspace (Migration):** `D:\SuSagi_V3`  
**Original V2 Baseline Commit:** `3c6dbb99c3aea0ec2a5f50202e04aa507afe5c07` (snapshot on `baseline/arm-v2`)

---

## 1. Current Baseline & Branches
- **Current Milestone:** Phase 0 — Foundation & Migration Complete (Ready for Phase 1 defect assignment)
- **Branches:**
  - `main` — Initialized clean release-candidate branch
  - `baseline/arm-v2` — Immutable V2 import snapshot
  - `develop` — Active integration branch for V3 PRs
- **Current Stable APK Baseline:** V2 Golden `susagi-guardian-v2.apk` in `D:\SuSagi_Guardian_V2` (`com.susagi.guardian2`, `versionCode 3`, `versionName "3.0.0"`) — V3 APK not yet built pending `app/google-services.json` provisioning.

## 2. Active Assignments & Module Ownership
| Developer | Active Task | Branch | Owned Modules | Status |
| :--- | :--- | :--- | :--- | :--- |
| **Anmol** | Pending owner task assignment | *(cut from `develop`)* | TBD in Phase 1 | Idle (Phase 0 complete) |
| **Harsh** | Pending owner task assignment | *(cut from `develop`)* | TBD in Phase 1 | Idle (Phase 0 complete) |

## 3. Baseline Build & Test Evidence (Phase 0)
- **Credential & Privacy Scan (`scan_v3.py`):** Verified clean (`0` exposed keys, `0` hardcoded Agora App IDs, `0` personal LAN IPs in V3 codebase).
- **Gradle Baseline Test (`./gradlew testDebugUnitTest --offline`):**
  - **Blocked (Expected Credential Exclusion):** Failed at `:app:processDebugGoogleServices` (`File google-services.json is missing`) because V2's untracked `app/google-services.json` (Firebase client key) was intentionally excluded during V3 migration.
  - Skipping `-x processDebugGoogleServices` also fails at `:app:mapDebugSourceSetPaths` because the `google-services` Gradle plugin couples `allGeneratedRes` to `processDebugGoogleServices`.
  - **Resolution:** Provision a clean/rotated `app/google-services.json` locally (using `app/google-services.json.template`) before running `./gradlew testDebugUnitTest --offline` and `./gradlew assembleDebug`.
- **Physical-Device Test Status in V3:** `PENDING` (no feature changes made in Phase 0; V2 Build `D74` device observations recorded in `FEATURE_STATUS.md`).

## 4. Current Foundation Blockers
1. **GitHub Visibility:** `Anmol-coder26/Susagi_V3` is currently **PUBLIC** — owner action needed to set repository to **Private** during development if desired.
2. **GitHub Branch Protection:** Not yet enabled in GitHub repository settings for `main` and `baseline/arm-v2`.
3. **Firebase `app/google-services.json`:** Must be rotated/provisioned locally before `:app:assembleDebug` succeeds cleanly.
4. **Rotated External Keys:** `AGORA_APP_ID`, `GEMINI_API_KEY`, `ABLY_API_KEY`, `BHASHINI_*`, and `BACKEND_URL` needed in ignored `local.properties` / `server/.env` before testing VoIP/cloud paths.

## 5. Next Recommended Tasks (Phase 1 Kickoff)
1. **Owner:** Provision clean `app/google-services.json`, set `Susagi_V3` Private, enable branch protection on `main` & `baseline/arm-v2`, assign Developer 1 (Anmol) & Developer 2 (Harsh) Phase 1 issues.
2. **Developer Task Candidates (Parallelizable):**
   - **Track A (Alerts + Call Reliability):** Fix Trusted Person real alert delivery (`TrustedContactAlertSender` / `server/routes/trusted_alerts.js`) + unify `CallRiskActivity`/`VoipCallActivity` & fix SBI Speaker Guard scoring (`SafetyBarrier` integration).
   - **Track B (Edge AI Reliability):** Debug and fix Whisper live offline ASR (`WhisperSttEngine` language/token config & `VoiceClipScannerScreen` device test) + fix native Llama prompt-echo/generation (`ExecuTorchLlamaEngine` + `ConversationManager`).
