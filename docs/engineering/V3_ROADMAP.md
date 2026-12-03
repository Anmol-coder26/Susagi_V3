# SuSagi V3 Roadmap (Dependency-Ordered)

**Note:** This roadmap describes planned engineering direction. Items below are **not** evidence of completed implementation.

---

## Phase 0 — Foundation & Recovery (Current Milestone)
- [x] Preserve V2 workspace (`D:\SuSagi_Guardian_V2`) and repo (`APP_Susagi-Arm`) untouched
- [x] Migrate clean source into `D:\SuSagi_V3` with credential/LAN-IP scrub
- [x] Establish `main`, `baseline/arm-v2`, `develop`, and `AGENTS.md` knowledge base
- [ ] Configure clean owner-rotated credentials (`local.properties`, `google-services.json`, `server/.env`) and enable GitHub branch protection
- [ ] Run initial physical-device smoke test baseline and record in `PROJECT_STATE.md`

## Phase 1 — Core Reliability Fixes (Highest Functional Priority)
Dependencies flow from transport/audio -> transcription -> risk/alerts:
1. **Trusted Person Alert Delivery:** Fix `TrustedContactAlertSender` + `server/routes/trusted_alerts.js` (or explicit Android SMS consent path with `SENT_INTENT`/`DELIVERY_INTENT` callbacks). Remove silent `"console-stub"` behavior; surface real failure/success status.
2. **Secure VoIP Calling Stability:** Unify the duplicate calling paths (`CallRiskActivity`/`AgoraEngine` vs `VoipCallActivity`/`VoiceCallManager`); fix token server setup and establish two-device WAN/LAN call audio verification.
3. **Real-Time Audio Acquisition:** Validate 16 kHz mono PCM extraction across `AudioFrameBridge` and physical microphone capture without JNI deadlocks or silent zero-RMS frames.
4. **Native Whisper Transcription:** Verify `WhisperSttEngine` (`AsrModule`) end-to-end on physical `arm64-v8a` with real unseen speech (including airplane mode). Do NOT substitute `AndroidSpeechTranscriber`.
5. **Native Llama Generation:** Resolve prompt echo, early `<|eot_id|>` cutoff, BOS duplication, and context leakage in `ExecuTorchLlamaEngine` + `ConversationManager` so unseen multi-turn queries work natively without hardcoded responses.

## Phase 2 — Security Intelligence & Cross-Channel Correlation
- Unify `SemanticAnalyzer` / `KeywordScorer` and `SuSagiAssistantScreen` custom regexes behind `SafetyBarrier` + `UnifiedThreatEngine` (eliminating conflicting verdicts like the SBI `5/100` simulation failure).
- Expand adversarial Hindi/Hinglish/regional evaluation suites.
- Wire `IncidentCorrelationEngine` into live Link, Message, QR/UPI, Call, and Network events so related indicators form correlated incidents cleanly.
- Standardize evidence cards and protective guidance.

## Phase 3 — Product Experience & Design System
- Make `IntelligenceCapabilityController` / `IntelligenceMode` reflect verified end-to-end runtime readiness (`Downloaded` vs `Loaded` vs `Operational`).
- Consolidate UI navigation and streamline onboarding so core shields require minimal taps.
- Unify design tokens (`GxTheme`), responsive layout polish, and clearer human-readable security explanations.

## Phase 4 — Production Hardening
- Automated UI/instrumented regression tests (`androidTest`)
- Native ExecuTorch memory/OOM and lifecycle stress testing
- Release signing setup (`keystore.properties`), ProGuard/R8 rules verification, and credential rotation checks
- Latency, memory, and battery telemetry benchmarks on genuine ARM64 hardware

## Phase 5 — Competition & Showcase Readiness (When Applicable)
- Architecture & GoF design-pattern justification (Strategy, Adapter, Repository, Observer, State, Facade, DI)
- Product-market-fit validation, threat model, and scalability documentation
- Unedited authentic demonstration recordings and technical defense pack
