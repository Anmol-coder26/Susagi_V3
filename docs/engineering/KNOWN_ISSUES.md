# Known Technical Problems & Historical Failure Context (V2 -> V3)

Every issue below was verified directly against the migrated V2 source code. New agents MUST read the root cause before attempting fixes.

---

## 1. Trusted Person — Configured Contact Never Receives SMS
- **Symptom:** User saves trusted contact in Settings (`TrustedContactSettingsScreen.kt`), app logs `"Emergency alert successfully delivered to saved trusted contact!"` (`VoipCallViewModel.kt:497`), but **no SMS ever arrives**.
- **Verified Root Cause in Source:**
  1. `TrustedContactManager.kt` stores `name`, `phone`, `enabled` in `SharedPreferences` (`guardian_trusted_contact`).
  2. Neither `TrustedContactAlertSender.kt` nor `TrustedContactSettingsScreen.kt` uses Android `SmsManager` or requests `SEND_SMS`.
  3. `TrustedContactAlertSender.sendAlert()` sends an HTTP POST to `$backendUrl/alerts/trusted-contact`.
  4. On the server, `server/routes/trusted_alerts.js:34-39` is a **hardcoded stub** (`provider: 'console-stub'`): it calls `console.log(...)` and unconditionally returns `res.json({ success: true })` without calling any SMS/WhatsApp provider!
  5. Additionally, `CallRiskActivity.kt:297` passes `BuildConfig.BACKEND_URL` (which defaulted to an unreachable LAN IP if backend wasn't running).
- **Required V3 Fix & Acceptance Criterion:** Either integrate a genuine authorized SMS/Push delivery mechanism (or explicit OS SMS intent/consent pathway with `SENT`/`DELIVERED` `PendingIntent` callbacks, or real server SMS provider) AND stop reporting HTTP 200 stub responses as delivered. A real test message must reach a real recipient with honest status reporting.

## 2. Secure VoIP Calling — Connection & Token Failures
- **Symptom:** Bidirectional VoIP calls fail to connect or drop; Agora errors `101`/`109`/`110`; token backend unreachable.
- **Verified Root Cause in Source:**
  1. **Duplicate Calling Stacks:** `MainActivity` launches `RoomCodeActivity` -> `VoipCallActivity` (`VoipCallViewModel` -> `VoiceCallManager`), while `CallRiskActivity` (`Screens.kt` Live Call Speaker Guard) instantiates `AgoraEngine.kt` separately.
  2. **Exposed/Compromised V2 Credentials:** `AgoraEngine.kt:216` and `server/server.js:79` hardcoded a shared V2 Agora App ID fallback (removed in V3 migration); `app/build.gradle.kts:69` hardcoded a personal LAN IP default that breaks on every other machine.
  3. **Token Dependency:** If Agora Primary Certificate is enabled in console, joining without `server/server.js` reachable over HTTPS/cleartext fails with `109`/`110`. `VoipCallViewModel` calls `$BACKEND_URL/agora/token`, whereas `AgoraEngine.kt` calls `$BACKEND_URL/rte/$channel/$uid` and `/stt/start`.
- **Required V3 Fix & Acceptance Criterion:** Unify into one VoIP stack (`VoiceCallManager` + `AgoraEngineManager`), rotate Agora App ID/Certificate into ignored `local.properties` & `server/.env`, verify backend reachability, and prove two physical devices establish stable bidirectional audio.

## 3. Live Call Transcription — Unreliable / Non-Functional During Calls
- **Symptom:** Live call transcripts fail to appear or stall during calls (distinct from `simulateScamCall()` synthetic demos).
- **Verified Root Cause in Source:**
  1. `CallRiskActivity.kt:447` uses `AndroidSpeechTranscriber` (`SpeechRecognizer` on speakerphone), NOT Whisper or Agora audio frames; speakerphone mic capture competes with call audio routing (`VOICE_CALL` blocked on API 29+ non-root stock Android).
  2. In the newer `GuardianPipelineCoordinator.kt:49`, `initialEngineMode` defaults to `SttEngineMode.BHASHINI_ONLINE`, which depends on valid Bhashini auth keys (`local.properties` had empty keys!). Even when switched to `WHISPER_OFFLINE`, native Whisper execution latency/stability on live dual-stream PCM has not been verified on hardware.
  3. `PcmResampler.kt` historically caused `SIGABRT` via divide-by-zero (`inRate = 0`); safety guards were added (`DEC-04`), requiring device soak re-verification.
- **Required V3 Fix & Acceptance Criterion:** Real spoken audio during a supported two-device call flows via `AudioFrameBridge` (16 kHz mono PCM) -> `AudioFramePipeline` -> local Whisper / selected STT -> `TranscriptMerger` -> `LiveRiskEngine` and produces genuine transcripts.

## 4. Whisper Native Speech Recognition — Unverified Live Execution
- **Symptom:** Historical failures in recording and native ASR inference; showing `READY` in Model Manager did not prove live transcription works.
- **Verified Root Cause & Current Config in Source:**
  - `ModelManifest.kt` pins `whisper_tiny_vivo_executorch_optimized.pte` (~`116.58 MB`) & `whisper_small_vivo_executorch_optimized.pte` (~`395.05 MB`) + `whisper_preprocessor.pte` (~`78 KB`) + `tokenizer.json` (~`2.37 MB`).
  - `WhisperSttEngine.kt` wraps `org.pytorch.executorch.extension.asr.AsrModule` (`transcribe(wavPath, AsrTranscribeConfig(maxNewTokens=maxTokens, temperature=0.0f, decoderStartTokenId=50258L), callback)`), with 16 kHz mono PCM16 -> 44-byte RIFF WAV in `WhisperAudioProcessor.kt` (`vadThresholdRms = 120.0`, `0.8s–5.0s` chunks, `5`-frame hangover) and token cleanup in `WhisperDecoder.kt`.
  - Notice `language` param passed to `WhisperSttEngine.transcribeWav(wavFile, language="hi")` is currently **unused** in `AsrTranscribeConfig` (line 191 hardcodes `decoderStartTokenId = 50258L` only)!
  - Physical hardware transcription WER/RTF has NOT been benchmarked on Build `D74`.
- **Required V3 Fix & Acceptance Criterion:** Unseen Hindi/English spoken clips transcribed accurately via `AsrModule` on `arm64-v8a` handset in **airplane mode** (`WhisperNativeInferenceDeviceTest` + `VoiceClipScannerScreen`), without substituting Android `SpeechRecognizer`.

## 5. Llama 3.2 & SuSagi AI Assistant — Prompt Echo, Control Tokens & Identity Failures
- **Symptom:** Prompt echoing, `<|eot_id|>` / role-token leaks, `"Nova"` identity confusion, suppressed/empty outputs, broken multi-turn context.
- **Verified Root Cause & Previous Attempted Fixes in Source:**
  1. `ExecuTorchLlamaEngine.kt` (Build `D74`) added `resetContext()`, `echo = false`, and aggressive regex filtering (`sanitizeLlamaOutput` / `isPromptEcho` lines 34–88) plus `ConversationManager` error/echo suppression (lines 95–128) and `LlamaTokenStreamFilter`.
  2. When native generation echoes the prompt or emits disallowed headers, `sanitizeLlamaOutput` strips it to `""`, which causes `generateConversationResponse` to suppress output (`"Prompt echo detected - generation suppressed"`)—masking the underlying ExecuTorch prompt/BOS/template defect rather than fixing it!
  3. Possible native root cause to inspect first in V3: `ConversationManager.buildInstructPrompt()` prepends `<|begin_of_text|>` manually, while ExecuTorch `LlmModule` + HF `tokenizer.json` may already prepend `<|begin_of_text|>` or mismatch SpinQuant runner expectations, OR `seqLen = 2048` + `resetContext()` clears KV state unpredictably across turns, AND `parseLlamaOutput` JSON parsing often falls back to raw text.
- **Required V3 Fix & Acceptance Criterion:** Open-ended unseen queries and multi-turn cybersecurity follow-ups generate coherent native responses on physical handset offline without prompt echo, control tokens, or canned fallback answers.

## 6. Intelligence Mode — Operational Meaning vs UI Badges
- **Symptom:** Switching/showing Intelligence Mode could imply AI capabilities are active when only files exist or trivial health checks passed.
- **Verified Root Cause in Source:**
  - `IntelligenceCapabilityController.kt` upgrades to `SUSAGI_VOICE` solely on `whisperEngine.load()` returning `true` (without transcribing a test WAV buffer!).
  - Upgrades to `SUSAGI_INTELLIGENCE` on a 3-word health prompt (`"Say ready in three words"`), which can succeed even when multi-turn `ConversationManager` prompts fail.
- **Required V3 Fix & Acceptance Criterion:** Separate `Downloaded` -> `Loaded` -> `Operational`; test actual inference capability before claiming operational enhancement, and surface degraded fallback clearly.

## 7. Contextual Threat Intelligence & Staged SBI `5/100` Failure
- **Symptom:** Build `D74` demo of Speaker Guard's SBI Card Fraud dialogue returned **`LOW (5/100)`** (`No scam indicators detected yet`). Also suspected inconsistency between `SafetyBarrier`, `SemanticAnalyzer`, and `SuSagiAssistantScreen`.
- **Verified Root Cause in Source:**
  1. `CallRiskActivity.kt` sends speech transcripts to `SemanticAnalyzer.kt` -> `KeywordScorer.score()`, **NOT** to `SafetyBarrier` or `UnifiedThreatEngine`!
  2. `SemanticAnalyzer.kt:316-320` caps score at `<= 25` unless `EducationalContentDetector.hasActionableAttackDirective` or narrow `intentAction`/`pressureTactic` flags fire; even worse, if an utterance partially matches educational/advisory phrasing (`KeywordScorer.score` line 261), it short-circuits to **`riskScore = 5`**!
  3. Meanwhile `SuSagiAssistantScreen.kt` (`executeInspectUrlTool`, `executeInspectUpiTool`) implements naive standalone string checks instead of delegating to `SafetyBarrier` / `PaymentFields`.
- **Required V3 Fix & Acceptance Criterion:** Route `CallRiskActivity`, `LiveRiskEngine`, and all `SuSagiAssistantScreen` security tools through canonical `SafetyBarrier` + `UnifiedThreatEngine`; preserve deterministic findings as authoritative; calibrate SBI OTP & digital-arrest call scenarios cleanly alongside benign false-positive controls.
