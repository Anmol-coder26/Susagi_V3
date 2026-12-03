# Acceptance Tests & Verification Standards — SuSagi V3

No task in SuSagi V3 may be marked complete until its corresponding acceptance criteria below pass with **real observed evidence**.

---

## 1. Host Baseline Automated Suite (Required on Every PR)
```bash
./gradlew testDebugUnitTest --offline
```
- Baseline (from V2): **318 tests across 51 suites** (safety rules, URL/UPI parsing, NetFlow CSV, `ModelManager` ET12 validation, PCM resampler, Whisper VAD/WAV framing, `ConversationManager` formatting).
- **Condition:** In V3 migration baseline, `:app:processDebugGoogleServices` requires `app/google-services.json` (excluded due to V2 Firebase credential rotation). Verify unit test compilation & execution status in `PROJECT_STATE.md`.

## 2. Instrumented / Physical-Device Suites (`app/src/androidTest/`)
Must run on physical `arm64-v8a` handset (`adb devices` attached) — **never mocked**:
- `EndToEndScamDetectionDeviceTest`
- `LlamaNativeInferenceDeviceTest` (requires provisioned `LLAMA_3_2_1B_SPINQUANT` + `tokenizer.json`)
- `WhisperNativeInferenceDeviceTest` (requires provisioned `WHISPER_*` + `whisper_preprocessor.pte` + `tokenizer.json`)
- `AgoraVoipDeviceTest` (requires rotated Agora creds + reachable `BACKEND_URL` + peer device)

## 3. Feature-Specific Release Acceptance Gates (Phase 1 & Phase 2)

| Subsystem | Measurable Acceptance Criterion | Verification Method |
| :--- | :--- | :--- |
| **Trusted Person** | Triggered high-risk call alert reaches an actual recipient phone/inbox, and app displays genuine delivery outcome (no `console-stub` HTTP 200 faking) | Two-phone / SMS / verified push end-to-end test + server/logcat capture |
| **Secure VoIP Calling** | Two physical devices on independent networks join the same room using rotated token auth and sustain bidirectional audio > 60s without Agora 109/110 or JNI crash | Two-handset physical call log + `CallDiagnostics` capture |
| **Live Call Transcription** | Live spoken English/Hindi scam dialogue during supported call produces accurate timestamped transcripts (`TranscriptMerger`) feeding `LiveRiskEngine` | Physical call audio recording + live UI transcript capture |
| **Whisper Offline ASR** | Previously unseen 16 kHz Hindi & English spoken sentences transcribe on physical ARM64 handset in **Airplane Mode** via `AsrModule` (no Google `SpeechRecognizer`) | Airplane-mode ADB logcat + `VoiceClipScannerScreen` screenshot + RTF measurement |
| **Llama 3.2 Native Chat** | Assistant answers 5+ unseen open-ended + multi-turn follow-up prompts offline using `LlmModule` with 0 prompt echoes, 0 `<\|eot_id\|>` leaks, and accurate language retention | Airplane-mode physical handset screen recording + `InferenceDiagnostics` |
| **Contextual Threat Engine** | Representative unseen benign, ambiguous, SBI OTP, electricity disconnection, UPI reverse-debit, and digital-arrest scenarios match calibrated `LOW`/`REVIEW`/`HIGH` bands across ALL channels (`Message`, `Link`, `Voice`, `Speaker Guard`, `Assistant`) | Expanded JVM corpus + physical-device Speaker Guard run (fixing SBI `5/100`) |
| **Intelligence Mode** | Mode transitions (`Core` -> `Intelligence` / `Voice` / `Complete`) occur ONLY after real execution verification; invalid/missing weights remain `Core` cleanly | Handset state transition test with & without staged `.pte` files |
