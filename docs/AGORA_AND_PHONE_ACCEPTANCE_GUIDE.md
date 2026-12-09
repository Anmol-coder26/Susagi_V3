# SuSagi Guardian V3 — Physical Phone Acceptance & Live Agora Testing Guide

## 1. Single-Session Physical Phone Acceptance Checklist (Workstream 4)
1. Install verified `app-debug.apk` onto an authorized ARM64 Android device with >= 3 GB free storage.
2. Open **Model Manager** and download:
   - **Tier 2 (`LLAMA_3_2_1B_SPINQUANT`):** model (~1.08 GB) + tokenizer (~9.91 MB), verify SHA-256 passes, then tap **Activate**.
   - **Tier 3 (`WHISPER_SMALL_ARM`):** model (~414.24 MB) + preprocessor/tokenizer assets (~2.56 MB), verify SHA-256 passes, then tap **Activate**.
3. Open **AI Health Check** (`SuSagiAiDiagnosticsScreen`) online and tap **Run Health Check**:
   - Confirm Steps 1-12 status; verify Step 11 (`STEP_11_STRUCTURED_SGI`) shows `NativeVerified=true` with a unique `InvId`, `InfId`, `Tokens > 0`, `Backend=executorch-native-jni`, and `Provenance=NATIVE_MODEL_AND_VERIFIED_EVIDENCE`.
4. **Enable Airplane Mode** on the phone (`Connectivity State` reports `AIRPLANE_MODE_OFFLINE`):
   - Re-run **Run Health Check** (confirm Steps 1-12 pass completely offline).
   - Tap **Recorded Fixtures** to run the 8 bundled `whisper_fixtures/` WAV clips (EN/HI/Hinglish speech + silence + non-speech controls) and inspect A (Pipeline), B (WER/CER + strict silence hygiene), and D (End-to-End SGI).
   - Select **EN Safe**, **HI Scam**, or **Hinglish OTP**, tap **4s Offline Mic** (grant `RECORD_AUDIO` if prompted), speak the displayed phrase, and verify live transcript + WER/CER + L1/L3 SGI assessment (and verify **Cancel Mic** works mid-recording).
   - Tap **Run 4 Demos** to confirm Link Shield, benign SMS discrimination, Hinglish digital arrest + OTP redaction, and cross-channel `ThreatGraph`.
   - Tap **Export** to copy the redacted Markdown acceptance report (including Device Model, Android Version, CPU ABI, Artifact IDs + SHA-256 prefixes, Connectivity State, Per-Request Inference Telemetry, Recorded Fixtures, Offline Mic, and 4 Demos).

## 2. Live Agora Communication Configuration & Two-Device Test (Workstream 7)
Never commit credentials into git. Provide credentials strictly at runtime or in untracked `server/.env` / `local.properties`:
1. **Agora Application Identity:**
   - Set `APP_ID=<your Agora App ID>` and `APP_CERTIFICATE=<your Agora App Certificate>` in `server/.env` (see [server/.env.example](file:///D:/SuSagi_V3/server/.env.example)).
   - Set `AGORA_APP_ID` and `BACKEND_URL` cleanly via Gradle `local.properties` or secure build configuration (`BuildConfig.AGORA_APP_ID`, `BuildConfig.BACKEND_URL`).
2. **Server-Side Authenticated Token Issuance & Renewal:**
   - Configure `SESSION_TOKEN_SECRET`, `CALLING_APP_KEY`, and `AGORA_TOKEN_TTL_SECONDS=1800` in `server/.env`.
   - Clients request tokens via authenticated `GET /agora/token` and renew via `POST /agora/token/renew` (`verifyAuthToken` middleware in [server.js](file:///D:/SuSagi_V3/server/server.js)).
3. **Authorized Two-Device Verification Sequence:**
   - **Call Initiation:** Join an authorized room/channel from Device A and Device B via [VoipCallViewModel.kt](file:///D:/SuSagi_V3/app/src/main/java/com/susagi/call/VoipCallViewModel.kt) + [AgoraEngine.kt](file:///D:/SuSagi_V3/app/src/main/java/com/guardian/app/AgoraEngine.kt).
   - **Audio Capture & Incremental Transcription:** Confirm remote/local PCM frames route into `DualSttController` / `WhisperSttEngine` (or configured STT backend).
   - **Scam Warning & Authorized Protective Action:** Speak synthetic scam test phrases (with explicit session consent); confirm SGI immediate warning publication and `AgoraRtcSdkMediaBackend` ([RtcProtectiveActionExecutor.kt](file:///D:/SuSagi_V3/app/src/main/java/com/susagi/rtc/RtcProtectiveActionExecutor.kt)) executes `PAUSE_CALL` (observed as audio mute on peer), `RESUME_CALL` (restores state), and `TERMINATE_CALL` (`leaveChannel()`).
   - **SMS / Outbound Calling (Optional):** Requires separate explicit recipient consent plus `MSG91_*` or `TWILIO_*` credentials in `server/.env`; remains honestly `PROVIDER_UNCONFIGURED` otherwise.
